"""Config flow: adds the one diagnose entry and listening entries. The
diagnose entry's options (Configure) are a menu of checks; each shows Home
Assistant's progress display while it runs and a result page after it. A
listening entry is changed with Reconfigure."""

from __future__ import annotations

import asyncio
import ipaddress
import ssl
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import voluptuous as vol
from aio_syslog_netflow_tools import (
    Progress,
    Report,
    check_throughput,
    verify_netflow,
    verify_syslog,
)
from aio_syslog_netflow_tools.validate import validate
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import selector
from homeassistant.util import dt as dt_util

import aio_syslog_netflow as asnf

from .access_points import Monitor
from .checks import Outcome, prepare, relative, run_check, stem, summary
from .const import DEVICE_OTHER, DEVICES, DOMAIN, KIND_DIAGNOSE, KIND_LISTENER, TLS_FILES
from .monitoring import async_get_monitor, client, client_names, moment, overview, trend
from .uploads import OPEN_DIALOGS, async_forget_uploads, named_files, store_uploads

CHECKS = ("machine", "throughput", "syslog", "netflow")
#: Minutes a device check listens: the tools' defaults are 2 and 5.
MAX_MINUTES = 30
#: Sample lines (syslog) and exports (NetFlow) kept for the capture file,
#: as the commands keep by default.
SYSLOG_SAMPLES = 200
NETFLOW_EXPORTS = 100
#: Seconds each rate of the throughput check is sent, as asnf-validate.
THROUGHPUT_SECONDS = 2.0
#: Seconds in a "minute" of the form; tests make it shorter.
SECONDS_PER_MINUTE = 60.0
#: Seconds between refreshes of the progress text (count so far).
REFRESH_EVERY = 5.0


class DiagnoseConfigFlow(ConfigFlow, domain=DOMAIN):
    """Adds the one diagnose entry (checks on demand), or a listening entry
    that keeps receiving from a device and reports its health."""

    VERSION = 1
    MINOR_VERSION = 2

    def __init__(self) -> None:
        #: The uploaded files this dialog has stored.
        self._written: list[str] = []
        self._removed = False

    @callback
    def async_remove(self) -> None:
        """The dialog is done or closed: files no entry took are deleted."""
        self._removed = True
        self.hass.data.get(OPEN_DIALOGS, {}).pop(self.flow_id, None)
        if self._written:
            self.hass.async_create_task(async_forget_uploads(self.hass, self._written))

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(
            step_id="user", menu_options=["diagnose", "listen_syslog", "listen_netflow"]
        )

    async def async_step_diagnose(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        await self.async_set_unique_id(KIND_DIAGNOSE)
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="diagnose")
        return self.async_create_entry(title="Diagnose", data={"kind": KIND_DIAGNOSE})

    async def async_step_listen_syslog(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            data = await self._listener_data("syslog", user_input, errors)
            if data is not None:
                return await self._create_listener(data)
        return self.async_show_form(
            step_id="listen_syslog",
            data_schema=_listen_syslog_schema(user_input or {}),
            errors=errors,
        )

    async def async_step_listen_netflow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            data = await self._listener_data("netflow", user_input, errors)
            if data is not None:
                return await self._create_listener(data)
        return self.async_show_form(
            step_id="listen_netflow",
            data_schema=_listen_netflow_schema(user_input or {}),
            errors=errors,
        )

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Change a listening entry after it was added: the same form,
        filled in with the entry's values. The entry reloads, so its
        counters start again."""
        entry = self._get_reconfigure_entry()
        if entry.data.get("kind") != KIND_LISTENER:
            return self.async_abort(reason="not_a_listener")
        payload = entry.data["payload"]
        errors: dict[str, str] = {}
        if user_input is not None:
            data = await self._listener_data(payload, user_input, errors)
            if data is not None:
                unique_id = _unique_id(data)
                for other in self._async_current_entries(include_ignore=False):
                    if other.entry_id != entry.entry_id and other.unique_id == unique_id:
                        return self.async_abort(reason="already_configured")
                before = dict(entry.data)
                # A title the user gave the entry stays.
                title = _title(data) if entry.title == _title(before) else entry.title
                result = self.async_update_reload_and_abort(
                    entry, unique_id=unique_id, title=title, data=data
                )
                await async_forget_uploads(self.hass, named_files(before))
                return result
        defaults = user_input or _form_values(entry.data)
        schema = (
            _listen_syslog_schema(defaults)
            if payload == "syslog"
            else _listen_netflow_schema(defaults)
        )
        return self.async_show_form(
            step_id=f"reconfigure_{payload}", data_schema=schema, errors=errors
        )

    async def async_step_reconfigure_syslog(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self.async_step_reconfigure(user_input)

    async def async_step_reconfigure_netflow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self.async_step_reconfigure(user_input)

    async def _listener_data(
        self, payload: str, values: dict[str, Any], errors: dict[str, str]
    ) -> dict[str, Any] | None:
        """The entry's data, or None with ``errors`` filled in."""
        try:
            sources = _sources(values["source"])
        except asnf.ConfigError:
            errors["source"] = "invalid_source"
            return None
        data: dict[str, Any] = {
            "kind": KIND_LISTENER,
            "payload": payload,
            "sources": sources,
            "port": int(values["port"]),
            "silent_minutes": int(values["silent_minutes"]),
        }
        if payload == "netflow":
            return data
        zone = values.get("time_zone", "").strip()
        if zone and await _time_zone(zone) is None:
            errors["time_zone"] = "invalid_time_zone"
            return None
        self.hass.data.setdefault(OPEN_DIALOGS, {})[self.flow_id] = self._written
        try:
            values = await self.hass.async_add_executor_job(
                store_uploads, self.hass, values, self._written
            )
            _, error = await self.hass.async_add_executor_job(syslog_spec, self.hass, values)
        except (ValueError, OSError):
            error = "upload_failed"
        if error or self._removed:
            await async_forget_uploads(self.hass, self._written)
            errors["base"] = error
            return None
        data |= {
            "transport": values["transport"],
            "time_zone": zone,
            "device": values["device"],
            # Without a parser there are no rules that could fire.
            "events": bool(values["device"] != DEVICE_OTHER and values["events"]),
        }
        data |= {key: values[key].strip() for key in TLS_FILES if values.get(key, "").strip()}
        return data

    async def _create_listener(self, data: dict[str, Any]) -> ConfigFlowResult:
        await self.async_set_unique_id(_unique_id(data))
        self._abort_if_unique_id_configured()
        return self.async_create_entry(title=_title(data), data=data)

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> DiagnoseOptionsFlow:
        return DiagnoseOptionsFlow()

    @classmethod
    @callback
    def async_supports_options_flow(cls, config_entry: ConfigEntry) -> bool:
        """Only the diagnose entry has options: its menu of checks."""
        return bool(config_entry.data.get("kind") == KIND_DIAGNOSE)


def _unique_id(data: dict[str, Any]) -> str:
    sources = ",".join(sorted({_one_spelling(source) for source in data["sources"]}))
    # TCP and TLS share a socket kind (and conflict on one port); UDP
    # on the same port number is a different socket.
    socket_kind = "udp" if data.get("transport", "udp") == "udp" else "tcp"
    return f"{data['payload']}:{socket_kind}:{data['port']}:{sources}"


def _one_spelling(source: str) -> str:
    """192.0.2.7/24 is the network 192.0.2.0/24, and an address is written
    without its /32."""
    try:
        network = ipaddress.ip_network(source, strict=False)
    except ValueError:  # an address with a scope (fe80::1%eth0)
        return source
    return str(network.network_address if network.num_addresses == 1 else network)


def _title(data: dict[str, Any]) -> str:
    kind = "Syslog" if data["payload"] == "syslog" else "NetFlow"
    transport = data.get("transport", "udp").upper()
    return f"{kind} {transport} {data['port']} from {', '.join(data['sources'])}"


def _form_values(data: Mapping[str, Any]) -> dict[str, Any]:
    """A listening entry's data as the values of its form."""
    values = {key: value for key, value in data.items() if key not in ("kind", "payload")}
    values["source"] = ", ".join(values.pop("sources"))
    return values


def _sources(text: str) -> list[str]:
    """Addresses or networks, separated by commas or spaces. Raises
    ConfigError for what the library would refuse, such as 0.0.0.0/0."""
    sources = list(dict.fromkeys(text.replace(",", " ").split()))
    asnf.Subscription(DOMAIN, sources, _nothing).validate()
    return sources


def _nothing(_: asnf.Batch) -> None:
    """Stands in for the callback a subscription must have."""


async def _time_zone(name: str) -> ZoneInfo | None:
    """The time zone ``name``. None too for what Home Assistant's helper
    raises on: a path, or a name too long for one."""
    try:
        zone = await dt_util.async_get_time_zone(name)
    except (ValueError, OSError):
        return None
    return zone if isinstance(zone, ZoneInfo) else None


def _syslog_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required("source", default=defaults.get("source", "")): selector.TextSelector(),
            vol.Required("port", default=defaults.get("port", 5140)): _port(),
            vol.Required(
                "transport", default=defaults.get("transport", "udp")
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=["udp", "tcp", "tls"], translation_key="transport"
                )
            ),
            vol.Required("minutes", default=defaults.get("minutes", 2)): _minutes(),
            vol.Optional(
                "time_zone", description={"suggested_value": defaults.get("time_zone")}
            ): selector.TextSelector(),
            vol.Required("capture", default=defaults.get("capture", False)): bool,
            vol.Optional(
                "tls_cert", description={"suggested_value": defaults.get("tls_cert")}
            ): selector.TextSelector(),
            vol.Optional(
                "tls_key", description={"suggested_value": defaults.get("tls_key")}
            ): selector.TextSelector(),
            vol.Optional(
                "tls_client_ca", description={"suggested_value": defaults.get("tls_client_ca")}
            ): selector.TextSelector(),
        }
    )


def _listen_syslog_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            # No default: a wrong device would read none of the lines.
            vol.Required(
                "device", default=defaults.get("device", vol.UNDEFINED)
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(options=list(DEVICES), translation_key="device")
            ),
            vol.Required("source", default=defaults.get("source", "")): selector.TextSelector(),
            vol.Required("port", default=defaults.get("port", 5140)): _port(),
            vol.Required(
                "transport", default=defaults.get("transport", "udp")
            ): selector.SelectSelector(
                selector.SelectSelectorConfig(
                    options=["udp", "tcp", "tls"], translation_key="transport"
                )
            ),
            vol.Optional(
                "time_zone", description={"suggested_value": defaults.get("time_zone")}
            ): selector.TextSelector(),
            vol.Required("events", default=defaults.get("events", False)): bool,
            vol.Required("silent_minutes", default=defaults.get("silent_minutes", 15)): _silent(),
            vol.Optional("tls_cert_upload"): _upload(),
            vol.Optional("tls_key_upload"): _upload(),
            vol.Optional("tls_client_ca_upload"): _upload(),
            vol.Optional(
                "tls_cert", description={"suggested_value": defaults.get("tls_cert")}
            ): selector.TextSelector(),
            vol.Optional(
                "tls_key", description={"suggested_value": defaults.get("tls_key")}
            ): selector.TextSelector(),
            vol.Optional(
                "tls_client_ca", description={"suggested_value": defaults.get("tls_client_ca")}
            ): selector.TextSelector(),
        }
    )


def _upload() -> selector.FileSelector:
    """A PEM file uploaded in the form, kept in the configuration folder."""
    return selector.FileSelector(selector.FileSelectorConfig(accept=".pem,.crt,.cer,.key"))


def _listen_netflow_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required("source", default=defaults.get("source", "")): selector.TextSelector(),
            vol.Required("port", default=defaults.get("port", 2055)): _port(),
            vol.Required("silent_minutes", default=defaults.get("silent_minutes", 15)): _silent(),
        }
    )


def _silent() -> selector.NumberSelector:
    """Minutes without data before the health says ``silent``; 0: never."""
    return selector.NumberSelector(
        selector.NumberSelectorConfig(min=0, max=1440, step=1, mode=selector.NumberSelectorMode.BOX)
    )


def syslog_spec(hass: HomeAssistant, data: dict[str, Any]) -> tuple[asnf.ListenerSpec | None, str]:
    """The syslog listener for a form's values, or an error key. In a
    thread: checking certificate files reads them."""
    transport = asnf.Transport(data["transport"])
    tls = None
    files = {key: data.get(key, "").strip() for key in TLS_FILES}
    if transport is asnf.Transport.TLS:
        if not files["tls_cert"]:
            return None, "tls_cert_missing"
        paths = {key: Path(hass.config.path(value)) for key, value in files.items() if value}
        try:
            found = all(path.is_file() for path in paths.values())
        except OSError:  # a name too long for the file system
            found = False
        if not found:
            return None, "tls_file_missing"
        problem = _tls_problem(paths["tls_cert"], paths.get("tls_key"), paths.get("tls_client_ca"))
        if problem:
            return None, problem
        tls = asnf.TlsSettings(paths["tls_cert"], paths.get("tls_key"), paths.get("tls_client_ca"))
    elif any(files.values()):
        return None, "tls_without_tls"
    spec = asnf.ListenerSpec(transport, int(data["port"]), tls=tls)
    try:
        spec.validate()
    except asnf.ConfigError:
        return None, "invalid_listener"
    return spec, ""


def _tls_problem(cert: Path, key: Path | None, client_ca: Path | None) -> str:
    """Why a server could not start with these files, as an error key: it
    needs a certificate and its key that match, and a readable CA; empty if
    it could. In a thread."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    encrypted = False

    def password() -> str:
        # Without this OpenSSL would ask on Home Assistant's terminal and wait.
        nonlocal encrypted
        encrypted = True
        return ""

    try:
        context.load_cert_chain(cert, key, password)
        if client_ca is not None:
            context.load_verify_locations(client_ca)
    except (ssl.SSLError, OSError, ValueError):
        return "tls_key_encrypted" if encrypted else "invalid_tls_files"
    return ""


def _netflow_schema(defaults: dict[str, Any]) -> vol.Schema:
    return vol.Schema(
        {
            vol.Required("source", default=defaults.get("source", "")): selector.TextSelector(),
            vol.Required("port", default=defaults.get("port", 2055)): _port(),
            vol.Required("minutes", default=defaults.get("minutes", 5)): _minutes(),
            vol.Required("capture", default=defaults.get("capture", False)): bool,
        }
    )


def _port() -> selector.NumberSelector:
    return selector.NumberSelector(
        selector.NumberSelectorConfig(min=1, max=65535, mode=selector.NumberSelectorMode.BOX)
    )


def _minutes() -> selector.NumberSelector:
    return selector.NumberSelector(
        selector.NumberSelectorConfig(
            min=1, max=MAX_MINUTES, step=1, mode=selector.NumberSelectorMode.SLIDER
        )
    )


class DiagnoseOptionsFlow(OptionsFlow):
    """The menu of checks. The entry's options are left as they are."""

    def __init__(self) -> None:
        self._task: asyncio.Task[Outcome] | None = None
        self._progress: Progress | None = None
        self._last_refresh = 0.0
        self._removed = False

    @callback
    def async_remove(self) -> None:
        """The dialog is closed: end its check."""
        self._removed = True
        if self._task is not None:
            self._task.cancel()

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        options = list(CHECKS)
        monitor = await async_get_monitor(self.hass)
        if monitor.access_points:
            options.append("access_points")
        if self.hass.data.get(DOMAIN, {}).get("latest") is not None:
            options.append("latest")
        return self.async_show_menu(step_id="init", menu_options=options)

    # --- the checks -------------------------------------------------------

    async def async_step_machine(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if self._task is None:

            async def body(report: Report) -> None:
                await validate(report)

            self._start("machine", "asnf-validate: the library on this machine", body)
        return self._wait("machine")

    async def async_step_throughput(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if self._task is None:

            async def body(report: Report) -> None:
                await check_throughput(report, seconds=THROUGHPUT_SECONDS)

            self._start("throughput", "asnf-validate --throughput: this machine's rate", body)
        return self._wait("throughput")

    async def async_step_syslog(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        if self._task is not None:
            return self._wait("syslog")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                sources = _sources(user_input["source"])
            except asnf.ConfigError:
                errors["source"] = "invalid_source"
            zone_name = user_input.get("time_zone", "").strip() or self.hass.config.time_zone
            zone = await _time_zone(zone_name)
            if zone is None:
                errors["time_zone"] = "invalid_time_zone"
            spec: asnf.ListenerSpec | None = None
            if not errors:
                spec, error = await self.hass.async_add_executor_job(
                    syslog_spec, self.hass, user_input
                )
                if error:
                    errors["base"] = error
            if not errors and spec is not None:
                name = stem("syslog")
                dump = await self._dump(name) if user_input["capture"] else None
                seconds = float(user_input["minutes"]) * SECONDS_PER_MINUTE

                async def body(report: Report) -> None:
                    await verify_syslog.receive(
                        report,
                        spec,
                        sources,
                        duration=seconds,
                        zone=zone,
                        samples=SYSLOG_SAMPLES if dump else 0,
                        dump=dump,
                        progress=self._on_progress,
                    )

                self._start(
                    "syslog", "asnf-verify-syslog: what your device sends", body, dump, name
                )
                return self._wait("syslog")
        return self.async_show_form(
            step_id="syslog", data_schema=_syslog_schema(user_input or {}), errors=errors
        )

    async def async_step_netflow(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        if self._task is not None:
            return self._wait("netflow")
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                sources = _sources(user_input["source"])
            except asnf.ConfigError:
                errors["source"] = "invalid_source"
            if not errors:
                spec = asnf.ListenerSpec(
                    asnf.Transport.UDP, int(user_input["port"]), asnf.Payload.NETFLOW
                )
                name = stem("netflow")
                dump = await self._dump(name) if user_input["capture"] else None
                seconds = float(user_input["minutes"]) * SECONDS_PER_MINUTE

                async def body(report: Report) -> None:
                    await verify_netflow.receive(
                        report,
                        spec,
                        sources,
                        duration=seconds,
                        exports=NETFLOW_EXPORTS if dump else 0,
                        dump=dump,
                        progress=self._on_progress,
                    )

                self._start(
                    "netflow", "asnf-verify-netflow: what your device exports", body, dump, name
                )
                return self._wait("netflow")
        return self.async_show_form(
            step_id="netflow", data_schema=_netflow_schema(user_input or {}), errors=errors
        )

    # --- the result -------------------------------------------------------

    async def async_step_result(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        assert self._task is not None  # noqa: S101 - only reached after a check
        if self._task.cancelled():  # the entry was reloaded meanwhile
            return self.async_abort(reason="check_cancelled")
        return self._show(self._task.result(), "result", user_input)

    async def async_step_latest(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        """The last finished check again, also one whose dialog was gone."""
        outcome: Outcome = self.hass.data[DOMAIN]["latest"]
        return self._show(outcome, "latest", user_input)

    def _show(
        self, outcome: Outcome, step_id: str, user_input: dict[str, Any] | None
    ) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(
            step_id=step_id,
            data_schema=vol.Schema({}),
            description_placeholders={
                "summary": summary(outcome),
                "report": relative(self.hass, outcome.path),
                "capture": relative(self.hass, outcome.dump),
            },
        )

    async def async_step_access_points(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """What the access points measured, on pages of their own."""
        return self.async_show_menu(
            step_id="access_points",
            menu_options=[
                "access_points_now",
                "access_points_moment",
                "access_points_client",
                "access_points_trend",
            ],  # fmt: skip
        )

    async def async_step_access_points_now(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._page("access_points_now", overview, user_input)

    async def async_step_access_points_trend(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        return await self._page("access_points_trend", trend, user_input)

    async def _page(
        self,
        step_id: str,
        page: Callable[[HomeAssistant, Monitor], str],
        user_input: dict[str, Any] | None,
    ) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        monitor = await async_get_monitor(self.hass)
        return self.async_show_form(
            step_id=step_id,
            data_schema=vol.Schema({}),
            description_placeholders={"summary": page(self.hass, monitor)},
        )

    async def async_step_access_points_moment(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The minutes around a time; the form stays to look up another."""
        summary_ = ""
        at = dt_util.now()
        if user_input is not None:
            chosen = dt_util.parse_datetime(user_input["at"])
            if chosen is not None:
                at = dt_util.as_local(chosen)  # without a zone: the local one
                monitor = await async_get_monitor(self.hass)
                summary_ = moment(self.hass, monitor, at.timestamp())
        return self.async_show_form(
            step_id="access_points_moment",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        "at", default=at.strftime("%Y-%m-%d %H:%M:%S")
                    ): selector.DateTimeSelector()
                }
            ),
            description_placeholders={"summary": summary_},
            last_step=False,
        )

    async def async_step_access_points_client(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Where one device was; the form stays to look at another."""
        monitor = await async_get_monitor(self.hass)
        names = client_names(self.hass, monitor)
        chosen = user_input["client"] if user_input is not None else None
        options = [selector.SelectOptionDict(value=mac, label=name) for mac, name in names.items()]
        key = vol.Required("client", default=chosen) if chosen else vol.Required("client")
        return self.async_show_form(
            step_id="access_points_client",
            data_schema=vol.Schema(
                {
                    key: selector.SelectSelector(
                        selector.SelectSelectorConfig(
                            options=options, mode=selector.SelectSelectorMode.DROPDOWN
                        )
                    )
                }
            ),
            description_placeholders={
                "summary": client(self.hass, monitor, chosen) if chosen else ""
            },
            last_step=False,
        )

    # --- helpers ----------------------------------------------------------

    def _start(
        self, check: str, title: str, body: Any, dump: Path | None = None, name: str | None = None
    ) -> None:
        # The form can be sent twice, and the dialog closed while it is read.
        if self._task is not None or self._removed:
            return
        # A background task: Home Assistant cancels it early when it stops,
        # and closing the dialog cancels it too; neither leaves files behind.
        self._task = self.config_entry.async_create_background_task(
            self.hass,
            run_check(self.hass, check, title, body, name=name, dump=dump),
            f"{DOMAIN} {check}",
        )

    def _wait(self, check: str) -> ConfigFlowResult:
        if self._task is None:  # the dialog is closed: nobody sees this
            return self.async_abort(reason="check_cancelled")
        if self._task.done():
            return self.async_show_progress_done(next_step_id="result")
        progress = self._progress
        return self.async_show_progress(
            step_id=check,
            progress_action=check,
            progress_task=self._task,
            description_placeholders={
                "count": str(progress.count if progress else 0),
                "elapsed": f"{progress.elapsed:.0f}" if progress else "0",
            },
        )

    @callback
    def _on_progress(self, progress: Progress) -> None:
        self._progress = progress
        # The bar needs Home Assistant 2025.5 and the live count 2025.11;
        # older versions show the progress text without them.
        update = getattr(self, "async_update_progress", None)
        if update is not None and progress.fraction is not None:
            update(progress.fraction)
        notify = getattr(self, "async_notify_flow_changed", None)
        if notify is not None and progress.elapsed - self._last_refresh >= REFRESH_EVERY:
            self._last_refresh = progress.elapsed
            notify()

    async def _dump(self, name: str) -> Path:
        return await self.hass.async_add_executor_job(prepare, self.hass, name)
