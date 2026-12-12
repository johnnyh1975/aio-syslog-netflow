"""Config flow: adds the one diagnose entry. Its options (Configure) are a
menu of checks; each shows Home Assistant's progress display while it
runs and a result page after it."""

from __future__ import annotations

import asyncio
import ipaddress
from functools import partial
from pathlib import Path
from typing import Any

import voluptuous as vol
from aio_syslog_netflow_tools import Progress, Report, verify_netflow, verify_syslog
from aio_syslog_netflow_tools._throughput import check_throughput
from aio_syslog_netflow_tools.validate import validate
from homeassistant.config_entries import (
    ConfigEntry,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import callback
from homeassistant.helpers import selector
from homeassistant.util import dt as dt_util

import aio_syslog_netflow as asnf

from .checks import Outcome, as_dict, prepare, relative, run_check, stem, summary
from .const import DOMAIN, KIND_DIAGNOSE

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
    """Adds the diagnose entry; a second one is refused."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        await self.async_set_unique_id(KIND_DIAGNOSE)
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="user")
        return self.async_create_entry(title="Diagnose", data={"kind": KIND_DIAGNOSE})

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> DiagnoseOptionsFlow:
        return DiagnoseOptionsFlow()


def _sources(text: str) -> list[str]:
    """Addresses or networks, separated by commas or spaces."""
    sources = [part for part in text.replace(",", " ").split() if part]
    for source in sources:
        ipaddress.ip_network(source, strict=False)  # ValueError if not one
    if not sources:
        raise ValueError("no source")
    return sources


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
            vol.Required(
                "time_zone", default=defaults.get("time_zone", "")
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

    async def async_step_init(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        return self.async_show_menu(step_id="init", menu_options=list(CHECKS))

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
            except ValueError:
                errors["source"] = "invalid_source"
            zone_name = user_input["time_zone"].strip() or self.hass.config.time_zone
            zone = await dt_util.async_get_time_zone(zone_name)
            if zone is None:
                errors["time_zone"] = "invalid_time_zone"
            spec: asnf.ListenerSpec | None = None
            if not errors:
                spec, error = await self.hass.async_add_executor_job(
                    partial(self._syslog_spec, user_input)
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
            except ValueError:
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
        outcome = self._task.result()
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        self.hass.data.setdefault(DOMAIN, {}).setdefault("last", {})[outcome.check] = as_dict(
            outcome
        )
        return self.async_show_form(
            step_id="result",
            data_schema=vol.Schema({}),
            description_placeholders={
                "summary": summary(outcome),
                "report": relative(self.hass, outcome.path),
                "capture": relative(self.hass, outcome.dump),
            },
        )

    # --- helpers ----------------------------------------------------------

    def _start(
        self, check: str, title: str, body: Any, dump: Path | None = None, name: str | None = None
    ) -> None:
        self._task = self.hass.async_create_task(
            run_check(self.hass, check, title, body, name=name, dump=dump), f"{DOMAIN} {check}"
        )

    def _wait(self, check: str) -> ConfigFlowResult:
        assert self._task is not None  # noqa: S101 - _start ran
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
        if progress.fraction is not None:
            self.async_update_progress(progress.fraction)
        if progress.elapsed - self._last_refresh >= REFRESH_EVERY:
            self._last_refresh = progress.elapsed
            self.async_notify_flow_changed()

    async def _dump(self, name: str) -> Path:
        return await self.hass.async_add_executor_job(prepare, self.hass, name)

    def _syslog_spec(self, data: dict[str, Any]) -> tuple[asnf.ListenerSpec | None, str]:
        """The listener for the form's values, or an error key. In a thread:
        checking certificate files reads them."""
        transport = asnf.Transport(data["transport"])
        tls = None
        files = {key: data.get(key, "").strip() for key in ("tls_cert", "tls_key", "tls_client_ca")}
        if transport is asnf.Transport.TLS:
            if not files["tls_cert"]:
                return None, "tls_cert_missing"
            paths = {
                key: Path(self.hass.config.path(value)) for key, value in files.items() if value
            }
            if not all(path.is_file() for path in paths.values()):
                return None, "tls_file_missing"
            tls = asnf.TlsSettings(
                paths["tls_cert"], paths.get("tls_key"), paths.get("tls_client_ca")
            )
        elif any(files.values()):
            return None, "tls_without_tls"
        spec = asnf.ListenerSpec(transport, int(data["port"]), tls=tls)
        try:
            spec.validate()
        except asnf.ConfigError:
            return None, "invalid_listener"
        return spec, ""
