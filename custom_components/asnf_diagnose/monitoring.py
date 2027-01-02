"""The access point measurements in Home Assistant: one store for all
NetFlow entries, kept over a restart, checked every minute for what is
wrong now (repair issues), and shown with its recommendations in the
options of the diagnose entry."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import timedelta
from inspect import signature
from typing import Any, Final

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .access_points import (
    ENOUGH,
    LEVELS,
    AccessPoint,
    Finding,
    Monitor,
    Use,
    acute,
    band,
    changes,
    channel,
    clean,
    highest,
    recommendations,
    short,
)
from .checks import displayable
from .const import DOMAIN
from .texts import TEXTS

_LOGGER = logging.getLogger(__name__)

STORE_KEY = f"{DOMAIN}.access_points"
STORE_VERSION = 1
#: The file holds a day of measurements (some 20 MB for five access points):
#: written when Home Assistant stops, and rarely in between.
SAVE_EVERY = timedelta(hours=6)
CHECK_EVERY = timedelta(minutes=1)
#: Time for the access points to be heard after a start.
SETTLE = 300.0


async def async_get_monitor(hass: HomeAssistant) -> Monitor:
    """The one monitor, read from its file at the first call."""
    data = hass.data.setdefault(DOMAIN, {})
    if "monitor" not in data:
        data["monitor"] = asyncio.ensure_future(_load(hass))
    monitor: Monitor = await asyncio.shield(data["monitor"])
    return monitor


def _store(hass: HomeAssistant) -> Store[dict[str, Any]]:
    # Home Assistant turns the data into JSON in the event loop unless it
    # is told not to; versions without the option never do.
    options: dict[str, Any] = {}
    if "serialize_in_event_loop" in signature(Store.__init__).parameters:
        options["serialize_in_event_loop"] = False
    return Store(hass, STORE_VERSION, STORE_KEY, private=True, **options)


async def _load(hass: HomeAssistant) -> Monitor:
    """Nothing here stops an entry: it starts empty instead."""
    monitor = Monitor()
    try:
        if stored := await _store(hass).async_load():
            await hass.async_add_executor_job(monitor.restore, stored)
    except Exception:  # damaged, or of a newer version
        _LOGGER.warning(
            "The stored access point measurements cannot be used; starting without", exc_info=True
        )
        return Monitor()
    return monitor


async def async_save(hass: HomeAssistant) -> None:
    """Write the measurements, or delete the file without any. No error
    reaches the caller, who has more to stop."""
    monitor = await async_get_monitor(hass)
    try:
        if monitor.access_points:
            # Put together from a copy, outside the event loop: the file of
            # five access points has some 20 MB.
            stored = await hass.async_add_executor_job(monitor.copy().as_stored)
            await _store(hass).async_save(stored)
        else:
            await _store(hass).async_remove()
    except Exception:  # a full disk, say
        _LOGGER.warning("The access point measurements cannot be kept", exc_info=True)


@callback
def async_watch(hass: HomeAssistant, monitor: Monitor, entry_id: str) -> None:
    """Save and check regularly while at least one NetFlow entry runs."""
    data = hass.data[DOMAIN]
    watchers: set[str] = data.setdefault("watchers", set())
    watchers.add(entry_id)
    if "stop_watching" in data:
        return
    started = dt_util.utcnow().timestamp()
    reported: set[str] = set()

    async def save(_: Any = None) -> None:
        await async_save(hass)

    @callback
    def check(_: Any = None) -> None:
        now = dt_util.utcnow().timestamp()
        # Before that an access point may be old only because nobody
        # listened.
        if now >= started + SETTLE:
            monitor.forget(now)
            report(hass, acute(monitor, now), reported)

    ends = [
        async_track_time_interval(hass, save, SAVE_EVERY, cancel_on_shutdown=True),
        async_track_time_interval(hass, check, CHECK_EVERY, cancel_on_shutdown=True),
        # Home Assistant does not unload entries when it stops.
        hass.bus.async_listen(EVENT_HOMEASSISTANT_STOP, save),
    ]

    @callback
    def stop() -> None:
        for end in ends:
            end()
        report(hass, [], reported)

    data["stop_watching"] = stop


async def async_unwatch(hass: HomeAssistant, entry_id: str) -> None:
    """The entry stops. With the last one the checks end, or they would
    report every access point as silent."""
    data = hass.data.get(DOMAIN, {})
    watchers: set[str] = data.get("watchers", set())
    watchers.discard(entry_id)
    if watchers or "stop_watching" not in data:
        return
    data.pop("stop_watching")()
    await async_save(hass)


async def async_forget(hass: HomeAssistant) -> None:
    """The last NetFlow entry is removed: so are the measurements."""
    hass.data.get(DOMAIN, {}).pop("monitor", None)
    await _store(hass).async_remove()


@callback
def report(hass: HomeAssistant, findings: list[Finding], reported: set[str]) -> None:
    """A repair issue for each finding; those of earlier calls that no
    longer hold go away."""
    now = set()
    for finding in findings:
        issue = f"access_point_{finding.key}_{finding.subject}"
        now.add(issue)
        ir.async_create_issue(
            hass,
            DOMAIN,
            issue,
            is_fixable=False,
            is_persistent=False,
            severity=ir.IssueSeverity.WARNING,
            translation_key=f"access_point_{finding.key}",
            translation_placeholders=_shown({}, finding.values),
            learn_more_url="https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/access-points.md",
        )
    for issue in reported - now:
        ir.async_delete_issue(hass, DOMAIN, issue)
    reported.clear()
    reported.update(now)


type Texts = dict[str, str]


type Names = dict[str, str]


@dataclass(frozen=True, slots=True)
class View:
    """What a page is made from: a copy of the measurements, and what only
    the event loop may ask Home Assistant for."""

    monitor: Monitor
    texts: Texts
    #: MAC -> the name Home Assistant knows the device by.
    names: Names


@callback
def view(hass: HomeAssistant, monitor: Monitor) -> View:
    language = "de" if hass.config.language.startswith("de") else "en"
    return View(monitor.copy(), TEXTS[language], _names(hass, monitor))


async def async_page(hass: HomeAssistant, page: Callable[..., str], *args: Any) -> str:
    """A page, made outside the event loop: a day of five access points
    takes some tenths of a second."""
    seen = view(hass, await async_get_monitor(hass))
    return await hass.async_add_executor_job(page, seen, *args)


def _shown(names: Names, values: dict[str, Any]) -> dict[str, str]:
    """The figures as text: a time in the local zone, a client by the name
    Home Assistant knows it by."""
    shown = {}
    for key, value in values.items():
        if key == "at":
            shown[key] = _clock(value)
        elif key == "client":
            shown[key] = names.get(value, value)
        elif key == "users":
            shown[key] = ", ".join(f"{names.get(mac, mac)} ({mb} MB)" for mac, mb in value)
        else:
            shown[key] = str(value)
    return shown


def _names(hass: HomeAssistant, monitor: Monitor) -> Names:
    """The names of the clients of the last day, without those that have
    none."""
    # Another integration may know the name, or have only the MAC for one.
    tracked: dict[str, list[Any]] = {}
    for state in hass.states.async_all("device_tracker"):
        known = state.attributes.get("mac") or state.attributes.get("mac_address")
        if isinstance(known, str):
            tracked.setdefault(dr.format_mac(known), []).extend(
                (state.attributes.get("host_name"), state.attributes.get("friendly_name"))
            )
    registry = dr.async_get(hass)
    macs = {mac for uses in monitor.hours.values() for mac, _, _ in uses}
    # The minutes reach back a little further than the hours.
    macs |= {u[0] for p in monitor.access_points.values() for m in p.minutes for u in m["use"]}
    names = {}
    for mac in macs:
        device = registry.async_get_device(connections={(dr.CONNECTION_NETWORK_MAC, mac)})
        found = [device.name_by_user, device.name] if device is not None else []
        for name in (*found, *tracked.get(mac, ())):
            if isinstance(name, str) and name.strip() and mac not in dr.format_mac(name.strip()):
                names[mac] = f"{clean(name.strip())} ({short(mac)})"
                break
    return names


def _clock(at: float, form: str = "%d.%m. %H:%M") -> str:
    return dt_util.as_local(dt_util.utc_from_timestamp(at)).strftime(form)


def _sorted(monitor: Monitor) -> list[AccessPoint]:
    return sorted(monitor.access_points.values(), key=lambda p: p.title)


def _table(head: list[str], rows: list[list[str]]) -> list[str]:
    lines = [head, ["---"] * len(head), *rows]
    return ["", *("| " + " | ".join(line) + " |" for line in lines), ""]


def overview(seen: View) -> str:
    """Recommendations and the figures of now, as Markdown."""
    monitor, texts = seen.monitor, seen.texts
    now = dt_util.utcnow().timestamp()
    findings = acute(monitor, now) + recommendations(monitor, now)
    lines = [f"### {texts['recommendations']}", ""]
    for finding in findings:
        shown = _shown(seen.names, finding.values)
        line = f"- {texts[finding.key].format(**shown)}"
        if shown.get("users"):
            line += " " + texts["users"].format(users=shown["users"])
        lines.append(line)
    if not findings:
        lines.append(f"- {texts['nothing']}")
    points = _sorted(monitor)
    shortest = min((len(p.minutes) for p in points if p.last > now - 86400), default=0)
    if shortest < ENOUGH:
        lines += ["", texts["early"].format(hours=f"{shortest / 60:.1f}", enough=ENOUGH // 60)]
    lines += ["", f"### {texts['measured']}"]
    for point in points:
        lines += ["", *_point(point, texts)]
    return displayable("\n".join(lines))


def _point(point: AccessPoint, texts: Texts) -> list[str]:
    """One access point: now, and its highest minute with the time."""
    if not point.minutes:
        return []
    last = point.minutes[-1]
    # The minute that is still coming in may lack parts.
    if len(point.minutes) > 1 and len(last["radio"]) < len(point.minutes[-2]["radio"]):
        last = point.minutes[-2]
    firmware = f", {point.firmware}" if point.firmware else ""
    lines = [f"**{point.title}** ({_clock(last['at'])}{firmware})", ""]
    cores = [
        (busy, core, m["at"])
        for m in point.minutes
        for core, (busy, _) in m["cpu"].items()
        if busy is not None
    ]
    if cores and last["cpu"]:
        busy, core, at = max(cores)
        line = texts["processor"].format(
            now=_or_unknown(highest(b for b, _ in last["cpu"].values())),
            highest=busy,
            core=core,
            at=_clock(at),
            memory=_or_unknown(last["memory"]),
        )
        if last["top"]:
            line += " " + texts["top"].format(
                busiest=last["top"][1], busy=last["top"][0], largest=last["top"][3],
                megabytes=last["top"][2],
            )  # fmt: skip
        lines.append(f"- {line}")
    for phy, radio in sorted(last["radio"].items(), key=lambda item: item[1]["mhz"]):
        most = max(
            (m["radio"][phy] | {"at": m["at"]} for m in point.minutes if phy in m["radio"]),
            key=lambda r: r["busy"],
        )
        wlans = ", ".join(
            texts["wlan"].format(
                ssid=wlan["ssid"],
                vlan=_or_unknown(wlan["vlan"]),
                clients=_or_unknown(last["wlan"].get(name)),
            )
            for name, wlan in sorted(point.wlans.items())
            if wlan["phy"] == phy
        )
        line = texts["radio"].format(
            band=band(radio["mhz"]),
            channel=channel(radio["mhz"]),
            busy=round(radio["busy"]),
            own=_or_unknown(radio["own"]),
            highest=round(most["busy"]),
            highest_own=_or_unknown(most["own"]),
            at=_clock(most["at"]),
            wlans=wlans,
        )
        if radio.get("temperature") is not None:
            line += f"; {radio['temperature']} °C"
        lines.append(f"- {line}")
    for port in ("lan", "wan"):
        seen = [
            (rate, m["at"])
            for m in point.minutes
            if port in m["port"] and (rate := highest(m["port"][port])) is not None
        ]
        if seen and max(seen)[0]:
            line = texts["port"].format(
                port=port.upper(), highest=round(max(seen)[0] / 1000), at=_clock(max(seen)[1])
            )
            if port in last["link"] and last["link"][port][0]:
                line += "; " + texts["speed"].format(speed=last["link"][port][0])
            lines.append(f"- {line}")
    if answers := [
        f"{texts[target]} {last['answer'][target][2]:.1f} ms"
        for target in ("gateway", "internet")
        if target in last["answer"] and last["answer"][target][2] is not None
    ]:
        lines.append(f"- {texts['answers']}: {', '.join(answers)}.")
    if point.seen:
        lines.append(f"- {_around(point, texts)}")
    return lines


def _around(point: AccessPoint, texts: Texts) -> str:
    """The Wi-Fis of the last scan per channel, without the own ones."""
    own = {wlan["ssid"] for wlan in point.wlans.values()}
    channels: dict[int, list[int]] = {}
    for _, mhz, signal, ssid, _ in point.seen.values():
        if ssid not in own:
            channels.setdefault(channel(mhz), []).append(signal)
    parts = [
        texts["seen"].format(channel=number, count=len(signals), signal=max(signals))
        for number, signals in sorted(channels.items())
    ]
    at = max(item[4] for item in point.seen.values())
    return texts["around"].format(at=_clock(at), parts=", ".join(parts) or "-")


#: Minutes shown on each side of the moment looked up.
AROUND: Final = 5


def moment(seen: View, at: float) -> str:
    """All access points in the minutes around a time, as Markdown."""
    texts, names = seen.texts, seen.names
    lines: list[str] = []
    for point in _sorted(seen.monitor):
        minutes = [m for m in point.minutes if abs(m["at"] - at) <= AROUND * 60 + 30]
        lines += ["", f"**{point.title}**"]
        if not minutes:
            lines += ["", texts["no_minutes"]]
            continue
        phys = _by_frequency(m["radio"] for m in minutes)
        head = [texts["time"], texts["core"], *(label for _, label in phys)]
        rows = []
        for minute in minutes:
            row = [_clock(minute["at"], "%H:%M")]
            row.append(f"{_or_unknown(highest(b for b, _ in minute['cpu'].values()))} %")
            for phy, _ in phys:
                radio = minute["radio"].get(phy)
                row.append(f"{radio['busy']:.0f} % ({_or_unknown(radio['own'])})" if radio else "-")
            row.append(_answer(minute, "gateway"))
            row.append(_answer(minute, "internet"))
            row.append(
                ", ".join(
                    f"{names.get(mac, mac)} {kilobytes / 1000:.0f} MB{_on(point, wlan, minute)}"
                    for mac, wlan, kilobytes, _ in minute["use"][:3]
                )
                or "-"
            )
            rows.append(row)
        head += [texts["gateway"], texts["internet"], texts["devices"]]
        lines += _table(head, rows)
    return displayable("\n".join([texts["moment"].format(at=_clock(at)), *lines]))


def _or_unknown(value: float | None) -> str:
    return "?" if value is None else str(round(value))


def _on(point: AccessPoint, wlan: str, minute: dict[str, Any]) -> str:
    """The band a device was on, as far as the minute has that radio."""
    radio = minute["radio"].get(point.wlans.get(wlan, {}).get("phy", ""))
    return f" ({band(radio['mhz'])})" if radio else ""


def _by_frequency(radios: Iterable[dict[str, Any]]) -> list[tuple[str, str]]:
    """The radios and what a column of theirs is called."""
    known: dict[str, int] = {}
    for one in radios:
        known |= {phy: radio["mhz"] for phy, radio in one.items()}
    return [
        (phy, f"{band(mhz)}, {channel(mhz)}")
        for phy, mhz in sorted(known.items(), key=lambda item: item[1])
    ]


def _answer(minute: dict[str, Any], target: str) -> str:
    if target not in minute["answer"]:
        return "-"
    sent, lost, mean, _ = minute["answer"][target]
    text = "?" if mean is None else f"{mean:.0f} ms"
    return f"{text}, {lost}/{sent} ✗" if lost else text


#: Days shown in the trend.
TREND_DAYS: Final = 14


def trend(seen: View) -> str:
    """Per access point a line a day, and what its changed settings did."""
    texts = seen.texts
    lines = [texts["trend"]]
    for point in _sorted(seen.monitor):
        days: dict[str, list[dict[str, Any]]] = {}
        for hour, kept in sorted(point.trend.items()):
            days.setdefault(_clock(hour * 3600, "%d.%m."), []).append(kept)
        lines += ["", f"**{point.title}**"]
        if not days:
            lines += ["", texts["no_minutes"]]
            continue
        shown = list(days.items())[-TREND_DAYS:]
        phys = _by_frequency(
            {phy: {"mhz": r[0]} for phy, r in kept["radio"].items()}
            for _, hours in shown
            for kept in hours
        )
        rows = []
        for day, hours in shown:
            row = [day]
            for phy, _ in phys:
                radios = [kept["radio"][phy] for kept in hours if phy in kept["radio"]]
                count = sum(r[1] for r in radios)
                row.append(
                    f"{sum(r[2] for r in radios) / count:.0f} / {max(r[3] for r in radios):.0f} %"
                    if count
                    else "-"
                )
            row += [
                f"{_or_unknown(highest(kept[what] for kept in hours))} %"
                for what in ("core", "memory")
            ]
            answered = sum(kept["answer"][0] for kept in hours)
            total = sum(kept["answer"][1] for kept in hours)
            row.append(f"{total / answered:.0f} ms" if answered else "-")
            row.append(_or_unknown(highest(kept["clients"] for kept in hours)))
            rows.append(row)
        head = [
            texts["day"], *(label for _, label in phys), texts["core"], texts["memory_short"],
            texts["internet"], texts["devices"],
        ]  # fmt: skip
        lines += _table(head, rows)
        names = dict(phys)
        for change in changes(point):
            old, new = change.old, change.new
            if change.what == "mhz":
                old, new = channel(int(old)), channel(int(new))
            line = texts["change"].format(
                at=_clock(change.at), radio=names.get(change.phy, change.phy),
                what=texts[f"what_{change.what}"], old=f"{old:g}", new=f"{new:g}",
            )  # fmt: skip
            if change.before is not None and change.after is not None:
                line += " " + texts["effect"].format(before=change.before, after=change.after)
            lines.append(f"- {line}")
    return displayable("\n".join(lines))


def client_names(seen: View) -> dict[str, str]:
    """MAC and name of the devices of the last day, sorted by name."""
    names = {mac: seen.names.get(mac, mac) for mac in seen.monitor.clients()}
    # The ones without a name, which show their MAC, go last.
    return dict(sorted(names.items(), key=lambda item: (item[1] == item[0], item[1].lower())))


def client(seen: View, mac: str) -> str:
    """Where a device was in the last day and how well it was received."""
    monitor, texts = seen.monitor, seen.texts
    hours = monitor.clients().get(mac, {})
    titles = {p.address: p.title for p in monitor.access_points.values()}
    places: dict[tuple[str, str], Use] = {}
    rows = []
    for hour, uses in hours.items():
        for (address, wlan), use in sorted(uses.items(), key=lambda item: -item[1].minutes):
            title = titles.get(address, address)
            whole = places.setdefault((address, wlan), Use(use.ssid, use.band))
            whole.add(use)
            rows.append(
                [
                    _clock(hour * 3600, "%d.%m. %H:%M"),
                    title,
                    use.band,
                    str(use.minutes),
                    f"{use.signal} dBm",
                    f"{use.signal_low} / {use.signal_high}",
                    f"{use.bytes / 1e6:.0f}",
                ]  # fmt: skip
            )
    lines = [f"**{seen.names.get(mac, mac)}** ({mac})"]
    if not rows:
        return displayable("\n".join([*lines, "", texts["no_minutes"]]))
    bounds = [f"≥ {level}" for level in LEVELS] + [f"< {LEVELS[-1]}"]
    summary = []
    for (address, _), use in sorted(places.items(), key=lambda item: -item[1].minutes):
        counted = sum(use.levels)
        shares = [f"{100 * n / counted:.0f} %" if counted else "-" for n in use.levels]
        title = titles.get(address, address)
        summary.append([title, use.band, str(use.minutes), f"{use.signal} dBm", *shares])
    band_, minutes, mean = texts["band"], texts["minutes"], texts["mean"]
    lines += ["", texts["levels"]]
    lines += _table([texts["place"], band_, minutes, mean, *bounds], summary)
    lines += _table(
        [texts["hour"], texts["place"], band_, minutes, mean, texts["range"], "MB"], rows
    )
    return displayable("\n".join(lines))


def shareable(monitor: Monitor) -> dict[str, Any]:
    """The measurements for the diagnostics download, which may go into an
    issue: access points, devices and Wi-Fis have a number for a name, the
    same one throughout. Minutes and hours are a line of JSON each."""
    stored = monitor.as_stored()
    names: dict[str, str] = {}

    def number(kind: str, found: Iterable[str]) -> None:
        new = [name for name in dict.fromkeys(found) if name and name not in names]
        names.update({name: f"{kind} {n}" for n, name in enumerate(new, 1)})

    points = stored["access_points"]
    # The hours also name access points that are gone, and Wi-Fis that had
    # another name then.
    uses = [use for _, uses in stored["hours"] for use in uses]
    number("access point", (point["address"] for point in points))
    number("former access point", (use[1] for use in uses))
    number("device", (use[0] for use in uses))
    # The minutes reach back a little further than the hours.
    number(
        "former device",
        (use[0] for point in points for minute in point["minutes"] for use in minute["use"]),
    )
    number("Wi-Fi", (wlan["ssid"] for point in points for wlan in point["wlans"].values()))
    number("former Wi-Fi", (use[3] for use in uses))

    def hidden(value: Any) -> Any:
        if isinstance(value, dict):
            return {names.get(key, key): hidden(item) for key, item in value.items()}
        if isinstance(value, list | tuple):
            return [hidden(item) for item in value]
        return names.get(value, value) if isinstance(value, str) else value

    def lines(items: Iterable[Any]) -> list[str]:
        return [json.dumps(hidden(item), separators=(",", ":")) for item in items]

    return {
        "access_points": [
            {
                "name": names[point["address"]],
                "firmware": point["firmware"],
                "starts": point["starts"],
                "changes": point["changes"],
                "wlans": hidden(point["wlans"]),
                # Other people's Wi-Fis: radio, MHz and signal only.
                "around": [item[:3] for item in point["seen"].values()],
                "trend": lines(point["trend"]),
                "minutes": lines(point["minutes"]),
            }
            for point in points
        ],
        "hours": lines([hour, *use] for hour, uses in stored["hours"] for use in uses),
    }
