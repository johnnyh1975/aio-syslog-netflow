"""The access point measurements in Home Assistant: one store for all
NetFlow entries, kept over a restart, checked every minute for what is
wrong now (repair issues), and shown with its recommendations in the
options of the diagnose entry."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any

from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .access_points import (
    ENOUGH,
    AccessPoint,
    Finding,
    Monitor,
    acute,
    band,
    channel,
    recommendations,
)
from .checks import displayable
from .const import DOMAIN
from .texts import TEXTS

_LOGGER = logging.getLogger(__name__)

STORE_KEY = f"{DOMAIN}.access_points"
STORE_VERSION = 1
#: The file holds a day of measurements (a few MB for five access points):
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


async def _load(hass: HomeAssistant) -> Monitor:
    monitor = Monitor()
    store: Store[dict[str, Any]] = Store(hass, STORE_VERSION, STORE_KEY, private=True)
    try:
        if stored := await store.async_load():
            monitor.restore(stored)
    except (KeyError, IndexError, TypeError, ValueError) as err:
        _LOGGER.warning("The stored access point measurements could not be read: %s", err)
        monitor = Monitor()
    started = dt_util.utcnow().timestamp()
    reported: set[str] = set()

    async def save(_: Any = None) -> None:
        if monitor.access_points:
            await store.async_save(monitor.as_stored())

    @callback
    def check(_: Any = None) -> None:
        now = dt_util.utcnow().timestamp()
        monitor.forget(now)
        if now >= started + SETTLE:
            report(hass, acute(monitor, now), reported)

    timers = [
        async_track_time_interval(hass, save, SAVE_EVERY, cancel_on_shutdown=True),
        async_track_time_interval(hass, check, CHECK_EVERY, cancel_on_shutdown=True),
    ]

    async def stop(_: Event) -> None:
        for cancel in timers:
            cancel()
        await save()

    hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, stop)
    return monitor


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
            translation_placeholders=_shown(finding.values),
            learn_more_url="https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/access-points.md",
        )
    for issue in reported - now:
        ir.async_delete_issue(hass, DOMAIN, issue)
    reported.clear()
    reported.update(now)


def _shown(values: dict[str, Any]) -> dict[str, str]:
    """The figures as text: a time in the local zone."""
    return {k: _clock(v) if k == "at" else str(v) for k, v in values.items()}


def _clock(at: float) -> str:
    return f"{dt_util.as_local(dt_util.utc_from_timestamp(at)):%d.%m. %H:%M}"


def overview(hass: HomeAssistant, monitor: Monitor) -> str:
    """The page as Markdown, in German or English."""
    texts = TEXTS["de" if hass.config.language.startswith("de") else "en"]
    now = dt_util.utcnow().timestamp()
    findings = acute(monitor, now) + recommendations(monitor, now)
    points = sorted(monitor.access_points.values(), key=lambda p: p.title)
    lines = [f"### {texts['recommendations']}", ""]
    lines += [f"- {texts[f.key].format(**_shown(f.values))}" for f in findings]
    if not findings:
        lines.append(f"- {texts['nothing']}")
    shortest = min((len(p.minutes) for p in points), default=0)
    if shortest < ENOUGH:
        lines += ["", texts["early"].format(hours=f"{shortest / 60:.1f}", enough=ENOUGH // 60)]
    lines += ["", f"### {texts['measured']}"]
    for point in points:
        lines += ["", *_point(point, texts)]
    return displayable("\n".join(lines))


def _point(point: AccessPoint, texts: dict[str, str]) -> list[str]:
    """One access point: now, and its highest minute with the time."""
    if not point.minutes:
        return []
    last = point.minutes[-1]
    lines = [f"**{point.title}** ({_clock(last['at'])})", ""]
    cores = [
        (busy or 0, core, m["at"]) for m in point.minutes for core, (busy, _) in m["cpu"].items()
    ]
    if cores and last["cpu"]:
        busy, core, at = max(cores)
        lines.append(
            "- "
            + texts["processor"].format(
                now=max(b or 0 for b, _ in last["cpu"].values()),
                highest=busy,
                core=core,
                at=_clock(at),
                memory="?" if last["memory"] is None else last["memory"],
            )
        )
    for phy, radio in sorted(last["radio"].items(), key=lambda item: item[1]["mhz"]):
        highest = max(
            (m["radio"][phy] | {"at": m["at"]} for m in point.minutes if phy in m["radio"]),
            key=lambda r: r["busy"],
        )
        wlans = ", ".join(
            texts["wlan"].format(
                ssid=wlan["ssid"], vlan=wlan["vlan"], clients=last["wlan"].get(name, 0)
            )
            for name, wlan in sorted(point.wlans.items())
            if wlan["phy"] == phy
        )
        lines.append(
            "- "
            + texts["radio"].format(
                band=band(radio["mhz"]),
                channel=channel(radio["mhz"]),
                busy=round(radio["busy"]),
                own=round(radio["own"]),
                highest=round(highest["busy"]),
                highest_own=round(highest["own"]),
                at=_clock(highest["at"]),
                wlans=wlans,
            )
        )
    for port in ("lan", "wan"):
        seen = [(max(m["port"][port]), m["at"]) for m in point.minutes if port in m["port"]]
        if seen and max(seen)[0]:
            lines.append(
                "- "
                + texts["port"].format(
                    port=port.upper(), highest=round(max(seen)[0] / 1000), at=_clock(max(seen)[1])
                )
            )
    return lines
