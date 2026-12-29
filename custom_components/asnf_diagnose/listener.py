"""The long-running entry: one subscription that keeps listening.

It follows docs/integration-guide.md: subscribe in setup, only buffer and
count in the callback, close on unload and on Home Assistant's stop. Its
health becomes a repair issue; its counters go into the diagnostics
download; for lines of a device the library has a parser for it can fire
that parser's preset events on the bus.
"""

from __future__ import annotations

import collections
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryError, ConfigEntryNotReady
from homeassistant.helpers import issue_registry as ir
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.util import dt as dt_util

import aio_syslog_netflow as asnf

from . import templates
from .access_points import is_measurement
from .const import DOMAIN, EVENT, HEALTH_EVERY, PARSERS
from .memory import sample
from .monitoring import async_get_monitor, async_unwatch, async_watch
from .ports import OTHER_SETTINGS, find_holder, port_texts, report_free, report_held

_LOGGER = logging.getLogger(__name__)

#: Recent messages kept for the diagnostics download (anonymised there).
KEEP_RECENT = 20
#: The most characters of a line's text that an event carries.
MAX_EVENT_MESSAGE = 500

#: How often the connection counters are looked at.
CONNECTIONS_EVERY = timedelta(seconds=5)
#: Entries kept in the connection log (oldest dropped first).
KEEP_CONNECTIONS = 200
#: The library's counters for a connection that ends, and what the log
#: calls it: closed by the sender, or broken off (reset, keepalive).
CONNECTION_ENDS = {"connections_ended": "ended", "connections_broken": "broken"}

#: Entries kept in the drop log (oldest dropped first).
KEEP_DROPS = 200
#: The looks whose lateness a drop entry reports: the library reads the
#: kernel's count every 30 seconds, so a drop happened within the last
#: six looks of five seconds.
LATENESS_LOOKS = 6

#: One memory sample an hour, kept for two weeks.
MEMORY_EVERY = timedelta(hours=1)
KEEP_MEMORY = 14 * 24


@dataclass
class Listener:
    """What a listening entry holds while it is loaded."""

    handle: asnf.SubscriptionHandle
    payload: str
    received: int = 0
    events: int = 0
    recent: collections.deque[asnf.SyslogMessage] = field(
        default_factory=lambda: collections.deque(maxlen=KEEP_RECENT)
    )
    health: asnf.Health | None = None
    #: NetFlow only: flows per protocol name and per service port (the
    #: lower of the two ports, ``dynamic`` from 49152 on), never addresses.
    protocols: collections.Counter[str] = field(default_factory=collections.Counter)
    ports: collections.Counter[int | str] = field(default_factory=collections.Counter)
    #: When the entry started listening; its counters count from here.
    started: datetime = field(default_factory=dt_util.utcnow)
    #: Hourly memory samples (memory.sample), oldest first.
    memory_history: collections.deque[dict[str, Any]] = field(
        default_factory=lambda: collections.deque(maxlen=KEEP_MEMORY)
    )
    #: Events of the device: the detector, pruned and asked for held-back
    #: changes with every health check.
    detector: asnf.EventDetector | None = None
    #: When connections ended and opened again (see watch_connections).
    connection_log: collections.deque[dict[str, Any]] = field(
        default_factory=lambda: collections.deque(maxlen=KEEP_CONNECTIONS)
    )
    #: The connection counters at the last look.
    connection_counts: dict[str, int] = field(default_factory=dict)
    #: When the last connection ended, until one opens again.
    away_since: datetime | None = None
    #: When the kernel dropped datagrams (see watch_drops).
    drop_log: collections.deque[dict[str, Any]] = field(
        default_factory=lambda: collections.deque(maxlen=KEEP_DROPS)
    )
    #: The kernel drops at the last look; None before the first.
    drops_seen: int | None = None
    #: How late the last looks ran, in seconds, and when the last one ran
    #: (monotonic clock).
    lateness: collections.deque[float] = field(
        default_factory=lambda: collections.deque(maxlen=LATENESS_LOOKS)
    )
    last_look: float | None = None


def watch_connections(listener: Listener, now: datetime) -> None:
    """Log connections that ended or opened since the last look.

    An end is ``ended`` (closed by the sender) or ``broken``; each entry
    carries ``open``, the connections open at the look. An ``opened``
    after a look that found none open carries ``away_seconds``, how long
    no connection was there. Times are as exact as CONNECTIONS_EVERY: a
    sender that reconnects within one look shows both at the same time.
    """
    stats = listener.handle.stats()["listener"]
    at = now.isoformat(timespec="seconds")
    open_now = stats.get("connections_open", 0)
    for name, what in CONNECTION_ENDS.items():
        grew = stats.get(name, 0) - listener.connection_counts.get(name, 0)
        if grew > 0:
            listener.connection_log.append(
                {"at": at, "what": what, "count": grew, "open": open_now}
            )
            # Away only when no connection is left: a sender that opens
            # its new connection before it closes the old one (a Sophos
            # Firewall every 45 minutes) is never away.
            if open_now == 0 and listener.away_since is None:
                listener.away_since = now
    if stats.get("connections_accepted", 0) > listener.connection_counts.get(
        "connections_accepted", 0
    ):
        opened: dict[str, Any] = {"at": at, "what": "opened", "open": open_now}
        if listener.away_since is not None:
            opened["away_seconds"] = round((now - listener.away_since).total_seconds())
        listener.connection_log.append(opened)
        listener.away_since = None
    for name in ("connections_accepted", *CONNECTION_ENDS):
        listener.connection_counts[name] = stats.get(name, 0)


def watch_drops(listener: Listener, now: datetime, late: float) -> None:
    """Log when the kernel dropped datagrams, with how late the event loop ran.

    ``late`` is how much later than CONNECTIONS_EVERY this look came: a
    loop that was blocked for seconds shows here. An entry carries the
    drops since the last one (``count``) and ``loop_late_ms``, the worst
    lateness of the last LATENESS_LOOKS looks. Drops with the loop on
    time point to a burst from the sender; drops with a late loop to Home
    Assistant being busy elsewhere. Times are as exact as the library's
    reading of the kernel's count, every 30 seconds.
    """
    listener.lateness.append(max(late, 0.0))
    drops = listener.handle.stats()["listener"].get("kernel_drops")
    if drops is None:  # TCP, TLS, or a system that does not count them
        return
    if listener.drops_seen is not None and drops > listener.drops_seen:
        listener.drop_log.append(
            {
                "at": now.isoformat(timespec="seconds"),
                "count": drops - listener.drops_seen,
                "loop_late_ms": round(max(listener.lateness) * 1000),
            }
        )
    listener.drops_seen = drops


def spec_for(hass: HomeAssistant, data: dict[str, Any]) -> asnf.ListenerSpec:
    """The listener the entry's data describes. Reads no file: TlsSettings
    loads certificates when the listener starts."""
    if data["payload"] == "netflow":
        return asnf.ListenerSpec(asnf.Transport.UDP, data["port"], asnf.Payload.NETFLOW)
    tls = None
    if data["transport"] == "tls":
        tls = asnf.TlsSettings(
            Path(hass.config.path(data["tls_cert"])),
            Path(hass.config.path(data["tls_key"])) if data.get("tls_key") else None,
            Path(hass.config.path(data["tls_client_ca"])) if data.get("tls_client_ca") else None,
        )
    return asnf.ListenerSpec(asnf.Transport(data["transport"]), data["port"], tls=tls)


async def async_setup_listener(hass: HomeAssistant, entry: ConfigEntry) -> Listener:
    data = dict(entry.data)
    listener: Listener | None = None
    detector: asnf.EventDetector | None = None
    # None for a NetFlow entry and for a device the library has no parser for.
    parser = PARSERS.get(data.get("device", ""))
    if parser is not None and data.get("events"):
        detector = asnf.EventDetector(parser.rules)

    monitor = await async_get_monitor(hass) if data["payload"] == "netflow" else None

    # Both run in the event loop: count, buffer, never block.
    def on_flows(batch: asnf.FlowBatch) -> None:
        if listener is None or monitor is None:
            return
        listener.received += len(batch.flows)
        count_kinds(listener, batch.flows)
        for flow in batch.flows:
            if is_measurement(flow):
                monitor.feed(flow)

    def on_batch(batch: asnf.Batch) -> None:
        if listener is None:
            return
        listener.received += len(batch.messages)
        listener.recent.extend(batch.messages)
        if detector is None:
            return
        fire(listener, detector.feed(batch))

    @callback
    def fire(listener: Listener, found: list[asnf.Event]) -> None:
        for event in found:
            listener.events += 1
            hass.bus.async_fire(
                EVENT,
                {
                    "entry_id": entry.entry_id,
                    "rule": event.rule,
                    "key": event.key,
                    "count": event.count,
                    "state": event.state,
                    "previous": event.previous,
                    "ambiguous": event.ambiguous,
                    "host": event.sample.hostname,
                    # Events reach the logbook, the recorder and
                    # notifications: a bounded sample of the text.
                    "message": event.sample.msg[:MAX_EVENT_MESSAGE],
                },
            )

    syslog = data["payload"] == "syslog"
    zone = None
    if syslog:
        zone = await dt_util.async_get_time_zone(data.get("time_zone") or hass.config.time_zone)
    subscription = asnf.Subscription(
        f"{DOMAIN}.{entry.entry_id}",
        data["sources"],
        on_batch if syslog else None,
        on_flows=None if syslog else on_flows,
        timezone=zone,
        parser=parser,
        netflow=None if syslog else asnf.NetFlowFilter([5, 9, 10]),
        silent_after=float(data["silent_minutes"]) * 60 if data.get("silent_minutes") else None,
        # The text is shown to people (events, diagnostics): no terminal
        # escapes or bidirectional controls from the device.
        strip_control=syslog,
    )
    # Before the port is taken: nothing may wait between that and the
    # entry being set up, or a cancelled setup leaves the port taken.
    kept = None if syslog else await templates.async_load(hass, entry.entry_id)
    try:
        spec = spec_for(hass, data)
        handle = await asnf.get_hub().subscribe(spec, subscription)
    except asnf.PortInUseError as err:
        key, texts = await find_holder(hass, spec)
        report_held(hass, entry, key, texts)
        raise ConfigEntryNotReady(
            translation_domain=DOMAIN, translation_key=key, translation_placeholders=texts
        ) from err
    except asnf.ListenerConflictError as err:
        # Another entry, or a check that runs for some minutes. It may end
        # by itself, or be changed to the same settings.
        texts = port_texts(spec)
        report_held(hass, entry, OTHER_SETTINGS, texts)
        raise ConfigEntryNotReady(
            translation_domain=DOMAIN,
            translation_key=OTHER_SETTINGS,
            translation_placeholders=texts,
        ) from err
    except (asnf.ConfigError, asnf.BindError) as err:
        # Something else than a taken port stops the entry now.
        report_free(hass, entry)
        if isinstance(err, asnf.TlsError):
            # A certificate written after Home Assistant started (an add-on
            # for /ssl, a renewal in progress): try again later.
            raise ConfigEntryNotReady(str(err)) from err
        # Wrong settings, or a port below 1024 without the right: a retry
        # does not change that.
        raise ConfigEntryError(str(err)) from err
    report_free(hass, entry)
    listener = Listener(handle, data["payload"], detector=detector)
    if not syslog:
        templates.use(kept, handle)
        assert monitor is not None  # noqa: S101 - a NetFlow entry has it
        async_watch(hass, monitor, entry.entry_id)

        async def keep_templates(_: Any = None) -> None:
            await templates.async_save(hass, entry.entry_id, handle)

        entry.async_on_unload(async_track_time_interval(hass, keep_templates, templates.SAVE_EVERY))
    # Counters of a port another entry already listens on start above 0.
    stats = handle.stats()["listener"]
    listener.connection_counts = {
        name: stats.get(name, 0) for name in ("connections_accepted", *CONNECTION_ENDS)
    }

    async def on_stop(_: Event) -> None:
        # Home Assistant does not unload entries when it stops.
        if not syslog:
            await templates.async_save(hass, entry.entry_id, handle)
        await handle.close()

    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop))

    @callback
    def check_health(_: Any = None) -> None:
        assert listener is not None  # noqa: S101 - set above
        listener.health = handle.health()
        report_health(hass, entry, listener.health)
        if detector is not None:
            # Changes of state the rate limit held back, and groups with
            # nothing left to count (as the integration guide says).
            fire(listener, detector.due())
            detector.prune()

    entry.async_on_unload(
        async_track_time_interval(hass, check_health, timedelta(seconds=HEALTH_EVERY))
    )

    @callback
    def look_at_connections(now: datetime) -> None:
        assert listener is not None  # noqa: S101 - set above
        watch_connections(listener, now)
        at = time.monotonic()
        late = 0.0
        if listener.last_look is not None:
            late = at - listener.last_look - CONNECTIONS_EVERY.total_seconds()
        listener.last_look = at
        watch_drops(listener, now, late)

    entry.async_on_unload(async_track_time_interval(hass, look_at_connections, CONNECTIONS_EVERY))

    async def take_sample(_: Any = None) -> None:
        assert listener is not None  # noqa: S101 - set above
        at = dt_util.utcnow().isoformat(timespec="seconds")
        point = await hass.async_add_executor_job(sample, listener.received, at)
        listener.memory_history.append(point)

    entry.async_on_unload(async_track_time_interval(hass, take_sample, MEMORY_EVERY))
    # The first point at the start, so the curve has its baseline.
    entry.async_create_background_task(hass, take_sample(), f"{DOMAIN} memory sample")
    return listener


#: IANA protocol numbers seen in practice; others are shown as numbers.
PROTOCOL_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}
#: Ports from here on are dynamic (RFC 6335) and counted together.
DYNAMIC_PORTS = 49152


def count_kinds(listener: Listener, flows: Sequence[asnf.FlowRecord]) -> None:
    """Count what kind of traffic the flows are, in the callback: no
    address is kept, and both counters stay small (at most 256 protocols,
    49,153 port keys)."""
    for flow in flows:
        protocol = flow.protocol
        if protocol is None:
            continue
        listener.protocols[PROTOCOL_NAMES.get(protocol, str(protocol))] += 1
        if flow.src_port is None or flow.dst_port is None or protocol not in (6, 17):
            continue
        port = min(flow.src_port, flow.dst_port)
        listener.ports["dynamic" if port >= DYNAMIC_PORTS else port] += 1


def issue_id(entry: ConfigEntry) -> str:
    return f"health_{entry.entry_id}"


@callback
def report_health(hass: HomeAssistant, entry: ConfigEntry, health: asnf.Health) -> None:
    """A repair issue while the subscription is not ok; gone once it is."""
    if health.status is asnf.HealthStatus.OK:
        ir.async_delete_issue(hass, DOMAIN, issue_id(entry))
        return
    problems = ", ".join(f"{problem.value} ({count})" for problem, count in health.problems.items())
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id(entry),
        is_fixable=False,
        is_persistent=False,
        severity=(
            ir.IssueSeverity.ERROR
            if health.status is asnf.HealthStatus.FAILING
            else ir.IssueSeverity.WARNING
        ),
        translation_key=f"health_{health.status.value}",
        translation_placeholders={"title": entry.title, "problems": problems},
        learn_more_url="https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/diagnose-integration.md#health",
    )


async def async_unload_listener(
    hass: HomeAssistant, entry: ConfigEntry, listener: Listener
) -> None:
    if listener.payload == "netflow":
        await templates.async_save(hass, entry.entry_id, listener.handle)
    await listener.handle.close()
    if listener.payload == "netflow":
        await async_unwatch(hass, entry.entry_id)
    ir.async_delete_issue(hass, DOMAIN, issue_id(entry))
