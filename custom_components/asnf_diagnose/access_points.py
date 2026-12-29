"""Performance of OpenWrt access points, from what their ap-monitor sends.

contrib/openwrt/ap-monitor-install.sh sets up a measurement on an access
point that arrives as IPFIX records with elements of its own on the port
of a NetFlow entry. This module reads those records, keeps a day of them
for all access points together and four weeks by the hour, and derives
recommendations, each with the figures it rests on. It changes nothing on
an access point.

Counters are compared between two arrivals, so a lost datagram only
makes one step longer. The time is Home Assistant's, the same for all
access points. The records are not authenticated (they are UDP): every
table is bounded, and names are cleaned before they are shown.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable, Mapping
from copy import copy, deepcopy
from dataclasses import dataclass, field, replace
from typing import Any, Final

import aio_syslog_netflow as asnf

#: The observation domain and enterprise number ap-monitor-send uses.
DOMAIN_ID: Final = 16720
#: The one of a scan for the Wi-Fis around, started by hand.
SCAN_DOMAIN_ID: Final = DOMAIN_ID + 1
ENTERPRISE: Final = 32473

#: Per kind of record its fields: element, name, type. The type is the
#: size of a number in bytes, ``text``, ``mac``, or a divisor as a float.
#: The same table as KINDS in ap-monitor-send.
FIELDS: Final[dict[str, tuple[tuple[int, str, int | float | str], ...]]] = {
    "sys": (
        (10, "uptime", 4),
        (11, "load", 100.0),
        (12, "available", 4),
        (13, "total", 4),
        (14, "tmp_free", 4),
        (15, "flowd", 1),
        (16, "flowd_peak", 1),
        (17, "name", "text"),
    ),
    "cpu": ((20, "core", 2), (21, "busy", 2), (22, "peak", 2), (23, "network", 2)),
    "port": (
        (30, "port", "text"),
        (31, "rx", 4),
        (32, "rx_peak", 4),
        (33, "tx", 4),
        (34, "tx_peak", 4),
    ),
    "radio": (
        (40, "phy", "text"),
        (41, "mhz", 2),
        (42, "noise", 1),
        (43, "active", 8),
        (44, "busy", 8),
        (45, "rx", 8),
        (46, "tx", 8),
        (47, "width", 2),
        (48, "center", 2),
        (49, "power", 10.0),
        (72, "temperature", 2),
    ),
    "wlan": (
        (50, "wlan", "text"),
        (51, "phy", "text"),
        (52, "vlan", 2),
        (53, "clients", 2),
        (55, "fast", 1),
        (54, "ssid", "text"),
    ),
    "client": (
        (60, "wlan", "text"),
        (61, "mac", "mac"),
        (62, "signal", 1),
        (63, "rx", 8),
        (64, "tx", 8),
        (65, "packets", 4),
        (66, "retries", 4),
        (67, "failed", 4),
        (68, "airtime", 8),
        (69, "tx_rate", 10.0),
        (70, "rx_rate", 10.0),
        (71, "connected", 4),
        (73, "rx_packets", 4),
        (74, "rx_dropped", 4),
        (75, "inactive", 4),
        (76, "streams", 1),
        (77, "abilities", 1),
    ),
    "link": (
        (80, "port", "text"),
        (81, "speed", 4),
        (82, "up", 1),
        (83, "changes", 4),
        (84, "rx_errors", 4),
        (85, "tx_errors", 4),
        (86, "rx_dropped", 4),
        (87, "tx_dropped", 4),
        (88, "crc_errors", 4),
    ),
    "answer": (
        (90, "target", "text"),
        (91, "sent", 1),
        (92, "lost", 1),
        (93, "mean", 100.0),
        (94, "worst", 100.0),
    ),
    "faults": (
        (100, "crashes", 4),
        (101, "timeouts", 4),
        (102, "warnings", 4),
        (103, "radar", 4),
        (104, "memory", 4),
    ),
    "top": (
        (110, "version", 2),
        (111, "busy", 2),
        (112, "busiest", "text"),
        (113, "megabytes", 2),
        (114, "largest", "text"),
        (115, "firmware", "text"),
    ),
    "seen": (
        (120, "phy", "text"),
        (121, "bssid", "mac"),
        (122, "mhz", 2),
        (123, "signal", 1),
        (124, "ssid", "text"),
    ),
}
_KEYS: Final = {
    kind: tuple((f"e{ENTERPRISE}.{element}", name, how) for element, name, how in fields)
    for kind, fields in FIELDS.items()
}

#: Minutes kept per access point, and hours of client figures: one day.
KEEP_MINUTES: Final = 24 * 60
KEEP_HOURS: Final = 24
#: Hours kept in short form for trends: four weeks.
KEEP_TREND: Final = 28 * 24
#: Clients named per minute with what they used, and Wi-Fis of a scan.
KEEP_USERS: Final = 6
MAX_SEEN: Final = 200
#: Bounds against forged records: access points, the parts of one (cores,
#: Wi-Fis), its radios, its ports or targets of a ping, its clients, and
#: the clients of all in an hour. A text is at most 32 bytes long.
MAX_ACCESS_POINTS: Final = 32
MAX_PARTS: Final = 32
MAX_RADIOS: Final = 8
MAX_PORTS: Final = 4
MAX_CLIENTS: Final = 500
MAX_USES: Final = 2000
MAX_TEXT: Final = 32
#: Seconds between two measurements; ap-monitor sends one a minute.
SHORTEST_STEP: Final = 30.0

#: Minutes of data before recommendations on radio and clients are given:
#: before that the picture is one of the moment.
ENOUGH: Final = 6 * 60
#: A step between two counter readings longer than this is not used.
LONGEST_STEP: Final = 600.0

#: Seconds without a measurement before an access point counts as silent.
SILENT: Final = 1800
#: Per cent from which a core, a channel and the memory count as full, and
#: the signal in dBm from which on a connection is weak.
BUSY_CORE: Final = 80
BUSY_AIR: Final = 60
MEMORY_FULL: Final = 80
WEAK: Final = -75

_UNSAFE = re.compile(r"[^\w .:+-]|(?<=www)\.", re.IGNORECASE)


#: Per kind what a record is worth nothing without (0 counts as well,
#: except for a core), and what tells two of one minute apart.
_NEEDED: Final = {"radio": "mhz", "answer": "sent", "client": "mac", "seen": "bssid"}
_PART: Final = {
    "cpu": ("core",),
    "port": ("port",),
    "radio": ("phy",),
    "wlan": ("wlan",),
    "client": ("wlan", "mac"),
    "link": ("port",),
    "answer": ("target",),
}


def is_measurement(flow: asnf.FlowRecord) -> bool:
    return flow.version == 10 and flow.observation_domain in (DOMAIN_ID, SCAN_DOMAIN_ID)


def decode(flow: asnf.FlowRecord) -> tuple[str, dict[str, Any]] | None:
    """The kind of a record and its values; None for anything else, and
    for a record without what the rest of it is about."""
    extra = flow.extra
    for kind, keys in _KEYS.items():
        if keys[0][0] in extra:
            values = {name: _value(extra.get(key), how) for key, name, how in keys}
            if kind in _NEEDED and not values[_NEEDED[kind]]:
                return None
            if kind == "cpu" and values["core"] is None:
                return None
            return kind, values
    return None


def clean(text: str) -> str:
    """A name from the network without what Markdown would act on."""
    return _UNSAFE.sub("?", text)


def _value(raw: int | float | str | None, how: int | float | str) -> Any:
    if how == "text":
        try:
            text = bytes.fromhex(str(raw)[: 2 * MAX_TEXT]).rstrip(b"\0").decode("utf-8", "replace")
        except ValueError:
            return ""
        return clean(text)
    if not isinstance(raw, int) or raw < 0:
        return None
    size = 6 if how == "mac" else 4 if isinstance(how, float) else int(how)
    # All bits set: the access point does not know it. More than fits is
    # not from its script.
    if raw >= (1 << (8 * size)) - 1:
        return None
    if how == "mac":
        digits = f"{raw:012x}"
        return ":".join(digits[k : k + 2] for k in range(0, 12, 2))
    return raw / how if isinstance(how, float) else raw


def band(mhz: int) -> str:
    return "2.4 GHz" if mhz < 3000 else "5 GHz" if mhz < 5950 else "6 GHz"


def channel(mhz: int) -> int:
    if mhz == 2484:
        return 14
    if mhz < 3000:
        return (mhz - 2407) // 5
    return (mhz - 5000) // 5 if mhz < 5950 else (mhz - 5950) // 5


@dataclass(slots=True)
class AccessPoint:
    """What one access point sent in the last day."""

    address: str
    name: str = ""
    #: One entry a minute, as plain values so that they can be stored.
    minutes: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=KEEP_MINUTES))
    #: Interface -> what it is (phy, vlan, ssid).
    wlans: dict[str, dict[str, Any]] = field(default_factory=dict)
    radios: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    clients: dict[tuple[str, str], tuple[float, dict[str, Any]]] = field(default_factory=dict)
    #: Unplanned or planned, a start of the access point: when it was seen.
    starts: deque[float] = field(default_factory=lambda: deque(maxlen=20))
    links: dict[str, tuple[float, dict[str, Any]]] = field(default_factory=dict)
    faults: dict[str, int] | None = None
    firmware: str = ""
    #: Hour -> its figures in short form (see Monitor.trend).
    trend: dict[int, dict[str, Any]] = field(default_factory=dict)
    #: Settings of a radio that changed: time, radio, what, before, after.
    changes: deque[list[Any]] = field(default_factory=lambda: deque(maxlen=50))
    #: The Wi-Fis around from the last scan: address -> radio, MHz, signal,
    #: name, time.
    seen: dict[str, list[Any]] = field(default_factory=dict)
    #: The parts of the minute that have arrived. Two NetFlow entries that
    #: listen to this access point hand over every record twice.
    arrived: set[tuple[Any, ...]] = field(default_factory=set)

    def copy(self) -> AccessPoint:
        """One that later records leave alone. Only the last minute and
        hour are changed in place, so the others are shared."""
        twin = replace(
            self,
            minutes=deque(self.minutes, KEEP_MINUTES),
            wlans=dict(self.wlans),
            starts=self.starts.copy(),
            trend=dict(self.trend),
            changes=self.changes.copy(),
            seen=dict(self.seen),
        )
        if twin.minutes:
            twin.minutes[-1] = deepcopy(twin.minutes[-1])
        if twin.trend:
            hour = next(reversed(twin.trend))
            twin.trend[hour] = deepcopy(twin.trend[hour])
        return twin

    @property
    def title(self) -> str:
        return self.name or self.address

    @property
    def last(self) -> float:
        return float(self.minutes[-1]["at"]) if self.minutes else 0.0


#: Signal in dBm down to which reception counts as very good, good and
#: just enough; below that it is weak.
LEVELS: Final = (-60, -67, -75)


def _no_minutes() -> list[int]:
    return [0] * (len(LEVELS) + 1)


@dataclass(slots=True)
class Use:
    """One client on one Wi-Fi of one access point within an hour."""

    ssid: str
    band: str
    minutes: int = 0
    signal_sum: int = 0
    signal_low: int = 0
    signal_high: int = -200
    bytes: int = 0
    airtime: int = 0
    #: How often the client came here from another Wi-Fi or access point,
    #: as far as one look a minute shows it.
    hops: int = 0
    abilities: int | None = None
    #: Minutes per level of LEVELS, and below them.
    levels: list[int] = field(default_factory=_no_minutes)

    def add(self, other: Use) -> None:
        self.minutes += other.minutes
        self.signal_sum += other.signal_sum
        self.signal_low = min(self.signal_low, other.signal_low)
        self.signal_high = max(self.signal_high, other.signal_high)
        self.bytes += other.bytes
        self.airtime += other.airtime
        self.hops += other.hops
        # A new list: copies of a Use share theirs.
        self.levels = [a + b for a, b in zip(self.levels, other.levels, strict=True)]
        if other.abilities is not None:
            self.abilities = other.abilities

    @property
    def signal(self) -> int:
        return round(self.signal_sum / self.minutes) if self.minutes else -200


#: (MAC, access point, interface)
type UseKey = tuple[str, str, str]


class Monitor:
    """The measurements of all access points."""

    def __init__(self) -> None:
        self.access_points: dict[str, AccessPoint] = {}
        #: Hour (seconds since the epoch / 3600) -> clients in it.
        self.hours: dict[int, dict[UseKey, Use]] = {}
        #: Where a client was last heard: MAC -> access point, interface,
        #: time.
        self.places: dict[str, tuple[str, str, float]] = {}

    def copy(self) -> Monitor:
        """One that later records leave alone (see AccessPoint.copy)."""
        twin = Monitor()
        twin.access_points = {a: p.copy() for a, p in self.access_points.items()}
        twin.hours = {hour: dict(uses) for hour, uses in self.hours.items()}
        if twin.hours:
            hour = next(reversed(twin.hours))
            twin.hours[hour] = {key: copy(use) for key, use in twin.hours[hour].items()}
        return twin

    def forget(self, now: float) -> None:
        """Drop what is older than it is kept for. An access point stays
        as long as its trend, with its last minute: one that is off for a
        while continues where it was."""
        for address in [
            a for a, p in self.access_points.items() if p.last < now - KEEP_TREND * 3600
        ]:
            del self.access_points[address]
        for point in self.access_points.values():
            while len(point.minutes) > 1 and point.minutes[0]["at"] < now - 86400:
                point.minutes.popleft()
        for hour in [h for h in self.hours if h <= now // 3600 - KEEP_HOURS]:
            del self.hours[hour]

    def feed(self, flow: asnf.FlowRecord) -> None:
        found = decode(flow)
        if found is None:
            return
        kind, values = found
        point = self.access_points.get(flow.exporter)
        if point is None:
            if len(self.access_points) >= MAX_ACCESS_POINTS:
                return
            point = self.access_points[flow.exporter] = AccessPoint(flow.exporter)
        at = flow.received_at
        # Before anything is changed: twice the same must not count twice.
        if kind == "sys":
            if point.minutes and abs(at - point.last) < SHORTEST_STEP:
                return
            point.arrived.clear()
        elif kind != "seen":
            part = (kind, *(values[name] for name in _PART.get(kind, ())))
            if part in point.arrived or len(point.arrived) >= 2 * MAX_CLIENTS:
                return
            point.arrived.add(part)
        if kind == "seen":
            self._seen(point, at, values)
            return
        if kind == "sys":
            self._start_minute(point, at, values)
            return
        if not point.minutes:
            return
        minute = point.minutes[-1]
        if kind == "cpu":
            _put(minute["cpu"], str(values["core"]), [values["busy"], values["peak"]])
        elif kind == "port":
            _put(minute["port"], values["port"], [values["rx_peak"], values["tx_peak"]], MAX_PORTS)
        elif kind == "radio":
            self._radio(point, minute, at, values)
        elif kind == "wlan":
            _put(point.wlans, values["wlan"], values)
            _put(minute["wlan"], values["wlan"], values["clients"])
        elif kind == "client":
            self._client(point, minute, at, values)
        elif kind == "link":
            self._link(point, minute, at, values)
        elif kind == "answer":
            if values["lost"] is not None:
                _put(
                    minute["answer"],
                    values["target"],
                    [values["sent"], values["lost"], values["mean"], values["worst"]],
                    MAX_PORTS,
                )
        elif kind == "faults":
            self._faults(point, minute, values)
        else:
            point.firmware = values["firmware"]
            minute["top"] = [
                values["busy"], values["busiest"], values["megabytes"], values["largest"],
            ]  # fmt: skip

    def _start_minute(self, point: AccessPoint, at: float, values: dict[str, Any]) -> None:
        if values["name"]:
            point.name = values["name"]
        uptime = values["uptime"]
        if point.minutes and uptime is not None:
            before = point.minutes[-1]
            # It runs for less long than before, or than the time since. The
            # clock here alone says nothing: it may have been set. Two
            # minutes of slack, as the times are not exact.
            if uptime < (before["up"] or 0) or uptime + 120 < at - before["at"]:
                point.starts.append(at - uptime)
                # The kernel log starts empty: what is in it now is new.
                point.faults = {name: 0 for _, name, _ in FIELDS["faults"]}
        if point.minutes:
            self._trend(point, point.minutes[-1])
        used = None
        if values["total"] and values["available"] is not None:
            used = round(100 * (1 - values["available"] / values["total"]))
        point.minutes.append(
            {"at": at, "up": uptime, "memory": used, "flowd": values["flowd"], "top": None}
            | {part: {} for part in _TABLES}
            | {"use": []}
        )
        # Clients gone for longer than a step can be are forgotten.
        point.clients = {k: v for k, v in point.clients.items() if at - v[0] < LONGEST_STEP}

    def _radio(
        self, point: AccessPoint, minute: dict[str, Any], at: float, values: dict[str, Any]
    ) -> None:
        phy = values["phy"]
        before = point.radios.get(phy)
        _put(point.radios, phy, (at, values), MAX_RADIOS)
        # After a restart of Home Assistant the last minute that is kept.
        settings = (
            before[1]
            if before is not None
            else next((m["radio"][phy] for m in reversed(point.minutes) if phy in m["radio"]), None)
        )
        for what in ("mhz", "width", "power"):
            old, new = settings[what] if settings else None, values[what]
            if None not in (old, new) and old != new:
                point.changes.append([at, phy, what, old, new])
        if before is None or before[1]["mhz"] != values["mhz"]:
            return
        steps = {name: _step(before[1], values, name) for name in ("active", "busy", "tx", "rx")}
        active, busy = steps["active"], steps["busy"]
        if not active or busy is None or busy > active or not _step_fits(at - before[0]):
            return
        # Not every driver counts these; what is not known stays None.
        sent = None if steps["tx"] is None else min(busy, steps["tx"])
        own = None if sent is None else min(busy, sent + (steps["rx"] or 0))
        # ath10k counts as received what is for the access point, and for
        # hours at a time everything it hears. A channel without any other
        # Wi-Fi or noise is not a thing, so then only what it sent is known
        # to be its own; _client adds what its devices sent.
        counts_all = own is not None and (steps["rx"] is None or own >= busy * 0.99)
        if counts_all:
            own = sent
        _put(
            minute["radio"],
            phy,
            {
                "mhz": values["mhz"],
                # Unknown: the least it can be.
                "width": values["width"] or 20,
                "center": values["center"] or values["mhz"],
                "power": values["power"],
                "temperature": values["temperature"],
                "busy": round(100 * busy / active, 1),
                "own": None if own is None else round(100 * own / active, 1),
                "tx": None if sent is None else round(100 * sent / active, 1),
                "counts_all": counts_all,
            },
            MAX_RADIOS,
        )

    def _link(
        self, point: AccessPoint, minute: dict[str, Any], at: float, values: dict[str, Any]
    ) -> None:
        port = values["port"]
        before = point.links.get(port)
        _put(point.links, port, (at, values), MAX_PORTS)
        steps: list[float | None] = [None, None]
        if before is not None:
            # Without crc_errors: the kernel counts those in rx_errors too.
            errors = _known(_step(before[1], values, name) for name in ("rx_errors", "tx_errors"))
            steps = [_step(before[1], values, "changes"), sum(errors) if errors else None]
        _put(minute["link"], port, [values["speed"], values["up"], *steps], MAX_PORTS)

    def _faults(self, point: AccessPoint, minute: dict[str, Any], values: dict[str, Any]) -> None:
        """New ones since the last reading. The log keeps only so many lines:
        a count that fell means that old ones dropped out of it."""
        before = point.faults
        known = {name: count for name, count in values.items() if count is not None}
        # A count that is not known now is compared with the last known one.
        point.faults = (before or {}) | known
        if before is None:
            return
        for name, count in known.items():
            if name in before and count > before[name]:
                minute["faults"][name] = count - before[name]

    def _seen(self, point: AccessPoint, at: float, values: dict[str, Any]) -> None:
        # A scan replaces the one before it.
        point.seen = {k: v for k, v in point.seen.items() if at - v[4] < LONGEST_STEP}
        if not values["mhz"] or values["signal"] is None:
            return
        if len(point.seen) < MAX_SEEN:
            point.seen[values["bssid"]] = [
                values["phy"], values["mhz"], -values["signal"], values["ssid"], at,
            ]  # fmt: skip

    def _trend(self, point: AccessPoint, minute: dict[str, Any]) -> None:
        """Add a finished minute to its hour: per radio MHz, minutes, sum
        and highest of busy, sum of own; the highest core and memory; the
        time to the internet (minutes, sum), and pings sent and lost."""
        hour = int(minute["at"] // 3600)
        if hour not in point.trend:
            point.trend[hour] = {
                "radio": {}, "core": None, "memory": None, "clients": None,
                "answer": [0, 0.0, 0, 0],
            }  # fmt: skip
            for old in [h for h in point.trend if h <= hour - KEEP_TREND]:
                del point.trend[old]
        kept = point.trend[hour]
        for phy, radio in minute["radio"].items():
            sums = kept["radio"].setdefault(phy, [radio["mhz"], 0, 0.0, 0.0, 0.0])
            sums[0] = radio["mhz"]
            sums[1] += 1
            sums[2] = round(sums[2] + radio["busy"], 1)
            sums[3] = max(sums[3], radio["busy"])
            if radio["own"] is not None:
                sums[4] = round(sums[4] + radio["own"], 1)
        kept["core"] = highest([kept["core"], *(busy for busy, _ in minute["cpu"].values())])
        kept["memory"] = highest([kept["memory"], minute["memory"]])
        if clients := _known(minute["wlan"].values()):
            kept["clients"] = highest([kept["clients"], sum(clients)])
        if internet := minute["answer"].get("internet"):
            sent, lost, mean, _ = internet
            answer = kept["answer"]
            if mean is not None:
                answer[0] += 1
                answer[1] = round(answer[1] + mean, 2)
            answer[2] += sent
            answer[3] += lost

    def _client(
        self, point: AccessPoint, minute: dict[str, Any], at: float, values: dict[str, Any]
    ) -> None:
        key = (values["wlan"], values["mac"])
        before = point.clients.get(key)
        if before is None and len(point.clients) >= MAX_CLIENTS:
            return
        point.clients[key] = (at, values)
        if values["signal"] is None:
            return
        # An access point still lists a client for a while that has gone to
        # another one, with the signal it had: what counts is when it heard
        # it last.
        idle = (values["inactive"] or 0) / 1000
        if idle > (60 if before is None else max(60.0, at - before[0])):
            return
        hour = int(at // 3600)
        if hour not in self.hours:
            self.hours[hour] = {}
            for old in [h for h in self.hours if h <= hour - KEEP_HOURS]:
                del self.hours[old]
            around = {mac for uses in self.hours.values() for mac, _, _ in uses}
            self.places = {mac: place for mac, place in self.places.items() if mac in around}
        uses = self.hours[hour]
        use_key = (values["mac"], point.address, values["wlan"])
        use = uses.get(use_key)
        if use is None:
            if len(uses) >= MAX_USES:
                return
            wlan = point.wlans.get(values["wlan"], {})
            radio = point.radios.get(wlan.get("phy", ""))
            use = uses[use_key] = Use(
                wlan.get("ssid", ""), band(radio[1]["mhz"]) if radio and radio[1]["mhz"] else ""
            )
        elif not use.ssid:  # the records of the first minute came out of order
            wlan = point.wlans.get(values["wlan"], {})
            use.ssid = wlan.get("ssid", "")
        signal = -values["signal"]
        one = Use(use.ssid, use.band, 1, signal, signal, signal)
        connected = values["connected"]
        # 90 s: a minute, and slack. Longer than that, Home Assistant may
        # have started in between.
        since = 90 if before is None else (before[1]["connected"] or 0) + at - before[0] - 10
        if connected is not None and connected < min(since, LONGEST_STEP):
            # It connected since the last reading, for the first time or
            # again: its counters started at zero then.
            before = (at - max(connected, 60), values | dict.fromkeys(("rx", "tx", "airtime"), 0))
        if before is not None and _step_fits(at - before[0]):
            one.bytes = (_step(before[1], values, "rx") or 0) + (
                _step(before[1], values, "tx") or 0
            )
            to_client: float = _step(before[1], values, "airtime") or 0
            # ath10k counts only what it sends to a client. For what the
            # client sends, its bytes at its rate are the least it took.
            from_client = 8 * (_step(before[1], values, "rx") or 0) / (values["rx_rate"] or 1e9)
            # Also seen with ath10k: more airtime for a client than its
            # radio sent in all. The radio's own figures are the limit.
            phy = point.wlans.get(values["wlan"], {}).get("phy", "")
            radio = minute["radio"].get(phy)
            if radio is not None and radio["tx"] is not None:
                percent = (at - before[0]) * 1e4  # in microseconds
                to_client = min(to_client, radio["tx"] * percent)
                if radio["counts_all"]:
                    from_client = min(from_client, (radio["busy"] - radio["own"]) * percent)
                    radio["own"] = round(radio["own"] + from_client / percent, 1)
                else:
                    from_client = min(from_client, (radio["own"] - radio["tx"]) * percent)
            one.airtime = round(to_client + max(0.0, from_client))
            _name_user(minute["use"], values["mac"], values["wlan"], one)
        one.abilities = values["abilities"]
        one.levels[sum(signal < level for level in LEVELS)] = 1
        heard, last = at - idle, self.places.get(values["mac"])
        if last is None or heard > last[2]:
            if last is not None and last[:2] != (point.address, values["wlan"]):
                one.hops = 1
            _put(self.places, values["mac"], (point.address, values["wlan"], heard), MAX_USES)
        use.add(one)

    def clients(self) -> dict[str, dict[int, dict[tuple[str, str], Use]]]:
        """MAC -> hour -> access point and interface -> what it did there."""
        found: dict[str, dict[int, dict[tuple[str, str], Use]]] = {}
        for hour, uses in sorted(self.hours.items()):
            for (mac, address, wlan), use in uses.items():
                found.setdefault(mac, {}).setdefault(hour, {})[address, wlan] = use
        return found

    # --- keeping it over a restart of Home Assistant ----------------------

    def as_stored(self) -> dict[str, Any]:
        return {
            "access_points": [
                {
                    "address": p.address,
                    "name": p.name,
                    "minutes": list(p.minutes),
                    "wlans": p.wlans,
                    "starts": list(p.starts),
                    "firmware": p.firmware,
                    "trend": list(p.trend.items()),
                    "changes": list(p.changes),
                    "seen": p.seen,
                }
                for p in self.access_points.values()
            ],
            "hours": [
                [hour, [[*key, *_fields(use)] for key, use in uses.items()]]
                for hour, uses in self.hours.items()
            ],
        }

    def restore(self, stored: Mapping[str, Any]) -> None:
        for item in stored["access_points"]:
            point = AccessPoint(item["address"], item["name"])
            point.minutes.extend(item["minutes"])
            point.wlans.update(item["wlans"])
            point.starts.extend(item["starts"])
            point.firmware = item["firmware"]
            point.trend.update(dict(item["trend"]))
            point.changes.extend(item["changes"])
            point.seen.update(item["seen"])
            if not all(_is_minute(minute) for minute in point.minutes):
                raise ValueError(f"a minute of {point.address} lacks a part")
            self.access_points[point.address] = point
        for hour, uses in stored["hours"]:
            self.hours[hour] = {(u[0], u[1], u[2]): Use(*u[3:]) for u in uses}


#: The parts of a minute that are a table.
_TABLES: Final = ("cpu", "port", "radio", "wlan", "answer", "link", "faults")


def _is_minute(minute: Any) -> bool:
    return (
        isinstance(minute, dict)
        and isinstance(minute["at"], int | float)
        and all(isinstance(minute[part], dict) for part in _TABLES)
        and isinstance(minute["use"], list)
        and {"up", "memory", "flowd", "top"} <= minute.keys()
    )


def _step_fits(seconds: float) -> bool:
    """Whether two readings are far enough apart, and not too far."""
    return 0 < seconds <= LONGEST_STEP


def _fields(use: Use) -> list[Any]:
    return [getattr(use, name) for name in Use.__slots__]


def _put(table: dict[str, Any], key: str, value: Any, most: int = MAX_PARTS) -> None:
    if key in table or len(table) < most:
        table[key] = value


def _name_user(users: list[list[Any]], mac: str, wlan: str, use: Use) -> None:
    """Keep the clients that used most in a minute: MAC, interface, kB,
    airtime in ms. Those that hardly used anything are left out."""
    if use.bytes < 250_000 and use.airtime < 300_000:
        return
    users.append([mac, wlan, round(use.bytes / 1000), round(use.airtime / 1000)])
    users.sort(key=lambda u: (-u[3], -u[2]))
    # The one with most traffic stays, even on a radio with little airtime.
    if len(users) > KEEP_USERS:
        most = max(users, key=lambda u: u[2])
        users.remove(next(u for u in reversed(users) if u is not most))


def _known(values: Iterable[float | None]) -> list[float]:
    return [value for value in values if value is not None]


def highest(values: Iterable[float | None]) -> float | None:
    """The highest of the values that are known; None without any."""
    return max(_known(values), default=None)


def _step(before: dict[str, Any], now: dict[str, Any], name: str) -> int | None:
    if before[name] is None or now[name] is None or now[name] < before[name]:
        return None
    return int(now[name] - before[name])


# --- recommendations --------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Finding:
    """A recommendation: which text, and the figures in it."""

    key: str
    values: dict[str, Any]
    #: Shown as a repair issue as well: something is wrong now.
    acute: bool = False
    #: What tells two findings of one kind apart.
    subject: str = ""


def _mean(values: Iterable[float]) -> float:
    known = list(values)
    return sum(known) / len(known) if known else 0.0


def acute(monitor: Monitor, now: float) -> list[Finding]:
    """What is wrong now, one access point at a time."""
    found = []
    for point in monitor.access_points.values():
        # Off for a day is no longer a fault: taken out of service.
        if point.last < now - 86400:
            continue
        name = {"name": point.title}
        recent = [m for m in point.minutes if m["at"] > now - SILENT]
        if not recent:
            found.append(Finding("silent", name | {"at": point.last}, True, point.address))
            continue
        memory = [m["memory"] for m in recent if m["memory"] is not None]
        if len(memory) >= 20 and min(memory) >= MEMORY_FULL:
            found.append(Finding("memory", name | {"used": memory[-1]}, True, point.address))
        latest = recent[-10:]
        for core in latest[-1]["cpu"]:
            busy = _known(m["cpu"].get(core, [None])[0] for m in latest)
            if len(busy) == 10 and min(busy) >= BUSY_CORE:
                found.append(
                    Finding(
                        "core_now",
                        name | {"core": core, "busy": round(_mean(busy))},
                        True,
                        f"{point.address}-{core}",
                    )
                )
        faults = _faults_of(_day(point, now))
        if faults["crashes"] or faults["timeouts"]:
            found.append(Finding("driver", name | faults, True, point.address))
        starts = [at for at in point.starts if at > now - 86400]
        if starts:
            values = name | {"count": len(starts), "at": starts[-1]}
            found.append(Finding("restart", values, True, point.address))
    return found


def recommendations(monitor: Monitor, now: float) -> list[Finding]:
    """What the last day of all access points together suggests."""
    points = [p for p in monitor.access_points.values() if p.minutes]
    found = [finding for point in points for finding in _processor(point, now)]
    found += [finding for point in points for finding in _cable(point, now)]
    found += _answers(points, now)
    found += _airtime(points, now)
    found += _same_channel(points, now)
    found += _clients(monitor, now)
    return found


def _day(point: AccessPoint, now: float) -> list[dict[str, Any]]:
    return [m for m in point.minutes if m["at"] > now - 86400]


def _processor(point: AccessPoint, now: float) -> list[Finding]:
    """A core that was full for five minutes or more, and what filled it."""
    full: dict[str, list[dict[str, Any]]] = {}
    for minute in _day(point, now):
        for core, (busy, _) in minute["cpu"].items():
            if busy is not None and busy >= BUSY_CORE:
                full.setdefault(core, []).append(minute)
    if not full:
        return []
    core, minutes = max(full.items(), key=lambda item: len(item[1]))
    if len(minutes) < 5:
        return []
    known = _known(busy for m in minutes for other, (busy, _) in m["cpu"].items() if other != core)
    others = _mean(known)
    flowd = _mean(_known(m["flowd"] for m in minutes))
    if flowd >= 30:
        key = "core_flowd"
    elif not known:  # a single one: nothing to share its work with
        key = "core_alone"
    else:
        key = "core_one" if others < 50 else "core_all"
    return [
        Finding(
            key,
            {
                "name": point.title,
                "core": core,
                "minutes": len(minutes),
                "at": minutes[-1]["at"],
                "others": round(others),
                "flowd": round(flowd),
            },
        )
    ]


def _faults_of(minutes: list[dict[str, Any]]) -> dict[str, Any]:
    """The new faults of these minutes, and when the last one was seen."""
    names = [name for _, name, _ in FIELDS["faults"]]
    faults: dict[str, Any] = {n: sum(m["faults"].get(n, 0) for m in minutes) for n in names}
    faults["at"] = max((m["at"] for m in minutes if m["faults"]), default=0.0)
    return faults


def _cable(point: AccessPoint, now: float) -> list[Finding]:
    """A LAN port below a gigabit, with errors, or that lost its link."""
    looks = [(m["at"], m["link"]["lan"]) for m in _day(point, now) if "lan" in m["link"]]
    if not looks:
        return []
    found = []
    speed = looks[-1][1][0]
    if speed is not None and 0 < speed < 1000:
        found.append(Finding("link_slow", {"name": point.title, "speed": speed}))
    changes, errors = (sum(_known(look[k] for _, look in looks)) for k in (2, 3))
    if errors >= 100 or changes >= 3:
        at = max(at for at, look in looks if look[2] or look[3])
        values = {"name": point.title, "errors": errors, "changes": changes, "at": at}
        found.append(Finding("link_errors", values))
    return found


#: Answers slower than this many ms, or two of five lost, count as slow.
SLOW: Final = {"gateway": 20, "internet": 100, "dns": 200}


def _slow(minute: dict[str, Any], target: str) -> bool | None:
    """Whether the target answered slowly; None if it was not asked."""
    if target not in minute["answer"]:
        return None
    sent, lost, mean, _ = minute["answer"][target]
    return bool(lost * 5 >= sent * 2 or (mean is not None and mean >= SLOW[target]))


def _mute(point: AccessPoint, target: str, now: float) -> bool:
    """Whether a target has answered no ping of the last day, at least an
    hour of them: it does not answer pings, which says nothing about how
    fast it is."""
    asked = [m["answer"][target] for m in _day(point, now) if target in m["answer"]]
    return len(asked) >= 60 and all(lost >= sent for sent, lost, _, _ in asked)


def _answers(points: list[AccessPoint], now: float) -> list[Finding]:
    """Slow answers over the cable, which no Wi-Fi setting changes: of the
    gateway (network), or of the internet or DNS while the gateway is fast."""
    found = []
    for target, least in (("gateway", 10), ("internet", 10), ("dns", 3)):
        slow = []
        for point in points:
            # A DNS server is asked for a name, not with a ping.
            if target != "dns" and _mute(point, target, now):
                continue
            minutes = [m for m in _day(point, now) if _slow(m, target)]
            if target != "gateway" and not _mute(point, "gateway", now):
                minutes = [m for m in minutes if _slow(m, "gateway") is False]
            if len(minutes) >= least:
                slow.append((point.title, minutes))
        if not slow:
            continue
        name, minutes = max(slow, key=lambda item: len(item[1]))
        answers = [m["answer"][target] for m in minutes]
        means = _known(mean for _, _, mean, _ in answers)
        found.append(
            Finding(
                f"{target}_slow",
                {
                    "names": ", ".join(sorted(title for title, _ in slow)),
                    "name": name,
                    "minutes": len(minutes),
                    "at": minutes[-1]["at"],
                    "mean": round(_mean(means)) if means else "?",
                    "lost": round(100 * sum(a[1] for a in answers) / sum(a[0] for a in answers)),
                },
            )
        )
    return found


def _users(point: AccessPoint, minutes: list[dict[str, Any]], phy: str) -> list[tuple[str, int]]:
    """Who used this radio most in these minutes: MAC and MB."""
    times = {m["at"] for m in minutes}
    used: dict[str, list[int]] = {}
    for minute in point.minutes:
        if minute["at"] not in times:
            continue
        for mac, wlan, kilobytes, airtime in minute["use"]:
            if point.wlans.get(wlan, {}).get("phy") == phy:
                sums = used.setdefault(mac, [0, 0])
                sums[0] += airtime
                sums[1] += kilobytes
    ranked = sorted(used.items(), key=lambda item: (-item[1][0], -item[1][1]))
    return [(mac, round(sums[1] / 1000)) for mac, sums in ranked[:3]]


def _radio_minutes(point: AccessPoint, now: float) -> dict[str, list[dict[str, Any]]]:
    """Per radio its minutes on the channel it uses now, with their time."""
    found: dict[str, list[dict[str, Any]]] = {}
    for minute in _day(point, now):
        for phy, radio in minute["radio"].items():
            found.setdefault(phy, []).append(radio | {"at": minute["at"]})
    return {phy: [r for r in all_ if r["mhz"] == all_[-1]["mhz"]] for phy, all_ in found.items()}


def _airtime(points: list[AccessPoint], now: float) -> list[Finding]:
    """A channel that is full for a quarter of an hour or more: by others,
    or by the access point's own clients."""
    found = []
    radios = {p.address: _radio_minutes(p, now) for p in points}
    for point in points:
        for phy, minutes in radios[point.address].items():
            # Whose traffic it is decides what to do, so it must be known.
            full = [m for m in minutes if m["busy"] >= BUSY_AIR and m["own"] is not None]
            if len(minutes) < ENOUGH or len(full) < 15:
                continue
            own, other = _mean(m["own"] for m in full), _mean(m["busy"] - m["own"] for m in full)
            here = band(full[-1]["mhz"])
            values = {
                "name": point.title,
                "band": here,
                "channel": channel(full[-1]["mhz"]),
                "minutes": len(full),
                "at": full[-1]["at"],
                "busy": round(own + other),
                "own": round(own),
                "other": round(other),
                "users": _users(point, full, phy),
            }
            if other >= own:
                found.append(Finding("air_others", values))
                continue
            # The quietest radio of another access point on this band, in
            # the same minutes.
            times = [m["at"] for m in full]
            quiet = [
                (_mean(m["busy"] for m in same), p.title)
                for p in points
                if p is not point
                for all_ in radios[p.address].values()
                if all_ and band(all_[-1]["mhz"]) == here and len(same := _at(all_, times)) >= 15
            ]
            if quiet and min(quiet)[0] < BUSY_AIR / 2:
                values |= {"quiet": min(quiet)[1], "quiet_busy": round(min(quiet)[0])}
                found.append(Finding("air_own_move", values))
            else:
                found.append(Finding("air_own", values))
    return found


def _at(minutes: list[dict[str, Any]], times: list[float]) -> list[dict[str, Any]]:
    """The minutes that lie within 45 seconds of one of ``times``, both
    sorted by time: the access points do not measure in step."""
    found, k = [], 0
    for minute in minutes:
        while k < len(times) and times[k] < minute["at"] - 45:
            k += 1
        if k < len(times) and times[k] <= minute["at"] + 45:
            found.append(minute)
    return found


def _overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    return bool(abs(a["center"] - b["center"]) < (a["width"] + b["width"]) / 2)


def _same_channel(points: list[AccessPoint], now: float) -> list[Finding]:
    """Two access points on overlapping channels that fill up together,
    where one hears the other: what it hears of others rises with what the
    other sends."""
    radios = [
        (p, [m for m in minutes if m["own"] is not None])
        for p in points
        for minutes in _radio_minutes(p, now).values()
    ]
    found = []
    for k, (one, ones) in enumerate(radios):
        for two, twos in radios[k + 1 :]:
            if one is two or min(len(ones), len(twos)) < ENOUGH:
                continue
            if not _overlap(ones[-1], twos[-1]):
                continue
            busy_ones = [m for m in ones if m["busy"] >= BUSY_AIR / 2]
            both = _at([m for m in twos if m["busy"] >= BUSY_AIR / 2], [m["at"] for m in busy_ones])
            if len(both) < 15:
                continue
            at_ones = _at(busy_ones, [m["at"] for m in both])
            heard_by_one = _mean(m["busy"] - m["own"] for m in at_ones)
            heard_by_two = _mean(m["busy"] - m["own"] for m in both)
            sent_one, sent_two = _mean(m["tx"] for m in at_ones), _mean(m["tx"] for m in both)
            # One sends noticeably, and the other hears at least that much.
            if not (
                (sent_two >= 5 and heard_by_one >= sent_two)
                or (sent_one >= 5 and heard_by_two >= sent_one)
            ):
                continue
            here = band(ones[-1]["mhz"])
            found.append(
                Finding(
                    "same_channel_24" if here == "2.4 GHz" else "same_channel",
                    {
                        "name": one.title,
                        "other_name": two.title,
                        "band": here,
                        "channel": channel(ones[-1]["mhz"]),
                        "other_channel": channel(twos[-1]["mhz"]),
                        "minutes": len(both),
                        "at": both[-1]["at"],
                        "busy": round(_mean(m["busy"] for m in at_ones)),
                        "other_busy": round(_mean(m["busy"] for m in both)),
                    },
                )
            )
    return found


#: Decibels between the weakest and the strongest minute of a device that
#: stays in its place.
STILL: Final = 12
#: Changes of place from which on a client counts as hopping: this many, and
#: so many an hour. A phone that is carried through a house with several
#: access points makes two or three an hour (five of them, measured).
MANY_HOPS: Final = 30
HOPS_AN_HOUR: Final = 4
#: Microseconds of airtime below which a hopping client is not worth a
#: line: a phone that sleeps hops as well, and nobody notices.
HOPPER_AIRTIME: Final = 60e6
#: Share of its time from which on the airtime of a client matters.
LEAST_AIRTIME: Final = 0.01
#: Clients named per recommendation.
MAX_NAMED: Final = 5


def short(mac: str) -> str:
    """The same few characters for a client on every access point."""
    return mac[-8:]


def _clients(monitor: Monitor, now: float) -> list[Finding]:
    """Devices that stay in one place on an access point or a band that
    does not suit them. A device that moves is left out: that it is
    stronger elsewhere at another time says nothing."""
    uses: dict[str, dict[tuple[str, str], Use]] = {}
    for hour, clients in monitor.hours.items():
        if hour * 3600 < now - 86400:
            continue
        for (mac, address, wlan), use in clients.items():
            known = uses.setdefault(mac, {})
            if (address, wlan) in known:
                known[address, wlan].add(use)
            else:
                known[address, wlan] = Use(*_fields(use))
    titles = {a: p.title for a, p in monitor.access_points.items()}
    first = min(
        (p.minutes[0]["at"] for p in monitor.access_points.values() if p.minutes), default=now
    )
    hours = max(1, min(24, round((now - first) / 3600)))
    found: list[Finding] = []
    misplaced: dict[str, int] = {}
    for mac, places in uses.items():
        hops = sum(place.hops for place in places.values())
        used = sum(place.airtime for place in places.values())
        if hops >= max(MANY_HOPS, HOPS_AN_HOUR * hours) and used >= HOPPER_AIRTIME:
            # Where it was longest first, with the signal it had there.
            names = [
                f"{titles.get(a, a)} {place.band} ({place.minutes} min, {place.signal} dBm)"
                for (a, _), place in sorted(places.items(), key=lambda item: -item[1].minutes)
            ]
            airtime = round(used / 6e7, 1)
            found.append(
                Finding(
                    "client_hops",
                    {
                        "client": mac,
                        "ssid": next(iter(places.values())).ssid,
                        "count": hops,
                        "hours": hours,
                        "names": ", ".join(names),
                        "airtime": airtime,
                    },
                )
            )
        (address, wlan), use = max(places.items(), key=lambda item: item[1].minutes)
        if use.minutes < 60 or use.signal_high - use.signal_low > STILL:
            continue
        # A sensor that says a word now and then costs nothing where it is.
        if use.airtime < use.minutes * 60e6 * LEAST_AIRTIME:
            continue
        values = {
            "client": mac,
            "ssid": use.ssid,
            "name": titles.get(address, address),
            "signal": use.signal,
            "minutes": use.minutes,
            "band": use.band,
            "megabytes": round(use.bytes / 1e6),
            "airtime": round(use.airtime / 1e6 / 60, 1),
        }
        elsewhere = [
            (other.signal, titles.get(a, a), a, other)
            for (a, w), other in places.items()
            if (a, w) != (address, wlan) and other.minutes >= 5 and other.ssid == use.ssid
        ]
        better = [e for e in elsewhere if e[2] != address and e[0] >= use.signal + 8]
        fast = [e for e in elsewhere if e[3].band == "5 GHz" and e[0] >= -70]
        if use.signal <= -70 and better:
            best = max(better, key=lambda e: e[0])
            values |= {"better": best[1], "better_signal": best[0]}
            found.append(Finding("client_place", values))
            misplaced[address] = misplaced.get(address, 0) + 1
        elif use.band == "2.4 GHz" and fast:
            best = max(fast, key=lambda e: e[0])
            values |= {"better": best[1], "better_signal": best[0]}
            found.append(Finding("client_band", values))
        elif use.signal <= WEAK:
            found.append(Finding("client_weak", values))
    # The ones that take most airtime first, a few of each kind.
    found.sort(key=lambda f: -float(f.values["airtime"]))
    shown = [
        f
        for kind in ("client_place", "client_band", "client_weak", "client_hops")
        for f in [f for f in found if f.key == kind][:MAX_NAMED]
    ]
    shown += [
        Finding("power", {"name": titles.get(a, a), "count": count})
        for a, count in misplaced.items()
        if count >= 3
    ]
    return shown


@dataclass(frozen=True, slots=True)
class Change:
    """A setting that changed, and how busy the radio was before and after."""

    at: float
    phy: str
    what: str
    old: float
    new: float
    before: float | None
    after: float | None


def changes(point: AccessPoint) -> list[Change]:
    """Changed settings with the mean airtime of up to a week on each side,
    where both sides have a day."""
    found = []
    for at, phy, what, old, new in point.changes:
        hour = int(at // 3600)
        # The hour of the change belongs to neither side.
        before = _busy(point, phy, range(hour - 168, hour))
        after = _busy(point, phy, range(hour + 1, hour + 169))
        found.append(Change(at, phy, what, old, new, before, after))
    return found


def _busy(point: AccessPoint, phy: str, hours: range) -> float | None:
    """The mean airtime of a radio in these hours; None for less than a day."""
    kept = [
        point.trend[hour]["radio"][phy]
        for hour in hours
        if hour in point.trend and phy in point.trend[hour]["radio"]
    ]
    if len(kept) < 24:
        return None
    return float(round(sum(r[2] for r in kept) / sum(r[1] for r in kept), 1))
