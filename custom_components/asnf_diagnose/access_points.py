"""Performance of OpenWrt access points, from what their ap-monitor sends.

contrib/openwrt/ap-monitor-install.sh sets up a measurement on an access
point that arrives as IPFIX records with elements of its own on the port
of a NetFlow entry. This module reads those records, keeps a day of them
for all access points together, and derives recommendations, each with
the figures it rests on. It changes nothing on an access point.

Counters are compared between two arrivals, so a lost datagram only
makes one step longer. The time is Home Assistant's, the same for all
access points. The records are not authenticated (they are UDP): every
table is bounded, and names are cleaned before they are shown.
"""

from __future__ import annotations

import re
from collections import deque
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import aio_syslog_netflow as asnf

#: The observation domain and enterprise number ap-monitor-send uses.
DOMAIN_ID: Final = 16720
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
    ),
    "wlan": (
        (50, "wlan", "text"),
        (51, "phy", "text"),
        (52, "vlan", 2),
        (53, "clients", 2),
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
    ),
}
_KEYS: Final = {
    kind: tuple((f"e{ENTERPRISE}.{element}", name, how) for element, name, how in fields)
    for kind, fields in FIELDS.items()
}

#: Minutes kept per access point, and hours of client figures: one day.
KEEP_MINUTES: Final = 24 * 60
KEEP_HOURS: Final = 24
#: Bounds against forged records.
MAX_ACCESS_POINTS: Final = 32
MAX_PARTS: Final = 32
MAX_CLIENTS: Final = 2000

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

_UNSAFE = re.compile(r"[^\w .:+-]")


def is_measurement(flow: asnf.FlowRecord) -> bool:
    return flow.version == 10 and flow.observation_domain == DOMAIN_ID


def decode(flow: asnf.FlowRecord) -> tuple[str, dict[str, Any]] | None:
    """The kind of a record and its values; None for anything else."""
    extra = flow.extra
    for kind, keys in _KEYS.items():
        if keys[0][0] in extra:
            return kind, {name: _value(extra.get(key), how) for key, name, how in keys}
    return None


def _value(raw: int | float | str | None, how: int | float | str) -> Any:
    if how == "text":
        try:
            text = bytes.fromhex(str(raw)).rstrip(b"\0").decode("utf-8", "replace")
        except ValueError:
            return ""
        return _UNSAFE.sub("?", text)
    if not isinstance(raw, int) or raw < 0:
        return None
    if how == "mac":
        digits = f"{raw:012x}"
        return ":".join(digits[k : k + 2] for k in range(0, 12, 2))
    size = 4 if isinstance(how, float) else int(how)
    if raw == (1 << (8 * size)) - 1:  # the access point does not know it
        return None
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

    @property
    def title(self) -> str:
        return self.name or self.address

    @property
    def last(self) -> float:
        return float(self.minutes[-1]["at"]) if self.minutes else 0.0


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

    def add(self, other: Use) -> None:
        self.minutes += other.minutes
        self.signal_sum += other.signal_sum
        self.signal_low = min(self.signal_low, other.signal_low)
        self.signal_high = max(self.signal_high, other.signal_high)
        self.bytes += other.bytes
        self.airtime += other.airtime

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

    def forget(self, now: float) -> None:
        """Drop access points not heard for a day: taken out of service."""
        for address in [a for a, p in self.access_points.items() if p.last < now - 86400]:
            del self.access_points[address]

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
        if kind == "sys":
            self._start_minute(point, at, values)
            return
        if not point.minutes:
            return
        minute = point.minutes[-1]
        if kind == "cpu":
            _put(minute["cpu"], str(values["core"]), [values["busy"], values["peak"]])
        elif kind == "port":
            _put(minute["port"], values["port"], [values["rx_peak"], values["tx_peak"]])
        elif kind == "radio":
            self._radio(point, minute, at, values)
        elif kind == "wlan":
            _put(point.wlans, values["wlan"], values)
            _put(minute["wlan"], values["wlan"], values["clients"] or 0)
        else:
            self._client(point, at, values)

    def _start_minute(self, point: AccessPoint, at: float, values: dict[str, Any]) -> None:
        if values["name"]:
            point.name = values["name"]
        uptime = values["uptime"]
        if point.minutes and uptime is not None:
            before = point.minutes[-1]
            # Two minutes of slack: the clock of the access point and the
            # time a datagram takes are not exact.
            if before["up"] is not None and uptime + 120 < before["up"] + (at - before["at"]):
                point.starts.append(at - uptime)
        used = None
        if values["total"] and values["available"] is not None:
            used = round(100 * (1 - values["available"] / values["total"]))
        point.minutes.append(
            {
                "at": at,
                "up": uptime,
                "memory": used,
                "flowd": values["flowd"],
                "cpu": {},
                "port": {},
                "radio": {},
                "wlan": {},
            }
        )
        # Clients gone for longer than a step can be are forgotten.
        point.clients = {k: v for k, v in point.clients.items() if at - v[0] < LONGEST_STEP}

    def _radio(
        self, point: AccessPoint, minute: dict[str, Any], at: float, values: dict[str, Any]
    ) -> None:
        phy = values["phy"]
        before = point.radios.get(phy)
        _put(point.radios, phy, (at, values))
        if before is None or before[1]["mhz"] != values["mhz"]:
            return
        steps = {name: _step(before[1], values, name) for name in ("active", "busy", "tx", "rx")}
        active, busy = steps["active"], steps["busy"]
        if not active or busy is None or busy > active or at - before[0] > LONGEST_STEP:
            return
        own = min(busy, (steps["tx"] or 0) + (steps["rx"] or 0))
        _put(
            minute["radio"],
            phy,
            {
                "mhz": values["mhz"],
                "width": values["width"] or 20,
                "center": values["center"] or values["mhz"],
                "power": values["power"],
                "busy": round(100 * busy / active, 1),
                "own": round(100 * own / active, 1),
                "tx": round(100 * (steps["tx"] or 0) / active, 1),
            },
        )

    def _client(self, point: AccessPoint, at: float, values: dict[str, Any]) -> None:
        key = (values["wlan"], values["mac"])
        before = point.clients.get(key)
        if before is None and len(point.clients) >= MAX_CLIENTS:
            return
        point.clients[key] = (at, values)
        if values["signal"] is None or values["mac"] is None:
            return
        hour = int(at // 3600)
        if hour not in self.hours:
            self.hours[hour] = {}
            for old in [h for h in self.hours if h <= hour - KEEP_HOURS]:
                del self.hours[old]
        uses = self.hours[hour]
        use_key = (values["mac"], point.address, values["wlan"])
        use = uses.get(use_key)
        if use is None:
            if len(uses) >= MAX_CLIENTS:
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
        if before is not None and at - before[0] <= LONGEST_STEP:
            # A client that connected again starts its counters at zero.
            one.bytes = (_step(before[1], values, "rx") or 0) + (
                _step(before[1], values, "tx") or 0
            )
            one.airtime = _step(before[1], values, "airtime") or 0
        use.add(one)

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
            self.access_points[point.address] = point
        for hour, uses in stored["hours"]:
            self.hours[hour] = {(u[0], u[1], u[2]): Use(*u[3:]) for u in uses}


def _fields(use: Use) -> list[Any]:
    return [getattr(use, name) for name in Use.__slots__]


def _put(table: dict[str, Any], key: str, value: Any) -> None:
    if key in table or len(table) < MAX_PARTS:
        table[key] = value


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
            busy = [m["cpu"].get(core, [0])[0] or 0 for m in latest]
            if len(busy) == 10 and min(busy) >= BUSY_CORE:
                found.append(
                    Finding(
                        "core_now",
                        name | {"core": core, "busy": round(_mean(busy))},
                        True,
                        f"{point.address}-{core}",
                    )
                )
        starts = [at for at in point.starts if at > now - 86400]
        if starts:
            values = name | {"count": len(starts), "at": starts[-1]}
            found.append(Finding("restart", values, True, point.address))
    return found


def recommendations(monitor: Monitor, now: float) -> list[Finding]:
    """What the last day of all access points together suggests."""
    points = [p for p in monitor.access_points.values() if p.minutes]
    found = [finding for point in points for finding in _processor(point, now)]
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
            if (busy or 0) >= BUSY_CORE:
                full.setdefault(core, []).append(minute)
    if not full:
        return []
    core, minutes = max(full.items(), key=lambda item: len(item[1]))
    if len(minutes) < 5:
        return []
    others = _mean(
        busy or 0 for m in minutes for other, (busy, _) in m["cpu"].items() if other != core
    )
    flowd = _mean(m["flowd"] or 0 for m in minutes)
    key = "core_flowd" if flowd >= 30 else "core_one" if others < 50 else "core_all"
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
        for minutes in radios[point.address].values():
            full = [m for m in minutes if m["busy"] >= BUSY_AIR]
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
    radios = [(p, minutes) for p in points for minutes in _radio_minutes(p, now).values()]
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
    found: list[Finding] = []
    misplaced: dict[str, int] = {}
    for mac, places in uses.items():
        (address, wlan), use = max(places.items(), key=lambda item: item[1].minutes)
        if use.minutes < 60 or use.signal_high - use.signal_low > STILL:
            continue
        values = {
            "client": short(mac),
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
        for kind in ("client_place", "client_band", "client_weak")
        for f in [f for f in found if f.key == kind][:MAX_NAMED]
    ]
    shown += [
        Finding("power", {"name": titles.get(a, a), "count": count})
        for a, count in misplaced.items()
        if count >= 3
    ]
    return shown
