"""The BSD syslog header (RFC 3164), recognised only where it is unambiguous.

RFC 3164 describes practice rather than prescribing it, and devices
differ: some leave out the host name, some send no header at all (Sophos
firewalls send ``key=value`` pairs right after PRI). A header is
therefore taken only if it starts with a well-formed ``Mmm dd hh:mm:ss``;
otherwise :func:`parse_rfc3164` returns ``None`` and the text stays as it
is.

The timestamp has neither year nor time zone. The zone is the consumer's
setting; the year is the one that puts the timestamp closest to the time
the message arrived, which handles New Year's Eve in both directions.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from ipaddress import IPv6Address
from zoneinfo import ZoneInfo

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_HEADER = re.compile(
    r"(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    # " 5" is the RFC's form; "05" and a lone "5" are common too.
    r"(?P<day>[ 0-3]\d|[1-9](?= )) (?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2}) ",
    re.ASCII,
)
_HOSTNAME = re.compile(r"[!-~]{1,255}(?= )", re.ASCII)
_TAG = re.compile(r"(?P<tag>[A-Za-z0-9_./-]{1,48})(?:\[(?P<pid>[!-Z^-~]{1,128})\])?: ?", re.ASCII)


@dataclass(frozen=True, slots=True)
class Envelope3164:
    timestamp: datetime
    hostname: str | None
    app_name: str | None
    procid: str | None
    msg: str


#: A timestamp further from the arrival than this is not believed: it can
#: only come from a 29 February two years off, or from a broken clock.
_MAX_DISTANCE = timedelta(days=366)


def _closest_year(
    month: int, day: int, hour: int, minute: int, second: int, received: datetime, zone: tzinfo
) -> datetime | None:
    best: tuple[timedelta, datetime] | None = None
    try:
        local = received.astimezone(zone)
        for year in (local.year - 1, local.year, local.year + 1):
            try:
                candidate = datetime(year, month, day, hour, minute, second, tzinfo=zone)
                distance = abs(candidate - local)
            except (ValueError, OverflowError):  # 29 February, 31 April, year 0 or 10000
                continue
            if distance <= _MAX_DISTANCE and (best is None or distance < best[0]):
                best = (distance, candidate)
    except (OverflowError, ValueError):  # the ends of the datetime or time_t range
        return None
    if best is None:
        return None
    stamp = best[1]
    if not isinstance(zone, ZoneInfo | timezone):
        # A tzinfo that is not a fixed rule (the host's local time) could
        # mean another instant tomorrow; pin the offset it has now.
        offset = stamp.utcoffset()
        if offset is None:  # pragma: no cover - a tzinfo that knows no offset
            return None
        stamp = stamp.replace(tzinfo=timezone(offset))
    return stamp


def _is_ipv6(text: str) -> bool:
    try:
        IPv6Address(text)
    except ValueError:
        return False
    return True


def parse_rfc3164(text: str, *, received: datetime, zone: tzinfo) -> Envelope3164 | None:
    """The header of ``text`` (after PRI), or ``None`` if it has none that is well-formed.

    ``received`` must be timezone-aware.
    """
    header = _HEADER.match(text)
    if header is None:
        return None
    timestamp = _closest_year(
        _MONTHS.index(header["month"]) + 1,
        int(header["day"]),
        int(header["hour"]),
        int(header["minute"]),
        int(header["second"]),
        received,
        zone,
    )
    if timestamp is None:
        return None
    pos = header.end()
    hostname: str | None = None
    host = _HOSTNAME.match(text, pos)
    # "host: msg" without a host name reads as a tag, not as a host --
    # unless it is an IPv6 address that happens to end in "::".
    if (
        host is not None
        and "[" not in host.group()
        and (not host.group().endswith(":") or _is_ipv6(host.group()))
    ):
        hostname = host.group()
        pos = host.end() + 1
    app_name = procid = None
    tag = _TAG.match(text, pos)
    if tag is not None:
        app_name, procid = tag["tag"], tag["pid"]
        pos = tag.end()
    return Envelope3164(
        timestamp=timestamp, hostname=hostname, app_name=app_name, procid=procid, msg=text[pos:]
    )
