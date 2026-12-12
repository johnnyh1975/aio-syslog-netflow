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

Variants taken as well, each seen from real devices and unambiguous
(syslog-ng and rsyslog read them too):

- one space after PRI (``<13> Jan  5 …``);
- the month in any case (``JAN``);
- a Cisco sequence number and clock marker before the time
  (``123: *Jan  5 …``, ``.`` for a synchronised clock, ``*`` for not);
- a fraction of a second (``10:00:00.123``, Aruba's ``10:00:00,123``);
- a year, before the time (Cisco ASA ``Jan  5 2026 10:00:00``) or after it
  (Linksys ``Jan  5 10:00:00 2026``), which is then taken as it is;
- a colon after the time (Cisco ``10:00:00: host``);
- an RFC 3339 time instead (rsyslog's forwarding format
  ``2026-12-11T20:12:02.123+01:00``, also with a space for ``T`` and an
  offset without colon); without an offset it is read in the zone.

The tag may hold any printable character but ``:``, ``[`` and space:
``%ASA-6-302013``, ``sshd(pam_unix)``, UniFi's ``U7PG2,a1b2c3,v6.6.55``.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from ipaddress import IPv6Address
from zoneinfo import ZoneInfo

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_MONTH_NUMBER = {name.lower(): number for number, name in enumerate(_MONTHS, 1)}

#: The RFC's own form, checked first: most lines are of it, and it is
#: about twice as fast as the pattern for every variant below.
_CLASSIC = re.compile(
    r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) "
    # " 5" is the RFC's form; "05" and a lone "5" are common too.
    # A year after the time is the Linksys form, left to the full pattern.
    r"([ 0-3]\d|[1-9](?= )) (\d{2}):(\d{2}):(\d{2}) (?!\d{4} )",
    re.ASCII,
)
_HEADER = re.compile(
    r" ?(?:\d{1,10}: )?[*.]?"
    r"(?:"
    r"(?P<month>[A-Za-z]{3}) "
    # " 5" is the RFC's form; "05" and a lone "5" are common too.
    r"(?P<day>[ 0-3]\d|[1-9](?= ))(?: (?P<year>\d{4}))? "
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})(?:[.,](?P<fraction>\d{1,9}))?"
    r"(?: (?P<year_after>\d{4}))?:?"
    r"|(?P<iso>\d{4}-\d{2}-\d{2})[T ](?P<clock>\d{2}:\d{2}:\d{2})"
    r"(?:[.,](?P<iso_fraction>\d{1,9}))?(?P<offset>Z|[+-]\d{2}:?\d{2})?"
    r") ",
    re.ASCII,
)
_HOSTNAME = re.compile(r"[!-~]{1,255}(?= )", re.ASCII)
# Tag: printable ASCII without ":", "[" and "]". Pid: printable ASCII
# without "[", "\\" and "]". Hex ranges, so no range reads as a typo.
_TAG = re.compile(
    r"(?P<tag>[\x21-\x39\x3b-\x5a\x5c\x5e-\x7e]{1,48})"
    r"(?:\[(?P<pid>[\x21-\x5a\x5e-\x7e]{1,128})\])?: ?",
    re.ASCII,
)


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


def _pinned(stamp: datetime) -> datetime | None:
    """``stamp`` with a fixed offset where its zone is not a fixed rule (the
    host's local time could mean another instant tomorrow)."""
    if not isinstance(stamp.tzinfo, ZoneInfo | timezone):
        try:
            offset = stamp.utcoffset()
        except (ValueError, OverflowError):
            return None
        if offset is None:  # pragma: no cover - a tzinfo that knows no offset
            return None
        stamp = stamp.replace(tzinfo=timezone(offset))
    return stamp


def _convertible(stamp: datetime | None) -> datetime | None:
    """``stamp``, or None if a consumer converting it to UTC would fail
    (year 1 with a positive offset, year 9999 with a negative one)."""
    if stamp is None:
        return None
    try:
        stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return stamp


def _microseconds(fraction: str | None) -> int:
    """A fraction of a second as microseconds; digits beyond six are dropped."""
    return 0 if fraction is None else int(fraction[:6].ljust(6, "0"))


def _stated_year(
    year: int, month: int, day: int, clock: tuple[int, int, int, int], zone: tzinfo
) -> datetime | None:
    try:
        stamp = datetime(year, month, day, *clock, tzinfo=zone)
    except (ValueError, OverflowError):
        return None
    return _convertible(_pinned(stamp))


def _iso(
    date: str, clock: str, fraction: str | None, offset: str | None, zone: tzinfo
) -> datetime | None:
    """An RFC 3339 time in a legacy header; without an offset, in ``zone``."""
    text = f"{date}T{clock}"
    if fraction is not None:
        text += "." + fraction[:6]
    try:
        stamp = datetime.fromisoformat(text)
    except ValueError:
        return None
    if offset is None:
        return _convertible(_pinned(stamp.replace(tzinfo=zone)))
    if offset == "Z":
        return stamp.replace(tzinfo=UTC)
    sign = -1 if offset[0] == "-" else 1
    hours, minutes = int(offset[1:3]), int(offset[-2:])
    if hours > 23 or minutes > 59:
        return None
    zone_of_line = timezone(sign * timedelta(hours=hours, minutes=minutes))
    return _convertible(stamp.replace(tzinfo=zone_of_line))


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
    return _pinned(best[1])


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
    timestamp: datetime | None
    classic = _CLASSIC.match(text)
    if classic is not None:
        month_name, day_text, hour, minute, second = classic.groups()
        timestamp = _closest_year(
            _MONTH_NUMBER[month_name.lower()],
            int(day_text),
            int(hour),
            int(minute),
            int(second),
            received,
            zone,
        )
        if timestamp is None:
            return None
        return _rest(text, classic.end(), timestamp)
    header = _HEADER.match(text)
    if header is None:
        return None
    if header["iso"] is not None:
        timestamp = _iso(
            header["iso"], header["clock"], header["iso_fraction"], header["offset"], zone
        )
    else:
        month = _MONTH_NUMBER.get(header["month"].lower())
        if month is None:
            return None
        day = int(header["day"])
        clock = (
            int(header["hour"]),
            int(header["minute"]),
            int(header["second"]),
            _microseconds(header["fraction"]),
        )
        year = header["year"] or header["year_after"]
        if year is not None:
            timestamp = _stated_year(int(year), month, day, clock, zone)
        else:
            timestamp = _closest_year(month, day, *clock[:3], received, zone)
            if timestamp is not None and clock[3]:
                timestamp = timestamp.replace(microsecond=clock[3])
    if timestamp is None:
        return None
    return _rest(text, header.end(), timestamp)


def _rest(text: str, pos: int, timestamp: datetime) -> Envelope3164:
    """The host name, tag and message after the time stamp."""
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
