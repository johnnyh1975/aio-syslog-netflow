"""SFOS lines: their fields, their format and their time stamp.

A Sophos Firewall sends key=value pairs right after PRI, with no RFC 3164
or RFC 5424 header, so the message arrives with ``format=none`` and the
whole line in ``msg``. This module splits that line (see
:mod:`.tokenize`) and reads what the line says about itself:

- **Standard format** ("Standard syslog protocol", formerly "Central
  Reporting Format"): the line starts with ``device_name=``; the time is
  ``timestamp="2026-12-11T20:12:02+0100"``.
- **Legacy format** ("Device standard format"): the line starts with
  ``device="…"``, then ``date=`` and ``time=``. Sophos documents the
  value as ``SFW``; SFOS 22.0.3 (a real capture, December 2026) sends
  something else there, so the value is not checked. The time is
  ``date=`` and ``time=`` in the firewall's
  zone, named by an abbreviation in ``timezone=`` that is not a zone a
  program can look up. It is read in the subscription's time zone.

Field names stay as the line has them, in both formats. A legacy line
also gets the standard name of each field whose mapping real lines of
one firewall in both formats confirm (SFOS 22.0.3, December 2026:
``priority`` is also ``severity``, ``sent_bytes`` also ``bytes_sent``,
see LEGACY_NAMES), so presets and rules written for the standard format
work on both. Like the standard format, which leaves empty fields out,
an empty legacy value gets no standard name.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from types import MappingProxyType
from typing import Final, Literal
from zoneinfo import ZoneInfo

from ..errors import ParseError
from .tokenize import tokenize

#: The two line formats SFOS sends.
type SfosFormat = Literal["standard", "legacy"]

_TIMESTAMP: Final = re.compile(
    r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)([+-])(\d\d):?([0-5]\d)", re.ASCII
)
_DATE: Final = re.compile(r"(\d{4})-(\d\d)-(\d\d)", re.ASCII)
_TIME: Final = re.compile(r"(\d\d):(\d\d):(\d\d)", re.ASCII)


#: Legacy name -> standard name, each pair seen with the same kind of
#: value in real lines of both formats (tests/corpus/sophos and
#: tests/corpus/sophos-legacy). ``device`` and the legacy ``timestamp``
#: (epoch seconds in SSL lines, not the standard ISO time) are not mapped.
LEGACY_NAMES: Final = MappingProxyType(
    {
        "priority": "severity",
        "device_id": "device_serial_id",
        "sent_pkts": "packets_sent",
        "recv_pkts": "packets_received",
        "sent_bytes": "bytes_sent",
        "recv_bytes": "bytes_received",
        "src_country_code": "src_country",
        "dst_country_code": "dst_country",
        "srczonetype": "src_zone_type",
        "srczone": "src_zone",
        "dstzonetype": "dst_zone_type",
        "dstzone": "dst_zone",
        "tran_src_ip": "src_trans_ip",
        "connevent": "con_event",
        "connid": "con_id",
        "hb_health": "hb_status",
        "appresolvedby": "app_resolved_by",
        "application": "app_name",
        "application_risk": "app_risk",
        "application_technology": "app_technology",
        "application_category": "app_category",
        "category": "http_category",
        "category_type": "http_category_type",
        "status_code": "http_status",
    }
)


@dataclass(frozen=True, slots=True)
class Parsed:
    """What an SFOS line holds besides its text."""

    fields: MappingProxyType[str, str]
    kind: SfosFormat
    #: The line's own time, or None if it has none that can be read.
    timestamp: datetime | None
    #: Repeated keys that were left out (the first value wins).
    duplicates: int
    #: The line broke a rule further on (cut short, over a limit): these
    #: are the fields that could be read.
    partial: bool = False
    #: Fields whose key came more than once in the line (for a legacy
    #: line with their standard names too): the first value is kept, and
    #: it may be text the firewall logged rather than its own field.
    repeated: frozenset[str] = frozenset()


def parse_sfos(text: str, zone: tzinfo) -> Parsed:
    """The fields of one SFOS line; ``zone`` dates legacy lines.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for text that is not
    an SFOS line.
    """
    tokens = tokenize(text)
    fields = tokens.fields
    repeated = tokens.repeated
    first = next(iter(fields))
    kind: SfosFormat
    if first == "device_name":
        kind = "standard"
        stamp = _standard_time(fields.get("timestamp"))
    elif _legacy(fields):
        kind = "legacy"
        stamp = _legacy_time(fields.get("date"), fields.get("time"), zone)
        clashes = _clashes(fields)
        fields = _with_standard_names(fields)
        if repeated or clashes:
            repeated = (
                repeated
                | clashes
                | {
                    standard
                    for name in repeated
                    if (standard := LEGACY_NAMES.get(name)) is not None
                }
            )
    else:
        raise ParseError(
            "not an SFOS line: it starts with neither device_name= nor device= date= time="
        )
    return Parsed(fields, kind, stamp, tokens.duplicates, tokens.partial, repeated)


def sfos_kind(fields: Mapping[str, str]) -> SfosFormat | None:
    """ "standard", "legacy", or None for fields not from an SFOS line."""
    first = next(iter(fields), None)
    if first == "device_name":
        return "standard"
    if _legacy(fields):
        return "legacy"
    return None


def _with_standard_names(fields: MappingProxyType[str, str]) -> MappingProxyType[str, str]:
    """``fields`` and, after them, the standard name of every non-empty
    legacy field that has one and is not already in the line."""
    added = {
        standard: value
        for name, value in fields.items()
        if value and (standard := LEGACY_NAMES.get(name)) is not None and standard not in fields
    }
    return MappingProxyType({**fields, **added}) if added else fields


def _clashes(fields: Mapping[str, str]) -> frozenset[str]:
    """The standard names a legacy line carries as pairs of their own
    beside a legacy field of another value. A legacy line has no such
    pairs, so one came from text the firewall logged (a user name of
    ``x" severity="Critical``) and the field is not to be trusted."""
    return frozenset(
        standard
        for name, value in fields.items()
        if value
        and (standard := LEGACY_NAMES.get(name)) is not None
        and standard in fields
        and fields[standard] != value
    )


def _legacy(fields: Mapping[str, str]) -> bool:
    """``device=`` first, then ``date=`` and ``time=`` (or the documented
    ``device="SFW"``)."""
    keys = iter(fields)
    if next(keys, None) != "device":
        return False
    return fields["device"] == "SFW" or (next(keys, None) == "date" and next(keys, None) == "time")


def _standard_time(value: str | None) -> datetime | None:
    if value is None:
        return None
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        return None
    year, month, day, hour, minute, second, sign, off_h, off_m = match.groups()
    offset = timedelta(hours=int(off_h), minutes=int(off_m))
    try:
        stamp = datetime(
            int(year),
            int(month),
            int(day),
            int(hour),
            int(minute),
            int(second),
            tzinfo=timezone(-offset if sign == "-" else offset),
        )
    except ValueError:  # 2026-02-30, 25:00, an offset of 24 hours or more
        return None
    return _usable(stamp)


def _legacy_time(date: str | None, time: str | None, zone: tzinfo) -> datetime | None:
    if date is None or time is None:
        return None
    day = _DATE.fullmatch(date)
    clock = _TIME.fullmatch(time)
    if day is None or clock is None:
        return None
    year, month, date_of_month = (int(part) for part in day.groups())
    hour, minute, second = (int(part) for part in clock.groups())
    try:
        stamp = datetime(year, month, date_of_month, hour, minute, second, tzinfo=zone)
    except ValueError:
        return None
    if not isinstance(zone, ZoneInfo | timezone):
        # A tzinfo that is not a fixed rule (the host's local time) could
        # mean another instant tomorrow; pin the offset it has now, as
        # RFC 3164 time stamps are.
        try:
            offset = stamp.utcoffset()
        except (ValueError, OverflowError):
            return None
        if offset is None:  # pragma: no cover - a tzinfo that knows no offset
            return None
        stamp = stamp.replace(tzinfo=timezone(offset))
    return _usable(stamp)


def _usable(stamp: datetime) -> datetime | None:
    """``stamp``, or None if a consumer converting it to UTC would fail
    (year 1 with a positive offset, year 9999 with a negative one)."""
    try:
        stamp.astimezone(UTC)
    except (ValueError, OverflowError):
        return None
    return stamp
