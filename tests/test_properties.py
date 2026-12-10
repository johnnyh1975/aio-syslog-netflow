"""Properties every parser and bound must keep, for any input Hypothesis finds.

The example tests next to each module pin known cases. These state the
rules themselves: what goes in well-formed comes out unchanged, any
chunking of a TCP stream gives the same messages, no input makes a
parser fail other than the way it documents, no bound is ever exceeded.
A nightly run repeats them with many more examples
(HYPOTHESIS_PROFILE=nightly, see conftest.py).
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv4Network, IPv6Address, ip_address
from zoneinfo import ZoneInfo

import pytest
from hypothesis import assume, given
from hypothesis import strategies as st

from aio_syslog_netflow._allowlist import Allowlist
from aio_syslog_netflow._budget import ENTRY_OVERHEAD, ByteRing
from aio_syslog_netflow._syslog.framing import TcpFramer
from aio_syslog_netflow._syslog.message import Format, decode_syslog
from aio_syslog_netflow._syslog.pri import split_pri
from aio_syslog_netflow._syslog.rfc3164 import parse_rfc3164
from aio_syslog_netflow._syslog.rfc5424 import (
    MAX_APP_NAME,
    MAX_HOSTNAME,
    MAX_MSGID,
    MAX_PROCID,
    parse_rfc5424,
)
from aio_syslog_netflow._transport import Transport

_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# --- strategies --------------------------------------------------------------

_PRINTUSASCII = st.characters(min_codepoint=33, max_codepoint=126)


def _token(max_size: int) -> st.SearchStrategy[str]:
    """A header field: PRINTUSASCII, never the NILVALUE on its own."""
    return st.text(_PRINTUSASCII, min_size=1, max_size=max_size).filter(lambda t: t != "-")


def _optional[T](strategy: st.SearchStrategy[T]) -> st.SearchStrategy[T | None]:
    return st.none() | strategy


_SD_NAME = st.text(
    st.characters(min_codepoint=33, max_codepoint=126, exclude_characters='=]" '),
    min_size=1,
    max_size=32,
)
_SD_VALUE = st.text(
    st.characters(codec="utf-8"),
    max_size=40,
)
_SD = st.dictionaries(
    _SD_NAME,
    st.dictionaries(_SD_NAME, st.lists(_SD_VALUE, min_size=1, max_size=3), max_size=4),
    max_size=4,
)

_TIMESTAMP = st.datetimes(
    min_value=datetime(1971, 1, 1),  # noqa: DTZ001 -- naive bounds, zone added below
    max_value=datetime(9998, 12, 31),  # noqa: DTZ001
    timezones=st.sampled_from(
        [UTC, timezone(timedelta(hours=1)), timezone(timedelta(hours=-9, minutes=-30))]
    ),
)


def _format_timestamp(value: datetime) -> str:
    text = value.isoformat(timespec="microseconds" if value.microsecond else "seconds")
    return text.replace("+00:00", "Z")


def _escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("]", "\\]")


def _format_sd(sd: dict[str, dict[str, list[str]]]) -> str:
    if not sd:
        return "-"
    return "".join(
        "["
        + sd_id
        + "".join(
            f' {name}="{_escape(value)}"' for name, values in params.items() for value in values
        )
        + "]"
        for sd_id, params in sd.items()
    )


# --- PRI ---------------------------------------------------------------------


@given(st.integers(0, 23), st.integers(0, 7), st.binary(max_size=40))
def test_pri_round_trips(facility: int, severity: int, rest: bytes) -> None:
    data = f"<{facility * 8 + severity}>".encode() + rest
    assert split_pri(data) == (facility, severity, len(data) - len(rest))


# --- RFC 5424 ----------------------------------------------------------------


@given(
    timestamp=_optional(_TIMESTAMP),
    hostname=_optional(_token(MAX_HOSTNAME)),
    app_name=_optional(_token(MAX_APP_NAME)),
    procid=_optional(_token(MAX_PROCID)),
    msgid=_optional(_token(MAX_MSGID)),
    sd=_SD,
    msg=st.text(st.characters(codec="utf-8"), max_size=80),
)
def test_rfc5424_round_trips(
    timestamp: datetime | None,
    hostname: str | None,
    app_name: str | None,
    procid: str | None,
    msgid: str | None,
    sd: dict[str, dict[str, list[str]]],
    msg: str,
) -> None:
    # A message that itself starts with a BOM loses it: the BOM marks UTF-8.
    assume(not msg.startswith("﻿"))
    header = " ".join(
        "-" if value is None else value
        for value in (
            None if timestamp is None else _format_timestamp(timestamp),
            hostname,
            app_name,
            procid,
            msgid,
        )
    )
    text = f"1 {header} {_format_sd(sd)}" + (f" {msg}" if msg else "")

    parsed = parse_rfc5424(text)

    assert parsed.timestamp == timestamp
    assert (parsed.hostname, parsed.app_name, parsed.procid, parsed.msgid) == (
        hostname,
        app_name,
        procid,
        msgid,
    )
    assert {
        k: {n: list(vs) for n, vs in v.items()} for k, v in parsed.structured_data.items()
    } == sd
    assert parsed.msg == msg


@given(
    st.integers(0, 191),
    _token(MAX_HOSTNAME),
    st.text(st.characters(codec="utf-8"), max_size=80),
)
def test_well_formed_rfc5424_decodes_without_problems(pri: int, hostname: str, msg: str) -> None:
    assume(not msg.startswith("﻿"))
    data = f"<{pri}>1 - {hostname} app - - - {msg}".encode()

    message, problems = decode_syslog(
        data, source="192.0.2.1", transport=Transport.UDP, received_at=0.0, zone=UTC
    )

    assert problems == []
    assert message.format is Format.RFC5424
    assert message.hostname == hostname
    assert message.msg == msg


# --- RFC 3164 ----------------------------------------------------------------

_TAG = st.text(
    st.sampled_from("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./-"),
    min_size=1,
    max_size=48,
)
_PID = st.text(
    st.characters(min_codepoint=33, max_codepoint=126, exclude_characters="[\\]"),
    min_size=1,
    max_size=20,
)
_HOST = st.text(_PRINTUSASCII, min_size=1, max_size=64).filter(
    lambda h: not h.endswith(":") and "[" not in h
)


@given(
    month=st.integers(1, 12),
    day=st.integers(1, 28),
    hour=st.integers(0, 23),
    minute=st.integers(0, 59),
    second=st.integers(0, 59),
    hostname=_HOST,
    tag=_TAG,
    pid=st.none() | _PID,
    msg=st.text(st.characters(codec="utf-8"), max_size=80),
    received=st.datetimes(
        min_value=datetime(1971, 1, 1),  # noqa: DTZ001
        max_value=datetime(9998, 1, 1),  # noqa: DTZ001
        timezones=st.just(UTC),
    ),
)
def test_rfc3164_round_trips(
    month: int,
    day: int,
    hour: int,
    minute: int,
    second: int,
    hostname: str,
    tag: str,
    pid: str | None,
    msg: str,
    received: datetime,
) -> None:
    # "tag: msg" swallows one space after the colon; a message that starts
    # with a space would lose it, so the generator does not offer one.
    assume(not msg.startswith(" "))
    header = f"{_MONTHS[month - 1]} {day:2d} {hour:02d}:{minute:02d}:{second:02d}"
    tag_text = tag if pid is None else f"{tag}[{pid}]"
    text = f"{header} {hostname} {tag_text}: {msg}"

    parsed = parse_rfc3164(text, received=received, zone=UTC)

    assert parsed is not None
    assert (parsed.hostname, parsed.app_name, parsed.procid, parsed.msg) == (
        hostname,
        tag,
        pid,
        msg,
    )
    stamp = parsed.timestamp
    assert (stamp.month, stamp.day, stamp.hour, stamp.minute, stamp.second) == (
        month,
        day,
        hour,
        minute,
        second,
    )
    # The closest year is never more than half a year (plus a day) away.
    assert abs(stamp - received) <= timedelta(days=184)


_ZONES = st.sampled_from(
    [UTC, ZoneInfo("Europe/Berlin"), ZoneInfo("Pacific/Kiritimati"), ZoneInfo("Etc/GMT+12")]
)


@given(
    st.sampled_from(_MONTHS),
    st.text("0123456789 ", min_size=1, max_size=2),
    st.text(max_size=60),
    st.datetimes(timezones=st.just(UTC)),
    _ZONES,
)
def test_rfc3164_never_raises(
    month: str, day: str, rest: str, received: datetime, zone: ZoneInfo
) -> None:
    """A header that matches, or nearly does, at any arrival time in any zone."""
    for text in (f"{month} {day} 12:00:00 {rest}", rest):
        parsed = parse_rfc3164(text, received=received, zone=zone)
        if parsed is not None:
            assert abs(parsed.timestamp - received) <= timedelta(days=366)


# --- TCP framing -------------------------------------------------------------

# A line-framed message ends at a line feed or a NUL, so holds neither.
_LINE = st.binary(min_size=1, max_size=120).filter(
    lambda m: (
        b"\n" not in m
        and b"\x00" not in m
        and m[:1] not in b"\r0123456789"
        and not m.endswith(b"\r")
    )
)


@given(st.lists(_LINE, max_size=6), st.integers(1, 50))
def test_lf_framed_messages_round_trip_in_any_chunking(messages: list[bytes], step: int) -> None:
    stream = b"".join(m + b"\n" for m in messages)
    framer = TcpFramer()
    out: list[bytes] = []
    for start in range(0, len(stream), step):
        out += framer.feed(stream[start : start + step])
    assert out == messages
    assert framer.buffered == 0


@given(
    st.lists(st.tuples(st.booleans(), _LINE), max_size=6),
    st.integers(1, 50),
)
def test_mixed_framing_round_trips(frames: list[tuple[bool, bytes]], step: int) -> None:
    stream = b"".join(
        str(len(m)).encode() + b" " + m if counted else m + b"\n" for counted, m in frames
    )
    framer = TcpFramer()
    out: list[bytes] = []
    for start in range(0, len(stream), step):
        out += framer.feed(stream[start : start + step])
    assert out == [m for _, m in frames]


@given(st.lists(st.binary(max_size=80), max_size=20))
def test_framer_buffer_stays_bounded(chunks: list[bytes]) -> None:
    max_message = 64
    framer = TcpFramer(max_message=max_message)
    for chunk in chunks:
        messages = framer.feed(chunk)
        assert all(len(m) <= max_message for m in messages)
        # One unfinished message plus its length prefix ("65535 ") at most.
        assert framer.buffered <= max_message + 6
        if framer.error is not None:  # the connection would be closed here
            return


@given(st.lists(_LINE, min_size=1, max_size=6), st.binary(max_size=40))
def test_messages_before_garbage_survive(messages: list[bytes], garbage: bytes) -> None:
    """Whatever follows, the frames completed before it are delivered."""
    framer = TcpFramer()
    out = framer.feed(b"".join(m + b"\n" for m in messages) + garbage)
    assert out[: len(messages)] == messages


# --- Allowlist ---------------------------------------------------------------

_V4_NETWORK = st.builds(
    lambda address, prefix: IPv4Network(f"{IPv4Address(address)}/{prefix}", strict=False),
    st.integers(0, 2**32 - 1),
    st.integers(8, 32),
)
_V4_ADDRESS = st.builds(IPv4Address, st.integers(0, 2**32 - 1))


@given(st.lists(_V4_NETWORK, min_size=1, max_size=5), _V4_ADDRESS)
def test_allowlist_matches_ipaddress(networks: list[IPv4Network], address: IPv4Address) -> None:
    allowlist = Allowlist(str(n) for n in networks)
    expected = address if any(address in n for n in networks) else None

    assert allowlist.accepts(str(address)) == expected
    # The same sender seen on a dual-stack socket.
    assert allowlist.accepts(f"::ffff:{address}") == expected


@given(st.lists(_V4_NETWORK, min_size=1, max_size=5))
def test_mapped_entries_equal_plain_ones(networks: list[IPv4Network]) -> None:
    mapped = [f"::ffff:{n.network_address}/{n.prefixlen + 96}" for n in networks]
    plain = Allowlist(str(n) for n in networks)
    via_v6 = Allowlist(mapped)
    for network in networks:
        for probe in (network.network_address, network.broadcast_address):
            assert (probe in plain) == (probe in via_v6)


@given(st.text(max_size=60))
def test_allowlist_accepts_never_raises(host: str) -> None:
    allowlist = Allowlist(["192.0.2.0/24", "2001:db8::/32"])
    result = allowlist.accepts(host)
    assert result is None or isinstance(result, IPv4Address | IPv6Address)
    if result is not None:
        assert result == ip_address(result.compressed)


# --- ByteRing ----------------------------------------------------------------


@given(
    st.integers(ENTRY_OVERHEAD, 4096),
    st.lists(st.one_of(st.integers(0, 2000), st.none()), max_size=60),
)
def test_byte_ring_keeps_its_bound_and_order(max_bytes: int, ops: list[int | None]) -> None:
    """``int`` pushes an entry of that size, ``None`` pops one."""
    ring: ByteRing[int] = ByteRing(max_bytes)
    model: list[tuple[int, int]] = []
    counter = 0
    for op in ops:
        if op is None:
            if model:
                assert ring.pop() == model.pop(0)[0]
            else:
                with pytest.raises(IndexError):
                    ring.pop()
        else:
            counter += 1
            fits = sum(c for _, c in model) + op + ENTRY_OVERHEAD <= max_bytes
            assert ring.push(counter, op) is fits
            if fits:
                model.append((counter, op + ENTRY_OVERHEAD))
        assert ring.used_bytes == sum(c for _, c in model) <= max_bytes
        assert len(ring) == len(model)
    assert ring.clear() == len(model)
    assert ring.used_bytes == 0
