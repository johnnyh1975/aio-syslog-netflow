"""The NetFlow v5 parser, the uptime clock and the decoder, without sockets."""

from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow._netflow.clock import absolute_time, uptime_delta_ms
from aio_syslog_netflow._netflow.decoder import NetflowDecoder, Refusal
from aio_syslog_netflow._netflow.sequence import Numbering
from aio_syslog_netflow._netflow.v5 import CLOCK_TOLERANCE, MAX_LENGTH, parse_v5, parse_v5_header
from aio_syslog_netflow.errors import ParseError

from .netflow import EXPORT_SECS, v5_export, v5_record

EXPORTER = "192.0.2.1"
#: When the exports in these tests arrive: shortly after the exporter sent them.
ARRIVED = EXPORT_SECS + 1.5


def parse(data: bytes) -> list[asnf.FlowRecord]:
    return parse_v5(data, exporter=EXPORTER, received_at=ARRIVED)[1]


def test_every_field_of_a_record() -> None:
    data = v5_export(
        [
            v5_record(
                src="192.0.2.10",
                dst="198.51.100.20",
                next_hop="203.0.113.1",
                input_if=3,
                output_if=4,
                packets=12,
                octets=3456,
                first=7_000,
                last=9_500,
                src_port=50_123,
                dst_port=53,
                tcp_flags=0,
                protocol=17,
                tos=0xB8,
                src_as=64_496,
                dst_as=64_511,
                src_mask=24,
                dst_mask=16,
            )
        ],
        uptime=10_000,
        nsecs=250_000_000,
        engine_type=1,
        engine_id=2,
    )
    (flow,) = parse(data)
    assert flow == asnf.FlowRecord(
        received_at=ARRIVED,
        exporter=EXPORTER,
        observation_domain=0x0102,
        version=5,
        src="192.0.2.10",
        dst="198.51.100.20",
        src_port=50_123,
        dst_port=53,
        protocol=17,
        packets=12,
        bytes=3456,
        start=EXPORT_SECS + 0.25 - 3.0,
        end=EXPORT_SECS + 0.25 - 0.5,
        input_if=3,
        output_if=4,
        tcp_flags=0,
        tos=0xB8,
        sampling_rate=None,
        extra={
            "ipNextHopIPv4Address": "203.0.113.1",
            "bgpSourceAsNumber": 64_496,
            "bgpDestinationAsNumber": 64_511,
            "sourceIPv4PrefixLength": 24,
            "destinationIPv4PrefixLength": 16,
        },
    )


def test_thirty_records_in_order() -> None:
    data = v5_export([v5_record(src_port=port) for port in range(1, 31)])
    assert len(data) == MAX_LENGTH
    assert [f.src_port for f in parse(data)] == list(range(1, 31))


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (v5_export()[:23], "shorter than its header"),
        (v5_export(version=9), "NetFlow version 9 is not version 5"),
        (v5_export([v5_record()] * 31), "claims 31 records"),
        (v5_export([v5_record()], count=2), "2 records take 120"),
        (v5_export()[:-1], "of 71 bytes"),
    ],
)
def test_a_datagram_short_of_its_header_is_refused(data: bytes, reason: str) -> None:
    with pytest.raises(ParseError, match=reason):
        parse(data)


def test_an_export_of_no_records_is_valid() -> None:
    header, flows = parse_v5(
        v5_export([], count=0, sequence=9), exporter=EXPORTER, received_at=ARRIVED
    )
    assert (header.count, header.flow_sequence, flows) == (0, 9, [])


@pytest.mark.parametrize("padding", [1, 3, 48, 200])
def test_bytes_after_the_last_record_are_padding(padding: int) -> None:
    data = v5_export([v5_record(src_port=1), v5_record(src_port=2)]) + bytes(padding)
    header, flows = parse_v5(data, exporter=EXPORTER, received_at=ARRIVED)
    assert header.trailing_bytes == padding
    assert [flow.src_port for flow in flows] == [1, 2]
    assert parse_v5_header(v5_export()).trailing_bytes == 0


def test_an_exporter_clock_far_off_is_replaced_by_the_arrival_time() -> None:
    data = v5_export([v5_record(first=7_000, last=9_500)], uptime=10_000)
    for arrived in (EXPORT_SECS + CLOCK_TOLERANCE, EXPORT_SECS - CLOCK_TOLERANCE):
        (flow,) = parse_v5(data, exporter=EXPORTER, received_at=arrived)[1]
        assert (flow.start, flow.end) == (EXPORT_SECS - 3.0, EXPORT_SECS - 0.5)
    for arrived in (EXPORT_SECS + CLOCK_TOLERANCE + 1, EXPORT_SECS - CLOCK_TOLERANCE - 1):
        (flow,) = parse_v5(data, exporter=EXPORTER, received_at=arrived)[1]
        assert (flow.start, flow.end) == (arrived - 3.0, arrived - 0.5)


def test_header_fields() -> None:
    header = parse_v5_header(
        v5_export(sequence=4711, engine_type=3, engine_id=7, sampling=0x4000 | 100, nsecs=5)
    )
    assert (header.count, header.flow_sequence, header.observation_domain) == (1, 4711, 0x0307)
    # The mode bits are not part of the interval.
    assert header.sampling_rate == 100
    assert header.export_time == EXPORT_SECS + 5e-9


def test_sampling_mode_without_an_interval_is_no_sampling() -> None:
    assert parse_v5_header(v5_export(sampling=0x4000)).sampling_rate is None


@pytest.mark.parametrize("nsecs", [1_000_000_000, 0xFFFFFFFF])
def test_undefined_nanoseconds_leave_whole_seconds(nsecs: int) -> None:
    assert parse_v5_header(v5_export(nsecs=nsecs)).export_time == EXPORT_SECS


def test_every_record_carries_the_sampling_rate() -> None:
    flows = parse(v5_export([v5_record(), v5_record()], sampling=64))
    assert [f.sampling_rate for f in flows] == [64, 64]


# --- uptime clock ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("later", "earlier", "delta"),
    [
        (10_000, 9_000, 1_000),
        (9_000, 10_000, -1_000),
        # The counter wrapped between the two stamps.
        (1_000, 2**32 - 1_000, 2_000),
        (2**32 - 1_000, 1_000, -2_000),
        # Far back is the past, up to an hour short of a wrap (49.7 days);
        # ahead of the export at most an hour.
        (2**31, 0, 2**31),
        (0, 3_600_000, -3_600_000),
        (0, 3_600_001, 2**32 - 3_600_001),
    ],
)
def test_uptime_differences_across_the_wrap(later: int, earlier: int, delta: int) -> None:
    assert uptime_delta_ms(later, earlier) == delta


def test_a_flow_that_started_before_the_counter_wrapped() -> None:
    (flow,) = parse(v5_export([v5_record(first=2**32 - 2_000, last=500)], uptime=1_000))
    assert flow.start == EXPORT_SECS - 3.0
    assert flow.end == EXPORT_SECS - 0.5


def test_a_stamp_just_after_the_header_stays_close() -> None:
    assert absolute_time(10_005, 10_000, 100.0) == pytest.approx(100.005)


# --- decoder -----------------------------------------------------------------------


def decode(decoder: NetflowDecoder, data: bytes) -> object:
    return decoder.decode(data, exporter=EXPORTER, received_at=ARRIVED)


@pytest.mark.parametrize(
    ("data", "refusal"),
    [
        (b"", Refusal.MALFORMED),
        (b"\x00", Refusal.MALFORMED),
        (b"\x00\x07" + bytes(30), Refusal.UNSUPPORTED_VERSION),
        (b"\x00\x01" + bytes(30), Refusal.UNSUPPORTED_VERSION),
        # An IPFIX header that says the message has no length.
        (b"\x00\x0a" + bytes(30), Refusal.MALFORMED),
        (v5_export()[:-1], Refusal.MALFORMED),
    ],
)
def test_datagrams_without_flows_say_why(data: bytes, refusal: Refusal) -> None:
    assert decode(NetflowDecoder(), data) is refusal


def test_the_decoder_reports_padding_and_a_clock_far_off() -> None:
    decoder = NetflowDecoder()
    padded = decoder.decode(v5_export() + bytes(4), exporter=EXPORTER, received_at=ARRIVED)
    assert (padded.trailing_bytes, padded.clock_off) == (4, False)  # type: ignore[union-attr]
    late = decoder.decode(v5_export(sequence=1), exporter=EXPORTER, received_at=ARRIVED + 2e5)
    assert (late.trailing_bytes, late.clock_off) == (0, True)  # type: ignore[union-attr]


def test_the_decoder_follows_sequence_numbers() -> None:
    decoder = NetflowDecoder()
    for sequence, count in ((88, 2), (90, 3), (93, 4), (97, 3)):  # teaches "flows"
        decode(decoder, v5_export([v5_record()] * count, sequence=sequence))
    first = decode(decoder, v5_export([v5_record()] * 3, sequence=100))
    later = decode(decoder, v5_export([v5_record()] * 2, sequence=110))
    assert (first.missing, later.missing) == (0, 7)  # type: ignore[attr-defined]
    assert later.numbering is Numbering.FLOWS  # type: ignore[attr-defined]
    assert later.version == 5  # type: ignore[attr-defined]
    assert len(later.records) == 2  # type: ignore[attr-defined]
    assert len(decoder.tracker) == 1


# --- properties --------------------------------------------------------------------


def _flows_or_parse_error(data: bytes) -> None:
    try:
        flows = parse(data)
    except ParseError:
        return
    assert 0 <= len(flows) <= 30


@given(st.binary(max_size=MAX_LENGTH + 100))
def test_any_bytes_give_flows_or_a_parse_error(data: bytes) -> None:
    _flows_or_parse_error(data)


@given(st.integers(0, 40), st.binary(max_size=MAX_LENGTH + 100))
def test_any_v5_header_gives_flows_or_a_parse_error(count: int, rest: bytes) -> None:
    _flows_or_parse_error(b"\x00\x05" + count.to_bytes(2) + rest)


_u8 = st.integers(0, 0xFF)
_u16 = st.integers(0, 0xFFFF)
_u32 = st.integers(0, 0xFFFFFFFF)
_ipv4 = st.ip_addresses(v=4).map(str)

_records = st.fixed_dictionaries(
    {
        "src": _ipv4,
        "dst": _ipv4,
        "next_hop": _ipv4,
        "input_if": _u16,
        "output_if": _u16,
        "packets": _u32,
        "octets": _u32,
        "first": _u32,
        "last": _u32,
        "src_port": _u16,
        "dst_port": _u16,
        "tcp_flags": _u8,
        "protocol": _u8,
        "tos": _u8,
        "src_as": _u16,
        "dst_as": _u16,
        "src_mask": _u8,
        "dst_mask": _u8,
    }
)


@given(st.lists(_records, min_size=1, max_size=30), _u32, _u32)
def test_records_come_back_field_by_field(
    records: list[dict[str, object]], uptime: int, sequence: int
) -> None:
    data = v5_export([v5_record(**r) for r in records], uptime=uptime, sequence=sequence)  # type: ignore[arg-type]
    flows = parse(data)
    for record, flow in zip(records, flows, strict=True):
        assert (flow.src, flow.dst, flow.extra["ipNextHopIPv4Address"]) == (
            record["src"],
            record["dst"],
            record["next_hop"],
        )
        assert (flow.packets, flow.bytes, flow.src_port, flow.dst_port) == (
            record["packets"],
            record["octets"],
            record["src_port"],
            record["dst_port"],
        )
        assert (flow.protocol, flow.tcp_flags, flow.tos) == (
            record["protocol"],
            record["tcp_flags"],
            record["tos"],
        )
        # Every stamp lands within a wrap (49.7 days) before the export and
        # an hour after it; a float this large near 1.8e9 seconds is exact
        # only to about 1e-6.
        assert flow.start is not None
        assert -(2**32) / 1000 <= flow.start - EXPORT_SECS <= 3_600 + 1e-3
