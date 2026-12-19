"""NetFlow v9 and IPFIX exports, decoded into flow records.

Addresses are from the documentation ranges of RFC 5737 and RFC 3849.
"""

from __future__ import annotations

import socket
import struct

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aio_syslog_netflow._netflow import ipfix as module
from aio_syslog_netflow._netflow.decoder import Export, NetflowDecoder, Refusal
from aio_syslog_netflow._netflow.elements import ELEMENTS
from aio_syslog_netflow._netflow.ipfix import (
    MAX_SAMPLERS,
    MAX_SETS,
    MAX_TEMPLATE_AGE,
    MAX_TEMPLATE_FIELDS,
    TemplateDecoder,
    TemplateExport,
    parse_template_header,
)
from aio_syslog_netflow._netflow.sequence import Numbering
from aio_syslog_netflow._vendor.netflume.parse import decode_value
from aio_syslog_netflow.errors import ParseError

from .netflow import (
    EXPORT_SECS,
    FLOW_FIELDS,
    Field,
    a_set,
    flow,
    ipfix,
    options_template,
    template,
    v9,
)

EXPORTER = "192.0.2.1"
RECEIVED = EXPORT_SECS + 0.25
V6_SRC, V6_DST = "2001:db8::10", "2001:db8::20"


def parse(decoder: TemplateDecoder, data: bytes, received_at: float = RECEIVED) -> TemplateExport:
    return decoder.decode(data, exporter=EXPORTER, received_at=received_at)


def export(decoder: NetflowDecoder, data: bytes) -> Export:
    result = decoder.decode(data, exporter=EXPORTER, received_at=RECEIVED)
    assert isinstance(result, Export)
    return result


def u(value: int, size: int) -> bytes:
    return value.to_bytes(size)


def v4(address: str) -> bytes:
    return socket.inet_aton(address)


def v6(address: str) -> bytes:
    return socket.inet_pton(socket.AF_INET6, address)


def records(fields: list[Field], *payloads: bytes, template_id: int = 256) -> TemplateExport:
    """The records of one IPFIX message carrying a template and its data."""
    data = ipfix([template(template_id, fields), a_set(template_id, b"".join(payloads))])
    return parse(TemplateDecoder(), data)


# --- the flow record --------------------------------------------------------


def test_an_ipfix_flow_becomes_a_flow_record() -> None:
    result = records(FLOW_FIELDS, flow(), flow(dst_port=53, protocol=17))
    first, second = result.records
    assert (first.src, first.dst, first.src_port, first.dst_port) == (
        "192.0.2.10", "198.51.100.20", 50_000, 443,
    )  # fmt: skip
    assert (first.protocol, first.packets, first.bytes) == (6, 10, 1500)
    assert (first.input_if, first.output_if, first.tcp_flags, first.tos) == (1, 2, 0x18, 0)
    assert (first.start, first.end) == (EXPORT_SECS - 2.0, EXPORT_SECS - 0.5)
    assert (first.version, first.exporter, first.observation_domain) == (10, EXPORTER, 0)
    assert (first.received_at, first.sampling_rate, dict(first.extra)) == (RECEIVED, None, {})
    assert (second.dst_port, second.protocol) == (53, 17)
    assert (result.options, result.templates_learned, result.missing_template) == (0, 1, 0)
    assert not result.clock_off


def test_other_elements_stay_in_extra_under_their_iana_names() -> None:
    fields: list[Field] = [
        (8, 4), (15, 4), (16, 4), (56, 6), (82, 8), (95, 4), (311, 8), (400, 2), (99, 2, 9),
    ]  # fmt: skip
    payload = (
        v4("192.0.2.10") + v4("203.0.113.1") + u(64_496, 4) + bytes.fromhex("020000000001")
        + b"eth0\0\0\0\0" + bytes.fromhex("0d000050") + struct.pack("!d", 0.5)
        + u(7, 2) + u(42, 2)
    )  # fmt: skip
    (record,) = records(fields, payload).records
    assert record.src == "192.0.2.10"
    assert dict(record.extra) == {
        "ipNextHopIPv4Address": "203.0.113.1",
        "bgpSourceAsNumber": 64_496,
        "sourceMacAddress": "02:00:00:00:00:01",
        "interfaceName": "eth0",
        "applicationId": "0d000050",
        "samplingProbability": 0.5,
        "ie400": 7,
        "e9.99": 42,
    }


def test_the_element_table_has_unique_names_and_known_kinds() -> None:
    names = [name for name, _ in ELEMENTS.values()]
    assert len(names) == len(set(names))
    kinds = {kind for _, kind in ELEMENTS.values()}
    assert kinds == {"unsigned", "ipv4", "ipv6", "mac", "string", "hex", "ntp", "float"}
    assert ELEMENTS[8] == ("sourceIPv4Address", "ipv4")
    assert ELEMENTS[156] == ("flowStartNanoseconds", "ntp")


@pytest.mark.parametrize(
    ("raw", "kind", "value"),
    [
        # No element in IANA's table up to 351 is signed; a caller's may be.
        (b"\xff\xfe", "int", -2),
        (bytes(8) + b"\x01", "int", "00" * 8 + "01"),
        (struct.pack("!f", 0.25), "float", 0.25),
        (b"\x01\x02\x03", "float", 0x010203),
        (b"\x01\x02", "hex", "0102"),
        (b"\x01" * 8, "unsigned", 0x0101010101010101),
        (b"\x01" * 9, "unsigned", "01" * 9),
    ],
)
def test_the_kinds_added_to_netflume_decode(raw: bytes, kind: str, value: object) -> None:
    assert decode_value(raw, kind) == value  # type: ignore[no-untyped-call]


UNIFIED: list[Field] = [(8, 4), (27, 16), (12, 4), (28, 16)]


@pytest.mark.parametrize(
    ("addresses", "src", "dst", "extra"),
    [
        # The unused family arrives as zeros and is dropped.
        (("192.0.2.10", "::", "198.51.100.20", "::"), "192.0.2.10", "198.51.100.20", {}),
        (("0.0.0.0", V6_SRC, "0.0.0.0", V6_DST), V6_SRC, V6_DST, {}),
        # Nothing filled in: the IPv4 zeros.
        (("0.0.0.0", "::", "0.0.0.0", "::"), "0.0.0.0", "0.0.0.0", {}),
        # Both filled in: IPv4 wins, IPv6 stays in extra.
        (
            ("192.0.2.10", V6_SRC, "198.51.100.20", "::"),
            "192.0.2.10",
            "198.51.100.20",
            {"sourceIPv6Address": V6_SRC},
        ),
    ],
)
def test_a_template_for_both_families_gives_the_address_filled_in(
    addresses: tuple[str, str, str, str], src: str, dst: str, extra: dict[str, object]
) -> None:
    src4, src6, dst4, dst6 = addresses
    (record,) = records(UNIFIED, v4(src4) + v6(src6) + v4(dst4) + v6(dst6)).records
    assert (record.src, record.dst, dict(record.extra)) == (src, dst, extra)


def test_an_ipv6_flow_gives_ipv6_addresses() -> None:
    (record,) = records([(27, 16), (28, 16)], v6("::") + v6(V6_DST)).records
    assert (record.src, record.dst) == ("::", V6_DST)


def test_values_of_an_unusual_length_stay_in_extra() -> None:
    # Addresses of two and ten bytes and an integer of nine: not taken, not
    # lost. No unsigned element has more than eight bytes.
    fields: list[Field] = [(8, 2), (12, 10), (10, 9), (2, 8)]
    payload = u(0x0102, 2) + bytes(range(10)) + u(2**64, 9) + u(5, 8)
    (record,) = records(fields, payload).records
    assert (record.src, record.dst, record.input_if, record.packets) == (None, None, None, 5)
    assert dict(record.extra) == {
        "sourceIPv4Address": 0x0102,
        "destinationIPv4Address": bytes(range(10)).hex(),
        "ingressInterface": "01" + "00" * 8,
    }


def test_total_counts_stand_in_for_missing_delta_counts() -> None:
    (only_total,) = records(
        [(86, 4), (85, 4), (8, 4)], u(3, 4) + u(300, 4) + v4("192.0.2.1")
    ).records
    assert (only_total.packets, only_total.bytes, dict(only_total.extra)) == (3, 300, {})
    assert only_total.totals  # running totals: not to be added up
    (both,) = records([(2, 4), (86, 4), (8, 4)], u(2, 4) + u(9, 4) + v4("192.0.2.1")).records
    assert (both.packets, both.bytes, dict(both.extra)) == (2, None, {"packetTotalCount": 9})
    assert not both.totals


def test_counts_after_the_observation_point_stand_in_next() -> None:
    (post,) = records([(24, 4), (23, 4), (8, 4)], u(3, 4) + u(300, 4) + v4("192.0.2.1")).records
    assert (post.packets, post.bytes, dict(post.extra)) == (3, 300, {})
    assert not post.totals


def test_packets_and_bytes_come_from_the_same_pair() -> None:
    # Delta packets and total bytes count different things: not mixed.
    (flow,) = records([(2, 4), (85, 4), (8, 4)], u(2, 4) + u(900, 4) + v4("192.0.2.1")).records
    assert (flow.packets, flow.bytes, dict(flow.extra)) == (2, None, {"octetTotalCount": 900})


def test_post_total_counts_stand_in_before_the_initiator_counts() -> None:
    fields: list[Field] = [(172, 4), (171, 4), (298, 4), (8, 4)]
    payload = u(4, 4) + u(400, 4) + u(9, 4) + v4("192.0.2.1")
    (flow,) = records(fields, payload).records
    assert (flow.packets, flow.bytes, dict(flow.extra)) == (4, 400, {"initiatorPackets": 9})
    assert flow.totals  # post-observation totals


def test_an_ipfix_firewalls_initiator_counts_stand_in_last() -> None:
    # Cisco ASA (NSEL) sends initiator and responder counts only.
    fields: list[Field] = [(298, 4), (231, 4), (299, 4), (232, 4), (8, 4)]
    payload = u(3, 4) + u(300, 4) + u(2, 4) + u(900, 4) + v4("192.0.2.1")
    (flow,) = records(fields, payload).records
    assert (flow.packets, flow.bytes) == (3, 300)
    assert dict(flow.extra) == {"responderPackets": 2, "responderOctets": 900}
    assert not flow.totals


def test_an_in_count_of_zero_is_not_replaced_by_the_out_count() -> None:
    # OPNsense and pfSense (ng_netflow) send IN and OUT counts, OUT often
    # 0. IN is taken whenever it is there, even when it is 0.
    fields: list[Field] = [(1, 4), (2, 4), (23, 4), (24, 4), (8, 4)]
    (flow,) = records(fields, u(1500, 4) + u(3, 4) + u(0, 4) + u(0, 4) + v4("192.0.2.1")).records
    assert (flow.bytes, flow.packets) == (1500, 3)
    assert dict(flow.extra) == {"postOctetDeltaCount": 0, "postPacketDeltaCount": 0}
    (zero,) = records(fields, u(0, 4) + u(0, 4) + u(700, 4) + u(5, 4) + v4("192.0.2.1")).records
    assert (zero.bytes, zero.packets) == (0, 0)
    assert dict(zero.extra) == {"postOctetDeltaCount": 700, "postPacketDeltaCount": 5}


# --- flow times -------------------------------------------------------------


def ntp(seconds: float) -> bytes:
    whole = int(seconds)
    return u(whole + 2_208_988_800, 4) + u(int((seconds - whole) * 2**32), 4)


def near(value: float | None, offset: float | None) -> bool:
    """Whether ``value`` is ``offset`` seconds from the export time."""
    if offset is None:
        return value is None
    return value == pytest.approx(EXPORT_SECS + offset, abs=1e-6)


@pytest.mark.parametrize(
    ("fields", "payload", "start", "end"),
    [
        ([(150, 4), (151, 4)], u(EXPORT_SECS - 3, 4) + u(EXPORT_SECS - 1, 4), -3.0, -1.0),
        ([(154, 8), (155, 8)], ntp(EXPORT_SECS - 2.5) + ntp(EXPORT_SECS - 1.5), -2.5, -1.5),
        ([(156, 8), (157, 8)], ntp(EXPORT_SECS - 0.5) + ntp(EXPORT_SECS - 0.25), -0.5, -0.25),
        # Microseconds before the export.
        ([(158, 4), (159, 4)], u(2_000_000, 4) + u(500_000, 4), -2.0, -0.5),
        # A zero absolute time is unset; the next element counts.
        ([(152, 8), (150, 4), (153, 8)], u(0, 8) + u(EXPORT_SECS - 4, 4) + u(0, 8), -4.0, None),
        # Milliseconds since the exporter started, which the record says.
        (
            [(160, 8), (22, 4), (21, 4)],
            u((EXPORT_SECS - 100) * 1000, 8) + u(95_000, 4) + u(99_000, 4),
            -5.0,
            -1.0,
        ),
        ([(8, 4), (12, 4)], v4("192.0.2.1") + v4("192.0.2.2"), None, None),
    ],
)
def test_ipfix_flow_times(
    fields: list[Field], payload: bytes, start: float | None, end: float | None
) -> None:
    (record,) = records(fields, payload).records
    assert near(record.start, start)
    assert near(record.end, end)
    if fields[0][0] == 152:
        assert set(record.extra) == {"flowStartMilliseconds", "flowEndMilliseconds"}
    elif fields[0][0] == 160:
        assert set(record.extra) == {"systemInitTimeMilliseconds"}
    else:
        assert dict(record.extra) == {}


def test_ipfix_uptime_without_the_exporters_start_is_kept_as_it_came() -> None:
    (record,) = records([(22, 4), (21, 4)], u(95_000, 4) + u(99_000, 4)).records
    assert (record.start, record.end) == (None, None)
    assert dict(record.extra) == {"flowStartSysUpTime": 95_000, "flowEndSysUpTime": 99_000}


def test_ipfix_uptime_uses_the_start_from_an_options_record() -> None:
    decoder = TemplateDecoder()
    started = (EXPORT_SECS - 100) * 1000
    parse(decoder, ipfix([
        options_template(300, [(149, 4)], [(160, 8)]),
        a_set(300, u(0, 4) + u(started, 8)),
    ]))  # fmt: skip
    data = ipfix([template(256, [(22, 4), (21, 4)]), a_set(256, u(95_000, 4) + u(99_000, 4))])
    (record,) = parse(decoder, data).records
    assert (record.start, record.end) == (EXPORT_SECS - 5.0, EXPORT_SECS - 1.0)


def test_v9_flow_times_count_from_the_exporters_uptime() -> None:
    data = v9(
        [template(256, [(8, 4), (22, 4), (21, 4)], v9=True),
         a_set(256, v4("192.0.2.1") + u(7_000, 4) + u(9_500, 4))],
        uptime=10_000,
    )  # fmt: skip
    (record,) = parse(TemplateDecoder(), data).records
    assert (record.start, record.end) == (EXPORT_SECS - 3.0, EXPORT_SECS - 0.5)
    assert (record.version, dict(record.extra)) == (9, {})


def test_an_exporter_with_its_clock_off_has_its_flow_times_moved() -> None:
    # The exporter's clock is ten days behind; its flows are dated by its error.
    behind = 10 * 86_400
    data = ipfix(
        [template(256, FLOW_FIELDS), a_set(256, flow(start_ms=(EXPORT_SECS - behind - 2) * 1000))],
        export_time=EXPORT_SECS - behind,
    )
    result = parse(TemplateDecoder(), data)
    assert result.clock_off
    assert result.records[0].start == pytest.approx(RECEIVED - 2.0)
    late = v9([template(256, [(22, 4), (21, 4)], v9=True), a_set(256, u(7_000, 4) * 2)], secs=1)
    result = parse(TemplateDecoder(), late)
    assert result.clock_off
    assert result.records[0].start == pytest.approx(RECEIVED - 3.0)


# --- sampling ---------------------------------------------------------------


def sampling_options(scope: list[Field], fields: list[Field], payload: bytes) -> bytes:
    return ipfix([options_template(300, scope, fields), a_set(300, payload)])


PLAIN_FLOW = ipfix([template(256, [(8, 4), (12, 4)]), a_set(256, v4("192.0.2.1") * 2)])


@pytest.mark.parametrize(
    ("fields", "payload", "rate"),
    [
        ([(34, 4)], u(100, 4), 100),
        ([(50, 4)], u(64, 4), 64),
        ([(34, 4), (50, 4)], u(0, 4) + u(32, 4), 32),
        # One packet selected, 99 skipped.
        ([(305, 4), (306, 4)], u(1, 4) + u(99, 4), 100),
        ([(309, 4), (310, 4)], u(10, 4) + u(1000, 4), 100),
        ([(309, 4), (310, 4)], u(10, 4) + u(5, 4), 1),
        # PSAMP's probability (RFC 5477): one in four, one in a thousand.
        ([(311, 8)], struct.pack("!d", 0.25), 4),
        ([(311, 8)], struct.pack("!d", 0.001), 1000),
        ([(311, 8)], struct.pack("!d", 1.0), 1),
    ],
)
def test_an_options_record_gives_the_sampling_rate(
    fields: list[Field], payload: bytes, rate: int
) -> None:
    decoder = TemplateDecoder()
    result = parse(decoder, sampling_options([(149, 4)], fields, u(0, 4) + payload))
    assert (result.options, result.records) == (1, [])
    assert parse(decoder, PLAIN_FLOW).records[0].sampling_rate == rate


@pytest.mark.parametrize(
    ("fields", "payload"),
    [
        ([(305, 4)], u(1, 4)),
        ([(309, 4), (310, 4)], u(0, 4) + u(1000, 4)),
        ([(82, 4)], b"eth0"),
        ([(311, 8)], struct.pack("!d", 0.0)),
        ([(311, 8)], struct.pack("!d", 1.5)),
        ([(311, 8)], struct.pack("!d", 5e-324)),
        ([(311, 8)], struct.pack("!d", float("nan"))),
    ],
)
def test_options_without_a_rate_change_nothing(fields: list[Field], payload: bytes) -> None:
    decoder = TemplateDecoder()
    parse(decoder, sampling_options([(149, 4)], fields, u(0, 4) + payload))
    assert parse(decoder, PLAIN_FLOW).records[0].sampling_rate is None


def test_a_flows_own_rate_and_its_samplers_rate_come_first() -> None:
    decoder = TemplateDecoder()
    for sampler, rate in ((1, 10), (2, 20)):
        parse(decoder, sampling_options([(48, 1)], [(34, 4)], u(sampler, 1) + u(rate, 4)))
    data = ipfix([
        template(256, [(8, 4), (48, 4)]),
        a_set(256, v4("192.0.2.1") + u(1, 4) + v4("192.0.2.2") + u(3, 4)),
        template(257, [(8, 4), (302, 4)]),
        a_set(257, v4("192.0.2.3") + u(2, 4)),
        template(258, [(8, 4), (34, 4)]),
        a_set(258, v4("192.0.2.4") + u(7, 4)),
    ])  # fmt: skip
    # Sampler 3 is unknown: the exporter's first sampler's rate, which a
    # forged options record for another sampler cannot change.
    assert [r.sampling_rate for r in parse(decoder, data).records] == [10, 10, 20, 7]


def test_v9_options_give_the_sampling_rate() -> None:
    decoder = TemplateDecoder()
    options = v9(
        [options_template(300, [(1, 4)], [(34, 4)], v9=True), a_set(300, u(0, 4) + u(50, 4))]
    )
    parse(decoder, options)
    data = v9([template(256, [(8, 4), (12, 4)], v9=True), a_set(256, v4("192.0.2.1") * 2)])
    assert parse(decoder, data).records[0].sampling_rate == 50


def test_samplers_and_exporting_processes_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    decoder = TemplateDecoder()
    for sampler in range(MAX_SAMPLERS + 2):
        parse(decoder, sampling_options([(48, 4)], [(34, 4)], u(sampler, 4) + u(sampler + 1, 4)))
    # The last sampler is past the bound: its rate is the exporter's
    # first one. A change of sampler 0 in the same moment is held back.
    parse(decoder, sampling_options([(48, 4)], [(34, 4)], u(0, 4) + u(99, 4)))
    data = ipfix(
        [
            template(256, [(8, 4), (48, 4)]),
            a_set(256, v4("192.0.2.1") + u(MAX_SAMPLERS, 4) + v4("192.0.2.1") + u(0, 4)),
        ]
    )
    assert [r.sampling_rate for r in parse(decoder, data).records] == [1, 1]
    assert decoder.options_held_back == 1
    rate = ipfix([options_template(300, [(149, 4)], [(34, 4)]), a_set(300, u(0, 4) + u(5, 4))])
    # Fewer processes than the store has templates: options templates in
    # use are not pushed out, so a full store would refuse the last ones.
    monkeypatch.setattr(module, "MAX_CONTEXTS", 64)
    others = [f"2001:db8::{n:x}" for n in range(64)]
    for address in others:
        decoder.decode(rate, exporter=address, received_at=RECEIVED)
    assert len(decoder._contexts) == 64
    assert (EXPORTER, 0) not in decoder._contexts
    assert (others[-1], 0) in decoder._contexts


def test_one_address_cannot_push_out_the_options_of_others() -> None:
    decoder = TemplateDecoder()
    parse(decoder, sampling_options([(149, 4)], [(34, 4)], u(0, 4) + u(100, 4)))
    for domain in range(1, 300):
        rate = ipfix(
            [options_template(300, [(149, 4)], [(34, 4)]), a_set(300, u(domain, 4) + u(5, 4))],
            domain=domain,
        )
        decoder.decode(rate, exporter="192.0.2.66", received_at=RECEIVED)
    # The address's first domains decode data, so later ones are refused.
    mine = [key for key in decoder._contexts if key[0] == "192.0.2.66"]
    assert mine == [("192.0.2.66", domain) for domain in range(1, 5)]
    assert parse(decoder, PLAIN_FLOW).records[0].sampling_rate == 100


# --- whole or nothing -------------------------------------------------------


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (ipfix([])[:15], "shorter than its header"),
        (ipfix([], length=15), "says it has 15"),
        (ipfix([template(256, FLOW_FIELDS)], length=100), "says it has 100"),
        (ipfix([a_set(256, b"x" * 10)])[:-1], "says it has"),
        (ipfix([struct.pack("!HH", 256, 2) + b"\x01\x02"]), "has a length of 2"),
        (ipfix([struct.pack("!HH", 256, 40) + bytes(8)], length=28), "runs 28 bytes past"),
        (v9([])[:19], "NetFlow v9 export of 19 bytes"),
        (v9([struct.pack("!HH", 256, 12) + bytes(4)]), "runs 4 bytes past"),
    ],
)
def test_a_datagram_that_does_not_add_up_is_refused(data: bytes, message: str) -> None:
    with pytest.raises(ParseError, match=message):
        parse_template_header(data)
    assert NetflowDecoder().decode(data, exporter=EXPORTER, received_at=RECEIVED) is (
        Refusal.MALFORMED
    )


def test_zeros_after_the_last_set_are_padding() -> None:
    header = parse_template_header(ipfix([template(256, FLOW_FIELDS)], padding=bytes(3)))
    assert header.trailing_bytes == 3
    padded = ipfix([template(256, FLOW_FIELDS) + bytes(6)])
    assert parse_template_header(padded).trailing_bytes == 6
    assert (
        parse_template_header(v9([template(256, FLOW_FIELDS, v9=True)]) + bytes(2)).trailing_bytes
        == 2
    )
    assert parse_template_header(v9([])).trailing_bytes == 0


# --- templates --------------------------------------------------------------


def test_data_before_its_template_is_counted_missing() -> None:
    decoder = TemplateDecoder()
    data = ipfix([a_set(256, flow())])
    result = parse(decoder, data)
    assert (result.records, result.missing_template) == ([], 1)
    parse(decoder, ipfix([template(256, FLOW_FIELDS)]))
    assert len(parse(decoder, data).records) == 1


def test_a_template_beyond_the_bounds_is_refused() -> None:
    decoder = TemplateDecoder()
    wide: list[Field] = [(4, 1)] * (MAX_TEMPLATE_FIELDS + 1)
    tiny: list[Field] = [(4, 1), (5, 1)]
    result = parse(decoder, ipfix([template(256, wide), template(257, tiny)]))
    assert (result.templates_learned, decoder.store.rejected, len(decoder.store)) == (0, 2, 0)


def test_the_store_has_the_bounds_of_the_plan() -> None:
    store = TemplateDecoder().store
    assert (store.max_templates, store.max_per_exporter, store.max_domains) == (256, 32, 4)
    assert (store.max_fields, store.min_data_record) == (64, 8)
    assert module.MIN_DATA_RECORD == 8


# --- through the decoder ----------------------------------------------------


def test_ipfix_sequence_numbers_count_data_records() -> None:
    decoder = NetflowDecoder()
    sequence = 0
    parse_first = export(decoder, ipfix([template(256, FLOW_FIELDS)], sequence=sequence))
    assert parse_first.templates_learned == 1
    for count in (2, 3, 4, 5):
        result = export(decoder, ipfix([a_set(256, flow() * count)], sequence=sequence))
        assert result.version == 10
        sequence += count
    assert decoder.tracker.numbering(EXPORTER, 0) is Numbering.FLOWS
    result = export(decoder, ipfix([a_set(256, flow() * 2)], sequence=sequence + 7))
    assert (result.missing, len(result.records)) == (7, 2)


def test_data_without_its_template_invents_no_gap() -> None:
    decoder = NetflowDecoder()
    sequence = 0
    export(decoder, ipfix([template(256, FLOW_FIELDS)]))
    for count in (2, 3, 4, 5):
        export(decoder, ipfix([a_set(256, flow() * count)], sequence=sequence))
        sequence += count
    # Data for template 257, unknown: 6 records nobody can count.
    unknown = export(decoder, ipfix([a_set(257, bytes(60)), a_set(256, flow())], sequence=sequence))
    assert (unknown.missing_template, len(unknown.records)) == (1, 1)
    after = export(decoder, ipfix([a_set(256, flow())], sequence=sequence + 7))
    assert after.missing == 0
    assert export(decoder, ipfix([a_set(256, flow())], sequence=sequence + 9)).missing == 1


def test_v9_exports_pass_through_the_decoder() -> None:
    decoder = NetflowDecoder()
    options = v9([
        template(256, FLOW_FIELDS, v9=True),
        options_template(300, [(1, 4)], [(34, 4)], v9=True),
        a_set(300, u(0, 4) + u(10, 4)),
        a_set(256, flow()),
    ], source_id=3)  # fmt: skip
    result = export(decoder, options)
    assert (result.version, result.options, result.templates_learned) == (9, 1, 2)
    assert (result.records[0].observation_domain, result.records[0].sampling_rate) == (3, 10)


# --- adversarial ------------------------------------------------------------


@settings(max_examples=300, deadline=None)
@given(
    fields=st.lists(
        st.tuples(st.integers(1, 400), st.sampled_from([1, 2, 4, 8, 16, 0xFFFF])),
        min_size=1,
        max_size=12,
    ),
    body=st.binary(max_size=600),
    v9_export=st.booleans(),
)
def test_any_template_and_data_decode_to_typed_records(
    fields: list[tuple[int, int]], body: bytes, v9_export: bool
) -> None:
    decoder = NetflowDecoder()
    sets = [template(256, list(fields), v9=v9_export), a_set(256, body)]
    data = v9(sets) if v9_export else ipfix(sets)
    result = decoder.decode(data, exporter=EXPORTER, received_at=RECEIVED)
    assert isinstance(result, Export)
    # One record per eight bytes at most: the floor on a record's length.
    assert len(result.records) <= len(body) // 8
    for record in result.records:
        assert record.src is None or isinstance(record.src, str)
        assert record.dst is None or isinstance(record.dst, str)
        for value in (record.src_port, record.packets, record.bytes, record.input_if):
            assert value is None or type(value) is int
        assert record.start is None or isinstance(record.start, float)


@settings(max_examples=500, deadline=None)
@given(st.binary(max_size=200), st.sampled_from([9, 10]))
def test_any_bytes_after_a_header_are_decoded_or_refused(tail: bytes, version: int) -> None:
    head = v9([]) if version == 9 else ipfix([], length=16 + len(tail))
    data = head + tail
    result = NetflowDecoder().decode(data, exporter=EXPORTER, received_at=RECEIVED)
    assert isinstance(result, Export) or result is Refusal.MALFORMED


# --- bounds found by the review of the milestone ----------------------------


def test_fields_of_no_bytes_and_tiny_options_templates_are_refused() -> None:
    decoder = TemplateDecoder()
    hollow: list[Field] = [(1, 8)]
    hollow += [(400 + n, 0) for n in range(63)]
    hollow_options = options_template(300, [(149, 1)], [(400 + n, 0) for n in range(63)])
    tiny_options = options_template(301, [(149, 1)], [(34, 2)])
    parse(decoder, ipfix([template(256, hollow), hollow_options, tiny_options]))
    assert (len(decoder.store), decoder.store.rejected) == (0, 3)
    parse(decoder, ipfix([options_template(302, [(149, 2)], [(34, 2)])]))
    assert len(decoder.store) == 1  # four bytes are enough for options


def test_one_message_yields_at_most_max_records() -> None:
    # Options records of four bytes: a 64 KiB message could hold 16,000.
    decoder = NetflowDecoder()
    export(decoder, ipfix([options_template(300, [(149, 2)], [(34, 2)])]))
    result = export(decoder, ipfix([a_set(300, bytes(4) * (module.MAX_RECORDS + 5))]))
    assert (result.options, result.capped) == (module.MAX_RECORDS, True)


def test_the_worst_datagram_decodes_quickly() -> None:
    # The most records and fields the bounds allow, as one-byte fields:
    # the field bound stops it first.
    import time  # noqa: PLC0415

    decoder = TemplateDecoder()
    fields: list[Field] = [(400 + n, 1) for n in range(8)]
    parse(decoder, ipfix([template(256, fields)]))
    data = ipfix([a_set(256, bytes(range(8)) * 8180)])
    started = time.perf_counter()
    result = parse(decoder, data)
    assert (len(result.records), result.capped) == (module.MAX_FIELDS_PER_MESSAGE // 8, True)
    assert time.perf_counter() - started < 0.5


def test_a_refused_redefinition_takes_the_old_template_with_it() -> None:
    decoder = TemplateDecoder()
    parse(decoder, ipfix([template(256, FLOW_FIELDS)]))
    parse(decoder, ipfix([template(256, [(4, 1)] * (MAX_TEMPLATE_FIELDS + 1))]))
    result = parse(decoder, ipfix([a_set(256, flow())]))
    assert (result.records, result.missing_template) == ([], 1)


def test_many_addresses_cannot_push_out_one_that_holds_few() -> None:
    decoder = TemplateDecoder()
    fields: list[Field] = [(8, 4), (12, 4)]
    decoder.decode(ipfix([template(256, fields)]), exporter="192.0.2.200", received_at=RECEIVED)
    sets = [template(256 + n, fields) for n in range(module.MAX_TEMPLATES_PER_EXPORTER)]
    for host in range(9):
        decoder.decode(ipfix(sets), exporter=f"198.51.100.{host}", received_at=RECEIVED)
    assert len(decoder.store) == module.MAX_TEMPLATES
    assert ("192.0.2.200", 0, 256) in decoder.store.templates


def test_past_its_domains_an_exporter_gives_up_the_one_used_least() -> None:
    decoder = TemplateDecoder()
    fields: list[Field] = [(8, 4), (12, 4)]
    for round_ in range(8):
        for domain in range(module.MAX_DOMAINS_PER_EXPORTER):
            parse(decoder, ipfix([template(256 + round_, fields)], domain=domain))
    # Domain 0 was used least recently: it goes whole, the others stay.
    parse(decoder, ipfix([template(256, fields)], domain=9))
    domains = sorted({domain for _, domain, _ in decoder.store.templates})
    assert domains == [1, 2, 3, 9]
    assert len(decoder.store) == 3 * 8 + 1


def test_templates_in_use_survive_a_flood_of_addresses() -> None:
    decoder = TemplateDecoder()
    fields: list[Field] = [(8, 4), (12, 4)]
    tids = range(256, 276)
    parse(decoder, ipfix([template(tid, fields) for tid in tids]))
    record = bytes([192, 0, 2, 1, 198, 51, 100, 2])
    in_use = ipfix([a_set(tid, record) for tid in tids])
    assert len(parse(decoder, in_use).records) == 20
    for host in range(300):
        address = ".".join(("198", "51", str(100 + host // 250), str(host % 250)))
        decoder.decode(ipfix([template(256, fields)]), exporter=address, received_at=RECEIVED)
    result = parse(decoder, in_use)
    assert (len(result.records), result.missing_template) == (20, 0)


def test_data_keeps_the_sampling_rate_of_its_exporter(monkeypatch: pytest.MonkeyPatch) -> None:
    # Fewer processes than the store has templates (see above).
    monkeypatch.setattr(module, "MAX_CONTEXTS", 64)
    decoder = TemplateDecoder()
    rate: list[Field] = [(34, 4)]
    scope: list[Field] = [(144, 4)]
    parse(decoder, ipfix([options_template(300, scope, rate), template(256, FLOW_FIELDS)]))
    parse(decoder, ipfix([a_set(300, bytes(4) + (1000).to_bytes(4))]))
    for host in range(module.MAX_CONTEXTS):
        address = ".".join(("198", "51", str(100 + host // 250), str(host % 250)))
        sets = [options_template(300, scope, rate), a_set(300, bytes(4) + (2).to_bytes(4))]
        decoder.decode(ipfix(sets), exporter=address, received_at=RECEIVED)
        if host % 50 == 0:
            parse(decoder, ipfix([a_set(256, flow())]))
    result = parse(decoder, ipfix([a_set(256, flow())]))
    assert result.records[0].sampling_rate == 1000
    assert decoder.contexts_evicted > 0


def test_v9_and_ipfix_templates_of_one_address_stay_apart() -> None:
    decoder = TemplateDecoder()
    parse(decoder, v9([template(256, FLOW_FIELDS, v9=True)]))
    parse(decoder, ipfix([template(256, [(8, 4), (12, 4)])]))
    result = parse(decoder, v9([a_set(256, flow())]))
    assert len(result.records) == 1
    assert result.records[0].src == "192.0.2.10"


def test_an_absolute_time_far_from_the_export_is_taken_as_unset() -> None:
    decoder = TemplateDecoder()
    parse(decoder, ipfix([template(256, [(8, 4), (12, 4), (152, 8)])]))
    record = bytes([192, 0, 2, 1, 198, 51, 100, 2]) + (2**64 - 1).to_bytes(8)
    result = parse(decoder, ipfix([a_set(256, record)]))
    assert (result.records[0].start, result.times_out_of_range) == (None, 1)
    assert "flowStartMilliseconds" in result.records[0].extra


def test_every_data_set_is_counted_even_when_empty() -> None:
    decoder = TemplateDecoder()
    parse(decoder, ipfix([template(256, [(8, 4), (12, 4)])]))
    result = parse(decoder, ipfix([a_set(256, b"")] * 100))
    assert (result.records, result.data_sets) == ([], 100)


def test_v5_and_v9_of_one_address_are_numbered_apart() -> None:
    from .netflow import v5_export  # noqa: PLC0415

    decoder = NetflowDecoder()
    export(decoder, v9([template(256, FLOW_FIELDS, v9=True)]))
    for n in range(4):
        export(decoder, v5_export(sequence=n * 10, count=1))
        export(decoder, v9([a_set(256, flow())], sequence=n + 1))
    assert len(decoder.tracker) == 2


def test_a_datagram_of_empty_sets_is_quick_and_counted() -> None:
    import time  # noqa: PLC0415

    decoder = TemplateDecoder()
    fields: list[Field] = [(400 + n, 1) for n in range(MAX_TEMPLATE_FIELDS)]
    parse(decoder, ipfix([template(256, fields)]))
    data = ipfix([a_set(256, b"")] * 16_379)
    started = time.perf_counter()
    result = parse(decoder, data)
    # About 20 ms here, 60 ms on a CI runner with coverage; before the fix
    # it was seconds. The bound only has to tell those apart.
    assert time.perf_counter() - started < 0.5
    # Sets past MAX_SETS are left (review 3, N-3).
    assert result.data_sets == MAX_SETS + 1
    assert result.capped


# --- records cut short and templates that expire ------------------------------


def test_a_record_cut_short_is_counted_and_zero_padding_is_not() -> None:
    fields: list[Field] = [(8, 4), (12, 4), (2, 4)]
    whole = v4("192.0.2.1") + v4("198.51.100.1") + u(3, 4)
    padded = records(fields, whole, bytes(3))
    assert (len(padded.records), padded.records_truncated) == (1, 0)
    cut = records(fields, whole, v4("192.0.2.2")[:3])
    assert (len(cut.records), cut.records_truncated) == (1, 1)


def test_a_variable_length_field_past_the_set_is_a_record_cut_short() -> None:
    fields: list[Field] = [(8, 4), (82, 0xFFFF), (2, 4)]
    whole = v4("192.0.2.1") + b"\x03eth" + u(3, 4)
    cut = records(fields, whole, v4("192.0.2.2") + b"\x09eth")
    assert (len(cut.records), cut.records_truncated) == (1, 1)


def test_templates_not_sent_for_a_day_expire() -> None:
    decoder = TemplateDecoder()
    message = ipfix([template(256, [(8, 4), (2, 4)])])
    decoder.decode(message, exporter="192.0.2.1", received_at=1000.0)
    decoder.decode(
        ipfix([template(257, [(8, 4), (2, 4)])]), exporter="192.0.2.2", received_at=50_000.0
    )
    assert decoder.expire(1000.0 + MAX_TEMPLATE_AGE) == 0  # not older than a day
    assert decoder.expire(1000.0 + MAX_TEMPLATE_AGE + 1) == 1
    assert [key[0] for key in decoder.store.templates] == ["192.0.2.2"]
    assert decoder.store.expired == 1
    # Sent again, it is learned again.
    decoder.decode(message, exporter="192.0.2.1", received_at=100_000.0)
    assert len(decoder.store) == 2
