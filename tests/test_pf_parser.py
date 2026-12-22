"""parsers.PF_FILTERLOG: the firewall log of pfSense and OPNsense.

Expectations follow the source of the two filterlog programs
(docs/references.md); each line here is written the way its printf calls
would, with invented values, except one a user posted.
"""

from __future__ import annotations

import json
import pickle
from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._pf.parser import parse_filterlog
from aio_syslog_netflow.errors import ParseError

from .conftest import send_udp
from .test_hub_udp import Collector, flat, sub, udp, until

PF = parsers.PF_FILTERLOG
CORPUS = Path(__file__).parent / "corpus" / "syslog"

HEAD = "5,,,1000000103,igb1,match,block,in,"
HEAD_FIELDS = {
    "rule_number": "5",
    "rule_id": "1000000103",
    "interface": "igb1",
    "in_interface": "igb1",
    "reason": "match",
    "action": "block",
    "direction": "in",
}


def ip4(number: int, name: str, length: int = 60) -> str:
    return f"{HEAD}4,0x0,,64,4711,0,DF,{number},{name},{length},192.0.2.10,198.51.100.5,"


def ip6(number: int, name: str, length: int = 40) -> str:
    return f"{HEAD}6,0x00,0xf6279,1,{name},{number},{length},2001:db8::10,ff02::1:2,"


def ip4_fields(number: int, name: str, length: int = 60) -> dict[str, str]:
    return HEAD_FIELDS | {
        "ip_version": "4",
        "tos": "0x0",
        "ttl": "64",
        "ip_id": "4711",
        "ip_offset": "0",
        "ip_flags": "DF",
        "protocol_id": str(number),
        "protocol": name,
        "length": str(length),
        "src_ip": "192.0.2.10",
        "dst_ip": "198.51.100.5",
    }


def ip6_fields(number: int, name: str, length: int = 40) -> dict[str, str]:
    return HEAD_FIELDS | {
        "ip_version": "6",
        "traffic_class": "0x00",
        "flow_label": "0xf6279",
        "hop_limit": "1",
        "protocol": name,
        "protocol_id": str(number),
        "length": str(length),
        "src_ip": "2001:db8::10",
        "dst_ip": "ff02::1:2",
    }


def read(text: str) -> tuple[Mapping[str, str], bool]:
    line = parse_filterlog(text, UTC)
    assert (line.timestamp, line.duplicates, line.repeated) == (None, 0, frozenset())
    return line.fields, line.partial


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            ip4(6, "tcp") + "49724,853,0,S,1891286705,,64240,,mss;sackOK;TS;nop;wscale",
            ip4_fields(6, "tcp")
            | {
                "src_port": "49724",
                "dst_port": "853",
                "data_length": "0",
                "tcp_flags": "S",
                "tcp_seq": "1891286705",
                "tcp_window": "64240",
                "tcp_options": "mss;sackOK;TS;nop;wscale",
            },
            id="tcp-syn",
        ),
        pytest.param(
            ip4(6, "tcp") + "443,52000,8,FPAU,100:108,7,501,3,",
            ip4_fields(6, "tcp")
            | {
                "src_port": "443",
                "dst_port": "52000",
                "data_length": "8",
                "tcp_flags": "FPAU",
                "tcp_seq": "100:108",
                "tcp_ack": "7",
                "tcp_window": "501",
                "tcp_urgent": "3",
            },
            id="tcp-data-without-options",
        ),
        pytest.param(
            ip4(17, "udp") + "123,53,56",
            ip4_fields(17, "udp") | {"src_port": "123", "dst_port": "53", "data_length": "56"},
            id="udp",
        ),
        pytest.param(
            ip6(17, "UDP") + "546,547,40",
            ip6_fields(17, "UDP") | {"src_port": "546", "dst_port": "547", "data_length": "40"},
            id="udp-ipv6-pfsense-writes-the-name-in-capitals",
        ),
        pytest.param(
            ip4(132, "sctp") + "5000,5001,28",
            ip4_fields(132, "sctp") | {"src_port": "5000", "dst_port": "5001", "data_length": "28"},
            id="sctp-pfsense",
        ),
        pytest.param(
            ip6(132, "SCTP", 100) + "5000,5001,8811,22,4833,44,8",
            ip6_fields(132, "SCTP", 100) | {"src_port": "5000", "dst_port": "5001"},
            id="sctp-ipv6-pfsense",
        ),
        pytest.param(
            ip4(112, "carp", 56) + "advertise,255,3,2,100,1",
            ip4_fields(112, "carp", 56)
            | {
                "carp_type": "advertise",
                "carp_ttl": "255",
                "carp_vhid": "3",
                "carp_version": "2",
                "carp_advskew": "100",
                "carp_advbase": "1",
            },
            id="carp-advskew-before-advbase",
        ),
        pytest.param(
            ip4(1, "icmp", 84) + "datalength=64",
            ip4_fields(1, "icmp", 84) | {"data_length": "64"},
            id="icmp-opnsense",
        ),
        pytest.param(
            ip4(2, "igmp", 32) + "datalength=8 ",
            ip4_fields(2, "igmp", 32) | {"data_length": "8"},
            id="igmp-pfsense-ends-in-a-space",
        ),
        pytest.param(
            ip6(58, "ipv6-icmp", 16) + "datalength=16",
            ip6_fields(58, "ipv6-icmp", 16) | {"data_length": "16"},
            id="icmpv6-opnsense",
        ),
        pytest.param(ip6(58, "ICMPv6"), ip6_fields(58, "ICMPv6"), id="icmpv6-pfsense"),
        pytest.param(
            ip6(0, "Options", 36) + "HBH,PADN,RTALERT,0x0000,",
            ip6_fields(0, "Options", 36) | {"protocol_data": "HBH,PADN,RTALERT,0x0000"},
            id="ipv6-extension-header-pfsense",
        ),
        pytest.param(
            ip4(4, "ipencap") + "IPV4-IN-IPV4,",
            ip4_fields(4, "ipencap") | {"protocol_data": "IPV4-IN-IPV4"},
            id="tunnel-pfsense",
        ),
        pytest.param(ip4(17, "udp"), ip4_fields(17, "udp"), id="later-fragment-has-no-ports"),
    ],
)
def test_each_protocol(text: str, expected: dict[str, str]) -> None:
    assert read(text) == (expected, False)


@pytest.mark.parametrize(
    ("tail", "length", "expected"),
    [
        # The payload's length (the packet's less 20) follows without a comma.
        ("request,37728,164", 84, {"icmp_message": "request", "icmp_id": "37728", "icmp_seq": "1"}),
        ("reply,0,064", 84, {"icmp_message": "reply", "icmp_id": "0", "icmp_seq": "0"}),
        ("tstamp,9,720", 40, {"icmp_message": "tstamp", "icmp_id": "9", "icmp_seq": "7"}),
        (
            "tstampreply, 9,7,08:00:00.000,08:00:00.001,08:00:00.00220",
            40,
            {
                "icmp_message": "tstampreply",
                "icmp_id": "9",
                "icmp_seq": "7",
                "icmp_data": "08:00:00.000,08:00:00.001,08:00:00.002",
            },
        ),
        ("routeradv30:00,1,16", 36, {"icmp_message": "routeradv", "icmp_data": "30:00,1"}),
        (
            "unreachport,203.0.113.7,UDP,5336",
            56,
            {"icmp_message": "unreachport", "icmp_data": "203.0.113.7,UDP,53"},
        ),
        (
            "paramprob, parameter problem - code 136",
            56,
            {"icmp_message": "paramprob", "icmp_data": "parameter problem - code 1"},
        ),
        ("router solicitation8", 28, {"icmp_message": "router solicitation"}),
    ],
)
def test_icmp_of_pfsense(tail: str, length: int, expected: dict[str, str]) -> None:
    assert read(ip4(1, "icmp", length) + tail) == (
        ip4_fields(1, "icmp", length) | expected,
        False,
    )


@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        # An IPv4 header with options is longer than 20 bytes, so where the
        # last field ends cannot be told: it is left out, not guessed.
        ("request,37728,160", {"icmp_message": "request", "icmp_id": "37728"}),
        # Cut short: the end of the identifier, not the length.
        ("request,3764", {"icmp_message": "request"}),
        ("router solicitation60", {}),
    ],
)
def test_an_icmp_field_that_cannot_be_told_from_the_length_is_left_out(
    tail: str, expected: dict[str, str]
) -> None:
    assert read(ip4(1, "icmp", 84) + tail) == (ip4_fields(1, "icmp", 84) | expected, True)


def test_icmp_without_a_length_that_is_a_number() -> None:
    line = ip4(1, "icmp").replace(",60,", ",x,") + "request,1,264"
    fields, partial = read(line)
    assert (fields["icmp_id"], "icmp_seq" in fields, partial) == ("1", False, True)


@pytest.mark.parametrize(
    ("rule_id", "expected"),
    [
        ("1000000103", "1000000103"),
        ("02f4bab031b57d1e30553ce08e0ec131", "02f4bab031b57d1e30553ce08e0ec131"),
        ("0be7d07b-1e80-47ff-8ff8-8e553095d4e5", "0be7d07b-1e80-47ff-8ff8-8e553095d4e5"),
        ("0", None),
    ],
)
def test_the_rule_id_is_a_tracker_a_label_or_nothing(rule_id: str, expected: str | None) -> None:
    fields, _ = read(ip4(17, "udp").replace("1000000103", rule_id) + "1,2,3")
    assert fields.get("rule_id") == expected


@pytest.mark.parametrize("number", ["", "4294967295"])
def test_a_packet_no_rule_matched_has_no_rule_number(number: str) -> None:
    fields, partial = read(ip4(17, "udp").replace("5,", f"{number},", 1) + "1,2,3")
    assert "rule_number" not in fields
    assert not partial


@pytest.mark.parametrize("unknown", ["unkn(%u)", "unknown(99)"])  # pfSense, OPNsense
def test_what_filterlog_has_no_word_for(unknown: str) -> None:
    """pfSense prints the format instead of the number."""
    rest = ip4(17, "udp").split(",in,", 1)[1] + "1,2,3"
    fields, partial = read(f"5,,,7,igb1,match,{unknown},in,{rest}")
    assert (fields["action"], fields["src_ip"], partial) == (unknown, "192.0.2.10", False)
    fields, _ = read(f"5,,,7,igb1,{unknown},block,{unknown},{rest}")
    assert (fields["reason"], fields["direction"]) == (unknown, unknown)
    assert not fields.keys() & {"in_interface", "out_interface"}


def test_a_match_rule_as_a_pfsense_wrote_it() -> None:
    """A line from Netgate's forum (docs/references.md), other addresses."""
    fields, partial = read(
        "163,,,1745940852,vtnet1.50,match,unkn(%u),in,4,0x0,,128,32365,0,none,1,icmp,60,"
        "192.0.2.10,198.51.100.5,request,3,1803940"
    )
    assert not partial
    assert (fields["rule_id"], fields["action"]) == ("1745940852", "unkn(%u)")
    assert (fields["src_ip"], fields["in_interface"]) == ("192.0.2.10", "vtnet1.50")
    assert (fields["icmp_id"], fields["icmp_seq"]) == ("3", "18039")


def test_the_interface_by_direction() -> None:
    fields, _ = read(ip4(17, "udp").replace(",in,", ",out,") + "1,2,3")
    assert (fields["interface"], fields["out_interface"]) == ("igb1", "igb1")
    assert "in_interface" not in fields


def test_a_rule_in_an_anchor_and_an_unknown_reason() -> None:
    line = (
        "5,2,userrules/a,7,igb1.12,unknown(99),synproxy-drop,in/out,4,"
        + ip4(17, "udp").split(",4,", 1)[1]
    )
    fields, _ = read(line + "1,2,3")
    assert (fields["sub_rule_number"], fields["anchor"]) == ("2", "userrules/a")
    assert (fields["interface"], fields["reason"]) == ("igb1.12", "unknown(99)")
    assert (fields["action"], fields["direction"]) == ("synproxy-drop", "in/out")


@pytest.mark.parametrize(
    ("tail", "error"),
    [
        ("4,truncated-ip=3", "truncated-ip=3"),  # OPNsense
        ("4, IP(truncated-ip 3) ", "IP(truncated-ip 3)"),  # pfSense
        ("4,[|ip],", "[|ip]"),
        ("4,bad-hlen=4,", "bad-hlen=4"),
        ("4,truncated-ip=60,bad-len=8,", "truncated-ip=60,bad-len=8"),
        ("6,truncated-ip6=20,", "truncated-ip6=20"),
    ],
)
def test_a_broken_packet_leaves_a_note(tail: str, error: str) -> None:
    fields = HEAD_FIELDS | {"ip_version": tail[0], "error": error}
    assert read(HEAD + tail) == (fields, False)


@pytest.mark.parametrize("note", ["truncated-ip=1500", "error='truncated-ip 1440 bytes missing!'"])
def test_a_cut_packet_keeps_the_fields_after_the_note(note: str) -> None:
    line = ip4(17, "udp").replace("in,4,", f"in,4,{note},") + "1,2,3"
    ports = {"src_port": "1", "dst_port": "2", "data_length": "3"}
    assert read(line) == (ip4_fields(17, "udp") | {"error": note} | ports, False)


def test_a_broken_tcp_header() -> None:
    short = "errormsg='tcp 20 [bad hdr length 0 - too short < 20]'"
    assert read(ip4(6, "tcp") + short + ",") == (ip4_fields(6, "tcp") | {"error": short}, False)
    long = "errormsg='[bad hdr length 60 - too long, > 40]'"
    assert read(ip4(6, "tcp") + f"1,2,0,S,{long},") == (
        ip4_fields(6, "tcp")
        | {"src_port": "1", "dst_port": "2", "data_length": "0", "tcp_flags": "S", "error": long},
        False,
    )


def test_a_second_note_does_not_replace_the_first() -> None:
    short = "errormsg='tcp 20 [bad hdr length 0 - too short < 20]'"
    line = ip4(6, "tcp").replace("4,0x0", "4,truncated-ip=1500,0x0", 1) + short + ","
    assert read(line)[0]["error"] == f"truncated-ip=1500,{short}"


def test_a_message_without_a_type_has_no_empty_field() -> None:
    assert "icmp_message" not in read(ip4(1, "icmp", 84) + "64")[0]


def test_an_ipv6_packet_whose_headers_do_not_end() -> None:
    assert read(ip6(6, "tcp") + "truncated-ip6=8") == (
        ip6_fields(6, "tcp") | {"error": "truncated-ip6=8"},
        False,
    )


def test_another_ip_version_has_the_head_alone() -> None:
    assert read(HEAD + "5") == (HEAD_FIELDS | {"ip_version": "5"}, False)


def test_a_line_cut_short_gives_what_it_holds() -> None:
    whole = ip4(6, "tcp") + "49724,853,0,S,1891286705,,64240,,mss"
    addresses = len(ip4(6, "tcp"))
    for end in range(len(HEAD) + 1, len(whole)):
        fields, partial = read(whole[:end])
        assert fields["action"] == "block"
        # Only a line that ends right behind the addresses, or within the
        # last field, looks like a whole one.
        assert partial is not (end == addresses or whole[:end].count(",") == 28), whole[:end]


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[|pflog]",
        "[pflog: invalid header length!]",
        "Failed to initialize: no such device",
        "Accepted publickey for admin from 192.0.2.7 port 5,,,0,em0,match,block,in,4,",
        "5,,,1000000103,igb1,match,block",
        "5,,,1000000103,igb1,match,block,sideways,4,",
        "5,,,1000000103,igb1,match,block,in,four,",
        "x,,,1000000103,igb1,match,block,in,4,",
        "5,,,1000000103,,match,block,in,4,",
    ],
)
def test_other_lines_are_refused(text: str) -> None:
    with pytest.raises(ParseError):
        parse_filterlog(text, UTC)


# --- behind a syslog header -------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "hostname", "action"),
    [("pfsense", None, "block"), ("opnsense", "OPNsense.localdomain", "pass")],
)
def test_the_syslog_header_keeps_its_say(name: str, hostname: str | None, action: str) -> None:
    case = json.loads((CORPUS / f"{name}-filterlog.json").read_text())
    received = datetime.fromisoformat(case["received"]).timestamp()
    message = testing.message(case["input"], parser=PF, received_at=received, timezone=UTC)
    assert (message.parser, message.fields["action"]) == ("pf_filterlog", action)
    assert (message.hostname, message.app_name) == (hostname, "filterlog")
    assert message.timestamp == datetime.fromisoformat(case["expected"]["timestamp"])
    assert message.msg == case["expected"]["msg"]


def test_a_line_of_another_program_is_delivered_as_it_came() -> None:
    line = "<30>Dec 31 22:06:33 unbound[75499]: [26931:0] info: 192.0.2.1 example.org. A IN"
    plain = testing.message(line, received_at=1000.0)
    assert testing.message(line, parser=PF, received_at=1000.0) == plain


async def test_a_subscription_counts_the_other_programs(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got, owner="pf", parser=PF))
    try:
        header = "<134>1 2026-12-10T07:58:01+01:00 fw.example.com filterlog 1 - - "
        line = header + ip4(17, "udp") + "1,2,3"
        send_udp(udp_port, line.encode(), line[:-6].encode(), b"<30>Dec 31 22:06:33 dhcpd[1]: x")
        await until(lambda: len(got.messages) == 3)
        assert [m.parser for m in got.messages] == ["pf_filterlog", "pf_filterlog", None]
        assert got.messages[0].fields["src_ip"] == "192.0.2.10"
        assert got.messages[0].hostname == "fw.example.com"
        stats = flat(handle)
        assert (stats["parse_errors"], stats["parse_partial"]) == (1, 1)
    finally:
        await handle.close()


# --- the presets ------------------------------------------------------------------


def blocked(at: float, action: str = "block") -> asnf.SyslogMessage:
    text = (ip4(6, "tcp") + f"{at:.0f},22,0,S,1,,1,,").replace("block", action)
    return testing.message(text, parser=PF, received_at=at)


def test_twenty_blocked_packets_from_one_source_make_one_event() -> None:
    events = asnf.EventDetector(PF.rules).feed([blocked(1000.0 + n) for n in range(25)])
    assert [(event.rule, event.key) for event in events] == [("denied_traffic", "192.0.2.10")]
    passed = [blocked(1000.0 + n, "pass") for n in range(25)]
    assert asnf.EventDetector(PF.rules).feed(passed) == []


def test_a_broken_header_without_addresses_makes_no_event() -> None:
    lines = [testing.message(f"{HEAD}4,bad-hlen=4,", parser=PF, received_at=n) for n in range(25)]
    assert lines[0].fields["error"] == "bad-hlen=4"
    assert asnf.EventDetector(PF.rules).feed(lines) == []


@pytest.mark.parametrize("header", ["Dec 10 07:58:01 ", "Dec 10 07:58:01 fw ", None])
@pytest.mark.parametrize("program", ["openvpn", "sshd", "filterlogs"])
def test_a_packet_another_program_names_is_none(header: str | None, program: str) -> None:
    """Only filterlog writes them; others log what strangers choose."""
    text = ip4(17, "udp") + "1,2,3"
    rfc5424 = "1 2026-12-10T07:58:01Z fw {} 7 - - {}"
    line = f"<134>{header}{{}}[7]: {{}}" if header else f"<134>{rfc5424}"
    assert testing.message(line.format(program, text), parser=PF).parser is None
    assert testing.message(line.format("filterlog", text), parser=PF).parser == "pf_filterlog"


def test_what_is_blocked_on_its_way_out_makes_no_event() -> None:
    text = (ip4(6, "tcp") + "1,22,0,S,1,,1,,").replace(",in,", ",out,")
    lines = [testing.message(text, parser=PF, received_at=1000.0 + n) for n in range(25)]
    assert asnf.EventDetector(PF.rules).feed(lines) == []


def test_the_same_connection_attempt_again_is_a_repeat() -> None:
    first = blocked(1000.0)
    again = testing.message(
        first.msg.replace("4711", "4712").replace(",S,1,", ",S,2,"), parser=PF, received_at=1001.0
    )
    keep = asnf.RepeatFilter(ignore_fields=PF.repeat_ignore)
    assert keep.filter([first, again])[0] == [first]
    # Another port is another connection, and a line read only in part
    # may hold more than its fields say.
    other = blocked(1002.0)
    cut = [replace(message, fields_partial=True) for message in (first, again)]
    assert keep.filter([other, *cut])[0] == [other, *cut]


def test_the_presets_name_fields_the_parser_gives() -> None:
    known = set(ip4_fields(6, "tcp")) | set(ip6_fields(6, "tcp"))
    known |= {"tcp_seq", "tcp_ack", "tcp_window", "icmp_seq"}
    assert set(PF.summary_fields) <= known
    assert set(PF.repeat_ignore) <= known
    asnf.SyslogAggregator(fields=PF.summary_fields)
    # Read from the source, not checked on a device.
    assert PF.rules_checked == frozenset()


def test_the_parser_is_pickled_by_name() -> None:
    assert pickle.loads(pickle.dumps(PF)) is PF  # noqa: S301 -- our own bytes


def test_an_address_read_as_a_programs_name_is_refused() -> None:
    """Without "filterlog" in front, the header's reader can take the start
    of a line up to the first colon for a program's name."""
    line = (
        "<134>Dec 12 10:57:33 fw 4,,,0,em0,match,block,in,6,0,0,1,udp,17,40,2001:db8::1,2001:db8::2"
    )
    found = testing.message(f"{line},1,2,20", parser=PF)
    assert found.parser is None
    assert found.fields == {}


@pytest.mark.parametrize("rest", [",", ",,", "datalength="])
def test_an_empty_value_gives_no_field(rest: str) -> None:
    line = f"{HEAD}4,0x0,,64,1,0,,47,gre,60,192.0.2.1,192.0.2.2,{rest}"
    found = parse_filterlog(line, UTC)
    assert found.fields["protocol"] == "gre"
    assert all(found.fields.values())
