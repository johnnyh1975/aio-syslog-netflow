"""parsers.UNIFI: firewall lines and CEF events of UniFi gateways.

The lines have the shape of real ones, with invented values; the real
ones are in tests/test_unifi_real_lines.py.
"""

from __future__ import annotations

import json
import pickle
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._parsed import MAX_PAIRS
from aio_syslog_netflow._unifi.parser import parse_unifi
from aio_syslog_netflow.errors import ParseError

from .conftest import send_udp
from .test_hub_udp import Collector, flat, sub, udp, until

UNIFI = parsers.UNIFI
CORPUS = Path(__file__).parent / "corpus" / "syslog"

MAC = "02:00:00:00:00:01:02:00:00:00:00:0a:08:00"
IP = "SRC=192.0.2.10 DST=198.51.100.5 LEN=59 TOS=00 PREC=0x00 TTL=64 ID=1 DF "
LINE = f'[LAN_LOCAL-RET-2147483647] DESCR="no rule description" IN=br0 OUT= MAC={MAC} {IP}'
UDP = LINE + "PROTO=UDP SPT=61975 DPT=53 LEN=39 MARK=0 "
FIELDS = {
    "chain": "LAN_LOCAL",
    "action": "return",
    "rule_id": "2147483647",
    "rule_description": "no rule description",
    "in_interface": "br0",
    "dst_mac": "02:00:00:00:00:01",
    "src_mac": "02:00:00:00:00:0a",
    "ether_type": "0x0800",
    "src_ip": "192.0.2.10",
    "dst_ip": "198.51.100.5",
    "length": "59",
    "tos": "00",
    "prec": "0x00",
    "ttl": "64",
    "ip_id": "1",
    "ip_flags": "DF",
}


def read(text: str) -> tuple[Mapping[str, str], bool]:
    """Fields and partial of a line that repeats nothing."""
    line = parse_unifi(text, UTC)
    assert (line.duplicates, line.repeated) == (0, frozenset())
    return line.fields, line.partial


# --- firewall lines ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("tail", "expected"),
    [
        pytest.param(
            "PROTO=UDP SPT=61975 DPT=53 LEN=39 MARK=0 ",
            {
                "protocol": "UDP",
                "src_port": "61975",
                "dst_port": "53",
                "data_length": "39",
                "mark": "0",
            },
            id="udp-has-a-length-of-its-own",
        ),
        pytest.param(
            "PROTO=TCP SPT=443 DPT=38584 SEQ=658 ACK=589 WINDOW=281 ACK PSH URGP=0 MARK=1a0000 ",
            {
                "protocol": "TCP",
                "src_port": "443",
                "dst_port": "38584",
                "tcp_seq": "658",
                "tcp_ack": "589",
                "tcp_window": "281",
                "tcp_flags": "PA",
                "tcp_urgent": "0",
                "mark": "1a0000",
            },
            id="tcp-ack-is-a-number-and-a-flag",
        ),
        pytest.param(
            "PROTO=ICMP TYPE=8 CODE=0 ID=77 SEQ=2 ",
            {
                "protocol": "ICMP",
                "icmp_type": "8",
                "icmp_code": "0",
                "icmp_id": "77",
                "icmp_seq": "2",
            },
            id="icmp-has-an-id-of-its-own",
        ),
        pytest.param(
            "PROTO=ICMP TYPE=3 CODE=4 [SRC=198.51.100.5 DST=192.0.2.10 LEN=1500 PROTO=TCP "
            "SPT=1 DPT=2 ] MTU=1400 MARK=0",
            {
                "protocol": "ICMP",
                "icmp_type": "3",
                "icmp_code": "4",
                "inner_packet": "SRC=198.51.100.5 DST=192.0.2.10 LEN=1500 PROTO=TCP SPT=1 DPT=2",
                "mtu": "1400",
                "mark": "0",
            },
            id="icmp-error-carries-the-packet-it-answers",
        ),
        pytest.param("PROTO=2 ", {"protocol": "2"}, id="igmp-by-number"),
        pytest.param(
            "MF FRAG:185 PROTO=UDP ",
            {"protocol": "UDP", "fragment": "185", "ip_flags": "DF+MF"},
            id="a-later-fragment-has-no-ports",
        ),
        pytest.param(
            "PROTO=TCP INCOMPLETE [8 bytes] ",
            {"protocol": "TCP", "error": "INCOMPLETE [8 bytes]"},
            id="a-broken-packet",
        ),
    ],
)
def test_each_protocol(tail: str, expected: dict[str, str]) -> None:
    assert read(LINE + tail) == (FIELDS | expected, False)


def test_ipv6() -> None:
    line = (
        '[LAN_LOCAL-RET-2147483646] DESCR="no rule description" IN=br0 OUT= '
        "MAC=02:00:00:00:00:fb:02:00:00:00:00:0c:86:dd SRC=fe80::1 DST=ff02::fb LEN=106 TC=0 "
        "HOPLIMIT=255 FLOWLBL=657152 PROTO=UDP SPT=5353 DPT=5353 LEN=66 MARK=1a0000 "
    )
    fields, partial = read(line)
    assert not partial
    assert (fields["src_ip"], fields["dst_ip"], fields["length"]) == ("fe80::1", "ff02::fb", "106")
    assert (fields["traffic_class"], fields["hop_limit"]) == ("0", "255")
    assert (fields["flow_label"], fields["data_length"]) == ("657152", "66")
    assert (fields["ether_type"], fields["dst_mac"]) == ("0x86dd", "02:00:00:00:00:fb")


@pytest.mark.parametrize(
    ("label", "chain", "action", "rule_id"),
    [
        ("WAN_LOCAL-D-2147483647", "WAN_LOCAL", "block", "2147483647"),
        ("LAN_WAN-A-1", "LAN_WAN", "allow", "1"),
        ("CUSTOM1_WAN-R-30001", "CUSTOM1_WAN", "reject", "30001"),
        ("WAN_IN-DNAT-1", "WAN_IN", "dnat", "1"),
        # The older order, and a rule set's default.
        ("WAN_OUT-2000-A", "WAN_OUT", "allow", "2000"),
        ("LAN_LOCAL-default-D", "LAN_LOCAL", "block", "default"),
        # A label another tool sets for the gateway's rules.
        ("UNIFI-WAN_LOCAL-D-INVALID", "UNIFI-WAN_LOCAL", "block", "INVALID"),
        ("WAN_IN-D", "WAN_IN", "block", None),
        # No verdict: missing, not guessed.
        ("GUEST_WAN-30004", "GUEST_WAN", None, "30004"),
        ("GUEST_WAN", "GUEST_WAN", None, None),
        ("my-zone", "my-zone", None, None),
        ("-", "-", None, None),
    ],
)
def test_the_label(label: str, chain: str, action: str | None, rule_id: str | None) -> None:
    fields, partial = read(UDP.replace("LAN_LOCAL-RET-2147483647", label))
    assert not partial
    assert (fields["chain"], fields.get("action"), fields.get("rule_id")) == (
        chain,
        action,
        rule_id,
    )


def test_a_description_is_no_verdict() -> None:
    line = UDP.replace("LAN_LOCAL-RET-2147483647", "GUEST_WAN-30004").replace(
        "no rule description", '[GUEST_WAN]Block "Unauthorized" Traffic'
    )
    fields, _ = read(line)
    assert "action" not in fields
    assert fields["rule_description"] == '[GUEST_WAN]Block "Unauthorized" Traffic'


@pytest.mark.parametrize(
    "lead", ["", "gateway ", "kernel: ", "kernel: [14923.456] ", "gateway kernel: [    3.1] "]
)
def test_what_may_stand_before_the_label(lead: str) -> None:
    assert read(lead + UDP) == read(UDP)


def test_an_older_line_without_a_description() -> None:
    fields, partial = read(
        "[WAN_LOCAL-default-D]IN=eth0 OUT= " + IP + "PROTO=UDP SPT=1 DPT=2 LEN=9"
    )
    assert (fields["chain"], fields["in_interface"], partial) == ("WAN_LOCAL", "eth0", False)
    assert "rule_description" not in fields


def test_a_mac_field_of_another_length_stays_whole() -> None:
    fields, _ = read(UDP.replace(MAC, "02:00:00:00:00:01"))
    assert fields["mac"] == "02:00:00:00:00:01"
    assert "src_mac" not in fields


def test_a_mac_field_with_the_ip_header_behind_it() -> None:
    """As a USG writes it."""
    assert read(UDP.replace(MAC, f"{MAC}:45:00:00:3c")) == read(UDP)


def test_a_line_cut_short_gives_what_it_holds() -> None:
    whole = UDP.rstrip()
    for end in range(whole.index("DESCR=") + len('DESCR="') + 1, len(whole)):
        fields, partial = read(whole[:end])
        assert fields["chain"] == "LAN_LOCAL"
        # From the destination port on, a cut cannot be seen, nor one
        # within the protocol's name.
        named = whole[:end].endswith(("PROTO=U", "PROTO=UD"))
        assert partial is (end <= whole.index("DPT=") + len("DPT=") and not named), whole[:end]
    fields, partial = read(LINE + "PROTO=ICMP TYPE=3 CODE=1 [SRC=192.0.2.1 DST=")
    assert (fields["inner_packet"], partial) == ("SRC=192.0.2.1 DST=", True)


def test_a_key_that_comes_twice() -> None:
    line = parse_unifi(UDP + "SPT=1 SPT=61975", UTC)
    assert line.fields["src_port"] == "61975"
    assert (line.duplicates, line.repeated) == (1, frozenset({"src_port"}))


def test_more_pairs_than_a_line_can_have() -> None:
    many = " ".join(f"K{n}=1" for n in range(MAX_PAIRS))
    fields, partial = read(f"{UDP}MTU=1500 {many} UID=0")
    assert partial
    assert fields["mtu"] == "1500"
    assert "uid" not in fields


def test_a_name_the_kernel_does_not_write_is_no_field() -> None:
    """Its field would pass for one of the parser's own."""
    line = parse_unifi(UDP + "EVENT=login USER=root", UTC)
    assert not line.partial
    assert not line.fields.keys() & {"event", "user"}


# --- CEF events -------------------------------------------------------------------

BLOCKED = (
    "CEF:0|Ubiquiti|UniFi Network|11.0.104|203|Blocked by Firewall|4|UNIFIcategory=Security "
    "UNIFIhost=gateway proto=TCP spt=50646 dpt=853 act=blocked app=DNS over TLS "
    "UNIFIpolicyName=Work block gateway deviceInboundInterface=Work UNIFIdstDeviceIp=192.0.2.1 "
    "UNIFIsrcClientAlias=Phone-01 53:03 UNIFIsrcClientIp=192.0.2.215 UNIFIflowId=null "
    "UNIFIutcTime=2026-12-01T05:57:31.663Z msg=Phone-01 53:03 was blocked."
)


def event(event_id: str, name: str, pairs: str, version: str = "11.1.61") -> str:
    return f"CEF:0|Ubiquiti|UniFi Network|{version}|{event_id}|{name}|4|{pairs}"


def test_an_event_gets_the_usual_names_and_keeps_its_own() -> None:
    line = parse_unifi(BLOCKED, UTC)
    assert line.fields == {
        "product": "UniFi Network",
        "product_version": "11.0.104",
        "event_id": "203",
        "event_name": "Blocked by Firewall",
        "event_severity": "4",
        "UNIFIcategory": "Security",
        "UNIFIhost": "gateway",
        "protocol": "TCP",
        "src_port": "50646",
        "dst_port": "853",
        "action": "block",
        "application": "DNS over TLS",
        "UNIFIpolicyName": "Work block gateway",
        "in_interface": "Work",
        "UNIFIdstDeviceIp": "192.0.2.1",
        "UNIFIsrcClientAlias": "Phone-01 53:03",
        "UNIFIsrcClientIp": "192.0.2.215",
        "UNIFIflowId": "null",
        "UNIFIutcTime": "2026-12-01T05:57:31.663Z",
        "message": "Phone-01 53:03 was blocked.",
        "src_ip": "192.0.2.215",
        "dst_ip": "192.0.2.1",
    }
    assert line.timestamp == datetime(2026, 12, 1, 5, 57, 31, 663000, tzinfo=UTC)
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())


def test_what_may_stand_before_an_event() -> None:
    # The syslog header's reader takes "CEF" for the program's name.
    for lead in ("", "gateway CEF:", "gateway "):
        assert parse_unifi(lead + BLOCKED.removeprefix("CEF:"), UTC) == parse_unifi(BLOCKED, UTC)


def test_two_source_addresses_are_marked() -> None:
    """The second may be part of a name: ``x src=203.0.113.8``."""
    pairs = "UNIFIsrcClientHostname=x src=203.0.113.8 UNIFIsrcClientIp=192.0.2.8"
    line = parse_unifi(event("203", "Blocked by Firewall", pairs), UTC)
    assert line.fields["src_ip"] == "203.0.113.8"
    assert (line.duplicates, line.repeated) == (0, frozenset({"src_ip"}))
    same = event("203", "Blocked by Firewall", "src=192.0.2.8 UNIFIsrcClientIp=192.0.2.8")
    assert read(same)[0]["src_ip"] == "192.0.2.8"


def test_an_event_of_unifi_os_lacks_a_part_of_the_header() -> None:
    fields, partial = read(
        "CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|1|msg=somebody accessed the UniFi OS | web"
    )
    assert not partial
    assert fields == {
        "product": "UniFi OS",
        "product_version": "4.3.6",
        "event_name": "admins",
        "event_severity": "1",
        "message": "somebody accessed the UniFi OS | web",
    }
    whole, _ = read("CEF:0|Ubiquiti|UniFi OS|9.9|7|Somebody|1|msg=x")
    assert (whole["event_id"], whole["event_name"]) == ("7", "Somebody")


def test_a_name_is_no_address() -> None:
    fields, _ = read(event("203", "Blocked by Firewall", "UNIFIsrcClientIp=client-01"))
    assert "src_ip" not in fields


def test_the_action_of_an_event() -> None:
    # 11.1 leaves act out of a block; other events say nothing of traffic.
    assert read(event("203", "Blocked by Firewall", "cnt=1"))[0]["action"] == "block"
    assert "action" not in read(event("201", "Device Offline", "cnt=1"))[0]
    assert read(event("203", "x", "act=allowed"))[0]["action"] == "allow"
    assert read(event("203", "x", "act=monitored"))[0]["action"] == "monitored"


def test_escapes_and_empty_values() -> None:
    text = (
        r"CEF:0|Ubiquiti|Uni\|Fi|1|546|A \\ B|5|UNIFIadmin=  UNIFIsettingsChanges=a\=b; c\nd\re "
        r"path=C:\temp\\ msg=last"
    )
    fields, partial = read(text)
    assert (fields["product"], fields["event_name"]) == ("Uni|Fi", "A \\ B")
    assert fields["UNIFIsettingsChanges"] == "a=b; c\nd\re"
    assert fields["path"] == "C:\\temp\\"
    assert ("UNIFIadmin" in fields, partial) == (False, False)


def test_a_name_that_reads_as_a_pair_is_marked() -> None:
    """A client that calls itself ``x src=203.0.113.9`` appears several
    times in an event, so the invented address does too."""
    name = "x src=203.0.113.9"
    line = parse_unifi(
        event(
            "400",
            "WiFi Client Connected",
            f"UNIFIclientAlias={name} UNIFIclientHostname={name} msg={name} connected",
        ),
        UTC,
    )
    assert line.fields["src_ip"] == "203.0.113.9"
    assert line.repeated == {"src_ip"}
    assert line.duplicates == 1  # "203.0.113.9 connected"


def test_an_address_taken_from_a_repeated_key_is_marked_too() -> None:
    line = parse_unifi(event("203", "x", "UNIFIsrcClientIp=192.0.2.8 UNIFIsrcClientIp=1"), UTC)
    assert line.repeated == {"UNIFIsrcClientIp", "src_ip"}


@pytest.mark.parametrize(
    "value",
    [
        "yesterday",
        "2026-02-30T10:00:00Z",
        "2026-12-01T05:57:31",
        "0001-01-01T00:00:00+23:59",
        "2026-12-01T05:57:31Z UNIFIutcTime=2026-12-01T05:57:32Z",
    ],
)
def test_a_time_that_cannot_be_trusted_is_not_used(value: str) -> None:
    assert parse_unifi(event("100", "x", f"UNIFIutcTime={value}"), UTC).timestamp is None


def test_events_that_are_not_whole() -> None:
    assert read(event("100", "Internet Down", "")) == (
        {
            "product": "UniFi Network",
            "product_version": "11.1.61",
            "event_id": "100",
            "event_name": "Internet Down",
            "event_severity": "4",
        },
        False,
    )
    for pairs in ("no pairs here", "stray cnt=1"):
        assert read(event("100", "Internet Down", pairs))[1]


def test_more_pairs_than_an_event_can_have() -> None:
    many = " ".join(f"k{n}=1" for n in range(MAX_PAIRS))
    line = parse_unifi(event("203", "x", many + " src=192.0.2.1"), UTC)
    assert line.partial
    assert line.repeated == {"src_ip"}
    assert "src_ip" not in line.fields
    assert line.fields[f"k{MAX_PAIRS - 1}"] == "1"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "gateway earlyoom[1024]: mem avail:  1679 of  3946 MiB (42.55%)",
        "Failed password for admin from 192.0.2.7 port 5454 ssh2",
        "[WAN_LOCAL-D-1] something else",
        "[WAN LOCAL] IN=eth0",
        "one two [WAN_LOCAL-D-1] IN=eth0",
        "dnsmasq: [WAN_LOCAL-D-1] IN=eth0",
        "IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2",
        "CEF:0|Another|Product|1|2|Name|3|src=192.0.2.1",
        "CEF:0|Ubiquiti|UniFi Network|11.1.61|100|Internet Down",
    ],
)
def test_other_lines_are_refused(text: str) -> None:
    with pytest.raises(ParseError):
        parse_unifi(text, UTC)


# --- behind a syslog header -------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "timestamp"),
    [
        ("unifi-gateway-firewall", "2026-12-12T10:57:33+00:00"),
        # The event's own time, with its fraction.
        ("unifi-network-cef", "2026-12-12T10:57:33.190000+00:00"),
    ],
)
def test_the_corpus_lines(name: str, timestamp: str) -> None:
    case = json.loads((CORPUS / f"{name}.json").read_text())
    received = datetime.fromisoformat(case["received"]).timestamp()
    message = testing.message(case["input"], parser=UNIFI, received_at=received, timezone=UTC)
    assert (message.parser, message.hostname) == ("unifi", "gateway")
    assert message.timestamp == datetime.fromisoformat(timestamp)
    assert message.msg == case["expected"]["msg"]


EVENT = "CEF:0|Ubiquiti|UniFi Network|1|201|x|6|src=192.0.2.1 x="


@pytest.mark.parametrize(
    "text",
    [
        f"dnsmasq[4797]: forwarded {EVENT} to 192.0.2.4",
        f"sshd[45]: Invalid user {EVENT} from 198.51.100.9 port 5454",
        "sshd[45]: Invalid user [W-D-1]IN= SRC=192.0.2.1 DST=192.0.2.2 PROTO=2 from 198.51.100.9",
        f"sshd: {EVENT}",
        f"gateway dnsmasq: {EVENT}",
        f"gateway sshd[45]: {EVENT}",
    ],
)
def test_text_that_strangers_choose_is_no_event(text: str) -> None:
    """Another program logs it, and its name stands before."""
    assert testing.message(f"<30>Dec 12 10:57:33 gateway {text}", parser=UNIFI).fields == {}


async def test_a_subscription_counts_the_other_programs(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got, owner="unifi", parser=UNIFI))
    try:
        header = "<13>Dec 12 10:57:33 gateway gateway "
        send_udp(
            udp_port,
            (header + UDP).encode(),
            (header + UDP[:120]).encode(),
            ("Dec 12 10:57:33 gateway " + BLOCKED).encode(),
            (header + "systemd[1]: Started").encode(),
        )
        await until(lambda: len(got.messages) == 4)
        assert [m.parser for m in got.messages] == ["unifi", "unifi", "unifi", None]
        stats = flat(handle)
        assert (stats["parse_errors"], stats["parse_partial"]) == (1, 1)
    finally:
        await handle.close()


# --- the presets ------------------------------------------------------------------


def message(text: str, at: float) -> asnf.SyslogMessage:
    return testing.message(text, parser=UNIFI, received_at=at)


def events(*messages: asnf.SyslogMessage) -> list[tuple[str, str | None, str | None]]:
    found = asnf.EventDetector(UNIFI.rules).feed(messages)
    return [(one.rule, one.key, one.state) for one in found]


def test_twenty_blocked_packets_from_one_source_make_one_event() -> None:
    dropped = UDP.replace("-RET-", "-D-")
    assert events(*(message(dropped, 1000.0 + n) for n in range(25))) == [
        ("denied_traffic", "192.0.2.10", None)
    ]
    assert events(*(message(UDP, 1000.0 + n) for n in range(25))) == []


def test_the_events_unifi_network_reports() -> None:
    threat = "Threat Detected and Blocked"
    assert events(
        message(event("201", threat, "src=203.0.113.9 act=blocked"), 1.0),
        message(event("201", threat, "UNIFIsrcClientMac=02:00:00:00:00:04"), 2.0),
        # Detection alone: seen, not stopped.
        message(event("200", "Threat Detected", "src=192.0.2.5 act=allowed"), 2.5),
        message(event("201", threat, "src=203.0.113.9 act=blocked"), 3.0),
        message(event("544", "Network Accessed", "src=192.0.2.5"), 4.0),
        message(event("545", "Config Created", "UNIFIsettingsSection=Network"), 5.0),
        message(event("549", "Config Removed", "UNIFIsettingsSection=Network"), 6.0),
        message(event("400", "WiFi Client Connected", "UNIFIclientIp=192.0.2.6"), 7.0),
    ) == [
        ("ips_alert", "203.0.113.9", None),
        ("ips_alert", "02:00:00:00:00:04", None),
        ("ips_alert", "192.0.2.5", None),
        ("admin_access", "192.0.2.1/192.0.2.5", None),
        ("config_change", "Network", None),
        ("config_change", "Network", None),
    ]


def test_a_name_cannot_turn_a_blocked_event_into_an_allowed_one() -> None:
    """The event's name stands before anything a device can write."""
    line = event("203", "Blocked by Firewall", "UNIFIsrcClientAlias=x act=allowed src=192.0.2.5")
    read = parse_unifi(line, UTC)
    assert read.fields["action"] == "block"
    allowed = parse_unifi(event("203", "Blocked by Firewall", "act=allowed"), UTC)
    assert (allowed.fields["action"], allowed.repeated) == ("block", frozenset({"action"}))
    assert {"action", "src_ip"} <= read.repeated
    found = asnf.EventDetector(UNIFI.rules).feed(message(line, 1000.0 + n) for n in range(20))
    assert [(one.rule, one.ambiguous) for one in found] == [("denied_traffic", True)]


@pytest.mark.parametrize("name", ["UNIFIclientHostname", "UNIFIclientAlias", "UNIFIwifiName"])
def test_an_address_first_named_behind_a_chosen_name_is_marked(name: str) -> None:
    line = event("201", "Threat Detected", f"proto=TCP {name}=x src=198.51.100.66 msg=y")
    assert parse_unifi(line, UTC).repeated == {"src_ip"}
    [alert] = asnf.EventDetector(UNIFI.rules).feed([message(line, 1.0)])
    assert (alert.rule, alert.key, alert.ambiguous) == ("ips_alert", "198.51.100.66", True)
    # A name may begin with a space, which leaves it empty.
    line = event("201", "Threat Detected", f"proto=TCP {name}= src=198.51.100.66 msg=y")
    assert parse_unifi(line, UTC).repeated == {"src_ip"}
    # As UniFi writes it.
    before = event("201", "Threat Detected", f"src=198.51.100.66 {name}=x msg=y")
    assert parse_unifi(before, UTC).repeated == frozenset()


def test_a_name_cannot_hide_the_address() -> None:
    """The name's own "address" comes first and is none."""
    pairs = "UNIFIsrcClientHostname=x UNIFIsrcClientIp=z UNIFIsrcClientIp=192.0.2.104"
    line = event("203", "Blocked by Firewall", pairs)
    read = parse_unifi(line, UTC)
    assert "src_ip" not in read.fields
    assert read.repeated == {"UNIFIsrcClientIp", "src_ip"}
    found = asnf.EventDetector(UNIFI.rules).feed(message(line, 1000.0 + n) for n in range(20))
    assert [(one.rule, one.ambiguous) for one in found] == [("denied_traffic", True)]


def test_a_pair_cannot_be_a_part_of_the_header() -> None:
    header = "<13>Dec 12 10:57:33 gw CEF:0|Ubiquiti|UniFi OS|4.3.6|admins|5|"
    line = message(f"{header}UNIFIadmin=x event_id=544 src=192.0.2.7 msg=y", 1.0)
    assert "event_id" not in line.fields
    assert line.fields_repeated == {"event_id"}
    assert events(line) == []


def test_two_spellings_of_an_address_are_the_same() -> None:
    line = event("201", "x", "src=2001:db8::1 UNIFIsrcClientIp=2001:0db8::1")
    assert parse_unifi(line, UTC).repeated == frozenset()


def test_an_address_unifi_contradicts_is_marked() -> None:
    line = event("203", "x", "dst=203.0.113.9 UNIFIdstClientIp=192.0.2.7 UNIFIdstDeviceIp={}")
    assert parse_unifi(line.format("192.0.2.8"), UTC).repeated == {"dst_ip"}
    assert parse_unifi(line.format("203.0.113.9"), UTC).repeated == frozenset()


@pytest.mark.parametrize(
    ("label", "expected"),
    [
        ("WAN_IN-B-4000000003-D", {"chain": "WAN_IN", "action": "block", "rule_id": "4000000003"}),
        ("WAN_IN-A-7-D", {"chain": "WAN_IN", "action": "allow", "rule_id": "7"}),
        ("LAN_WAN-B-1", {"chain": "LAN_WAN", "action": "block", "rule_id": "1"}),
    ],
)
def test_a_label_with_a_letter_on_both_sides(label: str, expected: dict[str, str]) -> None:
    fields, _ = read(UDP.replace("LAN_LOCAL-RET-2147483647", label))
    assert {name: fields[name] for name in ("chain", "action", "rule_id")} == expected


def test_a_client_cannot_make_anothers_events_repeats_of_its_own() -> None:
    """Its name brings the victim's values, so that the fields are the same."""
    victim = "UNIFIsrcClientAlias=hub UNIFIsrcClientIp=192.0.2.104 msg=hub was blocked"
    own = victim.removesuffix(" msg=hub was blocked")
    attacker = f"{own} msg=hub was blocked UNIFIsrcClientIp=192.0.2.66 msg=was blocked"
    lines = [
        message(event("203", "Blocked by Firewall", f"{pairs} UNIFIutcTime={at}"), 1000.0 + at)
        for at, pairs in enumerate([attacker, victim, victim])
    ]
    assert lines[0].fields["src_ip"] == lines[1].fields["src_ip"]
    keep = asnf.RepeatFilter(ignore_fields=UNIFI.repeat_ignore)
    assert keep.filter(lines)[0] == lines[:2]


def test_two_gateways_have_a_connection_of_the_same_name_each() -> None:
    down = event("100", "Internet Down", "UNIFIwanId=WAN1")
    up = event("107", "Internet Restored", "UNIFIwanId=WAN1")
    lines = [
        message(f"<13>Dec 12 10:57:33 {host} {text}", at)
        for at, (host, text) in enumerate([("gw1", down), ("gw2", down), ("gw2", up)])
    ]
    assert events(*lines) == [
        ("internet_status", "192.0.2.1/gw1/WAN1", "down"),
        ("internet_status", "192.0.2.1/gw2/WAN1", "down"),
        ("internet_status", "192.0.2.1/gw2/WAN1", "up"),
    ]


def test_the_internet_connection_has_a_state() -> None:
    down = event("100", "Internet Down", "UNIFIwanId=WAN1")
    up = event("107", "Internet Restored", "UNIFIwanId=WAN1")
    assert events(message(down, 1.0), message(down, 2.0), message(up, 3.0), message(down, 4.0)) == [
        ("internet_status", "192.0.2.1/WAN1", "down"),
        ("internet_status", "192.0.2.1/WAN1", "up"),
        ("internet_status", "192.0.2.1/WAN1", "down"),
    ]


def test_the_same_connection_attempt_again_is_a_repeat() -> None:
    keep = asnf.RepeatFilter(ignore_fields=UNIFI.repeat_ignore)
    first = message(UDP, 1000.0)
    again = message(UDP.replace(" ID=1 ", " ID=2 "), 1001.0)
    other = message(UDP.replace("SPT=61975", "SPT=61976"), 1002.0)
    assert keep.filter([first, again, other])[0] == [first, other]


def test_the_presets() -> None:
    asnf.SyslogAggregator(fields=UNIFI.summary_fields)
    assert set(UNIFI.summary_fields) <= {*FIELDS, "event_id", "protocol"}
    # Read from lines others published, not checked on a device.
    assert UNIFI.rules_checked == frozenset()
    assert pickle.loads(pickle.dumps(UNIFI)) is UNIFI  # noqa: S301 -- our own bytes
