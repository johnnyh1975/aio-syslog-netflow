"""parsers.MIKROTIK: the log of RouterOS in each format it can send.

The lines have the shapes MikroTik documents and users post
(docs/references.md), with invented values; real ones are in
tests/test_mikrotik_real_lines.py.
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
from aio_syslog_netflow._mikrotik.parser import parse_mikrotik
from aio_syslog_netflow.errors import ParseError

from .conftest import send_udp
from .test_hub_udp import Collector, flat, sub, udp, until

MIKROTIK = parsers.MIKROTIK
CORPUS = Path(__file__).parent / "corpus" / "syslog"

CLIENT = "02:00:00:00:00:0a"
HEADER = "<30>Dec 12 10:57:33 router "
PACKET = (
    f"in:ether1 out:(unknown 0), connection-state:new src-mac {CLIENT}, proto TCP (SYN), "
    "203.0.113.7:59388->198.51.100.5:23, len 40"
)
PACKET_FIELDS = {
    "in_interface": "ether1",
    "connection_state": "new",
    "src_mac": CLIENT,
    "protocol": "TCP",
    "tcp_flags": "S",
    "src_ip": "203.0.113.7",
    "src_port": "59388",
    "dst_ip": "198.51.100.5",
    "dst_port": "23",
    "length": "40",
}


def read(text: str) -> Mapping[str, str]:
    """The fields of a whole line that repeats nothing."""
    line = parse_mikrotik(text, UTC)
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())
    assert line.timestamp is None
    return line.fields


# --- the firewall -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "description"),
    [
        ("", None),
        ("drop-in ", "drop-in"),
        ("Drop ALL Input, ", "Drop ALL Input"),
        ("core1: drop-in ", "core1: drop-in"),
    ],
)
def test_the_log_prefix(prefix: str, description: str | None) -> None:
    fields = dict(read(f"firewall,info {prefix}input: {PACKET}"))
    assert fields.pop("rule_description", None) == description
    assert fields == {"topics": "firewall,info", "chain": "input"} | PACKET_FIELDS


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        pytest.param(
            "forward: in:bridge LAN out:<pppoe-test>, proto UDP, 192.0.2.10:1->198.51.100.5:53, "
            "len 60",
            {
                "chain": "forward",
                "in_interface": "bridge LAN",
                "out_interface": "<pppoe-test>",
                "protocol": "UDP",
                "src_ip": "192.0.2.10",
                "src_port": "1",
                "dst_ip": "198.51.100.5",
                "dst_port": "53",
                "length": "60",
            },
            id="names-the-user-chose",
        ),
        pytest.param(
            f"forward: in:lan out:sfp1, src-mac {CLIENT}, proto TCP (ACK,PSH), "
            "192.0.2.10:5655->198.51.100.5:443, "
            "NAT (192.0.2.10:5655->203.0.113.2:1024)->198.51.100.5:443, len 48",
            {
                "chain": "forward",
                "in_interface": "lan",
                "out_interface": "sfp1",
                "src_mac": CLIENT,
                "protocol": "TCP",
                "tcp_flags": "PA",
                "src_ip": "192.0.2.10",
                "src_port": "5655",
                "dst_ip": "198.51.100.5",
                "dst_port": "443",
                "nat": "(192.0.2.10:5655->203.0.113.2:1024)->198.51.100.5:443",
                "nat_src_ip": "203.0.113.2",
                "nat_src_port": "1024",
                "length": "48",
            },
            id="source-nat",
        ),
        pytest.param(
            "srcnat: in:(none) out:sfp1, proto ICMP (type 8, code 0), 192.0.2.10->198.51.100.5, "
            "prio 2->0, len 50",
            {
                "chain": "srcnat",
                "out_interface": "sfp1",
                "protocol": "ICMP",
                "icmp_type": "8",
                "icmp_code": "0",
                "src_ip": "192.0.2.10",
                "dst_ip": "198.51.100.5",
                "priority": "2->0",
                "length": "50",
            },
            id="icmp-has-no-ports",
        ),
        pytest.param(
            "input: in:wan out:(unknown 0), connection-state:new, proto TCP (SYN), "
            "[2001:db8::1]:40384->[2001:db8::2]:22, len 40",
            {
                "chain": "input",
                "in_interface": "wan",
                "connection_state": "new",
                "protocol": "TCP",
                "tcp_flags": "S",
                "src_ip": "2001:db8::1",
                "src_port": "40384",
                "dst_ip": "2001:db8::2",
                "dst_port": "22",
                "length": "40",
            },
            id="ipv6",
        ),
        pytest.param(
            "output: connection-state:established,snat proto UDP, "
            "192.0.2.1:8291->192.0.2.2:33000, len 60",
            {
                "chain": "output",
                "connection_state": "established,snat",
                "protocol": "UDP",
                "src_ip": "192.0.2.1",
                "src_port": "8291",
                "dst_ip": "192.0.2.2",
                "dst_port": "33000",
                "length": "60",
            },
            id="without-interfaces",
        ),
        pytest.param(
            "drop forward: in:lan out:wan, connection-mark:all_up connection-state:new "
            f"src-mac {CLIENT}, proto UDP, 192.0.2.10:1->198.51.100.5:53, len 60",
            {
                "rule_description": "drop",
                "chain": "forward",
                "in_interface": "lan",
                "out_interface": "wan",
                "connection_mark": "all_up",
                "connection_state": "new",
                "src_mac": CLIENT,
                "protocol": "UDP",
                "src_ip": "192.0.2.10",
                "src_port": "1",
                "dst_ip": "198.51.100.5",
                "dst_port": "53",
                "length": "60",
            },
            id="connection-mark",
        ),
        pytest.param(
            f"drop forward: in:ether6 out:ether3, connection-state:invalid src-mac {CLIENT}, "
            "dst-mac ff:ff:ff:ff:ff:ff, eth-proto 0800, UDP, 192.0.2.10:137->192.0.2.255:137, "
            "len 96",
            {
                "rule_description": "drop",
                "chain": "forward",
                "in_interface": "ether6",
                "out_interface": "ether3",
                "connection_state": "invalid",
                "src_mac": CLIENT,
                "dst_mac": "ff:ff:ff:ff:ff:ff",
                "ether_type": "0x0800",
                "protocol": "UDP",
                "src_ip": "192.0.2.10",
                "src_port": "137",
                "dst_ip": "192.0.2.255",
                "dst_port": "137",
                "length": "96",
            },
            id="bridge-filter",
        ),
        pytest.param(
            f"forward: in:ether6 out:ether3, src-mac {CLIENT}, dst-mac ff:ff:ff:ff:ff:ff, "
            "eth-proto 0806, len 46",
            {
                "chain": "forward",
                "in_interface": "ether6",
                "out_interface": "ether3",
                "src_mac": CLIENT,
                "dst_mac": "ff:ff:ff:ff:ff:ff",
                "ether_type": "0x0806",
                "length": "46",
            },
            id="a-frame-without-ip",
        ),
        pytest.param(
            "input: in:wan out:(unknown 0), something new, proto UDP, "
            "192.0.2.10:1->198.51.100.5:53, len 60",
            {
                "chain": "input",
                "in_interface": "wan",
                "protocol": "UDP",
                "src_ip": "192.0.2.10",
                "src_port": "1",
                "dst_ip": "198.51.100.5",
                "dst_port": "53",
                "length": "60",
            },
            id="a-part-unknown-here",
        ),
    ],
)
def test_the_parts_of_a_packet(text: str, expected: dict[str, str]) -> None:
    assert read(text) == expected


def test_a_line_cut_short_or_with_too_much_unknown_is_partial() -> None:
    whole = f"input: {PACKET}"
    for text in (
        whole[: whole.index(", len")],
        whole[: whole.index("->")],
        whole.replace("proto TCP", "something new " * 9 + "proto TCP"),
    ):
        line = parse_mikrotik(text, UTC)
        assert line.partial, text
        assert (line.fields["chain"], line.fields["in_interface"]) == ("input", "ether1")


# --- messages ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("topics", "text", "expected"),
    [
        (
            "system,error,critical",
            "login failure for user admin from 192.0.2.10 via winbox",
            {
                "event": "login_failed",
                "user": "admin",
                "src_ip": "192.0.2.10",
                "service": "winbox",
            },
        ),
        (
            "system,info,account",
            "user admin logged in from 2001:db8::10 via ssh",
            {"event": "login", "user": "admin", "src_ip": "2001:db8::10", "service": "ssh"},
        ),
        (
            "system,error,critical",
            "login failure for user admin via local",
            {"event": "login_failed", "user": "admin", "service": "local"},
        ),
        # WinBox also works without IP.
        (
            "system,info,account",
            f"user admin logged out from {CLIENT} via winbox",
            {"event": "logout", "user": "admin", "src_mac": CLIENT, "service": "winbox"},
        ),
        (
            "system,info",
            "filter rule added by tcp-msg(winbox):admin@192.0.2.10/terminal (*48CC = /ip ...)",
            {
                "event": "config_change",
                "object": "filter rule",
                "change": "added",
                "changed_by": "tcp-msg(winbox):admin@192.0.2.10/terminal",
                "command": "*48CC = /ip ...",
                "service": "tcp-msg(winbox)",
                "user": "admin",
                "src_ip": "192.0.2.10",
            },
        ),
        (
            "system,info",
            "changed scheduled script settings by admin@192.0.2.10",
            {
                "event": "config_change",
                "object": "scheduled script settings",
                "change": "changed",
                "changed_by": "admin@192.0.2.10",
                "user": "admin",
                "src_ip": "192.0.2.10",
            },
        ),
        (
            "system,info",
            "log action changed by admin",
            {
                "event": "config_change",
                "object": "log action",
                "change": "changed",
                "changed_by": "admin",
                "user": "admin",
            },
        ),
        (
            "system,info",
            "static dns entry removed by dhcp-lease/script:lease-script (/ip dns ...)",
            {
                "event": "config_change",
                "object": "static dns entry",
                "change": "removed",
                "changed_by": "dhcp-lease/script:lease-script",
                "command": "/ip dns ...",
            },
        ),
        (
            "system,warning",
            "possible SYN flooding on tcp port 22",
            {"event": "syn_flood", "dst_port": "22"},
        ),
        (
            "dhcp,info",
            f"lan pool assigned 192.0.2.10 for {CLIENT} Ada's phone",
            {
                "event": "dhcp_assigned",
                "dhcp_server": "lan pool",
                "client_ip": "192.0.2.10",
                "client_mac": CLIENT,
                "client_name": "Ada's phone",
            },
        ),
        (
            "dhcp,info",
            f"dhcp1 deassigned 192.0.2.10 from {CLIENT}",
            {
                "event": "dhcp_deassigned",
                "dhcp_server": "dhcp1",
                "client_ip": "192.0.2.10",
                "client_mac": CLIENT,
            },
        ),
        (
            "dhcp,warning",
            f"dhcp1 offering lease 192.0.2.10 for {CLIENT} without success",
            {
                "event": "dhcp_offer_failed",
                "dhcp_server": "dhcp1",
                "client_ip": "192.0.2.10",
                "client_mac": CLIENT,
            },
        ),
        (
            "dhcp,critical",
            f"dhcp alert on bridge: discovered unknown dhcp server, mac {CLIENT}, ip 192.0.2.66",
            {
                "event": "dhcp_unknown_server",
                "interface": "bridge",
                "src_mac": CLIENT,
                "src_ip": "192.0.2.66",
            },
        ),
        (
            "interface,info",
            "ether1 link up (speed 1G, full duplex)",
            {"event": "link_up", "interface": "ether1", "link_speed": "1G, full duplex"},
        ),
        ("interface,info", "ether1 link down", {"event": "link_down", "interface": "ether1"}),
        (
            "wireless,info",
            f"{CLIENT}@wlan1: connected, signal strength -58",
            {
                "event": "wifi_connected",
                "client_mac": CLIENT,
                "interface": "wlan1",
                "signal_strength": "-58",
            },
        ),
        (
            "caps,info",
            f"{CLIENT}@cap-attic disconnected, connection lost, signal strength -92",
            {
                "event": "wifi_disconnected",
                "client_mac": CLIENT,
                "interface": "cap-attic",
                "reason": "connection lost",
                "signal_strength": "-92",
            },
        ),
        # The wifi package names the network too.
        (
            "wireless,info",
            f"{CLIENT}@wifi1(My (guest), Net) disconnected, connection lost, signal strength -56",
            {
                "event": "wifi_disconnected",
                "client_mac": CLIENT,
                "interface": "wifi1",
                "ssid": "My (guest), Net",
                "reason": "connection lost",
                "signal_strength": "-56",
            },
        ),
        (
            "wireless,info",
            f"{CLIENT}@wifi1(Home) roamed to {CLIENT}@wifi2(Home), signal strength -66",
            {
                "event": "wifi_roamed",
                "client_mac": CLIENT,
                "from_interface": "wifi1",
                "interface": "wifi2",
                "ssid": "Home",
                "signal_strength": "-66",
            },
        ),
        (
            "wireless,info",
            f"{CLIENT}@far roamed to {CLIENT}@near, signal strength -66",
            {
                "event": "wifi_roamed",
                "client_mac": CLIENT,
                "from_interface": "far",
                "interface": "near",
                "signal_strength": "-66",
            },
        ),
    ],
)
def test_messages(topics: str, text: str, expected: dict[str, str]) -> None:
    # As sent in the default format, and as the syslog format leaves it.
    assert read(f"{topics} {text}") == {"topics": topics} | expected
    assert read(text) == expected
    # Under another topic the same words are somebody else's text.
    assert read(f"script,info {text}") == {"topics": "script,info", "message": text}


def test_any_other_entry_with_topics_keeps_its_text() -> None:
    assert read("system,info router set aside") == {
        "topics": "system,info",
        "message": "router set aside",
    }


def test_a_user_name_cannot_move_the_address() -> None:
    """Whoever fails to log in chooses the name."""
    name = "x from 192.0.2.1 via ssh"
    fields = read(f"login failure for user {name} from 203.0.113.9 via winbox")
    assert (fields["user"], fields["src_ip"], fields["service"]) == (name, "203.0.113.9", "winbox")
    forged = f"login failure for user x input: {PACKET} from 203.0.113.9 via ssh"
    assert read(forged)["event"] == "login_failed"


@pytest.mark.parametrize("name", ["x added by web:admin@203.0.113.9", "x link down"])
def test_a_client_name_makes_no_other_event(name: str) -> None:
    """A DHCP client chooses it; in the syslog format nothing else tells."""
    fields = read(f"dhcp1 assigned 192.0.2.10 for {CLIENT} {name}")
    assert (fields["event"], fields["client_name"]) == ("dhcp_assigned", name)
    unread = f"dhcp1 sending offer to {CLIENT} {name}"
    assert "event" not in read(f"dhcp,info {unread}")
    if "@" in name:
        with pytest.raises(ParseError):
            parse_mikrotik(unread, UTC)


def test_a_network_name_makes_no_client() -> None:
    text = f"{CLIENT}@wlan1 established connection on 5220000, SSID x connected"
    assert read(f"wireless,info {text}") == {"topics": "wireless,info", "message": text}


def test_a_relay_may_name_a_program() -> None:
    line = f"firewall,info drop-in input: {PACKET}"
    assert read(f"mikrotik: {line}") == read(line)


def test_a_rule_prefix_with_a_comma_is_no_topic() -> None:
    fields = read(f"drop,wan input: {PACKET}")
    assert (fields["rule_description"], fields["chain"]) == ("drop,wan", "input")


def test_a_source_that_is_no_address() -> None:
    text = "login failure for user admin from somewhere via ssh"
    assert read(f"system,error {text}") == {"topics": "system,error", "message": text}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "router set aside",
        "someone wrote: ether1 link down now",
        "dns query from 192.0.2.10",
        "CEF:0|Ubiquiti|UniFi Network|11.1.61|100|Internet Down|10|msg=x",
    ],
)
def test_other_lines_are_refused(text: str) -> None:
    with pytest.raises(ParseError):
        parse_mikrotik(text, UTC)


# --- CEF --------------------------------------------------------------------------

EVENT = "CEF:0|MikroTik|hAP ac^2|7.18.2 (stable)|10|{topics}|{severity}|dvchost=router "
LOGIN = (
    EVENT.format(topics="system,error,critical", severity="High")
    + "dvc=192.0.2.1 msg=login failure for user guest from 192.0.2.17 via ssh app=ssh "
    "duser=guest outcome=failure src=192.0.2.17"
)


def test_a_cef_event() -> None:
    assert read(LOGIN) == {
        "product": "hAP ac^2",
        "product_version": "7.18.2 (stable)",
        "event_id": "10",
        "event_severity": "High",
        "topics": "system,error,critical",
        "dvchost": "router",
        "dvc": "192.0.2.1",
        "message": "login failure for user guest from 192.0.2.17 via ssh",
        "event": "login_failed",
        "service": "ssh",
        "user": "guest",
        "outcome": "failure",
        "src_ip": "192.0.2.17",
    }


def test_a_cef_event_without_an_interface() -> None:
    """The router itself, as in the other formats."""
    event = EVENT.format(topics="firewall,info", severity="Low")
    assert "out_interface" not in read(
        f"{event}deviceInboundInterface=ether1 deviceOutboundInterface=(unknown 0) "
        f"msg=input: {PACKET}"
    )


def test_a_cef_event_of_another_kind_has_its_message() -> None:
    fields = read(EVENT.format(topics="system,info", severity="Low") + r"msg=a\=b c")
    assert (fields["topics"], fields["message"]) == ("system,info", "a=b c")
    assert "event" not in fields


def test_a_cef_key_that_comes_twice_is_marked_under_its_new_name() -> None:
    line = parse_mikrotik(LOGIN + " duser=root", UTC)
    assert (line.fields["user"], set(line.repeated)) == ("guest", {"user"})


# --- behind a syslog header -------------------------------------------------------


def decode(line: str) -> asnf.SyslogMessage:
    return testing.message(line, parser=MIKROTIK, timezone=UTC)


@pytest.mark.parametrize(
    ("text", "app_name"),
    [
        # What the header's reader takes for a program is part of the text.
        (f"input: {PACKET}", "input"),
        (f"{CLIENT}@wlan1: connected, signal strength -58", "02"),
        (f"wireless,info: {CLIENT}@wlan1: connected", "wireless,info"),
        (f"drop[1]: {PACKET}", "drop"),
        ("ether1 link down", None),
        (LOGIN, "CEF"),
    ],
)
def test_the_start_of_the_text_is_not_lost(text: str, app_name: str | None) -> None:
    message = decode(HEADER + text)
    assert (message.hostname, message.app_name) == ("router", app_name)
    assert message.fields == read(text)


def test_other_parsers_leave_the_program_out() -> None:
    message = testing.message(f"{HEADER}input: {PACKET}", parser=parsers.UNIFI)
    assert (message.parser, message.app_name) == (None, "input")


@pytest.mark.parametrize("name", ["default", "syslog", "cef"])
def test_the_corpus_lines(name: str) -> None:
    case = json.loads((CORPUS / f"mikrotik-{name}.json").read_text())
    received = datetime.fromisoformat(case["received"]).timestamp()
    message = testing.message(case["input"], parser=MIKROTIK, received_at=received, timezone=UTC)
    assert (message.parser, message.msg) == ("mikrotik", case["expected"]["msg"])
    assert message.fields["src_ip"] == "203.0.113.7"


async def test_a_subscription_counts_what_it_cannot_read(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        udp(udp_port), sub(got, owner="mikrotik", parser=MIKROTIK)
    )
    try:
        send_udp(
            udp_port,
            f"firewall,info input: {PACKET}".encode(),
            f"{HEADER}input: {PACKET[:60]}".encode(),
            f"{HEADER}router set aside".encode(),
        )
        await until(lambda: len(got.messages) == 3)
        assert [m.parser for m in got.messages] == ["mikrotik", "mikrotik", None]
        stats = flat(handle)
        assert (stats["parse_errors"], stats["parse_partial"]) == (1, 1)
    finally:
        await handle.close()


# --- the presets ------------------------------------------------------------------


def message(text: str, at: float) -> asnf.SyslogMessage:
    return testing.message(text, parser=MIKROTIK, received_at=at)


def events(*messages: asnf.SyslogMessage) -> list[tuple[str, str | None, str | None]]:
    found = asnf.EventDetector(MIKROTIK.rules).feed(messages)
    return [(one.rule, one.key, one.state) for one in found]


@pytest.mark.parametrize(
    ("prefix", "counted"),
    [("drop-in", True), ("Reject guests", True), ("DENY", True), ("web", False), ("", False)],
)
def test_twenty_packets_of_a_drop_rule_make_one_event(prefix: str, counted: bool) -> None:
    line = f"firewall,info {prefix} input: {PACKET}"
    assert events(*(message(line, 1000.0 + n) for n in range(25))) == (
        [("denied_traffic", "203.0.113.7", None)] if counted else []
    )


def test_a_line_without_its_addresses_is_nobodys() -> None:
    cut = f"firewall,info drop input: {PACKET[:60]}"
    assert events(*(message(cut, 1000.0 + n) for n in range(25))) == []


def test_logins_without_ip_are_told_apart() -> None:
    line = "system,error,critical login failure for user admin from 02:00:00:00:00:0{} via winbox"
    assert events(
        *(message(line.format(n), 1.0 + n) for n in (1, 2, 1)),
        message("system,error,critical login failure for user admin via local", 9.0),
    ) == [
        ("login_failed", "02:00:00:00:00:01", None),
        ("login_failed", "02:00:00:00:00:02", None),
        ("login_failed", "192.0.2.1/local", None),
    ]


def test_the_routers_own_console() -> None:
    """Forum thread 150934: "user admin logged in via local"."""
    for text, event in (("logged in", "login"), ("logged out", "logout")):
        assert read(f"user admin {text} via local") == {
            "event": event,
            "user": "admin",
            "service": "local",
        }
    # "local" has no address: this one is part of the name.
    assert read("login failure for user x from 192.0.2.66 via local") == {
        "event": "login_failed",
        "user": "x from 192.0.2.66",
        "service": "local",
    }


def test_a_moved_rule_is_a_change() -> None:
    """MikroTik's older manual, System/Log: its sample of a log."""
    assert read("mangle rule moved by admin") == {
        "event": "config_change",
        "object": "mangle rule",
        "change": "moved",
        "changed_by": "admin",
        "user": "admin",
    }


def test_source_and_destination_nat_together() -> None:
    """The shape of forum thread 273402: a pair on both sides."""
    line = (
        "forward: in:br out:br, connection-state:established,snat,dnat proto TCP (ACK), "
        "192.0.2.5:4000->192.0.2.10:80, "
        "NAT (192.0.2.5:4000->203.0.113.2:4001)->(203.0.113.2:80->192.0.2.10:80), len 52"
    )
    found = read(line)
    assert (found["nat_src_ip"], found["nat_src_port"]) == ("203.0.113.2", "4001")


def test_each_router_has_its_own_events() -> None:
    def syslog(router: str, text: str, at: float) -> asnf.SyslogMessage:
        line = f"<30>Dec 12 10:57:33 {router} {text}"
        return testing.message(line, parser=MIKROTIK, received_at=1000.0 + at)

    texts = (
        "user admin logged in from 192.0.2.10 via ssh",
        "user admin logged in via local",
        "filter rule changed by admin",
        "possible SYN flooding on tcp port 22",
    )
    found = events(*(syslog(router, text, 1.0) for text in texts for router in ("r1", "r2")))
    assert [(rule, key) for rule, key, _ in found] == [
        (rule, f"192.0.2.1/{router}{rest}")
        for rule, rest in (
            ("login", "/192.0.2.10"),
            ("login", "/local"),
            ("config_change", "/admin"),
            ("syn_flood", ""),
        )
        for router in ("r1", "r2")
    ]


def test_what_the_router_sends_itself_is_no_denied_traffic() -> None:
    line = "firewall,info drop {}: in:(unknown 0) out:ether1, proto UDP, 192.0.2.1:5->{}:53, len 60"
    for chain, found in (("output", []), ("output2", [("denied_traffic", "192.0.2.1", None)])):
        text = line.format(chain, "198.51.100.2")
        assert events(*(message(text, float(n)) for n in range(20))) == found


def test_what_the_router_reports() -> None:
    assert events(
        message("login failure for user admin from 192.0.2.10 via ssh", 1.0),
        message("login failure for user root from 192.0.2.10 via ssh", 2.0),
        message("user admin logged in from 192.0.2.10 via ssh", 3.0),
        message("filter rule added by winbox:admin@192.0.2.10/x (/ip ...)", 4.0),
        message("static dns entry added by dhcp-lease/script:x (/ip ...)", 5.0),
        message("possible SYN flooding on tcp port 22", 6.0),
        message(
            f"dhcp alert on bridge: discovered unknown dhcp server, mac {CLIENT}, ip 192.0.2.66",
            7.0,
        ),
        message("ether1 link down", 8.0),
        message("ether1 link down", 9.0),
        message("ether1 link up (speed 1G, full duplex)", 10.0),
    ) == [
        ("login_failed", "192.0.2.10", None),
        ("login", "192.0.2.1/192.0.2.10", None),
        ("config_change", "192.0.2.1/admin", None),
        ("syn_flood", "192.0.2.1", None),
        ("unknown_dhcp_server", CLIENT, None),
        ("interface_status", "192.0.2.1/ether1", "down"),
        ("interface_status", "192.0.2.1/ether1", "up"),
    ]


@pytest.mark.parametrize(
    ("by", "own"),
    [
        ("winbox:john@corp@192.0.2.9/x", {"service": "winbox", "src_ip": "192.0.2.9"}),
        ("john@corp", {}),
    ],
)
def test_a_users_name_may_hold_an_at_sign(by: str, own: dict[str, str]) -> None:
    """MikroTik's manual, User: "@" is one of the characters allowed."""
    assert (
        read(f"filter rule changed by {by}")
        == {
            "event": "config_change",
            "object": "filter rule",
            "change": "changed",
            "changed_by": by,
            "user": "john@corp",
        }
        | own
    )
    assert read(f"user bob@corp added by {by}")["object"] == "user bob@corp"


def test_a_change_that_names_neither_user_nor_address_is_not_read() -> None:
    line = "system,info filter rule changed by winbox:x@nowhere"
    assert read(line) == {"topics": "system,info", "message": line.partition(" ")[2]}


@pytest.mark.parametrize("tail", ["from 203.0.113.9 via ssh", "via local"])
def test_a_long_name_does_not_hide_a_failed_login(tail: str) -> None:
    """Whoever tries chooses it."""
    name = "a" * 5000
    fields = read(f"login failure for user {name} {tail}")
    assert (fields["event"], fields["user"]) == ("login_failed", name)


@pytest.mark.parametrize(
    "text",
    [
        "query from 192.0.2.10: #1 dhcp1 assigned 192.0.2.50 to 02:00:00:00:00:99 x. A",
        "Router system,error,critical login failure for user dhcp1 assigned 192.0.2.50 "
        "to 02:00:00:00:00:99 x from 198.51.100.7 via ssh",
        "dns: dhcp1 offering lease 192.0.2.50 for 02:00:00:00:00:99 without success",
    ],
)
def test_text_before_a_lease_is_no_servers_name(text: str) -> None:
    with pytest.raises(ParseError):
        parse_mikrotik(text, UTC)


def test_two_changes_are_no_repeats() -> None:
    line = "system,info filter rule changed by winbox:admin@192.0.2.9 (/ip firewall filter set *{})"
    changes = [message(line.format(n), 1.0 + n) for n in (1, 7)]
    assert [one.fields["command"][-2:] for one in changes] == ["*1", "*7"]
    repeats = asnf.RepeatFilter(ignore_fields=MIKROTIK.repeat_ignore)
    assert repeats.filter(changes)[0] == changes


def test_what_the_parser_does_not_read_tells_lines_apart() -> None:
    packet = "firewall,info forward: " + PACKET.replace("proto", "vlan-id {}, proto")
    tagged = [message(packet.format(n), 1.0 + n / 10) for n in (6, 7)]
    assert tagged[0].fields == tagged[1].fields
    repeats = asnf.RepeatFilter(ignore_fields=MIKROTIK.repeat_ignore)
    assert repeats.filter(tagged)[0] == tagged


def test_a_client_that_roams_is_one_client() -> None:
    other = CLIENT[:-1] + "b"
    line = f"wireless,info {CLIENT}@wlan1 roamed to {other}@wlan2, signal strength -60"
    assert "event" not in read(line)


def test_many_pairs_name_few_repeated_keys() -> None:
    """At most as many again as become fields."""
    pairs = " ".join(f"k{n}=1" for n in range(2000))
    line = parse_mikrotik(f"CEF:0|MikroTik|x|7|1|system,info|1|{pairs}", UTC)
    assert line.partial
    assert len(line.repeated) == 256


def test_the_same_report_again_is_a_repeat() -> None:
    line = f"wireless,info {CLIENT}@wlan1: connected, signal strength -58"
    repeats = asnf.RepeatFilter(ignore_fields=MIKROTIK.repeat_ignore)
    first, second = message(line, 1.0), message(line.replace("-58", "-60"), 2.0)
    other = message(line.replace("wlan1", "wlan2"), 3.0)
    assert repeats.filter([first, second, other])[0] == [first, other]


def test_the_presets() -> None:
    asnf.SyslogAggregator(fields=MIKROTIK.summary_fields)
    assert MIKROTIK.rules_checked == frozenset()
    assert pickle.loads(pickle.dumps(MIKROTIK)) is MIKROTIK  # noqa: S301 -- our own bytes
