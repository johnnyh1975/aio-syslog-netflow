"""The bounds, words and event limits of the device parsers besides
Sophos: UniFi, OpenWrt, MikroTik, pfSense and OPNsense, Linux.

They stand in tables and patterns, which coverage does not look into: a
word that is missing or a bound that is off leaves every line of code
covered (docs/mutation-testing.md). The words are those of the sources in
docs/references.md, the presets' numbers those of the parsers' pages.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from datetime import UTC
from typing import NamedTuple

import pytest

from aio_syslog_netflow import parsers
from aio_syslog_netflow._linux.parser import parse_linux_firewall
from aio_syslog_netflow._mikrotik.parser import parse_mikrotik
from aio_syslog_netflow._openwrt.parser import parse_openwrt
from aio_syslog_netflow._parsed import MAX_PAIRS, DeviceLine
from aio_syslog_netflow._pf.parser import parse_filterlog
from aio_syslog_netflow._unifi.parser import parse_unifi
from aio_syslog_netflow.errors import ParseError

MAC = "02:00:00:00:00:0a"
IP = "SRC=192.0.2.1 DST=192.0.2.2 PROTO=2"


def fields_of(parse: Callable[..., DeviceLine], text: str) -> Mapping[str, str]:
    try:
        return parse(text, UTC).fields
    except ParseError:
        return {}


# --- how long a name may be ---------------------------------------------------------


class Limit(NamedTuple):
    parse: Callable[..., DeviceLine]
    line: str  # with {} where the value goes
    field: str
    longest: int
    char: str = "a"
    #: What the field holds when the line is read, if not the value itself.
    reads: str | None = None


OPENWRT_LIMITS = [
    Limit(parse_openwrt, "hostapd: {}: AP-ENABLED", "interface", 15),
    Limit(parse_openwrt, "hostapd: ap: {}-X", "event", 32, "A", "{}-X"),
    Limit(parse_openwrt, "hostapd: ap: X-{}", "event", 32, "A", "X-{}"),
    Limit(parse_openwrt, "{}: netifd: Interface 'wan' is now up", "interface", 64, "a", "wan"),
    Limit(parse_openwrt, "dropbear[{}]: Exit (root): x", "user", 10, "1", "root"),
    Limit(parse_openwrt, "dnsmasq-dhcp: {} DHCPACK(lan) 192.0.2.1", "transaction_id", 10, "1"),
    Limit(parse_openwrt, "dnsmasq-dhcp: DHCPACK({}) 192.0.2.1", "interface", 32),
    Limit(parse_openwrt, "dropbear: Child connection from 192.0.2.1:{}", "src_port", 5, "1"),
    Limit(
        parse_openwrt,
        "dropbear: Child connection from [fe80::1%{}]:1",
        "src_ip",
        15,
        reads="fe80::1%{}",
    ),
    Limit(parse_openwrt, "dropbear: Bad password attempt for '{}' from 192.0.2.1:1", "user", 255),
    Limit(
        parse_openwrt,
        "dropbear: Pubkey auth succeeded for 'x' with {} key y from 192.0.2.1:1",
        "key_type",
        64,
    ),
    Limit(
        parse_openwrt,
        "dropbear: Pubkey auth succeeded for 'x' with x key {} from 192.0.2.1:1",
        "key_fingerprint",
        128,
    ),
    Limit(
        parse_openwrt,
        "dropbear: Pubkey auth bad signature for 'x' with key {} from 192.0.2.1:1",
        "key_fingerprint",
        128,
    ),
    Limit(
        parse_openwrt, "dropbear: Login attempt with wrong user {} from 192.0.2.1:1", "user", 255
    ),
    Limit(parse_openwrt, "dropbear: Exit ({}): x", "user", 255),
    Limit(
        parse_openwrt,
        "dispatcher.uc: luci: failed login on /{} for x from 192.0.2.1",
        "path",
        1024,
        reads="/{}",
    ),
    Limit(
        parse_openwrt,
        "dispatcher.uc: luci: failed login on / for {} from 192.0.2.1",
        "user",
        1024,
    ),
    Limit(
        parse_openwrt,
        "dropbear: Exit before auth from <192.0.2.1:1>: (user 'x', {} fails): x",
        "failed_attempts",
        10,
        "1",
    ),
    Limit(parse_openwrt, "netifd: Interface '{}' is now up", "interface", 64),
    Limit(parse_openwrt, "netifd: {} 'eth0' link is up", "event", 32, "a", "link_up"),
    Limit(parse_openwrt, f"kernel: {{}}IN= OUT= {IP}", "rule_description", 127),
    Limit(parse_openwrt, f"kernel: IN={{}} OUT= {IP}", "in_interface", 15),
    Limit(parse_openwrt, f"kernel: drop {{}} in: IN= OUT= {IP}", "zone", 64),
]
UNIFI_LIMITS = [
    Limit(parse_unifi, f"{{}} [W-D-1]IN= {IP}", "chain", 255, "a", "W"),
    Limit(parse_unifi, f"[{{}}]IN= {IP}", "chain", 128),
    Limit(parse_unifi, "CEF:0|Ubiquiti|UniFi OS|{}|x|1|a=b", "product_version", 64),
    Limit(parse_unifi, "CEF:0|Ubiquiti|UniFi OS|1|{}|1|a=b", "event_name", 128),
    Limit(parse_unifi, "CEF:0|Ubiquiti|UniFi OS|1|x|{}|a=b", "event_severity", 2, "1"),
    Limit(parse_unifi, "CEF:0|Ubiquiti|x|1|2|x|1|{}=b", "a" * 64, 64, "a", "b"),
]
PACKET = "in:a out:b, proto UDP, 192.0.2.1:1->192.0.2.2:2, len 60"
MIKROTIK_LIMITS = [
    Limit(parse_mikrotik, "{}: system,info x", "topics", 48, "a", "system,info"),
    Limit(parse_mikrotik, "{},info x", "topics", 32, "a", "{},info"),
    Limit(parse_mikrotik, "info,{} x", "topics", 32, "a", "info,{}"),
    Limit(parse_mikrotik, "{} link down", "interface", 64),
    Limit(parse_mikrotik, f"{MAC}@{{}} connected", "interface", 64),
    Limit(parse_mikrotik, f"{MAC}@w({{}}) connected", "ssid", 32),
    Limit(
        parse_mikrotik, f"{MAC}@w: connected, signal strength -{{}}", "signal_strength", 3, "1"
    )._replace(reads="-{}"),
    Limit(
        parse_mikrotik,
        f"{MAC}@w roamed to {MAC}@v, signal strength -{{}}",
        "signal_strength",
        3,
        "1",
        "-{}",
    ),
    Limit(parse_mikrotik, "login failure for user x from fe80::1%{} via x", "src_ip", 56)._replace(
        reads="fe80::1%{}"
    ),
    Limit(parse_mikrotik, "login failure for user x from 192.0.2.1 via {}", "service", 32),
    Limit(parse_mikrotik, "user {} logged in from 192.0.2.1 via x", "user", 255),
    Limit(parse_mikrotik, "user x logged in from fe80::1%{} via x", "src_ip", 56)._replace(
        reads="fe80::1%{}"
    ),
    Limit(parse_mikrotik, "user x logged in from 192.0.2.1 via {}", "service", 32),
    Limit(parse_mikrotik, "user {} logged out from 192.0.2.1 via x", "user", 255),
    Limit(parse_mikrotik, "user x logged out from fe80::1%{} via x", "src_ip", 56)._replace(
        reads="fe80::1%{}"
    ),
    Limit(parse_mikrotik, "user x logged out from 192.0.2.1 via {}", "service", 32),
    Limit(parse_mikrotik, "possible SYN flooding on tcp port {}", "dst_port", 5, "1"),
    Limit(parse_mikrotik, "{} added by x", "object", 100),
    Limit(parse_mikrotik, "changed {} by x", "object", 100),
    Limit(parse_mikrotik, "x added by {}", "user", 255),
    Limit(parse_mikrotik, "x added by {}:y@192.0.2.1", "service", 64),
    Limit(parse_mikrotik, "x added by y@fe80::1%{}", "src_ip", 56)._replace(reads="fe80::1%{}"),
    Limit(parse_mikrotik, f"{{}}: {PACKET}", "chain", 64),
    Limit(parse_mikrotik, "c: in:{} out:b, len 1", "in_interface", 64),
    Limit(parse_mikrotik, "c: in:a out:{}, len 1", "out_interface", 64),
    Limit(parse_mikrotik, "c: connection-mark:{} len 1", "connection_mark", 64),
    Limit(parse_mikrotik, "c: connection-state:{} len 1", "connection_state", 32),
    Limit(parse_mikrotik, "c: connection-state:x,{} len 1", "connection_state", 32)._replace(
        reads="x,{}"
    ),
    Limit(parse_mikrotik, "c: proto {}, len 1", "protocol", 32),
    Limit(parse_mikrotik, "c: proto TCP (SYN,{}), len 1", "tcp_flags", 60, "x", "S"),
    Limit(parse_mikrotik, "c: proto UDP, [::1]:{}->[::2]:1, len 1", "src_port", 5, "1"),
    Limit(parse_mikrotik, "c: proto UDP, NAT {}, len 1", "nat", 256),
    Limit(parse_mikrotik, "c: proto UDP, prio {}->1, len 1", "priority", 3, "1", "{}->1"),
    Limit(parse_mikrotik, "c: proto UDP, prio 1->{}, len 1", "priority", 3, "1", "1->{}"),
    Limit(parse_mikrotik, "c: proto UDP, len {}", "length", 6, "1"),
    Limit(parse_mikrotik, "c: in:a out:b, {}, len 1", "length", 64, "a", "1"),
    Limit(parse_mikrotik, "c: proto ICMP (type {}, code 0), len 1", "icmp_type", 3, "1"),
    Limit(parse_mikrotik, "c: proto ICMP (type 0, code {}), len 1", "icmp_code", 3, "1"),
]
PF_LIMITS = [
    Limit(parse_filterlog, "{},,,1,em0,match,block,in,5", "rule_number", 10, "1"),
    Limit(parse_filterlog, "1,{},,1,em0,match,block,in,5", "sub_rule_number", 10, "1"),
    Limit(parse_filterlog, "1,,{},1,em0,match,block,in,5", "anchor", 1024),
    Limit(parse_filterlog, "1,,,{},em0,match,block,in,5", "rule_id", 64),
    Limit(parse_filterlog, "1,,,1,{},match,block,in,5", "interface", 64),
    Limit(parse_filterlog, "1,,,1,em0,{},block,in,5", "reason", 32),
    Limit(parse_filterlog, "1,,,1,em0,match,{},in,5", "action", 32),
    Limit(parse_filterlog, "1,,,1,em0,match,block,in,{}", "ip_version", 2, "5"),
    Limit(parse_filterlog, "1,,,1,em0,match,unknown({}),in,5", "action", 10, "1", "unknown({})"),
]
LINUX_LIMITS = [
    Limit(parse_linux_firewall, f"kernel: {{}}IN= OUT= {IP}", "rule_description", 127),
    Limit(parse_linux_firewall, f"kernel[{{}}]: DROP IN= OUT= {IP}", "action", 10, "1", "block"),
    Limit(parse_linux_firewall, f"kernel: IN={{}} OUT= {IP}", "in_interface", 15),
    Limit(parse_linux_firewall, f"kernel: [{{}}-1-D]IN= OUT= {IP}", "chain", 96),
    Limit(parse_linux_firewall, f"kernel: [W-{{}}-D]IN= OUT= {IP}", "rule_id", 6, "1"),
    Limit(parse_linux_firewall, f"kernel: [DST-NAT-{{}}]IN= OUT= {IP}", "rule_id", 6, "1"),
]


@pytest.mark.parametrize(
    "limit",
    [*OPENWRT_LIMITS, *UNIFI_LIMITS, *MIKROTIK_LIMITS, *PF_LIMITS, *LINUX_LIMITS],
    ids=lambda limit: f"{limit.parse.__name__}-{limit.line[:40]}",
)
def test_a_name_is_read_up_to_its_longest(limit: Limit) -> None:
    """A single character, the longest, and one more: that one is not
    taken for the field, and nothing is cut to make it fit."""

    def read(size: int) -> tuple[str | None, str]:
        value = limit.char * size
        name = limit.field if limit.reads != "b" else value  # the CEF key itself
        wanted = value if limit.reads is None else limit.reads.replace("{}", value)
        return fields_of(limit.parse, limit.line.replace("{}", value)).get(name), wanted

    for size in (1, limit.longest):
        found, wanted = read(size)
        assert found == wanted
    found, wanted = read(limit.longest + 1)
    assert found != wanted


@pytest.mark.parametrize("clock", ["[1.2]", "[            1.2]", f"[{'1' * 12}.{'2' * 9}]"])
@pytest.mark.parametrize("space", ["", " "])
def test_the_kernel_s_clock_is_no_part_of_the_line(clock: str, space: str) -> None:
    openwrt = f"IN= OUT= {IP}"
    assert fields_of(parse_openwrt, f"kernel: {clock}{space}{openwrt}") == fields_of(
        parse_openwrt, f"kernel: {openwrt}"
    )
    unifi = f"[W-D-1]IN= {IP}"
    assert fields_of(parse_unifi, f"{clock}{space}{unifi}") == fields_of(parse_unifi, unifi) != {}


@pytest.mark.parametrize("clock", ["[             1.2]", f"[{'1' * 13}.2]", f"[1.{'2' * 10}]"])
def test_other_brackets_are_no_clock(clock: str) -> None:
    fields = fields_of(parse_openwrt, f"kernel: {clock} IN= OUT= {IP}")
    assert fields["rule_description"] == clock.strip()
    assert fields_of(parse_unifi, f"{clock} [W-D-1]IN= {IP}") == {}


def test_as_many_parts_as_a_name_may_have() -> None:
    longest = "-".join("X" * 9)
    assert fields_of(parse_openwrt, f"hostapd: ap: {longest}")["event"] == longest
    assert fields_of(parse_openwrt, f"hostapd: ap: {longest}-X") == {}
    topics = ",".join(["info"] * 10)
    assert fields_of(parse_mikrotik, f"{topics} x")["topics"] == topics
    assert fields_of(parse_mikrotik, f"{topics},info x") == {}
    states = ",".join(["new"] * 9)
    line = "c: connection-state:{} len 1"
    assert fields_of(parse_mikrotik, line.format(states))["connection_state"] == states
    assert "connection_state" not in fields_of(parse_mikrotik, line.format(f"{states},new"))


def test_sixteen_unknown_parts_are_passed_over() -> None:
    line = "c: in:a out:b, {}proto UDP, 192.0.2.1:1->192.0.2.2:2, len 60"
    whole = parse_mikrotik(line.format("x " * 16), UTC)
    assert (whole.fields["protocol"], whole.partial) == ("UDP", False)
    cut = parse_mikrotik(line.format("x " * 17), UTC)
    assert ("protocol" in cut.fields, cut.partial) == (False, True)


ADDRESSES = ("0.0.0.0", "255.255.255.255")


@pytest.mark.parametrize("address", ADDRESSES)
def test_the_shortest_and_the_longest_ipv4_address(address: str) -> None:
    for text, field in (
        (f"dhcp1 assigned {address} for {MAC}", "client_ip"),
        (f"dhcp1 offering lease {address} for {MAC} without success", "client_ip"),
        (
            f"dhcp alert on x: discovered unknown dhcp server, mac {MAC}, ip {address}",
            "src_ip",
        ),
        (f"c: proto UDP, {address}:65535->192.0.2.2:1, len 1", "src_ip"),
        (f"c: proto 2, {address}->192.0.2.2, len 1", "src_ip"),
    ):
        assert fields_of(parse_mikrotik, text)[field] == address
    connection = f"dropbear: Child connection from {address}:1"
    assert fields_of(parse_openwrt, connection)["src_ip"] == address
    lease = f"dnsmasq-dhcp: DHCPACK(lan) {address} {MAC}"
    assert fields_of(parse_openwrt, lease)["client_ip"] == address


@pytest.mark.parametrize("address", ["::", "::1", ":".join(["ffff"] * 6) + ":255.255.255.255"])
def test_the_shortest_and_the_longest_ipv6_address(address: str) -> None:
    assert len(address) in (2, 3, 45)
    connection = f"dropbear: Child connection from [{address}]:1"
    assert fields_of(parse_openwrt, connection)["src_ip"] == address
    for line in ("c: proto UDP, [{}]:1->[{}]:2, len 1", "c: proto 2, {}->{}, len 1"):
        fields = fields_of(parse_mikrotik, line.format(address, address))
        assert (fields["src_ip"], fields["dst_ip"]) == (address, address)
    lease = f"dnsmasq-dhcp: DHCPREPLY(lan) {address} 00:01:00"
    assert fields_of(parse_openwrt, lease)["client_ip"] == address


def test_as_many_pairs_as_a_line_may_have() -> None:
    header = "CEF:0|Ubiquiti|x|1|2|x|1|"
    pairs = [f"k{n}={n}" for n in range(MAX_PAIRS)]
    whole = parse_unifi(header + " ".join(pairs), UTC)
    assert (whole.partial, whole.repeated) == (False, frozenset())
    assert whole.fields[f"k{MAX_PAIRS - 1}"] == str(MAX_PAIRS - 1)
    # What is left out is named, under the name its field would have.
    more = parse_unifi(header + " ".join([*pairs, "src=192.0.2.1", "own=1"]), UTC)
    assert (more.partial, more.repeated) == (True, frozenset({"src_ip", "own"}))
    assert more.fields == whole.fields

    # Seven words are not from this loop: the label's, IN= and the packet.
    words = [f"MARK={n}" for n in range(MAX_PAIRS - 4)]
    line = f"[W-D-1]IN=a SRC=192.0.2.1 DST=192.0.2.2 {' '.join(words)} PROTO=2"
    assert not parse_unifi(line, UTC).partial
    beyond = parse_unifi(f"{line} UID=0", UTC)
    assert beyond.partial
    assert "uid" not in beyond.fields


# --- the words of each program ------------------------------------------------------

#: nf_log_syslog.c: dump_mac_header, dump_ipv4_packet, dump_ipv6_packet,
#: dump_arp_packet, nf_log_dump_sk_uid_gid and nf_log_dump_packet_common.
KERNEL_NAMES = (
    "GATEWAY GID HTYPE IPDST IPSRC MACDST MACPROTO MACSRC MARK MTU OPCODE PARAMETER PHYSIN "
    "PHYSOUT POINTER PREC PTYPE RES SPI TOS TTL TUNNEL UID VID VPROTO"
).split()


@pytest.mark.parametrize("name", KERNEL_NAMES)
def test_every_name_the_kernel_writes_is_a_field(name: str) -> None:
    line = f"kernel: IN=a OUT= {IP} {name}=1"
    assert fields_of(parse_openwrt, line)[name.lower()] == "1"


def test_the_kernel_s_other_words() -> None:
    line = "kernel: IN=a OUT=b SRC=192.0.2.1 DST=192.0.2.2 CE DF MF PROTO=TCP SPT=1 DPT=2 {} URGP=0"
    fields = fields_of(parse_openwrt, line.format("CWR ECE URG ACK PSH RST SYN FIN"))
    assert (fields["out_interface"], fields["ip_flags"]) == ("b", "CE+DF+MF")
    assert fields["tcp_flags"] == "FSRPAUEC"  # in pf's order
    one_by_one = {
        name: fields_of(parse_openwrt, line.format(name))["tcp_flags"]
        for name in ("FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")
    }
    assert "".join(one_by_one.values()) == "FSRPAUEC"


@pytest.mark.parametrize("protocol", ["TCP", "UDP", "UDPLITE"])
def test_a_packet_without_its_ports_was_cut(protocol: str) -> None:
    line = f"kernel: IN=a OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO={protocol}"
    assert parse_openwrt(line, UTC).partial
    ports = f"{line} SPT=1 DPT=2"
    # Of TCP the kernel always writes more, so this may be a part of a port.
    assert parse_openwrt(ports, UTC).partial == (protocol == "TCP")
    assert not parse_openwrt(f"{ports} WINDOW=0 RES=0x00 SYN URGP=0", UTC).partial


def test_a_flow_label_without_a_number_was_cut() -> None:
    line = "kernel: IN=a OUT= SRC=2001:db8::1 DST=2001:db8::2 LEN=9 TC=0 HOPLIMIT=1 FLOWLBL="
    assert parse_openwrt(line, UTC).partial
    assert not parse_openwrt(f"{line}0", UTC).partial


def test_the_brackets_of_a_packet() -> None:
    """From the first to the last, and what follows them is read on."""
    line = f"kernel: IN=a OUT= {IP} [SRC=192.0.2.2 [x] DST=192.0.2.1 ]MARK=7"
    fields = fields_of(parse_openwrt, line)
    assert fields["inner_packet"] == "SRC=192.0.2.2 [x] DST=192.0.2.1"
    assert (fields["mark"], fields["src_ip"]) == ("7", "192.0.2.1")
    value = fields_of(parse_openwrt, f"kernel: IN=a OUT= {IP} MARK=a=b")["mark"]
    assert value == "a=b"


@pytest.mark.parametrize("name", ["IEEE 802.11", "IEEE 802.1X", "RADIUS", "WPA", "DRIVER", "MLME"])
def test_every_module_of_hostapd(name: str) -> None:
    fields = fields_of(parse_openwrt, f"hostapd: ap: STA {MAC} {name}: x")
    assert (fields["module"], fields["message"]) == (name, "x")


#: hostapd: what DFS-*, ACS-*, AP-CSA-FINISHED, CTRL-EVENT-CHANNEL-SWITCH,
#: AP-STA-CONNECTED, BEACON-REQ-TX-STATUS and AP-STA-POLL-OK say.
HOSTAPD_NAMES = (
    "ack auth_alg cac_time cf1 cf2 ch_offset ch_width chan chan_offset chan_width channel dfs "
    "dpp_pkhash freq ht_enabled is_dfs0 keyid sec_chan seg0 seg1 success timeout vlanid width"
).split()


@pytest.mark.parametrize("name", HOSTAPD_NAMES)
def test_every_pair_of_hostapd(name: str) -> None:
    fields = fields_of(parse_openwrt, f"hostapd: ap: DFS-CAC-START {name}=a=b, x")
    assert (fields[name], fields["message"]) == ("a=b", "x")


@pytest.mark.parametrize(
    "event",
    [
        "DHCPSOLICIT",
        "DHCPADVERTISE",
        "DHCPREPLY",
        "DHCPCONFIRM",
        "DHCPRENEW",
        "DHCPREBIND",
        "DHCPINFORMATION-REQUEST",
    ],
)
def test_dhcpv6_has_no_mac_address(event: str) -> None:
    """A DUID may be as long as one."""
    fields = fields_of(parse_openwrt, f"dnsmasq-dhcp: {event}(lan) {MAC}")
    assert (fields["event"], fields.get("client_duid"), "client_mac" in fields) == (
        event,
        MAC,
        False,
    )


@pytest.mark.parametrize("event", ["DHCPACK", "DHCPRELEASE", "BOOTP", "PXE", "NOANSWER"])
def test_the_other_events_of_dnsmasq_have_one(event: str) -> None:
    fields = fields_of(parse_openwrt, f"dnsmasq-dhcp: {event}(lan) {MAC}")
    assert (fields["event"], fields["client_mac"]) == (event, MAC)


@pytest.mark.parametrize(
    "severity", ["critical", "error", "warning", "info", "debug", "packet", "raw"]
)
def test_every_severity_of_routeros_makes_topics(severity: str) -> None:
    assert fields_of(parse_mikrotik, f"dns,{severity} x")["topics"] == f"dns,{severity}"
    assert fields_of(parse_mikrotik, f"dns,{severity}x x") == {}


@pytest.mark.parametrize("topic", ["wireless", "wifi", "caps"])
def test_every_wifi_package_of_routeros(topic: str) -> None:
    for text, event in (
        (f"{MAC}@w: connected", "wifi_connected"),
        (f"{MAC}@w roamed to {MAC}@v", "wifi_roamed"),
    ):
        assert fields_of(parse_mikrotik, f"{topic},info {text}")["event"] == event


def test_a_signal_strength_need_not_be_negative() -> None:
    for text in (f"{MAC}@w: connected", f"{MAC}@w roamed to {MAC}@v"):
        fields = fields_of(parse_mikrotik, f"{text}, signal strength 5")
        assert fields["signal_strength"] == "5"


def test_the_shortest_name_that_fits_is_taken() -> None:
    """What follows it is often the user's text."""
    name = f"x assigned 192.0.2.2 to {MAC}"
    fields = fields_of(parse_mikrotik, f"a assigned 192.0.2.1 to {MAC} {name}")
    assert (fields["dhcp_server"], fields["client_ip"]) == ("a", "192.0.2.1")
    assert fields["client_name"] == name
    fields = fields_of(parse_mikrotik, f"{MAC}@w(a) disconnected, why (x) connected")
    assert (fields["event"], fields["ssid"]) == ("wifi_disconnected", "a")
    fields = fields_of(parse_mikrotik, "c: in:a out:b out:c, len 1")
    assert (fields["in_interface"], fields["out_interface"]) == ("a", "b out:c")
    fields = fields_of(parse_mikrotik, "x added by a (y added by b)")
    assert (fields["object"], fields["user"]) == ("x", "a")
    fields = fields_of(parse_mikrotik, "changed x by a (y by b)")
    assert (fields["object"], fields["user"]) == ("x", "a")


@pytest.mark.parametrize(
    ("part", "field", "value"),
    [
        ("in:a out:b", "out_interface", "b"),
        ("connection-mark:x", "connection_mark", "x"),
        ("connection-state:new", "connection_state", "new"),
        ("packet-mark:x connection-state:new", "connection_state", "new"),
        (f"src-mac {MAC}", "src_mac", MAC),
        (f"src-mac: {MAC}", "src_mac", MAC),
        (f"src-mac {MAC}, dst-mac {MAC}", "dst_mac", MAC),
        ("eth-proto 0806", "ether_type", "0x0806"),
        ("proto gre", "protocol", "gre"),
        ("proto UDP", "protocol", "UDP"),
        ("proto UDP, 192.0.2.1:1->192.0.2.2:2", "dst_port", "2"),
        ("proto UDP, NAT a->b", "nat", "a->b"),
        ("proto UDP, prio 1->2", "priority", "1->2"),
    ],
)
def test_a_firewall_line_may_start_or_end_with_any_part(part: str, field: str, value: str) -> None:
    """The rule decides which parts there are, the network where it is cut."""
    line = parse_mikrotik(f"c: {part}", UTC)
    assert (line.fields["chain"], line.fields[field], line.partial) == ("c", value, True)


@pytest.mark.parametrize(
    ("part", "field"),
    [
        ("connection-mark:x", "connection_mark"),
        (f"src-mac {MAC}", "src_mac"),
        (f"dst-mac {MAC}", "dst_mac"),
        ("eth-proto 0806", "ether_type"),
        ("proto UDP (x)", "protocol"),
        ("192.0.2.1:1->192.0.2.2:2", "src_ip"),
        ("NAT a->b", "nat"),
        ("prio 1->2", "priority"),
        ("len 1", "length"),
    ],
)
def test_a_part_that_goes_on_is_not_that_part(part: str, field: str) -> None:
    line = "c: in:a out:b, {}"
    assert field in fields_of(parse_mikrotik, line.format(part))
    more = "x" * 300 if field in ("connection_mark", "nat") else ";x"
    assert field not in fields_of(parse_mikrotik, line.format(f"{part}{more}"))


def test_what_may_be_empty() -> None:
    fields = fields_of(parse_mikrotik, "login failure for user  from 192.0.2.1 via ssh")
    assert (fields["event"], "user" in fields) == ("login_failed", False)
    fields = fields_of(parse_mikrotik, "c: proto TCP (), len 1")
    assert (fields["protocol"], fields["length"], "tcp_flags" in fields) == ("TCP", "1", False)
    fields = fields_of(parse_filterlog, "1,,,,em0,match,block,in,5")
    assert "rule_id" not in fields
    assert fields["interface"] == "em0"
    assert fields_of(parse_filterlog, "1,,,,em0,match,block,in,5x") == {}


def test_the_first_program_named_is_the_one() -> None:
    """dnsmasq logs names that strangers choose, "kernel: IN=..." too."""
    packet = f"kernel: IN= OUT= {IP}"
    assert fields_of(parse_openwrt, f"router: {packet}") == fields_of(parse_openwrt, packet) != {}
    for program in ("hostapd", "dnsmasq-dhcp", "dropbear", "netifd"):
        assert fields_of(parse_openwrt, f"{program}: {packet}") == {}


def test_the_longest_event_of_dnsmasq() -> None:
    for event in ("DHCPACK", f"DHCP{'X' * 16}"):
        assert fields_of(parse_openwrt, f"dnsmasq-dhcp: {event}(lan) x")["event"] == event
    for event in ("DHCPXX", f"DHCP{'X' * 17}"):
        assert fields_of(parse_openwrt, f"dnsmasq-dhcp: {event}(lan) x") == {}


def test_a_protocol_named_without_the_word_before_it() -> None:
    fields = fields_of(parse_mikrotik, "c: eth-proto 0800, AB, len 1")
    assert fields["protocol"] == "AB"
    fields = fields_of(parse_mikrotik, f"c: eth-proto 0800, {'A' * 12}, len 1")
    assert fields["protocol"] == "A" * 12
    assert "protocol" not in fields_of(parse_mikrotik, f"c: eth-proto 0800, {'A' * 13}, len 1")


@pytest.mark.parametrize(
    ("ether_type", "partial"), [("0800", True), ("86dd", True), ("86DD", True), ("0806", False)]
)
def test_only_a_frame_with_ip_must_have_addresses(ether_type: str, partial: bool) -> None:
    line = parse_mikrotik(f"c: in:a out:b, eth-proto {ether_type}, len 46", UTC)
    assert line.partial is partial
    assert parse_mikrotik("c: in:a out:b, proto UDP, len 46", UTC).partial


def test_a_mac_address_is_mended_at_the_start_alone() -> None:
    """The listener puts "02: 00:..." there where the header's reader took
    "02" for a program; behind it, the text is as it was sent."""
    broken = f"{MAC[:2]}: {MAC[3:]}@w"
    assert fields_of(parse_mikrotik, f"{broken}: connected")["client_mac"] == MAC
    text = f"system,info {broken} {broken}"
    assert fields_of(parse_mikrotik, text)["message"] == f"{broken} {broken}"
    event = f"CEF:0|MikroTik|x|1|2|system,info|Low|msg={broken}"
    assert fields_of(parse_mikrotik, event)["message"] == broken


def test_a_cef_header_may_lack_topics_and_message() -> None:
    fields = fields_of(parse_mikrotik, "CEF:0|MikroTik|x|1|2|system,info|Low|a=b")
    assert (fields["a"], "message" in fields, "event" in fields) == ("b", False, False)


# --- a line's end and a cut description ----------------------------------------------


@pytest.mark.parametrize(
    ("parse", "text"),
    [
        (parse_unifi, "CEF:0|Ubiquiti|x|1|2|x|1|a=X"),
        (parse_openwrt, "dropbear: Exit (root): X"),
        (parse_mikrotik, "system,info X"),
        (
            parse_filterlog,
            "1,,,1,em0,match,block,in,4,0x0,,64,1,0,,2,igmp,32,192.0.2.1,224.0.0.1,X",
        ),
    ],
)
def test_how_a_line_ends_does_not_matter(parse: Callable[..., DeviceLine], text: str) -> None:
    whole = parse(text, UTC)
    assert not whole.partial
    assert "X" in whole.fields.values()
    assert parse(f"{text} \t\r\n\0 \0", UTC) == whole


def test_a_unifi_description_cut_short_is_kept() -> None:
    line = parse_unifi('[W-D-1] DESCR="Block X', UTC)
    assert (line.fields["rule_description"], line.partial) == ("Block X", True)
    line = parse_unifi('[W-D-1] DESCR="Block X"', UTC)
    assert (line.fields["rule_description"], line.partial) == ("Block X", True)
    # The first end counts; a description of no text has none.
    line = parse_unifi(f'[W-D-1] DESCR="a" IN=b {IP} x" IN=c', UTC)
    assert (line.fields["rule_description"], line.fields["in_interface"]) == ("a", "b")


@pytest.mark.parametrize("fraction", ["", ".1", ".123456"])
def test_the_fraction_of_an_event_s_time(fraction: str) -> None:
    line = "CEF:0|Ubiquiti|x|1|2|x|1|UNIFIutcTime=2026-12-01T05:57:31{}Z"
    stamp = parse_unifi(line.format(fraction), UTC).timestamp
    assert stamp is not None
    assert stamp.microsecond == int((fraction[1:] or "0").ljust(6, "0"))
    assert parse_unifi(line.format(".1234567"), UTC).timestamp is None


def test_each_address_of_an_event_on_its_own() -> None:
    line = "CEF:0|Ubiquiti|x|1|2|x|1|"
    fields = fields_of(parse_unifi, f"{line}src=192.0.2.1 UNIFIdstDeviceIp=192.0.2.2")
    assert (fields["src_ip"], fields["dst_ip"]) == ("192.0.2.1", "192.0.2.2")
    fields = fields_of(parse_unifi, f"{line}deviceOutboundInterface=eth0")
    assert fields["out_interface"] == "eth0"


def test_filterlog_s_short_and_glued_parts() -> None:
    head = "1,,,1,em0,match,block,in,"
    icmp = f"{head}4,0x0,,64,1,0,,1,icmp,{{}},192.0.2.1,192.0.2.2,{{}}"
    fields = fields_of(parse_filterlog, icmp.format(64, "routeradv344"))
    assert (fields["icmp_message"], fields["icmp_data"]) == ("routeradv", "3")
    longest = "1:" * 8
    fields = fields_of(parse_filterlog, icmp.format(64, f"routeradv{longest}44"))
    assert (fields["icmp_message"], fields["icmp_data"]) == ("routeradv", longest)
    # Three parts are a whole SCTP packet, two are not.
    sctp = f"{head}6,0x00,0x0,1,SCTP,132,40,2001:db8::1,2001:db8::2,"
    assert not parse_filterlog(f"{sctp}1,2,3", UTC).partial
    assert parse_filterlog(f"{sctp}1,2", UTC).partial


def test_the_same_value_again_is_a_repeat_but_no_other_value() -> None:
    line = "CEF:0|Ubiquiti|x|1|2|x|1|a=1 a={} a={}"
    for second, third, duplicates in ((1, 1, 0), (1, 2, 1), (2, 3, 2)):
        found = parse_unifi(line.format(second, third), UTC)
        assert (found.fields["a"], found.duplicates, found.repeated) == (
            "1",
            duplicates,
            frozenset({"a"}),
        )


def test_only_the_punctuation_around_a_text_goes() -> None:
    assert fields_of(parse_openwrt, f"kernel: TAX: IN= OUT= {IP}")["rule_description"] == "TAX"
    assert fields_of(parse_openwrt, "hostapd: ap: DFS-X width=X,")["width"] == "X"
    assert fields_of(parse_mikrotik, f"TAX, c: {PACKET}")["rule_description"] == "TAX"
    head = "1,,,1,em0,match,block,in,4,0x0,,64,1,0,,{},x,40,192.0.2.1,192.0.2.2,"
    broken = fields_of(parse_filterlog, head.format(6) + "error=X,,")
    assert broken["error"] == "error=X"
    broken = fields_of(parse_filterlog, head.format(6) + "1,2,bad-len=X,,")
    assert (broken["dst_port"], broken["error"]) == ("2", "bad-len=X")
    assert fields_of(parse_filterlog, head.format(1) + "X, X ,20")["icmp_data"] == "X"


def test_more_parts_than_a_filterlog_line_has() -> None:
    line = "1,,,1,em0,match,block,in,4,0x0,,64,1,0,,2,igmp,32,192.0.2.1,224.0.0.1,"
    more = ",".join(str(n) for n in range(100))
    fields = fields_of(parse_filterlog, line + more)
    assert (fields["src_ip"], fields["protocol_data"]) == ("192.0.2.1", more)


def test_a_cef_event_without_topics_is_read_by_its_message() -> None:
    line = "CEF:0|MikroTik|x|1|2||Low|msg="
    assert fields_of(parse_mikrotik, f"{line}ether1 link down")["event"] == "link_down"
    assert fields_of(parse_mikrotik, f"{line}router set aside") == {}


# --- what the presets do --------------------------------------------------------------

#: count, within, cooldown, max_per_minute, as docs/<parser>.md has them.
DENIED = (20, 60, 600, 10)
RULES = {
    "unifi": {
        "denied_traffic": DENIED,
        "ips_alert": (1, 0, 300, 10),
        "admin_access": (1, 0, 300, 10),
        "config_change": (1, 0, 0, 10),
        "internet_status": (1, 0, 30, 10),
        "internet_quality": (1, 0, 1800, 10),
        "device_status": (1, 0, 30, 30),
        "honeypot": (1, 0, 300, 10),
        "wifi_impersonation": (1, 0, 3600, 10),
        "vpn_client": (1, 0, 300, 20),
        "wifi_client": (1, 0, 300, 120),
        "new_wifi_client": (1, 0, 3600, 30),
        "wired_client": (1, 0, 300, 120),
    },
    "openwrt": {
        "denied_traffic": DENIED,
        "ssh_login": (1, 0, 300, 10),
        "ssh_login_failed": (1, 0, 300, 10),
        "web_login": (1, 0, 300, 10),
        "web_login_failed": (1, 0, 300, 10),
        "wifi_client": (1, 0, 300, 120),
        "interface_status": (1, 0, 30, 60),
        "wan_status": (1, 0, 30, 20),
        "address_blocked": (1, 0, 300, 10),
        "radar_detected": (1, 0, 60, 10),
        "vpn_tunnel": (1, 0, 300, 20),
        "vpn_login_failed": (1, 0, 300, 10),
        "out_of_memory": (1, 0, 300, 10),
    },
    "mikrotik": {
        "denied_traffic": DENIED,
        "login": (1, 0, 300, 10),
        "login_failed": (1, 0, 300, 10),
        "config_change": (1, 0, 60, 10),
        "interface_status": (1, 0, 30, 60),
        "unknown_dhcp_server": (1, 0, 3600, 10),
        "syn_flood": (1, 0, 600, 10),
        "wifi_client": (1, 0, 300, 120),
        "vpn_client": (1, 0, 300, 20),
        "vpn_login_failed": (1, 0, 300, 10),
        "restart": (1, 0, 60, 10),
    },
    "pf_filterlog": {"denied_traffic": DENIED},
    "pf_firewall": {
        "denied_traffic": DENIED,
        "gateway_status": (1, 0, 30, 20),
        "web_login": (1, 0, 300, 10),
        "web_login_failed": (1, 0, 300, 10),
        "ssh_login": (1, 0, 300, 10),
        "ssh_login_failed": (1, 0, 300, 10),
        "config_change": (1, 0, 60, 10),
        "ips_alert": (1, 0, 300, 10),
        "vpn_tunnel": (1, 0, 300, 20),
        "vpn_login_failed": (1, 0, 300, 10),
        "ha_status": (1, 0, 30, 60),
        "interface_status": (1, 0, 30, 60),
        "shutdown": (1, 0, 60, 10),
    },
    "linux_firewall": {
        "denied_traffic": DENIED,
        "ssh_login": (1, 0, 300, 10),
        "ssh_login_failed": (1, 0, 300, 10),
        "vpn_tunnel": (1, 0, 300, 20),
        "vpn_login_failed": (1, 0, 300, 10),
        "config_change": (1, 0, 60, 10),
        "interface_status": (1, 0, 30, 60),
        "ha_status": (1, 0, 30, 60),
        "out_of_memory": (1, 0, 300, 10),
    },
    "proxmox": {
        "denied_traffic": DENIED,
        "ssh_login": (1, 0, 300, 10),
        "ssh_login_failed": (1, 0, 300, 10),
        "web_login_form": (1, 0, 300, 10),
        "web_session": (1, 0, 86400, 10),
        "web_login": (1, 0, 300, 10),
        "web_login_failed": (1, 0, 300, 10),
        "config_change": (1, 0, 60, 10),
        "password_change": (1, 0, 60, 10),
        "guest_deleted": (1, 0, 60, 10),
        "console_opened": (1, 0, 300, 10),
        "backup_failed": (1, 0, 300, 20),
        "disk_problem": (1, 0, 86400, 20),
        "zfs_status": (1, 0, 3600, 60),
        "interface_status": (1, 0, 30, 60),
        "out_of_memory": (1, 0, 300, 10),
    },
}
PACKET_NUMBERS = {"ip_id", "flow_label", "tcp_seq", "tcp_ack", "tcp_window", "icmp_seq"}
IGNORED = {
    "unifi": PACKET_NUMBERS
    | {"UNIFIutcTime", "UNIFIflowStartTime", "UNIFIflowId", "UNIFIipsSessionId"},
    "openwrt": PACKET_NUMBERS | {"transaction_id"},
    "mikrotik": {"signal_strength"},
    "pf_filterlog": PACKET_NUMBERS,
    "pf_firewall": PACKET_NUMBERS,
    "linux_firewall": PACKET_NUMBERS,
    "proxmox": PACKET_NUMBERS,
}
SUMMARY = {
    "unifi": "event_id action chain rule_id in_interface protocol",
    "openwrt": "event module interface action zone in_interface protocol",
    "mikrotik": "topics event chain rule_description in_interface protocol interface",
    "pf_filterlog": "action direction interface rule_id protocol_id",
    "pf_firewall": "event action direction interface rule_id protocol_id signature gateway",
    "linux_firewall": "event action rule_description in_interface protocol",
    "proxmox": "event action task guest_id chain protocol",
}
PARSERS = {
    one.name: one
    for one in (
        parsers.UNIFI,
        parsers.OPENWRT,
        parsers.MIKROTIK,
        parsers.PF_FILTERLOG,
        parsers.PF_FIREWALL,
        parsers.LINUX_FIREWALL,
        parsers.PROXMOX,
    )
}


@pytest.mark.parametrize("name", PARSERS)
def test_the_presets_are_what_the_docs_say(name: str) -> None:
    parser = PARSERS[name]
    assert {
        rule.name: (rule.count, rule.within, rule.cooldown, rule.max_per_minute)
        for rule in parser.rules
    } == RULES[name]
    assert set(parser.repeat_ignore) == IGNORED[name]
    assert list(parser.summary_fields) == SUMMARY[name].split()


#: The words a rule's pattern is there for.
WORDS = {
    ("unifi", "denied_traffic", "action"): ["block", "reject"],
    ("unifi", "ips_alert", "event_id"): ["200", "201"],
    ("unifi", "config_change", "event_id"): ["545", "546", "547", "548", "549"],
    ("unifi", "internet_status", "event_id"): ["100", "107"],
    ("unifi", "internet_quality", "event_id"): ["112", "113"],
    ("unifi", "device_status", "event_id"): ["512", "513", "515", "516"],
    ("unifi", "vpn_client", "event_id"): ["520", "521", "522", "523"],
    ("unifi", "wifi_client", "event_id"): ["400", "401", "412"],
    ("unifi", "wired_client", "event_id"): ["403", "404"],
    ("openwrt", "wan_status", "event"): ["wan_online", "wan_offline"],
    ("openwrt", "vpn_tunnel", "event"): ["vpn_connected", "vpn_disconnected"],
    ("linux_firewall", "interface_status", "event"): ["link_up", "link_down"],
    ("mikrotik", "vpn_client", "event"): ["vpn_connected", "vpn_disconnected"],
    ("mikrotik", "wifi_client", "event"): [
        "wifi_connected",
        "wifi_disconnected",
        "wifi_roamed",
    ],
    ("openwrt", "denied_traffic", "action"): ["block", "reject"],
    ("linux_firewall", "denied_traffic", "action"): ["block", "reject"],
    ("proxmox", "denied_traffic", "action"): ["block", "reject"],
    ("proxmox", "guest_deleted", "task"): ["qmdestroy", "vzdestroy"],
    ("proxmox", "console_opened", "task"): ["vncproxy", "vncshell", "spiceproxy", "spiceshell"],
    ("proxmox", "interface_status", "event"): ["link_up", "link_down"],
    ("openwrt", "wifi_client", "event"): ["AP-STA-CONNECTED", "AP-STA-DISCONNECTED"],
    ("openwrt", "interface_status", "event"): [
        "interface_up",
        "interface_down",
        "interface_lost",
    ],
    ("mikrotik", "interface_status", "event"): ["link_up", "link_down"],
    ("pf_firewall", "ips_alert", "priority"): ["1", "2"],
    ("pf_firewall", "vpn_tunnel", "event"): ["vpn_connected", "vpn_disconnected"],
    ("pf_firewall", "interface_status", "event"): [
        "link_up",
        "link_down",
        "interface_up",
        "interface_down",
    ],
}


@pytest.mark.parametrize(("parser", "rule", "field"), WORDS)
def test_a_rule_takes_whole_words(parser: str, rule: str, field: str) -> None:
    pattern = PARSERS[parser].rule(rule).match[field]
    assert isinstance(pattern, re.Pattern)
    for word in WORDS[parser, rule, field]:
        assert pattern.search(word)
        assert not pattern.search(f"x{word}")
        assert not pattern.search(f"{word}x")


def test_the_words_a_mikrotik_prefix_begins_with() -> None:
    pattern = parsers.MIKROTIK.rule("denied_traffic").match["rule_description"]
    assert isinstance(pattern, re.Pattern)
    for word in ("drop", "block", "reject", "deny"):
        assert pattern.search(f"{word}-in")
        assert not pattern.search(f"no {word}")


def test_filterlog_counts_every_direction_but_out() -> None:
    pattern = parsers.PF_FILTERLOG.rule("denied_traffic").match["direction"]
    assert isinstance(pattern, re.Pattern)
    assert [bool(pattern.search(one)) for one in ("in", "in/out", "outside", "out")] == [
        True,
        True,
        True,
        False,
    ]
