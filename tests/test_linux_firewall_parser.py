"""parsers.LINUX_FIREWALL: packets logged by EdgeRouter, VyOS, DD-WRT and
other Linux firewalls.

The prefixes come from the source that sets them (docs/references.md), the
packets from Linux's nf_log_syslog.c."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

LINUX = parsers.LINUX_FIREWALL
CORPUS = Path(__file__).parent / "corpus" / "linux"
RECEIVED = datetime(2026, 12, 31, 14, tzinfo=UTC).timestamp()
PACKET = (
    "IN=eth0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC=198.51.100.7 "
    "DST=203.0.113.5 LEN=52 TOS=0x00 PREC=0x00 TTL=115 ID=26925 DF PROTO=TCP SPT=59867 "
    "DPT=445 WINDOW=8192 RES=0x00 SYN URGP=0"
)
FIELDS = {
    "in_interface": "eth0",
    "dst_mac": "02:00:00:00:00:01",
    "src_mac": "02:00:00:00:00:02",
    "ether_type": "0x0800",
    "src_ip": "198.51.100.7",
    "dst_ip": "203.0.113.5",
    "length": "52",
    "tos": "0x00",
    "prec": "0x00",
    "ttl": "115",
    "ip_id": "26925",
    "protocol": "TCP",
    "src_port": "59867",
    "dst_port": "445",
    "tcp_window": "8192",
    "res": "0x00",
    "tcp_urgent": "0",
    "ip_flags": "DF",
    "tcp_flags": "S",
}


def read(line: str) -> asnf.SyslogMessage:
    return testing.message(line, parser=LINUX, received_at=RECEIVED)


# --- the headers they come with -----------------------------------------------------


@pytest.mark.parametrize(
    ("line", "hostname"),
    [
        # rsyslog's traditional format (EdgeOS), with and without the kernel's clock
        (f"<4>Dec 24 10:00:00 edge kernel: [WAN-1-D]{PACKET}", "edge"),
        (f"<4>Dec 24 10:00:00 edge kernel: [ 1234.567890] [WAN-1-D]{PACKET}", "edge"),
        # rsyslog's default, and RFC 5424
        (f"<4>2026-12-24T10:00:00.123456+01:00 vyos kernel: [WAN-1-D]{PACKET}", "vyos"),
        (f"<4>1 2026-12-24T10:00:00+01:00 vyos kernel - - - [WAN-1-D]{PACKET}", "vyos"),
        # BusyBox passes on what it got from the log socket, without a host name
        (f"<4>Dec 24 10:00:00 kernel: [WAN-1-D]{PACKET}", None),
        (f"<4>kernel: [WAN-1-D]{PACKET}", None),
    ],
)
def test_the_headers(line: str, hostname: str | None) -> None:
    message = read(line)
    assert message.parser == "linux_firewall"
    assert message.hostname == hostname
    assert not message.fields_partial
    assert message.fields == FIELDS | {
        "action": "block",
        "chain": "WAN",
        "rule_id": "1",
        "rule_description": "[WAN-1-D]",
    }


# --- the prefixes -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "chain", "rule_id", "action"),
    [
        # EdgeOS and VyOS up to 1.3, Rule.pm and vyatta-firewall.pl
        ("[WAN_IN-10-A] ", "WAN_IN", "10", "allow"),
        ("[WAN_LOCAL-default-D]", "WAN_LOCAL", "default", "block"),
        ("[A_NAME_OF_MANY_CHAR-DEFLT-R]", "A_NAME_OF_MANY_CHAR", "DEFLT", "reject"),
        ("[WAN-LOCAL-20-D] ", "WAN-LOCAL", "20", "block"),
        # VyOS from 1.4, firewall.py and template.py
        ("[ipv4-FWD-filter-10-A]", "ipv4-FWD-filter", "10", "allow"),
        ("[ipv6-INP-filter-999999-D]", "ipv6-INP-filter", "999999", "block"),
        ("[ipv4-WAN_LOCAL-default-R]", "ipv4-WAN_LOCAL", "default", "reject"),
        ("[STATE-POLICY-INV-D]", "STATE-POLICY", "INV", "block"),
        ("[STATE-POLICY-EST-A]", "STATE-POLICY", "EST", "allow"),
        ("[STATE-POLICY-REL-A]", "STATE-POLICY", "REL", "allow"),
        # jump, continue, queue, offload, synproxy; inspect and modify on EdgeOS
        *((f"[ipv4-FWD-filter-5-{x}]", "ipv4-FWD-filter", "5", None) for x in "JCQOSIM"),
        # the letter counts, not a word in the chain's name
        ("[WAN_DROP-10-A]", "WAN_DROP", "10", "allow"),
        ("[DROP_ALL-10-J]", "DROP_ALL", "10", None),
        # NAT, nat.py
        ("[DST-NAT-10]", "DST-NAT", "10", None),
        # A policy route's: the name decides nothing.
        ("[ipv4-ROUTE_DROP-default]", "ipv4-ROUTE_DROP", "default", None),
        ("[ipv6-to-wan2-default]", "ipv6-to-wan2", "default", None),
        ("[SRC-NAT-20-MASQ]", "SRC-NAT", "20", None),
        ("[SRC-NAT66-20-EXCL]", "SRC-NAT66", "20", None),
        ("[STATIC-DST-NAT-30]", "STATIC-DST-NAT", "30", None),
        ("[NAT-DST-10]", "NAT-DST", "10", None),
        ("[NAT-SRC-10-MASQ]", "NAT-SRC", "10", None),
    ],
)
def test_labels(prefix: str, chain: str, rule_id: str, action: str | None) -> None:
    fields = read(f"<4>Dec 24 10:00:00 vyos kernel: {prefix}{PACKET}").fields
    assert fields["chain"] == chain
    assert fields["rule_id"] == rule_id
    assert fields.get("action") == action
    assert fields["rule_description"] == prefix.rstrip()


@pytest.mark.parametrize(
    ("prefix", "action"),
    [
        # DD-WRT, firewall.c
        ("DROP ", "block"),
        ("ACCEPT ", "allow"),
        ("REJECT ", "reject"),
        ("[DROP BRUTEFORCE] : ", "block"),
        ("FLOOD ", None),
        ("portscan:", None),
        # ufw, backend_iptables.py
        ("[UFW BLOCK] ", "block"),
        ("[UFW ALLOW] ", "allow"),
        ("[UFW LIMIT BLOCK] ", "block"),
        ("[UFW AUDIT] ", None),
        ("[UFW AUDIT INVALID] ", None),
        # firewalld, nftables.py and ipXtables.py
        ("FINAL_REJECT: ", "reject"),
        ("STATE_INVALID_DROP: ", "block"),
        ("rpfilter_DROP: ", "block"),
        ('"filter_IN_public_REJECT: "', "reject"),
        # a policy of firewalld named "allow-host-ipv6": the verdict is at the end
        ("filter_FWD_allow-host_DROP: ", "block"),
        # Shorewall, LOGFORMAT of old and new versions
        ("Shorewall:net2fw:DROP:", "block"),
        ("net-fw REJECT ", "reject"),
        # what people write themselves
        ("IPTABLES-DROP: ", "block"),
        ("iptables denied: ", "block"),
        ("nft-Dropped ", "block"),
        ("accepted from lan: ", "allow"),
        ("block or reject, who knows: ", None),
        ("ALLOWLIST: ", None),
        ("backdrop: ", None),
        ("SSH ", None),
    ],
)
def test_words(prefix: str, action: str | None) -> None:
    fields = read(f"<4>Dec 24 10:00:00 host kernel: {prefix}{PACKET}").fields
    assert fields.get("action") == action
    assert fields["rule_description"] == prefix.rstrip(" :")
    assert "chain" not in fields
    assert "rule_id" not in fields


def test_a_packet_without_a_prefix() -> None:
    assert read(f"<4>Dec 24 10:00:00 host kernel: {PACKET}").fields == FIELDS


def test_options_that_dd_wrt_logs() -> None:
    line = f"<4>Dec 24 10:00:00 kernel: DROP {PACKET} OPT (020405B40103030801010402)"
    message = read(line.replace("WINDOW", "SEQ=3110203040 ACK=0 WINDOW"))
    assert not message.fields_partial
    assert message.fields == FIELDS | {
        "action": "block",
        "rule_description": "DROP",
        "tcp_seq": "3110203040",
        "tcp_ack": "0",
    }


def test_a_line_cut_short_is_partial() -> None:
    message = read(f"<4>Dec 24 10:00:00 host kernel: [UFW BLOCK] {PACKET[:120]}")
    assert message.parser == "linux_firewall"
    assert message.fields_partial


# --- lines that are none ------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        "kernel: eth0: link up",
        "kernel: [UFW BLOCK] SRC=198.51.100.7 DST=203.0.113.5",
        # text a stranger chose, in the line of another program
        f"sshd[812]: Connection closed by kernel: [UFW BLOCK] {PACKET} from 192.0.2.7",
        f"dnsmasq[812]: query[A] kernel: DROP {PACKET} from 192.0.2.7",
        f"dnsmasq: DROP {PACKET}",
        f"ulogd[812]: DROP {PACKET}",
        f"DROP {PACKET}",
    ],
)
def test_other_lines_are_not_read(text: str) -> None:
    message = read(f"<4>Dec 24 10:00:00 host {text}")
    assert message.parser is None
    assert not message.fields


# --- real lines ---------------------------------------------------------------------


def test_real_lines() -> None:
    document = json.loads((CORPUS / "crowdsec-hub.json").read_text(encoding="utf-8"))
    assert "MIT License" in (CORPUS / "LICENSE.crowdsec-hub").read_text()
    server, laptop = (read(line) for line in document["lines"])
    assert server.hostname == "server"
    expected = FIELDS | {
        "in_interface": "enp1s0",
        "src_ip": "192.0.2.101",
        "dst_ip": "192.0.2.102",
        "length": "40",
        "ttl": "245",
        "ip_id": "37308",
        "src_port": "8080",
        "dst_port": "8123",
        "tcp_window": "1024",
    }
    del expected["ip_flags"]
    assert server.fields == expected  # its rule has no prefix
    assert laptop.fields == {
        "action": "block",
        "rule_description": "IPTABLES-DROP",
        "in_interface": "lo",
        "dst_mac": "02:00:00:00:00:03",
        "src_mac": "02:00:00:00:00:03",
        "ether_type": "0x0800",
        "src_ip": "192.0.2.103",
        "dst_ip": "192.0.2.104",
        "length": "76",
        "tos": "0x00",
        "prec": "0x00",
        "ttl": "64",
        "ip_id": "25029",
        "ip_flags": "DF",
        "protocol": "UDP",
        "src_port": "49007",
        "dst_port": "53",
        "data_length": "56",
    }
    assert not server.fields_partial
    assert not laptop.fields_partial


# --- the event rule -----------------------------------------------------------------


def _events(line: str, count: int = 20) -> list[asnf.Event]:
    return asnf.EventDetector(LINUX.rules).feed([read(line)] * count)


def test_twenty_dropped_packets_make_an_event() -> None:
    line = f"<4>Dec 24 10:00:00 vyos kernel: [ipv4-INP-filter-default-D]{PACKET}"
    assert _events(line, 19) == []
    (event,) = _events(line)
    assert (event.rule, event.key) == ("denied_traffic", "198.51.100.7")


@pytest.mark.parametrize(
    "line",
    [
        f"[UFW ALLOW] {PACKET}",
        f"[UFW AUDIT] {PACKET}",
        # what the device sends itself
        f"[UFW BLOCK] {PACKET}".replace("IN=eth0 OUT= ", "IN= OUT=eth0 "),
    ],
)
def test_other_packets_make_none(line: str) -> None:
    assert _events(f"<4>Dec 24 10:00:00 host kernel: {line}") == []
