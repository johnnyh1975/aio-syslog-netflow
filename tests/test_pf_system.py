"""parsers.PF_FIREWALL: what pfSense and OPNsense log besides packets.

Expectations follow the source of the programs (docs/references.md); each
line is written the way its print call would, with invented values.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._pf.system import parse_pf_system
from aio_syslog_netflow.errors import ParseError

PF = parsers.PF_FIREWALL
FILTERLOG = (
    "5,,,1000000103,igb1,match,block,in,4,0x0,,64,4711,0,DF,6,tcp,60,192.0.2.10,"
    "198.51.100.5,49724,22,0,S,1891286705,,64240,,mss"
)

GATEWAY = {"event": "gateway", "gateway": "WAN_GW", "monitor_ip": "192.0.2.1"}
OPENVPN = {"vpn": "openvpn", "src_ip": "203.0.113.7", "src_port": "50122"}
IPSEC = {"vpn": "ipsec", "tunnel": "con1"}
SSH = {"src_ip": "203.0.113.7", "src_port": "50122"}
ALERT = {
    "event": "ips_alert",
    "gid": "1",
    "signature_id": "2001219",
    "signature_revision": "20",
    "signature": "ET SCAN Potential SSH Scan",
    "category": "Attempted Information Leak",
    "priority": "2",
}

LINES: dict[str, tuple[str, dict[str, str]]] = {
    # --- gateways
    "gateway down": (
        "dpinger[1]: ALERT: WAN_GW (Addr: 192.0.2.1 Alarm: none -> down RTT: 12.5 ms "
        "RTTd: 1.2 ms Loss: 100.0 %)",
        GATEWAY
        | {
            "gateway_state": "down",
            "gateway_status": "down",
            "previous_status": "none",
            "rtt_ms": "12.5",
            "rtt_deviation_ms": "1.2",
            "loss_percent": "100.0",
        },
    ),
    "gateway without figures": (
        "dpinger: MONITOR: WAN_GW (Addr: 192.0.2.1 Alarm: down -> delay+loss RTT: ~ RTTd: ~ "
        "Loss: ~)",
        GATEWAY
        | {
            "gateway_state": "degraded",
            "gateway_status": "delay+loss",
            "previous_status": "down",
        },
    ),
    "gateway with a status of its own": (
        "dpinger: MONITOR: WAN_GW (Addr: 192.0.2.1 Alarm: none -> strange RTT: ~ RTTd: ~ Loss: ~)",
        GATEWAY | {"gateway_status": "strange", "previous_status": "none"},
    ),
    "pfSense alarm": (
        "dpinger[1]: WAN_GW 192.0.2.1: Alarm latency 12500us stddev 1200us loss 22%",
        GATEWAY
        | {
            "gateway_state": "down",
            "gateway_status": "Alarm",
            "rtt_ms": "12.5",
            "rtt_deviation_ms": "1.2",
            "loss_percent": "22",
        },
    ),
    "pfSense clear over IPv6": (
        "dpinger[1]: WAN6 fe80::1%igb0: Clear latency 900us stddev 10us loss 0%",
        {
            "event": "gateway",
            "gateway": "WAN6",
            "monitor_ip": "fe80::1%igb0",
            "gateway_state": "up",
            "gateway_status": "Clear",
            "rtt_ms": "0.9",
            "rtt_deviation_ms": "0.01",
            "loss_percent": "0",
        },
    ),
    # --- the web interface
    "OPNsense login": (
        "audit[1]: /index.php: Successful login for user 'root' from: 192.0.2.50",
        {"event": "web_login", "path": "/index.php", "user": "root", "src_ip": "192.0.2.50"},
    ),
    "OPNsense refused login": (
        "audit[1]: /index.php: Web GUI authentication error for 'admin' from 192.0.2.50",
        {
            "event": "web_login_failed",
            "path": "/index.php",
            "user": "admin",
            "src_ip": "192.0.2.50",
        },
    ),
    "pfSense login": (
        "php-fpm[1]: /index.php: Successful login for user 'admin' from: 192.0.2.50[192.0.2.60] "
        "(Local Database)",
        {
            "event": "web_login",
            "path": "/index.php",
            "user": "admin",
            "src_ip": "192.0.2.50",
            "auth_source": "Local Database",
        },
    ),
    "pfSense refused login": (
        "php-fpm[1]: /index.php: webConfigurator authentication error for user 'admin' from: "
        "2001:db8::50 - Invalid credentials",
        {
            "event": "web_login_failed",
            "path": "/index.php",
            "user": "admin",
            "src_ip": "2001:db8::50",
            "reason": "Invalid credentials",
        },
    ),
    "OPNsense change": (
        "audit[1]: user root@192.0.2.50 changed configuration to /conf/backup/config-1.xml in "
        "/firewall_rules_edit.php /firewall_rules_edit.php made changes",
        {
            "event": "config_change",
            "user": "root",
            "src_ip": "192.0.2.50",
            "path": "/firewall_rules_edit.php",
            "message": "/firewall_rules_edit.php made changes",
        },
    ),
    "OPNsense change without an address": (
        "audit[1]: user (root) changed configuration to /conf/backup/config-1.xml in /x.php",
        {"event": "config_change", "user": "(root)", "path": "/x.php"},
    ),
    "change by a user with an @": (
        "audit[1]: user bob@example.com changed configuration to /c.xml in /x.php",
        {"event": "config_change", "user": "bob@example.com", "path": "/x.php"},
    ),
    "pfSense change": (
        "php-fpm[1]: /system.php: Configuration Change: admin@192.0.2.50 (Local Database): "
        "System: saved",
        {
            "event": "config_change",
            "user": "admin",
            "src_ip": "192.0.2.50",
            "path": "/system.php",
            "auth_source": "Local Database",
            "message": "System: saved",
        },
    ),
    "pfSense 2.9 change by the system": (
        "php-fpm[1]: NOTICE [Config] Configuration Change: (system): Upgraded",
        {"event": "config_change", "user": "(system)", "message": "Upgraded"},
    ),
    # --- SSH
    "ssh key": (
        "sshd-session[1]: Accepted publickey for root from 203.0.113.7 port 50122 ssh2: "
        "ED25519 SHA256:abc",
        SSH
        | {
            "event": "login",
            "method": "publickey",
            "user": "root",
            "key_type": "ED25519",
            "key_fingerprint": "SHA256:abc",
        },
    ),
    "ssh refused": (
        "sshd[1]: Failed password for invalid user a b from 203.0.113.7 port 50122 ssh2",
        SSH | {"event": "login_failed", "method": "password", "user": "a b"},
    ),
    "ssh unknown user": (
        "sshd-auth[1]: Invalid user admin from 203.0.113.7 port 50122",
        SSH | {"event": "login_failed", "user": "admin"},
    ),
    # --- VPN
    "openvpn connected": (
        "openvpn_server1[1]: bob/203.0.113.7:50122 MULTI: primary virtual IP for "
        "bob/203.0.113.7:50122: 198.18.0.6",
        OPENVPN | {"event": "vpn_connected", "user": "bob", "tunnel_ip": "198.18.0.6"},
    ),
    "openvpn wrong password": (
        "openvpn[1]: user 'bob' could not authenticate.",
        {"event": "vpn_login_failed", "vpn": "openvpn", "user": "bob"},
    ),
    "pfSense 2.9 openvpn wrong password": (
        "openvpn[1]: WARNING [OpenVPN] user 'b' x' could not authenticate.",
        {"event": "vpn_login_failed", "vpn": "openvpn", "user": "b' x"},
    ),
    "pfSense openvpn connected": (
        "openvpn[1]: openvpn server 'ovpns1' user 'bob' address '203.0.113.7:50122' - connected",
        OPENVPN | {"event": "vpn_connected", "user": "bob", "interface": "ovpns1"},
    ),
    "pfSense openvpn gone": (
        "openvpn[1]: NOTICE [OpenVPN] openvpn server 'ovpns1' user cert CN 'bob' address "
        "'2001:db8::7:50122' - disconnected",
        OPENVPN
        | {
            "event": "vpn_disconnected",
            "user": "bob",
            "src_ip": "2001:db8::7",
            "interface": "ovpns1",
        },
    ),
    "openvpn refused": (
        "openvpn[1]: udp4:203.0.113.7:50122 SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)",
        OPENVPN | {"event": "vpn_login_failed"},
    ),
    "openvpn gone": (
        "openvpn[1]: bob/203.0.113.7:50122 SIGUSR1[soft,ping-restart] received, "
        "client-instance restarting",
        OPENVPN | {"event": "vpn_disconnected", "user": "bob", "reason": "ping-restart"},
    ),
    "openvpn over IPv6": (
        "openvpn[1]: bob/tcp6-server:[2001:db8::7]:50122 SIGTERM[soft,remote-exit] received, "
        "client-instance exiting",
        OPENVPN
        | {
            "event": "vpn_disconnected",
            "user": "bob",
            "src_ip": "2001:db8::7",
            "reason": "remote-exit",
        },
    ),
    "ipsec connected": (
        "charon[1]: 07[IKE] <con1|3> IKE_SA con1[3] established between "
        "192.0.2.1[192.0.2.1]...198.51.100.9[office]",
        IPSEC | {"event": "vpn_connected", "src_ip": "198.51.100.9", "remote_id": "office"},
    ),
    "ipsec closed": (
        "charon[1]: 07[IKE] <con1|3> deleting IKE_SA con1[3] between "
        "192.0.2.1[192.0.2.1]...198.51.100.9[office]",
        IPSEC | {"event": "vpn_closed", "src_ip": "198.51.100.9", "remote_id": "office"},
    ),
    "ipsec lost": (
        "charon[1]: 07[IKE] <con1|3> giving up after 5 retransmits",
        IPSEC | {"event": "vpn_disconnected", "reason": "giving up after 5 retransmits"},
    ),
    "ipsec refused": (
        "charon[1]: 07[ENC] <con1|3> generating IKE_AUTH response 1 [ IDr N(AUTH_FAILED) ]",
        IPSEC | {"event": "vpn_login_failed"},
    ),
    "ipsec refused before a name is known": (
        "charon[1]: 07[ENC] <3> generating IKE_AUTH response 1 [ N(AUTH_FAILED) ]",
        {"event": "vpn_login_failed", "vpn": "ipsec"},
    ),
    "ipsec wrong password": (
        "charon[1]: 07[IKE] <con1|3> EAP method EAP_MSCHAPV2 failed for peer bob",
        IPSEC | {"event": "vpn_login_failed", "remote_id": "bob"},
    ),
    "ipsec wrong password with IKEv1": (
        "charon[1]: 07[IKE] <con1|3> XAuth authentication of 'bob' failed",
        IPSEC | {"event": "vpn_login_failed", "remote_id": "bob"},
    ),
    # --- intrusion detection
    "suricata": (
        "suricata[1]: [Drop] [1:2001219:20] ET SCAN Potential SSH Scan [Classification: "
        "Attempted Information Leak] [Priority: 2] {TCP} 203.0.113.7:50122 -> 192.0.2.1:22",
        ALERT
        | {
            "action": "block",
            "protocol": "TCP",
            "src_ip": "203.0.113.7",
            "src_port": "50122",
            "dst_ip": "192.0.2.1",
            "dst_port": "22",
        },
    ),
    "suricata would drop": (
        "suricata[1]: [wDrop] [1:2001219:20] ET SCAN Potential SSH Scan [Classification: "
        "Attempted Information Leak] [Priority: 2] {ICMP} 2001:db8::7:8 -> 2001:db8::1:0",
        ALERT | {"protocol": "ICMP", "src_ip": "2001:db8::7", "dst_ip": "2001:db8::1"},
    ),
    "snort": (
        "snort[1]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted "
        "Information Leak] [Priority: 2]: {ICMP} 203.0.113.7 -> 192.0.2.1",
        ALERT | {"protocol": "ICMP", "src_ip": "203.0.113.7", "dst_ip": "192.0.2.1"},
    ),
    "snort over ICMPv6": (  # the last group of the address is no number of its own
        "snort[1]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted "
        "Information Leak] [Priority: 2] {IPV6-ICMP} 2001:db8::a:1:2 -> 2001:db8::1",
        ALERT | {"protocol": "IPV6-ICMP", "src_ip": "2001:db8::a:1:2", "dst_ip": "2001:db8::1"},
    ),
    # Only TCP and UDP have a port in Snort's line.
    "snort over ESP": (
        "snort[1]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted "
        "Information Leak] [Priority: 2] {ESP} 2001:db8::1:2:3 -> 2001:db8::a:b:1",
        ALERT | {"protocol": "ESP", "src_ip": "2001:db8::1:2:3", "dst_ip": "2001:db8::a:b:1"},
    ),
    "snort over UDP": (
        "snort[1]: [1:2001219:20] ET SCAN Potential SSH Scan [Classification: Attempted "
        "Information Leak] [Priority: 2] {UDP} 2001:db8::7:53 -> 2001:db8::1:5060",
        ALERT
        | {
            "protocol": "UDP",
            "src_ip": "2001:db8::7",
            "src_port": "53",
            "dst_ip": "2001:db8::1",
            "dst_port": "5060",
        },
    ),
    "eve": (
        "suricata[1]: "
        + json.dumps(
            {
                "timestamp": "2026-12-10T07:58:01.000000+0100",
                "in_iface": "igb0",
                "event_type": "alert",
                "src_ip": "203.0.113.7",
                "src_port": 50122,
                "dest_ip": "192.0.2.1",
                "dest_port": 22,
                "proto": "TCP",
                "app_proto": "ssh\n",
                "alert": {
                    "action": "blocked",
                    "gid": 1,
                    "signature_id": 2001219,
                    "rev": 20,
                    "signature": "ET SCAN Potential SSH Scan",
                    "category": "Attempted Information Leak",
                    "severity": 2,
                },
            }
        ),
        ALERT
        | {
            "action": "block",
            "in_interface": "igb0",
            "protocol": "TCP",
            "src_ip": "203.0.113.7",
            "src_port": "50122",
            "dst_ip": "192.0.2.1",
            "dst_port": "22",
        },
    ),
    # --- the system
    "carp": (
        "kernel: <6>[1234.5] carp: 1@igb0: BACKUP -> MASTER (master timed out)",
        {
            "event": "ha_state",
            "vhid": "1",
            "interface": "igb0",
            "previous_state": "BACKUP",
            "ha_state": "MASTER",
            "reason": "master timed out",
        },
    ),
    "link": (
        "kernel: igb0.12: link state changed to DOWN",
        {"event": "link_down", "interface": "igb0.12"},
    ),
    "ppp": (
        "ppp[1]: [opt1_link0] IFACE: Up event",
        {"event": "interface_up", "interface": "opt1_link0"},
    ),
    # reboot.c: pfSense restarts with it.
    "reboot": (
        "reboot[1]: rebooted by root",
        {"event": "shutdown", "action": "reboot", "user": "root"},
    ),
    "halt": (
        "halt[1]: powered off by admin",
        {"event": "shutdown", "action": "power-down", "user": "admin"},
    ),
    "shutdown": (
        "shutdown[1]: reboot by root: planned",
        {"event": "shutdown", "action": "reboot", "user": "root", "message": "planned"},
    ),
}


@pytest.mark.parametrize(("line", "fields"), LINES.values(), ids=LINES)
def test_a_line_of_each_kind(line: str, fields: dict[str, str]) -> None:
    read = parse_pf_system(line, UTC)
    assert read.fields == fields
    assert (read.partial, read.duplicates, read.repeated) == (False, 0, frozenset())


@pytest.mark.parametrize(
    "line",
    [
        "dpinger: send_interval 1000ms loss_interval 4000ms",
        "audit: user root authenticated successfully for WebGui [using X] at 192.0.2.50",
        # The name typed into the login form, twice.
        "audit: user x changed configuration to a in b could not authenticate for WebGui. "
        "[using X + Y] at 203.0.113.7",
        "audit: user x changed configuration to a in b failed authentication for WebGui on "
        "Local via X at 203.0.113.7",
        "php-fpm[1]: /rc.newwanip: rc.newwanip: Info: starting on igb0.",
        "sshd[1]: Failed none for root from 203.0.113.7 port 50122 ssh2",
        "sshd[1]: Connection closed by 203.0.113.7 port 50122",
        "openvpn[1]: Initialization Sequence Completed",
        # Before the password is checked.
        "openvpn[1]: 203.0.113.7:50122 [bob] Peer Connection Initiated with "
        "[AF_INET]203.0.113.7:50122",
        "openvpn[1]: openvpn server 'ovpns1' user 'bob' address '203.0.113.7:50122' - connecting",
        # Gone before it said who it is.
        "openvpn[1]: 203.0.113.7:50122 SIGUSR1[soft,ping-restart] received, "
        "client-instance restarting",
        "charon[1]: 07[IKE] <con1|3> sending keep alive to 198.51.100.9[4500]",
        "charon[1]: 07[NET] <con1|3> giving up after 5 retransmits",
        "charon[1]: 00[DMN] signal of type SIGINT received. Shutting down",
        "suricata[1]: This is Suricata version 8.0.2 RELEASE running in SYSTEM mode",
        "suricata[1]: {not json",
        "suricata[1]: " + '{"a":' * 100_000,
        'suricata[1]: {"event_type": "alert", "alert": "x"}',
        'suricata[1]: {"event_type": "dns", "alert": {"signature": "x"}}',
        "kernel: igb0: promiscuous mode enabled",
        "ppp[1]: [wan] IPCP: Up event",
        "shutdown: x",
        "unbound[1]: info: x",
        "openvpnx[1]: bob/203.0.113.7:50122 SIGTERM[soft,remote-exit] received, "
        "client-instance exiting",
    ],
)
def test_other_lines_are_refused(line: str) -> None:
    with pytest.raises(ParseError):
        parse_pf_system(line, UTC)


def test_filterlog_reads_as_with_its_own_parser() -> None:
    line = f"<134>1 2026-12-10T07:58:01+01:00 fw.example.com filterlog 1 - - {FILTERLOG}"
    message = testing.message(line, parser=PF)
    assert message.parser == "pf_firewall"
    assert message.fields == testing.message(line, parser=parsers.PF_FILTERLOG).fields
    assert "event" not in message.fields


@pytest.mark.parametrize(("text", "fields"), LINES.values(), ids=LINES)
def test_the_program_in_the_header_counts(text: str, fields: dict[str, str]) -> None:
    program, _, rest = text.partition(": ")
    name = program.partition("[")[0]
    header = f"<37>1 2026-12-10T07:58:01+01:00 fw.example.com {name} 1 - - "
    assert testing.message(header + rest, parser=PF).fields == fields
    assert testing.message(f"<37>Dec 10 07:58:01 fw {name}[1]: {rest}", parser=PF).fields
    # pfSense leaves the host name out.
    assert testing.message(f"<37>Dec 10 07:58:01 {name}[1]: {rest}", parser=PF).fields
    # The same text from a program that says what a stranger wants it to.
    other = testing.message(header.replace(f" {name} ", " unbound ") + rest, parser=PF)
    assert (other.parser, other.fields) == (None, {})
    other = testing.message(header.replace(f" {name} ", " unbound ") + text, parser=PF)
    assert (other.parser, other.fields) == (None, {})


# --- the event rules --------------------------------------------------------------


def _events(texts: Iterable[str]) -> list[asnf.Event]:
    detector = asnf.EventDetector(PF.rules)
    events: list[asnf.Event] = []
    for text in texts:
        message = testing.message(f"<37>Dec 10 07:58:01 fw {text}", parser=PF)
        assert message.fields, text
        events += detector.feed([message])
    return events


RULE_OF = {
    "gateway down": "gateway_status",
    "OPNsense login": "web_login",
    "OPNsense refused login": "web_login_failed",
    "ssh key": "ssh_login",
    "ssh refused": "ssh_login_failed",
    "OPNsense change": "config_change",
    "suricata": "ips_alert",
    "openvpn connected": "vpn_tunnel",
    "ipsec lost": "vpn_tunnel",
    "openvpn refused": "vpn_login_failed",
    "openvpn wrong password": "vpn_login_failed",
    "pfSense openvpn gone": "vpn_tunnel",
    "ipsec wrong password": "vpn_login_failed",
    "ipsec refused": "vpn_login_failed",
    "carp": "ha_status",
    "link": "interface_status",
    "ppp": "interface_status",
    "shutdown": "shutdown",
    "reboot": "shutdown",
}


@pytest.mark.parametrize(("line", "rule"), RULE_OF.items())
def test_a_line_makes_its_event_and_no_other(line: str, rule: str) -> None:
    assert [event.rule for event in _events([LINES[line][0]])] == [rule]


def test_every_rule_has_a_line_here() -> None:
    assert {rule.name for rule in PF.rules} == {*RULE_OF.values(), "denied_traffic"}
    assert not PF.rules_checked


@pytest.mark.parametrize(
    "line",
    ["pfSense 2.9 change by the system", "gateway with a status of its own", "ipsec closed"],
)
def test_what_is_no_event(line: str) -> None:
    assert _events([LINES[line][0]]) == []


@pytest.mark.parametrize("user", ["(system)", "(root)"])
def test_what_opnsense_saves_itself_is_no_event(user: str) -> None:
    line = LINES["OPNsense change"][0]
    name = line.partition("user ")[2].partition(" ")[0]
    assert _events([line.replace(name, user, 1)]) == []


def test_a_minor_alert_is_no_event() -> None:
    assert _events([LINES["suricata"][0].replace("Priority: 2", "Priority: 3")]) == []


def test_denied_traffic_still_counts_packets() -> None:
    assert [event.rule for event in _events([f"filterlog[1]: {FILTERLOG}"] * 20)] == [
        "denied_traffic"
    ]


def test_a_gateway_has_a_state() -> None:
    line = "dpinger: ALERT: {} (Addr: 192.0.2.1 Alarm: {} -> {} RTT: ~ RTTd: ~ Loss: ~)"
    found = _events(
        line.format(*args)
        for args in [
            ("WAN", "none", "down"),
            ("WAN", "none", "down"),
            ("LTE", "none", "loss"),
            ("WAN", "down", "none"),
        ]
    )
    assert [(str(event.key).rpartition("/")[2], event.state) for event in found] == [
        ("WAN", "down"),
        ("LTE", "degraded"),
        ("WAN", "up"),
    ]


def test_keys_name_what_changed() -> None:
    keys = {
        name: _events([LINES[name][0]])[0]
        for name in ("carp", "link", "openvpn gone", "ipsec connected")
    }
    assert {name: (str(e.key).rpartition("/")[2], e.state) for name, e in keys.items()} == {
        "carp": ("1@igb0", "MASTER"),
        "link": ("igb0.12", "down"),
        "openvpn gone": ("bob", "down"),
        "ipsec connected": ("con1", "up"),
    }


def test_keys_name_who_did_it() -> None:
    keys = {
        name: str(_events([LINES[name][0]])[0].key)
        for name in (
            "OPNsense login",
            "OPNsense refused login",
            "OPNsense change",
            "suricata",
            "shutdown",
        )
    }
    assert keys == {
        "OPNsense login": "192.0.2.1/fw/192.0.2.50",
        "OPNsense refused login": "192.0.2.50",
        "OPNsense change": "192.0.2.1/fw/root",
        "suricata": "203.0.113.7",
        "shutdown": "192.0.2.1/fw",
    }


def test_a_user_in_brackets_and_more_is_somebody() -> None:
    line = LINES["OPNsense change"][0]
    name = line.partition("user ")[2].partition(" ")[0]
    changed = line.replace(name, "(x)y", 1)
    assert [event.rule for event in _events([changed])] == ["config_change"]


@pytest.mark.parametrize(
    ("text", "state"),
    [
        ("kernel: igb0: link state changed to UP", "up"),
        ("kernel: igb0: link state changed to DOWN", "down"),
        ("ppp[1]: [igb0] IFACE: Up event", "up"),
        ("ppp[1]: [igb0] IFACE: Down event", "down"),
    ],
)
def test_every_state_of_an_interface(text: str, state: str) -> None:
    assert [event.state for event in _events([text])] == [state]
