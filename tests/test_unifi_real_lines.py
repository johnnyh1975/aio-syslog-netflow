"""Real UniFi lines, as other projects publish them (tests/corpus/unifi,
imported by scripts/import_real_lines.py), and what they must decode to.

The expectations are written by hand from the lines. For events there
is a second check that does not depend on them: the pairs, put together
again under the names UniFi sent, must be the line.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import NamedTuple

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "unifi"
RECEIVED = datetime(2026, 12, 21, tzinfo=UTC).timestamp()


class Expected(NamedTuple):
    #: A stretch of the line that no other line of the file has.
    line: str
    #: None: not a line for this parser.
    timestamp: str | None
    fields: dict[str, str]
    #: Fields the line does not have under any key of its own.
    added: tuple[str, ...] = ()


def lines(project: str) -> list[str]:
    found: list[str] = json.loads((CORPUS / f"{project}.json").read_text(encoding="utf-8"))["lines"]
    return found


def decode(line: str) -> asnf.SyslogMessage:
    return testing.message(line, parser=parsers.UNIFI, received_at=RECEIVED, timezone=UTC)


# --- firewall lines: every field --------------------------------------------------

_DROPPED = {
    "chain": "WAN_LOCAL",
    "action": "block",
    "rule_id": "2147483647",
    "rule_description": "[WAN_LOCAL]Block All Traffic",
    "in_interface": "eth8",
    "dst_mac": "02:00:00:00:00:03",
    "src_mac": "02:00:00:00:00:04",
    "ether_type": "0x0800",
    "src_ip": "192.0.2.105",
    "dst_ip": "192.0.2.106",
    "length": "122",
    "tos": "00",
    "prec": "0x00",
    "ttl": "49",
    "ip_id": "45366",
    "ip_flags": "DF",
    "protocol": "UDP",
    "src_port": "38451",
    "dst_port": "54329",
    "data_length": "102",
    "mark": "1a0000",
}
_TO_GATEWAY = {
    "chain": "LAN_LOCAL",
    "action": "return",
    "rule_id": "2147483647",
    "rule_description": "no rule description",
    "in_interface": "br0",
    "dst_mac": "02:00:00:00:00:03",
    "ether_type": "0x0800",
    "dst_ip": "192.0.2.103",
    "tos": "00",
    "prec": "0x00",
    "ttl": "64",
    "ip_flags": "DF",
    "dst_port": "53",
    "mark": "0",
}
FIREWALL = {
    "crowdsec-hub": [
        Expected(":15 UDMP-DTC [WAN_LOCAL-D-", "2026-06-13T23:29:15+00:00", _DROPPED),
        Expected("UDMP-DTC UDMP-DTC [WAN_LOCAL-D-", "2026-06-13T23:29:15+00:00", _DROPPED),
        Expected(
            "UDMP-DTC [WAN_LOCAL-A-",
            "2026-06-13T23:29:15+00:00",
            # Allowed, whatever the description says.
            _DROPPED | {"action": "allow", "src_ip": "192.0.2.107"},
        ),
    ],
    "tapwatch": [
        Expected(
            "SPT=61975",
            "2026-10-15T19:25:16+00:00",
            _TO_GATEWAY
            | {
                "src_mac": "02:00:00:00:00:02",
                "src_ip": "192.0.2.102",
                "length": "59",
                "ip_id": "1",
                "protocol": "UDP",
                "src_port": "61975",
                "data_length": "39",
            },
        ),
        Expected(
            "SPT=34348",
            "2026-10-15T19:27:03+00:00",
            _TO_GATEWAY
            | {
                "src_mac": "02:00:00:00:00:04",
                "src_ip": "192.0.2.104",
                "length": "60",
                "ip_id": "62947",
                "protocol": "TCP",
                "src_port": "34348",
                "tcp_seq": "976532867",
                "tcp_ack": "0",
                "tcp_window": "29200",
                "tcp_flags": "S",
                "tcp_urgent": "0",
            },
        ),
        Expected(
            "DST=ff02::fb",
            "2026-10-15T19:27:39+00:00",
            {
                "chain": "LAN_LOCAL",
                "action": "return",
                "rule_id": "2147483646",
                "rule_description": "no rule description",
                "in_interface": "br0",
                "dst_mac": "02:00:00:00:00:05",
                "src_mac": "02:00:00:00:00:06",
                "ether_type": "0x86dd",
                "src_ip": "fe80::1",
                "dst_ip": "ff02::fb",
                "length": "106",
                "traffic_class": "0",
                "hop_limit": "255",
                "flow_label": "657152",
                "protocol": "UDP",
                "src_port": "5353",
                "dst_port": "5353",
                "data_length": "66",
                "mark": "1a0000",
            },
        ),
        Expected(
            "Block All Other Tra",
            "2026-10-15T20:09:47+00:00",
            {
                "chain": "WAN_LOCAL",
                "action": "block",
                "rule_id": "2147483647",
                "rule_description": "[WAN_LOCAL]Block All Other Tra",
                "in_interface": "eth8",
                "dst_mac": "02:00:00:00:00:03",
                "src_mac": "02:00:00:00:00:07",
                "ether_type": "0x0800",
                "src_ip": "198.51.100.7",
                "dst_ip": "203.0.113.5",
                "length": "103",
                "tos": "00",
                "prec": "0x00",
                "ttl": "58",
                "ip_id": "27807",
                "ip_flags": "DF",
                "protocol": "TCP",
                "src_port": "443",
                "dst_port": "38584",
                "tcp_seq": "658052053",
                "tcp_ack": "589986118",
                "tcp_window": "281",
                "tcp_flags": "PA",
                "tcp_urgent": "0",
                "mark": "1a0000",
            },
        ),
    ],
}

# --- events: what matters of each -------------------------------------------------

_AUDIT = {"UNIFIcategory": "Audit", "UNIFIadmin": "Example Admin", "UNIFIaccessMethod": "web"}
EVENTS = {
    "crowdsec-hub": [
        Expected(
            "|9.4.19|544|",
            "2025-09-04T08:32:58.445+00:00",
            {
                "event_name": "Admin Accessed UniFi Network",
                "event_severity": "1",
                "UNIFIhost": "Unifi Dream Machine",
                "UNIFIadmin": "Secure Admin",
                "src_ip": "192.0.2.101",
            },
        ),
        Expected(
            "|9.4.19|201|",  # its "CEF:" is missing in the capture
            "2025-08-30T17:53:21.915+00:00",
            {
                "action": "block",
                "protocol": "TCP",
                "src_ip": "192.0.2.102",
                "src_port": "52331",
                "dst_ip": "192.0.2.103",
                "dst_port": "443",
                "UNIFIipsSignature": "ET DROP Dshield Block Listed Source group 1",
            },
            added=("action",),
        ),
        Expected(
            "|10.0.140|201|",
            "2025-10-26T19:01:31.807+00:00",
            {
                "action": "block",
                "application": "HTTP",
                "src_ip": "198.51.100.10",
                "dst_port": "80",
                "in_interface": "Internet 1",
                "UNIFIflowStartTime": "Oct 26, 2025 at 7:59:41.239 PM",
                "UNIFIdstClientAlias": "DS920+ macvlan",
            },
        ),
    ],
    "tapwatch": [
        Expected(
            "|401|WiFi Client Disconnected|",
            "2026-10-16T00:29:37.902+00:00",
            {
                "product": "UniFi Network",
                "product_version": "10.6.106",
                "UNIFIwifiName": "Home & Co",
                "UNIFIduration": "1d 11h",
                "UNIFIusageDown": "1.19 MB",
                "message": "speaker 0a disconnected from Home & Co",
            },
        ),
        Expected(
            "|544|Network Accessed|",
            "2026-10-16T00:34:48.590+00:00",
            {"UNIFIadmin": "Admin User", "src_ip": "192.0.2.105", "event_severity": "4"},
        ),
    ],
    "unifi-insights-hub": [
        Expected(
            "|10.6.106|203|",
            "2026-10-18T07:37:12.750+00:00",
            {
                "action": "block",
                "src_ip": "192.0.2.102",
                "dst_ip": "192.0.2.101",
                "UNIFIsrcClientAlias": "Living Room Cam",
                "UNIFIfirewallPolicy": "IoT to NAS FW Block",
            },
            added=("action", "src_ip"),
        ),
    ],
    "wazuh-unifi": [
        Expected(
            "|544|",
            "2026-12-11T16:49:35.778+00:00",
            _AUDIT | {"event_name": "Network Accessed", "src_ip": "192.0.2.204"},
        ),
        Expected(
            "|545|",
            "2026-12-11T15:06:49.316+00:00",
            _AUDIT
            | {
                "UNIFIsettingsChanges": "name: temp-1; enabled: true; vlan_enabled: true; vlan: 2; "
                "ip_subnet: 198.51.100.1/24; dhcpd_enabled: true",
                "UNIFIsettingsSection": "Network",
                "count": "21",
            },
        ),
        Expected(
            "|546|",
            "2026-12-11T15:49:51.626+00:00",
            _AUDIT
            | {
                "UNIFIsettingsChanges": "port_overrides[3].native_networkconf_id: "
                "00000000-0000-0000-0000-000000000000; port_overrides[3].voice_networkconf_id:",
                "UNIFIsettingsEntry": "Office Switch",
            },
        ),
        Expected(
            "|548|",
            "2026-12-11T16:45:34.871+00:00",
            _AUDIT | {"UNIFIsettingsSection": "Content Filtering", "UNIFIsettingsEntry": "Mgmt"},
        ),
        Expected(
            "|549|",
            "2026-12-11T15:49:55.247+00:00",
            _AUDIT | {"UNIFIsettingsChanges": "name: ; enabled: ; vlan: ; ip_subnet:"},
        ),
        Expected(
            "|400|",
            "2026-12-11T16:50:33.245+00:00",
            {"UNIFIclientIp": "192.0.2.42", "UNIFIwifiBand": "6e", "UNIFIWiFiRssi": "-62"},
        ),
        Expected(
            "|401|",
            "2026-12-11T16:50:04.531+00:00",
            {"UNIFIduration": "13m 31s", "UNIFIusageUp": "546.49 KB"},
        ),
        Expected(
            "|403|",
            "2026-12-11T15:50:18.108+00:00",
            {"UNIFIconnectedToDevicePort": "3", "UNIFIlinkSpeed": "GbE"},
        ),
        Expected(
            "proto=ICMP",
            "2026-12-01T06:40:52.764+00:00",
            {
                "action": "block",
                "protocol": "ICMP",
                "src_ip": "192.0.2.102",
                "dst_ip": "192.0.2.101",
                "UNIFIpolicyName": "IoT block gateway",
                "UNIFIsrcClientAlias": "3D Printer 53:02",
                "UNIFIsrcZone": "IOT",
            },
            added=("src_ip", "dst_ip"),
        ),
        Expected(
            "dpt=853",
            "2026-12-01T05:57:31.663+00:00",
            {
                "action": "block",
                "application": "DNS over TLS",
                "src_ip": "192.0.2.103",
                "src_port": "50646",
                "dst_ip": "192.0.2.101",
                "dst_port": "853",
            },
            added=("src_ip", "dst_ip"),
        ),
        Expected(
            "|11.1.61|203|",
            "2026-12-05T23:25:03.368+00:00",
            {
                "action": "block",
                "src_ip": "192.0.2.104",
                "dst_ip": "192.0.2.101",
                "UNIFIfirewallPolicy": "IoT block gateway",
            },
            added=("action", "src_ip", "dst_ip"),
        ),
        Expected(
            "|201|",
            "2026-12-02T11:02:10.757+00:00",
            {
                "action": "block",
                "UNIFIdirection": "outgoing",
                "UNIFIsrcClientMac": "02:00:00:00:00:09",
                "UNIFIipsSignature": "GPL ATTACK_RESPONSE id check returned root",
                "UNIFIdstDomain": "testmyids.com",
            },
        ),
        Expected(
            "|402|",
            "2026-12-08T01:07:50.687+00:00",
            {"event_name": "WiFi Client Roamed", "UNIFIclientAlias": "Washer"},
        ),
        Expected(
            "|405|",
            "2026-12-10T06:56:51.451+00:00",
            {"UNIFIauthMethod": "No password", "UNIFIwifiFrequency": "5 GHz"},
        ),
        Expected(
            "|529|",
            "2026-12-09T14:05:45.847+00:00",
            {
                "UNIFIwifiName": "NeighborWiFi",
                "UNIFIdetectedByApAndSignalStrength": "AP-Garage, 02:00:00:00:00:0d, 28, "
                "AP-Hall, 02:00:00:00:00:0a, 29",
            },
        ),
        Expected(
            "|100|",
            "2026-12-12T10:57:33.190+00:00",
            {"event_name": "Internet Down", "event_severity": "10", "UNIFIwanId": "WAN1"},
        ),
        Expected(
            "|107|",
            "2026-12-12T10:59:02.489+00:00",
            {"event_name": "Internet Restored", "UNIFIreportedDuration": "2m 35s"},
        ),
    ],
}
#: The gateway's own system log.
OTHERS = {"crowdsec-hub": "sshd[454008]", "tapwatch": "earlyoom[1024]"}

#: What UniFi calls the fields that are renamed.
SENT = {
    "src_ip": "src",
    "dst_ip": "dst",
    "src_port": "spt",
    "dst_port": "dpt",
    "protocol": "proto",
    "action": "act",
    "application": "app",
    "count": "cnt",
    "message": "msg",
    "in_interface": "deviceInboundInterface",
    "out_interface": "deviceOutboundInterface",
}
HEADER = ("product", "product_version", "event_id", "event_name", "event_severity")


def cases(table: dict[str, list[Expected]]) -> list[object]:
    return [
        pytest.param(project, expected, id=f"{project}: {expected.line}")
        for project, entries in table.items()
        for expected in entries
    ]


def the_line(project: str, part: str) -> str:
    (line,) = [line for line in lines(project) if part in line]
    return line


def test_every_line_has_an_expectation() -> None:
    projects = {path.stem for path in CORPUS.glob("*.json")}
    assert projects == set(EVENTS)
    for project in projects:
        assert (CORPUS / f"LICENSE.{project}").read_text().startswith("MIT License")
        parts = [e.line for table in (FIREWALL, EVENTS) for e in table.get(project, ())]
        parts += [OTHERS[project]] if project in OTHERS else []
        assert sorted(the_line(project, part) for part in parts) == sorted(lines(project))


@pytest.mark.parametrize(("project", "expected"), cases(FIREWALL))
def test_a_firewall_line(project: str, expected: Expected) -> None:
    message = decode(the_line(project, expected.line))
    assert message.fields == expected.fields
    assert expected.timestamp is not None
    assert message.timestamp == datetime.fromisoformat(expected.timestamp)
    assert (message.fields_partial, message.fields_repeated) == (False, frozenset())


@pytest.mark.parametrize(("project", "expected"), cases(EVENTS))
def test_an_event(project: str, expected: Expected) -> None:
    line = the_line(project, expected.line)
    message = decode(line)
    fields = dict(message.fields)
    assert {name: fields.get(name) for name in expected.fields} == expected.fields
    assert expected.timestamp is not None
    assert message.timestamp == datetime.fromisoformat(expected.timestamp)
    assert (message.fields_partial, message.fields_repeated) == (False, frozenset())

    # The line again, from the fields it was read into.
    head = "|".join(fields.pop(name) for name in HEADER)
    if "action" in fields and "action" not in expected.added:
        fields["action"] = {"block": "blocked"}[fields["action"]]
    for name in expected.added:
        del fields[name]
    pairs = " ".join(f"{SENT.get(name, name)}={value}" for name, value in fields.items())
    assert re.sub(" +", " ", line).endswith(f"0|Ubiquiti|{head}|{pairs}")


@pytest.mark.parametrize(("project", "part"), OTHERS.items())
def test_the_gateway_s_own_log_is_left_alone(project: str, part: str) -> None:
    message = decode(the_line(project, part))
    assert (message.parser, dict(message.fields)) == (None, {})


def test_the_event_rules_on_the_real_events() -> None:
    detector = asnf.EventDetector(parsers.UNIFI.rules)
    events = detector.feed([decode(line) for line in lines("wazuh-unifi")])
    assert [(event.rule, event.key, event.state) for event in events] == [
        ("admin_access", "192.0.2.1/gw-example/192.0.2.204", None),
        ("config_change", "Network", None),
        ("config_change", "Device", None),
        ("config_change", "Content Filtering", None),
        ("config_change", "Network", None),
        ("wifi_client", "02:00:00:00:00:02@192.0.2.1/gw-example", "connected"),
        ("wifi_client", "02:00:00:00:00:02@192.0.2.1/gw-example", "disconnected"),
        ("wired_client", "02:00:00:00:00:04@192.0.2.1/gw-example", "connected"),
        ("ips_alert", "02:00:00:00:00:09", None),
        ("wifi_impersonation", "02:00:00:00:00:0f", None),
        ("internet_status", "192.0.2.1/gw/WAN1", "down"),
        ("internet_status", "192.0.2.1/gw/WAN1", "up"),
    ]
    assert detector.ambiguous == 0
