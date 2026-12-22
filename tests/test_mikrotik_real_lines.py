"""Real RouterOS lines, as other projects publish them
(tests/corpus/mikrotik, imported by scripts/import_real_lines.py), and
what they must decode to, written by hand from the lines."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "mikrotik"
RECEIVED = datetime(2026, 12, 21, tzinfo=UTC).timestamp()


def packet(  # noqa: PLR0913 -- one parameter per part of the line
    prefix: str,
    chain: str,
    interfaces: tuple[str, str],
    mac: str,
    protocol: str,
    source: tuple[str, str],
    destination: tuple[str, str],
    length: str,
) -> dict[str, str]:
    """Every field of a firewall line; a part it does not have is empty."""
    name, _, flags = protocol.partition(" ")
    fields = {
        "topics": "firewall,info",
        "rule_description": prefix,
        "chain": chain,
        "in_interface": interfaces[0],
        "out_interface": interfaces[1],
        "connection_state": "new",
        "src_mac": mac and f"02:00:00:00:00:{mac}",
        "protocol": name,
        "tcp_flags": flags,
        "src_ip": source[0],
        "src_port": source[1],
        "dst_ip": destination[0],
        "dst_port": destination[1],
        "length": length,
    }
    return {key: value for key, value in fields.items() if value}


def login(event: str, topics: str, service: str, address: str) -> dict[str, str]:
    return {
        "topics": topics,
        "event": event,
        "user": "admin",
        "service": service,
        "src_ip": address,
    }


_FAILED = "system,error,critical"
_ACCOUNT = "system,info,account"
_WAN = ("ether1-WAN", "")
_V6 = "2001:db8:1234::"

EXPECTED: dict[str, list[dict[str, str]]] = {
    "crowdsec-hub": [
        packet(
            "drop-in",
            "input",
            _WAN,
            "01",
            "UDP",
            ("192.0.2.102", "44355"),
            ("192.0.2.103", "53"),
            "65",
        ),
        packet(
            "drop-tcp",
            "input",
            _WAN,
            "01",
            "TCP S",
            ("192.0.2.104", "59388"),
            ("192.0.2.103", "23"),
            "40",
        ),
        login("login_failed", _FAILED, "winbox", "192.0.2.105"),
        packet(
            "",
            "input",
            ("WAN", ""),
            "02",
            "TCP S",
            (_V6 + "1", "40384"),
            (_V6 + "2", "20461"),
            "24",
        ),
        packet(
            "",
            "forward",
            ("WAN", "LAN"),
            "02",
            "UDP",
            (_V6 + "1", "17850"),
            (_V6 + "2", "51413"),
            "112",
        ),
        packet(
            "",
            "input",
            ("WAN", ""),
            "",
            "TCP S",
            ("192.0.2.1", "56282"),
            ("192.0.2.2", "36228"),
            "52",
        ),
        packet(
            "",
            "input",
            ("WAN", ""),
            "02",
            "UDP",
            ("192.0.2.1", "42105"),
            ("192.0.2.2", "42105"),
            "48",
        ),
    ],
    "wazuh-mikrotik-decoder": [
        packet(
            "global_drop_forw",
            "forward",
            ("vlan40-clients", "vlan10-servers"),
            "01",
            "TCP",
            ("192.0.2.101", "49152"),
            ("192.0.2.102", "445"),
            "52",
        ),
        packet(
            "drop-iot-wan",
            "forward",
            ("vlan55-iot", "ether1-wan"),
            "02",
            "TCP",
            ("192.0.2.103", "40112"),
            ("192.0.2.80", "443"),
            "60",
        ),
        packet(
            "vlan40-winbox",
            "input",
            ("vlan40-clients", ""),
            "03",
            "TCP",
            ("192.0.2.101", "51234"),
            ("192.0.2.104", "8291"),
            "64",
        ),
        packet(
            "",
            "input",
            ("vlan40-clients", ""),
            "04",
            "UDP",
            ("192.0.2.105", "58349"),
            ("192.0.2.104", "53"),
            "60",
        ),
        packet(
            "drop-wan",
            "forward",
            ("ether1-wan", "vlan10-servers"),
            "",
            "TCP S",
            ("192.0.2.44", "61200"),
            ("192.0.2.106", "22"),
            "60",
        ),
        {
            "topics": "dhcp,warning",
            "event": "dhcp_offer_failed",
            "dhcp_server": "dhcp-vlan20",
            "client_ip": "192.0.2.107",
            "client_mac": "02:00:00:00:00:05",
        },
        *(
            login("login_failed", _FAILED, service, "192.0.2.77")
            for service in ("ssh", "winbox", "web", "ssh", "ssh")
        ),
        login("login", _ACCOUNT, "winbox", "192.0.2.101"),
        login("logout", _ACCOUNT, "winbox", "192.0.2.101"),
        login("config_change", "system,info", "tcp-msg(winbox)", "192.0.2.101")
        | {
            "object": "filter rule",
            "change": "added",
            "changed_by": "tcp-msg(winbox):admin@192.0.2.101/terminal",
            "command": "*48CC = /ip firewall filter add action=accept chain=forward",
        },
        login("config_change", "system,info", "ssh-cmd", "192.0.2.101")
        | {
            "object": "scheduled script settings",
            "change": "changed",
            "changed_by": "ssh-cmd:admin@192.0.2.101/action:228",
            "command": "/system scheduler set backup disabled=yes",
        },
        {
            "topics": "system,info",
            "event": "config_change",
            "object": "static dns entry",
            "change": "added",
            "changed_by": "dhcp-lease/script:dhcp-lease-script",
            "command": "*F524B = /ip dns static add address=192.0.2.108 name=sensor.lan ttl=5m",
        },
        {"topics": "system,warning", "event": "syn_flood", "dst_port": "22"},
        {"topics": "script,info", "message": "backup: saved backup-2026-06-14, 82 MiB free"},
        {"topics": "script,warning", "message": "backup: less than 8 MiB free"},
        {
            "topics": "script,error",
            "message": "executing script backup from scheduler failed, please check it manually",
        },
    ],
}


def decode(project: str) -> list[asnf.SyslogMessage]:
    lines = json.loads((CORPUS / f"{project}.json").read_text(encoding="utf-8"))["lines"]
    return [
        testing.message(line, parser=parsers.MIKROTIK, received_at=RECEIVED, timezone=UTC)
        for line in lines
    ]


def test_every_project_has_expectations_and_a_licence() -> None:
    assert {path.stem for path in CORPUS.glob("*.json")} == set(EXPECTED)
    for project in EXPECTED:
        assert "MIT License" in (CORPUS / f"LICENSE.{project}").read_text()


@pytest.mark.parametrize("project", sorted(EXPECTED))
def test_the_lines(project: str) -> None:
    messages = decode(project)
    assert [dict(message.fields) for message in messages] == EXPECTED[project]
    assert not any(message.fields_partial for message in messages)


def test_the_event_rules() -> None:
    detector = asnf.EventDetector(parsers.MIKROTIK.rules)
    events = detector.feed(decode("wazuh-mikrotik-decoder"))
    assert [(event.rule, event.key) for event in events] == [
        ("login_failed", "192.0.2.77"),
        ("login", "192.0.2.1/mikrotik-router/192.0.2.101"),
        ("config_change", "192.0.2.1/mikrotik-router/admin"),
        ("syn_flood", "192.0.2.1/mikrotik-router"),
    ]
