"""Lines from real routers, as other projects publish them
(tests/corpus/openwrt, imported by scripts/import_real_lines.py), and
what they must decode to, written by hand from the lines."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from aio_syslog_netflow import parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "openwrt"
RECEIVED = datetime(2026, 12, 31, 14, tzinfo=UTC).timestamp()

_CONNECTED = {
    "interface": "wlan0",
    "event": "AP-STA-CONNECTED",
    "client_mac": "02:00:00:00:00:02",
}
_CLIENT = {"interface": "wlan0", "client_mac": "02:00:00:00:00:02", "module": "IEEE 802.11"}

EXPECTED: dict[str, list[dict[str, str]]] = {
    "ha-syslog-devtracker": [
        {
            "interface": "wlan1",
            "client_mac": "02:00:00:00:00:01",
            "module": "WPA",
            "message": "group key handshake completed (RSN)",
        },
        _CONNECTED,
        _CLIENT | {"message": "disassociated"},
        _CLIENT | {"message": "deauthenticated due to inactivity (timer DEAUTH/REMOVE)"},
        _CONNECTED,
        {
            "event": "DHCPACK",
            "interface": "br-lan",
            "client_ip": "192.0.2.101",
            "client_mac": "02:00:00:00:00:03",
            "client_name": "laptop",
        },
    ],
    "crowdsec-hub": [
        {"event": "logout", "user": "root", "message": "Disconnect received"},
        {
            "event": "login_failed",
            "method": "password",
            "user": "foobar",
            "src_ip": "192.0.2.101",
            "src_port": "49242",
        },
        {"event": "login_failed", "src_ip": "192.0.2.101", "src_port": "49906"},
        {
            "event": "login_aborted",
            "src_ip": "192.0.2.102",
            "src_port": "35928",
            "message": "Bad buf_getptr",
        },
    ],
}


def test_every_project_has_expectations_and_a_licence() -> None:
    assert {path.stem for path in CORPUS.glob("*.json")} == set(EXPECTED)
    for project in EXPECTED:
        assert "MIT License" in (CORPUS / f"LICENSE.{project}").read_text()


@pytest.mark.parametrize("project", sorted(EXPECTED))
def test_the_lines(project: str) -> None:
    lines = json.loads((CORPUS / f"{project}.json").read_text(encoding="utf-8"))["lines"]
    messages = [
        testing.message(
            line if line.startswith("<") else f"dropbear[1]: {line}",  # published without
            parser=parsers.OPENWRT,
            received_at=RECEIVED,
            timezone=UTC,
        )
        for line in lines
    ]
    assert [dict(message.fields) for message in messages] == EXPECTED[project]
    assert not any(message.fields_partial for message in messages)
