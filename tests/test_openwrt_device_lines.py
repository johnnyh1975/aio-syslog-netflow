"""Lines of a real access point (tests/corpus/openwrt-device): a phone
leaves the Wi-Fi and joins again, three times, then somebody signs in to
the web interface and by SSH, once with a wrong password. The expectations
are written by hand from that."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from aio_syslog_netflow import EventDetector, SyslogMessage, parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "openwrt-device" / "access-point.json"
SENDER = "192.0.2.4"
ADMIN = "192.0.2.50"
PHONE = "02:00:00:00:00:01"
#: How many lines of dropbear end the file.
SSH_LINES = 5

_EVENT = {"interface": "phy2-ap0", "client_mac": PHONE}
_WIFI = _EVENT | {"module": "IEEE 802.11"}

#: Two seconds of hostapd: the phone goes and is back.
_REJOIN: list[dict[str, str]] = [
    _EVENT | {"event": "AP-STA-DISCONNECTED"},
    _WIFI | {"message": "disassociated"},
    _WIFI | {"message": "deauthenticated due to inactivity (timer DEAUTH/REMOVE)"},
    _WIFI | {"message": "authenticated"},
    _WIFI | {"message": "associated (aid 2)"},
    _EVENT | {"event": "AP-STA-CONNECTED", "auth_alg": "open"},
    _EVENT | {"module": "WPA", "message": "pairwise key handshake completed (RSN)"},
    _EVENT | {"event": "EAPOL-4WAY-HS-COMPLETED"},
]


def _messages() -> list[SyslogMessage]:
    lines = json.loads(CORPUS.read_text(encoding="utf-8"))["lines"]
    received = datetime(2026, 12, 22, 12, 49, tzinfo=UTC).timestamp()
    return [
        testing.message(
            line, source=SENDER, parser=parsers.OPENWRT, received_at=received, timezone=UTC
        )
        for line in lines
    ]


def test_every_line_of_hostapd_is_read() -> None:
    cron, *wifi, luci = _messages()[:-SSH_LINES]
    assert [dict(message.fields) for message in wifi] == _REJOIN * 3
    assert {message.app_name for message in wifi} == {"hostapd"}
    assert {message.hostname for message in wifi} == {"ap-1"}
    assert not any(message.fields_partial for message in wifi)
    # A program the parser does not read: an ordinary message.
    assert cron.app_name == "crond"
    assert not cron.fields
    assert luci.app_name == "dispatcher.uc"
    assert luci.fields == {
        "event": "web_login",
        "path": "/",
        "user": "root",
        "src_ip": ADMIN,
    }


def test_every_line_of_dropbear_is_read() -> None:
    ssh = _messages()[-SSH_LINES:]
    root = {"user": "root", "src_ip": ADMIN}
    ended = {"event": "logout", "message": "Disconnect received"}
    assert [dict(message.fields) for message in ssh] == [
        root | {"event": "login_failed", "method": "password", "src_port": "64550"},
        root | ended | {"src_port": "64550"},
        {"event": "connection", "src_ip": ADMIN, "src_port": "64601"},
        root | {"event": "login", "method": "password", "src_port": "64601"},
        root | ended | {"src_port": "64601"},
    ]
    assert {message.app_name for message in ssh} == {"dropbear"}
    assert not any(message.fields_partial for message in ssh)


def test_each_leaving_and_joining_is_an_event_and_so_is_each_login() -> None:
    *wifi, web, refused, ssh = EventDetector(parsers.OPENWRT.rules).feed(_messages())
    assert {(event.rule, event.key) for event in wifi} == {
        ("wifi_client", f"{PHONE}@{SENDER}/ap-1/phy2-ap0")
    }
    assert [event.state for event in wifi] == ["disconnected", "connected"] * 3
    assert (web.rule, web.key) == ("web_login", f"{SENDER}/ap-1/{ADMIN}")
    assert (refused.rule, refused.key) == ("ssh_login_failed", ADMIN)
    assert (ssh.rule, ssh.key) == ("ssh_login", f"{SENDER}/ap-1/{ADMIN}")
