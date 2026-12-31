"""Lines of two real hosts with Proxmox VE 9.3 (tests/corpus/proxmox): they
boot, start and stop their guests, somebody opens consoles and signs in. The
expectations are written by hand from that."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

import pytest

from aio_syslog_netflow import EventDetector, SyslogMessage, parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "proxmox"
CET = timezone(timedelta(hours=1))
#: The programs' lines about a guest or the host that carry an event.
_SPOKEN = ("<root@pam> starting task UPID:", "<root@pam> end task UPID:", "end task UPID:")


def _messages(host: int) -> list[SyslogMessage]:
    """The lines of a host, the oldest first."""
    lines = json.loads((CORPUS / f"host-{host}.json").read_text(encoding="utf-8"))["lines"]
    received = datetime(2026, 12, 31, 8, tzinfo=UTC).timestamp()
    found = [
        testing.message(
            line, source=f"192.0.2.{host}", parser=parsers.PROXMOX, received_at=received
        )
        for line in lines
    ]
    return sorted(found, key=lambda message: message.timestamp or datetime.min.replace(tzinfo=UTC))


def _fields(host: int, event: str) -> list[dict[str, str]]:
    return [dict(m.fields) for m in _messages(host) if m.fields.get("event") == event]


@pytest.mark.parametrize("host", [1, 2])
def test_every_task_is_read(host: int) -> None:
    spoken = [message for message in _messages(host) if message.msg.startswith(_SPOKEN)]
    assert len(spoken) > 10
    for message in spoken:
        assert message.fields["event"] in {"task_started", "task_ended"}
        assert message.fields["user"] == "root@pam"
        assert message.fields["upid"] in message.msg
        assert not message.fields_partial


def test_a_guest_stopped_with_all_others_ends_without_a_result() -> None:
    ended = [task for task in _fields(1, "task_ended") if "status" not in task]
    assert [(task["task"], task["guest_id"]) for task in ended] == [
        ("vzshutdown", "102"),
        ("qmshutdown", "101"),
    ]


def test_a_backup() -> None:
    assert _fields(2, "backup_finished") == [
        {"event": "backup_finished", "guest_id": "106", "duration": "00:00:07"}
    ]


def test_one_login_and_the_page_that_stays_open() -> None:
    """Somebody sent the login form at 07:13:50; the page then renewed its
    session every 15 minutes, for which the daemon logs a success, too."""
    form = [m for m in _messages(2) if m.fields.get("event") == "web_login_form"]
    assert [m.timestamp for m in form] == [datetime(2026, 12, 31, 7, 13, 50, tzinfo=CET)]
    assert form[0].fields["src_ip"] == "192.0.2.2"
    session = {"event": "web_session", "src_ip": "192.0.2.2", "http_status": "200"}
    assert _fields(2, "web_session").count(session) == 3
    assert {"event": "web_session", "user": "root@pam"} in _fields(2, "web_session")


def test_network_cards_and_ssh() -> None:
    assert sorted(link["interface"] for link in _fields(1, "link_up")) == ["eno1", "eno3", "eno4"]
    assert sorted(link["interface"] for link in _fields(2, "link_up")) == ["eno1", "eno2"]
    methods = [login["method"] for login in _fields(2, "login")]
    assert methods == ["password", "publickey", "publickey", "publickey"]


def test_the_events_confirm_the_rules() -> None:
    fired = set()
    for host in (1, 2):
        events = EventDetector(parsers.PROXMOX.rules).feed(_messages(host))
        assert not any(event.ambiguous for event in events)
        fired |= {event.rule for event in events}
        if host == 2:
            assert [event.key for event in events if event.rule == "guest_deleted"] == [
                "192.0.2.2/node1/111"
            ]
            assert [event.key for event in events if event.rule == "web_login_form"] == [
                "192.0.2.2"
            ]
            assert [event.rule for event in events].count("web_session") == 1
    assert fired == parsers.PROXMOX.rules_checked


def test_a_disk_that_fails() -> None:
    assert _fields(1, "disk_problem") == []
    problems = {
        (line["disk"], line["problem"], line["count"]) for line in _fields(2, "disk_problem")
    }
    assert problems == {
        ("/dev/sdc", "pending_sectors", "560"),
        ("/dev/sdc", "uncorrectable_sectors", "560"),
    }
