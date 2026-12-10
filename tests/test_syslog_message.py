from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow import Envelope, SyslogMessage
from aio_syslog_netflow.syslog.message import RAW_LIMIT, Problem, decode_syslog

RECEIVED = datetime(2026, 12, 10, 7, 30, tzinfo=UTC).timestamp()
BERLIN = ZoneInfo("Europe/Berlin")


def decode(data: bytes, *, keep_raw: bool = False) -> tuple[SyslogMessage, list[Problem]]:
    return decode_syslog(
        data,
        source="192.0.2.1",
        transport="udp",
        received_at=RECEIVED,
        zone=BERLIN,
        keep_raw=keep_raw,
    )


def test_rfc5424() -> None:
    message, problems = decode(b'<165>1 2026-12-10T07:29:00Z fw.example app - ID1 [a@1 k="v"] hi')
    assert problems == []
    assert message.envelope is Envelope.RFC5424
    assert (message.facility, message.severity) == (20, 5)
    assert message.hostname == "fw.example"
    assert message.msgid == "ID1"
    assert message.structured_data == {"a@1": {"k": "v"}}
    assert message.msg == "hi"
    assert (message.source, message.transport, message.received_at) == (
        "192.0.2.1",
        "udp",
        RECEIVED,
    )
    assert message.raw is None
    assert message.fields == {}
    assert message.parser is None


def test_rfc3164() -> None:
    message, problems = decode(b"<38>Dec 10 08:29:00 fw.example sshd[7]: Accepted")
    assert problems == []
    assert message.envelope is Envelope.RFC3164
    assert (message.facility, message.severity) == (4, 6)
    assert message.timestamp == datetime(2026, 12, 10, 8, 29, tzinfo=BERLIN)
    assert (message.hostname, message.app_name, message.procid) == ("fw.example", "sshd", "7")
    assert message.msgid is None
    assert message.structured_data == {}
    assert message.msg == "Accepted"


def test_headerless_key_value_line_stays_whole() -> None:
    line = b'<30>device="SFW" date=2026-12-10 time=08:29:00 log_type="Firewall" src_ip=192.0.2.9'
    message, problems = decode(line)
    assert problems == []
    assert message.envelope is Envelope.NONE
    assert message.timestamp is None
    assert message.msg == line.decode()[4:]


def test_invalid_rfc5424_is_kept_as_text_and_reported() -> None:
    message, problems = decode(b"<14>1 not-a-timestamp host app - - - text")
    assert problems == [Problem.RFC5424_INVALID]
    assert message.envelope is Envelope.NONE
    assert message.msg == "1 not-a-timestamp host app - - - text"
    assert message.severity == 6


def test_missing_pri_is_reported_and_message_kept() -> None:
    message, problems = decode(b"Dec 10 08:29:00 host x: y")
    assert problems == [Problem.NO_PRI]
    assert (message.facility, message.severity) == (None, None)
    assert message.envelope is Envelope.RFC3164


def test_without_pri_a_leading_version_is_not_rfc5424() -> None:
    message, problems = decode(b"1 - - - - - - hi")
    assert problems == [Problem.NO_PRI]
    assert message.envelope is Envelope.NONE


def test_invalid_utf8_is_replaced_and_bom_removed() -> None:
    message, _ = decode(b"<14>\xef\xbb\xbfcaf\xe9")
    assert message.msg == "caf�"


def test_raw_is_kept_on_request_and_truncated() -> None:
    message, _ = decode(b"<14>" + b"x" * (RAW_LIMIT + 10), keep_raw=True)
    assert message.raw == "x" * RAW_LIMIT


def test_message_is_frozen() -> None:
    message, _ = decode(b"<14>hi")
    with pytest.raises(dataclasses.FrozenInstanceError):
        message.msg = "changed"  # type: ignore[misc]


@given(st.binary(max_size=600))
def test_any_bytes_decode_without_raising(data: bytes) -> None:
    message, problems = decode(data)
    assert isinstance(message.msg, str)
    assert len(problems) <= 2
