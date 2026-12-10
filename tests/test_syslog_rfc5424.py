from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow.errors import ParseError
from aio_syslog_netflow.syslog.rfc5424 import MAX_SD_ELEMENTS, MAX_SD_PARAMS, parse_rfc5424


def test_full_message_from_rfc_example() -> None:
    text = (
        "1 2003-10-11T22:14:15.003Z mymachine.example.com evntslog - ID47 "
        '[exampleSDID@32473 iut="3" eventSource="Application" eventID="1011"] '
        "﻿An application event log entry..."
    )
    env = parse_rfc5424(text)
    assert env.timestamp == datetime(2003, 10, 11, 22, 14, 15, 3000, tzinfo=UTC)
    assert env.hostname == "mymachine.example.com"
    assert env.app_name == "evntslog"
    assert env.procid is None
    assert env.msgid == "ID47"
    assert env.structured_data == {
        "exampleSDID@32473": {"iut": "3", "eventSource": "Application", "eventID": "1011"}
    }
    assert env.msg == "An application event log entry..."


def test_all_nil_and_no_message() -> None:
    env = parse_rfc5424("1 - - - - - -")
    assert (env.timestamp, env.hostname, env.app_name, env.procid, env.msgid) == (None,) * 5
    assert env.structured_data == {}
    assert env.msg == ""


def test_offset_timestamp_and_several_elements() -> None:
    env = parse_rfc5424(
        '1 2026-12-10T08:00:00+01:00 fw.example app 42 - [a@1 x="1"][b@1] hello world'
    )
    assert env.timestamp == datetime(2026, 12, 10, 8, tzinfo=timezone(timedelta(hours=1)))
    assert env.structured_data == {"a@1": {"x": "1"}, "b@1": {}}
    assert env.procid == "42"
    assert env.msg == "hello world"


def test_escapes_in_param_values() -> None:
    env = parse_rfc5424(r'1 - - - - - [a@1 q="say \"hi\"" b="x\\y" c="[\]" d="\n"]')
    assert env.structured_data["a@1"] == {"q": 'say "hi"', "b": "x\\y", "c": "[]", "d": "\\n"}


def test_result_is_read_only() -> None:
    env = parse_rfc5424('1 - - - - - [a@1 x="1"]')
    with pytest.raises(TypeError):
        env.structured_data["b"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        env.structured_data["a@1"]["y"] = "2"  # type: ignore[index]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("2 - - - - - -", "version"),
        ("1 - - - - -", "MSGID"),
        ("1 2026-12-10 - - - - -", "RFC 3339"),
        ("1 2026-13-10T00:00:00Z - - - - -", "valid date"),
        ("1 -  - - - -", "empty"),
        ("1 - hé - - - -", "printable"),
        ("1 - - - - - x", "neither"),
        ("1 - - - - - -x", "expected ' '"),
        ("1 - - - - - [a@1", "expected ']'"),
        ('1 - - - - - [a@1 x="1]', "unterminated"),
        ("1 - - - - - [a@1 x=1]", "expected '\"'"),
        ("1 - - - - - [ ]", "SD-ID"),
        ('1 - - - - - [a@1 ="1"]', "PARAM-NAME"),
        ("1 - - - - - [a@1][a@1]", "twice"),
        ("1 - - - - - [" + "a" * 40 + "]", "too long"),
        ("1 - - - - " + "m" * 40 + " -", "MSGID"),
    ],
)
def test_grammar_violations(text: str, reason: str) -> None:
    with pytest.raises(ParseError, match=reason):
        parse_rfc5424(text)


def test_element_and_parameter_limits() -> None:
    many_elements = "".join(f"[e{i}@1]" for i in range(MAX_SD_ELEMENTS + 1))
    with pytest.raises(ParseError, match="elements"):
        parse_rfc5424(f"1 - - - - - {many_elements}")
    many_params = " ".join(f'p{i}="v"' for i in range(MAX_SD_PARAMS + 1))
    with pytest.raises(ParseError, match="parameters"):
        parse_rfc5424(f"1 - - - - - [a@1 {many_params}]")


@given(st.text(max_size=300))
def test_any_text_parses_or_raises_parse_error(tail: str) -> None:
    try:
        parse_rfc5424("1 " + tail)
    except ParseError:
        pass
