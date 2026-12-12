from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta, timezone

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.rfc5424 import MAX_SD_ELEMENTS, MAX_SD_PARAMS, parse_rfc5424
from aio_syslog_netflow.errors import ParseError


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
        "exampleSDID@32473": {"iut": ("3",), "eventSource": ("Application",), "eventID": ("1011",)}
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
    assert env.structured_data == {"a@1": {"x": ("1",)}, "b@1": {}}
    assert env.procid == "42"
    assert env.msg == "hello world"


def test_escapes_in_param_values() -> None:
    env = parse_rfc5424(r'1 - - - - - [a@1 q="say \"hi\"" b="x\\y" c="[\]" d="\n"]')
    assert env.structured_data["a@1"] == {
        "q": ('say "hi"',),
        "b": ("x\\y",),
        "c": ("[]",),
        "d": ("\\n",),
    }


def test_result_is_read_only() -> None:
    env = parse_rfc5424('1 - - - - - [a@1 x="1"]')
    with pytest.raises(TypeError):
        env.structured_data["b"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        env.structured_data["a@1"]["y"] = ("2",)  # type: ignore[index]


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("2 - - - - - -", "version"),
        ("1 - - - - -", "MSGID"),
        ("1 2026-12-10 - - - - -", "RFC 3339"),
        ("1 2026-12-10T00:00:00.1234567890Z - - - - -", "RFC 3339"),
        ("1 2026-13-10T00:00:00Z - - - - -", "valid date"),
        ("1 -  - - - -", "empty"),
        ("1 - hé - - - -", "printable"),
        ("1 - - - - - x", "neither"),
        ("1 - - - - - -x", "expected ' '"),
        ("1 - - - - - [a@1", "expected ']'"),
        ('1 - - - - - [a@1 x="1]', "unterminated"),
        ('1 - - - - - [a@1 x="a\\"b]', "unterminated"),
        ('1 - - - - - [a@1 x="1"y]', "expected ']'"),
        ("1 - - - - - [a@1 x", "expected '='"),
        ("1 - - - - - [a@1 x=1]", "expected '\"'"),
        ("1 - - - - - [ ]", "SD-ID"),
        ('1 - - - - - [a@1 ="1"]', "PARAM-NAME"),
        ("1 - - - - - [a@1][a@1]", "twice"),
        ("1 - - - - - [" + "a" * 256 + "]", "too long"),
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


# --- Boundaries and error reasons (found by mutation testing) ---------------


def _header(**fields: str) -> str:
    values = {"timestamp": "-", "hostname": "-", "app": "-", "procid": "-", "msgid": "-"}
    values.update(fields)
    return "1 " + " ".join(values.values())


def test_fields_at_their_length_limit_are_accepted() -> None:
    parsed = parse_rfc5424(_header(hostname="h" * 255, app="a" * 48, msgid="m" * 32) + " -")
    assert (parsed.hostname, parsed.app_name, parsed.msgid) == ("h" * 255, "a" * 48, "m" * 32)


@pytest.mark.parametrize(
    ("field", "value", "reason"),
    [
        ("hostname", "h" * 256, "HOSTNAME"),
        ("app", "a" * 49, "APP-NAME"),
        ("procid", "p" * 129, "PROCID"),
        ("msgid", "m" * 33, "MSGID"),
    ],
)
def test_fields_over_their_limit_name_the_field(field: str, value: str, reason: str) -> None:
    with pytest.raises(ParseError, match=f"^{reason} is missing or longer than"):
        parse_rfc5424(_header(**{field: value}) + " -")


def test_missing_timestamp_names_the_field() -> None:
    with pytest.raises(ParseError, match="^TIMESTAMP is missing"):
        parse_rfc5424("1 -")


def test_error_reasons_say_what_is_wrong() -> None:
    cases = {
        "2 - - - - - -": "^not RFC 5424: version 1 expected$",
        "1 2026-12-10 - - - - -": "^timestamp is not RFC 3339$",
        "1 2026-02-30T00:00:00Z - - - - -": "^timestamp is not a valid date and time$",
        '1 - - - - - [id a="x': "^unterminated parameter value$",
        "1 - - - - - [=x]": "^invalid SD-ID$",
        '1 - - - - - [id ="x"]': "^invalid PARAM-NAME$",
        "1 - - - - - x": "^structured data is neither '-' nor '\\['$",
        "1 - - - - - [" + "n" * 256 + "]": "^structured data name too long$",
    }
    for text, reason in cases.items():
        with pytest.raises(ParseError, match=reason):
            parse_rfc5424(text)


def test_sd_name_of_32_characters_is_accepted() -> None:
    name = "n" * 32
    parsed = parse_rfc5424(f'1 - - - - - [{name} {name}="v"]')
    assert dict(parsed.structured_data[name]) == {name: ("v",)}


def test_param_name_with_a_space_is_rejected() -> None:
    with pytest.raises(ParseError, match="PARAM-NAME"):
        parse_rfc5424('1 - - - - - [id a b="x"]')


def test_backslash_before_other_characters_is_kept() -> None:
    parsed = parse_rfc5424(r'1 - - - - - [id a="\X\n"]')
    assert parsed.structured_data["id"]["a"] == (r"\X\n",)


def test_backslash_at_the_end_is_an_unterminated_value() -> None:
    with pytest.raises(ParseError, match="unterminated"):
        parse_rfc5424('1 - - - - - [id a="x\\')


def test_exactly_max_params_are_accepted_across_elements() -> None:
    half = MAX_SD_PARAMS // 2
    first = "".join(f' p{i}="v"' for i in range(half))
    second = "".join(f' p{i}="v"' for i in range(MAX_SD_PARAMS - half))
    parsed = parse_rfc5424(f"1 - - - - - [a{first}][b{second}]")
    assert sum(len(p) for p in parsed.structured_data.values()) == MAX_SD_PARAMS
    with pytest.raises(ParseError, match="parameters"):
        parse_rfc5424(f'1 - - - - - [a{first}][b{second} extra="v"]')


@pytest.mark.parametrize("stamp", ["0001-01-01T00:00:00+23:59", "9999-12-31T23:59:59-23:59"])
def test_timestamp_that_cannot_be_converted_to_utc_is_rejected(stamp: str) -> None:
    with pytest.raises(ParseError, match="not a valid date and time"):
        parse_rfc5424(f"1 {stamp} - - - - -")


def test_repeated_param_keeps_every_value_in_order() -> None:
    """RFC 5424 section 6.3.3 allows a PARAM-NAME more than once, e.g. several ip= in origin."""
    env = parse_rfc5424('1 - - - - - [origin ip="192.0.2.1" software="x" ip="2001:db8::1"]')
    assert env.structured_data == {
        "origin": {"ip": ("192.0.2.1", "2001:db8::1"), "software": ("x",)}
    }


def test_many_escaped_quotes_are_read_in_linear_time() -> None:
    # Each escape re-searches for the next quote only after passing it.
    value = '\\"' * 4000
    parsed = parse_rfc5424(f'1 - - - - - [id a="{value}"]')
    assert parsed.structured_data["id"]["a"] == ('"' * 4000,)


@pytest.mark.parametrize(
    ("structured", "error"),
    [
        # The grammar sees the repeated SD-ID before the missing ']'.
        ("[a][a", "SD-ID 'a' appears twice"),
        # ... and counts a parameter at its '=', before the missing '"'.
        (
            "[x " + " ".join(f'p{i}="v"' for i in range(MAX_SD_PARAMS)) + " a=x]",
            f"more than {MAX_SD_PARAMS} structured data parameters",
        ),
    ],
)
def test_the_first_error_the_grammar_meets_is_reported(structured: str, error: str) -> None:
    with pytest.raises(ParseError, match=re.escape(error)):
        parse_rfc5424("1 - host app - - " + structured)


@pytest.mark.parametrize(
    ("stamp", "microsecond"),
    [("00.1", 100000), ("00.123456", 123456), ("00.1234567", 123456), ("00.123456789", 123456)],
)
def test_fractions_of_up_to_nine_digits_are_cut_to_microseconds(
    stamp: str, microsecond: int
) -> None:
    env = parse_rfc5424(f"1 2026-12-10T08:00:{stamp}+01:00 - - - - -")
    assert env.timestamp is not None
    assert env.timestamp.microsecond == microsecond
    assert env.timestamp.utcoffset() == timedelta(hours=1)


def test_names_up_to_255_characters_are_read_and_marked() -> None:
    # Remote Logger's default OpenTelemetry names run past the RFC's 32;
    # syslog-ng reads names up to 255 for the same reason.
    long_id = "i" * 255
    long_param = "event.data.new_state.attributes.friendly_name"
    env = parse_rfc5424(f'1 - - - - - [{long_id} {long_param}="Kitchen"] hi')
    assert env.structured_data == {long_id: {long_param: ("Kitchen",)}}
    assert env.long_names is True
    assert env.msg == "hi"


@pytest.mark.parametrize(
    "structured",
    [
        '[a b="1"]',
        "[" + "a" * 32 + "]",
        "[a " + "p" * 32 + '="1"]',
    ],
)
def test_names_within_the_rfc_limit_are_not_marked(structured: str) -> None:
    assert parse_rfc5424(f"1 - - - - - {structured}").long_names is False


@pytest.mark.parametrize(
    "structured",
    [
        "[" + "a" * 33 + "]",
        "[a " + "p" * 33 + '="1"]',
    ],
)
def test_one_name_over_the_rfc_limit_marks_the_message(structured: str) -> None:
    assert parse_rfc5424(f"1 - - - - - {structured}").long_names is True


def test_param_name_over_255_characters_is_rejected() -> None:
    with pytest.raises(ParseError, match="too long"):
        parse_rfc5424("1 - - - - - [a " + "p" * 256 + '="1"]')
