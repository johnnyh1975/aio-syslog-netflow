from __future__ import annotations

from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow.syslog.rfc3164 import Envelope3164, parse_rfc3164

BERLIN = ZoneInfo("Europe/Berlin")
NOW = datetime(2026, 12, 10, 7, 30, tzinfo=UTC)  # 08:30 in Berlin


def parse(text: str, received: datetime = NOW) -> Envelope3164 | None:
    return parse_rfc3164(text, received=received, zone=BERLIN)


def test_classic_line() -> None:
    env = parse("Dec 10 08:29:59 fw.example sshd[4711]: Accepted publickey")
    assert env is not None
    assert env.timestamp == datetime(2026, 12, 10, 8, 29, 59, tzinfo=BERLIN)
    assert (env.hostname, env.app_name, env.procid) == ("fw.example", "sshd", "4711")
    assert env.msg == "Accepted publickey"


def test_single_digit_day_is_space_padded() -> None:
    env = parse("Dec  1 00:00:00 host kernel: x")
    assert env is not None
    assert env.timestamp.day == 1
    assert (env.hostname, env.app_name, env.procid, env.msg) == ("host", "kernel", None, "x")


def test_missing_host_name_reads_the_tag_as_tag() -> None:
    env = parse("Dec 10 08:00:00 sshd[1]: hello")
    assert env is not None
    assert (env.hostname, env.app_name, env.procid, env.msg) == (None, "sshd", "1", "hello")
    env = parse("Dec 10 08:00:00 cron: tick")
    assert env is not None
    assert (env.hostname, env.app_name, env.msg) == (None, "cron", "tick")


def test_no_tag_leaves_the_message_whole() -> None:
    env = parse("Dec 10 08:00:00 host just some text")
    assert env is not None
    assert (env.hostname, env.app_name, env.msg) == ("host", None, "just some text")


def test_header_only() -> None:
    env = parse("Dec 10 08:00:00 host ")
    assert env is not None
    assert (env.hostname, env.msg) == ("host", "")


def test_year_is_the_closest_one_across_new_year() -> None:
    received_new_year = datetime(2027, 1, 1, 0, 0, 30, tzinfo=BERLIN)
    env = parse("Dec 31 23:59:58 host x", received_new_year)
    assert env is not None
    assert env.timestamp.year == 2026
    received_old_year = datetime(2026, 12, 31, 23, 59, 59, tzinfo=BERLIN)
    env = parse("Jan  1 00:00:05 host x", received_old_year)
    assert env is not None
    assert env.timestamp.year == 2027


def test_leap_day_picks_a_year_that_has_one() -> None:
    env = parse("Feb 29 12:00:00 host x", datetime(2028, 3, 1, tzinfo=UTC))
    assert env is not None
    assert env.timestamp.year == 2028


def test_zone_is_applied() -> None:
    env = parse_rfc3164("Jul 10 12:00:00 host x", received=NOW, zone=UTC)
    assert env is not None
    assert env.timestamp.utcoffset() is not None
    assert env.timestamp.tzinfo is UTC


@pytest.mark.parametrize(
    "text",
    [
        'device="SFW" date=2026-12-10 time=08:00:00 log_type="Firewall"',
        "Dez 10 08:00:00 host x",
        "Dec 10 8:00:00 host x",
        "Dec 10 08:00:00",
        "Dec 32 08:00:00 host x",
        "Dec  0 08:00:00 host x",
        "Dec 10 25:00:00 host x",
        "Feb 30 08:00:00 host x",
        "",
    ],
)
def test_no_wellformed_header_gives_none(text: str) -> None:
    assert parse(text) is None


@given(st.text(max_size=200))
def test_any_text_is_handled(text: str) -> None:
    parse("Dec 10 08:00:00 " + text)


def test_tag_with_pid_but_without_colon_is_not_a_host_name() -> None:
    """A host name never carries "[": "app[12] text" is a malformed tag, kept as text."""
    parsed = parse_rfc3164(
        "Dec 10 07:58:01 app[12] text", received=datetime(2026, 12, 10, tzinfo=UTC), zone=UTC
    )
    assert parsed is not None
    assert (parsed.hostname, parsed.app_name, parsed.msg) == (None, None, "app[12] text")
