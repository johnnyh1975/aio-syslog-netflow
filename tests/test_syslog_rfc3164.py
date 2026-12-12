from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.rfc3164 import Envelope3164, parse_rfc3164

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


# --- Found by the independent review -----------------------------------------

_DEC = datetime(2026, 12, 10, 12, tzinfo=UTC)


@pytest.mark.parametrize("day", [" 1", "01", "1"])
def test_day_forms_seen_in_the_wild(day: str) -> None:
    parsed = parse_rfc3164(f"Dec {day} 07:58:01 host01 app: x", received=_DEC, zone=UTC)
    assert parsed is not None
    assert parsed.timestamp == datetime(2026, 12, 1, 7, 58, 1, tzinfo=UTC)
    assert parsed.hostname == "host01"


@pytest.mark.parametrize("day", ["00", " 0", "0", "32"])
def test_impossible_days_have_no_header(day: str) -> None:
    assert parse_rfc3164(f"Dec {day} 07:58:01 host01 app: x", received=_DEC, zone=UTC) is None


def test_timestamp_more_than_a_year_away_is_not_believed() -> None:
    """29 February received in December 2025: the nearest one, 2024, is 21 months off."""
    received = datetime(2025, 12, 10, tzinfo=UTC)
    assert parse_rfc3164("Feb 29 07:58:01 host01 app: x", received=received, zone=UTC) is None
    in_reach = datetime(2028, 3, 10, tzinfo=UTC)
    parsed = parse_rfc3164("Feb 29 07:58:01 host01 app: x", received=in_reach, zone=UTC)
    assert parsed is not None
    assert parsed.timestamp.year == 2028
    # 81 days ahead is not believed either, and 2024 is too far back.
    ahead = datetime(2027, 12, 10, tzinfo=UTC)
    assert parse_rfc3164("Feb 29 07:58:01 host01 app: x", received=ahead, zone=UTC) is None


@pytest.mark.parametrize(
    ("received", "line", "year"),
    [
        # New Year's Eve both ways.
        (datetime(2027, 1, 1, 0, 0, 5, tzinfo=UTC), "Dec 31 23:59:58", 2026),
        (datetime(2026, 12, 31, 23, 59, 58, tzinfo=UTC), "Jan  1 00:00:05", 2027),
        # A clock up to 31 days ahead stays in this year.
        (datetime(2026, 3, 1, tzinfo=UTC), "Mar 31 12:00:00", 2026),
        (datetime(2026, 3, 1, tzinfo=UTC), "Apr  1 00:00:01", 2025),
        # A backlog of eleven months keeps its year.
        (datetime(2026, 12, 10, tzinfo=UTC), "Feb  5 17:32:18", 2026),
        (datetime(2026, 1, 10, tzinfo=UTC), "Feb 11 00:00:00", 2025),
        (datetime(2026, 1, 10, tzinfo=UTC), "Feb  9 00:00:00", 2026),
    ],
)
def test_the_year_is_the_latest_at_most_31_days_ahead(
    received: datetime, line: str, year: int
) -> None:
    parsed = parse_rfc3164(f"{line} host01 app: x", received=received, zone=UTC)
    assert parsed is not None
    assert parsed.timestamp.year == year


@pytest.mark.parametrize(
    ("received", "zone"),
    [
        (datetime(1, 1, 1, tzinfo=UTC), ZoneInfo("America/New_York")),
        (datetime(9999, 12, 31, 23, 59, 59, tzinfo=UTC), ZoneInfo("Pacific/Kiritimati")),
        (datetime(1, 1, 1, tzinfo=UTC), UTC),
        (datetime(9999, 12, 31, tzinfo=UTC), UTC),
    ],
)
def test_ends_of_the_datetime_range_do_not_raise(received: datetime, zone: ZoneInfo) -> None:
    for text in ("Jan  1 00:00:00 h a: x", "Dec 31 23:59:59 h a: x"):
        parsed = parse_rfc3164(text, received=received, zone=zone)
        assert parsed is None or parsed.hostname == "h"


@pytest.mark.parametrize(
    ("received", "zone", "text"),
    [
        (datetime(1, 1, 1, tzinfo=UTC), timezone(timedelta(hours=9)), "Jan  1 05:00:00 h a: x"),
        (
            datetime(9999, 12, 31, 23, 0, tzinfo=UTC),
            timezone(timedelta(hours=-9)),
            "Dec 31 20:00:00 h a: x",
        ),
    ],
)
def test_an_inferred_year_at_the_range_ends_stays_convertible(
    received: datetime, zone: tzinfo, text: str
) -> None:
    # A time a consumer could not convert to UTC is no time: the line is
    # refused, as with a stated year.
    assert parse_rfc3164(text, received=received, zone=zone) is None


def test_an_ipv6_host_ending_in_two_colons_is_a_host() -> None:
    envelope = parse("Dec 10 07:29:00 2001:db8:: sshd[42]: hello")
    assert envelope is not None
    assert (envelope.hostname, envelope.app_name, envelope.procid, envelope.msg) == (
        "2001:db8::",
        "sshd",
        "42",
        "hello",
    )


# --- variants seen from real devices (syslog-ng, rsyslog, Telegraf) ----------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (" Dec 10 08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        ("DEC 10 08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        ("dec 10 08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        ("123: *Dec 10 08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        (".Dec 10 08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        ("Dec 10 08:00:00: host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
        (
            "Dec 10 08:00:00.123 host x: y",
            datetime(2026, 12, 10, 8, 0, 0, 123000, tzinfo=BERLIN),
        ),
        (
            "Dec 10 08:00:00,123456789 host x: y",
            datetime(2026, 12, 10, 8, 0, 0, 123456, tzinfo=BERLIN),
        ),
        ("Mar  7 2008 19:06:53 host x: y", datetime(2008, 3, 7, 19, 6, 53, tzinfo=BERLIN)),
        ("Mar  7 19:06:53 2026 host x: y", datetime(2026, 3, 7, 19, 6, 53, tzinfo=BERLIN)),
        ("Mar  7 19:06:53 2025 host x: y", datetime(2025, 3, 7, 19, 6, 53, tzinfo=BERLIN)),
        (
            "*Dec  7 19:06:53.345 UTC: host x: y",
            datetime(2026, 12, 7, 19, 6, 53, 345000, tzinfo=UTC),
        ),
        ("Dec  7 19:06:53 GMT: host x: y", datetime(2026, 12, 7, 19, 6, 53, tzinfo=UTC)),
        ("123: Dec  7 19:06:53 CET: host x: y", datetime(2026, 12, 7, 19, 6, 53, tzinfo=BERLIN)),
        ("Mar  7 2026 19:06:53 PST: host x: y", datetime(2026, 3, 7, 19, 6, 53, tzinfo=BERLIN)),
        (
            "2026-12-10T08:00:00.5+01:00 host x: y",
            datetime(2026, 12, 10, 7, 0, 0, 500000, tzinfo=UTC),
        ),
        ("2026-12-10 08:00:00+0100 host x: y", datetime(2026, 12, 10, 7, tzinfo=UTC)),
        ("2026-12-10T07:00:00Z host x: y", datetime(2026, 12, 10, 7, tzinfo=UTC)),
        ("2026-12-10T08:00:00 host x: y", datetime(2026, 12, 10, 8, tzinfo=BERLIN)),
    ],
)
def test_header_variants(text: str, expected: datetime) -> None:
    env = parse(text)
    assert env is not None
    assert env.timestamp == expected
    assert (env.hostname, env.app_name, env.msg) == ("host", "x", "y")


@pytest.mark.parametrize(
    "text",
    [
        "Xyz 10 08:00:00 host x",
        "2026-13-10T08:00:00 host x",
        "2026-12-10T08:00:00+24:00 host x",
        "2026-12-10T08:00:00+01:60 host x",
        "Feb 30 2026 08:00:00 host x",
        "1234567890123: Dec 10 08:00:00 host x",
    ],
)
def test_variants_that_are_not_headers(text: str) -> None:
    assert parse(text) is None


@pytest.mark.parametrize(
    ("text", "tag", "pid", "msg"),
    [
        ("%ASA-6-302013: Built inbound", "%ASA-6-302013", None, "Built inbound"),
        ("sshd(pam_unix)[42]: session opened", "sshd(pam_unix)", "42", "session opened"),
        (
            "U7PG2,a1b2c3,v6.6.55+14221: hostapd: up",
            "U7PG2,a1b2c3,v6.6.55+14221",
            None,
            "hostapd: up",
        ),
    ],
)
def test_tags_with_punctuation(text: str, tag: str, pid: str | None, msg: str) -> None:
    env = parse("Dec 10 08:00:00 " + text)
    assert env is not None
    assert (env.hostname, env.app_name, env.procid, env.msg) == (None, tag, pid, msg)


def test_four_digits_far_from_this_year_after_the_time_are_a_host() -> None:
    env = parse("Dec  7 19:06:53 1234 sshd: y")
    assert env is not None
    assert env.timestamp == datetime(2026, 12, 7, 19, 6, 53, tzinfo=BERLIN)
    assert (env.hostname, env.app_name, env.msg) == ("1234", "sshd", "y")


def test_a_cisco_zone_name_is_not_a_tag() -> None:
    env = parse("*Dec  1 00:01:02.345 UTC: %SYS-5-CONFIG_I: Configured")
    assert env is not None
    assert env.timestamp == datetime(2026, 12, 1, 0, 1, 2, 345000, tzinfo=UTC)
    assert (env.hostname, env.app_name, env.msg) == (None, "%SYS-5-CONFIG_I", "Configured")


@pytest.mark.parametrize(
    "text",
    [
        "2026-12-10 08:00:00 INFO app started",
        "2026-12-10 08:00:00,123 - root - WARNING - x",
    ],
)
def test_an_application_log_time_is_no_header(text: str) -> None:
    assert parse(text) is None


def test_a_stated_year_is_taken_even_far_from_the_arrival() -> None:
    env = parse("Jan  5 2020 10:00:00 host x: y")
    assert env is not None
    assert env.timestamp.year == 2020


class _Broken(tzinfo):
    """A zone that cannot say its offset."""

    def utcoffset(self, dt: datetime | None) -> timedelta:
        raise ValueError("no offset")

    def dst(self, dt: datetime | None) -> timedelta:
        return timedelta(0)

    def tzname(self, dt: datetime | None) -> str:
        return "broken"


class _Local(tzinfo):
    """A zone that is not a fixed rule, like the host's local time."""

    def utcoffset(self, dt: datetime | None) -> timedelta:
        return timedelta(hours=2)

    def dst(self, dt: datetime | None) -> timedelta:
        return timedelta(0)

    def tzname(self, dt: datetime | None) -> str:
        return "local"


def test_a_stated_year_in_a_zone_that_is_no_fixed_rule_is_pinned() -> None:
    env = parse_rfc3164("Jan  5 2020 10:00:00 host x: y", received=NOW, zone=_Local())
    assert env is not None
    assert env.timestamp.tzinfo == timezone(timedelta(hours=2))
    env = parse_rfc3164("2026-12-10T08:00:00 host x: y", received=NOW, zone=_Local())
    assert env is not None
    assert env.timestamp.tzinfo == timezone(timedelta(hours=2))


def test_a_zone_without_an_offset_gives_no_header() -> None:
    assert parse_rfc3164("Jan  5 2020 10:00:00 host x: y", received=NOW, zone=_Broken()) is None


@pytest.mark.parametrize(
    "text",
    ["Jan  1 0001 00:00:00 host x: y", "0001-01-01T00:00:00+01:00 host x: y"],
)
def test_a_time_that_cannot_be_converted_to_utc_gives_no_header(text: str) -> None:
    assert parse_rfc3164(text, received=NOW, zone=timezone(timedelta(hours=5))) is None


@pytest.mark.parametrize(
    ("offset", "minutes"),
    [("-05:30", -330), ("+23:00", 23 * 60), ("+05:59", 5 * 60 + 59), ("-11:00", -660)],
)
def test_iso_offsets_in_a_legacy_header(offset: str, minutes: int) -> None:
    env = parse(f"2026-12-10T08:00:00{offset} host app: x")
    assert env is not None
    assert env.timestamp.utcoffset() == timedelta(minutes=minutes)


def test_feb_29_a_year_back_is_found_past_a_year_without_it() -> None:
    env = parse("Feb 29 10:00:00 host app: x", datetime(2025, 2, 15, 12, tzinfo=UTC))
    assert env is not None
    assert env.timestamp == datetime(2024, 2, 29, 10, tzinfo=BERLIN)


def test_exactly_366_days_back_is_believed() -> None:
    received = datetime(2025, 3, 1, 9, tzinfo=UTC)  # 10:00 in Berlin
    env = parse("Feb 29 10:00:00 host app: x", received)
    assert env is not None
    assert env.timestamp == datetime(2024, 2, 29, 10, tzinfo=BERLIN)
    assert parse("Feb 29 09:59:59 host app: x", received) is None


def test_exactly_31_days_ahead_takes_the_next_year() -> None:
    # 334 days back this year is 31 days ahead next year: the latest year.
    received = datetime(2026, 12, 10, 7, tzinfo=UTC)  # 08:00 in Berlin
    env = parse("Jan 10 08:00:00 host app: x", received)
    assert env is not None
    assert env.timestamp == datetime(2027, 1, 10, 8, tzinfo=BERLIN)
    env = parse("Jan 10 08:00:01 host app: x", received)
    assert env is not None
    assert env.timestamp.year == 2026  # noqa: PLR2004


def test_a_year_two_off_after_the_time_is_a_host_name() -> None:
    env = parse("Dec 10 08:00:00 2028 host app: x")
    assert env is not None
    assert env.hostname == "2028"


def test_an_impossible_date_with_a_fraction_is_no_header() -> None:
    assert parse("Feb 30 10:00:00.500 host app: x") is None


def test_the_hosts_own_time_zone_plays_no_part(monkeypatch: pytest.MonkeyPatch) -> None:
    # The machine's zone far from both UTC and the subscription's.
    monkeypatch.setenv("TZ", "Pacific/Kiritimati")
    time.tzset()
    try:
        received = datetime(2026, 12, 31, 12, tzinfo=UTC)  # 2027 in Kiritimati
        env = parse("Dec 31 13:00:00 2025 host app: x", received)
        assert env is not None
        assert (env.timestamp.year, env.hostname) == (2025, "host")
        # Before year 1 in UTC, though not in the machine's zone.
        assert parse("0001-01-01T00:10:00+00:30 host app: x") is None
    finally:
        monkeypatch.undo()
        time.tzset()
