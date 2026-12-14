"""RepeatFilter: repeats of a message within a window folded into a count."""

from __future__ import annotations

import copy
import pickle
from dataclasses import replace
from datetime import UTC
from types import MappingProxyType

import pytest
from hypothesis import given
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow._aggregate import MAX_ENTRIES, MIN_ENTRIES
from aio_syslog_netflow._repeats import CLOCK_STEP, MAX_IGNORED, MAX_WINDOW, MIN_WINDOW, _without
from aio_syslog_netflow._syslog.message import decode_syslog

S = asnf.Severity
A, B = "192.0.2.1", "192.0.2.2"


def _base() -> asnf.SyslogMessage:
    message, _ = decode_syslog(
        b"<14>1 2026-12-12T10:00:00Z fw app 42 ID7 - hi",
        source=A,
        transport=asnf.Transport.UDP,
        received_at=1000.0,
        zone=UTC,
    )
    return message


BASE = _base()


def msg(
    at: float,
    text: str = "hi",
    *,
    source: str = A,
    severity: asnf.Severity | None = S.INFO,
    app: str | None = "app",
    **fields: str,
) -> asnf.SyslogMessage:
    """A message; with fields, a parsed line: its text holds them as
    ``name="value"`` pairs (the odd ones unquoted, as SFOS writes some)."""
    if fields:
        text = " ".join(
            f"{name}={value}" if n % 2 else f'{name}="{value}"'
            for n, (name, value) in enumerate(fields.items())
        )
    return replace(
        BASE,
        received_at=at,
        msg=text,
        source=source,
        severity=severity,
        app_name=app,
        fields=MappingProxyType(fields),
    )


def test_a_message_passes_and_its_repeats_are_held_and_counted() -> None:
    rf = asnf.RepeatFilter(window=30)
    first = msg(1000)
    passed, ended = rf.filter([first, msg(1001), msg(1010)])
    assert (passed, ended) == ([first], [])
    assert (rf.held, len(rf)) == (2, 1)
    assert rf.flush(1029.9) == []
    assert rf.flush(1030) == [asnf.Repeat(first, 2, 1010)]
    assert len(rf) == 0


def test_the_same_message_after_the_window_passes_again_and_ends_the_run() -> None:
    rf = asnf.RepeatFilter(window=30)
    first, later = msg(1000), msg(1030)
    passed, ended = rf.filter([first, msg(1005), later])
    assert passed == [first, later]
    assert ended == [asnf.Repeat(first, 1, 1005)]
    # The new run has no repeats yet: it ends silently.
    assert rf.flush(float("inf")) == []


def test_a_run_without_repeats_ends_silently() -> None:
    rf = asnf.RepeatFilter(window=5)
    passed, ended = rf.filter([msg(1000), msg(1010)])
    assert (len(passed), ended) == (2, [])


@pytest.mark.parametrize(
    "other",
    [
        msg(1001, "bye"),
        msg(1001, source=B),
        msg(1001, severity=S.ERROR),
        msg(1001, severity=None),
        msg(1001, app="other"),
        msg(1001, app=None),
    ],
)
def test_sender_severity_app_and_text_tell_messages_apart(other: asnf.SyslogMessage) -> None:
    rf = asnf.RepeatFilter()
    first = msg(1000)
    passed, _ = rf.filter([first, other])
    assert passed == [first, other]
    assert rf.held == 0


def test_parsed_fields_count_instead_of_the_text_less_the_ignored_ones() -> None:
    rf = asnf.RepeatFilter(ignore_fields=["timestamp", "log_id"])
    first = msg(1000, "line 1", timestamp="10:00:00", log_id="1", rule="5")
    same = msg(1001, "line 2", timestamp="10:00:01", log_id="2", rule="5")
    other = msg(1002, "line 1", timestamp="10:00:00", log_id="1", rule="6")
    passed, _ = rf.filter([first, same, other])
    assert passed == [first, other]
    assert rf.flush(float("inf")) == [asnf.Repeat(first, 1, 1001)]
    assert rf.ignore_fields == frozenset({"timestamp", "log_id"})


def test_only_the_ignored_pairs_leave_the_text() -> None:
    rf = asnf.RepeatFilter(ignore_fields=["t", "absent"])
    # "t" also stands inside another value: only the pair itself goes.
    one = msg(1000, t="5", note="t=5 and t", rule="1")
    same = msg(1001, t="6", note="t=5 and t", rule="1")
    other = msg(1002, t="6", note="t=6 and t", rule="1")
    passed, _ = rf.filter([one, same, other])
    assert passed == [one, other]


def test_a_pair_inside_another_value_stays() -> None:
    rf = asnf.RepeatFilter(ignore_fields=["t"])
    base = replace(msg(1000), fields=MappingProxyType({"t": "5"}))
    # The pair is only inside another value, or runs on into more text.
    for text in ('x="a t=5" y', "t=55 x", 'xt="5" t=55'):
        assert rf._key(replace(base, msg=text))[-1] == text
    assert rf._key(replace(base, msg='x t="5"'))[-1] == "x t"


def test_a_text_without_fields_compares_whole() -> None:
    rf = asnf.RepeatFilter(ignore_fields=["t"])
    passed, _ = rf.filter([msg(1000, "t=1 x"), msg(1001, "t=2 x")])
    assert len(passed) == 2  # noqa: PLR2004


def test_a_clock_that_steps_back_ends_the_run() -> None:
    rf = asnf.RepeatFilter(window=30)
    first = msg(5000)
    rf.filter([first, msg(5001)])
    # NTP sets the clock back an hour: the line passes again.
    back = msg(1400)
    passed, ended = rf.filter([back])
    assert passed == [back]
    assert ended == [asnf.Repeat(first, 1, 5001)]
    # A little out of order is no step.
    assert rf.filter([msg(1396)])[0] == []


def test_flush_ends_runs_from_before_a_step_back() -> None:
    rf = asnf.RepeatFilter(window=30)
    first = msg(5000)
    rf.filter([first, msg(5001)])
    assert rf.flush(4996) == []
    assert rf.flush(1400) == [asnf.Repeat(first, 1, 5001)]


def test_a_filter_is_picklable_and_keeps_its_runs() -> None:
    rf = asnf.RepeatFilter(ignore_fields=["t"])
    first = msg(1000, t="1")
    rf.filter([first])
    for again in (pickle.loads(pickle.dumps(rf)), copy.deepcopy(rf)):  # noqa: S301 -- our own object
        assert again.filter([msg(1001, t="2")])[0] == []
        assert again.flush(float("inf")) == [asnf.Repeat(first, 1, 1001)]


def test_without_ignored_fields_every_field_counts() -> None:
    rf = asnf.RepeatFilter()
    passed, _ = rf.filter([msg(1000, timestamp="1"), msg(1001, timestamp="2")])
    assert len(passed) == 2


def test_a_batch_is_taken_as_its_messages() -> None:
    rf = asnf.RepeatFilter()
    first = msg(1000)
    passed, _ = rf.filter(asnf.Batch((first, msg(1001))))
    assert passed == [first]
    assert rf.held == 1


def test_past_max_keys_the_run_watched_longest_ends_early() -> None:
    rf = asnf.RepeatFilter(max_keys=MIN_ENTRIES)
    first = msg(1000, "0")
    rf.filter([first, msg(1000.5, "0")])
    others = [msg(1001, str(n)) for n in range(1, MIN_ENTRIES)]
    rf.filter(others)
    assert (len(rf), rf.evicted) == (MIN_ENTRIES, 0)
    newcomer = msg(1002, "new")
    passed, ended = rf.filter([newcomer])
    assert passed == [newcomer]
    assert ended == [asnf.Repeat(first, 1, 1000.5)]
    assert (len(rf), rf.evicted) == (MIN_ENTRIES, 1)
    # The next eviction ends a run without repeats: silent, but counted.
    _, ended = rf.filter([msg(1003, "newer")])
    assert ended == []
    assert rf.evicted == 2


def test_flush_defaults_to_the_wall_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    rf = asnf.RepeatFilter(window=10)
    first = msg(1000)
    rf.filter([first, msg(1001)])
    monkeypatch.setattr("aio_syslog_netflow._repeats.time.time", lambda: 1009.0)
    assert rf.flush() == []
    monkeypatch.setattr("aio_syslog_netflow._repeats.time.time", lambda: 1010.0)
    assert rf.flush() == [asnf.Repeat(first, 1, 1001)]


def test_flush_keeps_runs_still_open() -> None:
    rf = asnf.RepeatFilter(window=10)
    early, late = msg(1000, "a"), msg(1005, "b")
    rf.filter([early, msg(1001, "a"), late, msg(1006, "b")])
    assert rf.flush(1010) == [asnf.Repeat(early, 1, 1001)]
    assert len(rf) == 1
    assert rf.flush(1015) == [asnf.Repeat(late, 1, 1006)]


def test_settings_are_readable() -> None:
    rf = asnf.RepeatFilter(window=2, max_keys=100)
    assert (rf.window, rf.max_keys, rf.ignore_fields) == (2.0, 100, frozenset())
    assert isinstance(rf.window, float)


@pytest.mark.parametrize(
    "window", [True, "30", None, MIN_WINDOW - 0.5, MAX_WINDOW + 1, float("nan")]
)
def test_a_bad_window_is_refused(window: object) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.RepeatFilter(window=window)  # type: ignore[arg-type]
    assert err.value.field == "window"


@pytest.mark.parametrize("max_keys", [True, 1.0, "16", MIN_ENTRIES - 1, MAX_ENTRIES + 1])
def test_a_bad_max_keys_is_refused(max_keys: object) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.RepeatFilter(max_keys=max_keys)  # type: ignore[arg-type]
    assert err.value.field == "max_keys"


def test_the_bounds_themselves_are_accepted() -> None:
    asnf.RepeatFilter(window=MIN_WINDOW, max_keys=MIN_ENTRIES)
    asnf.RepeatFilter(window=MAX_WINDOW, max_keys=MAX_ENTRIES)
    asnf.RepeatFilter(ignore_fields=[str(n) for n in range(MAX_IGNORED)])


@pytest.mark.parametrize(
    "ignore",
    ["timestamp", b"timestamp", [1], [str(n) for n in range(MAX_IGNORED + 1)]],
)
def test_bad_ignore_fields_are_refused(ignore: object) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.RepeatFilter(ignore_fields=ignore)  # type: ignore[arg-type]
    assert err.value.field == "ignore_fields"


def test_a_repeat_is_frozen_and_picklable() -> None:
    repeat = asnf.Repeat(msg(1000), 3, 1002.0)
    assert pickle.loads(pickle.dumps(repeat)) == repeat  # noqa: S301 -- our own object
    with pytest.raises(AttributeError):
        repeat.repeats = 4  # type: ignore[misc]


@given(
    st.lists(
        st.tuples(st.integers(0, 3), st.floats(0, 5, allow_nan=False)), min_size=0, max_size=60
    ),
    st.floats(1, 10),
)
def test_nothing_is_lost(steps: list[tuple[int, float]], window: float) -> None:
    rf = asnf.RepeatFilter(window=window, max_keys=MIN_ENTRIES)
    at = 1000.0
    messages = []
    for text, gap in steps:
        at += gap
        messages.append(msg(at, str(text)))
    passed: list[asnf.SyslogMessage] = []
    repeats: list[asnf.Repeat] = []
    for start in range(0, len(messages), 7):
        p, r = rf.filter(messages[start : start + 7])
        passed += p
        repeats += r
    repeats += rf.flush(float("inf"))
    assert len(passed) + sum(r.repeats for r in repeats) == len(messages)
    assert rf.held == sum(r.repeats for r in repeats)
    assert all(r.repeats > 0 and r.last >= r.message.received_at for r in repeats)
    assert len(rf) == 0


def test_the_defaults_are_30_seconds_and_1024_keys() -> None:
    rf = asnf.RepeatFilter()
    assert (rf.window, rf.max_keys) == (30.0, 1024)


def test_exactly_clock_step_back_is_no_step() -> None:
    rf = asnf.RepeatFilter(window=30)
    rf.filter([msg(5000)])
    assert rf.filter([msg(5000 - CLOCK_STEP)])[0] == []
    assert rf.flush(5000 - CLOCK_STEP) == []


def test_without_cuts_the_first_pair_that_stands_on_its_own() -> None:
    assert _without("a=xk=v k=v y k=v", "k", "v") == "a=xk=v k y k=v"
    assert _without('k="v" k="v"', "k", "v") == 'k k="v"'
    assert _without("xk=v", "k", "v") == "xk=v"


def test_the_same_text_from_two_hosts_behind_a_relay_is_no_repeat() -> None:
    rf = asnf.RepeatFilter()
    one = replace(msg(1000), hostname="a.example")
    two = replace(msg(1001), hostname="b.example")
    other_pid = replace(msg(1002), hostname="a.example", procid="2")
    assert rf.filter([one, two, other_pid])[0] == [one, two, other_pid]


def test_a_long_text_is_keyed_by_a_digest() -> None:
    rf = asnf.RepeatFilter()
    long = "x" * 5000
    key = rf._key(msg(1000, long))[-1]
    assert isinstance(key, bytes)
    assert len(key) == 16  # noqa: PLR2004
    passed, _ = rf.filter([msg(1000, long), msg(1001, long), msg(1002, long + "y")])
    assert [len(m.msg) for m in passed] == [5000, 5001]


def test_a_time_that_is_not_finite_passes_untracked() -> None:
    rf = asnf.RepeatFilter()
    odd = msg(float("nan"))
    assert rf.filter([odd, odd])[0] == [odd, odd]
    assert len(rf) == 0
