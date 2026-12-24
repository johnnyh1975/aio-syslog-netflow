"""EventRule and EventDetector: "N matching messages within X s per key"."""

from __future__ import annotations

import copy
import pickle
import re
from dataclasses import replace
from datetime import UTC
from types import MappingProxyType

import pytest
from hypothesis import given
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow._aggregate import MAX_ENTRIES, MIN_ENTRIES
from aio_syslog_netflow._events import (
    CLOCK_STEP,
    MAX_CONDITIONS,
    MAX_COUNT,
    MAX_GROUPS,
    MAX_HELD_TIMES,
    MAX_KEY,
    MAX_NAME,
    MAX_PER_MINUTE,
    MAX_RULES,
    MAX_SECONDS,
)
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
    **fields: str,
) -> asnf.SyslogMessage:
    return replace(
        BASE,
        received_at=at,
        msg=text,
        source=source,
        severity=severity,
        fields=MappingProxyType(fields),
    )


LOGIN = asnf.EventRule(
    "failed_login",
    match={"log_subtype": "Authentication", "status": re.compile(r"^Fail")},
    key="src_ip",
    count=3,
    within=60,
    cooldown=300,
)


def failed(at: float, src: str = "198.51.100.7") -> asnf.SyslogMessage:
    return msg(at, log_subtype="Authentication", status="Failed", src_ip=src)


def test_a_single_match_rule_fires_on_every_match() -> None:
    rule = asnf.EventRule("err", max_severity=S.ERROR)
    det = asnf.EventDetector([rule])
    hit = msg(1000, severity=S.CRITICAL)
    events = det.feed([msg(999), hit, msg(1001, severity=None)])
    assert events == [asnf.Event("err", A, 1, 1000, 1000, hit)]


def test_count_within_a_window_makes_one_event_then_the_cooldown() -> None:
    det = asnf.EventDetector([LOGIN])
    third = failed(1030)
    assert det.feed([failed(1000), failed(1010)]) == []
    assert det.feed([third]) == [asnf.Event("failed_login", "198.51.100.7", 3, 1000, 1030, third)]
    # Cooling down: ignored and counted.
    assert det.feed([failed(1040 + n) for n in range(5)]) == []
    assert det.suppressed == 5
    # After the cooldown it counts afresh.
    later = [failed(1330), failed(1331), failed(1332)]
    events = det.feed(later)
    assert [(e.count, e.first, e.last) for e in events] == [(3, 1330, 1332)]


def test_matches_outside_the_window_fall_out() -> None:
    det = asnf.EventDetector([LOGIN])
    assert det.feed([failed(1000), failed(1010), failed(1071), failed(1075)]) == []
    events = det.feed([failed(1080)])
    assert [(e.first, e.last) for e in events] == [(1071, 1080)]


def test_keys_are_counted_apart_and_a_missing_key_groups_under_none() -> None:
    det = asnf.EventDetector([LOGIN])
    assert det.feed([failed(1000, "198.51.100.7"), failed(1001, "198.51.100.8")]) == []
    keyless = msg(1002, log_subtype="Authentication", status="Failed")
    assert det.feed([keyless, keyless, keyless])[0].key is None
    assert len(det) == 3


def test_a_rule_without_a_key_has_one_group() -> None:
    rule = asnf.EventRule("any", key=None, count=2, within=10)
    det = asnf.EventDetector([rule])
    events = det.feed([msg(1000, source=A), msg(1001, source=B)])
    assert [(e.key, e.count) for e in events] == [(None, 2)]


@pytest.mark.parametrize(
    ("condition", "message", "hit"),
    [
        ({"@msg": "hi"}, msg(1), True),
        ({"@msg": "bye"}, msg(1), False),
        ({"@msg": re.compile("h")}, msg(1), True),
        ({"@msg": re.compile("^x")}, msg(1), False),
        ({"@hostname": "fw", "@app_name": "app", "@procid": "42", "@msgid": "ID7"}, msg(1), True),
        ({"@source": B}, msg(1), False),
        ({"status": "Failed"}, msg(1), False),  # no such field
        ({"@hostname": "fw"}, replace(msg(1), hostname=None), False),
        ({"@msg": "hi", "status": "x"}, msg(1, status="y"), False),
    ],
)
def test_conditions(
    condition: dict[str, str | re.Pattern[str]], message: asnf.SyslogMessage, hit: bool
) -> None:
    assert asnf.EventRule("r", match=condition).matches(message) is hit


def test_a_message_without_severity_never_meets_max_severity() -> None:
    rule = asnf.EventRule("r", max_severity=S.DEBUG)
    assert not rule.matches(msg(1, severity=None))
    assert rule.matches(msg(1, severity=S.DEBUG))
    assert asnf.EventRule("r", max_severity=3).max_severity is S.ERROR  # type: ignore[arg-type]


def test_every_rule_sees_every_message() -> None:
    one = asnf.EventRule("one")
    two = asnf.EventRule("two", key="@msg")
    det = asnf.EventDetector([one, two])
    m = msg(1)
    assert [(e.rule, e.key) for e in det.feed(asnf.Batch((m,)))] == [("one", A), ("two", "hi")]
    assert det.rules == (one, two)


def test_past_max_keys_the_group_touched_longest_ago_goes() -> None:
    rule = asnf.EventRule("r", key="src_ip", count=2, within=100)
    det = asnf.EventDetector([rule], max_keys=MIN_ENTRIES)
    det.feed([msg(1000, src_ip="first")])
    det.feed([msg(1001 + n, src_ip=str(n)) for n in range(MIN_ENTRIES - 1)])
    det.feed([msg(1020, src_ip="first")])  # touched again: completes, stays
    assert det.evicted == 0
    det.feed([msg(1030, src_ip="new")])
    assert (len(det), det.evicted) == (MIN_ENTRIES, 1)
    # "0" was dropped: its count starts again.
    assert det.feed([msg(1031, src_ip="0")]) == []
    assert det.evicted == 2


def test_a_detector_is_picklable_and_keeps_counting() -> None:
    det = asnf.EventDetector([LOGIN])
    det.feed([failed(1000), failed(1001)])
    for again in (pickle.loads(pickle.dumps(det)), copy.deepcopy(det)):  # noqa: S301 -- our own object
        assert [e.count for e in again.feed([failed(1002)])] == [3]


def test_one_rule_cannot_push_out_another_rules_groups() -> None:
    noisy = asnf.EventRule("noisy", key="src_ip", count=2, within=100)
    det = asnf.EventDetector([LOGIN, noisy], max_keys=MIN_ENTRIES)
    det.feed([failed(1000), failed(1001)])
    det.feed([msg(1002 + n, src_ip=f"198.51.100.{n}") for n in range(200)])
    assert det.evicted == 200 - MIN_ENTRIES
    assert [e.rule for e in det.feed([failed(1010)])] == ["failed_login"]


def test_rotating_keys_past_a_cooldown_shows_in_evicted_cooling() -> None:
    rule = asnf.EventRule("r", key="src_ip", cooldown=300)
    det = asnf.EventDetector([rule], max_keys=MIN_ENTRIES)
    events = det.feed([msg(1000 + n * 0.01, src_ip=str(n % (MIN_ENTRIES + 1))) for n in range(68)])
    assert len(events) == 68  # every key was pushed out before it came back
    assert det.evicted == det.evicted_cooling == 68 - MIN_ENTRIES


def test_max_per_minute_bounds_a_rules_events_over_all_keys() -> None:
    rule = asnf.EventRule("ips", key="src_ip", cooldown=300, max_per_minute=10)
    det = asnf.EventDetector([rule])
    events = det.feed([msg(1000 + n * 0.1, src_ip=str(n)) for n in range(50)])
    assert (len(events), det.limited) == (10, 40)
    # A minute later there is room again.
    assert len(det.feed([msg(1061, src_ip="new")])) == 1
    # A rule without a limit is not limited.
    free = asnf.EventDetector([asnf.EventRule("all")])
    assert len(free.feed([msg(1000 + n) for n in range(50)])) == 50


def test_a_rule_without_count_or_cooldown_keeps_no_groups() -> None:
    det = asnf.EventDetector([asnf.EventRule("r", key="@msg")])
    assert len(det.feed([msg(1000, str(n)) for n in range(100)])) == 100
    assert len(det) == 0


def test_a_clock_that_steps_back_does_not_silence_a_group() -> None:
    rule = asnf.EventRule("r", cooldown=60)
    det = asnf.EventDetector([rule])
    assert len(det.feed([msg(5000)])) == 1
    # NTP sets the clock back an hour: the cooldown does not last an hour.
    assert len(det.feed([msg(1400)])) == 1
    assert det.feed([msg(1410)]) == []  # the new cooldown holds
    # A message a little out of order is no step.
    assert det.feed([msg(1407)]) == []


def test_a_clock_step_back_drops_times_from_the_future() -> None:
    det = asnf.EventDetector([LOGIN])
    det.feed([failed(5000), failed(5001)])
    assert det.feed([failed(1000)]) == []  # starts afresh: one time, not three
    assert [e.first for e in det.feed([failed(1001), failed(1002)])] == [1000]


def test_slightly_out_of_order_times_give_the_earliest_as_first() -> None:
    det = asnf.EventDetector([LOGIN])
    events = det.feed([failed(1003), failed(1001), failed(1002)])
    assert [(e.first, e.last) for e in events] == [(1001, 1002)]


def test_the_rate_limit_forgets_times_from_the_future() -> None:
    rule = asnf.EventRule("r", key="src_ip", max_per_minute=1)
    det = asnf.EventDetector([rule])
    assert len(det.feed([msg(5000, src_ip="a")])) == 1
    assert len(det.feed([msg(1000, src_ip="b")])) == 1  # clock stepped back


def test_prune_drops_groups_with_nothing_left() -> None:
    det = asnf.EventDetector([LOGIN])
    det.feed([failed(1000, "a"), failed(1001, "b"), failed(1002, "b"), failed(1003, "b")])
    assert len(det) == 2
    assert det.prune(1050) == 0
    # "a" has its one time out of the window; "b" is cooling down to 1303.
    assert det.prune(1100) == 1
    assert det.prune(1302) == 0
    assert det.prune(1303) == 1
    assert len(det) == 0


def test_prune_defaults_to_the_wall_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    det = asnf.EventDetector([asnf.EventRule("r", cooldown=1)])
    det.feed([msg(1000)])
    monkeypatch.setattr("aio_syslog_netflow._events.time.time", lambda: 1000.5)
    assert det.prune() == 0
    monkeypatch.setattr("aio_syslog_netflow._events.time.time", lambda: 1001.0)
    assert det.prune() == 1


def test_an_event_and_a_rule_are_frozen_and_picklable() -> None:
    event = asnf.Event("r", A, 1, 1.0, 1.0, msg(1))
    assert pickle.loads(pickle.dumps(event)) == event  # noqa: S301 -- our own object
    for again in (pickle.loads(pickle.dumps(LOGIN)), copy.deepcopy(LOGIN)):  # noqa: S301 -- our own object
        assert again == LOGIN
        assert again.match["status"] == re.compile(r"^Fail")
        with pytest.raises(TypeError):
            again.match["x"] = "y"  # type: ignore[index]
    with pytest.raises(TypeError):
        hash(LOGIN)
    with pytest.raises(AttributeError):
        event.count = 2  # type: ignore[misc]
    with pytest.raises(TypeError):
        LOGIN.match["x"] = "y"  # type: ignore[index]


def test_match_is_copied() -> None:
    conditions = {"@msg": "hi"}
    rule = asnf.EventRule("r", match=conditions)
    conditions["@msg"] = "bye"
    assert rule.match == {"@msg": "hi"}


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"name": ""}, "name"),
        ({"name": "x" * (MAX_NAME + 1)}, "name"),
        ({"name": 1}, "name"),
        ({"match": [("a", "b")]}, "match"),
        ({"match": {str(n): "v" for n in range(MAX_CONDITIONS + 1)}}, "match"),
        ({"match": {"": "v"}}, "match"),
        ({"match": {"a": 1}}, "match"),
        ({"match": {"a": re.compile(b"x")}}, "match"),
        ({"key": ""}, "key"),
        ({"count": 0}, "count"),
        ({"count": MAX_COUNT + 1, "within": 1}, "count"),
        ({"count": True}, "count"),
        ({"count": 2.0, "within": 1}, "count"),
        ({"count": 2}, "within"),
        ({"within": -1}, "within"),
        ({"within": MAX_SECONDS + 1}, "within"),
        ({"within": True}, "within"),
        ({"cooldown": "1"}, "cooldown"),
        ({"cooldown": float("nan")}, "cooldown"),
        ({"max_severity": 8}, "max_severity"),
        ({"max_severity": "x"}, "max_severity"),
        ({"max_per_minute": 0}, "max_per_minute"),
        ({"max_per_minute": MAX_PER_MINUTE + 1}, "max_per_minute"),
        ({"max_per_minute": True}, "max_per_minute"),
        ({"max_per_minute": 1.0}, "max_per_minute"),
    ],
)
def test_a_bad_rule_is_refused(kwargs: dict[str, object], field: str) -> None:
    arguments: dict[str, object] = {"name": "r", **kwargs}
    with pytest.raises(asnf.ConfigError) as err:
        asnf.EventRule(**arguments)  # type: ignore[arg-type]
    assert err.value.field == field


def test_the_bounds_of_a_rule_are_accepted() -> None:
    asnf.EventRule(
        "x" * MAX_NAME,
        match={str(n): "v" for n in range(MAX_CONDITIONS)},
        count=MAX_COUNT,
        within=MAX_SECONDS,
        cooldown=MAX_SECONDS,
        max_per_minute=MAX_PER_MINUTE,
    )


@pytest.mark.parametrize(
    ("rules", "max_keys", "field"),
    [
        ([], 1024, "rules"),
        (LOGIN, 1024, "rules"),
        (["r"], 1024, "rules"),
        ([asnf.EventRule("r")] * (MAX_RULES + 1), 1024, "rules"),
        ([asnf.EventRule("r"), asnf.EventRule("r", key=None)], 1024, "rules"),
        ([LOGIN], MIN_ENTRIES - 1, "max_keys"),
        ([LOGIN], MAX_ENTRIES + 1, "max_keys"),
        ([LOGIN], True, "max_keys"),
        ([LOGIN], 1024.0, "max_keys"),
        ([asnf.EventRule("r", count=MAX_COUNT, within=1)], MAX_ENTRIES, "max_keys"),
        ([asnf.EventRule(str(n), count=5, within=1) for n in range(64)], MAX_ENTRIES, "max_keys"),
    ],
)
def test_a_bad_detector_is_refused(rules: object, max_keys: object, field: str) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.EventDetector(rules, max_keys=max_keys)  # type: ignore[arg-type]
    assert err.value.field == field


def test_the_bounds_of_a_detector_are_accepted() -> None:
    rules = [asnf.EventRule(str(n)) for n in range(MAX_RULES)]
    det = asnf.EventDetector(rules, max_keys=MAX_ENTRIES)
    assert det.max_keys == MAX_ENTRIES
    count = MAX_HELD_TIMES // MAX_ENTRIES
    asnf.EventDetector([asnf.EventRule("r", count=count, within=1)], max_keys=MAX_ENTRIES)


@given(
    st.lists(st.floats(0, 30, allow_nan=False), max_size=80),
    st.integers(1, 5),
    st.floats(1, 20),
    st.floats(0, 50),
)
def test_events_match_a_plain_recount(
    gaps: list[float], count: int, within: float, cooldown: float
) -> None:
    rule = asnf.EventRule("r", count=count, within=within if count > 1 else 0, cooldown=cooldown)
    det = asnf.EventDetector([rule])
    at, times = 1000.0, []
    for gap in gaps:
        at += gap
        times.append(at)
    events = det.feed([msg(t) for t in times])
    # The same rule, worked out on a list.
    expected: list[tuple[float, float]] = []
    window: list[float] = []
    quiet = float("-inf")
    suppressed = 0
    for t in times:
        if t < quiet:
            suppressed += 1
            continue
        window = [w for w in [*window, t] if count == 1 or w >= t - within]
        if len(window) == count:
            expected.append((window[0], t))
            window, quiet = [], t + cooldown
    assert [(e.first, e.last) for e in events] == expected
    assert all(e.count == count for e in events)
    assert det.suppressed == suppressed


def test_a_detector_keeps_1024_keys_per_rule_by_default() -> None:
    assert asnf.EventDetector([LOGIN]).max_keys == 1024  # noqa: PLR2004 -- the documented default


def test_a_group_whose_cooldown_ends_as_it_goes_is_not_cooling() -> None:
    rule = asnf.EventRule("r", key="src_ip", cooldown=10)
    det = asnf.EventDetector([rule], max_keys=MIN_ENTRIES)
    det.feed([msg(1000, src_ip="first")])
    det.feed([msg(1000 + n * 0.01, src_ip=str(n)) for n in range(1, MIN_ENTRIES)])
    det.feed([msg(1010, src_ip="new")])  # "first" goes as its cooldown ends
    assert (det.evicted, det.evicted_cooling) == (1, 0)


def test_a_clock_step_of_exactly_clock_step_is_no_step() -> None:
    det = asnf.EventDetector([asnf.EventRule("r", cooldown=60)])
    assert len(det.feed([msg(5000)])) == 1
    assert det.feed([msg(5000 - CLOCK_STEP)]) == []  # still cooling down
    assert len(det.feed([msg(5000 - CLOCK_STEP - 0.5)])) == 1  # a step: afresh


def test_the_rate_limit_forgets_exactly_a_minute_ago_and_keeps_clock_step_ahead() -> None:
    rule = asnf.EventRule("r", key="src_ip", max_per_minute=1)
    det = asnf.EventDetector([rule])
    assert len(det.feed([msg(1000, src_ip="a")])) == 1
    assert det.feed([msg(1059.5, src_ip="b")]) == []
    assert len(det.feed([msg(1060, src_ip="c")])) == 1  # 1000 is a minute ago
    # An event up to CLOCK_STEP ahead of the message still counts.
    assert det.feed([msg(1060 - CLOCK_STEP, src_ip="d")]) == []


def test_prune_keeps_a_time_exactly_at_the_window_and_sums_over_rules() -> None:
    other = asnf.EventRule("other", key="src_ip", count=3, within=10)
    det = asnf.EventDetector([LOGIN, other])
    det.feed([failed(1000, "a"), failed(1000, "b")])
    assert len(det) == 4  # noqa: PLR2004 -- two keys in each rule
    assert det.prune(1010) == 0  # exactly at "other"'s window: kept
    assert det.prune(1010.5) == 2  # "other" forgets both; LOGIN's 60 s keep them
    assert det.prune(1060) == 0  # exactly at LOGIN's window: kept
    assert det.prune(1060.5) == 2  # noqa: PLR2004 -- both of LOGIN's groups


def test_an_event_held_back_by_the_limit_starts_no_cooldown() -> None:
    # Forged lines fill the limit; the real sender must still fire once
    # there is room, not stay hidden for its cooldown.
    rule = asnf.EventRule("r", key="src_ip", count=2, within=60, cooldown=600, max_per_minute=1)
    det = asnf.EventDetector([rule])
    assert len(det.feed([msg(1000, src_ip="forged"), msg(1000, src_ip="forged")])) == 1
    assert det.feed([msg(1001, src_ip="real"), msg(1002, src_ip="real")]) == []
    assert det.limited == 1
    events = det.feed([msg(1061, src_ip="real")])
    assert [(e.key, e.count) for e in events] == [("real", 2)]
    assert det.suppressed == 0


def test_a_value_that_is_not_text_never_matches_and_keys_none() -> None:
    rule = asnf.EventRule("r", match={"status": "x"}, key="src_ip", cooldown=1)
    det = asnf.EventDetector([rule])
    odd: dict[str, object] = {"status": 5, "src_ip": "a"}
    bad = replace(msg(1000), fields=MappingProxyType(odd))  # type: ignore[arg-type]
    good = msg(1000, status="x", src_ip="a")
    assert [e.key for e in det.feed([bad, good])] == ["a"]
    keyed = asnf.EventRule("k", key="n")
    other: dict[str, object] = {"n": 7}
    assert keyed.key_of(replace(msg(1), fields=MappingProxyType(other))) is None  # type: ignore[arg-type]


def test_a_long_key_is_cut() -> None:
    rule = asnf.EventRule("r", key="@msg", cooldown=10)
    det = asnf.EventDetector([rule])
    (event,) = det.feed([msg(1000, "x" * 10_000)])
    assert event.key == "x" * MAX_KEY
    assert det.feed([msg(1001, "x" * 9_000)]) == []  # the same group


def test_the_groups_of_all_rules_are_bounded() -> None:
    rules = [asnf.EventRule(str(n), cooldown=1) for n in range(MAX_GROUPS // MAX_ENTRIES + 1)]
    with pytest.raises(asnf.ConfigError, match="more than 262,144"):
        asnf.EventDetector(rules, max_keys=MAX_ENTRIES)
    asnf.EventDetector(rules[:-1], max_keys=MAX_ENTRIES)
    # Rules that keep no groups do not count.
    asnf.EventDetector([*rules[:-1], asnf.EventRule("free")], max_keys=MAX_ENTRIES)


def test_a_field_named_like_an_attribute_is_the_field() -> None:
    # Sophos firewall lines carry app_name=, unrelated to the syslog header's.
    line = msg(1, app_name="DNS")
    assert asnf.EventRule("r", match={"app_name": "DNS"}).matches(line)
    assert not asnf.EventRule("r", match={"@app_name": "DNS"}).matches(line)


@pytest.mark.parametrize("name", ["@nope", "@sd:origin.ip", "@"])
def test_an_unknown_at_name_is_refused(name: str) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.EventRule("r", match={name: "x"})
    assert caught.value.field == "match"
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.EventRule("r", key=name)
    assert caught.value.field == "key"


# --- state rules ----------------------------------------------------------

LINK = asnf.EventRule("link", match={"kind": "link"}, key="port", state="state", cooldown=30)


def link(at: float, port: str, state: str) -> asnf.SyslogMessage:
    return msg(at, kind="link", port=port, state=state)


def changes(rule: asnf.EventRule, *messages: asnf.SyslogMessage) -> list[tuple[str | None, ...]]:
    return [(e.key, e.state) for e in asnf.EventDetector([rule]).feed(messages)]


def test_every_change_of_state_is_an_event_whatever_the_cooldown() -> None:
    lines = [link(1000.0 + n, "p1", s) for n, s in enumerate(["down", "up", "down"])]
    assert changes(LINK, *lines) == [("p1", "down"), ("p1", "up"), ("p1", "down")]


def test_the_same_state_again_is_quiet_for_the_cooldown() -> None:
    lines = [link(1000.0, "p1", "down"), link(1010.0, "p1", "down"), link(1031.0, "p1", "down")]
    assert changes(LINK, *lines) == [("p1", "down"), ("p1", "down")]


def test_each_key_keeps_its_own_state() -> None:
    lines = [link(1000.0, "p1", "down"), link(1001.0, "p2", "down"), link(1002.0, "p1", "down")]
    assert changes(LINK, *lines) == [("p1", "down"), ("p2", "down")]


def test_a_message_without_a_state_counts_as_without_one() -> None:
    lines = [link(1000.0, "p1", "down"), msg(1001.0, kind="link", port="p1")]
    assert changes(LINK, *lines) == [("p1", "down")]


def test_key_and_state_can_be_read_by_a_function() -> None:
    def word(n: int) -> asnf.ValueOf:
        return lambda message: message.msg.split()[n] if len(message.msg.split()) > n else None

    rule = asnf.EventRule("text", key=word(0), state=word(1), cooldown=30)
    lines = [msg(1000.0 + n, text) for n, text in enumerate(["a on", "a off", "a on", "b on"])]
    assert changes(rule, *lines) == [("a", "on"), ("a", "off"), ("a", "on"), ("b", "on")]


def test_a_change_held_back_by_the_limit_is_due_once_there_is_room() -> None:
    # Eleven changes in eleven seconds, the last one down; a limit of ten
    # a minute (found by the prototype integration: the last change waited
    # for a line of its state, which for a gateway can take hours).
    detector = asnf.EventDetector([replace(LINK, max_per_minute=10)])
    states = ["down", "up"] * 5 + ["down"]
    events = detector.feed([link(1000.0 + n, "p1", s) for n, s in enumerate(states)])
    assert [e.state for e in events][-1] == "up"
    assert detector.limited == 1
    assert detector.due(1030.0) == []  # the minute is still full
    assert detector.prune(1100.0) == 0  # the held change keeps its group
    late = detector.due(1060.5)
    assert [(e.key, e.state, e.previous) for e in late] == [("p1", "down", "up")]
    assert detector.due(1200.0) == []
    assert detector.limited == 1


def test_returning_to_the_reported_state_drops_the_held_change() -> None:
    detector = asnf.EventDetector([replace(LINK, max_per_minute=1)])
    assert len(detector.feed([link(1000.0, "p1", "down")])) == 1
    assert detector.feed([link(1001.0, "p1", "up"), link(1002.0, "p1", "down")]) == []
    assert detector.due(1100.0) == []


def test_events_say_the_state_before() -> None:
    lines = [link(1000.0 + n, "p1", s) for n, s in enumerate(["down", "up", "up"])]
    lines.append(link(1100.0, "p1", "up"))  # after the cooldown: a repeat
    events = asnf.EventDetector([LINK]).feed(lines)
    assert [(e.state, e.previous) for e in events] == [
        ("down", None),
        ("up", "down"),
        ("up", "up"),
    ]


def test_a_change_held_back_by_the_limit_comes_with_the_next_line() -> None:
    rule = replace(LINK, max_per_minute=1)
    lines = [link(1000.0, "p1", "down"), link(1001.0, "p1", "up"), link(1070.0, "p1", "up")]
    assert changes(rule, *lines) == [("p1", "down"), ("p1", "up")]


def test_a_state_rule_takes_one_message_per_event() -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.EventRule("x", state="state", count=2, within=10)
    assert raised.value.field == "state"
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.EventRule("x", state="@nope")
    assert raised.value.field == "state"


def test_a_rule_without_state_reports_none() -> None:
    assert changes(replace(LINK, state=None), link(1000.0, "p1", "down")) == [("p1", None)]


def test_prune_keeps_the_state_a_key_reported() -> None:
    """After a prune, the same state again is a repeat, not a change."""
    det = asnf.EventDetector([LINK])
    assert [(e.state, e.previous) for e in det.feed([link(1000.0, "p1", "down")])] == [
        ("down", None)
    ]
    assert det.prune(5000.0) == 0
    assert [e.previous for e in det.feed([link(5001.0, "p1", "down")])] == ["down"]
    assert [(e.state, e.previous) for e in det.feed([link(5002.0, "p1", "up")])] == [("up", "down")]
