"""SyslogAggregator: messages per severity, per sender and per field value."""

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
from aio_syslog_netflow._syslog.message import decode_syslog
from aio_syslog_netflow._syslog_aggregate import MAX_FIELD_NAME, MAX_FIELDS, MAX_VALUE

S = asnf.Severity
A, B, C = "192.0.2.1", "192.0.2.2", "198.51.100.3"


def _base() -> asnf.SyslogMessage:
    message, _ = decode_syslog(
        b"<14>1 2026-12-12T10:00:00Z fw app 42 ID7 - hi",
        source=A,
        transport=asnf.Transport.UDP,
        received_at=1e9,
        zone=UTC,
    )
    return message


BASE = _base()


def msg(
    source: str = A,
    severity: asnf.Severity | None = S.INFO,
    **fields: str,
) -> asnf.SyslogMessage:
    return replace(BASE, source=source, severity=severity, fields=MappingProxyType(fields))


class Clock:
    def __init__(self, now: float = 1000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


def test_an_empty_window() -> None:
    clock = Clock()
    agg = asnf.SyslogAggregator(clock=clock)
    clock.now += 60
    summary = agg.rotate()
    assert (summary.start, summary.end, summary.seconds) == (1000.0, 1060.0, 60.0)
    assert (summary.messages, summary.severities, summary.senders) == (0, (), ())
    assert (summary.other_senders, summary.fields, summary.losses) == (0, (), {})
    assert summary.per_second(30) == 0.5
    assert not summary.incomplete


def test_severities_and_senders_are_counted() -> None:
    agg = asnf.SyslogAggregator()
    agg.add(
        [
            msg(A, S.ERROR),
            msg(A, S.INFO),
            msg(A, S.INFO),
            msg(B, None),
            msg(B, S.WARNING),
            msg(C, S.EMERGENCY),
        ]
    )
    summary = agg.summary()
    assert summary.messages == 6
    assert summary.severities == (
        asnf.SeverityCount(S.EMERGENCY, 1),
        asnf.SeverityCount(S.ERROR, 1),
        asnf.SeverityCount(S.WARNING, 1),
        asnf.SeverityCount(S.INFO, 2),
        asnf.SeverityCount(None, 1),
    )
    assert summary.senders == (
        asnf.SenderTotals(A, 3, (asnf.SeverityCount(S.ERROR, 1), asnf.SeverityCount(S.INFO, 2))),
        asnf.SenderTotals(B, 2, (asnf.SeverityCount(S.WARNING, 1), asnf.SeverityCount(None, 1))),
        asnf.SenderTotals(C, 1, (asnf.SeverityCount(S.EMERGENCY, 1),)),
    )
    assert [s.worst for s in summary.senders] == [S.ERROR, S.WARNING, S.EMERGENCY]
    assert summary.top_senders(1) == summary.senders[:1]
    assert summary.top_senders(-1) == ()


def test_a_sender_without_severities_has_no_worst() -> None:
    agg = asnf.SyslogAggregator()
    agg.add([msg(A, None)])
    assert agg.summary().senders[0].worst is None


def test_ties_are_broken_by_name() -> None:
    agg = asnf.SyslogAggregator(fields=["k"])
    agg.add([msg(B, k="y"), msg(A, k="x")])
    summary = agg.summary()
    assert [s.source for s in summary.senders] == [A, B]
    values = summary.field("k")
    assert values is not None
    assert [v.value for v in values.values] == ["x", "y"]


def test_field_values_are_counted_and_missing_ones_too() -> None:
    agg = asnf.SyslogAggregator(fields=["log_type", "src_ip", "@app_name", "@msgid"])
    agg.add(
        [
            msg(log_type="Firewall", src_ip="192.0.2.10"),
            msg(log_type="Firewall"),
            msg(log_type="Event"),
        ]
    )
    summary = agg.summary()
    log_type = summary.field("log_type")
    assert log_type == asnf.FieldValues(
        "log_type", (asnf.ValueCount("Firewall", 2), asnf.ValueCount("Event", 1)), 0, 0
    )
    assert log_type.top(1) == (asnf.ValueCount("Firewall", 2),)
    assert summary.field("src_ip") == asnf.FieldValues(
        "src_ip", (asnf.ValueCount("192.0.2.10", 1),), 0, 2
    )
    # Read from the message itself, not from its fields.
    assert summary.field("@app_name") == asnf.FieldValues(
        "@app_name", (asnf.ValueCount("app", 3),), 0, 0
    )
    assert summary.field("@msgid") == asnf.FieldValues("@msgid", (asnf.ValueCount("ID7", 3),), 0, 0)
    assert summary.field("nope") is None


def test_long_values_are_cut() -> None:
    agg = asnf.SyslogAggregator(fields=["k"])
    agg.add([msg(k="x" * (MAX_VALUE + 5)), msg(k="x" * MAX_VALUE)])
    values = agg.summary().field("k")
    assert values is not None
    assert values.values == (asnf.ValueCount("x" * MAX_VALUE, 2),)


def test_full_tables_fold_the_least_frequent_tenth() -> None:
    agg = asnf.SyslogAggregator(fields=["k"], max_senders=MIN_ENTRIES, max_values=MIN_ENTRIES)
    big = [msg(f"192.0.2.{n}", k=f"v{n}") for n in range(MIN_ENTRIES) for _ in range(n + 2)]
    agg.add(big)
    agg.add([msg("198.51.100.1", k="new")])
    summary = agg.summary()
    # One sender (the least frequent, 2 messages) went into other.
    assert len(summary.senders) == MIN_ENTRIES
    assert summary.other_senders == 2
    assert "192.0.2.0" not in {s.source for s in summary.senders}
    values = summary.field("k")
    assert values is not None
    assert values.other == 2
    assert len(values.values) == MIN_ENTRIES
    total = sum(s.messages for s in summary.senders) + summary.other_senders
    assert total == summary.messages == len(big) + 1


def test_folding_takes_a_tenth_of_a_large_table() -> None:
    agg = asnf.SyslogAggregator(fields=["k"], max_senders=40, max_values=40)
    agg.add([msg(f"192.0.2.{n}", k=f"v{n}") for n in range(41)])
    summary = agg.summary()
    assert (len(summary.senders), summary.other_senders) == (37, 4)
    values = summary.field("k")
    assert values is not None
    assert (len(values.values), values.other) == (37, 4)


def test_batches_bring_their_losses() -> None:
    agg = asnf.SyslogAggregator()
    agg.add(asnf.Batch((msg(),), MappingProxyType({"oversize": 2, "ring_full": 1})))
    agg.add(asnf.Batch((), MappingProxyType({"oversize": 3})))
    summary = agg.summary()
    assert summary.losses == {"oversize": 5, "ring_full": 1}
    assert summary.incomplete
    with pytest.raises(TypeError):
        summary.losses["x"] = 1  # type: ignore[index]
    for again in (pickle.loads(pickle.dumps(summary)), copy.deepcopy(summary)):  # noqa: S301 -- our own object
        assert again == summary
    with pytest.raises(TypeError):
        hash(summary)


def test_a_window_of_no_length_has_no_rate() -> None:
    clock = Clock()
    agg = asnf.SyslogAggregator(clock=clock)
    assert agg.summary().per_second(5) is None


def test_source_and_msg_are_the_messages_own() -> None:
    agg = asnf.SyslogAggregator(fields=("@source", "@msg"))
    agg.add([msg(A), msg(B), replace(msg(A), msg="x" * 300)])
    summary = agg.summary()
    source = summary.field("@source")
    text = summary.field("@msg")
    assert source is not None
    assert text is not None
    assert [(v.value, v.messages) for v in source.top(5)] == [(A, 2), (B, 1)]
    assert {len(v.value) for v in text.top(5)} == {2, 256}
    assert (source.missing, text.missing) == (0, 0)


def test_a_value_that_is_not_text_counts_as_missing_and_sums_hold() -> None:
    agg = asnf.SyslogAggregator(fields=("k",))
    odd: dict[str, object] = {"k": 5}  # an integration's own message, say
    agg.add([msg(k="a"), replace(msg(), fields=MappingProxyType(odd))])  # type: ignore[arg-type]
    summary = agg.summary()
    assert summary.messages == 2
    assert sum(s.messages for s in summary.severities) == 2
    values = summary.field("k")
    assert values is not None
    assert (values.missing, [v.value for v in values.top(5)]) == (1, ["a"])


def test_rotate_starts_a_new_window_and_detach_builds_later() -> None:
    clock = Clock()
    agg = asnf.SyslogAggregator(fields=["k"], clock=clock)
    agg.add([msg(k="a")])
    clock.now += 10
    window = agg.detach()
    agg.add([msg(B, k="b")])
    first = window.summary()
    assert window.summary() is first
    assert (first.messages, first.end) == (1, 1010.0)
    clock.now += 5
    second = agg.rotate()
    assert (second.start, second.end, second.messages) == (1010.0, 1015.0, 1)
    assert second.senders[0].source == B
    assert agg.summary().messages == 0


def test_a_message_that_fails_keeps_the_count_consistent() -> None:
    agg = asnf.SyslogAggregator()

    def broken() -> object:
        yield msg()
        raise RuntimeError("bad source")

    with pytest.raises(RuntimeError):
        agg.add(broken())  # type: ignore[arg-type]
    summary = agg.summary()
    assert summary.messages == sum(c.messages for c in summary.severities) == 1


def test_the_window_uses_the_monotonic_clock_by_default() -> None:
    agg = asnf.SyslogAggregator()
    summary = agg.summary()
    assert summary.end >= summary.start


@pytest.mark.parametrize(
    ("options", "field", "text"),
    [
        ({"max_senders": MIN_ENTRIES - 1}, "max_senders", "15 is not between 16 and 16384"),
        ({"max_values": MAX_ENTRIES + 1}, "max_values", "16385 is not between 16 and 16384"),
        ({"max_values": True}, "max_values", "True is not between 16 and 16384"),
        ({"max_senders": 20.0}, "max_senders", "20.0 is not between 16 and 16384"),
        ({"fields": "log_type"}, "fields", "is a single string, not a list of field names"),
        ({"fields": ["a"] * 2}, "fields", "names a field twice"),
        ({"fields": [f"f{n}" for n in range(MAX_FIELDS + 1)]}, "fields", "name at most 16 fields"),
        ({"fields": [""]}, "fields", "'' is not a name of 1 to 64 characters"),
        ({"fields": [3]}, "fields", "3 is not a name of 1 to 64 characters"),
        ({"fields": ["x" * (MAX_FIELD_NAME + 1)]}, "fields", None),
    ],
)
def test_settings_are_checked(options: dict[str, object], field: str, text: str | None) -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.SyslogAggregator(**options)  # type: ignore[arg-type]
    assert raised.value.field == field
    if text is not None:
        assert raised.value.message == text


def test_settings_at_their_edges_and_read_back() -> None:
    names = [f"f{n}" for n in range(MAX_FIELDS - 1)] + ["x" * MAX_FIELD_NAME]
    agg = asnf.SyslogAggregator(fields=names, max_senders=MAX_ENTRIES, max_values=MIN_ENTRIES)
    assert (agg.fields, agg.max_senders, agg.max_values) == (tuple(names), MAX_ENTRIES, MIN_ENTRIES)
    default = asnf.SyslogAggregator()
    assert (default.fields, default.max_senders, default.max_values) == ((), 1024, 1024)


def test_summaries_copy_and_pickle() -> None:
    agg = asnf.SyslogAggregator(fields=["k"])
    agg.add([msg(k="a"), msg(B, None)])
    summary = agg.summary()
    assert pickle.loads(pickle.dumps(summary)) == summary  # noqa: S301 -- our own object
    assert copy.deepcopy(summary) == summary


@given(
    st.lists(
        st.tuples(
            st.sampled_from([A, B, C, "203.0.113.4"]),
            st.sampled_from([*S, None]),
            st.sampled_from(["a", "b", "c", None]),
        ),
        max_size=60,
    )
)
def test_counts_add_up(entries: list[tuple[str, asnf.Severity | None, str | None]]) -> None:
    agg = asnf.SyslogAggregator(fields=["k"], max_senders=MIN_ENTRIES, max_values=MIN_ENTRIES)
    agg.add(
        msg(source, severity, **({} if value is None else {"k": value}))
        for source, severity, value in entries
    )
    summary = agg.summary()
    assert summary.messages == len(entries)
    assert sum(c.messages for c in summary.severities) == len(entries)
    assert sum(s.messages for s in summary.senders) + summary.other_senders == len(entries)
    for sender in summary.senders:
        assert sum(c.messages for c in sender.severities) == sender.messages
    values = summary.field("k")
    assert values is not None
    assert sum(v.messages for v in values.values) + values.other + values.missing == len(entries)


def test_folding_goes_by_count_not_by_name_or_order() -> None:
    agg = asnf.SyslogAggregator(fields=["k"], max_senders=MIN_ENTRIES, max_values=MIN_ENTRIES)
    # The last sender and value, by name and by arrival, are the rarest.
    agg.add(
        msg(f"192.0.2.{n + 10}", k=f"v{n + 10}")
        for n in range(MIN_ENTRIES)
        for _ in range(MIN_ENTRIES + 2 - n)
    )
    agg.add([msg("198.51.100.1", k="new")])
    summary = agg.summary()
    rarest = f"192.0.2.{MIN_ENTRIES + 9}"
    assert rarest not in {s.source for s in summary.senders}
    values = summary.field("k")
    assert values is not None
    assert f"v{MIN_ENTRIES + 9}" not in {v.value for v in values.values}
    assert (summary.other_senders, values.other) == (3, 3)


def test_senders_rank_by_messages_not_by_address() -> None:
    agg = asnf.SyslogAggregator()
    agg.add([msg("192.0.2.1"), msg("192.0.2.2"), msg("192.0.2.2")])
    summary = agg.summary()
    assert [s.source for s in summary.senders] == ["192.0.2.2", "192.0.2.1"]


def test_a_window_shorter_than_a_second_has_a_rate() -> None:
    clock = Clock()
    agg = asnf.SyslogAggregator(clock=clock)
    agg.add([msg()])
    clock.now += 0.5
    assert agg.rotate().per_second(1) == 2.0  # noqa: PLR2004


@pytest.mark.parametrize("severity", [-1, 8, 9])
def test_a_severity_outside_0_to_7_counts_as_none_and_sums_hold(severity: int) -> None:
    agg = asnf.SyslogAggregator()
    agg.add([msg(severity=severity), msg()])  # type: ignore[arg-type]
    summary = agg.summary()
    assert summary.messages == sum(s.messages for s in summary.senders) == 2  # noqa: PLR2004
    assert sum(s.messages for s in summary.severities) == 2  # noqa: PLR2004
    assert [s.severity for s in summary.severities] == [S.INFO, None]


def test_a_field_named_like_an_attribute_is_counted_as_the_field() -> None:
    agg = asnf.SyslogAggregator(fields=("app_name", "@app_name"))
    agg.add([msg(app_name="DNS")])
    summary = agg.summary()
    field = summary.field("app_name")
    assert field is not None
    assert [(v.value, v.messages) for v in field.top(1)] == [("DNS", 1)]


def test_an_unknown_at_name_is_refused() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.SyslogAggregator(fields=("@nope",))
    assert caught.value.field == "fields"
