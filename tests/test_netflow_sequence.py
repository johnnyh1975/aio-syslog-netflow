"""Missing flows from NetFlow sequence numbers."""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._netflow.sequence import (
    MAX_GAP,
    REORDER_WINDOW,
    Gap,
    SequenceTracker,
)

A, B = "192.0.2.1", "192.0.2.2"


def test_the_first_export_of_an_exporter_misses_nothing() -> None:
    assert SequenceTracker().observe(A, 0, 123_456, 30) == Gap()


def test_consecutive_exports_miss_nothing() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 30, 5) == Gap()
    assert tracker.observe(A, 0, 35, 1) == Gap()


def test_a_gap_is_the_number_of_flows_missing() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 90, 30) == Gap(missing=60)
    assert tracker.observe(A, 0, 120, 30) == Gap()


def test_sequence_numbers_wrap_at_two_to_the_32() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 2**32 - 10, 10)
    assert tracker.observe(A, 0, 0, 30) == Gap()
    other = SequenceTracker()
    other.observe(A, 0, 2**32 - 10, 5)
    assert other.observe(A, 0, 3, 1) == Gap(missing=8)


def test_a_late_export_is_out_of_order_and_moves_nothing() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 60, 30) == Gap(missing=30)
    assert tracker.observe(A, 0, 30, 30) == Gap(out_of_order=True)
    assert tracker.observe(A, 0, 90, 30) == Gap()


def test_the_edges_of_gap_and_reordering() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 0)
    assert tracker.observe(A, 0, MAX_GAP, 0) == Gap(missing=MAX_GAP)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW, 0) == Gap(out_of_order=True)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW - 1, 0) == Gap(restarted=True)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW - 1 + MAX_GAP + 1, 0) == Gap(
        restarted=True
    )


def test_a_restarted_exporter_starts_over_without_a_loss() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 50_000, 30)
    assert tracker.observe(A, 0, 0, 30) == Gap(restarted=True)
    assert tracker.observe(A, 0, 30, 30) == Gap()


def test_exporters_and_domains_are_tracked_apart() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 30)
    tracker.observe(A, 1, 1_000, 30)
    tracker.observe(B, 0, 5_000, 30)
    assert tracker.observe(A, 0, 30, 1) == Gap()
    assert tracker.observe(A, 1, 1_030, 1) == Gap()
    assert tracker.observe(B, 0, 5_040, 1) == Gap(missing=10)
    assert len(tracker) == 3


def test_the_exporter_heard_from_least_recently_is_forgotten() -> None:
    tracker = SequenceTracker(limit=2)
    tracker.observe(A, 0, 0, 1)
    tracker.observe(B, 0, 0, 1)
    tracker.observe(A, 0, 1, 1)  # A is now the more recent
    tracker.observe("192.0.2.3", 0, 0, 1)  # B goes
    assert (len(tracker), tracker.evicted) == (2, 1)
    assert tracker.observe(A, 0, 3, 1) == Gap(missing=1)  # A was kept
    assert tracker.observe(B, 0, 500, 1) == Gap()  # B starts over
    assert tracker.evicted == 2


@given(st.integers(0, 2**32 - 1), st.lists(st.integers(1, 30), min_size=1, max_size=50))
def test_an_unbroken_stream_never_misses_a_flow(start: int, counts: list[int]) -> None:
    tracker = SequenceTracker()
    sequence = start
    for count in counts:
        assert tracker.observe(A, 0, sequence, count) == Gap()
        sequence = (sequence + count) % 2**32


@given(
    st.integers(0, 2**32 - 1),
    st.lists(st.tuples(st.integers(1, 30), st.booleans()), min_size=1, max_size=50),
)
def test_dropped_exports_are_counted_exactly(start: int, exports: list[tuple[int, bool]]) -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, start, 0)
    sequence, missing, dropped = start, 0, 0
    for count, delivered in exports:
        if delivered:
            missing += tracker.observe(A, 0, sequence, count).missing
        else:
            dropped += count
        sequence = (sequence + count) % 2**32
    tracker_after = tracker.observe(A, 0, sequence, 0)
    assert missing + tracker_after.missing == dropped
