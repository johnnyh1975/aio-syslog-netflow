"""Missing flows from NetFlow sequence numbers."""

from __future__ import annotations

from functools import partial

from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._netflow.sequence import (
    LEARN_AFTER,
    MAX_DOMAINS_PER_ADDRESS,
    MAX_GAP,
    OPEN_GAPS,
    REORDER_WINDOW,
    Gap,
    Numbering,
    SequenceTracker,
)

A, B = "192.0.2.1", "192.0.2.2"
G = partial(Gap, numbering=Numbering.FLOWS)


def flows() -> SequenceTracker:
    """A tracker told that exporters number flows, as v5 specifies."""
    return SequenceTracker(numbering=Numbering.FLOWS)


def test_the_first_export_of_an_exporter_misses_nothing() -> None:
    assert flows().observe(A, 0, 123_456, 30) == G()


def test_consecutive_exports_miss_nothing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 30, 5) == G()
    assert tracker.observe(A, 0, 35, 1) == G()


def test_a_gap_is_the_number_of_flows_missing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 90, 30) == G(missing=60)
    assert tracker.observe(A, 0, 120, 30) == G()


def test_sequence_numbers_wrap_at_two_to_the_32() -> None:
    tracker = flows()
    tracker.observe(A, 0, 2**32 - 10, 10)
    assert tracker.observe(A, 0, 0, 30) == G()
    other = flows()
    other.observe(A, 0, 2**32 - 10, 5)
    assert other.observe(A, 0, 3, 1) == G(missing=8)


def test_a_late_export_recovers_the_flows_counted_missing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 30)
    assert tracker.observe(A, 0, 60, 30) == G(missing=30)
    assert tracker.observe(A, 0, 30, 30) == G(recovered=30, out_of_order=True)
    assert tracker.observe(A, 0, 90, 30) == G()


def test_a_duplicate_recovers_nothing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 30)
    tracker.observe(A, 0, 30, 30)
    assert tracker.observe(A, 0, 0, 30) == G(out_of_order=True)


def test_late_exports_fill_a_gap_piece_by_piece() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 10)
    assert tracker.observe(A, 0, 40, 10) == G(missing=30)  # 10 to 39
    assert tracker.observe(A, 0, 20, 10) == G(recovered=10, out_of_order=True)
    assert tracker.observe(A, 0, 10, 10) == G(recovered=10, out_of_order=True)
    tracker.observe(A, 0, 50, 10)  # back in step
    assert tracker.observe(A, 0, 30, 15) == G(recovered=10, out_of_order=True)
    tracker.observe(A, 0, 60, 10)
    assert tracker.observe(A, 0, 30, 10) == G(out_of_order=True)  # already filled


def test_a_gap_across_the_wrap_can_be_filled() -> None:
    tracker = flows()
    tracker.observe(A, 0, 2**32 - 20, 10)
    assert tracker.observe(A, 0, 5, 1) == G(missing=15)
    assert tracker.observe(A, 0, 2**32 - 5, 8) == G(recovered=8, out_of_order=True)


def test_only_the_latest_gaps_are_remembered() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 1)
    for i in range(OPEN_GAPS + 1):
        tracker.observe(A, 0, 10 * (i + 1), 1)  # a gap of 9 before each
    assert tracker.observe(A, 0, 1, 1) == G(out_of_order=True)  # first gap forgotten
    assert tracker.observe(A, 0, 11, 1) == G(recovered=1, out_of_order=True)


def test_three_exports_in_a_row_behind_are_a_restart() -> None:
    tracker = flows()
    for sequence in range(0, 150, 30):
        tracker.observe(A, 0, sequence, 30)
    assert tracker.observe(A, 0, 0, 30) == G(out_of_order=True)
    assert tracker.observe(A, 0, 30, 30) == G(out_of_order=True)
    assert tracker.observe(A, 0, 60, 30) == G(restarted=True)
    assert tracker.observe(A, 0, 90, 30) == G()
    assert tracker.observe(A, 0, 150, 30) == G(missing=30)


def test_an_export_in_step_ends_a_streak_behind() -> None:
    tracker = flows()
    tracker.observe(A, 0, 100, 10)
    tracker.observe(A, 0, 90, 1)
    tracker.observe(A, 0, 91, 1)
    assert tracker.observe(A, 0, 110, 10) == G()
    assert tracker.observe(A, 0, 92, 1) == G(out_of_order=True)


def test_the_edges_of_gap_and_reordering() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 0)
    assert tracker.observe(A, 0, MAX_GAP, 0) == G(missing=MAX_GAP)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW, 0) == G(out_of_order=True)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW - 1, 0) == G(restarted=True)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW - 1 + MAX_GAP + 1, 0) == G(restarted=True)


def test_a_restarted_exporter_starts_over_without_a_loss() -> None:
    tracker = flows()
    tracker.observe(A, 0, 50_000, 30)
    assert tracker.observe(A, 0, 0, 30) == G(restarted=True)
    assert tracker.observe(A, 0, 30, 30) == G()


def test_exporters_and_domains_are_tracked_apart() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 30)
    tracker.observe(A, 1, 1_000, 30)
    tracker.observe(B, 0, 5_000, 30)
    assert tracker.observe(A, 0, 30, 1) == G()
    assert tracker.observe(A, 1, 1_030, 1) == G()
    assert tracker.observe(B, 0, 5_040, 1) == G(missing=10)
    assert len(tracker) == 3


def test_the_exporter_heard_from_least_recently_is_forgotten() -> None:
    tracker = SequenceTracker(limit=2, numbering=Numbering.FLOWS)
    tracker.observe(A, 0, 0, 1)
    tracker.observe(B, 0, 0, 1)
    tracker.observe(A, 0, 1, 1)  # A is now the more recent
    tracker.observe("192.0.2.3", 0, 0, 1)  # B goes
    assert (len(tracker), tracker.evicted) == (2, 1)
    assert tracker.observe(A, 0, 3, 1) == G(missing=1)  # A was kept
    assert tracker.observe(B, 0, 500, 1) == G()  # B starts over
    assert tracker.evicted == 2


def test_one_address_cannot_push_other_exporters_out() -> None:
    tracker = flows()
    tracker.observe(B, 0, 0, 1)
    for domain in range(MAX_DOMAINS_PER_ADDRESS + 5):
        tracker.observe(A, domain, 0, 1)
    assert len(tracker) == MAX_DOMAINS_PER_ADDRESS + 1
    assert tracker.evicted == 5
    assert tracker.observe(B, 0, 1, 1) == G()  # still known
    assert tracker.observe(A, 0, 1, 1) == G()  # the oldest domain of A was forgotten
    assert tracker.observe(A, MAX_DOMAINS_PER_ADDRESS + 4, 1, 1) == G()


@given(st.integers(0, 2**32 - 1), st.lists(st.integers(1, 30), min_size=1, max_size=50))
def test_an_unbroken_stream_never_misses_a_flow(start: int, counts: list[int]) -> None:
    tracker = flows()
    sequence = start
    for count in counts:
        assert tracker.observe(A, 0, sequence, count) == G()
        sequence = (sequence + count) % 2**32


@given(
    st.integers(0, 2**32 - 1),
    st.lists(st.tuples(st.integers(1, 30), st.booleans()), min_size=1, max_size=50),
)
def test_dropped_exports_are_counted_exactly(start: int, exports: list[tuple[int, bool]]) -> None:
    tracker = flows()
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


# --- learning the rule ------------------------------------------------------


def test_nothing_is_reported_while_the_rule_is_learned() -> None:
    tracker = SequenceTracker()
    assert tracker.observe(A, 0, 0, 10) == Gap()
    assert tracker.observe(A, 0, 500, 10) == Gap()  # would be a gap under either rule
    assert (tracker.numbering(A, 0), tracker.learning) == (None, 1)


def test_an_exporter_numbering_flows_is_learned() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 100, 10)
    assert tracker.observe(A, 0, 110, 5) == Gap()
    assert tracker.observe(A, 0, 115, 7) == G()  # learned with this export
    assert (tracker.numbering(A, 0), tracker.learning) == (Numbering.FLOWS, 0)
    assert tracker.observe(A, 0, 142, 3) == G(missing=20)


def test_an_exporter_numbering_exports_is_learned() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 7, 10)
    assert tracker.observe(A, 0, 8, 30) == Gap()
    assert tracker.observe(A, 0, 9, 2) == Gap(numbering=Numbering.EXPORTS)
    assert tracker.numbering(A, 0) is Numbering.EXPORTS
    assert tracker.observe(A, 0, 10, 30) == Gap(numbering=Numbering.EXPORTS)
    assert tracker.observe(A, 0, 13, 30) == Gap(missing=2, numbering=Numbering.EXPORTS)
    # Late exports fill the gap one export at a time, whatever they carry.
    assert tracker.observe(A, 0, 11, 30) == Gap(
        recovered=1, out_of_order=True, numbering=Numbering.EXPORTS
    )


def test_exports_of_one_flow_teach_nothing() -> None:
    tracker = SequenceTracker()
    for sequence in range(10):
        tracker.observe(A, 0, sequence, 1)
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 10, 4)
    tracker.observe(A, 0, 14, 1)  # fits flows, once
    tracker.observe(A, 0, 15, 2)  # after an export of one flow: fits both
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 17, 3)  # fits flows, twice
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_an_export_that_fits_no_rule_starts_the_count_again() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 10)
    tracker.observe(A, 0, 10, 10)  # flows, once
    tracker.observe(A, 0, 50, 10)  # neither: a loss or a restart
    tracker.observe(A, 0, 60, 10)  # flows, once again
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 70, 10)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_rule_contradicted_before_it_is_believed_is_replaced() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 10)
    tracker.observe(A, 0, 1, 10)  # exports
    tracker.observe(A, 0, 11, 10)  # flows
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 21, 10)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_restarted_exporter_keeps_its_rule() -> None:
    tracker = SequenceTracker()
    for sequence in (100, 101, 102):
        tracker.observe(A, 0, sequence, 5)
    assert tracker.observe(A, 0, 50_000_000, 5) == Gap(restarted=True, numbering=Numbering.EXPORTS)
    assert tracker.observe(A, 0, 50_000_002, 5) == Gap(missing=1, numbering=Numbering.EXPORTS)


def test_learning_takes_as_many_exports_as_promised() -> None:
    tracker = SequenceTracker()
    sequence = 0
    for _ in range(LEARN_AFTER):
        tracker.observe(A, 0, sequence, 2)
        sequence += 2
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, sequence, 2)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


@given(
    st.sampled_from(Numbering),
    st.integers(0, 2**32 - 1),
    st.lists(st.tuples(st.integers(1, 30), st.booleans()), min_size=1, max_size=60),
)
def test_a_learned_rule_is_the_exporters_rule(
    rule: Numbering, start: int, exports: list[tuple[int, bool]]
) -> None:
    tracker = SequenceTracker()
    sequence = start
    for count, delivered in exports:
        if delivered:
            tracker.observe(A, 0, sequence, count)
        sequence = (sequence + (count if rule is Numbering.FLOWS else 1)) % 2**32
    assert tracker.numbering(A, 0) in (None, rule)
