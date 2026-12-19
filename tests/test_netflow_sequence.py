"""Missing flows from NetFlow sequence numbers."""

from __future__ import annotations

from functools import partial

from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._netflow.sequence import (
    KEEP_HEARD,
    LEARN_AFTER,
    LEARN_AFTER_SAME_COUNT,
    MAX_DOMAINS_PER_ADDRESS,
    MAX_GAP,
    OPEN_GAPS,
    RELEARN_AFTER,
    REORDER_WINDOW,
    Gap,
    Numbering,
    SequenceTracker,
    _fill,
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
    # Far jumps are believed once the next export follows on from them.
    assert tracker.observe(A, 0, MAX_GAP, 0) == G()
    assert tracker.observe(A, 0, MAX_GAP, 0) == G(missing=MAX_GAP)
    assert tracker.observe(A, 0, MAX_GAP - REORDER_WINDOW, 0) == G(out_of_order=True)
    back = MAX_GAP - REORDER_WINDOW - 1
    assert tracker.observe(A, 0, back, 0) == G()
    assert tracker.observe(A, 0, back, 0) == G(restarted=True)
    assert tracker.observe(A, 0, back + MAX_GAP + 1, 0) == G()
    assert tracker.observe(A, 0, back + MAX_GAP + 1, 0) == G(restarted=True)


def test_a_restarted_exporter_starts_over_without_a_loss() -> None:
    tracker = flows()
    tracker.observe(A, 0, 50_000, 30)
    assert tracker.observe(A, 0, 0, 30) == G()
    assert tracker.observe(A, 0, 30, 30) == G(restarted=True)
    assert tracker.observe(A, 0, 60, 30) == G()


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


def test_an_exporter_with_a_learned_numbering_is_forgotten_last() -> None:
    tracker = SequenceTracker(limit=2)
    # A follows its own numbering long enough to have it learned.
    for n in range(LEARN_AFTER_SAME_COUNT + 1):
        tracker.observe(A, 0, n * 10, 10)
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    tracker.observe(B, 0, 0, 10)  # one export: unproven
    # A newcomer evicts B, although A was heard from longer ago.
    tracker.observe("192.0.2.3", 0, 0, 10)
    assert tracker.evicted == 1
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    assert tracker.observe(A, 0, (LEARN_AFTER_SAME_COUNT + 1) * 10, 10) == G(
        numbering=Numbering.FLOWS
    )
    # With only learned exporters left, the least recent one goes.
    for n in range(LEARN_AFTER_SAME_COUNT + 1):
        tracker.observe("192.0.2.3", 0, n * 10 + 10, 10)
    tracker.observe("192.0.2.4", 0, 0, 10)
    assert tracker.numbering(A, 0) is None
    assert tracker.numbering("192.0.2.3", 0) is Numbering.FLOWS


def test_one_address_cannot_push_other_exporters_out() -> None:
    tracker = flows()
    tracker.observe(B, 0, 0, 1)
    for domain in range(MAX_DOMAINS_PER_ADDRESS + 5):
        tracker.observe(A, domain, 0, 1)
    assert len(tracker) == MAX_DOMAINS_PER_ADDRESS + 1
    assert tracker.evicted == 0
    assert tracker.crowded == 5
    assert tracker.observe(B, 0, 1, 1) == G()  # still known
    assert tracker.observe(A, 0, 1, 1) == G()  # A's own domains stay known too
    assert tracker.observe(A, MAX_DOMAINS_PER_ADDRESS + 4, 1, 1).crowded


def test_an_address_keeps_at_most_its_quota_of_domains() -> None:
    tracker = flows()
    for domain in range(MAX_DOMAINS_PER_ADDRESS + 5):
        gap = tracker.observe(A, domain, 0, 1, at=0.0)
        assert gap.crowded is (domain >= MAX_DOMAINS_PER_ADDRESS)
    assert len(tracker) == MAX_DOMAINS_PER_ADDRESS
    assert tracker.crowded == 5
    # One silent for KEEP_HEARD makes room, the longest silent first.
    for domain in range(1, MAX_DOMAINS_PER_ADDRESS):
        tracker.observe(A, domain, 1, 1, at=KEEP_HEARD - 1)
    assert not tracker.observe(A, 99, 0, 1, at=KEEP_HEARD).crowded
    assert tracker.numbering(A, 0) is None
    assert tracker.numbering(A, 99) is Numbering.FLOWS


def test_new_domains_of_its_address_do_not_push_out_a_real_exporter() -> None:
    tracker = SequenceTracker()
    sequence = 0
    tracker.observe(A, 0, sequence, 2, at=0.0)  # its very first export
    sequence += 2
    crowded = 0
    for round_ in range(1, 40):
        for domain in range(1, 3):
            crowded += tracker.observe(A, 1000 * round_ + domain, 0, 1, at=float(round_)).crowded
        lost = 7 if round_ > 20 else 0
        gap = tracker.observe(A, 0, sequence + lost, 3 + round_ % 2, at=float(round_))
        assert gap.missing == lost, round_
        sequence += lost + 3 + round_ % 2
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    assert crowded > 0  # the flood shows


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

E = partial(Gap, numbering=Numbering.EXPORTS)


def teach(tracker: SequenceTracker, rule: Numbering, start: int = 0, exporter: str = A) -> int:
    """Exports of 2, 3, 4 and 5 flows, numbered by ``rule``; the rule is
    known afterwards. Returns the next sequence number."""
    sequence = start
    for count in (2, 3, 4, 5):
        tracker.observe(exporter, 0, sequence, count)
        sequence += count if rule is Numbering.FLOWS else 1
    assert tracker.numbering(exporter, 0) is rule
    return sequence


def test_nothing_is_reported_while_the_rule_is_learned() -> None:
    tracker = SequenceTracker()
    assert tracker.observe(A, 0, 0, 10) == Gap()
    assert tracker.observe(A, 0, 500, 10) == Gap()  # would be a gap under either rule
    assert (tracker.numbering(A, 0), tracker.learning) == (None, 1)


def test_an_exporter_numbering_flows_is_learned() -> None:
    tracker = SequenceTracker()
    for sequence, count in ((100, 10), (110, 5), (115, 7)):
        assert tracker.observe(A, 0, sequence, count) == Gap()
    assert tracker.observe(A, 0, 122, 3) == G()  # learned with this export
    assert (tracker.numbering(A, 0), tracker.learning) == (Numbering.FLOWS, 0)
    assert tracker.observe(A, 0, 145, 3) == G(missing=20)


def test_an_exporter_numbering_exports_is_learned() -> None:
    tracker = SequenceTracker()
    for sequence, count in ((7, 10), (8, 30), (9, 2)):
        assert tracker.observe(A, 0, sequence, count) == Gap()
    assert tracker.observe(A, 0, 10, 30) == E()
    assert tracker.numbering(A, 0) is Numbering.EXPORTS
    assert tracker.observe(A, 0, 11, 30) == E()
    assert tracker.observe(A, 0, 14, 30) == E(missing=2)
    # Late exports fill the gap one export at a time, whatever they carry.
    assert tracker.observe(A, 0, 12, 30) == E(recovered=1, out_of_order=True)


def test_exports_after_one_of_fewer_than_two_flows_teach_nothing() -> None:
    tracker = SequenceTracker()
    for sequence in range(10):
        tracker.observe(A, 0, sequence, 1)
    tracker.observe(A, 0, 10, 0)
    tracker.observe(A, 0, 11, 4)  # after no flows: a lost one-flow export looks like this
    assert tracker.numbering(A, 0) is None
    for sequence, count in ((15, 2), (17, 3), (20, 4)):
        tracker.observe(A, 0, sequence, count)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_an_export_that_fits_no_rule_starts_the_count_again() -> None:
    tracker = SequenceTracker()
    for sequence, count in ((0, 10), (10, 20), (30, 10), (90, 10), (100, 20)):
        tracker.observe(A, 0, sequence, count)  # 90 fits neither: a loss or a restart
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 120, 10)
    tracker.observe(A, 0, 130, 10)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_rule_contradicted_before_it_is_believed_is_replaced() -> None:
    tracker = SequenceTracker()
    for sequence, count in ((0, 10), (1, 20), (2, 10)):  # exports, twice
        tracker.observe(A, 0, sequence, count)
    for sequence, count in ((12, 5), (17, 6)):  # flows, twice
        tracker.observe(A, 0, sequence, count)
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, 23, 6)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_regular_losses_with_a_constant_count_do_not_teach_the_wrong_rule() -> None:
    # Numbers exports, sends 2 flows each, and every other export is lost:
    # 100, 102, 104 is also what an exporter numbering flows would send.
    tracker = SequenceTracker()
    for sequence in range(100, 100 + 2 * (LEARN_AFTER_SAME_COUNT - 1), 2):
        tracker.observe(A, 0, sequence, 2)
    assert tracker.numbering(A, 0) is None
    # Without losses, it is learned right.
    for sequence, count in ((115, 3), (116, 2), (117, 3), (118, 2)):
        tracker.observe(A, 0, sequence, count)
    assert tracker.numbering(A, 0) is Numbering.EXPORTS


def test_a_constant_count_is_learned_after_more_exports() -> None:
    tracker = SequenceTracker()
    sequence = 0
    for _ in range(LEARN_AFTER_SAME_COUNT):
        tracker.observe(A, 0, sequence, 30)
        sequence += 30
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, sequence, 30)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_rule_learned_wrong_is_replaced() -> None:
    # Three forged exports teach "exports" for an exporter numbering flows.
    tracker = SequenceTracker()
    for sequence, count in ((1000, 2), (1001, 3), (1002, 2), (1003, 3)):
        tracker.observe(A, 0, sequence, count)
    assert tracker.numbering(A, 0) is Numbering.EXPORTS
    # The real exporter, in step with itself.
    sequence = 1004
    for _ in range(RELEARN_AFTER + 1):
        tracker.observe(A, 0, sequence, 30)
        sequence += 30
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    assert tracker.observe(A, 0, sequence, 30) == G()
    assert tracker.observe(A, 0, sequence + 60, 30) == G(missing=30)


def test_a_loss_that_happens_to_fit_the_other_rule_once_changes_nothing() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS)
    tracker.observe(A, 0, sequence, 10)
    assert tracker.observe(A, 0, sequence + 1, 10) == G(out_of_order=True)
    assert tracker.observe(A, 0, sequence + 10, 10) == G()
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_restarted_exporter_is_learned_again() -> None:
    tracker = SequenceTracker()
    teach(tracker, Numbering.EXPORTS, start=100)
    assert tracker.observe(A, 0, 50_000_000, 5) == Gap(numbering=Numbering.EXPORTS)
    assert tracker.observe(A, 0, 50_000_005, 5) == Gap(restarted=True)
    assert tracker.numbering(A, 0) is None
    teach(tracker, Numbering.FLOWS, start=50_000_010)


def test_a_fixed_rule_survives_a_restart_and_is_never_replaced() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 2)
    for sequence in range(1, 2 + RELEARN_AFTER):  # fits "exports" every time
        tracker.observe(A, 0, sequence, 2)
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    assert tracker.observe(A, 0, 50_000_000, 5) == G()
    assert tracker.observe(A, 0, 50_000_005, 5) == G(restarted=True)


def test_learning_takes_as_many_exports_as_promised() -> None:
    tracker = SequenceTracker()
    sequence = 0
    for count in (2, 3, 2)[:LEARN_AFTER]:
        tracker.observe(A, 0, sequence, count)
        sequence += count
    assert tracker.numbering(A, 0) is None
    tracker.observe(A, 0, sequence, 2)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_open_gaps_stay_bounded_when_late_exports_split_them() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 1)
    tracker.observe(A, 0, 1_001, 1)  # a gap of 1,000
    for k in range(2, 1_000, 2):  # each late export splits the gap
        tracker.observe(A, 0, k, 1)
        tracker.observe(A, 0, 1_002 + k, 1)  # back in step
    state = tracker._states[(A, 0)]
    assert len(state.gaps) <= OPEN_GAPS


def test_an_empty_late_export_fills_nothing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 10)
    tracker.observe(A, 0, 40, 10)
    assert tracker.observe(A, 0, 20, 0) == G(out_of_order=True)
    assert tracker._states[(A, 0)].gaps == [(10, 30, float("inf"))]


@given(
    st.sampled_from(Numbering),
    st.integers(0, 2**32 - 1),
    st.lists(st.tuples(st.integers(0, 30), st.booleans()), max_size=60),
)
def test_after_a_stretch_without_loss_the_rule_is_the_exporters(
    rule: Numbering, start: int, exports: list[tuple[int, bool]]
) -> None:
    # Whatever losses came before, and whatever was learned from them,
    # exports in step with varying sizes end with the right rule.
    tracker = SequenceTracker()
    sequence = start
    for count, delivered in exports:
        if delivered:
            tracker.observe(A, 0, sequence, count)
        sequence = (sequence + (count if rule is Numbering.FLOWS else 1)) % 2**32
    for count in (2, 3, 4, 5, 6, 7, 2, 3):
        tracker.observe(A, 0, sequence, count)
        sequence = (sequence + (count if rule is Numbering.FLOWS else 1)) % 2**32
    assert tracker.numbering(A, 0) is rule


def test_a_gap_after_an_export_of_one_flow_is_no_evidence_against_the_rule() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS)
    tracker.observe(A, 0, sequence, 1)
    assert tracker.observe(A, 0, sequence + 2, 3) == G(missing=1)
    assert tracker._states[(A, 0)].agreed == 0


# --- exports whose flows could not all be counted ---------------------------


def test_after_an_incomplete_export_the_next_number_is_taken_as_it_comes() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS)
    # A gap before the incomplete export is still a gap.
    assert tracker.observe(A, 0, sequence + 2, 3, complete=False) == G(missing=2)
    # It held more than 3 flows: where the next one starts is unknown.
    assert tracker.observe(A, 0, sequence + 20, 4) == G()
    assert tracker.observe(A, 0, sequence + 30, 4) == G(missing=6)


def test_an_incomplete_export_changes_nothing_for_an_exporter_numbering_exports() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.EXPORTS)
    assert tracker.observe(A, 0, sequence, 3, complete=False) == E()
    assert tracker.observe(A, 0, sequence + 2, 4) == E(missing=1)


def test_an_incomplete_export_teaches_nothing() -> None:
    tracker = SequenceTracker()
    tracker.observe(A, 0, 0, 5, complete=False)
    tracker.observe(A, 0, 1, 2)
    assert tracker.numbering(A, 0) is None
    sequence = teach(tracker, Numbering.FLOWS, start=100)
    # A restart in an incomplete export: its flows were not all counted,
    # so the next export may follow on from it by more than its count.
    assert not tracker.observe(A, 0, sequence + 2**30, 2, complete=False).restarted
    # Incomplete right after a restart: the fresh state is the one marked.
    assert tracker.observe(A, 0, sequence + 2**30 + 900, 2, complete=False).restarted
    assert tracker._states[A, 0].unsure
    assert tracker.observe(A, 0, 7, 2) == Gap()


def test_numbering_is_found_by_stream_or_by_bare_domain() -> None:
    from aio_syslog_netflow._netflow.sequence import stream  # noqa: PLC0415

    tracker = SequenceTracker(numbering=Numbering.FLOWS)
    tracker.observe("192.0.2.1", stream(5, 3), 0, 10)
    tracker.observe("192.0.2.1", stream(9, 4), 0, 10)
    tracker.observe("192.0.2.1", stream(10, 5), 0, 10)
    for domain in (3, 4, 5, stream(5, 3), stream(9, 4)):
        assert tracker.numbering("192.0.2.1", domain) is Numbering.FLOWS
    assert tracker.numbering("192.0.2.1", 6) is None
    assert len({stream(5, 0), stream(9, 0), stream(10, 0)}) == 3


def test_switching_the_rule_takes_relearn_after_exports_each_time() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS)
    # Right after learning: two exports that fit the other rule are not enough.
    assert tracker.observe(A, 0, sequence - 4, 10) == G(out_of_order=True)
    assert tracker.observe(A, 0, sequence - 3, 10) == G(out_of_order=True)
    assert tracker.numbering(A, 0) is Numbering.FLOWS
    # Nor after an export in step.
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS)
    assert tracker.observe(A, 0, sequence, 10) == G()
    assert tracker.observe(A, 0, sequence + 1, 10) == G(out_of_order=True)
    assert tracker.observe(A, 0, sequence + 2, 10) == G(out_of_order=True)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_a_switched_rule_starts_afresh() -> None:
    tracker = SequenceTracker()
    for sequence, count in ((1000, 2), (1001, 3), (1002, 2), (1003, 3)):
        tracker.observe(A, 0, sequence, count)
    assert tracker.numbering(A, 0) is Numbering.EXPORTS
    gaps = [tracker.observe(A, 0, 1004 + 30 * index, 30) for index in range(RELEARN_AFTER + 1)]
    # The export that switches the rule is judged by the new rule: in step.
    assert gaps[-1] == G()
    last = 1004 + 30 * RELEARN_AFTER
    # Neither the count towards switching back nor the streak behind
    # carries over from before the switch.
    assert tracker.observe(A, 0, last + 1, 30) == G(out_of_order=True)
    assert tracker.observe(A, 0, last + 2, 30) == G(out_of_order=True)
    assert tracker.numbering(A, 0) is Numbering.FLOWS


def test_fill_takes_only_what_the_gap_holds() -> None:
    gaps = [(100, 10, 0.0), (110, 5, 0.0)]
    assert _fill(gaps, 110, 2, None) == 2  # starts where the first gap ends: the second
    assert gaps == [(100, 10, 0.0), (112, 3, 0.0)]
    gaps = [(100, 10, 0.0)]
    assert _fill(gaps, 105, 10, None) == 5
    assert gaps == [(100, 5, 0.0)]


# --- a far jump waits for the next export ---------------------------------


def test_one_forged_far_jump_reports_no_loss_and_keeps_the_numbering() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 10)
    # One forged export a million flows ahead ...
    assert tracker.observe(A, 0, 1_000_000, 10) == G()
    # ... and the real ones go on where they were: no loss, no restart.
    assert tracker.observe(A, 0, 10, 10) == G(outlier=True)
    assert tracker.observe(A, 0, 25, 10) == G(missing=5)


def test_a_forged_export_far_behind_restarts_nothing() -> None:
    tracker = flows()
    tracker.observe(A, 0, 1_000_000, 10)
    assert tracker.observe(A, 0, 5, 10) == G()
    assert tracker.observe(A, 0, 1_000_010, 10) == G(outlier=True)
    assert tracker.observe(A, 0, 1_000_020, 10) == G()


def test_a_real_large_loss_is_reported_with_the_next_export() -> None:
    tracker = flows()
    tracker.observe(A, 0, 0, 10)
    assert tracker.observe(A, 0, 100_000, 10) == G()
    # The next one follows on, a little further on still: both gaps count.
    assert tracker.observe(A, 0, 100_013, 10) == G(missing=100_000 - 10 + 3)
    # A late export fills the jump itself.
    assert tracker.observe(A, 0, 99_995, 3) == G(out_of_order=True, recovered=3)


def test_a_small_jump_is_believed_at_once() -> None:
    from aio_syslog_netflow._netflow.sequence import CONFIRM_JUMP  # noqa: PLC0415

    tracker = flows()
    tracker.observe(A, 0, 0, 10)
    assert tracker.observe(A, 0, 10 + CONFIRM_JUMP, 10) == G(missing=CONFIRM_JUMP)
    assert tracker.observe(A, 0, 30 + 2 * CONFIRM_JUMP + 1, 10) == G()


# --- review 2: time between exports -----------------------------------------


def test_forged_exports_back_to_back_do_not_confirm_a_far_jump() -> None:
    from aio_syslog_netflow._netflow.sequence import CONFIRM_AFTER  # noqa: PLC0415

    tracker = flows()
    tracker.observe(A, 0, 0, 10, at=0.0)
    assert tracker.observe(A, 0, 1_000_000, 2, at=1.0) == G()
    assert tracker.observe(A, 0, 1_000_002, 2, at=1.1) == G()  # follows on, too soon
    # The real exporter goes on: the jump was an outlier.
    assert tracker.observe(A, 0, 10, 10, at=1.2) == G(outlier=True)
    assert tracker.observe(A, 0, 20, 10, at=1.2 + CONFIRM_AFTER) == G()


def test_a_real_far_jump_is_confirmed_once_exports_follow_on_long_enough() -> None:
    from aio_syslog_netflow._netflow.sequence import CONFIRM_AFTER  # noqa: PLC0415

    tracker = flows()
    tracker.observe(A, 0, 0, 10, at=0.0)
    assert tracker.observe(A, 0, 100_000, 10, at=1.0) == G()
    assert tracker.observe(A, 0, 100_015, 10, at=2.0) == G()  # 5 more lost meanwhile
    later = 1.0 + CONFIRM_AFTER
    assert tracker.observe(A, 0, 100_025, 10, at=later) == G(missing=100_000 - 10 + 5)
    assert tracker.observe(A, 0, 100_035, 10, at=later + 1) == G()


def test_a_late_export_long_after_its_gap_fills_nothing() -> None:
    from aio_syslog_netflow._netflow.sequence import RECOVER_WITHIN  # noqa: PLC0415

    tracker = flows()
    tracker.observe(A, 0, 0, 10, at=0.0)
    assert tracker.observe(A, 0, 40, 10, at=1.0) == G(missing=30)
    assert tracker.observe(A, 0, 10, 5, at=1.0 + RECOVER_WITHIN + 1) == G(out_of_order=True)
    assert tracker.observe(A, 0, 15, 5, at=1.5) == G(out_of_order=True, recovered=5)


def test_a_far_off_incomplete_export_does_not_hide_the_next_gap() -> None:
    # A forger who does not know the numbering sends an export that is cut
    # short (capped records): far off, it must not make the next real
    # export's number be taken as it comes.
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS, start=100)
    forged = tracker.observe(A, 0, sequence + 2**31, 1100, complete=False)
    assert not forged.missing
    assert not tracker._states[A, 0].unsure
    real = tracker.observe(A, 0, sequence + 50, 10)
    assert (real.missing, real.outlier) == (50, True)


def test_an_incomplete_export_that_follows_on_still_leaves_the_next_unknown() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS, start=100)
    tracker.observe(A, 0, sequence, 5, complete=False)
    assert tracker.observe(A, 0, sequence + 40, 3).missing == 0


def test_a_forged_incomplete_export_far_behind_does_not_restart_the_numbering() -> None:
    # v9 numbers exports: a blind forger sends sequence 0, cut short. It
    # must not become a restart that the real exports confirm, throwing
    # their losses away.
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.EXPORTS, start=500_000)
    at = 0.0
    tracker.observe(A, 0, 0, 1100, complete=False, at=at)
    missing = 0
    for _ in range(20):
        at += 1.0
        sequence += 2  # one export lost each time
        gap = tracker.observe(A, 0, sequence - 1, 3, at=at)
        missing += gap.missing
        assert not gap.restarted
    assert missing >= 19


def test_a_far_jump_confirmed_by_an_incomplete_export_gives_no_false_loss() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS, start=1000)
    sequence += 10_000  # a real loss
    assert tracker.observe(A, 0, sequence, 5, at=0.0).missing == 0  # held, to be confirmed
    sequence += 5
    # Confirmed by an export whose records were not all counted.
    assert tracker.observe(A, 0, sequence, 10, complete=False, at=11.0).missing == 10_000
    sequence += 50
    assert tracker.observe(A, 0, sequence, 5, at=12.0).missing == 0


def test_two_far_losses_within_the_wait_add_up_without_an_outlier() -> None:
    tracker = SequenceTracker()
    sequence = teach(tracker, Numbering.FLOWS, start=1000)
    at, missing, outliers = 0.0, 0, 0

    def send(count: int) -> None:
        nonlocal sequence, at, missing, outliers
        gap = tracker.observe(A, 0, sequence, count, at=at)
        missing += gap.missing - gap.recovered
        outliers += gap.outlier
        sequence += count
        at += 1.0

    sequence += 5000
    for _ in range(4):
        send(10)
    sequence += 5000  # a second far loss before the first was confirmed
    for _ in range(20):
        send(10)
    assert (missing, outliers) == (10_000, 0)
