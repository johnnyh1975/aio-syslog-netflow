from __future__ import annotations

import pytest

from aio_syslog_netflow._budget import ENTRY_OVERHEAD, ByteRing, WorkBudget


def test_ring_is_fifo_and_bounded_in_bytes() -> None:
    ring: ByteRing[str] = ByteRing(max_bytes=2 * (100 + ENTRY_OVERHEAD))
    assert ring.push("a", 100)
    assert ring.push("b", 100)
    assert not ring.push("c", 1)
    assert len(ring) == 2
    assert ring.used_bytes == 2 * (100 + ENTRY_OVERHEAD)
    assert ring.pop() == "a"
    assert ring.push("c", 100)
    assert [ring.pop(), ring.pop()] == ["b", "c"]
    assert not ring
    with pytest.raises(IndexError):
        ring.pop()


def test_ring_counts_overhead_so_empty_entries_are_bounded_too() -> None:
    ring: ByteRing[bytes] = ByteRing(max_bytes=10 * ENTRY_OVERHEAD)
    stored = sum(ring.push(b"", 0) for _ in range(100))
    assert stored == 10


def test_one_entry_larger_than_the_ring_is_refused() -> None:
    ring: ByteRing[bytes] = ByteRing(max_bytes=1024)
    assert not ring.push(b"x" * 2048, 2048)
    assert ring.used_bytes == 0


def test_ring_clear_reports_what_it_dropped() -> None:
    ring: ByteRing[int] = ByteRing(max_bytes=4096)
    for item in range(3):
        ring.push(item, 10)
    assert ring.clear() == 3
    assert ring.used_bytes == 0
    assert len(ring) == 0


def test_ring_size_must_be_positive() -> None:
    with pytest.raises(ValueError, match="positive"):
        ByteRing(0)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


def _exhausted(budget: WorkBudget) -> bool:
    """Read the property afresh so mypy does not narrow it."""
    return budget.exhausted


def test_budget_ends_on_units() -> None:
    budget = WorkBudget(max_units=10, max_seconds=1.0, clock=FakeClock())
    budget.start()
    budget.spend(9)
    assert not _exhausted(budget)
    budget.spend(1)
    assert _exhausted(budget)
    assert budget.units == 10


def test_budget_ends_on_time() -> None:
    clock = FakeClock()
    budget = WorkBudget(max_units=10, max_seconds=0.005, clock=clock)
    budget.start()
    clock.now += 0.004
    assert not budget.exhausted
    clock.now += 0.001
    assert budget.exhausted


def test_budget_restarts_each_turn() -> None:
    clock = FakeClock()
    budget = WorkBudget(max_units=2, max_seconds=1.0, clock=clock)
    budget.start()
    budget.spend(5)
    assert budget.exhausted
    budget.start()
    assert budget.units == 0
    assert not budget.exhausted


@pytest.mark.parametrize(("units", "seconds"), [(0, 1.0), (1, 0.0), (-1, 1.0)])
def test_budget_limits_must_be_positive(units: int, seconds: float) -> None:
    with pytest.raises(ValueError, match="positive"):
        WorkBudget(units, seconds)


def test_budget_defaults_match_the_architecture() -> None:
    budget = WorkBudget()
    assert (budget.max_units, budget.max_seconds) == (2000, 0.005)


def test_smallest_bounds_are_allowed() -> None:
    assert ByteRing[int](1).max_bytes == 1
    assert WorkBudget(max_units=1).max_units == 1


def test_bound_errors_say_what_is_wrong() -> None:
    with pytest.raises(ValueError, match="^max_bytes must be positive$"):
        ByteRing[int](0)
    with pytest.raises(ValueError, match="^max_units and max_seconds must be positive$"):
        WorkBudget(max_units=0)


def test_ring_is_truthy_only_when_it_holds_entries() -> None:
    ring: ByteRing[str] = ByteRing(1024)
    assert not ring
    ring.push("x", 1)
    assert ring


def test_budget_is_exhausted_until_a_turn_starts() -> None:
    """Spending before start() is a bug in the caller; it must not run unbounded."""
    budget = WorkBudget(max_units=10, max_seconds=1.0, clock=FakeClock())
    assert budget.units == 0
    assert _exhausted(budget)
    budget.start()
    assert not _exhausted(budget)


def test_negative_size_is_refused() -> None:
    with pytest.raises(ValueError, match="must not be negative"):
        ByteRing[int](1024).push(1, -64)


def test_discard_if_drops_only_what_it_names_and_frees_their_bytes() -> None:
    ring: ByteRing[int] = ByteRing(10_000)
    for i in range(6):
        assert ring.push(i, i * 10)
    assert ring.discard_if(lambda n: n % 2 == 1) == 3
    assert ring.used_bytes == (0 + 20 + 40) + 3 * ENTRY_OVERHEAD
    assert [ring.pop() for _ in range(len(ring))] == [0, 2, 4]
    assert ring.discard_if(lambda n: True) == 0


# --- fair share between senders -------------------------------------------------


def _fair_ring() -> ByteRing[int]:
    # Room for 8 entries of 100 bytes; the last 2 are the reserve.
    return ByteRing(max_bytes=8 * (100 + ENTRY_OVERHEAD))


def test_one_sender_alone_fills_all_but_the_reserve() -> None:
    ring = _fair_ring()
    assert sum(ring.push(i, 100, "a") for i in range(10)) == 6
    assert ring.fair_refusals == 4
    assert ring.owners == 1


def test_two_senders_each_get_half() -> None:
    ring = _fair_ring()
    for i in range(10):
        ring.push(i, 100, "a")
        ring.push(i, 100, "b")
    assert ring.held_by("a") == ring.held_by("b") == 4 * (100 + ENTRY_OVERHEAD)
    assert len(ring) == 8


def test_the_reserve_is_kept_for_a_sender_below_its_share() -> None:
    ring = _fair_ring()
    stored = sum(ring.push(i, 100, "flood") for i in range(6))
    assert stored == 6
    # The flood holds 6 of 8 slots, its share is at most half.
    assert not ring.push(99, 100, "flood")
    assert ring.fair_refusals == 1
    assert ring.push(1, 100, "quiet")
    assert ring.push(2, 100, "quiet")
    assert not ring.push(3, 100, "quiet")  # full now
    assert ring.fair_refusals == 1
    assert ring.held_by("quiet") == 2 * (100 + ENTRY_OVERHEAD)


def test_shares_free_up_as_entries_leave() -> None:
    ring = _fair_ring()
    for i in range(6):
        ring.push(i, 100, "flood")
    ring.push(6, 100, "quiet")
    for _ in range(6):
        ring.pop()
    assert ring.held_by("flood") == 0
    assert ring.owners == 1
    assert ring.push(7, 100, "flood")


def test_entries_without_owner_are_not_shared() -> None:
    ring = _fair_ring()
    assert sum(ring.push(i, 100) for i in range(10)) == 8
    assert ring.owners == 0
    assert ring.fair_refusals == 0


def test_discard_and_clear_keep_the_shares_right() -> None:
    ring = _fair_ring()
    for i in range(4):
        ring.push(i, 100, "a")
        ring.push(i + 10, 100, "b")
    assert ring.discard_if(lambda item: item >= 10) == 4
    assert ring.held_by("b") == 0
    assert ring.held_by("a") == 4 * (100 + ENTRY_OVERHEAD)
    assert ring.discard_if(lambda item: False) == 0
    ring.push(20, 100)
    ring.discard_if(lambda item: item == 0)
    assert ring.owners == 1
    assert ring.clear() == 4
    assert ring.owners == 0
    assert ring.used_bytes == 0
