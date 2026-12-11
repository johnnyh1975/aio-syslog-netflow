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
