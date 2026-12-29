"""FlowHistory: the last N flow summaries, series, change and top."""

from __future__ import annotations

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._history import MAX_HOSTS, MAX_WINDOWS, MIN_HOSTS, MIN_WINDOWS

from .test_aggregate import Clock, flow

A, B, C = "192.0.2.1", "192.0.2.2", "192.0.2.3"
R = "198.51.100.1"


def ranks(top: tuple[asnf.HistoryRank, ...]) -> tuple[tuple[object, float], ...]:
    return tuple((rank.name, rank.bits_per_second) for rank in top)


def window(
    clock: Clock, flows: list[asnf.FlowRecord], seconds: float = 100.0, **kwargs: object
) -> asnf.FlowSummary:
    agg = asnf.FlowAggregator(clock=clock, **kwargs)  # type: ignore[arg-type]
    agg.add(flows)
    clock.now += seconds
    return agg.rotate()


def test_series_change_and_the_oldest_window_going() -> None:
    clock = Clock()
    history = asnf.FlowHistory(windows=3)
    for octets in (100, 300, 500, 1000):
        history.add(window(clock, [flow(A, R, nbytes=octets)]))
    assert (len(history), history.windows) == (3, 3)
    series = history.series("total")
    assert [(p.start, p.end, p.bytes, p.flows) for p in series] == [
        (1100, 1200, 300, 1),
        (1200, 1300, 500, 1),
        (1300, 1400, 1000, 1),
    ]
    assert series[-1].bits_per_second == 80.0  # noqa: PLR2004
    change = history.change("total")
    assert change == asnf.FlowChange(80.0, 32.0, 2.5)


def test_a_host_absent_from_a_complete_window_is_zero() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, [flow(A, R, nbytes=100)]))
    history.add(window(clock, [flow(B, R, nbytes=100)]))
    assert [p.bytes for p in history.series("host", A)] == [100, 0]
    change = history.change("host", A)
    assert change == asnf.FlowChange(0.0, 8.0, 0.0)


def test_flows_without_a_byte_count_have_unknown_bytes() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    lan = {"192.0.2.0/31": "no counts"}
    flows = [flow(A, "192.0.2.0", nbytes=None, protocol=17), flow(B, R, nbytes=50)]
    history.add(window(clock, flows, networks=lan))
    for kind, name in (("host", A), ("network", "no counts"), ("protocol", 17)):
        (point,) = history.series(kind, name)  # type: ignore[arg-type]
        assert point.bytes is None
        assert point.bits_per_second is None
        assert point.flows
    assert history.series("total")[0].bytes == 50
    assert ranks(history.top(5)) == ((B, 4.0), (R, 4.0))
    # A count of 0 is a count.
    history.add(window(clock, [flow(A, R, nbytes=0)]))
    assert history.series("host", A)[-1].bytes == 0
    history.add(window(clock, [flow(A, R, nbytes=None)]))
    assert history.series("total")[-1].bytes is None
    assert history.change("total") is None


def test_a_host_outside_max_hosts_is_unknown() -> None:
    clock = Clock()
    history = asnf.FlowHistory(max_hosts=MIN_HOSTS)
    # R has the most bytes (both flows end there); A and B fall outside.
    history.add(window(clock, [flow(A, R, nbytes=100), flow(B, R, nbytes=50)]))
    history.add(window(clock, [flow(A, R, nbytes=10), flow(B, R, nbytes=5)]))
    assert [p.bytes for p in history.series("host", R)] == [150, 15]
    assert [p.bytes for p in history.series("host", A)] == [None, None]
    assert history.series("host", A)[0].bits_per_second is None
    assert history.change("host", A) is None


def test_folded_hosts_make_a_window_incomplete() -> None:
    clock = Clock()
    history = asnf.FlowHistory(max_hosts=MAX_HOSTS)
    flows = [flow(f"192.0.2.{n}", R, nbytes=n + 1) for n in range(40)]
    history.add(window(clock, flows, max_hosts=16))
    # 192.0.2.0 was folded away: unknown, not zero.
    assert history.series("host", "192.0.2.0")[0].bytes is None


def test_networks_and_protocols() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    flows = [flow(A, R, nbytes=100), flow(A, R, nbytes=40, protocol=17, dst_port=53)]
    history.add(window(clock, flows, networks={"192.0.2.0/24": "LAN"}))
    assert history.series("network", "LAN")[0].bytes == 140  # noqa: PLR2004
    assert history.series("network", None)[0].bytes == 140  # noqa: PLR2004 -- R in no network
    assert history.series("network", "IoT")[0].bytes == 0
    assert history.series("protocol", 17)[0].flows == 1
    assert history.series("protocol", 1)[0].bytes == 0


def test_a_network_is_unknown_without_networks_and_idle_without_flows() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, [flow(A, R, nbytes=100)]))  # no networks: unknown
    history.add(window(clock, [], networks={"192.0.2.0/24": "LAN"}))  # no flows: idle
    history.add(window(clock, [flow(A, R, nbytes=100)], networks={"192.0.2.0/24": "LAN"}))
    assert [point.bytes for point in history.series("network", "LAN")] == [None, 0, 100]
    assert [point.bytes for point in history.series("network", "IoT")] == [None, 0, 0]
    assert history.change("network", "LAN") is not None


def test_change_needs_two_windows_and_a_known_before() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    assert history.change("total") is None
    history.add(window(clock, [flow(A, R)]))
    assert history.change("total") is None
    history.add(window(clock, [flow(A, R)], seconds=0))
    # The current window has no length: no rate.
    assert history.change("total") is None


def test_change_from_nothing_has_no_ratio() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, []))
    history.add(window(clock, [flow(A, R, nbytes=100)]))
    assert history.change("total") == asnf.FlowChange(8.0, 0.0, None)


def test_top_now_and_at_peak() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, [flow(A, R, nbytes=1000), flow(B, R, nbytes=10)]))
    history.add(window(clock, [flow(A, R, nbytes=10), flow(B, R, nbytes=500)]))
    history.add(window(clock, [], seconds=0))  # no length: skipped
    assert ranks(history.top(5, by="peak")) == ((R, 80.8), (A, 80.0), (B, 40.0))
    assert ranks(history.top(2, kind="host", by="peak")) == ((R, 80.8), (A, 80.0))
    assert history.top(3) == ()  # the current window has no length
    history.add(window(clock, [flow(A, R, nbytes=10), flow(B, R, nbytes=500)]))
    assert ranks(history.top(3)) == ((R, 40.8), (B, 40.0), (A, 0.8))
    assert history.top(1)[0] == asnf.HistoryRank(R, 40.8)
    assert history.top(-1) == ()
    assert ranks(history.top(1, kind="protocol")) == ((6, 40.8),)
    assert ranks(history.top(1, kind="total")) == ((None, 40.8),)
    assert history.top(1, kind="network") == ()


def test_clear() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, [flow()]))
    history.clear()
    assert len(history) == 0
    assert history.series("total") == ()


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [
        ({"windows": MIN_WINDOWS - 1}, "windows"),
        ({"windows": MAX_WINDOWS + 1}, "windows"),
        ({"windows": True}, "windows"),
        ({"windows": 12.0}, "windows"),
        ({"max_hosts": MIN_HOSTS - 1}, "max_hosts"),
        ({"max_hosts": MAX_HOSTS + 1}, "max_hosts"),
    ],
)
def test_bad_settings_are_refused(kwargs: dict[str, object], field: str) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.FlowHistory(**kwargs)  # type: ignore[arg-type]
    assert err.value.field == field


def test_the_bounds_are_accepted() -> None:
    history = asnf.FlowHistory(windows=MAX_WINDOWS, max_hosts=MAX_HOSTS)
    assert (history.windows, history.max_hosts) == (MAX_WINDOWS, MAX_HOSTS)
    asnf.FlowHistory(windows=MIN_WINDOWS, max_hosts=MIN_HOSTS)


def test_bad_arguments_are_refused() -> None:
    history = asnf.FlowHistory()
    with pytest.raises(TypeError):
        history.add("summary")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="kind"):
        history.series("pair")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="kind"):
        history.top(1, kind="pair")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="by"):
        history.top(1, by="mean")  # type: ignore[arg-type]


def test_the_defaults_are_twelve_windows_of_64_hosts() -> None:
    history = asnf.FlowHistory()
    assert (history.windows, history.max_hosts) == (12, 64)


def test_the_total_ignores_a_name_and_flows_count_both_directions() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(
        window(
            clock,
            [flow(A, R), flow(R, A), flow(A, B, protocol=17)],
            local_networks=["192.0.2.0/24"],
            networks={"192.0.2.0/24": "lan"},
        )
    )
    assert history.series("total", "anything") == history.series("total")
    assert [p.flows for p in history.series("host", A)] == [3]  # two out, one in
    assert [p.flows for p in history.series("network", "lan")] == [4]  # A to B twice
    assert [(p.bytes, p.flows) for p in history.series("protocol", 1)] == [(0, 0)]


def test_a_window_of_exactly_max_hosts_is_complete() -> None:
    clock = Clock()
    history = asnf.FlowHistory(max_hosts=2)
    history.add(window(clock, [flow(A, R)]))  # two hosts: A and R
    assert [p.bytes for p in history.series("host", B)] == [0]


def test_top_skips_windows_without_length_and_ranks_ties_by_name() -> None:
    clock = Clock()
    history = asnf.FlowHistory()
    history.add(window(clock, [flow(A, R, nbytes=10)], seconds=0))
    assert history.top(5) == ()
    history.add(window(clock, [flow(C, R, nbytes=100), flow(B, R, nbytes=100)], seconds=1))
    assert ranks(history.top(3, by="peak")) == ((R, 1600.0), (B, 800.0), (C, 800.0))
