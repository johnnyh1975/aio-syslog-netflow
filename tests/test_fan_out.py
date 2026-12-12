"""Fan-out per local host (FlowAggregator(fan_out=True)), top peers, and
the exact-then-sketched Distinct counter behind them."""

from __future__ import annotations

import copy
import pickle

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _distinct as distinct_module
from aio_syslog_netflow._distinct import EXACT, Distinct

from .test_aggregate import flow

LOCAL = ["192.0.2.0/24"]
HOST, OTHER = "192.0.2.10", "192.0.2.11"


def _host(summary: asnf.FlowSummary, address: str) -> asnf.HostTotals:
    return next(host for host in summary.hosts if host.address == address)


def test_a_local_host_counts_its_peers_and_ports() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True)
    agg.add(
        [
            flow(HOST, "198.51.100.1", dst_port=443),
            flow(HOST, "198.51.100.1", dst_port=443),
            flow(HOST, "198.51.100.2", dst_port=443),
            flow(HOST, "198.51.100.2", protocol=17, dst_port=443),
            flow(HOST, "198.51.100.3", protocol=1, dst_port=2048),  # ICMP: no port
            flow(HOST, "198.51.100.3", dst_port=None),
            flow(HOST, OTHER, dst_port=22),
        ]
    )
    summary = agg.summary()
    host = _host(summary, HOST)
    assert (host.peer_count, host.port_count, host.fan_out_estimated) == (4, 3, False)
    # A local host that only received: zero, not None.
    assert (_host(summary, OTHER).peer_count, _host(summary, OTHER).port_count) == (0, 0)
    # Remote hosts are not counted.
    remote = _host(summary, "198.51.100.1")
    assert (remote.peer_count, remote.port_count, remote.fan_out_estimated) == (None, None, False)
    assert agg.fan_out is True


def test_without_fan_out_nothing_is_counted() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL)
    agg.add([flow(HOST, "198.51.100.1")])
    host = _host(agg.summary(), HOST)
    assert (host.peer_count, host.port_count) == (None, None)
    assert agg.fan_out is False


def test_a_scan_is_estimated_within_bounds() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True, max_pairs=MAX_PAIRS)
    agg.add(
        flow(HOST, f"198.51.{n // 256}.{n % 256}", dst_port=1 + n % 5000) for n in range(20_000)
    )
    host = _host(agg.rotate(), HOST)
    assert host.fan_out_estimated
    assert host.peer_count is not None
    assert host.port_count is not None
    assert 15_000 < host.peer_count < 25_000
    assert 3_750 < host.port_count < 6_250
    # The next window starts afresh.
    agg.add([flow(HOST, "198.51.100.1")])
    host = _host(agg.summary(), HOST)
    assert (host.peer_count, host.port_count, host.fan_out_estimated) == (1, 1, False)


MAX_PAIRS = 1024


def test_ipv6_prefix_counts_peers_by_their_prefix() -> None:
    agg = asnf.FlowAggregator(local_networks=["2001:db8::/48"], ipv6_prefix=64, fan_out=True)
    agg.add(
        [
            flow("2001:db8:0:1::5", "2001:db8:ff:1::1"),
            flow("2001:db8:0:1::6", "2001:db8:ff:1::2"),  # same prefixes both ends
            flow("2001:db8:0:1::5", "2001:db8:ff:2::1"),
        ]
    )
    host = _host(agg.summary(), "2001:db8:0:1::/64")
    assert host.peer_count == 2  # noqa: PLR2004


def test_fan_out_survives_pickle_and_copy() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True)
    agg.add([flow(HOST, "198.51.100.1")])
    summary = agg.summary()
    for again in (pickle.loads(pickle.dumps(summary)), copy.deepcopy(summary)):  # noqa: S301 -- our own bytes
        assert again == summary


@pytest.mark.parametrize(
    ("kwargs", "field"),
    [({"fan_out": 1, "local_networks": LOCAL}, "fan_out"), ({"fan_out": True}, "fan_out")],
)
def test_bad_fan_out_is_refused(kwargs: dict[str, object], field: str) -> None:
    with pytest.raises(asnf.ConfigError) as err:
        asnf.FlowAggregator(**kwargs)  # type: ignore[arg-type]
    assert err.value.field == field


def test_top_peers_sum_over_protocols_and_ports() -> None:
    agg = asnf.FlowAggregator(by_port=True)
    agg.add(
        [
            flow(HOST, "198.51.100.1", nbytes=100, dst_port=443),
            flow(HOST, "198.51.100.1", nbytes=100, protocol=17, dst_port=53),
            flow(HOST, "198.51.100.2", nbytes=150),
            flow(HOST, "198.51.100.3", nbytes=150, packets=1),
            flow(HOST, "198.51.100.3", nbytes=0, packets=1),
            flow(OTHER, "198.51.100.4", nbytes=10_000),
        ]
    )
    summary = agg.summary()
    assert summary.top_peers(HOST, 5) == (
        asnf.PeerTotals("198.51.100.1", 200, 4, 2),
        # Equal bytes: more flows first.
        asnf.PeerTotals("198.51.100.3", 150, 2, 2),
        asnf.PeerTotals("198.51.100.2", 150, 2, 1),
    )
    assert summary.top_peers(HOST, 1) == (asnf.PeerTotals("198.51.100.1", 200, 4, 2),)
    assert summary.top_peers(HOST, -1) == ()
    assert summary.top_peers("203.0.113.1", 3) == ()


def test_top_peers_with_equal_bytes_and_flows_go_by_address() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(HOST, "198.51.100.9"), flow(HOST, "198.51.100.1")])
    peers = agg.summary().top_peers(HOST, 2)
    assert [peer.address for peer in peers] == ["198.51.100.1", "198.51.100.9"]


def test_distinct_is_exact_up_to_its_limit() -> None:
    counter = Distinct()
    for n in range(EXACT):
        counter.add(n)
        counter.add(n)
    assert (counter.count(), counter.estimated) == (EXACT, False)
    counter.add("one more")
    assert counter.estimated
    assert counter.count() >= EXACT + 1


def test_the_sketch_never_reports_fewer_than_it_held_exactly() -> None:
    counter = Distinct()
    for n in range(EXACT + 1):
        counter.add(n)
    assert counter.count() >= EXACT + 1
    for _ in range(100):  # repeats change nothing
        counter.add(0)
    assert counter.count() >= EXACT + 1


@pytest.mark.parametrize("count", [100, 1_000, 50_000])
def test_the_sketch_is_close(count: int) -> None:
    counter = Distinct()
    for n in range(count):
        counter.add(f"198.51.100.{n}")
    assert abs(counter.count() / count - 1) < 0.25  # noqa: PLR2004 -- ~4 standard errors


def test_top_peers_builds_its_index_once_and_it_survives_pickle() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(HOST, "198.51.100.1"), flow(OTHER, "198.51.100.2")])
    summary = agg.summary()
    built: object = summary._peers_by_source  # noqa: SLF001
    assert built is None
    first = summary.top_peers(HOST, 3)
    index = summary._peers_by_source  # noqa: SLF001
    assert index is not None
    assert summary.top_peers(OTHER, 3)[0].address == "198.51.100.2"
    assert summary._peers_by_source is index  # noqa: SLF001
    again = pickle.loads(pickle.dumps(summary))  # noqa: S301 -- our own bytes
    assert again == summary
    assert again.top_peers(HOST, 3) == first


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        # Small ints hash to themselves and the key is 0 here, so these
        # estimates are fixed: a change to the hash, the registers or the
        # estimate shows.
        (range(17), 18),
        (range(204, 221), EXACT + 1),  # the sketch says 13: never below the set
        (range(100), 103),
        (range(300), 301),
        (range(600), 567),  # linear counting, below 2.5 x 256
        (range(700), 695),  # the raw estimate, above it
        (range(1000), 1015),
        (range(5000), 5120),
        (range(100_000), 96_176),
        (range(2**40, 2**40 + 1000), 1087),  # high bits count too
    ],
)
def test_distinct_estimates_are_those_of_the_sketch(
    values: range, expected: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(distinct_module, "_KEY", 0)
    distinct = Distinct()
    for value in values:
        distinct.add(value)
    assert (distinct.count(), distinct.estimated) == (expected, True)


def test_one_estimated_count_marks_the_host_estimated() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True)
    # Many peers, one port; and a host that only received.
    agg.add(flow(HOST, f"198.51.100.{n}", dst_port=443) for n in range(1, 101))
    agg.add([flow("198.51.100.1", OTHER)])
    summary = agg.summary()
    host = _host(summary, HOST)
    assert (host.port_count, host.fan_out_estimated) == (1, True)
    assert host.peer_count is not None
    assert host.peer_count > EXACT
    assert _host(summary, OTHER).fan_out_estimated is False


def test_ports_count_apart_per_protocol() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True)
    agg.add(
        [
            flow(HOST, "198.51.100.1", dst_port=53),
            flow(HOST, "198.51.100.1", protocol=17, dst_port=53),
        ]
    )
    assert _host(agg.summary(), HOST).port_count == 2  # noqa: PLR2004 -- TCP 53 and UDP 53


def test_top_peers_break_a_tie_in_bytes_by_flows_not_packets() -> None:
    agg = asnf.FlowAggregator(local_networks=LOCAL, fan_out=True)
    agg.add(
        [
            flow(HOST, "198.51.100.1", nbytes=300, packets=9),
            flow(HOST, "198.51.100.2", nbytes=100, packets=1),
            flow(HOST, "198.51.100.2", nbytes=200, packets=1),
        ]
    )
    peers = agg.summary().top_peers(HOST, 2)
    assert [peer.address for peer in peers] == ["198.51.100.2", "198.51.100.1"]


def test_the_key_decides_where_values_land(monkeypatch: pytest.MonkeyPatch) -> None:
    # Ports hash the same in every process: without a key, someone could
    # pick ports that land in chosen registers.
    def estimate() -> int:
        counter = Distinct()
        for port in range(1000):
            counter.add((6, port))
        return counter.count()

    monkeypatch.setattr(distinct_module, "_KEY", 0)
    plain = estimate()
    monkeypatch.setattr(distinct_module, "_KEY", 0x5DEECE66D)
    assert estimate() != plain


def test_the_running_sum_matches_the_registers() -> None:
    counter = Distinct()
    for n in range(50_000):
        counter.add(n)
    registers = counter._registers
    assert counter._harmonic == pytest.approx(sum(2.0**-rank for rank in registers))
    assert counter._empty == registers.count(0)
