"""FlowAggregator: sums per pair and host, bounded, sum-preserving."""

from __future__ import annotations

import copy
import pickle
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow._aggregate import FOLD_SHARE, MAX_ENTRIES, MIN_ENTRIES


def flow(
    src: str | None = "192.0.2.1",
    dst: str | None = "198.51.100.1",
    *,
    nbytes: int | None = 100,
    packets: int | None = 2,
    protocol: int | None = 6,
    dst_port: int | None = 443,
    sampling_rate: int | None = None,
) -> asnf.FlowRecord:
    values: dict[str, Any] = {
        "received_at": 0.0,
        "exporter": "192.0.2.254",
        "observation_domain": 0,
        "version": 5,
        "src": src,
        "dst": dst,
        "src_port": 40000,
        "dst_port": dst_port,
        "protocol": protocol,
        "packets": packets,
        "bytes": nbytes,
        "start": None,
        "end": None,
        "input_if": None,
        "output_if": None,
        "tcp_flags": None,
        "tos": None,
        "sampling_rate": sampling_rate,
    }
    return asnf.FlowRecord(**values)


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def test_pairs_and_hosts_are_summed() -> None:
    clock = Clock()
    agg = asnf.FlowAggregator(clock=clock)
    batch = asnf.FlowBatch(
        (
            flow(),
            flow(nbytes=50, packets=1),
            flow("198.51.100.1", "192.0.2.1", nbytes=7, packets=1),
            flow(dst="203.0.113.9", nbytes=1000, protocol=17, dst_port=53),
        ),
        {},
    )
    agg.add(batch)
    clock.now = 1060.0
    summary = agg.rotate()
    assert (summary.start, summary.end) == (1000.0, 1060.0)
    assert summary.total == asnf.FlowTotals(1157, 6, 4)
    assert summary.pairs == (
        asnf.PairTotals("192.0.2.1", "203.0.113.9", 17, None, 1000, 2, 1),
        asnf.PairTotals("192.0.2.1", "198.51.100.1", 6, None, 150, 3, 2),
        asnf.PairTotals("198.51.100.1", "192.0.2.1", 6, None, 7, 1, 1),
    )
    assert summary.top_pairs(1) == summary.pairs[:1]
    assert summary.top_pairs(-1) == ()
    first = summary.hosts[0]
    assert first == asnf.HostTotals("192.0.2.1", 1150, 5, 3, 7, 1, 1)
    assert first.bytes == 1157
    assert [h.address for h in summary.top_hosts(3)] == [
        "192.0.2.1",
        "203.0.113.9",
        "198.51.100.1",
    ]
    assert summary.other_pairs == summary.other_hosts == summary.unaddressed
    assert summary.unaddressed == asnf.FlowTotals(0, 0, 0)
    # A new window starts empty, where the last one ended.
    clock.now = 1061.0
    empty = agg.summary()
    assert (empty.start, empty.end, empty.total, empty.pairs) == (
        1060.0,
        1061.0,
        asnf.FlowTotals(0, 0, 0),
        (),
    )


def test_summary_does_not_close_the_window() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    assert agg.summary().total.flows == 1
    agg.add([flow()])
    assert agg.rotate().total.flows == 2


def test_by_port_splits_pairs_by_destination_port() -> None:
    agg = asnf.FlowAggregator(by_port=True)
    agg.add([flow(dst_port=443), flow(dst_port=80), flow(dst_port=443)])
    pairs = agg.rotate().pairs
    assert [(p.dst_port, p.flows) for p in pairs] == [(443, 2), (80, 1)]


def test_missing_values_and_addresses() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(nbytes=None, packets=None), flow(src=None, nbytes=9, packets=3)])
    summary = agg.rotate()
    assert summary.total == asnf.FlowTotals(9, 3, 2)
    assert summary.unaddressed == asnf.FlowTotals(9, 3, 1)
    assert summary.pairs[0].flows == 1
    assert summary.pairs[0].bytes == 0


def test_sampled_flows_count_for_what_they_stand_for() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(sampling_rate=10), flow(sampling_rate=1), flow(sampling_rate=0)])
    assert agg.rotate().total == asnf.FlowTotals(1200, 24, 3)


def test_a_full_table_folds_its_smallest_tenth_into_other() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES, max_hosts=MIN_ENTRIES)
    for i in range(MIN_ENTRIES):
        agg.add([flow(f"192.0.2.{i + 1}", "198.51.100.1", nbytes=100 + i, packets=1)])
    agg.add([flow("192.0.2.200", "198.51.100.1", nbytes=5, packets=1)])
    summary = agg.rotate()
    folded = max(1, int(MIN_ENTRIES * FOLD_SHARE))
    assert len(summary.pairs) == MIN_ENTRIES - folded + 1
    assert summary.other_pairs == asnf.FlowTotals(100, 1, 1)
    assert summary.pairs[0].bytes == 100 + MIN_ENTRIES - 1
    assert summary.pairs[-1].src == "192.0.2.200"
    # Hosts: 16 sources and one destination fill the table first.
    assert len(summary.hosts) <= MIN_ENTRIES
    assert summary.other_hosts.flows >= 1


@settings(max_examples=150, deadline=None)
@given(
    st.lists(
        st.tuples(
            st.integers(0, 40),
            st.integers(0, 40),
            st.one_of(st.none(), st.integers(0, 10_000)),
            st.one_of(st.none(), st.integers(0, 50)),
            st.sampled_from([None, 1, 3]),
        ),
        max_size=300,
    ),
    st.booleans(),
)
def test_sums_are_kept_whatever_is_folded(
    items: list[tuple[int, int, Any, Any, Any]], by_port: bool
) -> None:
    agg = asnf.FlowAggregator(
        max_pairs=MIN_ENTRIES,
        max_hosts=MIN_ENTRIES,
        by_port=by_port,
        local_networks=["192.0.2.0/28", "198.51.100.8/29"],
    )
    flows = [
        flow(
            f"192.0.2.{s}" if s else None,
            f"198.51.100.{d}",
            nbytes=b,
            packets=p,
            sampling_rate=r,
            dst_port=d % 3,
        )
        for s, d, b, p, r in items
    ]
    agg.add(flows)
    summary = agg.rotate()
    assert len(summary.pairs) <= MIN_ENTRIES
    assert len(summary.hosts) <= MIN_ENTRIES
    for field in ("bytes", "packets", "flows"):
        pairs = sum(getattr(p, field) for p in summary.pairs)
        assert getattr(summary.total, field) == pairs + getattr(
            summary.other_pairs, field
        ) + getattr(summary.unaddressed, field)
    hosts = sum(h.bytes for h in summary.hosts) + summary.other_hosts.bytes
    assert hosts == 2 * (summary.total.bytes - summary.unaddressed.bytes)
    flows_hosts = sum(h.flows_in + h.flows_out for h in summary.hosts)
    assert flows_hosts + summary.other_hosts.flows == 2 * (
        summary.total.flows - summary.unaddressed.flows
    )
    assert [p.bytes for p in summary.pairs] == sorted(
        (p.bytes for p in summary.pairs), reverse=True
    )
    assert summary.directions is not None
    for field in ("bytes", "packets", "flows"):
        d = summary.directions
        ways = sum(getattr(w, field) for w in (d.outbound, d.inbound, d.internal, d.external))
        assert ways == getattr(summary.total, field) - getattr(summary.unaddressed, field)


def test_the_largest_talker_stays_exact_under_churn() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES)
    for i in range(1000):
        agg.add(
            [
                flow("192.0.2.1", "198.51.100.1", nbytes=1000),
                flow(f"192.0.2.{i % 250 + 2}", f"203.0.113.{i % 200}", nbytes=1),
            ]
        )
    top = agg.rotate().pairs[0]
    assert (top.src, top.bytes, top.flows) == ("192.0.2.1", 1_000_000, 1000)


@pytest.mark.parametrize(
    ("options", "field"),
    [
        ({"max_pairs": MIN_ENTRIES - 1}, "max_pairs"),
        ({"max_pairs": MAX_ENTRIES + 1}, "max_pairs"),
        ({"max_hosts": True}, "max_hosts"),
        ({"max_hosts": 100.0}, "max_hosts"),
        ({"by_port": "yes"}, "by_port"),
    ],
)
def test_options_are_checked(options: dict[str, Any], field: str) -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(**options)
    assert raised.value.field == field


def test_summaries_are_frozen_and_pickle() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    summary = agg.rotate()
    with pytest.raises(AttributeError):
        summary.total = asnf.FlowTotals(0, 0, 0)  # type: ignore[misc]
    for again in (pickle.loads(pickle.dumps(summary)), copy.deepcopy(summary)):  # noqa: S301 -- our own bytes
        assert again == summary


def test_local_networks_split_directions_and_mark_hosts() -> None:
    agg = asnf.FlowAggregator(local_networks=["192.0.2.0/24", "2001:db8::/32"])
    agg.add(
        [
            flow("192.0.2.1", "198.51.100.1", nbytes=10),  # outbound
            flow("198.51.100.1", "192.0.2.1", nbytes=20),  # inbound
            flow("192.0.2.1", "192.0.2.2", nbytes=30),  # internal
            flow("198.51.100.1", "203.0.113.1", nbytes=40),  # external
            flow("2001:db8::1", "192.0.2.2", nbytes=50),  # internal, both families
            flow(None, "192.0.2.2", nbytes=60),  # unaddressed: no direction
        ]
    )
    summary = agg.rotate()
    directions = summary.directions
    assert directions is not None
    assert (
        directions.outbound.bytes,
        directions.inbound.bytes,
        directions.internal.bytes,
        directions.external.bytes,
    ) == (10, 20, 80, 40)
    local = {h.address: h.local for h in summary.hosts}
    assert local == {
        "192.0.2.1": True,
        "192.0.2.2": True,
        "198.51.100.1": False,
        "203.0.113.1": False,
        "2001:db8::1": True,
    }


def test_without_local_networks_there_are_no_directions() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    summary = agg.rotate()
    assert summary.directions is None
    assert {h.local for h in summary.hosts} == {None}


def test_local_networks_may_be_wide_and_match_mapped_and_scoped_addresses() -> None:
    # Link-local IPv6 (/10) is wider than a sender list allows.
    agg = asnf.FlowAggregator(local_networks=["fe80::/10", "192.0.2.0/24"])
    agg.add(
        [
            flow("fe80::1%eth0", "::ffff:192.0.2.7"),
            flow("192.0.2.9", "::ffff:198.51.100.1"),
            flow("not an address", "198.51.100.2"),
        ]
    )
    summary = agg.rotate()
    local = {h.address: h.local for h in summary.hosts}
    assert local == {
        "fe80::1%eth0": True,
        "::ffff:192.0.2.7": True,
        "192.0.2.9": True,
        "::ffff:198.51.100.1": False,
        "not an address": False,
        "198.51.100.2": False,
    }
    assert summary.directions is not None
    assert (summary.directions.outbound.flows, summary.directions.internal.flows) == (1, 1)


def test_a_failing_record_keeps_the_sums() -> None:
    def records() -> Any:
        yield flow()
        raise RuntimeError("broken source")

    agg = asnf.FlowAggregator()
    with pytest.raises(RuntimeError):
        agg.add(records())
    summary = agg.rotate()
    assert summary.total.flows == sum(p.flows for p in summary.pairs) == 1


def test_a_window_never_ends_before_it_starts() -> None:
    clock = Clock()
    agg = asnf.FlowAggregator(clock=clock)
    clock.now -= 5  # the wall clock stepped back
    summary = agg.rotate()
    assert summary.end == summary.start == 1000.0


def test_local_networks_are_checked() -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(local_networks=["192.0.2.0/33"])
    assert raised.value.field == "local_networks"
    with pytest.raises(asnf.ConfigError):
        asnf.FlowAggregator(local_networks="192.0.2.0/24")


# --- exact values (mutation test) ---------------------------------------------


def test_defaults_bounds_and_messages() -> None:
    agg = asnf.FlowAggregator()
    assert (agg.max_pairs, agg.max_hosts, agg.by_port) == (4096, 1024, False)
    edge = asnf.FlowAggregator(max_pairs=MAX_ENTRIES, max_hosts=MIN_ENTRIES)
    assert (edge.max_pairs, edge.max_hosts) == (MAX_ENTRIES, MIN_ENTRIES)
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(max_hosts=MAX_ENTRIES + 1)
    assert str(raised.value) == (
        f"max_hosts: {MAX_ENTRIES + 1} is not between {MIN_ENTRIES} and {MAX_ENTRIES}"
    )
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(by_port=1)  # type: ignore[arg-type]
    assert str(raised.value) == "by_port: 1 is not True or False"


def test_no_entries_for_zero_or_less() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    summary = agg.summary()
    assert summary.top_hosts(0) == summary.top_hosts(-1) == ()
    assert summary.top_pairs(0) == summary.top_pairs(-1) == ()


def test_local_networks_match_their_exact_prefix() -> None:
    agg = asnf.FlowAggregator(local_networks=["198.51.100.0/25", "2001:db8::/33"])
    agg.add(
        [
            flow("198.51.100.128", "2001:db8:8000::1"),
            flow("198.51.100.127", "2001:db8:7fff::1"),
        ]
    )
    local = {h.address: h.local for h in agg.rotate().hosts}
    assert local == {
        "198.51.100.128": False,
        "2001:db8:8000::1": False,
        "198.51.100.127": True,
        "2001:db8:7fff::1": True,
    }


def test_a_sampling_rate_of_two_doubles() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(nbytes=10, packets=3, sampling_rate=2)])
    assert agg.rotate().total == asnf.FlowTotals(20, 6, 1)


def test_every_host_value_is_summed_exactly() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow("192.0.2.1", "198.51.100.1", nbytes=10, packets=2)])
    agg.add([flow("192.0.2.1", "198.51.100.1", nbytes=5, packets=3)])
    summary = agg.rotate()
    assert summary.total == asnf.FlowTotals(15, 5, 2)
    hosts = {h.address: h for h in summary.hosts}
    sender, receiver = hosts["192.0.2.1"], hosts["198.51.100.1"]
    assert (sender.bytes_out, sender.packets_out, sender.flows_out) == (15, 5, 2)
    assert (sender.bytes_in, sender.packets_in, sender.flows_in) == (0, 0, 0)
    assert (receiver.bytes_out, receiver.packets_out, receiver.flows_out) == (0, 0, 0)
    assert (receiver.bytes_in, receiver.packets_in, receiver.flows_in) == (15, 5, 2)


def test_equal_bytes_rank_by_flows() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow("192.0.2.1", "198.51.100.1", nbytes=100)])
    agg.add([flow("192.0.2.2", "198.51.100.2", nbytes=50)] * 2)
    summary = agg.rotate()
    assert [p.src for p in summary.pairs] == ["192.0.2.2", "192.0.2.1"]
    assert [h.address for h in summary.hosts][:2] == ["192.0.2.2", "198.51.100.2"]


def test_folding_goes_by_bytes_in_both_directions() -> None:
    # Hosts: a full table folds the host with the fewest bytes, out and in
    # together, and keeps its packets in other_hosts.
    agg = asnf.FlowAggregator(max_hosts=MIN_ENTRIES, max_pairs=MAX_ENTRIES)
    big = [flow(f"192.0.2.{i}", "198.51.100.1", nbytes=1000, packets=1) for i in range(1, 8)]
    small = flow("192.0.2.100", "198.51.100.2", nbytes=1, packets=7)
    # 198.51.100.3 only receives, much: it must stay.
    receiver = flow("192.0.2.50", "198.51.100.3", nbytes=900, packets=0)
    back = flow("198.51.100.2", "192.0.2.100", nbytes=0, packets=2)
    agg.add([*big, small, receiver, back])
    assert len(agg.summary().hosts) == 12
    agg.add([flow(f"203.0.113.{i}", "198.51.100.1", nbytes=500) for i in range(1, 6)])
    summary = agg.summary()
    kept = {h.address for h in summary.hosts}
    assert "198.51.100.3" in kept
    assert "192.0.2.100" not in kept
    # Both of its directions: 1 byte, 7 + 2 packets, 1 + 1 flows.
    assert summary.other_hosts == asnf.FlowTotals(1, 9, 2)
    agg.add([flow("203.0.113.6", "198.51.100.1", nbytes=500)])
    assert agg.rotate().other_hosts == asnf.FlowTotals(2, 18, 4)


def test_pairs_fold_by_bytes_not_packets() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES)
    agg.add([flow(f"192.0.2.{i}", "198.51.100.1", nbytes=1000, packets=1) for i in range(1, 16)])
    agg.add([flow("192.0.2.99", "198.51.100.1", nbytes=1, packets=900)])
    agg.add([flow("192.0.2.200", "198.51.100.1", nbytes=1000, packets=1)])
    summary = agg.rotate()
    assert "192.0.2.99" not in {p.src for p in summary.pairs}
    assert summary.other_pairs == asnf.FlowTotals(1, 900, 1)
