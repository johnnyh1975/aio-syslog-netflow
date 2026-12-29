"""FlowAggregator: sums per pair and host, bounded, sum-preserving."""

from __future__ import annotations

import copy
import dataclasses
import pickle
import struct
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow._aggregate import FOLD_SHARE, MAX_ENTRIES, MIN_ENTRIES
from aio_syslog_netflow._netflow.decoder import Export, NetflowDecoder


def flow(
    src: str | None = "192.0.2.1",
    dst: str | None = "198.51.100.1",
    *,
    nbytes: int | None = 100,
    packets: int | None = 2,
    protocol: int | None = 6,
    dst_port: int | None = 443,
    sampling_rate: int | None = None,
    exporter: str = "192.0.2.254",
    input_if: int | None = None,
    output_if: int | None = None,
    version: int = 5,
    extra: dict[str, Any] | None = None,
) -> asnf.FlowRecord:
    values: dict[str, Any] = {
        "received_at": 0.0,
        "exporter": exporter,
        "observation_domain": 0,
        "version": version,
        "src": src,
        "dst": dst,
        "src_port": 40000,
        "dst_port": dst_port,
        "protocol": protocol,
        "packets": packets,
        "bytes": nbytes,
        "start": None,
        "end": None,
        "input_if": input_if,
        "output_if": output_if,
        "tcp_flags": None,
        "tos": None,
        "sampling_rate": sampling_rate,
        "extra": extra or {},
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
    assert summary.without_counts == 1


def test_flows_without_a_count_are_counted() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(), flow(nbytes=0, packets=0)])  # a count of 0 is a count
    assert agg.summary().without_counts == 0
    agg.add([flow(nbytes=None), flow(packets=None), flow(src=None, nbytes=None, packets=None)])
    summary = agg.rotate()
    assert summary.without_counts == 3
    assert summary.total == asnf.FlowTotals(200, 4, 5)
    assert not summary.incomplete
    assert agg.rotate().without_counts == 0  # a new window starts at zero


def test_sampled_flows_count_for_what_they_stand_for() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(sampling_rate=10), flow(sampling_rate=1), flow(sampling_rate=0)])
    assert agg.rotate().total == asnf.FlowTotals(1200, 24, 3)


def test_flows_of_a_sampler_without_a_rate_are_counted() -> None:
    agg = asnf.FlowAggregator()
    agg.add(
        [
            flow(version=9, extra={"samplerId": 7}),
            flow(version=10, extra={"selectorId": 7}),
            flow(version=9, extra={"samplerId": 7}, sampling_rate=10),
            flow(version=9, extra={"samplerId": 0}),  # says it was not sampled
            flow(version=9),
            flow(),
        ]
    )
    summary = agg.rotate()
    assert summary.without_rate == 2
    assert summary.total == asnf.FlowTotals(1500, 30, 6)
    assert not summary.incomplete
    assert agg.rotate().without_rate == 0  # a new window starts at zero


def test_a_restart_before_the_options_shows_in_the_summary() -> None:
    """From the datagrams to the sum: the rate comes in an options record,
    and the flows before it are not worth what they say."""

    def export(sequence: int, *sets: tuple[int, bytes]) -> asnf.FlowSummary:
        body = b"".join(
            struct.pack("!HH", number, len(data) + 4 + -len(data) % 4)
            + data
            + bytes(-len(data) % 4)
            for number, data in sets
        )
        header = struct.pack("!HHIIII", 9, len(sets), 60_000, 1_800_000_000, sequence, 1)
        got = decoder.decode(header + body, exporter="192.0.2.254", received_at=1.8e9)
        assert isinstance(got, Export)
        agg.add(got.records)
        return agg.rotate()

    decoder = NetflowDecoder()
    agg = asnf.FlowAggregator()
    # IPV4_SRC_ADDR, IPV4_DST_ADDR, IN_BYTES, IN_PKTS, FLOW_SAMPLER_ID
    template = struct.pack("!12H", 256, 5, 8, 4, 12, 4, 1, 4, 2, 4, 48, 2)
    data = bytes((192, 0, 2, 1, 198, 51, 100, 1)) + struct.pack("!IIH", 1000, 10, 7)
    before = export(1, (0, template), (256, data))
    assert (before.total, before.without_rate) == (asnf.FlowTotals(1000, 10, 1), 1)
    # Scope system; FLOW_SAMPLER_ID, FLOW_SAMPLER_RANDOM_INTERVAL
    options = struct.pack("!9H", 257, 4, 8, 1, 4, 48, 2, 50, 4)
    export(2, (1, options), (257, struct.pack("!IHI", 0, 7, 100)))
    after = export(3, (256, data))
    assert (after.total, after.without_rate) == (asnf.FlowTotals(100_000, 1000, 1), 0)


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
    for field in ("bytes", "packets", "flows"):
        assert getattr(summary.total, field) == sum(getattr(p, field) for p in summary.protocols)
        if by_port:  # every flow here has a port
            ports = sum(getattr(p, field) for p in summary.ports)
            addressed = getattr(summary.total, field) - getattr(summary.unaddressed, field)
            assert ports + getattr(summary.other_ports, field) == addressed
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
    agg = asnf.FlowAggregator(networks={"192.0.2.0/24": "LAN"})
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
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(local_networks="192.0.2.0/24")
    assert str(raised.value) == "local_networks: is a single string, not a list of networks"
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(local_networks=["nonsense"], ipv6_prefix=64)
    assert raised.value.field == "local_networks"


def test_unaddressed_flows_add_up() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(src=None, nbytes=9, packets=3), flow(dst=None, nbytes=4, packets=1)])
    assert agg.rotate().unaddressed == asnf.FlowTotals(13, 4, 2)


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


# --- named networks ---------------------------------------------------------------


NETWORKS = {
    "192.0.2.0/24": "LAN",
    "192.0.2.128/25": "IoT",  # more specific than LAN: wins
    "2001:db8:1::/48": "LAN",
    "198.51.100.0/24": "Guests",
}


def test_named_networks_sum_per_name_and_pair_of_names() -> None:
    agg = asnf.FlowAggregator(networks=NETWORKS)
    agg.add(
        [
            flow("192.0.2.1", "203.0.113.1", nbytes=10, packets=1),  # LAN -> none
            flow("192.0.2.200", "203.0.113.1", nbytes=20, packets=2),  # IoT -> none
            flow("2001:db8:1::5", "192.0.2.130", nbytes=30, packets=3),  # LAN -> IoT
            flow("198.51.100.4", "192.0.2.2", nbytes=40, packets=4),  # Guests -> LAN
            flow(None, "192.0.2.2", nbytes=50),  # unaddressed: not counted here
        ]
    )
    summary = agg.rotate()
    network = {h.address: h.network for h in summary.hosts}
    assert network == {
        "192.0.2.1": "LAN",
        "192.0.2.2": "LAN",
        "192.0.2.200": "IoT",
        "192.0.2.130": "IoT",
        "2001:db8:1::5": "LAN",
        "198.51.100.4": "Guests",
        "203.0.113.1": None,
    }
    assert summary.networks == (
        asnf.NetworkTotals("LAN", 40, 4, 2, 40, 4, 1),
        asnf.NetworkTotals("IoT", 20, 2, 1, 30, 3, 1),
        asnf.NetworkTotals("Guests", 40, 4, 1, 0, 0, 0),
        asnf.NetworkTotals(None, 0, 0, 0, 30, 3, 2),
    )
    assert summary.networks[0].bytes == 80
    assert summary.network_pairs == (
        asnf.NetworkPairTotals("Guests", "LAN", 40, 4, 1),
        asnf.NetworkPairTotals("LAN", "IoT", 30, 3, 1),
        asnf.NetworkPairTotals("IoT", None, 20, 2, 1),
        asnf.NetworkPairTotals("LAN", None, 10, 1, 1),
    )


def test_without_named_networks_there_are_no_network_sums() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    summary = agg.rotate()
    assert (summary.networks, summary.network_pairs) == ((), ())
    assert {h.network for h in summary.hosts} == {None}


def test_network_sums_are_never_folded() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES, max_hosts=MIN_ENTRIES, networks=NETWORKS)
    agg.add(flow(f"192.0.2.{i}", f"198.51.100.{i}", nbytes=i + 1) for i in range(200))
    summary = agg.rotate()
    assert summary.other_hosts.flows > 0
    lan = sum(i + 1 for i in range(128))
    iot = sum(i + 1 for i in range(128, 200))
    assert summary.network_pairs == (
        asnf.NetworkPairTotals("IoT", "Guests", iot, 400 - 256, 72),
        asnf.NetworkPairTotals("LAN", "Guests", lan, 256, 128),
    )
    assert [n.name for n in summary.networks] == ["Guests", "IoT", "LAN"]


def test_network_sums_start_again_with_the_window() -> None:
    agg = asnf.FlowAggregator(networks=NETWORKS)
    agg.add([flow("192.0.2.1", "203.0.113.1")])
    assert agg.rotate().networks
    summary = agg.rotate()
    assert summary.networks == ()
    assert summary.network_pairs == ()


def test_named_networks_match_mapped_and_scoped_addresses() -> None:
    agg = asnf.FlowAggregator(networks={"fe80::/10": "link", "192.0.2.0/24": "LAN"})
    agg.add([flow("fe80::1%eth0", "::ffff:192.0.2.7"), flow("not an address", "192.0.2.300")])
    network = {h.address: h.network for h in agg.rotate().hosts}
    assert network == {
        "fe80::1%eth0": "link",
        "::ffff:192.0.2.7": "LAN",
        "not an address": None,
        "192.0.2.300": None,
    }


def test_the_most_specific_network_wins_whatever_the_order() -> None:
    first = {"192.0.2.0/26": "small", "192.0.2.0/24": "large", "192.0.2.0/25": "middle"}
    agg = asnf.FlowAggregator(networks=first)
    agg.add([flow("192.0.2.1", "192.0.2.65"), flow("192.0.2.129", "192.0.2.0")])
    network = {h.address: h.network for h in agg.rotate().hosts}
    assert network == {
        "192.0.2.1": "small",
        "192.0.2.65": "middle",
        "192.0.2.129": "large",
        "192.0.2.0": "small",
    }


@pytest.mark.parametrize(
    ("networks", "message"),
    [
        (["192.0.2.0/24"], "networks: expected a mapping of network to name"),
        ({}, "networks: name 1 to 1024 networks"),
        ({"192.0.2.0/33": "x"}, "networks: '192.0.2.0/33' is not an IP address or network"),
        ({"192.0.2.0/24": ""}, "networks: the name of '192.0.2.0/24' must be 1 to 64 characters"),
        ({"192.0.2.0/24": "  "}, "networks: the name of '192.0.2.0/24' must be 1 to 64 characters"),
        (
            {"192.0.2.0/24": "x" * 65},
            "networks: the name of '192.0.2.0/24' must be 1 to 64 characters",
        ),
        ({"192.0.2.0/24": 1}, "networks: the name of '192.0.2.0/24' must be 1 to 64 characters"),
        (
            {"192.0.2.0/24": "a", "192.0.2.1/24": "b"},
            "networks: '192.0.2.1/24' has two names",
        ),
        (
            {f"192.0.2.{i}/32": f"n{i}" for i in range(65)},
            "networks: use at most 64 different names",
        ),
        (
            {f"2001:db8::{i:x}/128": "n" for i in range(1025)},
            "networks: name 1 to 1024 networks",
        ),
    ],
)
def test_named_networks_are_checked(networks: Any, message: str) -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(networks=networks)
    assert str(raised.value) == message


def test_named_networks_at_their_bounds() -> None:
    # 1,024 prefixes and 64 names, one of them padded with spaces.
    names = {f"2001:db8::{i:x}/128": f"n{i % 63}" for i in range(1023)}
    agg = asnf.FlowAggregator(networks={**names, "192.0.2.0/24": " padded "})
    agg.add([flow("192.0.2.1", "2001:db8::3fe")])
    network = {h.address: h.network for h in agg.rotate().hosts}
    assert network == {"192.0.2.1": "padded", "2001:db8::3fe": f"n{1022 % 63}"}
    long = asnf.FlowAggregator(networks={"192.0.2.0/24": "x" * 64, "192.0.2.0/25": "same"})
    long.add([flow("192.0.2.200", "192.0.2.1")])
    assert {h.network for h in long.rotate().hosts} == {"x" * 64, "same"}
    same = asnf.FlowAggregator(networks={"192.0.2.0/24": "a", "192.0.2.1/24": "a"})
    same.add([flow("192.0.2.1", "192.0.2.2")])
    assert {h.network for h in same.rotate().hosts} == {"a"}


# --- IPv6 prefixes ---------------------------------------------------------------


def test_ipv6_addresses_count_as_their_prefix() -> None:
    agg = asnf.FlowAggregator(
        ipv6_prefix=64,
        local_networks=["2001:db8:1::/48"],
        networks={"2001:db8:1:2::/64": "LAN"},
    )
    agg.add(
        [
            flow("2001:db8:1:2::a", "2001:db8:ff::1", nbytes=10),
            flow("2001:db8:1:2:aaaa::1", "2001:db8:ff::2", nbytes=20),  # same /64
            flow("fe80::1%eth0", "192.0.2.1", nbytes=40),  # scope dropped, IPv4 kept
            flow("::ffff:192.0.2.9", "not:an:address", nbytes=80),  # both kept
        ]
    )
    summary = agg.rotate()
    assert [(p.src, p.dst, p.bytes) for p in summary.pairs] == [
        ("::ffff:192.0.2.9", "not:an:address", 80),
        ("fe80::/64", "192.0.2.1", 40),
        ("2001:db8:1:2::/64", "2001:db8:ff::/64", 30),
    ]
    hosts = {h.address: (h.flows_out, h.flows_in, h.local, h.network) for h in summary.hosts}
    assert hosts["2001:db8:1:2::/64"] == (2, 0, True, "LAN")
    assert hosts["2001:db8:ff::/64"] == (0, 2, False, None)
    assert agg.ipv6_prefix == 64


def test_ipv6_prefix_memo_starts_again_when_full(monkeypatch: pytest.MonkeyPatch) -> None:
    from aio_syslog_netflow import _aggregate

    monkeypatch.setattr(_aggregate, "_GROUP_MEMO", 2)
    agg = asnf.FlowAggregator(ipv6_prefix=48)
    agg.add(flow(f"2001:db8:{i:x}::1", f"2001:db8:{i:x}::2") for i in range(5))
    agg.add([flow("2001:db8:4::9", "2001:db8:4::8")])
    group = agg._group
    assert group is not None
    assert len(group._memo) <= 2
    pairs = {(p.src, p.flows) for p in agg.rotate().pairs}
    assert ("2001:db8:4::/48", 2) in pairs
    assert len(pairs) == 5


@pytest.mark.parametrize("value", [15, 128, True, 64.0, "64"])
def test_ipv6_prefix_is_checked(value: Any) -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(ipv6_prefix=value)
    assert str(raised.value) == f"ipv6_prefix: {value!r} is not between 16 and 127"


@pytest.mark.parametrize(
    ("options", "field"),
    [
        ({"networks": {"2001:db8:0:1::/64": "IoT"}}, "networks"),
        ({"local_networks": ["2001:db8::/56", "2001:db8::5"]}, "local_networks"),
        # An iterator, made afresh for each run: a parameter is built once.
        ({"local_networks": lambda: iter(["2001:db8:0:1:2::/80"])}, "local_networks"),
    ],
)
def test_an_ipv6_network_narrower_than_the_prefix_is_refused(
    options: dict[str, Any], field: str
) -> None:
    options = {key: value() if callable(value) else value for key, value in options.items()}
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(ipv6_prefix=56, **options)
    assert raised.value.field == field
    assert str(raised.value).endswith(
        "is narrower than ipv6_prefix /56: its addresses are counted as their prefix, "
        "which it cannot match"
    )


def test_with_ipv6_prefix_networks_are_still_checked_and_may_be_wide() -> None:
    # Written for the mutation test of 0.5.0.
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(ipv6_prefix=64, networks={"not a network": "x"})
    assert raised.value.field == "networks"
    agg = asnf.FlowAggregator(ipv6_prefix=64, local_networks=["2000::/3", "0.0.0.0/1"])
    agg.add([flow("2001:db8::1", "2001:db8:1::1")])
    assert agg.rotate().total.flows == 1


def test_networks_at_or_wider_than_the_prefix_and_ipv4_are_taken() -> None:
    agg = asnf.FlowAggregator(
        ipv6_prefix=56,
        networks={"2001:db8::/56": "Home", "192.0.2.0/30": "Lab", "::ffff:198.51.100.0/120": "M"},
        local_networks=iter(["2001:db8::/48", "192.0.2.1", "::ffff:198.51.100.7"]),
    )
    agg.add([flow("2001:db8:0:0:1::1", "192.0.2.1")])
    summary = agg.summary()
    assert summary.directions is not None
    assert summary.directions.internal.flows == 1


def test_ipv6_prefix_bounds() -> None:
    for prefix, expected in ((16, "2001::/16"), (127, "2001:db8::2/127")):
        agg = asnf.FlowAggregator(ipv6_prefix=prefix)
        agg.add([flow("2001:db8::3", "192.0.2.1")])
        assert agg.rotate().pairs[0].src == expected
    assert asnf.FlowAggregator().ipv6_prefix is None


@settings(max_examples=60, deadline=None)
@given(
    st.lists(
        st.tuples(
            st.integers(0, 255),
            st.integers(0, 255),
            st.integers(0, 10**6),
            st.booleans(),
        ),
        max_size=200,
    )
)
def test_network_sums_add_up(items: list[tuple[int, int, int, bool]]) -> None:
    agg = asnf.FlowAggregator(
        max_pairs=MIN_ENTRIES, max_hosts=MIN_ENTRIES, networks=NETWORKS, ipv6_prefix=64
    )
    agg.add(
        flow(
            f"192.0.2.{s}" if v6 else f"2001:db8:1:{s:x}::1",
            f"198.51.100.{d}",
            nbytes=b,
        )
        for s, d, b, v6 in items
    )
    summary = agg.rotate()
    addressed = summary.total.bytes - summary.unaddressed.bytes
    assert sum(n.bytes_out for n in summary.networks) == addressed
    assert sum(n.bytes_in for n in summary.networks) == addressed
    assert sum(p.bytes for p in summary.network_pairs) == addressed
    assert sum(p.flows for p in summary.network_pairs) == summary.total.flows
    assert [n.bytes for n in summary.networks] == sorted(
        (n.bytes for n in summary.networks), reverse=True
    )


# --- interfaces and losses --------------------------------------------------------


def test_interfaces_sum_per_exporter_and_index() -> None:
    agg = asnf.FlowAggregator(interfaces=True)
    agg.add(
        [
            flow(nbytes=10, packets=1, input_if=1, output_if=2),
            flow(nbytes=20, packets=2, input_if=2, output_if=1),
            flow(nbytes=40, packets=4, input_if=1, output_if=2, exporter="192.0.2.253"),
            flow(None, None, nbytes=80, packets=8, input_if=0),  # unaddressed counts too
            flow(nbytes=160, packets=16),  # no index: not counted here
        ]
    )
    summary = agg.rotate()
    # Largest first; equal bytes by exporter and index.
    assert summary.interfaces == (
        asnf.InterfaceTotals("192.0.2.254", 0, 80, 8, 1, 0, 0, 0),
        asnf.InterfaceTotals("192.0.2.253", 1, 40, 4, 1, 0, 0, 0),
        asnf.InterfaceTotals("192.0.2.253", 2, 0, 0, 0, 40, 4, 1),
        asnf.InterfaceTotals("192.0.2.254", 1, 10, 1, 1, 20, 2, 1),
        asnf.InterfaceTotals("192.0.2.254", 2, 20, 2, 1, 10, 1, 1),
    )
    assert summary.interfaces[0].bytes == 80
    assert summary.other_interfaces == asnf.FlowTotals(0, 0, 0)
    assert agg.rotate().interfaces == ()


def test_without_interfaces_there_are_no_interface_sums() -> None:
    agg = asnf.FlowAggregator()
    assert agg.interfaces is False
    agg.add([flow(input_if=1, output_if=2)])
    assert agg.rotate().interfaces == ()


def test_interfaces_past_the_bound_count_as_other(monkeypatch: pytest.MonkeyPatch) -> None:
    from aio_syslog_netflow import _aggregate

    monkeypatch.setattr(_aggregate, "MAX_INTERFACES", 2)
    agg = asnf.FlowAggregator(interfaces=True)
    agg.add(
        [
            flow(nbytes=10, packets=1, input_if=1, output_if=2),
            flow(nbytes=20, packets=2, input_if=3, output_if=1),  # 3 has no room
            flow(nbytes=40, packets=4, input_if=4, output_if=5),  # neither has
        ]
    )
    summary = agg.rotate()
    assert {(i.index, i.bytes_in, i.bytes_out) for i in summary.interfaces} == {
        (1, 10, 20),
        (2, 0, 10),
    }
    assert summary.other_interfaces == asnf.FlowTotals(100, 10, 3)


def test_interfaces_option_is_checked() -> None:
    with pytest.raises(asnf.ConfigError) as raised:
        asnf.FlowAggregator(interfaces=1)  # type: ignore[arg-type]
    assert str(raised.value) == "interfaces: 1 is not True or False"


def test_reported_losses_are_summed_per_window() -> None:
    agg = asnf.FlowAggregator()
    agg.add(asnf.FlowBatch((flow(),), losses={"queue_full": 2}, missing={"192.0.2.254": 30}))
    agg.add(
        asnf.FlowBatch(
            (),
            losses={"queue_full": 1, "rejected_acl": 4},
            missing={"192.0.2.254": 5, "192.0.2.253": 1},
            missing_exports={"192.0.2.252": 2},
            recovered={"192.0.2.254": 3},
            recovered_exports={"192.0.2.252": 1},
            undecoded={"192.0.2.254": 6},
        )
    )
    agg.add([flow()])  # plain records carry no counts
    summary = agg.rotate()
    assert dict(summary.losses) == {"queue_full": 3, "rejected_acl": 4}
    assert dict(summary.missing) == {"192.0.2.254": 35, "192.0.2.253": 1}
    assert dict(summary.missing_exports) == {"192.0.2.252": 2}
    assert dict(summary.recovered) == {"192.0.2.254": 3}
    assert dict(summary.recovered_exports) == {"192.0.2.252": 1}
    assert dict(summary.undecoded) == {"192.0.2.254": 6}
    assert summary.incomplete
    assert summary.total.flows == 2
    with pytest.raises(TypeError):
        summary.missing["192.0.2.254"] = 0  # type: ignore[index]
    again = agg.rotate()
    assert (dict(again.losses), dict(again.missing), again.incomplete) == ({}, {}, False)


@pytest.mark.parametrize(
    ("counts", "incomplete"),
    [
        ({"losses": {"queue_full": 1}}, True),
        ({"missing": {"192.0.2.254": 1}}, True),
        ({"missing_exports": {"192.0.2.254": 1}}, True),
        ({"undecoded": {"192.0.2.254": 1}}, True),
        ({"recovered": {"192.0.2.254": 1}}, False),
        ({"recovered_exports": {"192.0.2.254": 1}}, False),
        ({"missing": {"192.0.2.254": 0}}, False),
        # What was missing and came after all is no loss.
        ({"missing": {"192.0.2.254": 3}, "recovered": {"192.0.2.254": 3}}, False),
        ({"missing": {"192.0.2.254": 3}, "recovered": {"192.0.2.254": 2}}, True),
        ({"missing": {"192.0.2.254": 3}, "recovered": {"198.51.100.1": 3}}, True),
        (
            {"missing_exports": {"192.0.2.254": 1}, "recovered_exports": {"192.0.2.254": 1}},
            False,
        ),
    ],
)
def test_a_window_is_incomplete_only_with_losses(
    counts: dict[str, dict[str, int]], incomplete: bool
) -> None:
    agg = asnf.FlowAggregator()
    agg.add(asnf.FlowBatch((), **counts))
    assert agg.summary().incomplete is incomplete


def test_summaries_with_losses_pickle_and_are_not_hashable() -> None:
    agg = asnf.FlowAggregator(interfaces=True)
    agg.add(asnf.FlowBatch((flow(input_if=1),), missing={"192.0.2.254": 3}))
    summary = agg.rotate()
    for again in (pickle.loads(pickle.dumps(summary)), copy.deepcopy(summary)):  # noqa: S301 -- our own bytes
        assert again == summary
        assert dict(again.missing) == {"192.0.2.254": 3}
        with pytest.raises(TypeError):
            again.missing["x"] = 1  # type: ignore[index]
    with pytest.raises(TypeError):
        hash(summary)


def test_running_totals_are_left_out_and_counted() -> None:
    aggregator = asnf.FlowAggregator(max_pairs=16, max_hosts=16, clock=Clock())
    delta = flow(nbytes=100)
    total = dataclasses.replace(flow(nbytes=5000), totals=True)
    aggregator.add([delta, total, total])
    summary = aggregator.rotate()
    assert (summary.total.bytes, summary.total.flows) == (100, 1)
    assert summary.totals_skipped == 2
    assert aggregator.rotate().totals_skipped == 0  # a new window starts at zero


def test_protocols_and_ports_are_summed() -> None:
    clock = Clock()
    agg = asnf.FlowAggregator(clock=clock, by_port=True)
    agg.add(
        [
            flow(nbytes=1000, dst_port=443),
            flow(nbytes=500, dst_port=443, sampling_rate=2),
            flow(nbytes=300, protocol=17, dst_port=53),
            flow(nbytes=40, protocol=1, dst_port=None),
            flow(None, nbytes=7, protocol=None, dst_port=None),  # unaddressed counts too
        ]
    )
    clock.now += 10
    summary = agg.rotate()
    assert [(p.protocol, p.name, p.bytes, p.flows) for p in summary.protocols] == [
        (6, "TCP", 2000, 2),
        (17, "UDP", 300, 1),
        (1, "ICMP", 40, 1),
        (None, None, 7, 1),
    ]
    assert summary.ports == (
        asnf.PortTotals(6, 443, 2000, 6, 2),
        asnf.PortTotals(17, 53, 300, 2, 1),
    )
    assert summary.other_ports == asnf.FlowTotals(0, 0, 0)
    assert summary.seconds == 10
    assert summary.bits_per_second() == 2347 * 8 / 10
    assert summary.bits_per_second(summary.protocols[1]) == 240.0
    assert summary.bits_per_second(summary.hosts[0]) == summary.hosts[0].bytes * 0.8
    assert agg.rotate().protocols == ()  # a new window starts empty


def test_bits_per_second_of_a_window_of_no_length() -> None:
    agg = asnf.FlowAggregator(clock=Clock())
    agg.add([flow()])
    assert agg.summary().bits_per_second() is None


def test_ports_need_by_port() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow()])
    summary = agg.rotate()
    assert (summary.ports, summary.other_ports) == ((), asnf.FlowTotals(0, 0, 0))
    assert summary.protocols == (asnf.ProtocolTotals(6, 100, 2, 1),)


def test_folded_pairs_keep_protocol_and_port_sums() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES, by_port=True)
    agg.add(
        [
            flow(f"192.0.2.{n}", nbytes=1000 + n, protocol=6 if n % 2 else 17, dst_port=n % 5)
            for n in range(40)
        ]
        + [flow(f"192.0.2.{n}", nbytes=1, protocol=1, dst_port=None) for n in range(40, 45)]
    )
    summary = agg.rotate()
    assert summary.other_pairs.flows > 0
    assert sum(p.flows for p in summary.protocols) == summary.total.flows == 45
    assert sum(p.bytes for p in summary.protocols) == summary.total.bytes
    with_port = [p for p in summary.pairs if p.dst_port is not None]
    assert sum(p.flows for p in summary.ports) == sum(p.flows for p in with_port)
    assert sum(p.flows for p in summary.ports) + summary.other_ports.flows == 40
    assert {(p.protocol, p.port) for p in summary.ports} <= {
        (6 if n % 2 else 17, n % 5) for n in range(40)
    }


def test_icmp_type_and_code_are_not_ports() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES, by_port=True)
    agg.add([flow(protocol=1, dst_port=2048), flow(protocol=58, dst_port=32768), flow()])
    agg.add([flow(f"192.0.2.{n}", nbytes=1, protocol=1, dst_port=n) for n in range(40)])
    summary = agg.rotate()
    assert summary.other_pairs.flows > 0
    assert [(p.protocol, p.port) for p in summary.ports] == [(6, 443)]
    assert summary.other_ports == asnf.FlowTotals(0, 0, 0)
    assert {p.protocol for p in summary.protocols} == {1, 6, 58}


# --- written for the mutation test of 0.5.0 ------------------------------------


def test_folded_sums_are_exact() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES, by_port=True)
    flows = [flow(f"192.0.2.{n}", nbytes=10 + n, packets=n + 1, dst_port=n) for n in range(40)]
    agg.add(flows)
    summary = agg.rotate()
    kept = {(p.src, p.dst_port) for p in summary.pairs}
    folded = [f for f in flows if (f.src, f.dst_port) not in kept]
    assert len(folded) > 1
    expected = asnf.FlowTotals(
        sum(f.bytes or 0 for f in folded), sum(f.packets or 0 for f in folded), len(folded)
    )
    assert summary.other_pairs == expected
    assert summary.other_ports == expected
    assert summary.protocols == (asnf.ProtocolTotals(6, *dataclasses.astuple(summary.total)),)


def test_without_by_port_folding_leaves_other_ports_empty() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES)
    agg.add([flow(f"192.0.2.{n}", nbytes=10 + n, dst_port=n) for n in range(40)])
    summary = agg.rotate()
    assert summary.other_pairs.flows > 0
    assert summary.other_ports == asnf.FlowTotals(0, 0, 0)


def test_interfaces_add_up_and_a_missing_index_skips_only_its_side() -> None:
    agg = asnf.FlowAggregator(interfaces=True)
    agg.add([flow(nbytes=100, packets=2, input_if=None, output_if=3)] * 2)
    (interface,) = agg.rotate().interfaces
    assert (interface.index, interface.bytes_out, interface.packets_out, interface.flows_out) == (
        3,
        200,
        4,
        2,
    )


def test_ties_in_bytes_go_to_more_flows() -> None:
    agg = asnf.FlowAggregator(networks={"192.0.2.0/25": "A", "192.0.2.128/25": "B"})
    agg.add([flow("192.0.2.1", nbytes=100, protocol=17)])
    agg.add([flow("192.0.2.200", nbytes=50, protocol=6)] * 2)
    summary = agg.rotate()
    assert [p.protocol for p in summary.protocols] == [6, 17]
    assert [p.src for p in summary.pairs] == ["192.0.2.200", "192.0.2.1"]
    assert [n.name for n in summary.networks] == [None, "B", "A"]  # None: the destination
    assert [(n.src, n.dst) for n in summary.network_pairs] == [("B", None), ("A", None)]


def test_unaddressed_flows_keep_their_protocol() -> None:
    agg = asnf.FlowAggregator()
    agg.add([flow(None, protocol=17)])
    assert agg.rotate().protocols == (asnf.ProtocolTotals(17, 100, 2, 1),)


def test_bits_per_second_of_a_short_window() -> None:
    clock = Clock()
    agg = asnf.FlowAggregator(clock=clock)
    agg.add([flow(nbytes=100)])
    clock.now += 0.5
    assert agg.summary().bits_per_second() == 1600.0


def test_folded_pairs_keep_their_flow_counts_per_protocol() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES)
    agg.add([flow(f"192.0.2.{n}", nbytes=10 + n, protocol=17) for n in range(40)] * 2)
    summary = agg.rotate()
    assert summary.other_pairs.flows > summary.other_pairs.flows // 2 > 0
    assert summary.protocols == (asnf.ProtocolTotals(17, *dataclasses.astuple(summary.total)),)


def test_network_ties_count_flows_in_both_directions() -> None:
    agg = asnf.FlowAggregator(networks={"192.0.2.0/25": "A", "192.0.2.128/25": "B"})
    agg.add([flow("192.0.2.1", "198.51.100.1", nbytes=100)])  # A: one flow out
    agg.add([flow("198.51.100.1", "192.0.2.200", nbytes=50)] * 2)  # B: two flows in
    names = [n.name for n in agg.rotate().networks]
    assert names.index("B") < names.index("A")


# --- review 3 -----------------------------------------------------------------


def test_a_detached_window_builds_its_summary_elsewhere() -> None:
    import threading  # noqa: PLC0415

    now = [1000.0]
    agg = asnf.FlowAggregator(clock=lambda: now[0])
    agg.add([flow(), flow(dst="198.51.100.2")])
    now[0] = 1060.0
    window = agg.detach()
    # The aggregator goes on at once; the window is not touched again.
    agg.add([flow(src="192.0.2.9")])
    built: list[asnf.FlowSummary] = []
    thread = threading.Thread(target=lambda: built.append(window.summary()))
    thread.start()
    thread.join()
    (summary,) = built
    assert (summary.start, summary.end, summary.total.flows) == (1000.0, 1060.0, 2)
    assert window.summary() is summary
    assert agg.summary().total.flows == 1
    assert agg.summary().start == 1060.0


def test_settings_are_read_only() -> None:
    agg = asnf.FlowAggregator()
    for name, value in (
        ("max_pairs", 10**9),
        ("max_hosts", 0),
        ("by_port", True),
        ("ipv6_prefix", None),
        ("interfaces", True),
    ):
        with pytest.raises(AttributeError):
            setattr(agg, name, value)


def test_the_window_is_measured_on_a_clock_that_does_not_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time  # noqa: PLC0415

    wall = [1_000_000.0]
    mono = [50.0]
    monkeypatch.setattr(time, "time", lambda: wall[0])
    monkeypatch.setattr(time, "monotonic", lambda: mono[0])
    agg = asnf.FlowAggregator(clock=time.time)
    agg.add([flow()])
    wall[0] -= 3600  # NTP stepped the wall clock back an hour
    mono[0] += 60
    summary = agg.rotate()
    assert summary.seconds == 60
    assert summary.bits_per_second() == 100 * 8 / 60
    # It ran for the last minute by the clock as it is now, and so do the
    # windows after it: they do not keep the wrong date for good.
    assert (summary.start, summary.end) == (wall[0] - 60, wall[0])
    wall[0] += 60.25  # an NTP client slewing the clock is no step
    mono[0] += 60
    following = agg.detach().summary()
    assert (following.start, following.end) == (summary.end, summary.end + 60)


def test_local_networks_as_one_string_is_refused_clearly() -> None:
    with pytest.raises(asnf.ConfigError, match="single string"):
        asnf.FlowAggregator(local_networks="192.0.2.0/24", ipv6_prefix=64)


def test_top_counts_must_be_whole_numbers() -> None:
    summary = asnf.FlowAggregator().rotate()
    with pytest.raises(TypeError):
        summary.top_pairs(2.0)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        summary.top_hosts("3")  # type: ignore[arg-type]


def test_a_full_table_at_the_largest_bound_stays_quick() -> None:
    import time  # noqa: PLC0415

    agg = asnf.FlowAggregator(max_pairs=MAX_ENTRIES, max_hosts=MAX_ENTRIES)
    flows = [
        flow(f"2001:db8::{n:x}", "198.51.100.1", nbytes=n + 1) for n in range(MAX_ENTRIES + 10)
    ]
    agg.add(flows[:MAX_ENTRIES])
    began = time.perf_counter()
    agg.add(flows[MAX_ENTRIES:])  # folds both tables
    folded = time.perf_counter() - began
    began = time.perf_counter()
    window = agg.detach()
    detached = time.perf_counter() - began
    assert window.summary().total.flows == MAX_ENTRIES + 10
    # Generous for CI runners with coverage; was 157 ms at 100,000.
    assert folded < 0.1, folded
    assert detached < 0.001, detached


def test_folded_pairs_keep_their_flows_in_the_protocol_totals() -> None:
    agg = asnf.FlowAggregator(max_pairs=MIN_ENTRIES)
    agg.add(
        flow(f"192.0.2.{n}", "198.51.100.1", protocol=17)
        for n in range(1, 4 * MIN_ENTRIES)
        for _ in range(2)
    )
    summary = agg.summary()
    assert summary.other_pairs.flows > 0
    (udp,) = summary.protocols
    assert (udp.protocol, udp.flows) == (17, 2 * (4 * MIN_ENTRIES - 1))
