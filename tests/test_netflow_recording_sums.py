"""Recorded flows of real exporters, from the datagram on the port to the
sums of the aggregator: Sophos Firewall (v5) and softflowd (v9, IPFIX).

The expected sums are added up here from the recordings, not by the library.
"""

from __future__ import annotations

import json
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import pytest

import aio_syslog_netflow as asnf

from .conftest import send_udp
from .netflow import v5_export, v5_record
from .test_hub_netflow import Flows, netflow, sub
from .test_hub_udp import until

CORPUS = Path(__file__).resolve().parent / "corpus" / "netflow"
#: The exporter's uptime in the datagrams, longer than its oldest flow.
UPTIME = 3_600_000


def sophos_exports() -> list[list[dict[str, Any]]]:
    recording = json.loads((CORPUS / "sophos" / "v5-flows.json").read_text())
    names = recording["fields"]
    return [
        [dict(zip(names, values, strict=True)) for values in export]
        for export in recording["exports"]
    ]


def sophos_datagram(flows: list[dict[str, Any]], sequence: int) -> bytes:
    return v5_export(
        [
            v5_record(
                src=flow["src"],
                dst=flow["dst"],
                next_hop="0.0.0.0",
                input_if=flow["input_if"],
                output_if=flow["output_if"],
                packets=flow["packets"],
                octets=flow["bytes"],
                first=UPTIME + round(flow["start"] * 1000),
                last=UPTIME + round(flow["end"] * 1000),
                src_port=flow["src_port"],
                dst_port=flow["dst_port"],
                tcp_flags=0,
                protocol=flow["protocol"],
                src_mask=0,
                dst_mask=0,
            )
            for flow in flows
        ],
        uptime=UPTIME,
        secs=int(time.time()),
        sequence=sequence,
    )


def added_up(flows: list[dict[str, Any]], *names: str) -> dict[tuple[Any, ...], tuple[int, ...]]:
    """Bytes, packets and flows per value of ``names``."""
    sums: dict[tuple[Any, ...], list[int]] = defaultdict(lambda: [0, 0, 0])
    for flow in flows:
        entry = sums[tuple(flow[name] for name in names)]
        entry[0] += flow["bytes"]
        entry[1] += flow["packets"]
        entry[2] += 1
    return {key: tuple(entry) for key, entry in sums.items()}


async def summary_of(port: int, datagrams: list[bytes], flows: int) -> asnf.FlowSummary:
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(port), sub(got, netflow=asnf.NetFlowFilter({5, 9, 10}))
    )
    try:
        send_udp(port, *datagrams)
        await until(lambda: len(got.flows) >= flows)
    finally:
        await handle.close()
    aggregator = asnf.FlowAggregator(interfaces=True)
    for batch in got.batches:
        aggregator.add(batch)
    return aggregator.rotate()


def check(summary: asnf.FlowSummary, flows: list[dict[str, Any]]) -> None:
    ((_, total),) = added_up(flows).items()
    assert summary.total == asnf.FlowTotals(*total)
    assert {
        (p.src, p.dst, p.protocol): (p.bytes, p.packets, p.flows) for p in summary.pairs
    } == added_up(flows, "src", "dst", "protocol")
    sent, received = added_up(flows, "src"), added_up(flows, "dst")
    nothing = (0, 0, 0)
    assert {
        h.address: (h.bytes_out, h.packets_out, h.flows_out, h.bytes_in, h.packets_in, h.flows_in)
        for h in summary.hosts
    } == {
        address: sent.get((address,), nothing) + received.get((address,), nothing)
        for (address,) in sent | received
    }
    assert {(p.protocol,): (p.bytes, p.packets, p.flows) for p in summary.protocols} == added_up(
        flows, "protocol"
    )
    assert summary.without_counts == 0
    assert not summary.incomplete


async def test_sophos_flows_add_up(udp_port: int) -> None:
    exports = sophos_exports()
    flows = [flow for export in exports for flow in export]
    datagrams = []
    sequence = 0
    for export in exports:
        datagrams.append(sophos_datagram(export, sequence))
        sequence += len(export)
    summary = await summary_of(udp_port, datagrams, len(flows))
    # Written down, so a recording cut short does not go unnoticed.
    assert summary.total == asnf.FlowTotals(714_717, 1_278, 80)
    check(summary, flows)
    entered, left = added_up(flows, "input_if"), added_up(flows, "output_if")
    nothing = (0, 0, 0)
    assert {
        (i.exporter, i.index): (
            (i.bytes_in, i.packets_in, i.flows_in),
            (i.bytes_out, i.packets_out, i.flows_out),
        )
        for i in summary.interfaces
    } == {
        ("127.0.0.1", index): (entered.get((index,), nothing), left.get((index,), nothing))
        for (index,) in entered | left
    }


@pytest.mark.parametrize("case", ["v9", "ipfix"])
async def test_softflowd_flows_add_up(udp_port: int, case: str) -> None:
    folder = CORPUS / "softflowd" / case
    flows = json.loads((folder / "expected.json").read_text())["flows"]
    datagrams = [path.read_bytes() for path in sorted(folder.glob("*.bin"))]
    check(await summary_of(udp_port, datagrams, len(flows)), flows)
