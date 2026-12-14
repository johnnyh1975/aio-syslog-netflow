"""Per-exporter diagnostics: handle.exporters() and the table behind it."""

from __future__ import annotations

from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._exporters import ExporterTable
from aio_syslog_netflow._netflow.decoder import Export, NetflowDecoder
from aio_syslog_netflow._netflow.sequence import Numbering

from .conftest import send_udp
from .netflow import teaching_exports, v5_export, v5_record
from .test_hub_netflow import Flows, netflow, sub
from .test_hub_udp import until

CORPUS = Path(__file__).resolve().parent / "corpus" / "netflow" / "telegraf"


def _exports(case: str, exporter: str) -> list[Export]:
    decoder = NetflowDecoder()
    result = []
    for path in sorted((CORPUS / case).glob("*.bin")):
        export = decoder.decode(path.read_bytes(), exporter=exporter, received_at=1.7e9)
        assert isinstance(export, Export)
        result.append(export)
    return result


def _everyone(exporter: str) -> str | None:
    return exporter


def test_table_sums_a_real_ipfix_exporter() -> None:
    table = ExporterTable()
    for at, export in enumerate(_exports("ipfix_example", "192.0.2.9")):
        table.observe("192.0.2.9", export, 1000.0 + at, 0.000_05)
    stats = table.snapshot(_everyone, {"192.0.2.9": 3})["192.0.2.9"]
    assert stats.versions == frozenset({10})
    assert (stats.exports, stats.flows, stats.options, stats.refused) == (7, 29, 2, 0)
    assert stats.templates == 3
    assert stats.missing_template == 0
    assert stats.decode_us == 50.0
    assert (stats.first_seen, stats.last_seen) == (1000.0, 1006.0)
    assert stats.delay is not None


def test_table_keeps_sampling_rate_numbering_and_refusals() -> None:
    table = ExporterTable()
    (export,) = _exports("issue_20268", "192.0.2.8")
    table.observe("192.0.2.8", export, 5.0, 0.0)
    table.refused("192.0.2.8", 6.0)
    stats = table.snapshot(_everyone, {})["192.0.2.8"]
    assert (stats.sampling_rate, stats.refused, stats.templates, stats.numbering) == (
        500,
        1,
        0,
        None,
    )
    assert stats.versions == frozenset({5})
    assert stats.last_seen == 6.0


def _record(end: float | None) -> asnf.FlowRecord:
    return asnf.FlowRecord(
        received_at=0.0,
        exporter="192.0.2.1",
        observation_domain=0,
        version=5,
        src=None,
        dst=None,
        src_port=None,
        dst_port=None,
        protocol=None,
        packets=None,
        bytes=None,
        start=None,
        end=end,
        input_if=None,
        output_if=None,
        tcp_flags=None,
        tos=None,
        sampling_rate=None,
    )


def test_delay_is_never_negative_and_averages() -> None:
    table = ExporterTable()
    table.observe("192.0.2.1", Export(5, [_record(90.0)]), 100.0, 0.0)
    assert table.snapshot(_everyone, {})["192.0.2.1"].delay == 10.0
    # A flow that ends after it arrived (clock ahead) counts as no delay.
    table.observe("192.0.2.1", Export(5, [_record(200.0)]), 100.0, 0.0)
    assert table.snapshot(_everyone, {})["192.0.2.1"].delay == 9.375
    # Flows without times leave the average alone.
    table.observe("192.0.2.1", Export(5, [_record(None)]), 100.0, 0.0)
    assert table.snapshot(_everyone, {})["192.0.2.1"].delay == 9.375


def test_table_is_bounded_and_filtered() -> None:
    table = ExporterTable(limit=2)
    for n in (1, 2, 3):
        table.refused(f"192.0.2.{n}", float(n))
    table.refused("192.0.2.2", 4.0)  # heard from again: kept longest
    table.refused("192.0.2.4", 5.0)
    assert (len(table), table.evicted) == (2, 2)
    only_four = table.snapshot(lambda e: e if e.endswith(".4") else None, {})
    assert list(only_four) == ["192.0.2.4"]


async def test_handle_exporters_through_the_hub(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        teaching, sequence = teaching_exports()
        send_udp(udp_port, *teaching, v5_export([v5_record()] * 2, sequence=sequence + 5))
        send_udp(udp_port, b"\x00\x05 too short")
        await until(
            lambda: (
                handle.exporters().get("127.0.0.1", None) is not None
                and handle.exporters()["127.0.0.1"].refused == 1
            )
        )
        stats = handle.exporters()["127.0.0.1"]
        assert stats.versions == frozenset({5})
        assert stats.numbering == "flows"
        assert stats.missing == 5
        assert stats.flows == len(got.flows)
        assert stats.decode_us is not None
        assert "127.0.0.1" not in str(handle.stats())
    finally:
        await handle.close()
    # Read-only calls keep giving the last state after closing.
    assert handle.exporters().keys() == {"127.0.0.1"}


async def test_exporters_needs_a_netflow_port(udp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        asnf.Subscription("test", ["127.0.0.1"], lambda batch: None),
    )
    try:
        with pytest.raises(asnf.PayloadError, match="NetFlow"):
            handle.exporters()
    finally:
        await handle.close()


def test_counts_add_up_over_exports_and_refusals() -> None:
    # Written for the mutation test of 0.5.0: every counter must add up.
    table = ExporterTable()
    exporter = "192.0.2.1"
    for _ in range(2):
        by_export = Export(9, [], missing=3, recovered=1, numbering=Numbering.EXPORTS)
        by_export.missing_template = 2
        by_export.clock_off = True
        table.observe(exporter, by_export, 10.0, 0.00000123456)
        table.observe(exporter, Export(9, [], missing=5, recovered=2), 10.0, 0.00000123456)
    table.refused(exporter, 11.0)
    table.refused(exporter, 12.0)
    stats = table.snapshot(_everyone, {})[exporter]
    assert (stats.missing_exports, stats.recovered_exports) == (6, 2)
    assert (stats.missing, stats.recovered) == (10, 4)
    assert (stats.missing_template, stats.clock_off, stats.refused) == (4, 2, 2)
    assert stats.decode_us == 1.2  # one decimal
    assert stats.recovered == 4


def test_decode_time_and_delay_are_averaged_and_rounded() -> None:
    table = ExporterTable()
    exporter = "192.0.2.1"
    table.observe(exporter, Export(5, [_record(99.87655)]), 100.0, 0.000002)
    table.observe(exporter, Export(5, [_record(99.87655)]), 100.0, 0.000004)
    stats = table.snapshot(_everyone, {})[exporter]
    assert stats.decode_us == 2.1  # 2 + (4 - 2) / 16, not the last value
    assert stats.delay == 0.123  # three decimals


def test_a_refused_exporter_is_seen_once_at_its_time() -> None:
    table = ExporterTable()
    table.refused("192.0.2.1", 5.0)
    stats = table.snapshot(_everyone, {})["192.0.2.1"]
    assert (stats.first_seen, stats.last_seen, stats.refused) == (5.0, 5.0, 1)


def test_numbering_is_none_when_the_processes_of_an_address_disagree() -> None:
    table = ExporterTable()
    flows = Export(5, [], numbering=Numbering.FLOWS, stream=1)
    table.observe("192.0.2.1", flows, 100.0, 0.0)
    assert table.snapshot(lambda _: "ok", {})["192.0.2.1"].numbering is asnf.Numbering.FLOWS
    table.observe("192.0.2.1", Export(9, [], numbering=Numbering.EXPORTS, stream=2), 101.0, 0.0)
    assert table.snapshot(lambda _: "ok", {})["192.0.2.1"].numbering is None
    # The same process learning again replaces its own entry only.
    table.observe("192.0.2.1", Export(9, [], numbering=Numbering.FLOWS, stream=2), 102.0, 0.0)
    assert table.snapshot(lambda _: "ok", {})["192.0.2.1"].numbering == "flows"
