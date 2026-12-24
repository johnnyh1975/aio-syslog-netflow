"""asnf-verify-netflow end to end, on the loopback interface with real sockets."""

from __future__ import annotations

import asyncio
import io
import json
import socket
import time
from pathlib import Path
from typing import Any

import pytest
from aio_syslog_netflow_tools import verify_netflow
from aio_syslog_netflow_tools._anonymize import Anonymizer
from aio_syslog_netflow_tools._report import FAILED, OK, SKIPPED, WARN, Report
from aio_syslog_netflow_tools.validate import (
    FLOW_TEMPLATE,
    data_set,
    flow_record,
    ipfix_message,
    netflow_v5,
    template_set,
)

import aio_syslog_netflow as asnf

HOME = ".".join(("192", "168", "1", "20"))


def _report() -> Report:
    return Report("test", out=io.StringIO())


def _send(port: int, *datagrams: bytes, source: str = "127.0.0.1") -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((source, 0))
        for datagram in datagrams:
            sock.sendto(datagram, ("127.0.0.1", port))


async def _receive_while_sending(
    port: int, tmp_path: Path, *datagrams: bytes, source: str = "127.0.0.1", exports: int = 10
) -> tuple[Report, Path]:
    report = _report()
    dump = tmp_path / "dump.jsonl"
    spec = asnf.ListenerSpec(asnf.Transport.UDP, port, asnf.Payload.NETFLOW, bind="127.0.0.1")

    async def sender() -> None:
        await asyncio.sleep(0.2)
        _send(port, *datagrams, source=source)

    task = asyncio.create_task(sender())
    await verify_netflow.receive(
        report, spec, ["127.0.0.1"], duration=0.8, exports=exports, dump=dump
    )
    await task
    return report, dump


def _statuses(report: Report) -> dict[str, str]:
    return {r.name: r.status for r in report.results}


async def test_verify_reports_and_writes_an_anonymised_capture(
    udp_port: int, tmp_path: Path
) -> None:
    exports = [netflow_v5(2 * i, [443, 53], src=HOME) for i in range(5)]
    report, dump = await _receive_while_sending(udp_port, tmp_path, *exports, exports=3)
    statuses = _statuses(report)
    assert statuses == {
        "Listening": OK,
        "Flows from the device": OK,
        "Exports": OK,
        "Sequence numbers": SKIPPED,
        "Losses on this machine": OK,
        "Exporter clock": OK,
    }
    assert report.facts["protocols"] == {"TCP": 10}
    assert report.facts["sampling"] == {"none": 10}
    exporters = report.facts["exporters"]
    assert isinstance(exporters, dict)
    (exporter,) = exporters.values()
    assert (exporter["versions"], exporter["exports"], exporter["flows"]) == ([5], 5, 10)
    assert exporter["decode_us"] is not None
    lines = dump.read_text().splitlines()
    assert "Anonymised" in json.loads(lines[0])["_note"]
    records = [json.loads(line) for line in lines[1:]]
    assert len(records) == 3
    assert HOME not in dump.read_text()
    flow = records[0]["flows"][0]
    assert flow["src"] == "192.0.2.1"  # the first address replaced
    assert flow["dst"] == "198.51.100.20"  # documentation addresses stay
    assert (flow["dst_port"], flow["protocol"], flow["packets"]) == (443, 6, 10)
    # The export stamps whole seconds, so arrival is up to a second later.
    assert flow["end"] - flow["start"] == pytest.approx(1.5, abs=0.002)
    assert -2.0 < flow["end"] <= -0.5
    assert records[0]["arrival"] == 0.0
    assert records[0]["exporter"] == "127.0.0.1"


async def test_traffic_exported_twice_doubles_its_pair(udp_port: int, tmp_path: Path) -> None:
    """The volume check in the README relies on it: nothing is folded away."""
    pairs = []
    for copies in (1, 2):
        exports = [netflow_v5(i, [443]) for i in range(copies)]
        report, _ = await _receive_while_sending(udp_port, tmp_path, *exports)
        largest = report.facts["largest pairs (bytes, flows)"]
        assert isinstance(largest, dict)
        (pair,) = largest.values()
        pairs.append([int(number) for number in pair.split(" / ")])
    (once, one), (twice, two) = pairs
    assert (one, two) == (1, 2)
    assert twice == 2 * once > 0


async def test_missing_flows_are_reported(udp_port: int, tmp_path: Path) -> None:
    # Nine exports of two flows teach the library that flows are numbered.
    sequences = [*range(0, 18, 2), 20, 22]
    exports = [netflow_v5(sequence, [443, 53]) for sequence in sequences]
    report, _ = await _receive_while_sending(udp_port, tmp_path, *exports, exports=11)
    result = next(r for r in report.results if r.name == "Sequence numbers")
    assert result.status == WARN, result.detail
    assert result.detail.startswith("2 flows (8.3%) went missing")
    assert report.facts["numbering"] == {"127.0.0.1 domain 0": "flows"}


async def test_verify_without_flows_names_the_likely_cause(udp_port: int, tmp_path: Path) -> None:
    report, dump = await _receive_while_sending(udp_port, tmp_path, netflow_v5(0, [443], version=7))
    result = next(r for r in report.results if r.name == "Flows from the device")
    assert result.status == FAILED
    assert "only 5, 9 and IPFIX" in result.detail
    assert not dump.exists()


async def test_verify_with_a_stranger_names_the_source(udp_port: int, tmp_path: Path) -> None:
    report, _ = await _receive_while_sending(
        udp_port, tmp_path, netflow_v5(0, [443]), source="127.0.0.2"
    )
    result = next(r for r in report.results if r.name == "Flows from the device")
    assert "check --source" in result.detail


async def test_verify_with_nothing_names_the_collector(udp_port: int, tmp_path: Path) -> None:
    report, _ = await _receive_while_sending(udp_port, tmp_path)
    result = next(r for r in report.results if r.name == "Flows from the device")
    assert "NetFlow collector" in result.detail


async def test_verify_on_a_taken_port_explains(udp_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(("127.0.0.1", udp_port))
        report = _report()
        await verify_netflow.receive(
            report,
            asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW, bind="127.0.0.1"),
            ["127.0.0.1"],
            duration=0.1,
            exports=0,
            dump=None,
        )
    assert [(r.name, r.status) for r in report.results] == [("Listening", FAILED)]
    assert "already in use" in report.results[0].detail


async def test_verify_with_an_invalid_source_explains(udp_port: int) -> None:
    report = _report()
    await verify_netflow.receive(
        report,
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW),
        ["not an address"],
        duration=0.1,
        exports=0,
        dump=None,
    )
    assert [(r.name, r.status) for r in report.results] == [("Listening", FAILED)]


# --- the assessment, from made-up statistics -----------------------------------


def _flow(
    received_at: float,
    *,
    start: float | None,
    end: float | None,
    sampling: int | None = None,
    version: int = 5,
) -> asnf.FlowRecord:
    return asnf.FlowRecord(
        received_at=received_at,
        exporter="192.0.2.1",
        observation_domain=0,
        version=version,
        src="192.0.2.10",
        dst="198.51.100.20",
        src_port=50_000,
        dst_port=0,
        protocol=99,
        packets=1,
        bytes=100,
        start=start,
        end=end,
        input_if=1,
        output_if=2,
        tcp_flags=0,
        tos=0,
        sampling_rate=sampling,
    )


def _stats(**listener: int | None) -> dict[str, Any]:
    counters: dict[str, Any] = dict.fromkeys(
        (
            "rejected_acl",
            "malformed",
            "unsupported_version",
            "flows",
            "flows_missing",
            "flows_recovered",
            "exports_missing",
            "exports_recovered",
            "out_of_order",
            "exporter_restarts",
            "ring_overflow",
            "kernel_drops",
            "internal_errors",
            "templates",
            "templates_learned",
            "templates_rejected",
            "templates_evicted",
            "templates_redefined",
            "missing_template",
            "option_records",
        ),
        0,
    )
    counters.update(listener)
    return {"listener": counters, "subscription": {"callback_ms_max": 0.1}}


def _assessed(
    flows: list[asnf.FlowRecord], numbering: dict[str, str] | None = None, **listener: int | None
) -> Report:
    capture = verify_netflow.Capture(exports=0)
    capture(asnf.FlowBatch(tuple(flows)))
    report = _report()
    stats = {**_stats(flows=len(flows), **listener), "numbering": numbering or {"x": "flows"}}
    verify_netflow.assess(report, capture, stats, 10.0)
    return report


def _one(report: Report, name: str) -> tuple[str, str]:
    result = next(r for r in report.results if r.name == name)
    return result.status, result.detail


def test_lost_exports_of_an_exporter_that_numbers_exports_are_reported() -> None:
    now = time.time()
    flows = [_flow(now, start=now - 2, end=now - 1)]
    report = _assessed(flows, {"192.0.2.1 domain 0": "exports"}, exports_missing=3)
    status, detail = _one(report, "Sequence numbers")
    assert status == WARN
    assert detail.startswith("3 exports (their flows cannot be counted) went missing")
    assert "numbered by 192.0.2.1 domain 0: exports" in detail
    assert report.facts["numbering"] == {"192.0.2.1 domain 0": "exports"}


def test_before_the_numbering_is_learned_no_gap_is_judged() -> None:
    now = time.time()
    report = _assessed([_flow(now, start=now - 2, end=now - 1)], {"x": "not learned yet"})
    status, detail = _one(report, "Sequence numbers")
    assert status == SKIPPED
    assert "listen longer" in detail


def test_problems_and_clocks() -> None:
    now = 1_000_000.0
    ahead = _assessed([_flow(now, start=now, end=now + 600)])
    assert _one(ahead, "Exporter clock") == (
        WARN,
        "flows end 600 s after they arrived: the device's clock is ahead",
    )
    behind = _assessed([_flow(now, start=now - 4000, end=now - 3000)])
    assert _one(behind, "Exporter clock")[0] == WARN
    assert "clock is behind" in _one(behind, "Exporter clock")[1]
    backwards = _assessed([_flow(now, start=now - 1, end=now - 2)])
    assert "end before they start" in _one(backwards, "Exporter clock")[1]
    unknown = _assessed([_flow(now, start=None, end=None, sampling=100)])
    assert _one(unknown, "Exporter clock")[0] == SKIPPED
    assert unknown.facts["sampling"] == {"1 in 100": 1}
    assert unknown.facts["protocols"] == {"99": 1}

    refused = _assessed(
        [_flow(now, start=now - 2, end=now - 1)], malformed=2, ring_overflow=3, kernel_drops=None
    )
    assert _one(refused, "Exports") == (WARN, "refused: {'malformed': 2}")
    assert _one(refused, "Losses on this machine") == (WARN, "{'ring_overflow': 3}")
    unknown_drops = _assessed([_flow(now, start=now - 2, end=now - 1)], kernel_drops=None)
    assert "cannot be read" in _one(unknown_drops, "Losses on this machine")[1]


def test_command_line_run(udp_port: int, tmp_path: Path) -> None:
    code = verify_netflow.main(
        [
            "--source",
            "127.0.0.1",
            "--bind",
            "127.0.0.1",
            "--port",
            str(udp_port),
            "--duration",
            "0.2",
            "--report",
            str(tmp_path / "r.json"),
        ]
    )
    assert code == 1  # nothing was sent
    results = json.loads((tmp_path / "r.json").read_text())["results"]
    assert [r["status"] for r in results] == [OK, FAILED]


@pytest.mark.parametrize(
    "argv",
    [["--source", "192.0.2.1", "--duration", "-1"], ["--source", "192.0.2.1", "--port", "0"]],
)
def test_argument_errors_exit_before_listening(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as stop:
        verify_netflow.main(argv)
    assert stop.value.code == 2
    assert "error:" in capsys.readouterr().err


# --- NetFlow v9 and IPFIX ---------------------------------------------------

HOME6 = ":".join(("2a02", "8070", "1", "", "20"))


async def test_ipfix_is_reported_and_its_capture_anonymised(udp_port: int, tmp_path: Path) -> None:
    fields = (*FLOW_TEMPLATE, (82, 8), (147, 6), (313, 4), (400, 2))
    tail = b"eth0\0\0\0\0" + b"secret" + bytes.fromhex("45000054") + b"\x00\x07"
    v4 = flow_record(HOME, "198.51.100.20", 443) + tail
    v6 = flow_record(HOME6, "2001:db8::20", 53) + tail
    exports = [
        ipfix_message(data_set(256, v4)),
        ipfix_message(template_set(256, fields), data_set(256, v4, v6), sequence=1),
    ]
    report, dump = await _receive_while_sending(udp_port, tmp_path, *exports)
    assert _one(report, "Flows from the device")[0] == OK
    status, detail = _one(report, "Templates")
    assert status == OK
    assert "1 known, 1 learned or changed, 1 data sets before their template" in detail
    assert report.facts["versions"] == {"IPFIX": 2}
    text = dump.read_text()
    assert HOME not in text
    assert HOME6 not in text
    assert "secret" not in text
    assert "eth0" not in text
    (export,) = [json.loads(line) for line in text.splitlines()[1:]]
    first, second = export["flows"]
    assert (first["src"], second["src"]) == ("192.0.2.1", "2001:db8::1")
    assert first["extra"] == {
        "sourceMacAddress": "02:00:00:00:00:00",
        "interfaceName": "interfaceName1",
        "wlanSSID": "wlanSSID1",
        "ipHeaderPacketSection": "[4 bytes]",
        "ie400": "[number]",
    }
    assert verify_netflow._extra(Anonymizer(), "sourceIPv4Address", 5) == "[number]"
    assert verify_netflow._extra(Anonymizer(), "e9.1", "0102") == "[2 bytes]"
    assert verify_netflow._extra(Anonymizer(), "octetDeltaCount", 5) == 5


async def test_data_without_a_template_names_the_cause(udp_port: int, tmp_path: Path) -> None:
    data = ipfix_message(data_set(256, flow_record("192.0.2.10", "198.51.100.20", 443)))
    report, _ = await _receive_while_sending(udp_port, tmp_path, data)
    status, detail = _one(report, "Flows from the device")
    assert status == FAILED
    assert "1 data sets arrived before their template" in detail


def test_template_trouble_is_reported() -> None:
    now = time.time()
    flows = [_flow(now, start=now - 2, end=now - 1, version=9)]
    rejected = _assessed(flows, templates_rejected=2, templates=1)
    status, detail = _one(rejected, "Templates")
    assert status == WARN
    assert "{'templates_rejected': 2}" in detail
    redefined = _assessed(flows, templates_redefined=1)
    assert _one(redefined, "Templates")[0] == WARN
    assert "changes the layout" in _one(redefined, "Templates")[1]
    plain = _assessed([_flow(now, start=now - 2, end=now - 1)])
    assert all(r.name != "Templates" for r in plain.results)
    learned_only = _assessed([_flow(now, start=now - 2, end=now - 1)], templates_learned=1)
    assert _one(learned_only, "Templates")[0] == OK


def test_flow_durations_and_flows_per_export_are_reported() -> None:
    now = time.time()
    flows = [
        _flow(now, start=now - 61, end=now - 1),
        _flow(now, start=now - 3, end=now - 1),
        _flow(now, start=now - 2, end=now - 1),
        _flow(now + 1, start=None, end=None),
    ]
    facts = _assessed(flows).facts
    assert facts["flows per export (median / most)"] == "2 / 3"
    assert facts["flow duration in s (median / most, near the active timeout)"] == "2.0 / 60.0"
    assert facts["IPv6 flows"] == 0


def test_largest_pairs_and_hosts_are_reported() -> None:
    now = time.time()
    flows = [_flow(now, start=now - 2, end=now - 1) for _ in range(3)]
    report = _assessed(flows)
    pairs = report.facts["largest pairs (bytes, flows)"]
    assert isinstance(pairs, dict)
    assert len(pairs) == 1
    assert pairs == {"192.0.2.10 -> 198.51.100.20 99": "300 / 3"}
    hosts = report.facts["largest hosts (bytes out / in)"]
    assert isinstance(hosts, dict)
    assert hosts == {"192.0.2.10": "300 / 0", "198.51.100.20": "0 / 300"}
    assert report.facts["pairs"] == "1"


def test_address_elements_of_an_unusual_length_keep_only_their_length() -> None:
    anonymizer = Anonymizer()
    assert verify_netflow._address(anonymizer, "5db8d8225db8d8225db8d822") == "[12 bytes]"
    assert verify_netflow._address(anonymizer, "192.0.2.9") == "192.0.2.9"
