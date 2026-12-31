"""scripts/soak.py: a short run of every port passes, and the verdict
fails on what a long run must not show."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import shutil
import socket
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import testing

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "soak.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("soak", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["soak"] = module  # its dataclasses look themselves up there
    spec.loader.exec_module(module)
    return module


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")
def test_a_short_run_of_every_port_passes(tmp_path: Path) -> None:
    report = tmp_path / "soak.json"
    args = ["--minutes", "0.2", "--cycle", "4", "--gap", "1", "--restart-every", "1"]
    # A device port gets a quarter of the rate, shared by all its lines. A
    # cycle must hold the 20 blocks of one sender that denied_traffic waits for.
    assert _script().main([*args, "--sample", "2", "--rate", "150", "--flow-rate", "20",
                           "--report", str(report)]) == 0  # fmt: skip
    found = json.loads(report.read_text())
    assert found["passed"], found["failures"]
    assert found["restarts"] == 1
    streams = found["streams"]
    parsers = (
        "linux_firewall",
        "mikrotik",
        "openwrt",
        "pf_filterlog",
        "pf_firewall",
        "proxmox",
        "unifi",
    )
    devices = [f"udp-{name}" for name in parsers]
    for name in devices:
        assert streams[name]["events"] > 0
        assert streams[name]["repeats"] > 0
    for name in (*devices, "udp", "udp-rfc", "tcp", "tls", "mtls", "netflow", "ipfix"):
        assert streams[name]["sent"] > 0
        assert streams[name]["delivered"] == streams[name]["sent"]
        assert streams[f"{name}-shared"]["delivered"] == streams[name]["sent"]
        assert streams[f"{name}-stranger"]["delivered"] == 0


def test_no_two_ports_of_a_run_are_the_same(monkeypatch: pytest.MonkeyPatch) -> None:
    """The system may name a port again that no one has bound yet."""
    soak = _script()
    named = iter([40951, 40951, 40951, 40952])

    class Probe(socket.socket):
        def getsockname(self) -> Any:
            return ("127.0.0.1", next(named))

    monkeypatch.setattr(soak.socket, "socket", Probe)
    taken: set[int] = set()
    ports = [soak._free_port(socket.SOCK_DGRAM, taken) for _ in range(2)]
    assert ports == [40951, 40952]


async def test_a_sample_during_a_restart_sees_no_closed_subscription(udp_port: int) -> None:
    """The run closes its ports itself; a sample may come between two of
    a port's subscriptions."""
    soak = _script()
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")
    port = soak.Port("udp", spec, ["udp", "udp-shared", "udp-stranger"])
    await port.open()
    assert port.health() == ["ok"] * 3
    seen: list[str] = []

    async def sample() -> None:
        while True:
            seen.extend(port.health())
            await asyncio.sleep(0)

    sampling = asyncio.create_task(sample())
    await port.close()
    sampling.cancel()
    assert set(seen) <= {"ok"}
    assert port.health() == []


class _Port:
    lost = 0
    repeats = 3
    events = 1
    eventful = True

    def __init__(self, delivered: dict[str, int], totals: dict[str, float]) -> None:
        self.owners = list(delivered)
        self.delivered = delivered
        self.totals = totals
        self.options = {"parser": asnf.parsers.UNIFI}
        self.passed = next(iter(delivered.values())) - self.repeats - self.lost


def _verdict(
    delivered: int = 10,
    totals: dict[str, float] | None = None,
    objects: tuple[int, int] = (100, 100),
    memory: str = "rss_mb",
    grown: float = 0.0,
    minutes: float = 60.0,
) -> dict[str, Any]:
    args = argparse.Namespace(minutes=minutes, restart_every=10, rate=1, flow_rate=1,
                              max_growth=5.0, max_block_growth=20_000,
                              max_rss_growth=20.0)  # fmt: skip
    ports = {"udp": _Port({"udp": delivered, "udp-stranger": 0}, totals or {})}
    samples = [
        {"minute": minute, "rss_mb": 100.0, "malloc_used_mb": 8.0, "python_blocks": 130_000,
         "library_objects": objects[0] if minute < minutes / 2 else objects[1],
         "worst_lateness_ms": 1.0}
        for minute in range(0, int(minutes) + 1, 5)
    ]  # fmt: skip
    for sample in samples:
        sample[memory] += grown * sample["minute"] / minutes
    result: dict[str, Any] = _script()._verdict(args, ports, {"udp": 10}, samples, [], 60)
    return result


def test_a_clean_run_passes() -> None:
    assert _verdict()["failures"] == []


def test_a_lost_message_fails() -> None:
    assert _verdict(delivered=9)["failures"] == ["udp: expected 10, delivered 9"]


def test_a_repeat_nobody_counts_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_Port, "lost", 1)
    assert _verdict()["failures"] == ["udp: 6 passed and 3 held back"]


@pytest.mark.parametrize(
    ("counter", "found"), [("events", "0 events, 3 repeats"), ("repeats", "1 events, 0 repeats")]
)
def test_a_parser_without_events_or_repeats_fails(
    monkeypatch: pytest.MonkeyPatch, counter: str, found: str
) -> None:
    monkeypatch.setattr(_Port, counter, 0)
    assert _verdict()["failures"] == [f"udp: {found}"]


async def test_a_repeat_filter_that_keeps_too_much_counts_as_growth(udp_port: int) -> None:
    soak = _script()
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")
    port = soak.Port("udp", spec, ["udp"], {"parser": asnf.parsers.UNIFI}, lines=2)
    await port.open()
    try:
        port._filter.filter([testing.message(f"line {number}") for number in range(9)])
        assert port.watched() == 4  # a run and a message for each of its two lines
    finally:
        await port.close()


def test_an_error_counter_fails() -> None:
    assert _verdict(totals={"kernel_drops": 3})["failures"] == ["udp: {'kernel_drops': 3}"]


def test_growing_library_objects_fail() -> None:
    assert "library objects grew" in _verdict(objects=(100, 400))["failures"][0]


@pytest.mark.parametrize(
    ("memory", "allowed", "grown"),
    [("rss_mb", 19.0, 21.0), ("malloc_used_mb", 4.0, 6.0), ("python_blocks", 19_000, 21_000)],
)
def test_growing_memory_fails_only_on_a_long_run(memory: str, allowed: float, grown: float) -> None:
    assert _verdict(memory=memory, grown=allowed)["failures"] == []
    assert f"{memory} grew" in _verdict(memory=memory, grown=grown)["failures"][0]
    short = 50 if memory == "rss_mb" else 10
    assert _verdict(memory=memory, grown=grown, minutes=short)["failures"] == []


def test_a_system_without_glibc_is_measured_by_the_rest(monkeypatch: pytest.MonkeyPatch) -> None:
    soak = _script()

    def no_library(_name: None) -> None:
        raise OSError

    monkeypatch.setattr(soak.ctypes, "CDLL", no_library)
    assert soak._memory()["malloc_used_mb"] is None


@pytest.mark.skipif(sys.platform != "linux", reason="needs glibc")
def test_kept_memory_counts_as_used() -> None:
    soak = _script()
    before = soak._malloc_used_mb()
    if before is None:
        pytest.skip("needs glibc 2.33 or later")
    kept = bytearray(50 * 1024 * 1024)
    assert soak._malloc_used_mb() - before > 45
    del kept
    assert soak._malloc_used_mb() - before < 5


def test_the_slope_is_in_mb_per_hour() -> None:
    slope = _script()._slope_per_hour([(0.0, 100.0), (1800.0, 101.0), (3600.0, 102.0)])
    assert slope == pytest.approx(2.0)
