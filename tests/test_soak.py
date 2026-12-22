"""scripts/soak.py: a short run of every port passes, and the verdict
fails on what a long run must not show."""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import shutil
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
    assert _script().main([*args, "--sample", "2", "--rate", "50", "--flow-rate", "20",
                           "--report", str(report)]) == 0  # fmt: skip
    found = json.loads(report.read_text())
    assert found["passed"], found["failures"]
    assert found["restarts"] == 1
    streams = found["streams"]
    devices = ("udp-mikrotik", "udp-openwrt", "udp-pf_filterlog", "udp-unifi")
    for name in devices:
        assert streams[name]["events"] > 0
        assert streams[name]["repeats"] > 0
    for name in (*devices, "udp", "udp-rfc", "tcp", "tls", "mtls", "netflow", "ipfix"):
        assert streams[name]["sent"] > 0
        assert streams[name]["delivered"] == streams[name]["sent"]
        assert streams[f"{name}-shared"]["delivered"] == streams[name]["sent"]
        assert streams[f"{name}-stranger"]["delivered"] == 0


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
    rss: tuple[float, float] = (100.0, 100.0),
    minutes: float = 60.0,
) -> dict[str, Any]:
    args = argparse.Namespace(minutes=minutes, restart_every=10, rate=1, flow_rate=1,
                              max_rss_growth=5.0)  # fmt: skip
    ports = {"udp": _Port({"udp": delivered, "udp-stranger": 0}, totals or {})}
    samples = [
        {"minute": minute, "rss_mb": rss[0] + (rss[1] - rss[0]) * minute / minutes,
         "library_objects": objects[0] if minute < minutes / 2 else objects[1],
         "worst_lateness_ms": 1.0}
        for minute in range(0, int(minutes) + 1, 5)
    ]  # fmt: skip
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


def test_growing_memory_fails_only_on_a_long_run() -> None:
    assert "RSS grew" in _verdict(rss=(100.0, 120.0))["failures"][0]
    assert _verdict(rss=(100.0, 120.0), minutes=10)["failures"] == []


def test_the_slope_is_in_mb_per_hour() -> None:
    slope = _script()._slope_per_hour([(0.0, 100.0), (1800.0, 101.0), (3600.0, 102.0)])
    assert slope == pytest.approx(2.0)
