"""asnf-validate --throughput: rising rates on loopback, judged."""

from __future__ import annotations

import asyncio
import io
from typing import Any

import pytest
from aio_syslog_netflow_tools import _throughput as throughput
from aio_syslog_netflow_tools import validate
from aio_syslog_netflow_tools._report import OK, SKIPPED, WARN, Report


def step(rate: int, lost: float = 0.0, sent_share: float = 1.0) -> throughput.Step:
    sent = 1000
    return throughput.Step(rate, rate * sent_share, sent, round(sent * (1 - lost)), 3.0)


def judged(steps: list[throughput.Step], minimum: int = 1_000) -> tuple[str, str]:
    report = Report("test", out=io.StringIO())
    throughput._judge(report, "T", "lines", steps, minimum)
    return report.results[-1].status, report.results[-1].detail


async def test_a_short_climb_of_each_kind_arrives_without_loss() -> None:
    for kind, rates in (("syslog", (200,)), ("netflow", (20,))):
        steps = await throughput.climb(kind, rates, 0.3)
        assert len(steps) == 1, kind
        assert steps[0].delivered == steps[0].sent > 0, kind
        assert throughput.best(steps) is steps[0], kind
    assert steps[0].rate == 20 * throughput.FLOWS_PER_EXPORT  # counted in flows


def test_the_climb_stops_at_the_first_loss_or_a_slow_sender() -> None:
    assert throughput.best([step(100), step(200), step(400, lost=0.2)]) == step(200)
    assert throughput.best([step(100), step(200, sent_share=0.5)]) == step(100)
    assert throughput.best([step(100, lost=0.01)]) is None
    within = step(100, lost=throughput.TOLERANCE / 2)  # one in two thousand
    assert throughput.best([within]) == within


def test_the_verdict_names_what_ended_the_climb() -> None:
    assert judged([step(1_000), step(2_000)]) == (
        OK,
        "2,000 lines/s without loss (the highest rate tried); event loop at most 3 ms late",
    )
    status, detail = judged([step(1_000), step(2_000, lost=0.25)])
    assert status == OK
    assert detail.startswith("1,000 lines/s without loss (lost 25.0% at 2,000/s);")
    status, detail = judged([step(1_000), step(2_000, sent_share=0.5)])
    assert "the sender got out only 1,000 of 2,000/s" in detail
    assert judged([step(500)])[0] == WARN  # below the minimum
    assert judged([step(500, lost=0.5)]) == (WARN, "lost lines already at 500/s")


async def test_without_an_interpreter_it_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.executable", "")
    report = Report("test", out=io.StringIO())
    await throughput.check_throughput(report)
    assert [(r.name, r.status) for r in report.results] == [("Throughput", SKIPPED)]


async def test_validate_runs_it_only_when_asked(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[Report] = []

    async def measured(report: Report) -> None:
        calls.append(report)

    monkeypatch.setattr(validate, "CHECKS", ())
    monkeypatch.setattr(validate, "check_throughput", measured)
    monkeypatch.setattr(validate, "check_tls_support", lambda report: None)
    report = Report("test", out=io.StringIO())
    await validate.validate(report, check_usual_ports=False)
    assert calls == []
    await validate.validate(report, check_usual_ports=False, throughput=True)
    assert calls == [report]
    assert validate.build_parser().parse_args(["--throughput"]).throughput is True


async def test_a_cancelled_climb_stops_its_sender(monkeypatch: pytest.MonkeyPatch) -> None:
    """Closing the dialog in Home Assistant cancels the check: the sending
    process must end with it, not busy-loop on."""
    started: list[asyncio.subprocess.Process] = []
    running = asyncio.Event()
    real = asyncio.create_subprocess_exec

    async def spy(*args: Any, **kwargs: Any) -> asyncio.subprocess.Process:
        process = await real(*args, **kwargs)
        started.append(process)
        running.set()
        return process

    monkeypatch.setattr("asyncio.create_subprocess_exec", spy)
    task = asyncio.create_task(throughput.climb("syslog", (200,), 30.0))
    await asyncio.wait_for(running.wait(), 10)
    await asyncio.sleep(0.1)  # into communicate()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert started[0].returncode is not None
