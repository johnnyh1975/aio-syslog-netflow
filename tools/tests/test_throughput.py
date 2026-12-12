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


def test_a_sender_at_exactly_nine_tenths_still_counts() -> None:
    assert throughput.best([step(100, sent_share=0.9)]) == step(100, sent_share=0.9)


async def test_the_climb_goes_on_while_clean_and_stops_at_the_first_problem(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    planned = {
        100: step(100),
        200: step(200, sent_share=0.9),  # just inside the sender's share
        400: step(400, lost=0.5),  # lost, but the sender kept up
        800: step(800),
    }

    async def fake(kind: str, rate: int, seconds: float) -> throughput.Step:
        return planned[rate]

    monkeypatch.setattr(throughput, "_one_rate", fake)
    steps = await throughput.climb("syslog", (100, 200, 400, 800), 0.1)
    assert steps == [planned[100], planned[200], planned[400]]
    slow = {100: step(100, sent_share=0.5), 200: step(200)}
    monkeypatch.setattr(throughput, "_one_rate", lambda k, r, s: fake_step(slow[r]))
    assert await throughput.climb("syslog", (100, 200), 0.1) == [slow[100]]


async def fake_step(found: throughput.Step) -> throughput.Step:
    return found


def test_the_verdict_names_its_check_and_the_rates_tried() -> None:
    report = Report("test", out=io.StringIO())
    throughput._judge(report, "T", "lines", [step(100), step(200, lost=0.5)], 1)
    assert report.facts == {"T steps": "100/s 0.0% lost, 200/s 50.0% lost"}
    assert (report.results[-1].name, report.results[-1].status) == ("T", OK)
    report = Report("test", out=io.StringIO())
    throughput._judge(report, "T", "lines", [step(100, lost=0.5)], 1)
    assert report.results[-1].name == "T"


async def test_check_throughput_reports_both_payloads(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(throughput, "SYSLOG_RATES", (200,))
    monkeypatch.setattr(throughput, "NETFLOW_RATES", (10,))
    report = Report("test", out=io.StringIO())
    await throughput.check_throughput(report, seconds=0.3)
    names = [result.name for result in report.results]
    assert names == ["Throughput: Sophos syslog over UDP", "Throughput: NetFlow v5"]
    assert [result.status for result in report.results] == [WARN, WARN]  # below the minimum
    assert report.results[0].detail.startswith("200 lines/s without loss")
    assert report.results[1].detail.startswith("300 flows/s without loss")
    assert set(report.facts) == {
        "Throughput: Sophos syslog over UDP steps",
        "Throughput: NetFlow v5 steps",
    }


async def test_one_rate_measures_the_loop_in_milliseconds() -> None:
    measured = await throughput._one_rate("syslog", 200, 0.3)
    assert 0.001 < measured.worst_lateness_ms < 500
    assert measured.sent == measured.delivered > 0


async def test_without_an_interpreter_the_check_says_why(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.executable", "")
    report = Report("test", out=io.StringIO())
    await throughput.check_throughput(report)
    assert [(r.name, r.status, r.detail) for r in report.results] == [
        ("Throughput", SKIPPED, "no Python interpreter to run the sender with")
    ]


async def test_a_step_that_makes_the_loop_late_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    """The host program must not hang while the check overloads it."""
    monkeypatch.setattr(throughput, "STOP_LATENESS", 0.0)

    async def busy() -> None:  # a loop turn that is surely late
        await asyncio.sleep(0.05)
        __import__("time").sleep(0.01)

    task = asyncio.get_running_loop().create_task(busy())
    started = asyncio.get_running_loop().time()
    measured = await throughput._one_rate("syslog", 200, 5.0)
    await task
    assert measured.stopped
    assert asyncio.get_running_loop().time() - started < 3.0  # not the five seconds
    assert measured.lost_share == 1.0
    assert throughput.best([measured]) is None


def test_the_verdict_names_a_stopped_step() -> None:
    stopped = throughput.Step(2_000, 0.0, 0, 10, 250.0, stopped=True)
    status, detail = judged([step(1_000), stopped])
    assert status == OK
    assert detail == (
        "1,000 lines/s without loss (stopped at 2,000/s: the event loop was 250 ms late); "
        "event loop at most 3 ms late"
    )
    report = Report("test", out=io.StringIO())
    throughput._judge(report, "T", "lines", [step(100), stopped], 1)
    assert report.facts == {"T steps": "100/s 0.0% lost, 2,000/s stopped (250 ms late)"}
