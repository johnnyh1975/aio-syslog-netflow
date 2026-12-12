"""The progress callback: a caller with its own display (the Home Assistant
diagnose integration) gets the counts instead of console lines."""

from __future__ import annotations

import asyncio
import io
import socket
import time

import pytest
from aio_syslog_netflow_tools import Progress, validate, verify_netflow, verify_syslog
from aio_syslog_netflow_tools._cli import listen, listening_for
from aio_syslog_netflow_tools._report import OK, Report

import aio_syslog_netflow as asnf

SOPHOS = (
    b'device_name="SFW" timestamp="2026-12-10T10:00:00+0100" device_model="XGS" '
    b'log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" '
    b'src_ip="192.0.2.10" dst_ip="198.51.100.20"'
)


def _report() -> tuple[Report, io.StringIO]:
    out = io.StringIO()
    return Report("test", out=out), out


def test_the_fraction_runs_from_zero_to_one_and_is_none_without_an_end() -> None:
    assert Progress(0.5, 2.0, 0, "messages").fraction == 0.25
    assert Progress(3.0, 2.0, 0, "messages").fraction == 1.0
    assert Progress(3.0, 0.0, 0, "messages").fraction is None


def test_the_ctrl_c_hint_is_only_for_the_console() -> None:
    assert listening_for(30, None) == " for 30 s; Ctrl-C ends early"
    assert listening_for(0, None) == "; Ctrl-C ends"
    assert listening_for(30, print) == " for 30 s"
    assert listening_for(0, print) == ""


async def test_listen_calls_back_instead_of_writing_lines() -> None:
    report, out = _report()
    seen: list[Progress] = []
    await listen(
        1.2, lambda: 7, "flows", time.monotonic(), report, lambda: "x", progress=seen.append
    )
    assert out.getvalue() == ""
    assert [(p.count, p.unit, p.extra, p.duration) for p in seen] == [(7, "flows", "x", 1.2)] * 2
    assert seen[-1].fraction == 1.0


def _send(port: int, *datagrams: bytes) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        for datagram in datagrams:
            sock.sendto(datagram, ("127.0.0.1", port))


async def test_verify_syslog_reports_progress_without_console_lines(udp_port: int) -> None:
    report, out = _report()
    seen: list[Progress] = []
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")

    async def sender() -> None:
        await asyncio.sleep(0.2)
        _send(udp_port, *[SOPHOS] * 5)

    task = asyncio.create_task(sender())
    await verify_syslog.receive(
        report,
        spec,
        ["127.0.0.1"],
        duration=1.1,
        zone=None,
        samples=0,
        dump=None,
        progress=seen.append,
    )
    await task
    assert "..." not in out.getvalue()
    assert "Ctrl-C" not in out.getvalue()
    assert report.results[0].status == OK
    assert seen
    assert (seen[-1].unit, seen[-1].count) == ("messages", 5)


async def test_verify_netflow_reports_progress(udp_port: int) -> None:
    report, out = _report()
    seen: list[Progress] = []
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW, bind="127.0.0.1")
    await verify_netflow.receive(
        report, spec, ["127.0.0.1"], duration=1.1, exports=0, dump=None, progress=seen.append
    )
    assert "Ctrl-C" not in out.getvalue()
    assert seen
    assert (seen[-1].unit, seen[-1].count) == ("flows", 0)


async def test_with_a_callback_a_cancel_ends_the_check_without_a_report() -> None:
    """Ctrl-C in a command still gets the report; a caller with its own
    display (Home Assistant closing the dialog) gets a real cancel."""
    report, _ = _report()
    task = asyncio.create_task(
        listen(30, lambda: 0, "flows", time.monotonic(), report, progress=lambda _: None)
    )
    await asyncio.sleep(0.05)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task

    console = asyncio.create_task(listen(30, lambda: 0, "flows", time.monotonic(), report))
    await asyncio.sleep(0.05)
    console.cancel()
    await console  # swallowed: the command goes on to its report
    assert not console.cancelled()


async def test_a_port_held_in_this_program_is_not_a_failure(udp_port: int) -> None:
    """Inside Home Assistant a listening entry may hold 5140: the machine
    check says so instead of failing."""
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port)  # all addresses
    held = await asnf.get_hub().subscribe(
        spec, asnf.Subscription("asnf_diagnose.entry1", ["192.0.2.1"], lambda batch: None)
    )
    try:
        report, _ = _report()
        await validate.check_ports(report, ((asnf.Transport.UDP, udp_port),))
    finally:
        await held.close()
    assert report.results[-1].status == OK
    assert "asnf_diagnose;" in report.results[-1].detail
    assert "entry1" not in report.results[-1].detail


async def test_console_lines_name_the_count_and_what_else_there_is(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("aio_syslog_netflow_tools._cli.PROGRESS_EVERY", 0.1)
    report, out = _report()
    began = time.monotonic()
    await listen(0.25, lambda: 3, "messages", began, report, lambda: "2 connections")
    took = time.monotonic() - began
    assert 0.25 <= took < 0.6
    lines = out.getvalue().splitlines()
    assert len(lines) == 3
    assert lines[0] == "      ... 3 messages after 0 s; 2 connections"
    report, out = _report()
    await listen(0.15, lambda: 1, "flows", time.monotonic(), report)
    assert out.getvalue().splitlines()[0] == "      ... 1 flows after 0 s"


async def test_a_callback_sees_the_elapsed_time() -> None:
    report, _ = _report()
    seen: list[Progress] = []
    began = time.monotonic()
    await listen(1.1, lambda: 0, "flows", began, report, progress=seen.append)
    assert 0.9 < seen[0].elapsed < 1.1
    assert time.monotonic() - began < 1.6  # the last wait is only what is left


async def test_a_command_cancelled_twice_stops_at_once() -> None:
    """Ctrl-C cancels once; anything that cancels again means it."""
    report, _ = _report()
    task = asyncio.create_task(listen(30, lambda: 0, "flows", time.monotonic(), report))
    await asyncio.sleep(0.05)
    task.cancel()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_without_an_end_it_calls_back_until_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Duration 0 listens until the caller ends it, at the usual pace."""
    monkeypatch.setattr("aio_syslog_netflow_tools._cli.CALLBACK_EVERY", 0.05)
    report, _ = _report()
    seen: list[Progress] = []
    task = asyncio.create_task(
        listen(0, lambda: 0, "flows", time.monotonic(), report, progress=seen.append)
    )
    await asyncio.sleep(0.28)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert 3 <= len(seen) <= 6
    assert seen[-1].fraction is None
