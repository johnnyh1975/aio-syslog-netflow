"""The commands end to end, on the loopback interface with real sockets."""

from __future__ import annotations

import asyncio
import io
import json
import socket
from pathlib import Path

import pytest
from aio_syslog_netflow_tools import validate, verify_syslog
from aio_syslog_netflow_tools._cli import explain_bind_error, free_port
from aio_syslog_netflow_tools._report import FAILED, OK, SKIPPED, WARN, Report

import aio_syslog_netflow as asnf

HOME = ".".join(("192", "168", "1", "20"))
SOPHOS = (
    '<30>device="SFW" date=2026-12-10 time=11:00:00 timezone="CET" device_name="XGS2100" '
    f'log_type="Firewall" user_name="anna" src_ip={HOME} dst_port=443'
).encode()
RFC5424 = b"<165>1 2026-12-10T10:00:01Z nas.home sshd 42 - - Accepted password for anna"


def _report() -> Report:
    return Report("test", out=io.StringIO())


def _send(port: int, *datagrams: bytes, source: str = "127.0.0.1") -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((source, 0))
        for datagram in datagrams:
            sock.sendto(datagram, ("127.0.0.1", port))


# --- the report ------------------------------------------------------------


def test_the_report_never_fails_on_an_unknown_status() -> None:
    report = _report()
    report.add("odd", "MAYBE", "detail")
    report.add("good", OK)
    report.summary()
    text = report.out.getvalue()  # type: ignore[attr-defined]
    assert "[?] odd: detail (MAYBE)" in text
    assert "1 ok, 0 warnings, 0 failed, 0 skipped" in text
    assert report.exit_code() == 0


def test_only_a_failure_fails_the_run(tmp_path: Path) -> None:
    report = _report()
    for status in (OK, WARN, SKIPPED):
        report.add(status.lower(), status)
    assert report.exit_code() == 0
    report.add("bad", FAILED, "why")
    report.fact("rate", 12)
    assert report.exit_code() == 1
    report.write_json(tmp_path / "r.json")
    data = json.loads((tmp_path / "r.json").read_text())
    assert data["results"][-1] == {"name": "bad", "status": FAILED, "detail": "why"}
    assert data["facts"] == {"rate": 12}
    assert data["library"] == asnf.__version__


def test_bind_errors_are_explained() -> None:
    assert "Home Assistant" in explain_bind_error(asnf.PortInUseError("x", port=5140), 5140)
    assert "5140" in explain_bind_error(asnf.PermissionDeniedError("x", port=514), 514)
    assert "--bind" in explain_bind_error(asnf.AddressNotAvailableError("x", port=1), 1)
    assert explain_bind_error(asnf.BindError("other", port=1), 1) == "other"


# --- asnf-validate ---------------------------------------------------------


def test_validate_passes_on_this_machine(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = validate.main(["--skip-port-check", "--report", str(tmp_path / "v.json")])
    out = capsys.readouterr().out
    assert code == 0, out
    results = json.loads((tmp_path / "v.json").read_text())["results"]
    statuses = {r["name"]: r["status"] for r in results}
    assert FAILED not in statuses.values()
    for name in (
        "UDP: receive and decode",
        "TCP: line feed, octet counting, last line at close",
        "Other settings on a used port are refused",
        "Loss accounting under a burst",
    ):
        assert statuses[name] in (OK, WARN), name


async def test_a_port_in_use_is_a_warning_with_the_reason() -> None:
    port = free_port(socket.SOCK_DGRAM)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(("127.0.0.1", port))
        report = _report()
        await validate.check_ports(report, ((asnf.Transport.UDP, port),))
    assert report.results[0].status == WARN
    assert "already in use" in report.results[0].detail


async def test_a_crashing_check_is_a_failure_not_the_end(monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(report: Report) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(validate, "CHECKS", (broken, validate.check_conflict))
    report = _report()
    await validate.validate(report, check_usual_ports=False)
    assert [(r.name, r.status) for r in report.results] == [
        ("broken", FAILED),
        ("Other settings on a used port are refused", OK),
    ]
    assert "RuntimeError: boom" in report.results[0].detail


# --- asnf-verify-syslog ----------------------------------------------------


async def _receive_while_sending(
    port: int, tmp_path: Path, *datagrams: bytes, source: str = "127.0.0.1"
) -> tuple[Report, Path]:
    report = _report()
    dump = tmp_path / "dump.jsonl"
    spec = asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1")

    async def sender() -> None:
        await asyncio.sleep(0.2)
        _send(port, *datagrams, source=source)

    task = asyncio.create_task(sender())
    await verify_syslog.receive(
        report, spec, ["127.0.0.1"], duration=0.8, zone=None, samples=50, dump=dump
    )
    await task
    return report, dump


async def test_verify_reports_and_writes_an_anonymised_capture(
    udp_port: int, tmp_path: Path
) -> None:
    report, dump = await _receive_while_sending(udp_port, tmp_path, *[SOPHOS, RFC5424] * 10)
    statuses = {r.name: r.status for r in report.results}
    assert statuses["Listening"] == OK
    assert statuses["Messages from the device"] == OK
    assert statuses["Headers"] == OK
    assert statuses["Losses"] == OK
    assert report.facts["Sophos Firewall lines"] == 10
    lines = dump.read_text().splitlines()
    assert "Review every line" in json.loads(lines[0])["_note"]
    records = [json.loads(line) for line in lines[1:]]
    assert len(records) == 2  # identical lines are kept once
    text = dump.read_text()
    for gone in (HOME, "anna", "XGS2100", "nas.home"):
        assert gone not in text
    sophos = next(r for r in records if r["format"] == "none")
    assert 'device="SFW"' in sophos["msg"]
    assert 'user_name="user1"' in sophos["msg"]
    rfc5424 = next(r for r in records if r["format"] == "rfc5424")
    assert rfc5424["hostname"] == "host1"
    assert rfc5424["msg"] == "Accepted password for user1"
    assert rfc5424["raw"].startswith("1 2026-12-10T10:00:01Z host1 sshd")


async def test_verify_without_messages_names_the_likely_cause(
    udp_port: int, tmp_path: Path
) -> None:
    report, dump = await _receive_while_sending(
        udp_port, tmp_path, b"<14>from elsewhere", source="127.0.0.2"
    )
    result = next(r for r in report.results if r.name == "Messages from the device")
    assert result.status == FAILED
    assert "check --source" in result.detail
    assert not dump.exists()


async def test_verify_on_a_taken_port_explains(udp_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as holder:
        holder.bind(("127.0.0.1", udp_port))
        report = _report()
        await verify_syslog.receive(
            report,
            asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1"),
            ["127.0.0.1"],
            duration=0.1,
            zone=None,
            samples=0,
            dump=None,
        )
    assert [(r.name, r.status) for r in report.results] == [("Listening", FAILED)]
    assert "already in use" in report.results[0].detail


def test_verify_assessment_of_problems_and_clock() -> None:
    capture = verify_syslog.Capture(samples=0)
    message = asnf.SyslogMessage(
        received_at=1_000_000.0,
        source="127.0.0.1",
        transport=asnf.Transport.UDP,
        facility=1,
        severity=3,
        format=asnf.Format.RFC3164,
        timestamp=None,
        hostname=None,
        app_name="app",
        procid=None,
        msgid=None,
        structured_data={},
        msg="x",
    )
    capture(asnf.Batch((message,), {}))
    stats = {
        "listener": {"rejected_acl": 0, "no_pri": 2, "ring_overflow": 5, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    statuses = {r.name: (r.status, r.detail) for r in report.results}
    assert statuses["Headers"][0] == WARN
    assert statuses["Losses"] == (WARN, "{'ring_overflow': 5}")
    assert statuses["Device clock"][0] == SKIPPED


def test_verify_argument_errors_exit_before_listening(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (
        ["--source", "127.0.0.1", "--timezone", "Mars/Olympus"],
        ["--source", "127.0.0.1", "--duration", "-1"],
        ["--source", "127.0.0.1", "--port", "70000"],
        ["--port", "5140"],
    ):
        with pytest.raises(SystemExit) as raised:
            verify_syslog.main(argv)
        assert raised.value.code == 2
    assert "unknown time zone" in capsys.readouterr().err


async def test_ctrl_c_ends_the_wait_and_still_reports(udp_port: int) -> None:
    """asyncio.run turns Ctrl-C into a cancellation of the main task."""
    report = _report()
    task = asyncio.create_task(
        verify_syslog.receive(
            report,
            asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1"),
            ["127.0.0.1"],
            duration=0,
            zone=None,
            samples=0,
            dump=None,
        )
    )
    await asyncio.sleep(0.2)
    _send(udp_port, b"<14>before the interrupt")
    await asyncio.sleep(0.3)
    task.cancel()
    await task  # ends normally: the report is what the user is waiting for
    statuses = {r.name: r.status for r in report.results}
    assert statuses["Messages from the device"] == OK


def test_verify_command_line_run(udp_port: int, tmp_path: Path) -> None:
    code = verify_syslog.main(
        [
            "--source",
            "127.0.0.1",
            "--bind",
            "127.0.0.1",
            "--port",
            str(udp_port),
            "--duration",
            "0.2",
            "--timezone",
            "Europe/Berlin",
            "--report",
            str(tmp_path / "r.json"),
        ]
    )
    assert code == 1  # nothing was sent
    results = json.loads((tmp_path / "r.json").read_text())["results"]
    assert [r["status"] for r in results] == [OK, FAILED]
