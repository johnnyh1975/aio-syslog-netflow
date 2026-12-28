"""The commands end to end, on the loopback interface with real sockets."""

from __future__ import annotations

import asyncio
import dataclasses
import io
import json
import shutil
import socket
import ssl
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

import pytest
from aio_syslog_netflow_tools import validate, verify_netflow, verify_syslog
from aio_syslog_netflow_tools._cli import explain_bind_error, free_port, until
from aio_syslog_netflow_tools._report import FAILED, OK, OTHER, SKIPPED, WARN, Report, is_label

import aio_syslog_netflow as asnf
from aio_syslog_netflow import testing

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


needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


@pytest.fixture
def certificate(tmp_path: Path) -> tuple[Path, Path]:
    """A throwaway self-signed certificate and its key, from openssl."""
    cert, key = tmp_path / "cert.pem", tmp_path / "key.pem"
    subprocess.run(  # noqa: S603
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",  # noqa: S607
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=validate.example.org"],
        check=True, capture_output=True,
    )  # fmt: skip
    return cert, key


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
    tmp_path: Path, capsys: pytest.CaptureFixture[str], request: pytest.FixtureRequest
) -> None:
    arguments = ["--skip-port-check", "--report", str(tmp_path / "v.json")]
    with_tls = shutil.which("openssl") is not None  # the rest runs without it
    if with_tls:
        cert, key = request.getfixturevalue("certificate")
        arguments += ["--tls-cert", str(cert), "--tls-key", str(key)]
    code = validate.main(arguments)
    out = capsys.readouterr().out
    assert code == 0, out
    results = json.loads((tmp_path / "v.json").read_text())["results"]
    statuses = {r["name"]: r["status"] for r in results}
    assert FAILED not in statuses.values()
    for name in (
        "UDP: receive and decode",
        "TCP: line feed, octet counting, last line at close",
        "NetFlow v9 and IPFIX: templates, both address families, restart",
        "Other settings on a used port are refused",
        "Loss accounting under a burst",
        "TLS support",
    ):
        assert statuses[name] in (OK, WARN), name
    assert statuses["NetFlow v9 and IPFIX: templates, both address families, restart"] == OK
    if with_tls:
        assert statuses["TLS: your certificate"] == OK
        assert statuses["TLS: certificate validity"] == WARN  # one day left


def test_tls_options_need_a_certificate(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        validate.main(["--tls-key", "key.pem"])
    assert "need --tls-cert" in capsys.readouterr().err


async def test_without_a_certificate_tls_is_skipped() -> None:
    report = _report()
    await validate.check_tls(report, None)
    assert report.results[0].status == SKIPPED
    assert "--tls-cert" in report.results[0].detail


@needs_openssl
async def test_a_message_arrives_over_tls(certificate: tuple[Path, Path]) -> None:
    report = _report()
    await validate.check_tls(report, asnf.TlsSettings(str(certificate[0]), str(certificate[1])))
    dates, served = report.results
    assert dates.name == "TLS: certificate validity"
    assert served.status == OK, served.detail
    assert "arrived" in served.detail


@needs_openssl
async def test_with_a_client_ca_a_sender_without_certificate_is_refused(
    certificate: tuple[Path, Path],
) -> None:
    cert, key = certificate
    report = _report()
    await validate.check_tls(report, asnf.TlsSettings(str(cert), str(key), client_ca=str(cert)))
    served = report.results[-1]
    assert served.status == OK, served.detail
    assert "refused" in served.detail


@needs_openssl
def test_certificate_dates_and_names(certificate: tuple[Path, Path]) -> None:
    cert = str(certificate[0])
    now = time.time()
    states = []
    for moment in (now, now - 86400 * 2, now + 86400 * 2):
        report = _report()
        validate.check_certificate_dates(report, cert, moment)
        states.append((report.results[0].status, report.results[0].detail.split(" ")[0]))
    assert states == [(WARN, "expires"), (FAILED, "not"), (FAILED, "expired")]
    report = _report()
    validate.check_certificate_dates(report, cert)
    assert "no subjectAltName" in report.results[0].detail


def test_unreadable_certificate_dates_are_skipped(tmp_path: Path) -> None:
    report = _report()
    validate.check_certificate_dates(report, str(tmp_path / "none.pem"))
    assert report.results[0].status == SKIPPED


async def test_an_unreadable_certificate_fails_with_the_reason(tmp_path: Path) -> None:
    bad = tmp_path / "cert.pem"
    bad.write_text("not a certificate\n")
    report = _report()
    await validate.check_tls(report, asnf.TlsSettings(str(bad)))
    assert report.results[0].status == FAILED
    assert "tls.certfile" in report.results[0].detail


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
    assert [(r.name, r.status) for r in report.results][1:] == [
        ("broken", FAILED),
        ("Other settings on a used port are refused", OK),
        ("TLS: your certificate", SKIPPED),
    ]
    assert "RuntimeError: boom" in report.results[1].detail


async def test_a_crashing_tls_check_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    async def broken(report: Report, tls: asnf.TlsSettings | None) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr(validate, "CHECKS", ())
    monkeypatch.setattr(validate, "check_tls", broken)
    report = _report()
    await validate.validate(report, check_usual_ports=False)
    assert (report.results[-1].name, report.results[-1].status) == ("tls", FAILED)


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
    # The Sophos line names its device (device_name), which becomes its host.
    assert sophos["hostname"] == "host1"
    assert rfc5424["hostname"] == "host2"
    assert rfc5424["msg"] == "Accepted password for user1"
    assert rfc5424["raw"].startswith("1 2026-12-10T10:00:01Z host2 sshd")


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
        facility=asnf.Facility.USER,
        severity=asnf.Severity.ERROR,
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
    assert "Long messages" not in statuses
    assert "TLS on a plain port" not in statuses


def test_verify_names_cut_messages_and_tls_on_a_plain_port() -> None:
    stats = {
        "listener": {
            "rejected_acl": 0,
            "messages_cut": 3,
            "tls_on_plain_port": 1,
            "kernel_drops": 0,
        },
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, verify_syslog.Capture(samples=0), stats, seconds=10)
    # Nothing arrived: the hint names the cause.
    assert report.results[0].status == FAILED
    assert "spoke TLS to this plain TCP port" in report.results[0].detail
    capture = verify_syslog.Capture(samples=0)
    capture(asnf.Batch((_line("x"),), {}))
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    statuses = {r.name: (r.status, r.detail) for r in report.results}
    assert statuses["Long messages"] == (WARN, "3 longer than the limit arrived cut to it")
    status, detail = statuses["TLS on a plain port"]
    assert status == FAILED
    assert "Secure log transmission" in detail
    assert "--transport tls" in detail
    assert statuses["Losses"] == (WARN, "{'tls_on_plain_port': 1}")


def _line(msg: str) -> asnf.SyslogMessage:
    return asnf.SyslogMessage(
        received_at=1_000_000.0,
        source="127.0.0.1",
        transport=asnf.Transport.UDP,
        facility=asnf.Facility.DAEMON,
        severity=asnf.Severity.INFO,
        format=asnf.Format.NONE,
        timestamp=None,
        hostname=None,
        app_name=None,
        procid=None,
        msgid=None,
        structured_data={},
        msg=msg,
    )


def test_verify_reports_what_sophos_lines_show() -> None:
    capture = verify_syslog.Capture(samples=0)
    standard = (
        'device_name="fw-example" timestamp="1970-01-12T13:46:40+0000" '
        'log_type="Firewall" log_component="Firewall Rule" log_id="1" log_id=1 '
        'log_occurrence="4"'
    )
    legacy = 'device="SFW" log_type="Event" log_component="GUI" ether_type=Unknown (0x0000)'
    capture(asnf.Batch(tuple(_line(m) for m in (standard, legacy, legacy + "\x00" + legacy)), {}))
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    statuses = {r.name: (r.status, r.detail) for r in report.results}
    facts = dict(report.facts)
    assert facts["Sophos formats"] == {"standard": 1, "legacy": 2}
    assert facts["Sophos aggregated lines"] == "1 with log_occurrence > 1, up to 4"
    assert statuses["Sophos line shape"][0] == WARN
    assert "'log_id': 1" in statuses["Sophos line shape"][1]
    assert "'ether_type': 3" in statuses["Sophos line shape"][1]
    assert statuses["Sophos records per message"][0] == WARN
    assert statuses["Control characters"][0] == WARN
    assert "\\\\x00" in statuses["Control characters"][1]
    # The parser sets the message time, so "Device clock" covers it.
    assert "Sophos clock (timestamp field)" not in statuses


def test_verify_reports_which_sfos_rules_fired() -> None:
    capture = verify_syslog.Capture(samples=0)

    def parsed(at: float, **fields: str) -> asnf.SyslogMessage:
        # What the report's count of Sophos lines looks at.
        line = 'device_name="fw-example" log_type="Firewall" log_component="Firewall Rule"'
        return dataclasses.replace(_line(line), received_at=at, fields=fields, parser="sophos_sfos")

    denied = {"log_type": "Firewall", "log_subtype": "Denied", "src_ip": "192.0.2.7"}
    gateway = {"log_type": "Event", "log_component": "Gateway", "message": "Gateway WAN2 is Down"}
    lines = [parsed(1000.0 + n, **denied) for n in range(20)]
    lines.append(parsed(1030.0, **gateway))
    capture(asnf.Batch(tuple(lines), {}))
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    facts = dict(report.facts)
    assert facts["SFOS event rules that fired"] == {
        "denied_traffic": 1,
        "gateway_status (not yet checked on a device)": 1,
    }
    assert facts["SFOS lines repeating an earlier one (RepeatFilter)"] == 19  # noqa: PLR2004
    # The rules' keys (addresses) stay out of the report.
    assert "192.0.2.7" not in str(facts)


def test_verify_without_parsed_lines_reports_no_rules() -> None:
    capture = verify_syslog.Capture(samples=0)
    line = 'device_name="fw-example" log_type="Firewall" log_component="Firewall Rule"'
    capture(asnf.Batch((_line(line),), {}))
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    assert "Sophos Firewall lines" in dict(report.facts)
    assert "SFOS event rules that fired" not in dict(report.facts)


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


def test_failed_tls_handshakes_are_named() -> None:
    stats = {
        "listener": {"rejected_acl": 0, "tls_handshake_failures": 3, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, verify_syslog.Capture(samples=0), stats, seconds=10)
    status, detail = report.results[0].status, report.results[0].detail
    assert status == FAILED
    assert "3 TLS handshakes failed" in detail
    capture = verify_syslog.Capture(samples=0)
    capture(asnf.Batch((_line("x"),), {}))
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    assert {r.name: r.status for r in report.results}["TLS handshakes"] == WARN


@pytest.mark.parametrize(
    ("listener", "hint"),
    [
        ({"connections_accepted": 0, "tls_handshakes": 0}, "no connection reached this port"),
        ({"connections_accepted": 2, "tls_handshakes": 0}, "2 connections opened but sent"),
        ({"connections_accepted": 2, "tls_handshakes": 2}, "2 TLS connections were set up"),
        ({}, "check the device's syslog target (this machine's address, port, protocol)"),
    ],
)
def test_verify_says_how_far_a_silent_device_got(listener: dict[str, int], hint: str) -> None:
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None, **listener},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, verify_syslog.Capture(samples=0), stats, seconds=10)
    assert report.results[0].status == FAILED
    assert hint in report.results[0].detail


def test_connection_progress() -> None:
    progress = verify_syslog.connection_progress
    assert progress({"connections_accepted": 1}) == "connections 1"
    assert progress({"connections_accepted": 1, "tls_handshakes": 0}) == "connections 1"
    assert (
        progress({"connections_accepted": 3, "tls_handshakes": 2, "tls_handshake_failures": 1})
        == "connections 3, TLS handshakes 2 ok / 1 failed"
    )


def test_tls_arguments_of_verify_syslog(capsys: pytest.CaptureFixture[str]) -> None:
    for argv, error in (
        (["--source", "127.0.0.1", "--transport", "tls"], "--transport tls needs --tls-cert"),
        (["--source", "127.0.0.1", "--tls-cert", "c.pem"], "need --transport tls"),
    ):
        with pytest.raises(SystemExit) as raised:
            verify_syslog.main(argv)
        assert raised.value.code == 2
        assert error in capsys.readouterr().err


@needs_openssl
async def test_verify_syslog_receives_over_tls_with_a_nul_frame_end(
    certificate: tuple[Path, Path],
) -> None:
    """As a Sophos Firewall sends with "Secure log transmission" on."""
    cert, key = certificate
    port = free_port(socket.SOCK_STREAM)
    report = _report()
    spec = asnf.ListenerSpec(
        asnf.Transport.TLS, port, bind="127.0.0.1", tls=asnf.TlsSettings(cert, key)
    )
    task = asyncio.create_task(
        verify_syslog.receive(
            report, spec, ["127.0.0.1"], duration=1.0, zone=None, samples=0, dump=None
        )
    )
    await asyncio.sleep(0.2)
    context = ssl.create_default_context(cafile=str(cert))
    context.check_hostname = False
    _, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=context, server_hostname="validate.example.org"
    )
    line = b'<30>device_name="fw-example" timestamp="2026-12-10T07:58:01+0100" '
    line += b'log_type="Firewall" log_component="Firewall Rule"\x00'
    writer.write(line * 2)
    await writer.drain()
    writer.close()
    await task
    statuses = {r.name: (r.status, r.detail) for r in report.results}
    assert statuses["Listening"][0] == OK
    assert statuses["Messages from the device"][0] == OK, statuses
    assert statuses["Messages from the device"][1].startswith("2 in")
    assert "Control characters" not in statuses
    assert dict(report.facts)["Sophos formats"] == {"standard": 2}
    assert "connections 1, TLS handshakes 1 ok / 0 failed" in report.out.getvalue()  # type: ignore[attr-defined]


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


# --- found by the review of 0.1.0 --------------------------------------------


@pytest.mark.parametrize("command", [verify_syslog.main, verify_netflow.main])
def test_an_output_file_that_cannot_be_written_stops_before_listening(
    command: object, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    main = command  # a command's main(argv)
    for argv, reason in (
        (["--dump", str(tmp_path / "missing" / "x.jsonl")], "does not exist"),
        (["--report", str(tmp_path)], "is a folder"),
        (["--dump", str(tmp_path / "a"), "--report", str(tmp_path / "a")], "different files"),
    ):
        started = time.monotonic()
        with pytest.raises(SystemExit) as raised:
            main(["--source", "127.0.0.1", "--duration", "30", *argv])  # type: ignore[operator]
        assert raised.value.code == 2
        assert time.monotonic() - started < 5
        assert reason in capsys.readouterr().err


def test_the_json_report_carries_no_real_address(tmp_path: Path) -> None:
    report = _report()
    report.add("Listening", OK, f"UDP port 5140, accepting {HOME}")
    report.fact("exporters", {f"{HOME} domain 0": 3})
    report.write_json(tmp_path / "r.json")
    text = (tmp_path / "r.json").read_text()
    assert HOME not in text
    assert "192.0.2.1" in text


def test_validate_report_that_cannot_be_written_stops_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        validate.main(["--report", str(tmp_path / "missing" / "r.json")])
    assert raised.value.code == 2
    assert "does not exist" in capsys.readouterr().err


def test_dump_with_no_samples_is_refused(capsys: pytest.CaptureFixture[str]) -> None:
    for main, flag in ((verify_syslog.main, "--samples"), (verify_netflow.main, "--exports")):
        with pytest.raises(SystemExit):
            main(["--source", "127.0.0.1", "--dump", "x.jsonl", flag, "0"])
        assert "would write nothing" in capsys.readouterr().err


def test_the_report_hides_paths_and_names(tmp_path: Path) -> None:
    out = io.StringIO()
    report = Report("t", out=out)
    report.anonymizer.host("nas.home.example")
    report.add("TLS", FAILED, "tls.keyfile: /home/jdoe/certs/nokey.pem does not exist")
    report.add("Names", OK, "names: nas.home.example, C:\\Users\\jdoe\\x.pem")
    report.fact("capture", f"on {HOME}")
    report.write_json(tmp_path / "r.json")
    for text in (out.getvalue(), (tmp_path / "r.json").read_text()):
        assert "jdoe" not in text
        assert "nas.home" not in text
        assert HOME not in text
        assert "nokey.pem" in text


def test_certificate_names_get_stand_ins(tmp_path: Path) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        pytest.skip("needs the openssl command")
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(  # noqa: S603
        [openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "400", "-subj", "/CN=x",
         "-addext", "subjectAltName=DNS:ha.jdoe-family.example"],
        check=True, capture_output=True,
    )  # fmt: skip
    report = _report()
    validate.check_certificate_dates(report, str(cert))
    assert "jdoe" not in report.results[0].detail
    assert "names: host1" in report.results[0].detail


@pytest.mark.parametrize(("platform", "hint"), [("darwin", True), ("linux", False)])
async def test_sharing_without_a_second_loopback_says_how_to_add_one_on_macos(
    monkeypatch: pytest.MonkeyPatch, platform: str, *, hint: bool
) -> None:
    def no_second_loopback(port: int, data: bytes, source: str = "127.0.0.1") -> None:
        raise OSError("cannot assign requested address")

    monkeypatch.setattr(validate, "_send_udp", no_second_loopback)
    monkeypatch.setattr("sys.platform", platform)
    report = _report()
    await validate.check_sharing(report)
    [result] = report.results
    assert result.status == SKIPPED
    assert ("ifconfig lo0 alias 127.0.0.2" in result.detail) is hint


def test_the_header_says_that_addresses_are_stand_ins() -> None:
    # A tester read "accepting 192.0.2.1/16" as the wrong network.
    out = io.StringIO()
    Report("test", out=out).header()
    assert "stand-ins" in out.getvalue()


async def test_validate_checks_the_sophos_parser() -> None:
    report = _report()
    await validate.check_sophos_parser(report)
    [result] = report.results
    assert (result.name, result.status) == ("Sophos Firewall parser", OK)


async def test_validate_reports_a_sophos_parser_that_reads_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(validate, "SAMPLE_SFOS", b"<30>not a firewall line")
    report = _report()
    await validate.check_sophos_parser(report)
    [result] = report.results
    assert result.status == FAILED
    assert "parser None" in result.detail


def _sophos_capture(*, parsed: bool) -> verify_syslog.Capture:
    capture = verify_syslog.Capture(samples=0)
    line = _line(
        'device_name="fw" timestamp="1970-01-12T13:46:40+0000" log_type="Event" log_component="API"'
    )
    if parsed:
        line = dataclasses.replace(line, parser="sophos_sfos", fields={"device_name": "fw"})
    capture(asnf.Batch((line, line), {}))
    return capture


@pytest.mark.parametrize(
    ("parsed", "duplicates", "status", "detail"),
    [
        (True, 0, OK, "all 2 Sophos lines read into fields"),
        (True, 3, OK, "all 2 Sophos lines read into fields; 3 repeated keys left out"),
        (False, 0, WARN, "2 of 2 Sophos lines could not be read"),
    ],
)
def test_verify_says_whether_the_parser_read_every_sophos_line(
    parsed: bool, duplicates: int, status: str, detail: str
) -> None:
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1, "duplicate_keys": duplicates},
    }
    report = _report()
    verify_syslog.assess(report, _sophos_capture(parsed=parsed), stats, seconds=10)
    result = next(r for r in report.results if r.name == "Sophos parser")
    assert result.status == status
    assert result.detail.startswith(detail)


def test_verify_names_sophos_lines_read_in_part() -> None:
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1, "parse_partial": 2},
    }
    report = _report()
    verify_syslog.assess(report, _sophos_capture(parsed=True), stats, seconds=10)
    result = next(r for r in report.results if r.name == "Sophos lines cut short")
    assert result.status == WARN
    assert result.detail.startswith("2 Sophos lines were read only in part")


def test_verify_counts_unread_sophos_lines_per_message() -> None:
    # A line the parser read that the tools' own check does not take for
    # Sophos must not hide a Sophos line the parser left unread.
    capture = verify_syslog.Capture(samples=0)
    sophos = _line('device_name="fw" log_type="Event" log_component="API"')
    other = dataclasses.replace(
        _line("something else entirely"), parser="sophos_sfos", fields={"a": "1"}
    )
    capture(asnf.Batch((sophos, other), {}))
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    report = _report()
    verify_syslog.assess(report, capture, stats, seconds=10)
    result = next(r for r in report.results if r.name == "Sophos parser")
    assert (result.status, result.detail[:40]) == (WARN, "1 of 1 Sophos lines could not be read in")


def test_the_capture_callback_only_counts_and_buffers(monkeypatch: pytest.MonkeyPatch) -> None:
    capture = verify_syslog.Capture(samples=0)
    line = _line('device_name="fw" log_type="Event" log_component="API"')
    capture(asnf.Batch((line,) * 120, {}))
    assert (capture.count, capture.sophos.lines) == (120, 0)
    assert capture.digest(verify_syslog.DIGEST_SLICE) == verify_syslog.DIGEST_SLICE
    assert capture.sophos.lines == verify_syslog.DIGEST_SLICE
    capture.finish()
    assert capture.sophos.lines == 120
    monkeypatch.setattr(verify_syslog, "MAX_PENDING", 10)
    capture(asnf.Batch((line,) * 15, {}))
    assert (capture.count, capture.not_analysed) == (135, 5)
    report = _report()
    stats = {
        "listener": {"rejected_acl": 0, "kernel_drops": None},
        "subscription": {"callback_ms_max": 0.1},
    }
    verify_syslog.assess(report, capture, stats, seconds=10)
    assert capture.sophos.lines == 130
    assert dict(report.facts)["messages counted but not analysed (too many at once)"] == 5


async def test_the_capture_digests_while_listening() -> None:
    capture = verify_syslog.Capture(samples=0)
    capture(asnf.Batch((_line("x"),) * 120, {}))
    running = True
    task = asyncio.create_task(capture.digest_while(lambda: running))
    await until(lambda: not capture._pending, 2)
    running = False
    await task
    assert sum(capture.formats.values()) == 120


@needs_openssl
async def test_verify_syslog_names_mutual_tls_in_its_report(
    certificate: tuple[Path, Path],
) -> None:
    cert, key = certificate
    report = _report()
    spec = asnf.ListenerSpec(
        asnf.Transport.TLS,
        free_port(socket.SOCK_STREAM),
        bind="127.0.0.1",
        tls=asnf.TlsSettings(cert, key, client_ca=cert),
    )
    await verify_syslog.receive(
        report, spec, ["127.0.0.1"], duration=0.1, zone=None, samples=0, dump=None
    )
    assert "mutual TLS (client CA)" in report.results[0].detail
    assert "no connection reached this port" in report.results[-1].detail


def test_the_report_hides_home_folders_with_spaces_and_given_paths() -> None:
    out = io.StringIO()
    report = Report("t", out=out)
    report.known_paths("relative/jdoe/server.pem", None)
    report.add("a", "OK", "C:\\Users\\John Doe\\certs\\server.pem")
    report.add("b", "OK", "/home/john doe/x/y.pem and relative/jdoe/server.pem")
    text = out.getvalue()
    for name in ("John", "john", "jdoe"):
        assert name not in text
    assert "…/server.pem" in text
    assert "y.pem" in text


def test_verify_syslog_over_udp_gives_a_udp_hint() -> None:
    out = io.StringIO()
    report = Report("t", out=out)
    stats = {"listener": {"connections_accepted": 0, "rejected_acl": 0}}
    verify_syslog.assess(report, verify_syslog.Capture(samples=0), stats, seconds=10, udp=True)
    assert "no datagram arrived" in out.getvalue()
    assert "TCP/TLS" not in out.getvalue()


@pytest.mark.parametrize("command", [verify_syslog.main, verify_netflow.main])
def test_a_duration_that_is_not_a_number_is_refused(command: Callable[[list[str]], int]) -> None:
    with pytest.raises(SystemExit):
        command(["--duration", "nan", "--source", "192.0.2.1"])


def test_a_dump_replaces_names_in_header_fields(tmp_path: Path) -> None:
    from aio_syslog_netflow_tools.verify_syslog import write_dump

    from aio_syslog_netflow.testing import message as received

    message = received(
        "<14>1 2026-12-10T10:00:00Z fw-keller.mueller.home vpn-mueller.home 4711 "
        "user=jdoe - hello mueller.home",
        keep_raw=True,
    )
    path = tmp_path / "dump.jsonl"
    write_dump(path, [message])
    text = path.read_text("utf-8")
    record = json.loads(text.splitlines()[1])
    assert "mueller" not in text
    assert "jdoe" not in record["msgid"]


def _hostapd(text: str) -> asnf.SyslogMessage:
    return testing.message(f"<30>Dec 22 12:41:50 ap-1 hostapd: {text}")


def test_a_capture_keeps_lines_of_every_wording() -> None:
    """A program that says different things gives samples of each. An
    access point writes several lines when a client leaves; the line of a
    client that joins must still find room."""
    capture = verify_syslog.Capture(samples=200)
    lines = [
        f"phy2-ap0: {text}"
        for mac in (f"02:00:00:00:00:{number:02}" for number in range(8))
        for text in (
            f"AP-STA-DISCONNECTED {mac}",
            f"STA {mac} IEEE 802.11: disassociated",
            f"STA {mac} IEEE 802.11: authenticated",
            f"STA {mac} IEEE 802.11: associated (aid 2)",
        )
    ]
    joined = "phy2-ap0: AP-STA-CONNECTED 02:00:00:00:00:01 auth_alg=ft"
    capture(asnf.Batch(tuple(_hostapd(line) for line in [*lines, joined]), {}))
    capture.finish()
    kept = [message.msg for message in capture.samples]
    assert joined in kept
    # Eight clients left; five lines of a wording are enough.
    assert sum("DISCONNECTED" in line for line in kept) == verify_syslog.SAMPLES_PER_KIND


def test_free_text_of_one_app_leaves_room_for_others() -> None:
    capture = verify_syslog.Capture(samples=200)
    chatty = [_hostapd("word " * count) for count in range(1, 301)]
    other = testing.message("<30>Dec 22 12:41:50 ap-1 netifd: Interface 'lan' is now up")
    capture(asnf.Batch((*chatty, other), {}))
    capture.finish()
    assert len(capture.samples) == verify_syslog.SAMPLES_PER_APP + 1
    assert capture.samples[-1].app_name == "netifd"


# --- names a device sends ----------------------------------------------------


async def _names_reported(udp_port: int, *lines: bytes) -> dict[str, dict[str, int]]:
    """The facts of a report on ``lines`` that count a device's words."""
    report = _report()

    async def sender() -> None:
        await asyncio.sleep(0.2)
        _send(udp_port, *lines)

    task = asyncio.create_task(sender())
    await verify_syslog.receive(
        report,
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        ["127.0.0.1"],
        duration=0.8,
        zone=None,
        samples=0,
        dump=None,
    )
    await task
    text = str([(result.name, result.detail) for result in report.results])
    assert "jane" not in text.lower()
    assert "nas.home" not in text
    return {name: value for name, value in report.facts.items() if isinstance(value, dict)}


def test_the_capture_shows_a_stand_in_for_a_name_that_is_no_program(tmp_path: Path) -> None:
    from aio_syslog_netflow.testing import message as received

    lines = [
        "<30>Dec 24 10:00:00 Janes-Phone: joined",
        "<30>Dec 24 10:00:00 192.0.2.5 Janes-Phone: joined",
        "<30>Dec 24 10:00:00 U7PG2,020000000001,v4.3.20: joined",
        "<30>Dec 24 10:00:00 gate hostapd: Janes-Phone left",
    ]
    messages = [received(line, keep_raw=True) for line in lines]
    verify_syslog.write_dump(tmp_path / "dump", messages)
    text = (tmp_path / "dump").read_text()
    for name in ("Janes-Phone", "020000000001"):
        assert name not in text
    records = [json.loads(line) for line in text.splitlines()[1:]]
    names = [record["app_name"] for record in records]
    assert names[0] == names[1] != names[2]
    assert names[3] == "hostapd"
    assert names[0] in records[3]["msg"]


async def test_the_report_shows_no_app_name_that_may_be_a_host_or_a_person(
    udp_port: int,
) -> None:
    """RFC 3164 lines often leave the host name out: then the word that
    reads as a program may be the device's own name. So it is behind the
    host name a relay adds."""
    header = b"<30>Dec 12 10:00:00 "
    facts = await _names_reported(
        udp_port,
        header + b"Janes-Phone: joined",
        header + b"U7PG2,020000000001,v4.3.20: joined",
        header + b"hostapd: joined",
        header + b"gate hostapd: joined",
        header + b"gate CRON: joined",
        header + b"192.0.2.5 Janes-Phone: joined",
        header + b"Janes-Phone Janes-Phone: joined",
        header + b"relay Janes-Phone: joined",
        header + b"gate jane@example.org: joined",
        header + b"gate nas.example.org: joined",
        header + b"gate https://example.org/x: joined",
        header + b"gate HOST-02-00-00-00-00-01: joined",
    )
    assert facts["most frequent app names"] == {
        "hostapd": 2,
        "CRON": 1,
        OTHER: 9,
    }


async def test_the_report_shows_no_sophos_name_that_is_none(udp_port: int) -> None:
    facts = await _names_reported(
        udp_port,
        b'<30>device_name="fw" timestamp="2026-12-12T21:11:20+0100" log_type="Firewall" '
        b'log_component="Firewall Rule"',
        b'<30>device_name="fw" timestamp="2026-12-12T21:11:20+0100" log_type="Firewall" '
        b'log_component="jane@example.org" jane.doe="1" jane.doe="2" nas.home=a b c x="1"',
    )
    assert "jane" not in str(facts)
    assert facts["Sophos log types / components"] == {"Firewall / Firewall Rule": 1, OTHER: 1}


def test_labels_are_few_plain_words() -> None:
    for shown in ("Firewall / Firewall Rule", "? / ?", "SSL VPN", "dnsmasq-dhcp", "wpa_supplicant"):
        assert is_label(shown), shown
    for hidden in ("", "a" * 81, "nas.home", "jane@home", "02:00:00:00:00:01", "x02-00-00-00-00-01",
                   "x 0200 0000 0001", "https://x", "zw\u00f6lf", "a\nb"):  # fmt: skip
        assert not is_label(hidden), hidden
