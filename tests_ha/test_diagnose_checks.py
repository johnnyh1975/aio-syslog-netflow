"""The checks in the diagnose entry's options: menu, progress, result page,
and the report files, end to end with real sockets on 127.0.0.1."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import socket
import subprocess
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

import pytest
from aio_syslog_netflow_tools import OK, WARN, Report
from aio_syslog_netflow_tools import _throughput as throughput
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType, UnknownFlow
from pytest_homeassistant_custom_component.common import MockConfigEntry

from custom_components.asnf_diagnose import checks, config_flow

DOMAIN = "asnf_diagnose"
#: In pieces: the repository holds no private address.
HOME = ".".join(("192", "168", "1", "20"))
SOPHOS = (
    b'device_name="SFW" timestamp="2026-12-12T10:00:00+0100" device_model="XGS" '
    b'log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" '
    b'src_ip="192.0.2.10" dst_ip="198.51.100.20"'
)


@pytest.fixture
async def entry(hass: HomeAssistant, tmp_path: Path) -> MockConfigEntry:
    # Reports go to <config>/asnf_diagnose: a temporary folder, not the
    # harness's own testing_config inside site-packages.
    hass.config.config_dir = str(tmp_path)
    entry = MockConfigEntry(domain=DOMAIN, unique_id="diagnose", data={"kind": "diagnose"})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    return entry


async def _choose(hass: HomeAssistant, entry: MockConfigEntry, check: str) -> dict[str, Any]:
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.MENU
    assert all(c in result["menu_options"] for c in ("machine", "throughput", "syslog", "netflow"))
    return dict(
        await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": check}
        )
    )


async def _finish(hass: HomeAssistant, result: dict[str, Any]) -> dict[str, Any]:
    """Wait for the check, then the result page; close it."""
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await hass.async_block_till_done(wait_background_tasks=True)
    page = dict(await hass.config_entries.options.async_configure(result["flow_id"]))
    assert page["type"] is FlowResultType.FORM
    assert page["step_id"] == "result"
    done = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert done["type"] is FlowResultType.CREATE_ENTRY
    return page


def _reports(tmp_path: Path, pattern: str = "*.json") -> list[Path]:
    return sorted((tmp_path / DOMAIN).glob(pattern))


async def test_check_this_machine_shows_a_result_and_writes_a_report(
    hass: HomeAssistant, entry: MockConfigEntry, tmp_path: Path
) -> None:
    page = await _finish(hass, await _choose(hass, entry, "machine"))
    summary = page["description_placeholders"]["summary"]
    assert "0 FAILED" in summary
    assert "✅" in summary
    [report] = _reports(tmp_path)
    assert page["description_placeholders"]["report"] == f"{DOMAIN}/{report.name}"
    assert report.name.endswith("-machine.json")
    data = json.loads(report.read_text())
    assert data["results"]
    assert not any(r["status"] == "FAILED" for r in data["results"])
    assert hass.data[DOMAIN]["last"]["machine"]["check"] == "machine"
    assert entry.options == {}


async def test_the_menu_shows_the_last_result_again(
    hass: HomeAssistant, entry: MockConfigEntry, tmp_path: Path
) -> None:
    """A phone that locks loses the dialog; the check finishes anyway."""
    first = await hass.config_entries.options.async_init(entry.entry_id)
    assert "latest" not in first["menu_options"]
    hass.config_entries.options.async_abort(first["flow_id"])
    await _finish(hass, await _choose(hass, entry, "machine"))
    menu = await hass.config_entries.options.async_init(entry.entry_id)
    assert "latest" in menu["menu_options"]
    page: dict[str, Any] = dict(
        await hass.config_entries.options.async_configure(
            menu["flow_id"], {"next_step_id": "latest"}
        )
    )
    assert page["step_id"] == "latest"
    [report] = _reports(tmp_path)
    assert page["description_placeholders"]["report"] == f"{DOMAIN}/{report.name}"
    assert "0 FAILED" in page["description_placeholders"]["summary"]
    done = await hass.config_entries.options.async_configure(page["flow_id"], {})
    assert done["type"] is FlowResultType.CREATE_ENTRY


async def test_measure_throughput(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(throughput, "SYSLOG_RATES", (200,))
    monkeypatch.setattr(throughput, "NETFLOW_RATES", (10,))
    monkeypatch.setattr(config_flow, "THROUGHPUT_SECONDS", 0.5)
    page = await _finish(hass, await _choose(hass, entry, "throughput"))
    assert "Throughput" in page["description_placeholders"]["summary"]
    assert len(_reports(tmp_path)) == 1


async def test_check_a_syslog_device_counts_lines_and_keeps_a_capture(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    tmp_path: Path,
    udp_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_flow, "SECONDS_PER_MINUTE", 1.5)
    monkeypatch.setattr(config_flow, "REFRESH_EVERY", 0.0)
    form = await _choose(hass, entry, "syslog")
    assert form["type"] is FlowResultType.FORM

    async def sender() -> None:
        await asyncio.sleep(0.3)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for _ in range(5):
                sock.sendto(SOPHOS, ("127.0.0.1", udp_port))

    task = asyncio.create_task(sender())
    result = await hass.config_entries.options.async_configure(
        form["flow_id"],
        {
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "udp",
            "minutes": 1,
            "time_zone": "Europe/Berlin",
            "capture": True,
        },
    )
    await task
    page = await _finish(hass, dict(result))
    summary = page["description_placeholders"]["summary"]
    assert "✅ **Listening**" in summary
    assert "Messages from the device" in summary
    assert "'" not in summary  # the frontend would show &#39;
    [report] = _reports(tmp_path)
    assert report.name.endswith("-syslog.json")
    assert page["description_placeholders"]["report"] == f"{DOMAIN}/{report.name}"
    [capture] = _reports(tmp_path, "*.jsonl")
    assert capture.name == report.name.replace(".json", "-capture.jsonl")
    assert page["description_placeholders"]["capture"] == f"{DOMAIN}/{capture.name}"
    assert "Review every line" in capture.read_text()


async def test_the_syslog_form_refuses_bad_input(
    hass: HomeAssistant, entry: MockConfigEntry, udp_port: int
) -> None:
    form = await _choose(hass, entry, "syslog")
    values = {
        "source": "not an address",
        "port": udp_port,
        "transport": "udp",
        "minutes": 1,
        "time_zone": "Nowhere/Place",
        "capture": False,
    }
    result = await hass.config_entries.options.async_configure(form["flow_id"], values)
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"source": "invalid_source", "time_zone": "invalid_time_zone"}
    values |= {"source": "127.0.0.1", "time_zone": "", "transport": "tls"}
    result = await hass.config_entries.options.async_configure(form["flow_id"], values)
    assert result["errors"] == {"base": "tls_cert_missing"}
    for missing in ("missing.pem", "x" * 300):  # the second too long for a file name
        values |= {"tls_cert": missing}
        result = await hass.config_entries.options.async_configure(form["flow_id"], values)
        assert result["errors"] == {"base": "tls_file_missing"}
    values |= {"transport": "udp"}
    result = await hass.config_entries.options.async_configure(form["flow_id"], values)
    assert result["errors"] == {"base": "tls_without_tls"}


async def test_check_a_netflow_device_without_exports_warns(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    tmp_path: Path,
    udp_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_flow, "SECONDS_PER_MINUTE", 1.0)
    form = await _choose(hass, entry, "netflow")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"],
        {"source": "192.0.2.1", "port": udp_port, "minutes": 1, "capture": False},
    )
    page = await _finish(hass, dict(result))
    assert "Flows from the device" in page["description_placeholders"]["summary"]
    assert page["description_placeholders"]["capture"] == "-"
    assert len(_reports(tmp_path)) == 1


def _port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


async def test_closing_the_dialog_ends_a_check_without_files(
    hass: HomeAssistant, entry: MockConfigEntry, tmp_path: Path, udp_port: int
) -> None:
    form = await _choose(hass, entry, "syslog")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"],
        {
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "udp",
            "minutes": 5,
            "capture": True,
        },
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await asyncio.sleep(0.3)
    assert not _port_is_free(udp_port)
    hass.config_entries.options.async_abort(result["flow_id"])
    # The cancelled check closes its listener in an executor job.
    for _ in range(100):
        if _port_is_free(udp_port):
            break
        await asyncio.sleep(0.05)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert _port_is_free(udp_port)
    assert _reports(tmp_path) == []
    assert _reports(tmp_path, "*.jsonl") == []


async def test_check_this_machine_with_a_listening_entry_on_the_port(
    hass: HomeAssistant,
    entry: MockConfigEntry,
    udp_port: int,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Inside Home Assistant a listening entry holds the usual ports; the
    machine check says so instead of failing."""
    from aio_syslog_netflow_tools import validate

    import aio_syslog_netflow as asnf

    monkeypatch.setattr(validate, "USUAL_PORTS", ((asnf.Transport.UDP, udp_port),))
    listening = MockConfigEntry(
        domain=DOMAIN,
        data={
            "kind": "listener",
            "payload": "syslog",
            "sources": ["192.0.2.1"],
            "port": udp_port,
            "transport": "udp",
            "time_zone": "",
            "sfos": False,
            "sfos_events": False,
            "silent_minutes": 0,
        },
    )
    listening.add_to_hass(hass)
    assert await hass.config_entries.async_setup(listening.entry_id)
    page = await _finish(hass, await _choose(hass, entry, "machine"))
    summary = page["description_placeholders"]["summary"]
    assert "0 FAILED" in summary
    assert "used in this program by asnf\\_diagnose" in summary
    assert await hass.config_entries.async_unload(listening.entry_id)


async def test_an_encrypted_tls_key_is_refused_by_name(
    hass: HomeAssistant, entry: MockConfigEntry, tmp_path: Path, udp_port: int
) -> None:
    pem = tmp_path / "syslog.pem"
    subprocess.run(  # noqa: S603, ASYNC221 -- fixed arguments, a moment
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-passout", "pass:secret"]  # noqa: S607
        + ["-subj", "/CN=test", "-keyout", str(tmp_path / "syslog.key"), "-out", str(pem)],
        check=True,
        capture_output=True,
    )
    form = await _choose(hass, entry, "syslog")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"],
        {
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "tls",
            "minutes": 1,
            "time_zone": "",
            "capture": False,
            "tls_cert": "syslog.pem",
            "tls_key": "syslog.key",
        },
    )
    assert result["errors"] == {"base": "tls_key_encrypted"}


async def test_tls_files_that_do_not_load_are_refused(
    hass: HomeAssistant, entry: MockConfigEntry, tmp_path: Path, udp_port: int
) -> None:
    (tmp_path / "junk.pem").write_text("not a certificate\n")
    form = await _choose(hass, entry, "syslog")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"],
        {
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "tls",
            "minutes": 1,
            "time_zone": "",
            "capture": False,
            "tls_cert": "junk.pem",
        },
    )
    assert result["errors"] == {"base": "invalid_tls_files"}


def test_the_time_zone_may_stay_empty() -> None:
    """An empty required text field blocks the form in the frontend."""
    import voluptuous as vol

    from custom_components.asnf_diagnose import config_flow

    for schema in (config_flow._syslog_schema({}), config_flow._listen_syslog_schema({})):
        (key,) = (k for k in schema.schema if k == "time_zone")
        assert isinstance(key, vol.Optional)
        assert not isinstance(key, vol.Required)


def test_facts_show_mappings_without_quotes() -> None:
    assert checks._fact({"info": 1899, "notice": 72}) == "info (1899), notice (72)"
    assert checks._fact({}) == "-"
    assert checks._fact(1245) == "1245"
    exporters = {"192.0.2.1": {"versions": [5], "exports": 906, "sampling_rate": None}}
    assert checks._fact(exporters) == "192.0.2.1 (versions 5; exports 906; sampling_rate -)"


def test_the_result_page_has_no_characters_the_frontend_escapes() -> None:
    text = checks._displayable("{'192.0.2.2 -> 192.0.2.3 UDP': 'a < b & c > d'}")
    assert not set("'<>&") & set(text)
    assert "192.0.2.2 \u2192 192.0.2.3" in text


SYSLOG_VALUES = {"source": "127.0.0.1", "transport": "udp", "minutes": 5, "capture": False}


@pytest.mark.parametrize("zone", ["/etc/localtime", "../x", ".", "a\0b", "a" * 5000])
async def test_a_time_zone_that_is_no_name_is_a_form_error(
    hass: HomeAssistant, entry: MockConfigEntry, udp_port: int, zone: str
) -> None:
    """Home Assistant's helper raises on these instead of returning None."""
    form = await _choose(hass, entry, "syslog")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"], SYSLOG_VALUES | {"port": udp_port, "time_zone": zone}
    )
    assert result["errors"] == {"time_zone": "invalid_time_zone"}


@pytest.mark.parametrize("change", ["reload", "remove"])
async def test_a_check_ended_with_its_entry_says_so(
    hass: HomeAssistant, entry: MockConfigEntry, udp_port: int, change: str
) -> None:
    form = await _choose(hass, entry, "syslog")
    result = await hass.config_entries.options.async_configure(
        form["flow_id"], SYSLOG_VALUES | {"port": udp_port}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    if change == "reload":
        await hass.config_entries.async_reload(entry.entry_id)
    else:
        await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done(wait_background_tasks=True)
    with contextlib.suppress(UnknownFlow):  # Home Assistant may have ended it itself
        page = await hass.config_entries.options.async_configure(result["flow_id"])
        assert page["type"] is FlowResultType.ABORT
        assert page["reason"] == "check_cancelled"
    assert hass.config_entries.options.async_progress() == []


async def test_a_form_sent_twice_starts_one_check(
    hass: HomeAssistant, entry: MockConfigEntry, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[str] = []
    real = checks.run_check

    def counted(hass: HomeAssistant, check: str, *args: Any, **kwargs: Any) -> Any:
        started.append(check)
        return real(hass, check, *args, **kwargs)

    monkeypatch.setattr(config_flow, "run_check", counted)
    form = await _choose(hass, entry, "syslog")
    values = SYSLOG_VALUES | {"port": udp_port, "capture": True}
    configure = hass.config_entries.options.async_configure
    await asyncio.gather(
        configure(form["flow_id"], dict(values)), configure(form["flow_id"], dict(values))
    )
    assert started == ["syslog"]
    hass.config_entries.options.async_abort(form["flow_id"])
    await hass.async_block_till_done(wait_background_tasks=True)


async def test_a_dialog_closed_while_its_form_is_read_starts_no_check(
    hass: HomeAssistant, entry: MockConfigEntry, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    started: list[str] = []
    monkeypatch.setattr(config_flow, "run_check", lambda *_, **__: started.append("check"))
    form = await _choose(hass, entry, "syslog")

    async def closed(name: str) -> ZoneInfo:
        hass.config_entries.options.async_abort(form["flow_id"])
        return ZoneInfo("UTC")

    monkeypatch.setattr(config_flow, "_time_zone", closed)
    with contextlib.suppress(UnknownFlow):
        await hass.config_entries.options.async_configure(
            form["flow_id"], SYSLOG_VALUES | {"port": udp_port}
        )
    assert started == []


# --- what a device's words may do ----------------------------------------------


def _outcome(tmp_path: Path) -> checks.Outcome:
    """A report whose detail and facts hold an address, a file path and
    what a device could send to be shown as a link or an image."""
    report = Report("test", out=io.StringIO())
    report.known_paths("/config/jane/ssl/key.pem")
    text = (
        f"{HOME} /config/jane/ssl/key.pem ![x](http://evil.invalid/p) www.evil.invalid "
        "*b* #1 ~~s~~ a|b"
    )
    report.add("Losses", WARN, text)
    report.fact("words", {text: 1})
    return checks.Outcome("syslog", report)


def test_the_result_page_and_the_download_hide_addresses_and_paths(tmp_path: Path) -> None:
    outcome = _outcome(tmp_path)
    page = checks.summary(outcome)
    download = checks.as_dict(outcome)
    shown = [
        *(line for line in page.splitlines() if "Losses" in line or "words" in line),
        download["results"][0]["detail"],
        download["facts"]["words"],
    ]
    assert len(shown) == 4
    for text in shown:
        assert HOME not in text
        assert "jane" not in text


def test_the_result_page_shows_a_device_s_words_as_plain_text(tmp_path: Path) -> None:
    page = checks.summary(_outcome(tmp_path))
    for active in ("![", "](", "http://", "www.", "*b*"):
        assert active not in page
    assert page.count("\\*b\\* \\#1 \\~\\~s\\~\\~ a\\|b") == 2


async def test_a_check_that_crashes_is_a_finding(hass: HomeAssistant, tmp_path: Path) -> None:
    hass.config.config_dir = str(tmp_path)

    async def body(_: Report) -> None:
        raise RuntimeError("boom")

    outcome = await checks.run_check(hass, "syslog", "test", body)
    assert outcome.report.failed
    assert "RuntimeError: boom" in checks.summary(outcome)
    assert outcome.path is not None


async def test_a_report_that_cannot_be_written_is_still_shown(
    hass: HomeAssistant, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    hass.config.config_dir = str(tmp_path)
    (tmp_path / DOMAIN).write_text("a file where the folder should be")

    async def body(report: Report) -> None:
        report.add("Listening", OK, "fine")

    outcome = await checks.run_check(hass, "syslog", "test", body)
    assert outcome.path is None
    assert "Could not write the report" in caplog.text
    assert "Listening" in checks.summary(outcome)
