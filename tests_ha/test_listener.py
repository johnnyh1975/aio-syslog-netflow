"""The listening entries of the diagnose integration with a real Home
Assistant core: setup, unload, reload, a shared port, Sophos events on the
bus, a port taken by another program, stop without unload, health as a
repair issue, the diagnostics download, and adding one through the flow."""

from __future__ import annotations

import asyncio
import contextlib
import json
import socket
import struct
import sys
from asyncio.subprocess import PIPE
from collections.abc import AsyncIterator, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

import aio_syslog_netflow as asnf
from custom_components.asnf_diagnose import diagnostics, listener, ports, templates
from custom_components.asnf_diagnose import memory as memory_module
from custom_components.asnf_diagnose.const import HEALTH_EVERY
from custom_components.asnf_diagnose.listener import Listener

DOMAIN = "asnf_diagnose"
LINE = b"<14>1 2026-12-12T10:00:00Z host app - - - hello"


def send(port: int, *lines: bytes, source: str = "127.0.0.1") -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((source, 0))
        for line in lines:
            sock.sendto(line, ("127.0.0.1", port))


async def until(condition: Callable[[], bool], seconds: float = 3.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + seconds
    while not condition():
        assert loop.time() < deadline, "timed out"
        await asyncio.sleep(0.02)


def data(port: int, sources: list[str], **more: Any) -> dict[str, Any]:
    return {
        "kind": "listener",
        "payload": "syslog",
        "sources": sources,
        "port": port,
        "transport": "udp",
        "time_zone": "",
        "device": "other",
        "events": False,
        "silent_minutes": 0,
    } | more


async def add_entry(
    hass: HomeAssistant, port: int, sources: list[str], **more: Any
) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN, data=data(port, sources, **more), version=1, minor_version=2
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    return entry


def probe(entry: MockConfigEntry) -> Listener:
    runtime: Listener = entry.runtime_data
    return runtime


def port_is_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


async def test_setup_receives_and_unload_releases_the_port(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    send(udp_port, LINE)
    await until(lambda: len(probe(entry).recent) == 1)
    assert probe(entry).recent[0].msg == "hello"
    assert probe(entry).handle.health().status is asnf.HealthStatus.OK
    assert not port_is_free(udp_port)

    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.NOT_LOADED
    assert port_is_free(udp_port)


async def test_reload_binds_again_and_keeps_receiving(hass: HomeAssistant, udp_port: int) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    first = probe(entry).handle
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert probe(entry).handle is not first
    send(udp_port, LINE)
    await until(lambda: len(probe(entry).recent) == 1)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_two_entries_share_a_port_and_each_gets_its_sender(
    hass: HomeAssistant, udp_port: int
) -> None:
    one = await add_entry(hass, udp_port, ["127.0.0.1"])
    two = await add_entry(hass, udp_port, ["127.0.0.2"])
    send(udp_port, b"<14>1 - - - - - - from one")
    send(udp_port, b"<14>1 - - - - - - from two", source="127.0.0.2")
    await until(lambda: len(probe(one).recent) == 1 and len(probe(two).recent) == 1)
    assert probe(one).recent[0].msg == "from one"
    assert probe(two).recent[0].msg == "from two"

    # Unloading one entry keeps the port for the other.
    assert await hass.config_entries.async_unload(one.entry_id)
    await hass.async_block_till_done()
    send(udp_port, b"<14>1 - - - - - - again", source="127.0.0.2")
    await until(lambda: len(probe(two).recent) == 2)
    assert await hass.config_entries.async_unload(two.entry_id)
    await hass.async_block_till_done()
    assert port_is_free(udp_port)


IDP = (
    b'device_name="SFW" timestamp="2026-12-12T10:00:00+0100" device_model="XGS" '
    b'log_type="IDP" log_component="Anomaly" log_subtype="Drop" '
    b'src_ip="192.0.2.10" dst_ip="198.51.100.20"'
)


async def test_sophos_events_reach_the_bus(hass: HomeAssistant, udp_port: int) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos", events=True)
    send(udp_port, IDP)
    await until(lambda: len(fired) == 1)
    assert fired[0].data["rule"] == "ips_alert"
    assert fired[0].data["key"] == "192.0.2.10"
    assert fired[0].data["entry_id"] == entry.entry_id
    assert fired[0].data["host"] == "SFW"
    assert probe(entry).events == 1
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_diagnostics_count_lines_with_a_repeated_key(
    hass: HomeAssistant, udp_port: int
) -> None:
    """A second src_ip may be injected: the line makes its own event,
    marked ambiguous."""
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos", events=True)
    send(udp_port, IDP + b' src_ip="198.51.100.99"')
    send(udp_port, IDP)
    await until(lambda: len(fired) == 2)
    assert sorted(event.data["ambiguous"] for event in fired) == [False, True]
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["events_fired"] == 2
    assert found["listener"]["events_ambiguous"] == 1
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


GATEWAY = (
    b'device_name="SFW" timestamp="2026-12-12T10:00:00+0100" log_type="Event" '
    b'log_component="Gateway" log_subtype="System" severity="Information" '
    b'message="Gateway WAN1 is Down"'
)


async def test_event_text_is_cleaned_and_bounded(hass: HomeAssistant, udp_port: int) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos", events=True)
    send(udp_port, GATEWAY.replace(b"is Down", b"is Down \x1b[31mred\x1b[0m " + b"x" * 2000))
    await until(lambda: len(fired) == 1)
    message = fired[0].data["message"]
    assert "\x1b" not in message
    assert len(message) == listener.MAX_EVENT_MESSAGE
    await hass.async_block_till_done()


async def test_gateway_events_carry_the_state_and_each_minute_prunes(
    hass: HomeAssistant, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos", events=True)
    send(udp_port, GATEWAY)
    await until(lambda: len(fired) == 1)
    assert fired[0].data["rule"] == "gateway_status"
    assert fired[0].data["key"] == "WAN1"
    assert fired[0].data["state"] == "Down"
    assert fired[0].data["previous"] is None
    assert fired[0].data["ambiguous"] is False

    detector = probe(entry).detector
    assert detector is not None
    calls: list[str] = []

    def prune(now: float | None = None) -> int:
        calls.append("prune")
        return 0

    def due(now: float | None = None) -> list[asnf.Event]:
        calls.append("due")
        return []

    monkeypatch.setattr(detector, "prune", prune)
    monkeypatch.setattr(detector, "due", due)
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=HEALTH_EVERY + 1))
    await hass.async_block_till_done()
    assert calls == ["due", "prune"]
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_without_events_nothing_is_fired(hass: HomeAssistant, udp_port: int) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos")
    send(udp_port, IDP)
    await until(lambda: probe(entry).received == 1)
    await asyncio.sleep(0.05)
    assert fired == []
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


#: Holds a UDP port (argument 1) in a process of its own until its input closes.
HOLD = """
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(("127.0.0.1", int(sys.argv[1])))
    print("bound", flush=True)
    sys.stdin.read()
"""


@contextlib.asynccontextmanager
async def held_by_a_program(port: int) -> AsyncIterator[None]:
    program = await asyncio.create_subprocess_exec(
        sys.executable, "-c", HOLD, str(port), stdin=PIPE, stdout=PIPE
    )
    assert program.stdin is not None
    assert program.stdout is not None
    assert await program.stdout.readline() == b"bound\n"
    try:
        yield
    finally:
        program.stdin.close()
        await program.wait()


@contextlib.asynccontextmanager
async def held_by_module(port: int, module: str) -> AsyncIterator[None]:
    """The port held in Home Assistant's event loop by a class of ``module``."""
    receiver = type("Receiver", (asyncio.DatagramProtocol,), {"__module__": module})
    transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
        receiver, local_addr=("127.0.0.1", port)
    )
    try:
        yield
    finally:
        transport.close()
        await asyncio.sleep(0)


async def fail_entry(hass: HomeAssistant, port: int, **more: Any) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN, data=data(port, ["127.0.0.1"], **more), version=1, minor_version=2
    )
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    return entry


async def retry(hass: HomeAssistant, minutes: int = 2) -> None:
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=minutes))
    await hass.async_block_till_done(wait_background_tasks=True)


def port_issue(hass: HomeAssistant, entry: MockConfigEntry) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, ports.issue_id(entry))


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
async def test_a_port_taken_by_another_program_retries_later(
    hass: HomeAssistant, udp_port: int
) -> None:
    """The entry says who holds the port, a repair issue follows at the
    second try, and both are gone once the port is free."""
    async with held_by_a_program(udp_port):
        entry = await fail_entry(hass, udp_port)
        assert entry.error_reason_translation_key == ports.BY_PROGRAM
        assert entry.reason == (
            f"UDP port {udp_port} is already used by another program on this machine, not by "
            # Home Assistant takes the full stop off.
            "Home Assistant. Stop it, or choose another port here and on the device"
        )
        assert port_issue(hass, entry) is None
        await retry(hass)
        issue = port_issue(hass, entry)
        assert issue is not None
        assert issue.translation_key == ports.BY_PROGRAM
        assert issue.severity is ir.IssueSeverity.ERROR
        assert issue.translation_placeholders == {
            "title": entry.title,
            "transport": "UDP",
            "port": str(udp_port),
        }
    await retry(hass, 5)
    assert entry.state is ConfigEntryState.LOADED
    assert port_issue(hass, entry) is None
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
@pytest.mark.parametrize(
    ("module", "key", "integration"),
    [
        ("homeassistant.components.lifx.receiver", ports.BY_INTEGRATION, "LIFX"),
        # Its folder is gone since: the domain is all that is known.
        ("custom_components.openwrt.push_receiver", ports.BY_INTEGRATION, "openwrt"),
        ("some_library.receiver", ports.BY_HOME_ASSISTANT, None),
        ("custom_components_of_mine.x", ports.BY_HOME_ASSISTANT, None),
    ],
)
async def test_a_port_taken_inside_home_assistant_names_the_integration(
    hass: HomeAssistant, udp_port: int, module: str, key: str, integration: str | None
) -> None:
    async with held_by_module(udp_port, module):
        entry = await fail_entry(hass, udp_port, payload="netflow")
        assert entry.error_reason_translation_key == key
        placeholders = entry.error_reason_translation_placeholders or {}
        assert placeholders.get("integration") == integration
        if integration is not None:
            assert f"already used by the {integration} integration" in (entry.reason or "")
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc")
async def test_a_taken_tcp_port_is_told_by_its_listening_socket(
    hass: HomeAssistant, udp_port: int
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.bind(("127.0.0.1", udp_port))
        server.listen()
        entry = await fail_entry(hass, udp_port, transport="tcp")
        assert entry.error_reason_translation_key == ports.BY_HOME_ASSISTANT
        assert f"TCP port {udp_port}" in (entry.reason or "")
    await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("how", ["unload", "disable", "remove"])
async def test_the_port_issue_goes_with_an_entry_that_never_started(
    hass: HomeAssistant, udp_port: int, how: str
) -> None:
    """Home Assistant does not call the integration for such an entry."""
    async with held_by_module(udp_port, "some_library.receiver"):
        entry = await fail_entry(hass, udp_port)
        await retry(hass)
        assert port_issue(hass, entry) is not None
        if how == "unload":
            await hass.config_entries.async_unload(entry.entry_id)
        elif how == "disable":
            await hass.config_entries.async_set_disabled_by(
                entry.entry_id, config_entries.ConfigEntryDisabler.USER
            )
        else:
            await hass.config_entries.async_remove(entry.entry_id)
        await hass.async_block_till_done()
        assert port_issue(hass, entry) is None
        assert entry.entry_id not in hass.data[DOMAIN]["waiting"]


async def test_the_port_issue_goes_when_something_else_stops_the_entry(
    hass: HomeAssistant, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    async with held_by_module(udp_port, "some_library.receiver"):
        entry = await fail_entry(hass, udp_port)
        await retry(hass)
        assert port_issue(hass, entry) is not None

        def refuse(*_: Any) -> asnf.ListenerSpec:
            raise asnf.ConfigError("port", "not valid")

        monkeypatch.setattr(listener, "spec_for", refuse)
        await retry(hass, 5)
        assert entry.state is ConfigEntryState.SETUP_ERROR
        assert port_issue(hass, entry) is None


def test_the_holder_is_unknown_without_proc(tmp_path: Path) -> None:
    """Not Linux, or a socket that /proc does not list."""
    assert ports.held_by_this_process(2055, True, tmp_path) is None
    (tmp_path / "net").mkdir()
    header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when ... inode\n"
    line = (
        "   1: 00000000:0807 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 4711 2\n"
    )
    (tmp_path / "net" / "udp").write_text(header + "cut off\n" + line)
    # The port is listed, the process's descriptors can't be read.
    assert ports.held_by_this_process(2055, True, tmp_path) is None
    assert ports.held_by_this_process(2056, True, tmp_path) is None
    descriptors = tmp_path / "self" / "fd"
    descriptors.mkdir(parents=True)
    (descriptors / "0").write_text("closed since: no link")
    assert ports.held_by_this_process(2055, True, tmp_path) is False
    (descriptors / "1").symlink_to("socket:[4711]")
    assert ports.held_by_this_process(2055, True, tmp_path) is True
    # A TCP connection from this port is not a listener.
    (tmp_path / "net" / "tcp").write_text(header + line.replace(" 07 ", " 01 "))
    assert ports.held_by_this_process(2055, False, tmp_path) is None
    (tmp_path / "net" / "tcp").write_text(header + line.replace(" 07 ", " 0A "))
    assert ports.held_by_this_process(2055, False, tmp_path) is True


async def test_an_unknown_holder_gets_the_general_text(
    hass: HomeAssistant, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(ports, "held_by_this_process", lambda *_: None)
    spec = asnf.ListenerSpec(asnf.Transport.UDP, 2055, asnf.Payload.NETFLOW)
    assert await ports.find_holder(hass, spec) == (
        ports.UNKNOWN,
        {"transport": "UDP", "port": "2055"},
    )


async def test_a_port_with_other_settings_is_tried_again(
    hass: HomeAssistant, udp_port: int
) -> None:
    """A check that runs on the port, or another entry that is about to
    get the same settings, ends by itself."""
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW)
    other = await asnf.get_hub().subscribe(
        spec, asnf.Subscription("a check", ["127.0.0.1"], on_flows=lambda _: None)
    )
    try:
        entry = await fail_entry(hass, udp_port)
        assert entry.error_reason_translation_key == ports.OTHER_SETTINGS
        await retry(hass)
        issue = port_issue(hass, entry)
        assert issue is not None
        assert issue.translation_key == ports.OTHER_SETTINGS
    finally:
        await other.close()
    await retry(hass, 5)
    assert entry.state is ConfigEntryState.LOADED
    assert port_issue(hass, entry) is None
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


def test_every_holder_has_its_texts_in_both_languages() -> None:
    folder = Path(ports.__file__).parent / "translations"
    for language in ("en", "de"):
        texts = json.loads((folder / f"{language}.json").read_text())
        for key in ports.HOLDERS:
            message = texts["exceptions"][key]["message"]
            issue = texts["issues"][key]
            assert issue["description"].startswith(message)
            assert "{title}" in issue["title"]
            for text in (message, issue["description"]):
                assert "{port}" in text
                assert "{transport}" in text
                assert ("{integration}" in text) == (key == ports.BY_INTEGRATION)


async def test_diagnostics_name_the_state_of_every_entry(
    hass: HomeAssistant, udp_port: int
) -> None:
    """The file of any entry shows why another one does not run."""
    running = await add_entry(hass, udp_port, ["127.0.0.1"])
    secret = {"tls_cert": "ssl/our-name.pem", "tls_client_ca": "/ssl/ca-of-ours.pem"}
    failing = await fail_entry(hass, udp_port, transport="tls", **secret)
    never = MockConfigEntry(
        domain=DOMAIN,
        data={"kind": "diagnose"},
        minor_version=2,
        disabled_by=config_entries.ConfigEntryDisabler.USER,
    )
    never.add_to_hass(hass)
    for entry in (running, failing, never):
        found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
        states = {state["entry_id"]: state for state in found["entries"]}
        assert states[running.entry_id] == {
            "entry_id": running.entry_id,
            "kind": "listener",
            "payload": "syslog",
            "transport": "udp",
            "port": udp_port,
            "device": "other",
            "state": "loaded",
            "disabled": False,
            "reason": None,
        }
        assert states[failing.entry_id]["state"] == "setup_retry"
        assert states[failing.entry_id]["reason"]
        assert states[never.entry_id]["disabled"] is True
        assert "ca-of-ours" not in str(found)
        assert "our-name" not in str(found)
        assert "127.0.0.1" not in str(found)
    await hass.config_entries.async_unload(failing.entry_id)
    assert await hass.config_entries.async_unload(running.entry_id)
    await hass.async_block_till_done()


async def test_diagnostics_replace_addresses_in_reasons_and_counters(
    hass: HomeAssistant, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    handle = probe(entry).handle
    address = ".".join(("10", "9", "8", "7"))
    stats = {"last": [f"from {address}"], "more": {"text": address}}
    monkeypatch.setattr(type(handle), "stats", lambda _: stats)
    failing = MockConfigEntry(
        domain=DOMAIN,
        data={"kind": "listener"},
        state=ConfigEntryState.SETUP_RETRY,
        reason=f"no route to {address}",
    )
    failing.add_to_hass(hass)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert address not in str(found)
    assert any((state["reason"] or "").startswith("no route to ") for state in found["entries"])
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_an_entry_of_a_newer_version_is_left_alone(hass: HomeAssistant) -> None:
    """Home Assistant asks for the migration too when a newer version was
    installed before."""
    entry = MockConfigEntry(domain=DOMAIN, data={"kind": "diagnose"}, version=2)
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    assert entry.state is ConfigEntryState.MIGRATION_ERROR


async def test_stopping_home_assistant_closes_without_an_unload(
    hass: HomeAssistant, udp_port: int
) -> None:
    """Home Assistant does not unload entries when it stops; the entry
    closes on EVENT_HOMEASSISTANT_STOP, as the integration guide says."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    send(udp_port, LINE)
    await until(lambda: len(probe(entry).recent) == 1)
    await hass.async_stop()
    assert entry.state is ConfigEntryState.LOADED  # never unloaded
    assert port_is_free(udp_port)
    await probe(entry).handle.close()  # a second close is harmless


async def test_health_becomes_a_repair_issue_and_goes_away(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    issues = ir.async_get(hass)
    failing = asnf.Health(asnf.HealthStatus.FAILING, {asnf.HealthProblem.SILENT: 1}, 300.0)
    listener.report_health(hass, entry, failing)
    issue = issues.async_get_issue(DOMAIN, f"health_{entry.entry_id}")
    assert issue is not None
    assert issue.translation_key == "health_failing"
    assert issue.severity is ir.IssueSeverity.ERROR
    assert issue.translation_placeholders == {"title": entry.title, "problems": "silent (1)"}

    # The periodic check finds the subscription fine and removes it.
    send(udp_port, LINE)
    await until(lambda: probe(entry).received == 1)
    listener.report_health(hass, entry, probe(entry).handle.health())
    assert issues.async_get_issue(DOMAIN, f"health_{entry.entry_id}") is None

    listener.report_health(hass, entry, failing)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert issues.async_get_issue(DOMAIN, f"health_{entry.entry_id}") is None


async def test_diagnostics_say_that_events_are_on_before_the_first_one(
    hass: HomeAssistant, udp_port: int
) -> None:
    """A detector without groups has length 0: it still counts as on, so
    the count is 0 and not None, which means that events are off."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="openwrt", events=True)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["events_fired"] == 0
    assert found["listener"]["events_ambiguous"] == 0
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_diagnostics_hide_the_sources(hass: HomeAssistant, udp_port: int) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    send(udp_port, LINE)
    await until(lambda: probe(entry).received == 1)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["entry"]["sources"] == "**REDACTED**"
    assert found["listener"]["received"] == 1
    assert found["listener"]["health"]["status"] == "ok"
    assert found["listener"]["events_ambiguous"] is None
    started = datetime.fromisoformat(found["listener"]["started"])
    downloaded = datetime.fromisoformat(found["listener"]["downloaded"])
    assert started <= downloaded
    # Both times are cut to whole seconds, running_seconds is rounded
    # from the exact ones: they agree to within a second.
    whole = (downloaded - started).total_seconds()
    assert abs(found["listener"]["running_seconds"] - whole) <= 1
    assert found["listener"]["recent"] == [{"format": "rfc5424", "severity": 6}]
    memory = found["listener"]["process_memory"]
    assert 0 < memory["rss_mb"] <= memory["peak_rss_mb"]
    own = found["listener"]["library_objects"]
    assert own["objects"] >= sum(kind["count"] for kind in own["by_type"].values()) > 0
    assert any(name.startswith("aio_syslog_netflow.") for name in own["by_type"])
    # The baseline sample taken at the start.
    first = found["listener"]["memory_history"][0]
    assert first["received"] <= 1
    assert first["library_objects"] > 0
    assert first["rss_mb"] is not None
    assert "127.0.0.1" not in str(found)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_a_netflow_entry_counts_flows(hass: HomeAssistant, udp_port: int) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    assert probe(entry).payload == "netflow"
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["exporters"] == 0
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


def v5(*records: tuple[int, int, int]) -> bytes:
    """A NetFlow v5 datagram with one record per (protocol, src port, dst
    port), addresses from the documentation ranges."""
    header = struct.pack("!HHIIIIBBH", 5, len(records), 10_000, 1_796_889_600, 0, 0, 0, 0, 0)
    body = b"".join(
        struct.pack(
            "!4s4s4sHHIIIIHHBBBBHHBBH",
            socket.inet_aton("192.0.2.10"),
            socket.inet_aton("198.51.100.20"),
            socket.inet_aton("203.0.113.1"),
            1,
            2,
            10,
            1500,
            9_000,
            9_500,
            src,
            dst,
            0,
            0,
            protocol,
            0,
            0,
            0,
            24,
            24,
            0,
        )
        for protocol, src, dst in records
    )
    return header + body


async def test_diagnostics_name_the_kind_of_flows_not_their_addresses(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    send(
        udp_port,
        v5((6, 50_000, 443), (6, 443, 50_001), (17, 53, 60_000), (1, 0, 0), (17, 60_000, 60_001)),
    )
    await until(lambda: probe(entry).received == 5)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["protocols"] == {"TCP": 2, "UDP": 2, "ICMP": 1}
    assert found["listener"]["service_ports"] == {"443": 2, "53": 1, "dynamic": 1}
    assert "192.0.2.10" not in str(found)
    assert "198.51.100.20" not in str(found)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


FIELDS = [(8, 4), (12, 4), (1, 8)]  # source, destination, bytes
LONGER = [(148, 8), *FIELDS]


def ipfix(*sets: bytes) -> bytes:
    body = b"".join(sets)
    now = int(dt_util.utcnow().timestamp())
    return struct.pack("!HHIII", 10, 16 + len(body), now, 0, 0) + body


def layout(fields: list[tuple[int, int]]) -> bytes:
    body = struct.pack("!HH", 256, len(fields)) + b"".join(
        struct.pack("!HH", *each) for each in fields
    )
    return struct.pack("!HH", 2, 4 + len(body)) + body


def one_flow(fields: list[tuple[int, int]]) -> bytes:
    values = {
        8: socket.inet_aton("192.0.2.10"),
        12: socket.inet_aton("198.51.100.20"),
        1: (1500).to_bytes(8),
        148: (7).to_bytes(8),
    }
    body = b"".join(values[element] for element, _ in fields)
    return struct.pack("!HH", 256, 4 + len(body)) + body


def templates_file(entry: MockConfigEntry) -> str:
    return f"{DOMAIN}.templates.{entry.entry_id}"


@pytest.mark.parametrize("how", ["reload", "stop", "crash"])
async def test_the_templates_are_kept_over_a_restart(
    hass: HomeAssistant, hass_storage: dict[str, Any], udp_port: int, how: str
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    send(udp_port, ipfix(layout(FIELDS), one_flow(FIELDS)))
    await until(lambda: probe(entry).received == 1)
    if how == "stop":
        hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    elif how == "crash":  # written every few hours, not only at the end
        async_fire_time_changed(hass, dt_util.utcnow() + templates.SAVE_EVERY)
    await hass.async_block_till_done()
    if how != "reload":
        assert len(hass_storage[templates_file(entry)]["data"]["templates"]) == 1
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()

    # Data alone, no template: the device sends that every few minutes.
    send(udp_port, ipfix(one_flow(FIELDS)))
    await until(lambda: probe(entry).received == 1)
    assert probe(entry).handle.stats()["listener"]["missing_template"] == 0
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert "198.51.100.20" not in str(found)
    assert "sourceIPv4Address" not in str(found)

    assert await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert templates_file(entry) not in hass_storage


async def test_a_template_changed_while_home_assistant_was_off_reads_nothing_wrongly(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    send(udp_port, ipfix(layout(FIELDS), one_flow(FIELDS)))
    await until(lambda: probe(entry).received == 1)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()

    def missing() -> int:
        count: int = probe(entry).handle.stats()["listener"]["missing_template"]
        return count

    # The device uses the template's number for another layout now: its
    # data is counted, not read by the layout kept.
    send(udp_port, ipfix(one_flow(LONGER)))
    await until(lambda: missing() == 1)
    assert probe(entry).received == 0
    # Its next copy of the template replaces the one kept at once.
    send(udp_port, ipfix(layout(LONGER), one_flow(LONGER)))
    await until(lambda: probe(entry).received == 1)
    assert missing() == 1
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.parametrize("kept", [{"version": 0}, ["not", "a", "mapping"], {"templates": 5}])
async def test_unusable_kept_templates_do_not_stop_the_entry(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    udp_port: int,
    caplog: pytest.LogCaptureFixture,
    kept: Any,
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        data=data(udp_port, ["127.0.0.1"], payload="netflow"),
        version=1,
        minor_version=2,
    )
    key = templates_file(entry)
    hass_storage[key] = {"version": 1, "minor_version": 1, "key": key, "data": kept}
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert "The NetFlow templates kept cannot be used" in caplog.text
    send(udp_port, ipfix(layout(FIELDS), one_flow(FIELDS)))
    await until(lambda: probe(entry).received == 1)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_a_template_file_that_cannot_be_read_does_not_stop_the_entry(
    hass: HomeAssistant,
    udp_port: int,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def unreadable(_: object) -> None:
        raise OSError("input/output error")

    monkeypatch.setattr(templates.Store, "async_load", unreadable)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    assert templates.UNUSABLE in caplog.text
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_the_port_is_free_even_if_the_templates_cannot_be_kept(
    hass: HomeAssistant, udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def full(*_: object) -> None:
        raise OSError("no space left on device")

    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow")
    monkeypatch.setattr(templates, "async_save", full)
    await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert port_is_free(udp_port)


async def test_a_syslog_entry_keeps_no_templates(
    hass: HomeAssistant, hass_storage: dict[str, Any], udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()
    assert templates_file(entry) not in hass_storage


async def _flow(hass: HomeAssistant, step: str) -> str:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.MENU
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": step}
    )
    assert result["type"] is FlowResultType.FORM
    flow_id: str = result["flow_id"]
    return flow_id


async def test_the_flow_adds_a_listening_entry_once(hass: HomeAssistant, udp_port: int) -> None:
    values = {
        "source": "127.0.0.1",
        "port": udp_port,
        "transport": "udp",
        "device": "sophos_sfos",
        "events": True,
        "silent_minutes": 15,
    }
    flow_id = await _flow(hass, "listen_syslog")
    result = await hass.config_entries.flow.async_configure(flow_id, values)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"Syslog UDP {udp_port} from 127.0.0.1"
    assert result["data"] == data(
        udp_port, ["127.0.0.1"], device="sophos_sfos", events=True, silent_minutes=15
    )
    await hass.async_block_till_done()
    entry = result["result"]
    assert entry.state is ConfigEntryState.LOADED
    assert not entry.supports_options

    flow_id = await _flow(hass, "listen_syslog")
    again = await hass.config_entries.flow.async_configure(flow_id, values)
    assert again["type"] is FlowResultType.ABORT
    flow_id = await _flow(hass, "listen_syslog")
    again = await hass.config_entries.flow.async_configure(
        flow_id, values | {"source": "127.0.0.1/32, 127.0.0.1"}
    )
    assert again["type"] is FlowResultType.ABORT  # the same sender, spelled otherwise
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.parametrize(
    ("old", "device", "events"),
    [
        ({"sfos": True, "sfos_events": True}, "sophos_sfos", True),
        ({"sfos": True, "sfos_events": False}, "sophos_sfos", False),
        ({"sfos": False, "sfos_events": False}, "other", False),
    ],
)
async def test_an_entry_from_before_the_device_choice_keeps_working(
    hass: HomeAssistant, udp_port: int, old: dict[str, bool], device: str, events: bool
) -> None:
    before = data(udp_port, ["127.0.0.1"]) | old
    del before["device"], before["events"]
    entry = MockConfigEntry(domain=DOMAIN, data=before, version=1, minor_version=1)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.data == data(udp_port, ["127.0.0.1"], device=device, events=events)
    assert entry.minor_version == 2
    assert (probe(entry).detector is not None) is events
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.parametrize("payload", ["diagnose", "netflow"])
async def test_other_entries_from_before_the_device_choice_stay_as_they_are(
    hass: HomeAssistant, udp_port: int, payload: str
) -> None:
    before: dict[str, Any] = {"kind": "diagnose"}
    if payload == "netflow":
        before = {
            "kind": "listener",
            "payload": "netflow",
            "sources": ["127.0.0.1"],
            "port": udp_port,
            "silent_minutes": 0,
        }
    entry = MockConfigEntry(domain=DOMAIN, data=before, version=1, minor_version=1)
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.data == before
    assert entry.minor_version == 2
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


#: One line of each device the form offers besides Sophos, and the event
#: it makes. OpenWrt's is from an access point (tests/corpus/openwrt-device),
#: the others follow docs/unifi.md, docs/mikrotik.md, docs/pf.md and
#: docs/linux-firewall.md.
DEVICE_LINES = {
    "openwrt": (
        b"<30>Dec 22 12:41:52 ap-1 hostapd: phy2-ap0: AP-STA-CONNECTED 02:00:00:00:00:01",
        "wifi_client",
    ),
    "unifi": (
        b"Dec 11 11:49:35 gw-example CEF:0|Ubiquiti|UniFi Network|11.1.61|544|Network Accessed|4|"
        b"UNIFIcategory=Audit UNIFIaccessMethod=web UNIFIadmin=Example Admin src=192.0.2.7",
        "admin_access",
    ),
    "mikrotik": (
        b"<30>Jun 14 09:15:44 router system,error,critical login failure for user admin "
        b"from 192.0.2.7 via ssh",
        "login_failed",
    ),
    "pf_filterlog": (
        b"<134>1 2026-12-10T07:58:01+01:00 fw.example.com filterlog 52341 - - "
        b"5,,,1000000103,igb1,match,block,in,4,0x0,,64,4711,0,DF,6,tcp,60,"
        b"192.0.2.7,198.51.100.5,49724,22,0,S,1891286705,,64240,,mss",
        "denied_traffic",
    ),
    "pf_firewall": (
        b"<37>1 2026-12-10T07:58:01+01:00 fw.example.com audit 52341 - - "
        b"/index.php: Web GUI authentication error for 'root' from 192.0.2.7",
        "web_login_failed",
    ),
    "linux_firewall": (
        b"<4>Dec 24 10:00:00 vyos kernel: [ipv4-INP-filter-default-D]IN=eth0 OUT= "
        b"MAC=02:00:00:00:00:02:02:00:00:00:00:01:08:00 SRC=192.0.2.7 DST=198.51.100.5 LEN=60 "
        b"TOS=0x00 PREC=0x00 TTL=64 ID=4711 DF PROTO=TCP SPT=49724 DPT=22 WINDOW=64240 "
        b"RES=0x00 SYN URGP=0",
        "denied_traffic",
    ),
}


@pytest.mark.parametrize("device", DEVICE_LINES)
async def test_each_device_s_events_reach_the_bus(
    hass: HomeAssistant, udp_port: int, device: str
) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    flow_id = await _flow(hass, "listen_syslog")
    result = await hass.config_entries.flow.async_configure(
        flow_id,
        {
            "device": device,
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "udp",
            "events": True,
            "silent_minutes": 0,
        },
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    line, rule = DEVICE_LINES[device]
    # denied_traffic needs 20 blocked packets, the others one line.
    send(udp_port, *[line] * (20 if rule == "denied_traffic" else 1))
    await until(lambda: len(fired) == 1)
    assert fired[0].data["rule"] == rule
    entry = result["result"]
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["recent"][0]["parser"] == device
    assert "02:00:00:00:00:01" not in str(found)
    assert "192.0.2.7" not in str(found)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_reconfigure_turns_on_sophos_events(hass: HomeAssistant, udp_port: int) -> None:
    """A listening entry is changed in place: the form shows its values,
    and the entry reloads with the new ones."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos", silent_minutes=15)
    result = await entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reconfigure_syslog"
    shown = {
        str(key): key.default() for key in result["data_schema"].schema if callable(key.default)
    }
    assert shown["source"] == "127.0.0.1"
    assert shown["port"] == udp_port
    assert shown["device"] == "sophos_sfos"
    assert shown["events"] is False
    values = {
        "source": "127.0.0.1",
        "port": udp_port,
        "transport": "udp",
        "device": "sophos_sfos",
        "events": True,
        "silent_minutes": 15,
    }
    result = await hass.config_entries.flow.async_configure(result["flow_id"], values)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.data == data(
        udp_port, ["127.0.0.1"], device="sophos_sfos", events=True, silent_minutes=15
    )
    assert entry.state is ConfigEntryState.LOADED
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    send(udp_port, IDP)
    await until(lambda: len(fired) == 1)
    assert fired[0].data["rule"] == "ips_alert"
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.parametrize("title", ["NetFlow UDP {} from 127.0.0.1", "My firewall"])
async def test_reconfigure_moves_a_netflow_entry_to_another_port(
    hass: HomeAssistant, udp_port: int, title: str
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], payload="netflow", silent_minutes=0)
    hass.config_entries.async_update_entry(entry, title=title.format(udp_port))
    result = await entry.start_reconfigure_flow(hass)
    assert result["step_id"] == "reconfigure_netflow"
    other = udp_port + 1 if udp_port < 32000 else udp_port - 1
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"source": "127.0.0.1", "port": other, "silent_minutes": 5}
    )
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.data["port"] == other
    assert entry.title == title.format(other)  # the user's own title stays
    assert entry.unique_id == f"netflow:udp:{other}:127.0.0.1"
    assert port_is_free(udp_port)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_reconfigure_refuses_to_become_another_entry(
    hass: HomeAssistant, udp_port: int
) -> None:
    one = await add_entry(hass, udp_port, ["127.0.0.1"])
    hass.config_entries.async_update_entry(one, unique_id=f"syslog:udp:{udp_port}:127.0.0.1")
    two = await add_entry(hass, udp_port, ["127.0.0.2"])
    result = await two.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            "source": "127.0.0.1",
            "port": udp_port,
            "transport": "udp",
            "device": "other",
            "events": False,
            "silent_minutes": 0,
        },
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"
    assert two.data["sources"] == ["127.0.0.2"]
    for entry in (one, two):
        assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_the_diagnose_entry_has_nothing_to_reconfigure(hass: HomeAssistant) -> None:
    entry = MockConfigEntry(domain=DOMAIN, data={"kind": "diagnose"}, unique_id="diagnose")
    entry.add_to_hass(hass)
    result = await entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "not_a_listener"


async def test_the_netflow_flow_refuses_a_bad_source(hass: HomeAssistant, udp_port: int) -> None:
    flow_id = await _flow(hass, "listen_netflow")
    # The library accepts no network wider than /8.
    for source in ("nowhere", "0.0.0.0/0", ", "):
        result = await hass.config_entries.flow.async_configure(
            flow_id, {"source": source, "port": udp_port, "silent_minutes": 0}
        )
        assert result["errors"] == {"source": "invalid_source"}
    result = await hass.config_entries.flow.async_configure(
        flow_id, {"source": "192.0.2.0/24", "port": udp_port, "silent_minutes": 0}
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"]["payload"] == "netflow"
    await hass.async_block_till_done()
    assert await hass.config_entries.async_unload(result["result"].entry_id)
    await hass.async_block_till_done()


async def test_udp_and_tcp_on_one_port_are_two_entries(hass: HomeAssistant, udp_port: int) -> None:
    values = {
        "source": "127.0.0.1",
        "port": udp_port,
        "transport": "udp",
        "time_zone": "",
        "device": "other",
        "events": False,
        "silent_minutes": 0,
    }
    created = []
    for transport in ("udp", "tcp"):
        flow_id = await _flow(hass, "listen_syslog")
        result = await hass.config_entries.flow.async_configure(
            flow_id, values | {"transport": transport}
        )
        assert result["type"] is FlowResultType.CREATE_ENTRY, transport
        created.append(result["result"])
    await hass.async_block_till_done()
    for entry in created:
        assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_a_tls_entry_whose_certificate_is_missing_retries(
    hass: HomeAssistant, udp_port: int
) -> None:
    """A certificate add-on may write /ssl after Home Assistant started."""
    entry = MockConfigEntry(
        domain=DOMAIN, data=data(udp_port, ["127.0.0.1"], transport="tls", tls_cert="missing.pem")
    )
    entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.SETUP_RETRY
    await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_diagnostics_name_the_kind_of_sophos_lines_not_their_text(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos")
    line = (
        b'<30>device_name="fw" timestamp="2026-12-12T21:11:20+0100" log_type="Firewall" '
        b'log_component="Invalid Traffic" log_subtype="Denied" src_ip="192.0.2.7" '
        b'message="Could not associate packet to any connection."'
    )
    send(udp_port, line)
    await until(lambda: probe(entry).received == 1)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["recent"] == [
        {
            "format": "none",
            "severity": 6,
            "parser": "sophos_sfos",
            "log_type": "Firewall",
            "log_component": "Invalid Traffic",
            "log_subtype": "Denied",
        }
    ]
    assert "192.0.2.7" not in str(found)
    assert "associate" not in str(found)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ("545", True),
        ("wifi_client", True),
        ("020000000001", False),  # a MAC address of digits only
        ("02-00-00-00-00-01", False),
        ("Laptop of Jane", False),
        ("", False),
    ],
)
def test_which_words_of_a_device_the_download_shows(text: str, shown: bool) -> None:
    assert diagnostics._is_word(text) is shown


async def test_the_listener_form_refuses_a_bad_time_zone_and_drops_events_without_a_parser(
    hass: HomeAssistant, udp_port: int
) -> None:
    values = {
        "source": "fe80::1%",  # taken by the library, not by ipaddress
        "port": udp_port,
        "transport": "udp",
        "device": "other",
        "events": True,
        "silent_minutes": 0,
    }
    flow_id = await _flow(hass, "listen_syslog")
    for zone in ("Nowhere/Place", "../x"):
        result = await hass.config_entries.flow.async_configure(
            flow_id, values | {"time_zone": zone}
        )
        assert result["errors"] == {"time_zone": "invalid_time_zone"}
    result = await hass.config_entries.flow.async_configure(flow_id, values)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"]["events"] is False
    await hass.async_block_till_done()
    assert await hass.config_entries.async_unload(result["result"].entry_id)
    await hass.async_block_till_done()


async def test_diagnostics_show_no_sophos_field_that_reads_like_a_name(
    hass: HomeAssistant, udp_port: int
) -> None:
    """The three fields name a kind of event, but a line can be forged."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], device="sophos_sfos")
    send(
        udp_port,
        b'<30>device_name="fw" timestamp="2026-12-12T21:11:20+0100" log_type="Firewall" '
        b'log_component="laptop 02:00:00:00:00:01 jane@example.org" log_subtype="%s"'
        % (b"x" * 5000),
        b'<30>device_name="fw" timestamp="2026-12-12T21:11:20+0100" log_type="02-00-00-00-00-01" '
        b'log_component="Firewall Rule" log_subtype="Allowed"',
    )
    await until(lambda: probe(entry).received == 2)
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    first, second = found["listener"]["recent"]
    assert first["log_type"] == "Firewall"
    assert not {"log_component", "log_subtype"} & set(first)
    assert "log_type" not in second
    assert second["log_component"] == "Firewall Rule"
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


def test_without_proc_the_memory_is_the_peak_alone(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setattr(memory_module, "_STATUS", tmp_path / "missing")
    memory = memory_module.process_memory()
    assert memory["rss_mb"] is None
    assert memory["peak_rss_mb"] is not None
    assert memory["peak_rss_mb"] > 0


async def test_memory_is_sampled_at_the_start_and_every_hour(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    await hass.async_block_till_done(wait_background_tasks=True)
    history = probe(entry).memory_history
    assert len(history) == 1
    send(udp_port, LINE)
    await until(lambda: probe(entry).received == 1)
    async_fire_time_changed(hass, dt_util.utcnow() + listener.MEMORY_EVERY)
    await hass.async_block_till_done(wait_background_tasks=True)
    await until(lambda: len(history) == 2)  # noqa: PLR2004
    assert history[1]["received"] == 1
    assert set(history[1]) == {
        "at",
        "received",
        "rss_mb",
        "peak_rss_mb",
        "library_objects",
        "library_kib",
    }
    assert history[0]["at"] <= history[1]["at"]
    assert await hass.config_entries.async_unload(entry.entry_id)


class _NoModule:
    """Like Cython's internal metatypes: __module__ is not a string."""

    __module__ = None  # type: ignore[assignment]


def test_types_without_a_module_name_are_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gc.get_objects", lambda: [_NoModule(), object()])
    assert memory_module.library_objects() == {"objects": 0, "kib": 0.0, "by_type": {}}


async def _tcp_line(port: int, line: bytes) -> None:
    _, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(line + b"\n")
    await writer.drain()
    writer.close()
    await writer.wait_closed()


async def test_the_connection_log_shows_how_long_a_sender_stayed_away(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], transport="tcp")
    runtime = probe(entry)

    def ended() -> int:
        value: int = runtime.handle.stats()["listener"]["connections_ended"]
        return value

    start = dt_util.utcnow()
    _, writer = await asyncio.open_connection("127.0.0.1", udp_port)
    writer.write(LINE + b"\n")
    await until(lambda: runtime.received == 1)
    listener.watch_connections(runtime, start)
    assert list(runtime.connection_log) == [
        {"at": start.isoformat(timespec="seconds"), "what": "opened", "open": 1}
    ]
    writer.close()
    await writer.wait_closed()
    await until(lambda: ended() == 1)
    listener.watch_connections(runtime, start + timedelta(seconds=10))
    # Nothing new: nothing logged.
    listener.watch_connections(runtime, start + timedelta(seconds=20))
    # The sender comes back 40 seconds after it left.
    await _tcp_line(udp_port, LINE)
    await until(lambda: runtime.received == 2 and ended() == 2)  # noqa: PLR2004
    listener.watch_connections(runtime, start + timedelta(seconds=50))
    log = list(runtime.connection_log)
    assert [e["what"] for e in log] == ["opened", "ended", "ended", "opened"]
    assert log[1]["count"] == 1
    assert log[3]["away_seconds"] == 40  # noqa: PLR2004
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["connection_log"] == log
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_a_sender_that_opens_before_it_closes_is_never_away(
    hass: HomeAssistant, udp_port: int
) -> None:
    """A Sophos Firewall opens its new TLS connection and then closes the
    old one, every 45 minutes: no away_seconds, however long between."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], transport="tcp")
    runtime = probe(entry)

    def stat(name: str) -> int:
        value: int = runtime.handle.stats()["listener"][name]
        return value

    start = dt_util.utcnow()
    _, old = await asyncio.open_connection("127.0.0.1", udp_port)
    await until(lambda: stat("connections_open") == 1)
    listener.watch_connections(runtime, start)
    _, new = await asyncio.open_connection("127.0.0.1", udp_port)
    await until(lambda: stat("connections_open") == 2)  # noqa: PLR2004
    listener.watch_connections(runtime, start + timedelta(minutes=45))
    old.close()
    await old.wait_closed()
    await until(lambda: stat("connections_ended") == 1)
    listener.watch_connections(runtime, start + timedelta(minutes=45, seconds=5))
    log = list(runtime.connection_log)
    assert [(e["what"], e["open"]) for e in log] == [("opened", 1), ("opened", 2), ("ended", 1)]
    # Later the next one: still never away.
    _, newer = await asyncio.open_connection("127.0.0.1", udp_port)
    await until(lambda: stat("connections_open") == 2)  # noqa: PLR2004
    new.close()
    await new.wait_closed()
    await until(lambda: stat("connections_ended") == 2)  # noqa: PLR2004
    listener.watch_connections(runtime, start + timedelta(minutes=90))
    assert all("away_seconds" not in e for e in runtime.connection_log)
    newer.close()
    await newer.wait_closed()
    assert await hass.config_entries.async_unload(entry.entry_id)


async def test_the_connection_log_is_written_every_few_seconds(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"], transport="tcp")
    runtime = probe(entry)
    await _tcp_line(udp_port, LINE)
    await until(lambda: runtime.received == 1)
    async_fire_time_changed(hass, dt_util.utcnow() + listener.CONNECTIONS_EVERY)
    await hass.async_block_till_done()
    assert "opened" in [e["what"] for e in runtime.connection_log]
    assert await hass.config_entries.async_unload(entry.entry_id)


class _Drops:
    """A handle whose kernel drop count the test sets."""

    def __init__(self, drops: int | None) -> None:
        self.drops = drops

    def stats(self) -> dict[str, Any]:
        return {"listener": {"kernel_drops": self.drops}}


def test_the_drop_log_shows_when_the_kernel_dropped_and_how_late_the_loop_ran() -> None:
    handle = _Drops(0)
    runtime = Listener(handle=handle, payload="syslog")  # type: ignore[arg-type]
    start = dt_util.utcnow()
    listener.watch_drops(runtime, start, 0.0)
    handle.drops = 0
    listener.watch_drops(runtime, start + timedelta(seconds=5), 2.5)
    assert list(runtime.drop_log) == []  # late, but nothing dropped
    handle.drops = 66
    listener.watch_drops(runtime, start + timedelta(seconds=10), 0.01)
    # The worst of the last looks: the stall 5 seconds earlier.
    assert list(runtime.drop_log) == [
        {
            "at": (start + timedelta(seconds=10)).isoformat(timespec="seconds"),
            "count": 66,
            "loop_late_ms": 2500,
        }
    ]
    # A loop that was on time for the last six looks: a burst.
    for look in range(listener.LATENESS_LOOKS):
        listener.watch_drops(runtime, start + timedelta(seconds=15 + 5 * look), -0.001)
    handle.drops = 70
    listener.watch_drops(runtime, start + timedelta(seconds=50), 0.0)
    assert runtime.drop_log[-1]["count"] == 4  # noqa: PLR2004
    assert runtime.drop_log[-1]["loop_late_ms"] == 0


def test_the_drop_log_stays_empty_where_drops_are_unknown() -> None:
    runtime = Listener(handle=_Drops(None), payload="syslog")  # type: ignore[arg-type]
    listener.watch_drops(runtime, dt_util.utcnow(), 3.0)
    assert list(runtime.drop_log) == []
    assert runtime.drops_seen is None


async def test_drops_are_looked_at_every_few_seconds_and_downloaded(
    hass: HomeAssistant, udp_port: int
) -> None:
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    runtime = probe(entry)
    for _ in range(2):
        async_fire_time_changed(hass, dt_util.utcnow() + listener.CONNECTIONS_EVERY)
        await hass.async_block_till_done()
    assert runtime.drops_seen == 0
    assert runtime.last_look is not None
    assert len(runtime.lateness) >= 1
    runtime.drop_log.append({"at": "2026-12-20T06:00:00+00:00", "count": 1, "loop_late_ms": 0})
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert found["listener"]["drop_log"] == list(runtime.drop_log)
    assert found["listener"]["stats"]["listener"]["rmem_max"] is not None
    assert await hass.config_entries.async_unload(entry.entry_id)
