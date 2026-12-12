"""The library inside a real Home Assistant core, used as the
integration guide says. pytest-homeassistant-custom-component fails a
test that leaves tasks or timers behind, which is the point here."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Callable

from custom_components.asnf_probe import DOMAIN, Probe
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import Event, HomeAssistant
from pytest_homeassistant_custom_component.common import MockConfigEntry

import aio_syslog_netflow as asnf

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


async def add_entry(hass: HomeAssistant, port: int, sources: list[str]) -> MockConfigEntry:
    entry = MockConfigEntry(domain=DOMAIN, data={"port": port, "sources": sources})
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    return entry


def probe(entry: MockConfigEntry) -> Probe:
    runtime: Probe = entry.runtime_data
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
    await until(lambda: len(probe(entry).messages) == 1)
    assert probe(entry).messages[0].msg == "hello"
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
    await until(lambda: len(probe(entry).messages) == 1)
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_two_entries_share_a_port_and_each_gets_its_sender(
    hass: HomeAssistant, udp_port: int
) -> None:
    one = await add_entry(hass, udp_port, ["127.0.0.1"])
    two = await add_entry(hass, udp_port, ["127.0.0.2"])
    send(udp_port, b"<14>1 - - - - - - from one")
    send(udp_port, b"<14>1 - - - - - - from two", source="127.0.0.2")
    await until(lambda: len(probe(one).messages) == 1 and len(probe(two).messages) == 1)
    assert probe(one).messages[0].msg == "from one"
    assert probe(two).messages[0].msg == "from two"

    # Unloading one entry keeps the port for the other.
    assert await hass.config_entries.async_unload(one.entry_id)
    await hass.async_block_till_done()
    send(udp_port, b"<14>1 - - - - - - again", source="127.0.0.2")
    await until(lambda: len(probe(two).messages) == 2)
    assert await hass.config_entries.async_unload(two.entry_id)
    await hass.async_block_till_done()
    assert port_is_free(udp_port)


async def test_events_reach_the_bus(hass: HomeAssistant, udp_port: int) -> None:
    fired: list[Event] = []
    hass.bus.async_listen(f"{DOMAIN}_event", fired.append)
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    send(udp_port, *[b"<14>1 - - - - - - fail"] * 3)
    await until(lambda: len(fired) == 1)
    assert fired[0].data == {"rule": "three", "count": 3}
    assert await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_a_port_taken_by_another_program_retries_later(
    hass: HomeAssistant, udp_port: int
) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
        other.bind(("127.0.0.1", udp_port))
        entry = MockConfigEntry(domain=DOMAIN, data={"port": udp_port, "sources": ["127.0.0.1"]})
        entry.add_to_hass(hass)
        assert not await hass.config_entries.async_setup(entry.entry_id)
        await hass.async_block_till_done()
        assert entry.state is ConfigEntryState.SETUP_RETRY
    await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


async def test_stopping_home_assistant_closes_without_an_unload(
    hass: HomeAssistant, udp_port: int
) -> None:
    """Home Assistant does not unload entries when it stops; the probe
    closes on EVENT_HOMEASSISTANT_STOP, as the integration guide says."""
    entry = await add_entry(hass, udp_port, ["127.0.0.1"])
    send(udp_port, LINE)
    await until(lambda: len(probe(entry).messages) == 1)
    await hass.async_stop()
    assert entry.state is ConfigEntryState.LOADED  # never unloaded
    assert port_is_free(udp_port)
    await probe(entry).handle.close()  # a second close is harmless
