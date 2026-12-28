"""Who holds a port a listening entry could not get.

The operating system only says that a port is taken. On Linux ``/proc``
tells whether Home Assistant's own process holds it, which means another
integration, and the event loop knows the class that receives there.
"""

from __future__ import annotations

import asyncio
import os
import socket
from pathlib import Path
from typing import Final

from homeassistant.config_entries import ConfigEntry, ConfigEntryState
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import issue_registry as ir
from homeassistant.loader import IntegrationNotFound, async_get_integration

import aio_syslog_netflow as asnf

from .const import DOMAIN

#: What the texts tell apart: the keys under ``exceptions`` and ``issues``.
BY_INTEGRATION: Final = "port_held_by_integration"
BY_HOME_ASSISTANT: Final = "port_held_by_home_assistant"
BY_PROGRAM: Final = "port_held_by_program"
UNKNOWN: Final = "port_held"
#: The library holds it itself, for a listener with other settings.
OTHER_SETTINGS: Final = "port_other_settings"
HOLDERS: Final = (BY_INTEGRATION, BY_HOME_ASSISTANT, BY_PROGRAM, UNKNOWN, OTHER_SETTINGS)

PROC: Final = Path("/proc")
#: The state of a listening TCP socket in /proc/net/tcp (TCP_LISTEN in
#: Linux's include/net/tcp_states.h).
_TCP_LISTEN: Final = "0A"
#: Where an integration's modules live.
_INTEGRATIONS: Final = ("custom_components", "homeassistant.components")

LEARN_MORE: Final = (
    "https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/"
    "docs/diagnose-integration.md#the-port-is-in-use"
)


def held_by_this_process(port: int, udp: bool, proc: Path = PROC) -> bool | None:
    """Whether this process holds ``port``; None where that can't be told.

    Reads files: run it in the executor. The columns of /proc/net/udp and
    /proc/net/tcp are described in Linux's
    Documentation/networking/proc_net_tcp.rst.
    """
    inodes = set()
    for name in ("udp", "udp6") if udp else ("tcp", "tcp6"):
        try:
            lines = (proc / "net" / name).read_text().splitlines()[1:]
        except OSError:  # no Linux, or no IPv6
            continue
        for line in lines:
            columns = line.split()
            if len(columns) < 10 or int(columns[1].rpartition(":")[2], 16) != port:
                continue
            if udp or columns[3] == _TCP_LISTEN:
                inodes.add(f"socket:[{columns[9]}]")
    if not inodes:
        return None
    try:
        descriptors = list((proc / "self" / "fd").iterdir())
    except OSError:
        return None
    for descriptor in descriptors:
        try:
            if os.readlink(descriptor) in inodes:
                return True
        except OSError:  # closed since it was listed
            continue
    return False


def receiving_integration(loop: asyncio.AbstractEventLoop, port: int) -> str | None:
    """The integration whose code receives on UDP ``port`` in ``loop``.

    asyncio has no public list of its transports: without the private one
    the answer is None, and the text names Home Assistant alone. A server
    for TCP is not in that list.
    """
    for transport in list(getattr(loop, "_transports", {}).values()):
        sock = transport.get_extra_info("socket")
        address = transport.get_extra_info("sockname")
        if sock is None or sock.type != socket.SOCK_DGRAM or not address or address[1] != port:
            continue
        module = type(transport.get_protocol()).__module__
        for parent in _INTEGRATIONS:
            if module.startswith(f"{parent}."):
                return module.removeprefix(f"{parent}.").partition(".")[0]
    return None


def port_texts(spec: asnf.ListenerSpec) -> dict[str, str]:
    """The placeholders every text about a port has."""
    udp = spec.transport is asnf.Transport.UDP
    return {"transport": "UDP" if udp else "TCP", "port": str(spec.port)}


async def find_holder(hass: HomeAssistant, spec: asnf.ListenerSpec) -> tuple[str, dict[str, str]]:
    """The key of the text that says who holds the port, and its placeholders."""
    udp = spec.transport is asnf.Transport.UDP
    texts = port_texts(spec)
    ours = await hass.async_add_executor_job(held_by_this_process, spec.port, udp)
    if ours is None:
        return UNKNOWN, texts
    if not ours:
        return BY_PROGRAM, texts
    domain = receiving_integration(hass.loop, spec.port) if udp else None
    if domain is None:
        return BY_HOME_ASSISTANT, texts
    try:
        name = (await async_get_integration(hass, domain)).name
    except IntegrationNotFound:
        name = domain
    return BY_INTEGRATION, texts | {"integration": name}


def issue_id(entry: ConfigEntry) -> str:
    return f"port_{entry.entry_id}"


@callback
def report_held(hass: HomeAssistant, entry: ConfigEntry, key: str, texts: dict[str, str]) -> None:
    """A repair issue when the port is still taken at the second try.

    The first may only have come too early, for example while the holder
    was being reloaded. The issue goes when the entry starts
    (:func:`report_free`), or is unloaded, disabled or removed.
    """
    waiting: set[str] = hass.data.setdefault(DOMAIN, {}).setdefault("waiting", set())
    if entry.entry_id not in waiting:
        waiting.add(entry.entry_id)

        # Home Assistant doesn't call the integration when it unloads an
        # entry that never started.
        @callback
        def given_up() -> None:
            if entry.state is ConfigEntryState.NOT_LOADED:
                report_free(hass, entry)
                # Not now: the entry is walking through this list.
                hass.loop.call_soon(remove)

        remove = entry.async_on_state_change(given_up)
        return
    ir.async_create_issue(
        hass,
        DOMAIN,
        issue_id(entry),
        is_fixable=False,
        is_persistent=False,
        severity=ir.IssueSeverity.ERROR,
        translation_key=key,
        translation_placeholders={"title": entry.title, **texts},
        learn_more_url=LEARN_MORE,
    )


@callback
def report_free(hass: HomeAssistant, entry: ConfigEntry) -> None:
    hass.data.get(DOMAIN, {}).get("waiting", set()).discard(entry.entry_id)
    ir.async_delete_issue(hass, DOMAIN, issue_id(entry))
