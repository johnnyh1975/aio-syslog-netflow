"""aio-syslog-netflow Diagnose: the checks of the aio-syslog-netflow tools,
run inside Home Assistant and driven only from its configuration pages,
and listening entries that keep receiving and report their health.

The tools stay a package of their own with unchanged commands; this
integration imports them as a library. Nothing here sends to a device.
"""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import KIND_LISTENER
from .listener import Listener, async_setup_listener, async_unload_listener

type DiagnoseConfigEntry = ConfigEntry[Listener | None]


async def async_setup_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> bool:
    """A listening entry subscribes; the diagnose entry holds nothing
    between checks, since each check opens and closes its own listener."""
    entry.runtime_data = None
    if entry.data["kind"] == KIND_LISTENER:
        entry.runtime_data = await async_setup_listener(hass, entry)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> bool:
    if entry.runtime_data is not None:
        await async_unload_listener(hass, entry, entry.runtime_data)
    return True
