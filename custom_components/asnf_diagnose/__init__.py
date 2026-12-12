"""aio-syslog-netflow Diagnose: the checks of the aio-syslog-netflow tools,
run inside Home Assistant and driven only from its configuration pages.

The tools stay a package of their own with unchanged commands; this
integration imports them as a library. Nothing here sends to a device.
"""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """The diagnose entry holds nothing between checks: each check opens
    and closes its own listener."""
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    return True
