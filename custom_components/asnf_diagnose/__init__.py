"""aio-syslog-netflow Diagnose: the checks of the aio-syslog-netflow tools,
run inside Home Assistant and driven only from its configuration pages,
and listening entries that keep receiving and report their health.

The tools stay a package of their own with unchanged commands; this
integration imports them as a library. Nothing here sends to a device.
"""

from __future__ import annotations

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

import aio_syslog_netflow as asnf

from . import monitoring, templates
from .const import DEVICE_OTHER, DOMAIN, KIND_LISTENER
from .listener import Listener, async_setup_listener, async_unload_listener
from .uploads import async_forget_uploads, named_files

type DiagnoseConfigEntry = ConfigEntry[Listener | None]


async def async_setup_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> bool:
    """A listening entry subscribes; the diagnose entry holds nothing
    between checks, since each check opens and closes its own listener."""
    entry.runtime_data = None
    if entry.data["kind"] == KIND_LISTENER:
        entry.runtime_data = await async_setup_listener(hass, entry)
    return True


async def async_migrate_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> bool:
    """1.1 asked of a syslog entry only whether a Sophos Firewall sends the
    lines (``sfos``, ``sfos_events``); 1.2 names the device."""
    if entry.version == 1 and entry.minor_version < 2:
        data = dict(entry.data)
        if "sfos" in data:
            sfos = data.pop("sfos")
            data["device"] = asnf.parsers.SOPHOS_SFOS.name if sfos else DEVICE_OTHER
            data["events"] = bool(data.pop("sfos_events", False))
        hass.config_entries.async_update_entry(entry, data=data, minor_version=2)
    return entry.version == 1


async def async_remove_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> None:
    """Delete the certificate and key that were uploaded for the entry,
    the NetFlow templates kept for it, and with the last NetFlow entry the
    access point measurements."""
    await templates.async_forget(hass, entry.entry_id)
    if entry.data.get("payload") == "netflow" and not any(
        other.data.get("payload") == "netflow"
        for other in hass.config_entries.async_entries(DOMAIN)
        if other.entry_id != entry.entry_id
    ):
        await monitoring.async_forget(hass)
    await async_forget_uploads(hass, named_files(entry.data))


async def async_unload_entry(hass: HomeAssistant, entry: DiagnoseConfigEntry) -> bool:
    if entry.runtime_data is not None:
        await async_unload_listener(hass, entry, entry.runtime_data)
    return True
