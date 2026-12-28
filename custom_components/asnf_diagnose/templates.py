"""NetFlow templates kept over a restart.

NetFlow v9 and IPFIX describe their records with templates that a device
sends every few minutes. Without the ones known before, everything that
comes after a start and before the first resend cannot be read. The file
holds the addresses of the devices, so it stays in Home Assistant's
storage and goes with the entry; the diagnostics download leaves it out.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

import aio_syslog_netflow as asnf

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

#: How often they are written, in case Home Assistant ends without
#: stopping: the library loads none that was not sent for a day.
SAVE_EVERY = timedelta(hours=6)
UNUSABLE = "The NetFlow templates kept cannot be used"


def store(hass: HomeAssistant, entry_id: str) -> Store[dict[str, Any]]:
    return Store(hass, 1, f"{DOMAIN}.templates.{entry_id}", private=True)


async def async_load(hass: HomeAssistant, entry_id: str) -> Any:
    """The templates kept, None without any. Nothing here stops the
    entry: the devices send their templates again soon."""
    try:
        return await store(hass, entry_id).async_load()
    except Exception:  # an unreadable file
        _LOGGER.warning(UNUSABLE, exc_info=True)
        return None


def use(kept: Any, handle: asnf.SubscriptionHandle) -> None:
    if kept is None:
        return
    try:
        handle.import_templates(kept)
    except Exception:  # not what was written
        _LOGGER.warning(UNUSABLE, exc_info=True)


async def async_save(hass: HomeAssistant, entry_id: str, handle: asnf.SubscriptionHandle) -> None:
    """Keep the port's templates. No error reaches the caller, who has the
    port to close next."""
    try:
        await store(hass, entry_id).async_save(handle.export_templates())
    except Exception:  # a full disk, say
        _LOGGER.warning("The NetFlow templates cannot be kept", exc_info=True)


async def async_forget(hass: HomeAssistant, entry_id: str) -> None:
    await store(hass, entry_id).async_remove()
