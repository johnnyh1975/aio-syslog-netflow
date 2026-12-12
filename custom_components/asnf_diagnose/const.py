"""Constants of the diagnose integration."""

from __future__ import annotations

from typing import Final

DOMAIN: Final = "asnf_diagnose"

#: The kind of a config entry: the one entry that runs checks on demand.
KIND_DIAGNOSE: Final = "diagnose"

#: The kind of a config entry that keeps listening (one per port and payload).
KIND_LISTENER: Final = "listener"

#: Event fired for every SFOS preset rule that triggers, when switched on.
EVENT: Final = f"{DOMAIN}_event"

#: Seconds between health checks of a listening entry.
HEALTH_EVERY: Final = 60.0
