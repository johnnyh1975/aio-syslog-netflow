"""The smallest config flow: the tests create entries directly."""

from __future__ import annotations

from homeassistant.config_entries import ConfigFlow

from . import DOMAIN


class ProbeConfigFlow(ConfigFlow, domain=DOMAIN):
    """No user step; entries come from the tests."""

    VERSION = 1
