"""Config flow: adds the one diagnose entry. The checks themselves run
from its options (Configure)."""

from __future__ import annotations

from typing import Any

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult

from .const import DOMAIN, KIND_DIAGNOSE


class DiagnoseConfigFlow(ConfigFlow, domain=DOMAIN):
    """Adds the diagnose entry; a second one is refused."""

    VERSION = 1

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        await self.async_set_unique_id(KIND_DIAGNOSE)
        self._abort_if_unique_id_configured()
        if user_input is None:
            return self.async_show_form(step_id="user")
        return self.async_create_entry(title="Diagnose", data={"kind": KIND_DIAGNOSE})
