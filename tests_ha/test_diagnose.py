"""The diagnose integration: adding its entry, refusing a second one,
setup and unload, and translations in step. (scripts/check_version_pin.py
checks that the manifest names this repository's version.)"""

from __future__ import annotations

import json
from pathlib import Path

from homeassistant import config_entries
from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType

DOMAIN = "asnf_diagnose"
ROOT = Path(__file__).resolve().parents[1]


async def _add(hass: HomeAssistant) -> str:
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    assert result["type"] is FlowResultType.MENU
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "diagnose"}
    )
    assert result["type"] is FlowResultType.FORM
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    entry_id: str = result["result"].entry_id
    return entry_id


async def test_the_entry_is_added_set_up_and_unloaded(hass: HomeAssistant) -> None:
    entry_id = await _add(hass)
    await hass.async_block_till_done()
    entry = hass.config_entries.async_get_entry(entry_id)
    assert entry is not None
    assert entry.data == {"kind": "diagnose"}
    states = [entry.state]
    assert await hass.config_entries.async_unload(entry_id)
    states.append(entry.state)
    assert states == [ConfigEntryState.LOADED, ConfigEntryState.NOT_LOADED]


async def test_a_second_diagnose_entry_is_refused(hass: HomeAssistant) -> None:
    await _add(hass)
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": config_entries.SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"next_step_id": "diagnose"}
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


def test_both_languages_carry_the_same_keys() -> None:
    folder = ROOT / "custom_components/asnf_diagnose/translations"

    def keys(node: object, prefix: str = "") -> set[str]:
        if not isinstance(node, dict):
            return {prefix}
        return {k for key, value in node.items() for k in keys(value, f"{prefix}.{key}")}

    english = keys(json.loads((folder / "en.json").read_text()))
    german = keys(json.loads((folder / "de.json").read_text()))
    assert english == german
