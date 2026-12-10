"""make_record builds the same frozen FlowRecord as the dataclass does."""

from __future__ import annotations

import dataclasses
from types import MappingProxyType
from typing import Any

import pytest

from aio_syslog_netflow._netflow.record import FlowRecord, make_record


def _distinct_values() -> dict[str, Any]:
    # A different value per field, so a field set out of order shows.
    values: dict[str, Any] = {}
    for number, field in enumerate(dataclasses.fields(FlowRecord)):
        if field.name == "extra":
            values[field.name] = MappingProxyType({"n": number})
        elif field.name == "exporter" or field.name in ("src", "dst"):
            values[field.name] = f"192.0.2.{number}"
        else:
            values[field.name] = number
    return values


def test_make_record_sets_every_field_in_order() -> None:
    values = _distinct_values()
    made = make_record(*values.values())
    assert made == FlowRecord(**values)
    for field in dataclasses.fields(FlowRecord):
        assert getattr(made, field.name) is values[field.name]


def test_a_made_record_is_still_frozen() -> None:
    made = make_record(*_distinct_values().values())
    with pytest.raises(dataclasses.FrozenInstanceError):
        made.src = "192.0.2.99"  # type: ignore[misc]
