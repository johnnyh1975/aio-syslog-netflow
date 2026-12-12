"""FlowRecord: built fast or by hand, the same frozen, read-only record."""

from __future__ import annotations

import copy
import dataclasses
import pickle
from types import MappingProxyType
from typing import Any

import pytest

from aio_syslog_netflow._netflow.record import FlowRecord, make_record
from aio_syslog_netflow._netflow.v5 import parse_v5

from .netflow import v5_export, v5_record


def _distinct_values() -> dict[str, Any]:
    # A different value per field, so a field set out of order shows.
    values: dict[str, Any] = {}
    for number, field in enumerate(dataclasses.fields(FlowRecord)):
        if field.name == "_extra":
            values["extra"] = {"n": number}
        elif field.name in ("exporter", "src", "dst"):
            values[field.name] = f"192.0.2.{number}"
        else:
            values[field.name] = number
    return values


def test_make_record_sets_every_field_in_order() -> None:
    values = _distinct_values()
    made = make_record(*values.values())
    assert made == FlowRecord(**values)
    for name, value in values.items():
        if name != "extra":
            assert getattr(made, name) is value
    assert made.extra == {"n": len(values) - 1}


def test_a_record_is_frozen_and_its_extra_read_only() -> None:
    record = FlowRecord(**_distinct_values())
    with pytest.raises(dataclasses.FrozenInstanceError):
        record.src = "192.0.2.99"  # type: ignore[misc]
    with pytest.raises(TypeError):
        record.extra["n"] = 0  # type: ignore[index]


def test_the_constructor_keeps_its_own_copy_of_extra() -> None:
    values = _distinct_values()
    record = FlowRecord(**values)
    values["extra"]["n"] = "changed"
    assert record.extra["n"] != "changed"


def test_replace_repr_copy_and_pickle_keep_extra() -> None:
    record = FlowRecord(**_distinct_values())
    replaced = dataclasses.replace(record, src="192.0.2.99")
    assert replaced.src == "192.0.2.99"
    assert replaced.extra == record.extra
    assert repr(record).endswith(f"extra={dict(record.extra)!r})")
    assert copy.deepcopy(record) == record
    assert pickle.loads(pickle.dumps(record)) == record  # noqa: S301 -- our own bytes


def test_replace_takes_a_new_extra() -> None:
    # mypy knows only the dataclass fields, where extra is stored as _extra.
    record = FlowRecord(**_distinct_values())
    replaced = dataclasses.replace(record, extra={"bgpSourceAsNumber": 64500})  # type: ignore[call-arg]
    assert replaced.extra == {"bgpSourceAsNumber": 64500}
    assert dataclasses.replace(record, extra={}).extra == {}  # type: ignore[call-arg]
    assert copy.replace(record, extra={"a": 1}).extra == {"a": 1}  # type: ignore[call-arg]
    assert record.extra != replaced.extra


def test_a_positional_pattern_binds_the_read_only_view() -> None:
    record = FlowRecord(**_distinct_values())
    match record:
        case FlowRecord(_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, extra):
            assert isinstance(extra, MappingProxyType)
        case _:
            pytest.fail("no match")
    # Fields added later come after ``extra``, so that existing positional
    # patterns keep binding what they did.
    names = tuple(f.name for f in dataclasses.fields(FlowRecord))
    assert FlowRecord.__match_args__ == (*names[:18], "extra", *names[18:-1])
    assert FlowRecord.__match_args__[18:] == ("extra", "totals")


def test_extra_defaults_to_empty() -> None:
    values = _distinct_values()
    del values["extra"]
    assert FlowRecord(**values).extra == {}


def test_a_decoded_v5_record_holds_its_extra_as_a_plain_dict() -> None:
    # One object per flow fewer for the garbage collector than a proxy
    # kept in the record; the proxy is made only when extra is read.
    _, records = parse_v5(v5_export([v5_record()]), exporter="192.0.2.1", received_at=0.0)
    assert type(records[0]._extra) is dict
    assert isinstance(records[0].extra, MappingProxyType)
