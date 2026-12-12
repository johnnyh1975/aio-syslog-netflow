"""Templates of fixed-length fields decode through a plan worked out once
per template (netflume patch 0009). The plan must give exactly what the
general path, one decode_value per field, gives."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from aio_syslog_netflow._netflow.decoder import NetflowDecoder
from aio_syslog_netflow._netflow.elements import ELEMENTS
from aio_syslog_netflow._vendor.netflume import parse as _parse
from aio_syslog_netflow._vendor.netflume.ie import IE

from .netflow import EXPORT_SECS, Field, a_set, ipfix, template, v9

#: The embedded netflume has no type hints.
parse: Any = _parse

CORPUS = Path(__file__).resolve().parent / "corpus" / "netflow"
EXPORTER = "192.0.2.250"
KINDS = sorted(
    {kind for _, kind in ELEMENTS.values()} | {kind for _, kind in IE.values()} | {"auto", "int"}
)


def _same(planned: object, general: object) -> bool:
    """Equal, or equal but for NaN (a float element of random bytes),
    which is unequal to itself; the reprs then show the same text."""
    return planned == general or repr(planned) == repr(general)


def _general_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every template takes parse_data_record, as before patch 0009."""
    monkeypatch.setattr(parse, "record_plan", lambda fields: None)


@given(kind=st.sampled_from(KINDS), raw=st.binary(min_size=0, max_size=20))
def test_a_converter_gives_what_decode_value_gives(kind: str, raw: bytes) -> None:
    assert _same(parse.converter(kind, len(raw))(raw), parse.decode_value(raw, kind))


@pytest.mark.parametrize(
    ("kind", "raw"),
    [
        ("ipv6", bytes(10) + b"\xff\xff" + bytes([192, 0, 2, 1])),  # mapped: dotted text
        ("ipv6", bytes([0x20, 0x01, 0x0D, 0xB8]) + bytes(11) + b"\x01"),
        ("ntp", bytes(8)),
        ("unsigned", bytes(9)),
        ("float", struct.pack("!f", 1.5)),
        ("int", b"\xff"),
    ],
)
def test_converters_at_their_special_cases(kind: str, raw: bytes) -> None:
    assert _same(parse.converter(kind, len(raw))(raw), parse.decode_value(raw, kind))


def test_a_plan_only_for_fixed_lengths_that_take_bytes() -> None:
    assert parse.record_plan([("a", "uint", 4), ("b", "string", 0xFFFF)]) is None
    assert parse.record_plan([("a", "uint", 0)]) is None
    size, steps = parse.record_plan([("a", "uint", 4), ("b", "ipv4", 4)])
    assert size == 8
    assert [(name, start, end) for name, start, end, _ in steps] == [("a", 0, 4), ("b", 4, 8)]


def _decode_all(paths: list[Path]) -> list[object]:
    decoder = NetflowDecoder()
    return [
        decoder.decode(path.read_bytes(), exporter=EXPORTER, received_at=1.7e9) for path in paths
    ]


def test_the_corpus_decodes_the_same_on_both_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    cases = sorted({path.parent for path in CORPUS.rglob("*.bin")})
    assert cases
    planned = [_decode_all(sorted(case.glob("*.bin"))) for case in cases]
    _general_path(monkeypatch)
    general = [_decode_all(sorted(case.glob("*.bin"))) for case in cases]
    assert _same(planned, general)


#: Elements with their usual lengths, of every kind the table has.
FIELDS: list[Field] = [
    (8, 4),  # sourceIPv4Address
    (12, 4),
    (27, 16),  # sourceIPv6Address
    (7, 2),  # sourceTransportPort
    (4, 1),  # protocolIdentifier
    (1, 8),  # octetDeltaCount
    (1, 4),  # octetDeltaCount, reduced size
    (2, 8),
    (152, 8),  # flowStartMilliseconds
    (156, 8),  # flowStartMicroseconds (NTP)
    (56, 6),  # sourceMacAddress
    (82, 8),  # interfaceName, a string
    (311, 8),  # samplingProbability, a float
    (300, 2),  # observationDomainName
    (32767, 3),  # an element the table does not know
]


@settings(max_examples=150)
@given(
    fields=st.lists(st.sampled_from(FIELDS), min_size=1, max_size=12),
    payload=st.binary(min_size=0, max_size=200),
    v9_message=st.booleans(),
)
def test_random_templates_decode_the_same_on_both_paths(
    fields: list[Field], payload: bytes, v9_message: bool
) -> None:
    sets = [template(256, fields, v9=v9_message), a_set(256, payload)]
    data = v9(sets) if v9_message else ipfix(sets)
    planned = NetflowDecoder().decode(data, exporter=EXPORTER, received_at=EXPORT_SECS + 0.25)
    with pytest.MonkeyPatch.context() as monkeypatch:
        _general_path(monkeypatch)
        general = NetflowDecoder().decode(data, exporter=EXPORTER, received_at=EXPORT_SECS + 0.25)
    assert _same(planned, general)
