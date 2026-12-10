"""NetFlow v9 and IPFIX: details the M3b mutation-testing run found untested.

Addresses are from the documentation ranges of RFC 5737.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from aio_syslog_netflow._netflow.decoder import NetflowDecoder, Refusal
from aio_syslog_netflow._netflow.ipfix import (
    MAX_TEMPLATE_AGE,
    MAX_TEMPLATE_FIELDS,
    STATE_VERSION,
    TemplateDecoder,
    parse_template_header,
)
from aio_syslog_netflow._netflow.sequence import Numbering
from aio_syslog_netflow._netflow.v5 import CLOCK_TOLERANCE

from .netflow import (
    EXPORT_SECS,
    FLOW_FIELDS,
    Field,
    a_set,
    flow,
    ipfix,
    options_template,
    teaching_exports,
    template,
    v5_export,
    v5_record,
    v9,
)

EXPORTER = "192.0.2.1"
RECEIVED = EXPORT_SECS + 0.25
NOW = EXPORT_SECS + 10.0


def u(value: int, size: int) -> bytes:
    return value.to_bytes(size)


def everyone(exporter: str) -> str | None:
    return exporter


def entry(**changes: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "exporter": EXPORTER,
        "domain": 0,
        "template_id": 300,
        "options": False,
        "fields": [[8, 4], [12, 4]],
        "seen_at": NOW,
    }
    return base | changes


def state(*entries: object) -> dict[str, Any]:
    return {"version": STATE_VERSION, "saved_at": NOW, "templates": list(entries)}


def decode(decoder: NetflowDecoder, data: bytes, received_at: float = RECEIVED) -> Any:
    return decoder.decode(data, exporter=EXPORTER, received_at=received_at)


# --- headers and sets -------------------------------------------------------


def test_an_ipfix_message_of_only_its_header_is_read() -> None:
    header = parse_template_header(ipfix([]))
    assert (header.version, header.trailing_bytes) == (10, 0)
    result = decode(NetflowDecoder(), ipfix([]))
    assert (result.version, result.records) == (10, [])


def test_an_empty_set_at_the_end_is_a_set_not_padding() -> None:
    data = ipfix([template(256, FLOW_FIELDS), a_set(2, b"")])
    assert parse_template_header(data).trailing_bytes == 0
    assert parse_template_header(v9([a_set(0, b"")])).trailing_bytes == 0


def test_the_export_carries_the_padding_after_the_last_set() -> None:
    data = ipfix([template(256, FLOW_FIELDS)], padding=bytes(3))
    assert decode(NetflowDecoder(), data).trailing_bytes == 3


@pytest.mark.parametrize(
    ("data", "refusal"),
    [
        (b"\x05", Refusal.MALFORMED),
        (b"\x00\x05", Refusal.MALFORMED),
        (b"\x00\x09", Refusal.MALFORMED),
        (b"\x00\x07", Refusal.UNSUPPORTED_VERSION),
    ],
)
def test_two_bytes_are_enough_to_name_the_version(data: bytes, refusal: Refusal) -> None:
    assert decode(NetflowDecoder(), data) is refusal


def test_a_clock_exactly_at_the_tolerance_is_not_off() -> None:
    data = ipfix([template(256, FLOW_FIELDS)])
    assert not decode(NetflowDecoder(), data, EXPORT_SECS + CLOCK_TOLERANCE).clock_off
    assert decode(NetflowDecoder(), data, EXPORT_SECS + CLOCK_TOLERANCE + 1).clock_off


# --- sequence numbers -------------------------------------------------------


def test_v9_sequence_numbers_count_exports() -> None:
    decoder = NetflowDecoder()
    decode(decoder, v9([template(256, FLOW_FIELDS, v9=True)], sequence=0))
    sequence = 1
    for count in (2, 3, 4, 5):
        decode(decoder, v9([a_set(256, flow() * count)], sequence=sequence))
        sequence += 1
    result = decode(decoder, v9([a_set(256, flow())], sequence=sequence + 2))
    assert (result.missing, result.numbering) == (2, Numbering.EXPORTS)


def teach(decoder: NetflowDecoder, domain: int, *, option: bool = False) -> int:
    """Four IPFIX exports of differing sizes; the next sequence number."""
    options = [options_template(300, [(149, 4)], [(34, 4)])] if option else []
    decode(decoder, ipfix([template(256, FLOW_FIELDS), *options], domain=domain))
    sequence = 0
    for count in (2, 3, 4, 5):
        sets = [a_set(256, flow() * count)]
        if option:
            sets.append(a_set(300, u(domain, 4) + u(10, 4)))
        decode(decoder, ipfix(sets, sequence=sequence, domain=domain))
        sequence += count + option
    return sequence


def test_each_observation_domain_has_its_own_sequence() -> None:
    decoder = NetflowDecoder()
    sequence = teach(decoder, 0)
    other = ipfix([template(256, FLOW_FIELDS), a_set(256, flow())], sequence=50_000, domain=1)
    assert len(decode(decoder, other).records) == 1
    result = decode(decoder, ipfix([a_set(256, flow())], sequence=sequence))
    assert (result.missing, result.restarted, result.out_of_order) == (0, False, False)
    assert result.numbering is Numbering.FLOWS


def test_each_v5_engine_has_its_own_sequence() -> None:
    decoder = NetflowDecoder()
    exports, sequence = teaching_exports()
    for data in exports:
        decode(decoder, data)
    decode(decoder, v5_export([v5_record()] * 2, sequence=50_000, engine_id=1))
    result = decode(decoder, v5_export(sequence=sequence))
    assert (result.missing, result.restarted, result.out_of_order) == (0, False, False)


def test_options_records_count_in_ipfix_sequence_numbers() -> None:
    decoder = NetflowDecoder()
    sequence = teach(decoder, 0, option=True)
    result = decode(decoder, ipfix([a_set(256, flow())], sequence=sequence))
    assert (result.missing, result.numbering) == (0, Numbering.FLOWS)
    assert decode(decoder, ipfix([a_set(256, flow())], sequence=sequence + 3)).missing == 2


# --- times and sampling -----------------------------------------------------


def test_uptime_times_of_an_exporter_with_its_clock_off_are_moved() -> None:
    behind = 10 * 86_400
    export_time = EXPORT_SECS - behind
    fields: list[Field] = [(160, 8), (22, 4), (21, 4)]
    payload = u((export_time - 100) * 1000, 8) + u(95_000, 4) + u(99_000, 4)
    data = ipfix([template(256, fields), a_set(256, payload)], export_time=export_time)
    (record,) = decode(NetflowDecoder(), data).records
    assert record.start == pytest.approx(RECEIVED - 5.0)
    assert record.end == pytest.approx(RECEIVED - 1.0)


PLAIN_FLOW = ipfix([template(256, [(8, 4), (12, 4)]), a_set(256, bytes([192, 0, 2, 1]) * 2)])


@pytest.mark.parametrize(
    ("fields", "payload", "rate"),
    [
        # 3 selected, 4 skipped: one in 7/3, rounded down.
        ([(305, 4), (306, 4)], u(3, 4) + u(4, 4), 2),
        ([(309, 4), (310, 4)], u(3, 4) + u(10, 4), 3),
        # An interval of an unusual length is kept as text, not a rate.
        ([(34, 9)], bytes(8) + b"\x05", None),
    ],
)
def test_sampling_rates_are_whole_numbers(
    fields: list[Field], payload: bytes, rate: int | None
) -> None:
    decoder = NetflowDecoder()
    options = ipfix([options_template(300, [(149, 4)], fields), a_set(300, u(0, 4) + payload)])
    decode(decoder, options)
    (record,) = decode(decoder, PLAIN_FLOW).records
    assert record.sampling_rate == rate


def test_a_selector_id_names_the_sampler_too() -> None:
    decoder = NetflowDecoder()
    for selector, rate in ((5, 40), (6, 80)):
        options = [options_template(300, [(302, 4)], [(34, 4)])]
        decode(decoder, ipfix([*options, a_set(300, u(selector, 4) + u(rate, 4))]))
    data = ipfix([template(257, [(8, 4), (302, 4)]), a_set(257, bytes([192, 0, 2, 3]) + u(5, 4))])
    (record,) = decode(decoder, data).records
    assert record.sampling_rate == 40


# --- loading saved templates ------------------------------------------------


def test_an_entry_left_out_does_not_stop_the_ones_after_it() -> None:
    assert TemplateDecoder().import_state(state({"bad": 1}, entry()), everyone, NOW) == 1
    decoder = TemplateDecoder()
    decoder.decode(ipfix([template(300, FLOW_FIELDS)]), exporter=EXPORTER, received_at=NOW)
    loaded = decoder.import_state(state(entry(), entry(template_id=301)), everyone, NOW)
    assert (loaded, len(decoder.store.templates)) == (1, 2)


def test_a_template_exactly_a_day_old_is_loaded() -> None:
    saved = state(entry(seen_at=NOW - MAX_TEMPLATE_AGE))
    assert TemplateDecoder().import_state(saved, everyone, NOW) == 1


def test_loading_keeps_when_a_template_was_sent() -> None:
    decoder = TemplateDecoder()
    decoder.import_state(state(entry(seen_at=NOW - 60)), everyone, NOW)
    again = json.loads(json.dumps(decoder.export_state(everyone, NOW + 5)))
    assert [t["seen_at"] for t in again["templates"]] == [NOW - 60]


def test_a_full_store_loads_nothing() -> None:
    decoder = TemplateDecoder()
    decoder.decode(ipfix([template(256, FLOW_FIELDS)]), exporter=EXPORTER, received_at=NOW)
    decoder.store.max_templates = 1
    saved = state(entry(exporter="192.0.2.2"))
    assert decoder.import_state(saved, everyone, NOW) == 0
    assert list(decoder.store.templates) == [(EXPORTER, 0, 256)]


def test_a_template_for_a_known_domain_loads_when_all_domains_are_used() -> None:
    decoder = TemplateDecoder()
    for domain in (1, 2, 3, 4):
        data = ipfix([template(256, FLOW_FIELDS)], domain=domain)
        decoder.decode(data, exporter=EXPORTER, received_at=NOW)
    assert decoder.import_state(state(entry(domain=1)), everyone, NOW) == 1


@pytest.mark.parametrize(
    "fields",
    [
        [[0x7FFF, 4], [12, 4]],
        [[0, 4], [12, 4]],
        [[8, 4]] * MAX_TEMPLATE_FIELDS,
    ],
)
def test_entries_at_the_edges_of_the_bounds_are_loaded(fields: list[list[int]]) -> None:
    assert TemplateDecoder().import_state(state(entry(fields=fields)), everyone, NOW) == 1
