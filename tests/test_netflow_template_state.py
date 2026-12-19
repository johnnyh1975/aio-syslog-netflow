"""NetFlow v9 and IPFIX templates kept across a restart."""

from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from aio_syslog_netflow._netflow.ipfix import (
    MAX_TEMPLATE_AGE,
    MAX_TEMPLATES,
    MAX_TEMPLATES_PER_EXPORTER,
    STATE_VERSION,
    TemplateDecoder,
)

from .netflow import EXPORT_SECS, FLOW_FIELDS, Field, a_set, flow, ipfix, options_template, v9
from .netflow import template as template_set

EXPORTER, STRANGER = "192.0.2.1", "192.0.2.99"
NOW = EXPORT_SECS + 10.0


def everyone(exporter: str) -> str | None:
    return exporter


def only(*addresses: str) -> Any:
    return lambda exporter: exporter if exporter in addresses else None


def learn(decoder: TemplateDecoder, data: bytes, at: float = NOW, exporter: str = EXPORTER) -> Any:
    return decoder.decode(data, exporter=exporter, received_at=at)


MIXED: list[Field] = [(8, 4), (12, 4), (400, 2), (99, 4, 9), (152, 8)]
MIXED_RECORD = (
    bytes([192, 0, 2, 10, 198, 51, 100, 20])
    + b"\x00\x07"
    + b"\x00\x00\x00\x2a"
    + ((EXPORT_SECS * 1000).to_bytes(8))
)


def saved(decoder: TemplateDecoder, accepts: Any = everyone, now: float = NOW) -> dict[str, Any]:
    # Through JSON, as a caller stores it.
    return json.loads(json.dumps(decoder.export_state(accepts, now)))  # type: ignore[no-any-return]


def test_templates_survive_a_restart_through_json() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, MIXED), template_set(257, FLOW_FIELDS)]))
    learn(before, v9([options_template(300, [(1, 4)], [(34, 4)], v9=True)]), exporter="192.0.2.2")
    state = saved(before)
    assert (state["version"], state["saved_at"], len(state["templates"])) == (STATE_VERSION, NOW, 3)
    assert state["templates"][0] == {
        "exporter": EXPORTER,
        "domain": 0,
        "netflow_version": 10,
        "template_id": 256,
        "options": False,
        "fields": [[8, 4], [12, 4], [400, 2], [99, 4, 9], [152, 8]],
        "seen_at": NOW,
    }
    assert state["templates"][2]["netflow_version"] == 9
    after = TemplateDecoder()
    assert after.import_state(state, everyone, NOW + 60) == 3
    data = ipfix([a_set(256, MIXED_RECORD), a_set(257, flow())])
    assert learn(after, data).records == learn(before, data).records
    assert after.store.templates == before.store.templates
    rate = v9([a_set(300, bytes(4) + (10).to_bytes(4)), a_set(256, MIXED_RECORD)])
    assert learn(after, rate, exporter="192.0.2.2").options == 1


def test_only_the_exporters_a_subscription_accepts_are_saved_and_loaded() -> None:
    before = TemplateDecoder()
    for exporter in (EXPORTER, STRANGER):
        learn(before, ipfix([template_set(256, FLOW_FIELDS)]), exporter=exporter)
    state = saved(before, only(EXPORTER))
    assert [t["exporter"] for t in state["templates"]] == [EXPORTER]
    everything = saved(before)
    after = TemplateDecoder()
    assert after.import_state(everything, only(STRANGER), NOW) == 1
    assert list(after.store.templates) == [(STRANGER, 0, 256)]


def test_a_template_not_sent_for_a_day_is_not_loaded() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, FLOW_FIELDS)]), at=NOW)
    learn(before, ipfix([template_set(257, FLOW_FIELDS)]), at=NOW)
    # The exporter sends 257 again, unchanged: that counts as sent.
    learn(before, ipfix([template_set(257, FLOW_FIELDS)]), at=NOW + 3600)
    state = saved(before, now=NOW + 3600)
    assert [t["seen_at"] for t in state["templates"]] == [NOW, NOW + 3600]
    after = TemplateDecoder()
    assert after.import_state(state, everyone, NOW + MAX_TEMPLATE_AGE + 1) == 1
    assert list(after.store.templates) == [(EXPORTER, 0, 257)]


def test_templates_learned_since_the_start_win() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, FLOW_FIELDS)]))
    after = TemplateDecoder()
    learn(after, ipfix([template_set(256, MIXED)]))
    assert after.import_state(saved(before), everyone, NOW) == 0
    assert after.store.templates[EXPORTER, 0, 256][0][0][0] == "sourceIPv4Address"
    assert len(after.store.templates[EXPORTER, 0, 256][0]) == len(MIXED)


def test_a_loaded_template_is_replaced_without_counting_it_redefined() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, FLOW_FIELDS), template_set(257, FLOW_FIELDS)]))
    after = TemplateDecoder()
    after.import_state(saved(before), everyone, NOW)
    assert after.store.provisional == {(EXPORTER, 0, 256), (EXPORTER, 0, 257)}
    learn(after, ipfix([template_set(256, MIXED), template_set(257, FLOW_FIELDS)]))
    assert (after.store.redefined, after.store.provisional) == (0, set())
    # Changed again to a new layout: that is a redefinition.
    learn(after, ipfix([template_set(256, FLOW_FIELDS[:2])]))
    assert after.store.redefined == 1


def test_a_loaded_layout_coming_back_after_a_replacement_is_a_conflict() -> None:
    # A forger replaced the loaded template before its first data: the
    # exporter's own copy then flips it back, and neither is believed.
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, MIXED)]))
    after = TemplateDecoder()
    after.import_state(saved(before), everyone, NOW)
    learn(after, ipfix([template_set(256, FLOW_FIELDS)]))
    learn(after, ipfix([a_set(256, flow())]), NOW + 1)
    learn(after, ipfix([template_set(256, MIXED)]), NOW + 2)
    assert (after.store.conflicted, after.store.churned) == (1, 1)
    assert learn(after, ipfix([a_set(256, MIXED_RECORD)]), NOW + 3).records == []


def test_a_loaded_template_that_decoded_data_is_protected() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(256, MIXED)]))
    after = TemplateDecoder()
    after.import_state(saved(before), everyone, NOW)
    good = [(r.src, r.dst) for r in learn(after, ipfix([a_set(256, MIXED_RECORD)])).records]
    assert good == [("192.0.2.10", "198.51.100.20")]
    assert not after.store.provisional
    # One forged copy after the restart: held back, not taken.
    learn(after, ipfix([template_set(256, FLOW_FIELDS)]), NOW + 1)
    assert after.store.held_back == 1
    records = learn(after, ipfix([a_set(256, MIXED_RECORD)]), NOW + 2).records
    assert [(r.src, r.dst) for r in records] == good


def test_a_loaded_template_outside_the_bounds_is_left_out() -> None:
    state = {
        "version": STATE_VERSION,
        "templates": [
            {
                "exporter": EXPORTER,
                "domain": 0,
                "template_id": 256,
                "options": False,
                "fields": [[4, 1]],
                "seen_at": NOW,
            }
        ],
    }
    decoder = TemplateDecoder()
    assert decoder.import_state(state, everyone, NOW) == 0
    assert decoder.store.rejected == 1


def test_evicted_templates_are_forgotten_entirely() -> None:
    decoder = TemplateDecoder()
    sets = [template_set(256 + n, FLOW_FIELDS) for n in range(MAX_TEMPLATES_PER_EXPORTER + 1)]
    learn(decoder, ipfix(sets[:-1]))
    learn(decoder, ipfix(sets[-1:]))
    assert (EXPORTER, 0, 256) not in decoder.store.seen
    assert len(decoder.store.seen) == MAX_TEMPLATES_PER_EXPORTER
    fresh = TemplateDecoder()
    assert fresh.import_state(saved(decoder), everyone, NOW) == MAX_TEMPLATES_PER_EXPORTER
    learn(fresh, ipfix([template_set(1000, FLOW_FIELDS)]))
    assert len(fresh.store.provisional) == MAX_TEMPLATES_PER_EXPORTER - 1
    assert len(fresh.store._events) == 0  # no events kept: nobody reads them


def test_at_most_four_times_the_store_is_read() -> None:
    entry = {
        "exporter": EXPORTER,
        "domain": 0,
        "template_id": 256,
        "options": False,
        "fields": [[8, 4], [12, 4]],
        "seen_at": NOW,
    }
    bad = {**entry, "domain": -1}
    state = {"version": STATE_VERSION, "templates": [bad] * (4 * MAX_TEMPLATES) + [entry]}
    assert TemplateDecoder().import_state(state, everyone, NOW) == 0
    assert TemplateDecoder().import_state({**state, "templates": [entry]}, everyone, NOW) == 1


@pytest.mark.parametrize(
    "state",
    [None, [], {"templates": []}, {"version": 1}],
)
def test_data_that_is_not_saved_templates_is_refused(state: object) -> None:
    with pytest.raises(ValueError, match="not templates saved by export_templates"):
        TemplateDecoder().import_state(state, everyone, NOW)


GOOD = {
    "exporter": EXPORTER,
    "domain": 7,
    "template_id": 300,
    "options": True,
    "fields": [[149, 4], [34, 4, 0]],
    "seen_at": NOW,
}


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("exporter", 3),
        ("exporter", "not an address"),
        ("domain", True),
        ("domain", 1 << 32),
        ("template_id", 255),
        ("template_id", 1 << 16),
        ("options", 1),
        ("fields", []),
        ("fields", [[8, 4]] * 65),
        ("fields", "8,4"),
        ("fields", [[8]]),
        ("fields", [(8, 4)]),
        ("fields", [[0x8000, 4, 9]]),
        ("fields", [[0x10000, 4]]),
        ("fields", [[8, 1 << 16]]),
        ("fields", [[8, 4, -1]]),
        ("fields", [[8, 4.0]]),
        ("seen_at", float("nan")),
        ("seen_at", "yesterday"),
        ("seen_at", None),
    ],
)
def test_entries_that_are_not_well_formed_are_left_out(key: str, value: object) -> None:
    def accepts(exporter: str) -> str | None:
        return exporter if exporter == EXPORTER else None

    good = TemplateDecoder()
    assert good.import_state({"version": 1, "templates": [GOOD]}, accepts, NOW) == 1
    entry = copy.deepcopy(GOOD)
    entry[key] = value
    state = {"version": 1, "templates": ["not a template", entry]}
    assert TemplateDecoder().import_state(state, accepts, NOW) == 0


def test_a_missing_entry_field_leaves_it_out() -> None:
    entry = {k: v for k, v in GOOD.items() if k != "seen_at"}
    assert TemplateDecoder().import_state({"version": 1, "templates": [entry]}, everyone, NOW) == 0


def test_loading_never_pushes_out_a_template_learned_since_the_start() -> None:
    before = TemplateDecoder()
    learn(before, ipfix([template_set(300, FLOW_FIELDS)]))
    after = TemplateDecoder()
    full = [template_set(256 + n, FLOW_FIELDS) for n in range(MAX_TEMPLATES_PER_EXPORTER)]
    learn(after, ipfix(full))
    assert after.import_state(saved(before), everyone, NOW) == 0
    assert len(after.store.templates) == MAX_TEMPLATES_PER_EXPORTER
    other = TemplateDecoder()
    learn(other, ipfix([template_set(256, FLOW_FIELDS)], domain=1))
    for domain in (2, 3, 4):
        learn(other, ipfix([template_set(256, FLOW_FIELDS)], domain=domain))
    assert other.import_state(saved(before), everyone, NOW) == 0  # a fifth domain


def test_a_saved_zero_length_field_meets_the_stores_bound_as_on_the_wire() -> None:
    # Well-formed, so the store sees it and refuses it, as it refuses the
    # same template from the exporter; no fields at all is not well-formed.
    zero = {**copy.deepcopy(GOOD), "options": False, "fields": [[8, 0], [12, 4]]}
    decoder = TemplateDecoder()
    assert decoder.import_state({"version": 1, "templates": [zero]}, everyone, NOW) == 0
    assert decoder.store.rejected == 1
    empty = {**copy.deepcopy(GOOD), "options": False, "fields": []}
    decoder = TemplateDecoder()
    assert decoder.import_state({"version": 1, "templates": [empty]}, everyone, NOW) == 0
    assert decoder.store.rejected == 0
