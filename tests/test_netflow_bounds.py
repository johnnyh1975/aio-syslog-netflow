"""NetFlow v9 and IPFIX: bounds and times found by the review of 0.1.0.

Addresses are from the documentation ranges of RFC 5737.
"""

from __future__ import annotations

import json
import time

from hypothesis import given, settings
from hypothesis import strategies as st

from aio_syslog_netflow._netflow.ipfix import (
    MAX_NEW_TEMPLATES_PER_MESSAGE,
    MAX_TEMPLATE_RECORDS,
    TemplateDecoder,
)

from .netflow import EXPORT_SECS, FLOW_FIELDS, Field, a_set, ipfix, options_template, template, v9

EXPORTER = "192.0.2.1"
RECEIVED = EXPORT_SECS + 0.25
DAY_MS = 86_400_000


def u(value: int, size: int) -> bytes:
    return value.to_bytes(size)


def everyone(exporter: str) -> str | None:
    return exporter


def decode(decoder: TemplateDecoder, data: bytes, exporter: str = EXPORTER) -> object:
    return decoder.decode(data, exporter=exporter, received_at=RECEIVED)


def test_refused_redefinitions_leave_nothing_behind() -> None:
    decoder = TemplateDecoder()
    tiny: list[Field] = [(4, 1)]
    for start in range(256, 256 + 20 * 10, 10):
        sets = []
        for tid in range(start, start + 10):
            sets += [template(tid, FLOW_FIELDS), template(tid, tiny)]
        decode(decoder, ipfix(sets))
    store = decoder.store
    assert (len(store.templates), len(store.seen), store.rejected) == (0, 0, 200)


def test_a_loaded_template_refused_on_redefinition_is_forgotten() -> None:
    decoder = TemplateDecoder()
    state = {
        "version": 1,
        "templates": [
            {
                "exporter": EXPORTER,
                "domain": 0,
                "template_id": 256,
                "options": False,
                "fields": [[8, 4], [12, 4]],
                "seen_at": RECEIVED,
            }
        ],
    }
    assert decoder.import_state(state, everyone, RECEIVED) == 1
    decode(decoder, ipfix([template(256, [(4, 1)])]))
    store = decoder.store
    assert (store.templates, store.seen, store.provisional) == ({}, {}, set())


@settings(max_examples=200, deadline=None)
@given(
    st.lists(
        st.lists(
            st.tuples(st.integers(250, 270), st.sampled_from([0, 1, 2, 4, 8])),
            min_size=1,
            max_size=6,
        ),
        min_size=1,
        max_size=30,
    )
)
def test_when_a_template_was_sent_is_kept_only_for_templates_held(
    messages: list[list[tuple[int, int]]],
) -> None:
    decoder = TemplateDecoder()
    for message in messages:
        sets = [template(tid, [(8, 4), (12, length)]) for tid, length in message]
        decode(decoder, ipfix(sets))
    store = decoder.store
    assert set(store.seen) == set(store.templates)
    assert store.provisional <= set(store.templates)


def template_records(ids: range) -> bytes:
    """One IPFIX template set holding a two-field template per id."""
    body = b"".join(u(tid, 2) + u(2, 2) + u(8, 2) + u(4, 2) + u(12, 2) + u(4, 2) for tid in ids)
    return a_set(2, body)


def test_one_message_learns_a_bounded_number_of_new_templates() -> None:
    decoder = TemplateDecoder()
    # The store is full of other exporters' templates, the costliest case.
    for n in range(8):
        sets = [template(256 + tid, FLOW_FIELDS) for tid in range(32)]
        decode(decoder, ipfix(sets), exporter=f"198.51.100.{n + 1}")
    flood = ipfix([template_records(range(256, 256 + 5_000))])
    assert len(flood) < 65_536
    learned = decoder.store.learned
    began = time.perf_counter()
    decode(decoder, flood)
    elapsed = time.perf_counter() - began
    store = decoder.store
    assert store.learned - learned == MAX_NEW_TEMPLATES_PER_MESSAGE
    # Template records past MAX_TEMPLATE_RECORDS are not read at all.
    assert store.rejected == MAX_TEMPLATE_RECORDS - MAX_NEW_TEMPLATES_PER_MESSAGE
    assert len(store.templates) == 256
    assert elapsed < 0.1


def test_reserved_template_ids_are_not_learned() -> None:
    decoder = TemplateDecoder()
    decode(decoder, ipfix([template(5, FLOW_FIELDS), options_template(255, [(149, 4)], [(34, 4)])]))
    decode(decoder, v9([template(0, FLOW_FIELDS, v9=True)]))
    assert (len(decoder.store.templates), decoder.store.rejected) == (0, 3)


def test_uptime_times_survive_the_exporters_uptime_wrapping() -> None:
    decoder = TemplateDecoder()
    started = (EXPORT_SECS - 60 * 86_400) * 1000  # 60 days ago: uptime past 2^32 ms
    decode(
        decoder,
        ipfix([options_template(300, [(149, 4)], [(160, 8)]), a_set(300, u(0, 4) + u(started, 8))]),
    )
    uptime = (60 * DAY_MS) % (1 << 32)
    data = ipfix(
        [template(256, [(22, 4), (21, 4)]), a_set(256, u(uptime - 2_000, 4) + u(uptime - 500, 4))]
    )
    result = decoder.decode(data, exporter=EXPORTER, received_at=RECEIVED)
    (record,) = result.records
    assert (record.start, record.end) == (EXPORT_SECS - 2.0, EXPORT_SECS - 0.5)


def test_saved_v9_templates_with_vendor_field_types_are_loaded() -> None:
    before = TemplateDecoder()
    nsel: list[Field] = [(233, 1), (33002, 2), (40000, 8)]
    decode(before, v9([template(256, nsel, v9=True)]))
    state = json.loads(json.dumps(before.export_state(everyone, RECEIVED)))
    after = TemplateDecoder()
    assert after.import_state(state, everyone, RECEIVED) == 1
    assert after.store.templates == before.store.templates
