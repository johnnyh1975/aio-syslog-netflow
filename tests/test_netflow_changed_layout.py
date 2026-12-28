"""NetFlow v9 and IPFIX: data around a change of a template's layout.

An exporter that restarts or is configured anew may use a template ID for
another layout. What comes before the new layout is believed must not be
read by the old one: a few such sets sum to more bytes than the line
could carry. Addresses are from the documentation ranges of RFC 5737.
"""

from __future__ import annotations

import pytest

from aio_syslog_netflow._netflow.ipfix import (
    CHURN_WINDOW,
    CONFIRM_SPACING,
    CONFLICT_QUARANTINE,
    MAX_TEMPLATE_AGE,
    TemplateDecoder,
    TemplateExport,
    _fits,
)

from .netflow import EXPORT_SECS, FLOW_FIELDS, Field, a_set, flow, ipfix, options_template, template
from .test_netflow_template_poisoning import SWAPPED

EXPORTER = "192.0.2.1"
NOW = float(EXPORT_SECS)
#: As FLOW_FIELDS with eight bytes more in front (a flow ID).
LONGER: list[Field] = [(148, 8), *FLOW_FIELDS]
LONG_FLOW = bytes(7) + b"\x01" + flow()
OLD, NEW = template(256, FLOW_FIELDS), template(256, LONGER)
OLD_DATA, NEW_DATA = a_set(256, flow()), a_set(256, LONG_FLOW)


def decode(decoder: TemplateDecoder, at: float, *sets: bytes) -> TemplateExport:
    return decoder.decode(ipfix(list(sets)), exporter=EXPORTER, received_at=at)


def octets(export: TemplateExport) -> list[int | None]:
    return [record.bytes for record in export.records]


def using_old() -> TemplateDecoder:
    decoder = TemplateDecoder()
    assert octets(decode(decoder, NOW, OLD, OLD_DATA)) == [1500]
    return decoder


def test_data_of_a_changed_layout_is_counted_until_the_data_confirms_it() -> None:
    decoder = using_old()
    export = decode(decoder, NOW + 1, NEW, NEW_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    # The set that comes once the wait is over confirms the layout; the
    # exporter need not send its template again.
    export = decode(decoder, NOW + 1 + CONFIRM_SPACING, NEW_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    assert octets(decode(decoder, NOW + 2 + CONFIRM_SPACING, NEW_DATA)) == [1500]
    assert decoder.store.redefined == 1
    assert decoder.store.conflicted == 0


def test_a_forged_layout_of_another_length_costs_nothing() -> None:
    decoder = using_old()
    decode(decoder, NOW + 1, NEW)
    assert octets(decode(decoder, NOW + 2, OLD_DATA)) == [1500]
    # The exporter's data says that it still uses the old layout: the
    # second forged copy does not count, nor does forged data.
    decode(decoder, NOW + 2 + CONFIRM_SPACING, NEW)
    assert octets(decode(decoder, NOW + 3 + CONFIRM_SPACING, OLD_DATA)) == [1500]
    export = decode(decoder, NOW + 30 + CONFIRM_SPACING, NEW_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    assert octets(decode(decoder, NOW + 31 + CONFIRM_SPACING, OLD_DATA)) == [1500]
    assert decoder.store.redefined == 0
    assert decoder.store.churned > 0


@pytest.mark.parametrize("resend", [120.0, 600.0, 1800.0])
def test_a_forged_layout_that_won_shows_with_the_exporters_next_copy(resend: float) -> None:
    decoder = using_old()
    decode(decoder, NOW + resend, OLD, OLD_DATA)
    swapped = template(256, SWAPPED)
    at = NOW + resend + 1
    decode(decoder, at, swapped)
    decode(decoder, at + CONFIRM_SPACING, swapped)
    assert decoder.store.redefined == 1
    # However rarely the exporter sends its templates.
    export = decode(decoder, NOW + 2 * resend, OLD, OLD_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    assert decoder.store.conflicted == 1


def test_a_flip_back_long_after_the_change_is_a_change() -> None:
    decoder = using_old()
    decode(decoder, NOW + 1, NEW)
    decode(decoder, NOW + 1 + CONFIRM_SPACING, NEW)
    later = NOW + 2 + CONFIRM_SPACING + CHURN_WINDOW
    decode(decoder, later, OLD)
    decode(decoder, later + CONFIRM_SPACING, OLD)
    assert (decoder.store.redefined, decoder.store.conflicted) == (2, 0)


def test_the_first_layout_after_a_quarantine_is_doubted() -> None:
    decoder = using_old()
    decode(decoder, NOW + 1, NEW)
    decode(decoder, NOW + 1 + CONFIRM_SPACING, NEW)
    decode(decoder, NOW + 2 + CONFIRM_SPACING, NEW_DATA)
    decode(decoder, NOW + 3 + CONFIRM_SPACING, OLD)
    assert decoder.store.conflicted == 1
    after = NOW + 3 + CONFIRM_SPACING + CONFLICT_QUARANTINE
    decode(decoder, after, NEW)  # the forger speaks first
    export = decode(decoder, after + 1, OLD_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    # Its second copy ends the doubt of a layout nobody else claims.
    decode(decoder, after + CONFIRM_SPACING, NEW)
    assert decoder.store.doubted == {}


# --- templates kept over a restart -----------------------------------------


def restarted(before: TemplateDecoder, at: float) -> TemplateDecoder:
    def everyone(address: str) -> str:
        return address

    after = TemplateDecoder()
    assert after.import_state(before.export_state(everyone, at), everyone, at) == 1
    return after


def test_a_loaded_template_reads_the_data_after_a_restart() -> None:
    decoder = restarted(using_old(), NOW + 60)
    assert octets(decode(decoder, NOW + 61, OLD_DATA)) == [1500]
    decode(decoder, NOW + 120, OLD)
    assert decoder.store.doubted == {}


def test_a_loaded_template_that_became_stale_reads_nothing_wrongly() -> None:
    # The exporter changed its layout while nobody listened.
    decoder = restarted(using_old(), NOW + 3600)
    export = decode(decoder, NOW + 3601, NEW_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    # Its own copy replaces the loaded one at once.
    assert octets(decode(decoder, NOW + 3700, NEW, NEW_DATA)) == [1500]
    assert octets(decode(decoder, NOW + 3701, NEW_DATA)) == [1500]


def test_a_stale_template_of_the_same_length_is_dropped_with_the_first_copy() -> None:
    # Nothing tells the two apart before the exporter's copy comes; from
    # then on nothing is read by the stale layout.
    decoder = restarted(using_old(), NOW + 3600)
    decode(decoder, NOW + 3601, OLD_DATA)
    swapped = template(256, SWAPPED)
    export = decode(decoder, NOW + 3700, swapped, OLD_DATA)
    assert (export.records, export.missing_template) == ([], 1)
    decode(decoder, NOW + 3700 + CHURN_WINDOW, swapped)
    assert octets(decode(decoder, NOW + 3701 + CHURN_WINDOW, OLD_DATA)) == [10]


def test_an_empty_set_says_nothing_about_a_layout() -> None:
    decoder = using_old()
    export = decode(decoder, NOW + 1, NEW, a_set(256, b""))
    assert (export.records, export.missing_template) == ([], 0)
    assert not decoder.store.held[EXPORTER, 0, 256].contested


def test_a_clock_step_moves_what_the_doubts_wait_for() -> None:
    decoder = using_old()
    decode(decoder, NOW + 1, NEW)
    decode(decoder, NOW + 2, OLD)
    decode(decoder, NOW + 3, NEW)
    store = decoder.store
    decoder.shift(1000.0)
    assert store.held[EXPORTER, 0, 256].since == NOW + 1003
    assert store.refuted_at == {(EXPORTER, 0, 256): NOW + 1002}


def test_a_dropped_template_leaves_nothing_behind() -> None:
    decoder = restarted(using_old(), NOW + 60)
    decode(decoder, NOW + 61, OLD_DATA)
    decode(decoder, NOW + 62, NEW)
    decode(decoder, NOW + 100, OLD)
    decoder.expire(NOW + MAX_TEMPLATE_AGE + 101)
    store = decoder.store
    for table in (store.held, store.doubted, store.resend, store.refuted_at, store.previous):
        assert table == {}


# --- whether a set fits a layout -------------------------------------------

FIXED = [("a", 0, 4), ("b", 0, 6)]
TEXT = [("a", 0, 4), ("name", 0, 65535)]


@pytest.mark.parametrize(
    ("fields", "data", "fits"),
    [
        (FIXED, b"x" * 10, True),
        (FIXED, b"x" * 30, True),
        (FIXED, b"x" * 20 + bytes(4), True),  # padding
        (FIXED, b"x" * 20 + bytes(8), False),  # more than any padding
        (FIXED, b"x" * 24, False),
        (FIXED, b"x" * 9, False),
        (TEXT, b"xxxx\x03abc", True),
        (TEXT, b"xxxx\x03abcyyyy\x00" + bytes(3), True),
        (TEXT, b"xxxx\xff\x00\x03abc", True),
        (TEXT, b"xxxx\x09abc", False),
        (TEXT, b"xxxx\xff\x00", False),
        (TEXT, b"xxx", False),
        ([("a", 0, 65535), ("b", 0, 65535)], b"\x01", False),
        ([("a", 0, 65535), ("b", 0, 65535)], b"\x01x", False),
    ],
)
def test_whether_a_set_is_made_of_whole_records(
    fields: list[tuple[str, int, int]], data: bytes, fits: bool
) -> None:
    assert _fits(b"head" + data, 4, 4 + len(data), fields) is fits


# --- the exporter's start time ---------------------------------------------


def test_flow_times_wait_for_a_new_start_time_to_be_believed() -> None:
    decoder = TemplateDecoder()
    init = options_template(300, [(149, 4)], [(160, 8)])
    layout = template(256, [(8, 4), (12, 4), (22, 4), (21, 4), (1, 8)])

    def said(started: float) -> bytes:
        return a_set(300, bytes(4) + int(started * 1000).to_bytes(8))

    def record(uptime: int) -> bytes:
        addresses = bytes([192, 0, 2, 10, 198, 51, 100, 20])
        return a_set(256, addresses + uptime.to_bytes(4) * 2 + bytes(8))

    booted = NOW - 1_000_000
    (kept,) = decode(decoder, NOW, init, layout, said(booted), record(1_000_000_000)).records
    assert kept.end == pytest.approx(NOW, abs=1)
    # Restarted 5 s ago: with the start time from before, the flow would
    # lie 11 days off.
    again = NOW + 60
    (flow_after,) = decoder.decode(
        ipfix([said(again - 5), record(5_000)], export_time=int(again)),
        exporter=EXPORTER,
        received_at=again,
    ).records
    assert (flow_after.start, flow_after.end) == (None, None)
    assert flow_after.extra["flowEndSysUpTime"] == 5_000
