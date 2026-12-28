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
    KNOWN_LONG,
    MAX_TEMPLATE_AGE,
    USUAL_RESEND,
    TemplateDecoder,
    TemplateExport,
    _fits,
    _shape,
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


def long_known() -> TemplateDecoder:
    """As :func:`using_old`, with the template known for hours."""
    decoder = TemplateDecoder()
    decode(decoder, NOW - 3 * KNOWN_LONG, OLD)
    assert octets(decode(decoder, NOW, OLD, OLD_DATA)) == [1500]
    return decoder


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
    later = NOW + 2 + CONFIRM_SPACING + MAX_TEMPLATE_AGE
    decode(decoder, later, OLD)
    decode(decoder, later + CONFIRM_SPACING, OLD)
    assert (decoder.store.redefined, decoder.store.conflicted) == (2, 0)


def in_dispute() -> tuple[TemplateDecoder, float]:
    """After a forged layout of the same length won and the exporter's own
    copy came: the time its quarantine ends."""
    decoder = using_old()
    swapped = template(256, SWAPPED)
    decode(decoder, NOW + 20, swapped)
    decode(decoder, NOW + 20 + CONFIRM_SPACING, swapped)
    decode(decoder, NOW + 60, OLD)
    assert decoder.store.conflicted == 1
    return decoder, NOW + 60 + CONFLICT_QUARANTINE


@pytest.mark.parametrize("first", [template(256, SWAPPED), OLD])
def test_whoever_speaks_first_after_a_conflict_is_not_believed_alone(first: bytes) -> None:
    decoder, at = in_dispute()
    decoder.expire(at)  # a maintenance turn in between forgets nothing
    decode(decoder, at, first)
    assert decode(decoder, at + 1, OLD_DATA).missing_template == 1
    decode(decoder, at + 60, first)
    assert decode(decoder, at + 61, OLD_DATA).missing_template == 1
    other = OLD if first != OLD else template(256, SWAPPED)
    decode(decoder, at + 70, other)
    assert decoder.store.conflicted == 2
    assert not decoder.store.templates


def test_a_dispute_ends_when_only_one_side_is_heard() -> None:
    decoder, at = in_dispute()
    decode(decoder, at, OLD)
    quiet = at + USUAL_RESEND + CHURN_WINDOW
    assert decode(decoder, quiet - 1, OLD_DATA).missing_template == 1
    assert octets(decode(decoder, quiet, OLD_DATA)) == [1500]
    decode(decoder, quiet + 1, OLD)
    assert decoder.store.held == {}


def test_a_dispute_ends_with_data_that_only_one_side_can_read() -> None:
    decoder = using_old()
    decode(decoder, NOW + 20, NEW)
    decode(decoder, NOW + 20 + CONFIRM_SPACING, NEW)
    decode(decoder, NOW + 60, OLD)
    at = NOW + 60 + CONFLICT_QUARANTINE
    decode(decoder, at, NEW)
    # The data says the exporter uses the other one.
    assert decode(decoder, at + CONFIRM_SPACING, OLD_DATA).missing_template == 1
    assert octets(decode(decoder, at + 1 + CONFIRM_SPACING, OLD_DATA)) == [1500]


def test_a_dispute_is_forgotten() -> None:
    decoder, at = in_dispute()
    quiet = USUAL_RESEND + CHURN_WINDOW
    decoder.shift(100.0)
    decoder.expire(at + 100 + quiet - 1)
    assert decoder.store.disputes
    decoder.expire(at + 100 + quiet)
    assert decoder.store.disputes == {}


def test_a_dispute_heard_of_too_late_is_over() -> None:
    decoder, at = in_dispute()
    assert octets(decode(decoder, at + KNOWN_LONG, OLD, OLD_DATA)) == [1500]


def test_the_disputes_kept_are_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    decoder = TemplateDecoder()
    monkeypatch.setattr(decoder.store, "max_templates", 3)
    swapped = SWAPPED
    for round_ in range(4):
        at = NOW + round_ * (CONFLICT_QUARANTINE + 60)
        decoder.expire(at)
        for tid in (300 + 2 * round_, 301 + 2 * round_):
            decode(decoder, at, template(tid, FLOW_FIELDS), a_set(tid, flow()))
            decode(decoder, at + 1, template(tid, swapped))
            decode(decoder, at + 1 + CONFIRM_SPACING, template(tid, swapped))
            decode(decoder, at + 30, template(tid, FLOW_FIELDS))
    assert decoder.store.conflicted == 8
    assert len(decoder.store.disputes) == 3


def test_a_forger_that_repeats_both_layouts_gets_no_wrong_flows_for_good() -> None:
    # Copies of the exporter's own template in between once made the
    # exporter look like the stranger. One forged copy per resend then.
    decoder = using_old()
    swapped = template(256, SWAPPED)
    wrong = right = 0
    for second in range(0, 4 * 3600, 10):
        at = NOW + 600 + second
        if second % 600 == 0:
            decode(decoder, at, OLD)
        if second == 20:
            decode(decoder, at, OLD)
        if second in (30, 50) or second % 600 == 10:
            decode(decoder, at, swapped)
        for each in octets(decode(decoder, at + 5, OLD_DATA)):
            wrong, right = wrong + (each != 1500), right + (each == 1500)
    assert wrong <= 60  # one resend interval
    assert right <= 10


@pytest.mark.parametrize("resend", [4_200, 7_200, 21_600])
def test_an_exporter_that_resends_rarely_can_change_its_layout(resend: int) -> None:
    decoder = TemplateDecoder()
    swapped = template(256, SWAPPED)
    lost = wrong = 0
    # Data every five minutes; the layout changes with the fourth copy.
    for second in range(0, 7 * resend, 300):
        at = NOW + second
        if second % resend == 0:
            decode(decoder, at, OLD if second < 3 * resend else swapped)
        export = decode(decoder, at + 1, OLD_DATA)
        lost += export.missing_template
        if second >= 3 * resend:  # the same bytes mean something else now
            wrong += octets(export) == [1500]
        else:
            assert octets(export) == [1500]
    assert wrong == 0
    assert lost == resend // 300
    assert octets(decode(decoder, NOW + 7 * resend, OLD_DATA)) == [10]


def test_an_outage_is_no_resend_interval() -> None:
    decoder = using_old()
    for minute in range(1, 200, 10):
        decode(decoder, NOW + minute * 60, OLD, OLD_DATA)
        decode(decoder, NOW + minute * 60 + 500, OLD_DATA)
    decode(decoder, NOW + 80_000, OLD, OLD_DATA)
    assert decoder.store.resend[EXPORTER, 0, 256] < 700


# --- data that does not fit --------------------------------------------------


def longer(count: int) -> bytes:
    return a_set(256, LONG_FLOW * count)


def test_a_restarted_exporter_whose_template_was_lost_is_not_read() -> None:
    # Nobody claims the template: only the data shows it.
    decoder = using_old()
    records = [
        record
        for second in range(60, 660)
        for record in decode(decoder, NOW + second, longer(second % 7 + 1)).records
    ]
    assert records == []
    # Its template comes with the next resend, and data soon after.
    decode(decoder, NOW + 660, NEW, NEW_DATA)
    decode(decoder, NOW + 670, NEW_DATA)
    assert octets(decode(decoder, NOW + 671, NEW_DATA)) == [1500]


def test_a_restart_just_after_a_copy_of_the_template_is_noticed() -> None:
    decoder = using_old()
    decode(decoder, NOW + 60, OLD, OLD_DATA)
    for second in range(65, 100):
        assert octets(decode(decoder, NOW + second, NEW_DATA)) == []


def test_one_set_that_does_not_fit_costs_little() -> None:
    decoder = using_old()
    lost = [
        decode(decoder, NOW + 60 + n, NEW_DATA if n == 0 else OLD_DATA).missing_template
        for n in range(6)
    ]
    assert lost == [1, 1, 1, 1, 0, 0]


def test_an_exporter_that_pads_oddly_is_read() -> None:
    odd = a_set(256, flow() + b"\x01\x02\x03")
    decoder = TemplateDecoder()
    assert octets(decode(decoder, NOW, OLD, odd)) == [1500]
    assert octets(decode(decoder, NOW + 600, odd)) == [1500]
    # Seen late only, it shows with the exporter's next copy.
    decoder = using_old()
    assert decode(decoder, NOW + 60, odd).missing_template == 1
    decode(decoder, NOW + 70, OLD)
    assert octets(decode(decoder, NOW + 600, odd)) == [1500]


def test_a_misfit_of_a_loaded_template_lets_the_exporters_copy_replace_it() -> None:
    decoder = restarted(using_old(), NOW + 3600)
    decode(decoder, NOW + 3601, OLD_DATA)  # fits by chance
    assert decode(decoder, NOW + 3602, NEW_DATA).missing_template == 1
    assert octets(decode(decoder, NOW + 3700, NEW, NEW_DATA)) == [1500]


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
    assert decoder.store.unconfirmed == set()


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
    decoder = long_known()
    decode(decoder, NOW + 1, NEW)
    decode(decoder, NOW + 2, OLD)
    decode(decoder, NOW + 3, NEW)
    store = decoder.store
    known = store.known_since[EXPORTER, 0, 256]
    decoder.shift(1000.0)
    assert store.known_since[EXPORTER, 0, 256] == known + 1000
    assert store.held[EXPORTER, 0, 256].since == NOW + 1003
    assert store.refuted_at == {(EXPORTER, 0, 256): NOW + 1002}


def test_a_dropped_template_leaves_nothing_behind() -> None:
    decoder = restarted(using_old(), NOW + 60)
    decode(decoder, NOW + 61, OLD_DATA)
    decode(decoder, NOW + 62, NEW)
    decode(decoder, NOW + 100, OLD)
    decoder.expire(NOW + MAX_TEMPLATE_AGE + 101)
    store = decoder.store
    for name, table in vars(store).items():
        if isinstance(table, (dict, set)):
            assert not table, name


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
        # More records than are read: what follows does not matter.
        (TEXT, b"xxxx\x00" * 1024 + b"\x01\x02\x03\x04\x05\x06", True),
    ],
)
def test_whether_a_set_is_made_of_whole_records(
    fields: list[tuple[str, int, int]], data: bytes, fits: bool
) -> None:
    assert _fits(b"head" + data, 4, 4 + len(data), fields, _shape(fields)) is fits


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
    # lie 11 days off. So also before the new start time was sent.
    again = NOW + 60
    for sets in ([record(5_000)], [said(again - 5), record(5_000)]):
        (flow_after,) = decoder.decode(
            ipfix(sets, export_time=int(again)), exporter=EXPORTER, received_at=again
        ).records
        assert (flow_after.start, flow_after.end) == (None, None)
        assert flow_after.extra["flowEndSysUpTime"] == 5_000


def test_a_start_time_worked_out_anew_each_time_is_one_start_time() -> None:
    decoder = TemplateDecoder()
    init = options_template(300, [(149, 4)], [(160, 8)])
    layout = template(256, [(8, 4), (12, 4), (22, 4), (21, 4), (1, 8)])
    addresses = bytes([192, 0, 2, 10, 198, 51, 100, 20])

    def export(at: float, booted: float) -> float | None:
        said = a_set(300, bytes(4) + int(booted * 1000).to_bytes(8))
        uptime = int((at - NOW + 50_000) * 1000) if booted < NOW else int((at - booted) * 1000)
        data = a_set(256, addresses + uptime.to_bytes(4) * 2 + bytes(8))
        (record,) = decoder.decode(
            ipfix([init, layout, said, data], export_time=int(at)),
            exporter=EXPORTER,
            received_at=at,
        ).records
        return record.end

    for n in range(20):
        at = NOW + n * 60
        assert export(at, NOW - 50_000 + (n % 3) * 0.002) == pytest.approx(at, abs=1)
    # And when it really restarted, two readings of the new one confirm it.
    assert export(NOW + 2000, NOW + 1990) is None
    assert export(NOW + 2020, NOW + 1990.002) == pytest.approx(NOW + 2020, abs=1)
