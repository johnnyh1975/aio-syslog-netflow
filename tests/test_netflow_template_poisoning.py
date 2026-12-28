"""NetFlow v9 and IPFIX: a forged datagram cannot take over templates in use.

Anyone on the LAN can send a datagram with an exporter's address. Before
1.2 one such datagram changed a template's layout (the exporter's records
then decoded wrongly) or pushed out every template of the exporter until
it sent them again. While a layout of the same length waits, the records
could be either's: they are counted, not read. Addresses are from the documentation ranges of
RFC 5737.
"""

from __future__ import annotations

import pytest

from aio_syslog_netflow._netflow.ipfix import (
    CHURN_WINDOW,
    CONFIRM_SPACING,
    CONFLICT_QUARANTINE,
    IN_USE_WINDOW,
    MAX_DOMAINS_PER_EXPORTER,
    MAX_RESEND,
    MAX_SAMPLERS,
    MAX_TEMPLATE_AGE,
    MAX_TEMPLATES_PER_EXPORTER,
    USUAL_RESEND,
    TemplateDecoder,
)

from .netflow import (
    EXPORT_SECS,
    FLOW_FIELDS,
    Field,
    a_set,
    flow,
    ipfix,
    options_template,
    template,
)

EXPORTER = "192.0.2.1"
NOW = EXPORT_SECS + 10.0
#: The review's forgery: the same length, sources and destinations swapped,
#: packets and bytes swapped.
SWAPPED: list[Field] = [
    (12, 4), (8, 4), (11, 2), (7, 2), (4, 1), (1, 8), (2, 8),
    (10, 4), (14, 4), (6, 1), (5, 1), (152, 8), (153, 8),
]  # fmt: skip
#: A layout the store refuses: records under 8 bytes.
TOO_SHORT: list[Field] = [(8, 1)]
REAL = ipfix([template(256, FLOW_FIELDS), a_set(256, flow())])
DATA = ipfix([a_set(256, flow())])


def decode(decoder: TemplateDecoder, data: bytes, at: float = NOW) -> list[tuple[object, ...]]:
    export = decoder.decode(data, exporter=EXPORTER, received_at=at)
    return [(r.src, r.dst, r.dst_port, r.packets, r.bytes) for r in export.records]


GOOD = [("192.0.2.10", "198.51.100.20", 443, 10, 1500)]


def unread(decoder: TemplateDecoder, at: float = NOW) -> bool:
    """Whether DATA is counted rather than read by either layout."""
    export = decoder.decode(DATA, exporter=EXPORTER, received_at=at)
    return (export.records, export.missing_template) == ([], 1)


def long_known() -> TemplateDecoder:
    """A decoder that has heard the exporter's own template for hours."""
    decoder = TemplateDecoder()
    decode(decoder, REAL, NOW - 3 * MAX_RESEND)
    decode(decoder, REAL, NOW - 1)
    return decoder


def test_one_forged_redefinition_does_not_garble_the_flows() -> None:
    decoder = long_known()
    assert decode(decoder, REAL) == GOOD
    forged = ipfix([template(256, SWAPPED)])
    decode(decoder, forged)
    # Both layouts have the same length: nothing says which one the data
    # follows, so it is counted, not read, until the exporter speaks.
    assert unread(decoder)
    assert decoder.store.held_back == 1
    assert decoder.store.redefined == 0
    assert decode(decoder, REAL) == GOOD
    # Refuted once, a stranger's layout costs nothing any more.
    decode(decoder, forged)
    assert decode(decoder, DATA) == GOOD
    decode(decoder, forged, NOW + CONFIRM_SPACING)
    assert decode(decoder, DATA, NOW + CONFIRM_SPACING) == GOOD
    assert decoder.store.redefined == 0


def test_a_forged_layout_twice_in_one_datagram_is_still_held_back() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, ipfix([template(256, SWAPPED), template(256, SWAPPED)]))
    assert unread(decoder)
    assert decoder.store.redefined == 0


def test_the_old_layout_again_drops_the_held_one_and_counts_churn() -> None:
    decoder = long_known()
    decode(decoder, ipfix([template(256, SWAPPED)]))
    decode(decoder, REAL)
    decode(decoder, ipfix([template(256, SWAPPED)]))
    assert decode(decoder, DATA) == GOOD
    assert decoder.store.churned == 2


def test_a_real_change_takes_effect_with_the_second_datagram() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    changed = ipfix([template(256, SWAPPED)])
    decode(decoder, changed)
    decode(decoder, changed, NOW + CHURN_WINDOW)
    assert decode(decoder, DATA, NOW + CHURN_WINDOW) == [
        ("198.51.100.20", "192.0.2.10", 50_000, 1500, 10)
    ]
    assert decoder.store.redefined == 1


def test_an_idle_template_changes_at_once() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    later = NOW + IN_USE_WINDOW
    decode(decoder, ipfix([template(256, SWAPPED)]), later)
    assert decoder.store.held_back == 0
    assert decoder.store.redefined == 1


def test_a_refused_layout_does_not_drop_a_template_in_use() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, ipfix([template(256, TOO_SHORT)]))
    assert decode(decoder, DATA) == GOOD


def test_new_templates_do_not_push_out_one_in_use() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    flood = [template(300 + n, FLOW_FIELDS) for n in range(MAX_TEMPLATES_PER_EXPORTER)]
    decode(decoder, ipfix(flood))
    assert decode(decoder, DATA) == GOOD
    # The newcomers push out each other instead.
    assert decoder.store.evicted == 1
    assert decoder.store.refused == 0


def test_a_newcomer_is_refused_when_every_template_is_in_use() -> None:
    decoder = TemplateDecoder()
    ids = range(256, 256 + MAX_TEMPLATES_PER_EXPORTER)
    decode(decoder, ipfix([template(tid, FLOW_FIELDS) for tid in ids]))
    decode(decoder, ipfix([a_set(tid, flow()) for tid in ids]))
    decode(decoder, ipfix([template(400, FLOW_FIELDS)]))
    assert decoder.store.refused == 1
    assert decode(decoder, DATA) == GOOD


def test_new_domains_do_not_push_out_one_in_use() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    for domain in range(1, MAX_DOMAINS_PER_EXPORTER + 2):
        decode(decoder, ipfix([template(256, FLOW_FIELDS)], domain=domain))
    assert decode(decoder, DATA) == GOOD
    assert decoder.store.refused == 0


def test_a_new_domain_is_refused_when_every_domain_is_in_use() -> None:
    decoder = TemplateDecoder()
    for domain in range(MAX_DOMAINS_PER_EXPORTER):
        decode(decoder, ipfix([template(256, FLOW_FIELDS), a_set(256, flow())], domain=domain))
    decode(decoder, ipfix([template(256, FLOW_FIELDS)], domain=99))
    assert decoder.store.refused == 1
    assert decode(decoder, DATA) == GOOD


def test_an_idle_template_still_makes_room() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    flood = [template(300 + n, FLOW_FIELDS) for n in range(MAX_TEMPLATES_PER_EXPORTER)]
    decode(decoder, ipfix(flood), NOW + IN_USE_WINDOW)
    assert decoder.store.refused == 0
    assert (EXPORTER, 0, 256) not in decoder.store.templates


def test_marking_an_unknown_template_used_records_nothing() -> None:
    decoder = TemplateDecoder()
    decoder.store.mark_used((EXPORTER, 0, 256))
    assert decoder.store.used_at == {}


# --- review 2: two quick copies, and the real exporter's resend afterwards ----


def test_two_copies_close_together_change_nothing() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    forged = ipfix([template(256, SWAPPED)])
    decode(decoder, forged)
    decode(decoder, forged, NOW + CONFIRM_SPACING - 1)
    assert unread(decoder, NOW + CONFIRM_SPACING - 1)
    assert decoder.store.redefined == 0


def test_a_forged_layout_that_won_is_refused_once_the_real_one_returns() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    forged = ipfix([template(256, SWAPPED)])
    decode(decoder, forged)
    later = NOW + CONFIRM_SPACING
    decode(decoder, forged, later)
    assert decoder.store.redefined == 1
    # The exporter sends its own layout again: two senders claim the
    # template, and its data is no longer decoded by either layout.
    export = decoder.decode(REAL, exporter=EXPORTER, received_at=later + 1)
    assert (export.records, export.missing_template) == ([], 1)
    assert decoder.store.conflicted == 1
    assert decoder.store.held_back == 1  # only the forger's first copy
    # Both are refused until the quarantine is over ...
    for data in (forged, REAL):
        assert decode(decoder, data, later + 2) == []
    # ... then the next copy is learned, but not read by while the other
    # sender may still be about: which of the two speaks first says
    # nothing. A copy of the other layout is the next conflict.
    after = later + 1 + CONFLICT_QUARANTINE
    assert decode(decoder, REAL, after) == []
    assert decode(decoder, forged, after + 60) == []
    assert decoder.store.conflicted == 2
    after += 60 + CONFLICT_QUARANTINE
    assert decode(decoder, REAL, after) == []
    quiet = USUAL_RESEND + CHURN_WINDOW
    assert decode(decoder, REAL, after + quiet - 1) == []
    assert decode(decoder, REAL, after + quiet) == GOOD
    assert decoder.store.conflicted == 2


def test_a_change_back_long_after_is_no_conflict() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    changed = ipfix([template(256, SWAPPED)])
    decode(decoder, changed)
    decode(decoder, changed, NOW + CONFIRM_SPACING)
    much_later = NOW + CONFIRM_SPACING + MAX_TEMPLATE_AGE
    decode(decoder, ipfix([template(256, FLOW_FIELDS)]), much_later)
    decode(decoder, REAL, much_later + CONFIRM_SPACING)
    assert decode(decoder, DATA, much_later + CONFIRM_SPACING) == GOOD
    assert decoder.store.conflicted == 0


# --- options records: the sampling rate --------------------------------------


def rate_options(rate: int) -> bytes:
    """An options record of the exporting process: samplingInterval."""
    return ipfix(
        [
            options_template(300, [(149, 4)], [(34, 4)]),
            a_set(300, (0).to_bytes(4) + rate.to_bytes(4)),
        ]
    )


def rates(decoder: TemplateDecoder, at: float) -> list[int | None]:
    export = decoder.decode(DATA, exporter=EXPORTER, received_at=at)
    return [record.sampling_rate for record in export.records]


def test_one_forged_options_record_does_not_change_the_rate() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(1 << 24))
    decode(decoder, rate_options(1 << 24), NOW + 1)
    assert rates(decoder, NOW + 1) == [100]
    assert decoder.options_held_back == 1


def test_a_real_rate_change_takes_effect_with_the_second_record() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(200))
    decode(decoder, rate_options(200), NOW + CONFIRM_SPACING)
    assert rates(decoder, NOW + CONFIRM_SPACING) == [200]


def test_a_rate_that_flips_back_is_not_believed_for_a_while() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(1 << 24))
    later = NOW + CONFIRM_SPACING
    decode(decoder, rate_options(1 << 24), later)
    decode(decoder, rate_options(100), later + 1)
    # Two senders claim the rate: no rate rather than the wrong one.
    assert rates(decoder, later + 1) == [None]
    assert decoder.options_conflicted == 1
    # After the quarantine, a value is believed only from a second record.
    after = later + 1 + CONFLICT_QUARANTINE
    decode(decoder, rate_options(100), after)
    assert rates(decoder, after) == [None]
    decode(decoder, rate_options(100), after + CONFIRM_SPACING)
    assert rates(decoder, after + CONFIRM_SPACING) == [100]


def test_a_second_value_soon_after_a_quarantine_is_a_conflict_again() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(1 << 24))
    later = NOW + CONFIRM_SPACING
    decode(decoder, rate_options(1 << 24), later)
    decode(decoder, rate_options(100), later + 1)
    after = later + 1 + CONFLICT_QUARANTINE
    # The forger speaks first and twice, then the exporter: no rate.
    decode(decoder, rate_options(1 << 24), after)
    decode(decoder, rate_options(1 << 24), after + CONFIRM_SPACING)
    decode(decoder, rate_options(100), after + CONFIRM_SPACING + 1)
    assert rates(decoder, after + CONFIRM_SPACING + 1) == [None]
    assert decoder.options_conflicted == 2


def test_a_value_taking_turns_with_a_waiting_change_is_churn() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(1 << 24))  # first, so believed
    decode(decoder, rate_options(100), NOW + 1)  # waits for its second record
    export = decoder.decode(rate_options(1 << 24), exporter=EXPORTER, received_at=NOW + 2)
    assert export.templates_churned == 1
    assert decoder.options_churned == 1


@pytest.mark.parametrize("resend", [600.0, 1800.0])
def test_an_exporter_resending_rarely_confirms_a_change(resend: float) -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    for n in range(2):
        decode(decoder, rate_options(100), NOW + n * resend)
    for n in range(2, 4):
        decoder.expire(NOW + n * resend - 1)
        decode(decoder, rate_options(200), NOW + n * resend)
    assert rates(decoder, NOW + 3 * resend) == [200]
    assert (decoder.options_conflicted, decoder.store.churned) == (0, 0)
    # The value before the change is a flip only within the window.
    context = next(iter(decoder._contexts.values()))
    assert context.previous["rate"][0] == 100
    decoder.expire(NOW + 3 * resend + context.window("rate"))
    assert "rate" not in context.previous


@pytest.mark.parametrize("resend", [600.0, 1800.0])
def test_a_forged_pair_between_rare_resends_shows(resend: float) -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    for n in range(2):
        decode(decoder, rate_options(100), NOW + n * resend)
    forged = NOW + resend + 5
    decode(decoder, rate_options(1), forged)
    decode(decoder, rate_options(1), forged + CONFIRM_SPACING + 1)
    decoder.expire(NOW + 2 * resend - 1)
    # The real rate coming back is a flip, so the forgery is seen.
    decode(decoder, rate_options(100), NOW + 2 * resend)
    assert decoder.options_conflicted == 1
    assert decoder.store.churned == 1
    for n in range(3, 5):
        decoder.expire(NOW + n * resend - 1)
        decode(decoder, rate_options(100), NOW + n * resend)
    assert rates(decoder, NOW + 4 * resend) == [100]


def interface_rate_options(*rates: int) -> bytes:
    """Options records scoped to interfaces 1, 2, ...: samplingInterval
    each, no sampler ID."""
    body = b"".join(
        interface.to_bytes(4) + rate.to_bytes(4) for interface, rate in enumerate(rates, 1)
    )
    return ipfix([options_template(301, [(10, 4)], [(34, 4)]), a_set(301, body)])


def test_rates_scoped_to_interfaces_are_not_churn() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    for minute in range(60):  # every minute for an hour
        decode(decoder, interface_rate_options(100, 1000), NOW + 60 * minute)
        decoder.expire(NOW + 60 * minute)
    # The process has no one rate: none is believed, and nothing churns.
    assert rates(decoder, NOW + 3600) == [None]
    assert (decoder.options_churned, decoder.options_conflicted) == (0, 0)
    assert decoder.store.churned == 0
    assert decoder.options_scoped == 60
    # Five minutes after the last such datagram one rate is believed again.
    later = NOW + 59 * 60 + CHURN_WINDOW
    decode(decoder, rate_options(100), later)
    assert rates(decoder, later) == [100]


def test_scoped_names_expire_and_move_with_the_clock() -> None:
    decoder = TemplateDecoder()
    decode(decoder, interface_rate_options(100, 1000, 10))
    assert decoder.options_scoped == 1  # once per datagram
    decoder.shift(-10.0)
    context = next(iter(decoder._contexts.values()))
    assert context.scoped == {"rate": NOW - 10}
    assert context.offered["rate"][2] == NOW - 10
    decoder.expire(NOW + CHURN_WINDOW)
    assert context.scoped == {}
    assert "rate" in context.offered  # kept to learn the resend interval


def test_a_full_store_of_templates_in_use_refuses_a_newcomer() -> None:
    from aio_syslog_netflow._netflow.ipfix import MAX_TEMPLATES  # noqa: PLC0415

    decoder = TemplateDecoder()
    addresses = [f"2001:db8::{n:x}" for n in range(MAX_TEMPLATES // MAX_TEMPLATES_PER_EXPORTER)]
    ids = range(256, 256 + MAX_TEMPLATES_PER_EXPORTER)
    for address in addresses:
        for data in (
            ipfix([template(tid, FLOW_FIELDS) for tid in ids]),
            ipfix([a_set(tid, flow()) for tid in ids]),
        ):
            decoder.decode(data, exporter=address, received_at=NOW)
    assert len(decoder.store) == MAX_TEMPLATES
    # A newcomer from yet another address pushes out none of them.
    decoder.decode(REAL, exporter="198.51.100.1", received_at=NOW)
    assert decoder.store.refused == 1
    assert decoder.store.evicted == 0
    first = decoder.decode(ipfix([a_set(256, flow())]), exporter=addresses[0], received_at=NOW)
    assert len(first.records) == 1


def sampler_options(sampler: int, rate: int) -> bytes:
    """An options record of one sampler: samplerId and samplingInterval."""
    return ipfix(
        [
            options_template(301, [(48, 1)], [(34, 4)]),
            a_set(301, sampler.to_bytes(1) + rate.to_bytes(4)),
        ]
    )


def flipped(decoder: TemplateDecoder) -> float:
    """Flip the process rate and template 256 back; returns the time."""
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(200))
    forged = ipfix([template(256, SWAPPED)])
    decode(decoder, forged)
    later = NOW + CONFIRM_SPACING
    decode(decoder, rate_options(200), later)
    decode(decoder, forged, later)
    decode(decoder, rate_options(100), later + 1)
    decode(decoder, REAL, later + 1)
    assert (decoder.options_conflicted, decoder.store.conflicted) == (1, 1)
    return later + 1


def test_the_quarantines_end_and_move_with_the_clock() -> None:
    decoder = TemplateDecoder()
    at = flipped(decoder)
    key = (EXPORTER, 0)
    context = decoder._contexts[key]
    template_until = decoder.store.quarantined[(EXPORTER, 0, 256)]
    rate_until = context.quarantined["rate"]
    decode(decoder, rate_options(300), at + 1)  # a change held back
    pending_at = context.pending.get("rate", (0, 0, None))[2]
    decoder.shift(60.0)
    assert decoder.store.quarantined[(EXPORTER, 0, 256)] == template_until + 60
    assert context.quarantined["rate"] == rate_until + 60
    assert pending_at is None or context.pending["rate"][2] == pending_at + 60
    # expire() forgets template quarantines that are over.
    decoder.expire(template_until + 61)
    assert not decoder.store.quarantined


def test_a_held_back_rate_and_the_last_change_move_with_the_clock() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, rate_options(100))
    decode(decoder, rate_options(200))
    decode(decoder, rate_options(200), NOW + CONFIRM_SPACING)
    decode(decoder, rate_options(300), NOW + CONFIRM_SPACING + 1)
    context = decoder._contexts[(EXPORTER, 0)]
    assert context.previous["rate"] == (100, NOW + CONFIRM_SPACING)
    assert context.pending["rate"][2] == NOW + CONFIRM_SPACING + 1
    decoder.shift(60.0)
    assert context.previous["rate"] == (100, NOW + CONFIRM_SPACING + 60)
    assert context.pending["rate"][2] == NOW + CONFIRM_SPACING + 61


def test_a_sampler_rate_that_flips_back_is_dropped_for_a_while() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    decode(decoder, sampler_options(1, 10))
    decode(decoder, sampler_options(1, 20))
    later = NOW + CONFIRM_SPACING
    decode(decoder, sampler_options(1, 20), later)
    context = decoder._contexts[(EXPORTER, 0)]
    assert context.samplers == {1: 20}
    decode(decoder, sampler_options(1, 10), later + 1)
    assert context.samplers == {}
    # The process rate came from the first sampler and stays.
    assert context.sampling_rate == 10
    end = later + 1 + CONFLICT_QUARANTINE
    decode(decoder, sampler_options(1, 10), end)
    assert 1 not in context.quarantined
    decode(decoder, sampler_options(1, 10), end + CONFIRM_SPACING)
    assert context.samplers == {1: 10}


def test_a_clock_step_keeps_templates_in_use_protected() -> None:
    decoder = TemplateDecoder()
    decode(decoder, REAL)
    forged = ipfix([template(256, SWAPPED)])
    decode(decoder, forged)
    step = IN_USE_WINDOW + 60.0  # NTP's first sync on a board without a clock
    decoder.shift(step)
    # Still in use, and the layout held back waits as long as before.
    decode(decoder, forged, NOW + step + 1)
    assert unread(decoder, NOW + step + 1)
    assert decoder.store.redefined == 0


def test_samplers_that_flip_back_leave_bounded_state_that_expires() -> None:
    decoder = TemplateDecoder()
    key = (EXPORTER, 0)
    at, first = NOW, 0
    for _ in range(50):
        ids = range(first, first + MAX_SAMPLERS)
        first += MAX_SAMPLERS
        # A, B, B a second datagram later (believed), then A again: a flip back.
        for rate, after in ((100, 0.0), (200, 1.0), (200, 12.0), (100, 13.0)):
            decoder.store.message += 1
            for sampler in ids:
                decoder._learn(key, {"samplerId": sampler, "samplingInterval": rate}, at + after)
        at += 14
    context = decoder._contexts[key]
    # Quarantined samplers keep their places: new ones cannot pile up.
    assert len(context.previous) <= MAX_SAMPLERS
    assert len(context.quarantined) <= MAX_SAMPLERS
    decoder.expire(at + CONFLICT_QUARANTINE)
    assert (context.previous, context.pending, context.quarantined) == ({}, {}, {})


def test_a_change_that_never_came_again_is_forgotten() -> None:
    decoder = TemplateDecoder()
    key = (EXPORTER, 0)
    decoder._learn(key, {"samplerId": 1, "samplingInterval": 100}, NOW)
    decoder.store.message += 1
    decoder._learn(key, {"samplerId": 1, "samplingInterval": 200}, NOW + 1)
    context = decoder._contexts[key]
    assert 1 in context.pending
    decoder.expire(NOW + 1 + CHURN_WINDOW)
    assert not context.pending
    assert context.samplers == {1: 100}


def test_a_value_to_reconfirm_ages_with_the_clock() -> None:
    decoder = TemplateDecoder()
    key = (EXPORTER, 0)
    decoder._learn(key, {"samplingInterval": 100}, NOW)
    context = decoder._contexts[key]
    context.reconfirm["rate"] = NOW
    decoder.shift(60.0)
    assert context.reconfirm["rate"] == NOW + 60
    decoder.expire(NOW + 60 + CHURN_WINDOW)
    assert not context.reconfirm
