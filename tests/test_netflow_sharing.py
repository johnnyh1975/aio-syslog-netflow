"""Two exporting processes on one address and observation domain.

Templates and sequence numbers are kept per address and domain, not per
source port, so two such processes disturb each other. That is reported
(``templates_churned``, ``exports_unlearned``, the health problem
``exporters_sharing``) instead of being keyed apart; docs/comparison.md
says why."""

from __future__ import annotations

import asyncio

import aio_syslog_netflow as asnf
from aio_syslog_netflow._health import HealthProblem
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._netflow.ipfix import (
    MAX_TEMPLATE_AGE,
    MAX_TEMPLATES,
    MAX_TEMPLATES_PER_EXPORTER,
    TemplateDecoder,
)
from aio_syslog_netflow._netflow.sequence import (
    LEARN_AFTER_SAME_COUNT,
    UNLEARNED_AFTER,
    SequenceTracker,
)

from .conftest import send_udp
from .netflow import EXPORT_SECS, a_set, ipfix, template
from .test_hub_udp import until

EXPORTER = "192.0.2.1"
V4: list[tuple[int, int]] = [(8, 4), (12, 4)]
V6: list[tuple[int, int]] = [(27, 16), (28, 16)]


def churned(decoder: TemplateDecoder, fields: list[tuple[int, int]], at: float) -> int:
    message = ipfix([template(256, fields)])  # type: ignore[arg-type]
    return decoder.decode(message, exporter=EXPORTER, received_at=at).templates_churned


def test_a_template_changing_back_is_churn_and_a_conflict() -> None:
    decoder = TemplateDecoder()
    at = float(EXPORT_SECS)
    assert churned(decoder, V4, at) == 0  # learned
    assert churned(decoder, V4, at + 1) == 0  # the same again
    assert churned(decoder, V6, at + 2) == 0  # changed once: a new configuration
    assert churned(decoder, V4, at + 3) == 1  # and back within the window
    # Two senders claim the template: neither layout is believed.
    assert decoder.store.conflicted == 1
    assert not decoder.store.templates
    # It decoded nothing, so it is not quarantined (a flood of such
    # flips must not fill a table): the next copy starts afresh.
    assert not decoder.store.quarantined
    assert churned(decoder, V6, at + 4) == 0
    assert decoder.store.templates
    assert decoder.store.churned == 1


def test_the_quarantine_is_bounded_per_exporter_and_in_all() -> None:
    store = TemplateDecoder().store
    for tid in range(256, 256 + 3 * MAX_TEMPLATES_PER_EXPORTER):
        store.now = float(tid)
        store._quarantine((EXPORTER, 0, tid))
    assert len(store.quarantined) == MAX_TEMPLATES_PER_EXPORTER
    # The quarantines that end first went.
    assert min(key[2] for key in store.quarantined) == 256 + 2 * MAX_TEMPLATES_PER_EXPORTER
    for n in range(2 * MAX_TEMPLATES):
        store._quarantine((f"198.51.100.{n % 250}", n // 250, 256))
    assert len(store.quarantined) == MAX_TEMPLATES


def test_a_third_layout_soon_after_a_change_is_churn_but_no_conflict() -> None:
    decoder = TemplateDecoder()
    at = float(EXPORT_SECS)
    churned(decoder, V4, at)
    churned(decoder, V6, at + 1)
    assert churned(decoder, [(8, 4), (12, 4), (7, 2)], at + 2) == 1
    assert decoder.store.conflicted == 0
    assert decoder.store.templates


def test_a_change_long_after_the_last_is_not_churn() -> None:
    decoder = TemplateDecoder()
    at = float(EXPORT_SECS)
    churned(decoder, V4, at)
    churned(decoder, V6, at + 1)
    assert churned(decoder, V4, at + 1 + MAX_TEMPLATE_AGE) == 0


def test_a_clock_step_moves_the_last_change_too() -> None:
    decoder = TemplateDecoder()
    at = float(EXPORT_SECS)
    churned(decoder, V4, at)
    churned(decoder, V6, at + 1)
    decoder.shift(86_400.0)  # the wall clock was set a day forward
    assert churned(decoder, V4, at + 86_402) == 1


def test_a_dropped_template_forgets_its_last_change() -> None:
    decoder = TemplateDecoder()
    at = float(EXPORT_SECS)
    churned(decoder, V4, at)
    churned(decoder, V6, at + 1)
    assert decoder.expire(at + 1 + 86_401) == 1
    assert decoder.store.changed_at == {}


def test_one_exporter_is_learned_and_never_unlearned() -> None:
    tracker = SequenceTracker()
    sequence = 0
    for _ in range(3 * UNLEARNED_AFTER):
        gap = tracker.observe(EXPORTER, 0, sequence, 10)
        assert not gap.unlearned
        sequence += 10
    assert tracker.learning == 0


def test_an_exporter_of_single_flows_is_not_reported_as_two() -> None:
    # One flow per export: numbering flows and numbering datagrams look
    # the same, so its rule is never learned, and a lost datagram now and
    # then says nothing of a second process.
    tracker = SequenceTracker()
    for sequence in range(4 * UNLEARNED_AFTER):
        if sequence % 7:
            assert not tracker.observe(EXPORTER, 0, sequence, 1).unlearned
    assert tracker.learning == 1


def test_two_exporters_of_single_flows_are_reported_unlearned() -> None:
    tracker = SequenceTracker()
    found = [
        tracker.observe(EXPORTER, 0, (n % 2) * 1_000_000 + n // 2, 1).unlearned
        for n in range(2 * UNLEARNED_AFTER)
    ]
    assert found[-1]


def test_two_interleaved_exporters_are_reported_unlearned() -> None:
    tracker = SequenceTracker()
    unlearned = []
    for n in range(2 * UNLEARNED_AFTER):
        # Two processes, flows numbered from 0 and from 1,000,000.
        start = (0 if n % 2 == 0 else 1_000_000) + (n // 2) * 10
        unlearned.append(tracker.observe(EXPORTER, 0, start, 10).unlearned)
    assert UNLEARNED_AFTER > LEARN_AFTER_SAME_COUNT
    assert tracker.learning == 1
    assert unlearned.index(True) == UNLEARNED_AFTER - 1
    assert all(unlearned[UNLEARNED_AFTER - 1 :])


async def test_the_listener_reports_exporters_sharing(udp_port: int) -> None:
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW)
    listener = Listener(spec, loop=asyncio.get_running_loop())
    await listener.start()
    got: list[object] = []
    subscription = asnf.Subscription(
        "test", ("127.0.0.1",), got.append, netflow=asnf.NetFlowFilter([10])
    )
    member = listener.add(subscription, subscription._allowlist())
    try:
        v4 = template(256, V4)  # type: ignore[arg-type]
        v6 = template(256, V6)  # type: ignore[arg-type]
        data = a_set(256, bytes(8))
        send_udp(
            udp_port,
            *(ipfix([t, data], sequence=n) for n, t in enumerate([v4, v6, v4, v6, v4])),
        )
        await until(lambda: listener.stats()["templates_churned"] == 3)
        health = listener.health(member, closed=False)
        assert health.problems[HealthProblem.EXPORTERS_SHARING] >= 3
    finally:
        await listener.close()
