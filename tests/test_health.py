"""A subscription's health: the rules, and the window they look at."""

from __future__ import annotations

import asyncio
import copy
import pickle
import time
from dataclasses import replace
from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._health import HEALTH_WINDOW, TEMPLATE_GRACE, Sample, assess
from aio_syslog_netflow._listener import (
    _SAMPLES,
    MAINTENANCE_INTERVAL,
    MAX_SENDERS_SEEN,
    Listener,
    _Member,
    _seen,
)

from .test_hub_udp import Collector, until
from .test_listener_internals import _listener

P = asnf.HealthProblem
S = asnf.HealthStatus

ZERO = Sample(
    at=0.0,
    losses=0,
    delivered=0,
    filtered=0,
    batches=0,
    callback_errors=0,
    paused_reading=0,
    connections_rejected=0,
    tls_handshake_failures=0,
    tls_reload_failures=0,
    missing=0,
    missing_template=0,
)


def check(now: Sample, *, closed: bool = False, started_at: float = 0.0) -> asnf.Health:
    return assess(now, ZERO, closed=closed, started_at=started_at, window=now.at)


def test_quiet_is_ok() -> None:
    health = check(replace(ZERO, at=10.0))
    assert health.status is S.OK
    assert dict(health.problems) == {}
    assert health.ok
    assert health.window == 10.0


def test_data_getting_through_is_ok() -> None:
    assert check(replace(ZERO, delivered=5, filtered=2, batches=1)).status is S.OK


def test_closed_is_failing() -> None:
    health = check(ZERO, closed=True)
    assert health.status is S.FAILING
    assert dict(health.problems) == {P.CLOSED: 1}
    assert not health.ok
    assert check(ZERO).ok


def test_a_health_has_no_truth_value() -> None:
    # ``if not handle.health():`` must not pass silently: it would never fire.
    with pytest.raises(TypeError, match="health.ok"):
        bool(check(ZERO))


def test_losses_with_data_through_are_degraded() -> None:
    health = check(replace(ZERO, losses=3, delivered=10, batches=1))
    assert health.status is S.DEGRADED
    assert dict(health.problems) == {P.LOSSES: 3}


@pytest.mark.parametrize("field", ["delivered", "filtered"])
def test_one_received_message_is_enough_to_be_degraded_only(field: str) -> None:
    health = check(replace(ZERO, losses=3, **{field: 1}))
    assert health.status is S.DEGRADED


def test_losses_with_nothing_through_are_failing() -> None:
    health = check(replace(ZERO, losses=7))
    assert health.status is S.FAILING
    assert dict(health.problems) == {P.ALL_LOST: 7}


def test_every_batch_raising_is_failing() -> None:
    health = check(replace(ZERO, delivered=4, batches=2, callback_errors=2))
    assert dict(health.problems) == {P.CALLBACK_FAILING: 2}
    assert health.status is S.FAILING


def test_some_batches_raising_is_degraded() -> None:
    health = check(replace(ZERO, delivered=4, batches=3, callback_errors=2))
    assert dict(health.problems) == {P.CALLBACK_ERRORS: 2}
    assert health.status is S.DEGRADED


@pytest.mark.parametrize(
    ("field", "problem"),
    [
        ("paused_reading", P.BACKPRESSURE),
        ("connections_rejected", P.CONNECTIONS_REJECTED),
        ("tls_handshake_failures", P.TLS_HANDSHAKE_FAILURES),
        ("tls_reload_failures", P.TLS_RELOAD_FAILURES),
        ("missing", P.FLOWS_MISSING),
    ],
)
def test_each_counter_is_its_own_problem(field: str, problem: asnf.HealthProblem) -> None:
    health = check(replace(ZERO, **{field: 2}))
    assert dict(health.problems) == {problem: 2}
    assert health.status is S.DEGRADED


def test_late_exports_that_fill_more_than_went_missing_are_no_problem() -> None:
    assert check(replace(ZERO, missing=-2)).status is S.OK


def test_missing_templates_count_only_after_the_grace() -> None:
    early = replace(ZERO, at=TEMPLATE_GRACE, missing_template=4)
    assert check(early).status is S.OK
    late = replace(early, at=TEMPLATE_GRACE + 1)
    assert dict(check(late).problems) == {P.MISSING_TEMPLATES: 4}
    assert check(late, started_at=1.0).status is S.OK


def test_problems_come_worst_first() -> None:
    health = check(replace(ZERO, losses=1, paused_reading=1, callback_errors=1, batches=1))
    assert list(health.problems) == [P.ALL_LOST, P.CALLBACK_FAILING, P.BACKPRESSURE]


def test_health_is_read_only_and_pickles() -> None:
    health = check(replace(ZERO, losses=1, delivered=1))
    with pytest.raises(TypeError):
        health.problems[P.LOSSES] = 2  # type: ignore[index]
    for again in (pickle.loads(pickle.dumps(health)), copy.deepcopy(health)):  # noqa: S301
        assert again == health
        with pytest.raises(TypeError):
            again.problems[P.LOSSES] = 2  # type: ignore[index]


def test_the_values_are_stable() -> None:
    # Consumers key repair messages on these; renaming one breaks them.
    assert [p.value for p in P] == [
        "closed",
        "all_lost",
        "callback_failing",
        "losses",
        "callback_errors",
        "backpressure",
        "connections_rejected",
        "tls_handshake_failures",
        "tls_reload_failures",
        "flows_missing",
        "missing_templates",
        "exporters_sharing",
        "sender_silent",
        "silent",
    ]
    assert [s.value for s in S] == ["ok", "degraded", "failing"]


def test_the_window_holds_five_minutes_of_samples() -> None:
    assert (_SAMPLES - 1) * MAINTENANCE_INTERVAL == HEALTH_WINDOW


# --- through a listener ------------------------------------------------------------


def _member(listener: Listener):  # type: ignore[no-untyped-def]
    return listener._members[0]


async def test_a_listener_reports_losses_and_forgets_them_after_the_window(
    udp_port: int,
) -> None:
    got = Collector()
    listener = await _listener(udp_port, got, ring_bytes=1200)
    try:
        member = _member(listener)
        assert listener.health(member, closed=False).status is S.OK
        source = listener.admit("127.0.0.1")
        assert source is not None
        for _ in range(5):
            listener.enqueue(b"<14>" + b"x" * 96, source, asnf.Transport.UDP)
        await until(lambda: len(got.messages) == 2)
        health = listener.health(member, closed=False)
        assert dict(health.problems) == {P.LOSSES: 3}
        for _ in range(_SAMPLES - 1):
            listener._maintain()
        assert listener.health(member, closed=False).status is S.DEGRADED
        listener._maintain()
        assert listener.health(member, closed=False).status is S.OK
    finally:
        await listener.close()
    assert dict(listener.health(member, closed=False).problems) == {P.CLOSED: 1}


async def test_a_subscription_joining_later_does_not_inherit_old_losses(udp_port: int) -> None:
    got = Collector()
    listener = await _listener(udp_port, got, ring_bytes=1200)
    try:
        source = listener.admit("127.0.0.1")
        assert source is not None
        for _ in range(5):
            listener.enqueue(b"<14>" + b"x" * 96, source, asnf.Transport.UDP)
        await until(lambda: len(got.messages) == 2)
        late = asnf.Subscription("late", ("127.0.0.1",), Collector())
        member = listener.add(late, late._allowlist())
        assert listener.health(member, closed=False).status is S.OK
    finally:
        await listener.close()


async def test_a_handle_reports_its_health(udp_port: int) -> None:
    def broken(batch: asnf.Batch) -> None:
        raise RuntimeError("consumer bug")

    hub = asnf.get_hub()
    handle = await hub.subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        asnf.Subscription("test", ("127.0.0.1",), broken),
    )
    try:
        assert handle.health().status is S.OK
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            asyncio.DatagramProtocol, remote_addr=("127.0.0.1", udp_port)
        )
        transport.sendto(b"<14>hello")
        transport.close()
        await until(lambda: handle.stats()["subscription"]["callback_errors"] == 1)
        health = handle.health()
        assert health.status is S.FAILING
        assert dict(health.problems) == {P.CALLBACK_FAILING: 1}
        # The handle hands out when each sender was last heard from.
        assert list(handle.last_seen()) == ["127.0.0.1"]
        assert abs(handle.last_seen()["127.0.0.1"] - time.time()) < 60
    finally:
        await handle.close()
    assert P.CLOSED in handle.health().problems


# --- silence -------------------------------------------------------------------


def test_silence_of_every_sender_is_failing() -> None:
    health = assess(ZERO, ZERO, closed=False, started_at=0.0, window=0.0, silence=(True, 2))
    assert health.status is S.FAILING
    assert dict(health.problems) == {P.SILENT: 1}


def test_silence_of_some_senders_is_degraded() -> None:
    health = assess(ZERO, ZERO, closed=False, started_at=0.0, window=0.0, silence=(False, 2))
    assert health.status is S.DEGRADED
    assert dict(health.problems) == {P.SENDER_SILENT: 2}


async def test_a_listener_tells_silent_senders_and_silence(udp_port: int) -> None:
    mono, wall = [1000.0], [5000.0]
    listener = Listener(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        loop=asyncio.get_running_loop(),
        clock=lambda: mono[0],
        wall_clock=lambda: wall[0],
    )
    await listener.start()
    got = Collector()
    subscription = asnf.Subscription(
        "test", ("127.0.0.1", "127.0.0.2"), got, silent_after=60, max_severity=3
    )
    member = listener.add(subscription, subscription._allowlist())
    plain = asnf.Subscription("plain", ("127.0.0.1",), Collector())
    other = listener.add(plain, plain._allowlist())
    try:
        assert listener.health(member, closed=False).status is S.OK
        mono[0] += 60
        # Nothing came at all since it joined.
        assert dict(listener.health(member, closed=False).problems) == {P.SILENT: 1}
        assert listener.health(other, closed=False).status is S.OK
        for address in ("127.0.0.1", "127.0.0.2"):
            source = listener.admit(address)
            assert source is not None
            # Filtered by severity, still a sign of life.
            listener.enqueue(b"<14>hello", source, asnf.Transport.UDP)
        await until(lambda: member.filtered == 2)
        assert listener.last_seen(member) == {"127.0.0.1": 5000.0, "127.0.0.2": 5000.0}
        stats = listener.member_stats(member)
        assert (stats["senders_tracked"], stats["senders_not_tracked"]) == (2, 0)
        # stats() stays free of addresses.
        assert "127.0.0.1" not in repr(stats)
        assert listener.health(member, closed=False).status is S.OK
        mono[0] += 30
        wall[0] += 30
        source = listener.admit("127.0.0.2")
        assert source is not None
        listener.enqueue(b"<14>again", source, asnf.Transport.UDP)
        await until(lambda: member.filtered == 3)
        # The wall clock stepping (NTP on a device without a clock) does
        # not make anyone look quiet or alive.
        wall[0] += 10_000
        assert listener.health(member, closed=False).status is S.OK
        assert listener.last_seen(member)["127.0.0.2"] == 15_030.0
        mono[0] += 30
        health = listener.health(member, closed=False)
        assert dict(health.problems) == {P.SENDER_SILENT: 1}
        mono[0] += 30
        assert dict(listener.health(member, closed=False).problems) == {P.SILENT: 1}
        # A sender the subscription no longer accepts cannot count as quiet.
        narrower = asnf.Subscription("test", ("127.0.0.2",), got, silent_after=60)
        listener.replace(member, narrower, narrower._allowlist())
        assert list(listener.last_seen(member)) == ["127.0.0.2"]
        assert dict(listener.health(member, closed=False).problems) == {P.SILENT: 1}
    finally:
        await listener.close()


def test_a_subscription_keeps_the_first_senders_it_heard_from() -> None:
    subscription = asnf.Subscription("test", ("127.0.0.1",), Collector())
    member = _Member(subscription, subscription._allowlist(), UTC, frozenset())
    for i in range(MAX_SENDERS_SEEN):
        _seen(member, f"s{i}", float(i))
        _seen(member, f"s{i}", float(i) + 0.5)  # each heard twice
    _seen(member, "s0", 100.0)  # heard again
    _seen(member, "new", 101.0)  # beyond the limit: only counted
    _seen(member, "new", 102.0)
    assert len(member.last_seen) == MAX_SENDERS_SEEN
    assert member.last_seen["s0"] == 100.0
    # s1 went quiet longest ago and stays, to be counted as quiet.
    assert member.last_seen["s1"] == 1.5
    assert "new" not in member.last_seen
    assert (member.senders_not_tracked, member.senders_replaced) == (2, 0)


def test_senders_heard_from_once_make_room() -> None:
    """Forged addresses that fill the table first cannot keep a device out."""
    subscription = asnf.Subscription("test", ("127.0.0.1",), Collector())
    member = _Member(subscription, subscription._allowlist(), UTC, frozenset())
    _seen(member, "device", 0.0)
    _seen(member, "device", 0.5)
    for i in range(MAX_SENDERS_SEEN - 1):
        _seen(member, f"forged{i}", 1.0 + i)
    member.clock["forged0"] = [1.0, 0.0, None]
    _seen(member, "late", 100.0)
    assert "forged0" not in member.last_seen
    assert "forged0" not in member.clock
    assert member.last_seen["late"] == 100.0
    assert member.last_seen["device"] == 0.5
    _seen(member, "late", 101.0)  # heard twice: it stays
    for i in range(MAX_SENDERS_SEEN):
        _seen(member, f"more{i}", 200.0 + i)
    assert {"device", "late"} <= set(member.last_seen)
    assert len(member.last_seen) == MAX_SENDERS_SEEN
    assert member.senders_replaced == 1 + MAX_SENDERS_SEEN
    assert member.senders_not_tracked == 0


@pytest.mark.parametrize("value", [59, 86_401, True, "60", float("nan")])
def test_silent_after_is_checked(value: object) -> None:
    subscription = asnf.Subscription("test", ("127.0.0.1",), Collector(), silent_after=value)  # type: ignore[arg-type]
    with pytest.raises(asnf.ConfigError) as raised:
        subscription.validate()
    assert raised.value.field == "silent_after"


# --- differences, not totals (mutation test of the silence round) -------------

_COUNTERS = (
    "losses",
    "delivered",
    "filtered",
    "batches",
    "callback_errors",
    "paused_reading",
    "connections_rejected",
    "tls_handshake_failures",
    "tls_reload_failures",
    "missing",
    "missing_template",
)


def test_counters_that_did_not_move_are_no_problem() -> None:
    then = replace(ZERO, **dict.fromkeys(_COUNTERS, 5))
    now = replace(then, at=TEMPLATE_GRACE + 10)
    health = assess(now, then, closed=False, started_at=0.0, window=10.0)
    assert health.status is S.OK


def test_problems_count_what_happened_in_the_window() -> None:
    then = replace(ZERO, **dict.fromkeys(_COUNTERS, 5))
    now = replace(
        then,
        at=TEMPLATE_GRACE + 10,
        losses=6,
        delivered=6,
        batches=8,
        callback_errors=6,
        paused_reading=6,
        connections_rejected=6,
        tls_handshake_failures=6,
        tls_reload_failures=6,
        missing=6,
        missing_template=6,
    )
    health = assess(now, then, closed=False, started_at=0.0, window=10.0)
    assert dict(health.problems) == {
        P.LOSSES: 1,
        P.CALLBACK_ERRORS: 1,
        P.BACKPRESSURE: 1,
        P.CONNECTIONS_REJECTED: 1,
        P.TLS_HANDSHAKE_FAILURES: 1,
        P.TLS_RELOAD_FAILURES: 1,
        P.FLOWS_MISSING: 1,
        P.MISSING_TEMPLATES: 1,
    }
    assert health.status is S.DEGRADED


def test_nothing_received_in_the_window_is_all_lost() -> None:
    then = replace(ZERO, **dict.fromkeys(_COUNTERS, 5))
    now = replace(then, losses=7)
    health = assess(now, then, closed=False, started_at=0.0, window=10.0)
    assert dict(health.problems) == {P.ALL_LOST: 2}


def test_every_batch_of_the_window_raising_is_failing() -> None:
    then = replace(ZERO, **dict.fromkeys(_COUNTERS, 5))
    now = replace(then, delivered=6, batches=6, callback_errors=6)
    health = assess(now, then, closed=False, started_at=0.0, window=10.0)
    assert dict(health.problems) == {P.CALLBACK_FAILING: 1}


def test_exporters_sharing_an_address_and_domain_degrade() -> None:
    churn = check(replace(ZERO, delivered=1, templates_churned=2))
    assert churn.status is S.DEGRADED
    assert dict(churn.problems) == {P.EXPORTERS_SHARING: 2}
    unlearned = check(replace(ZERO, delivered=1, exports_unlearned=5))
    assert dict(unlearned.problems) == {P.EXPORTERS_SHARING: 5}
    outliers = check(replace(ZERO, delivered=1, sequence_outliers=3))
    assert dict(outliers.problems) == {P.EXPORTERS_SHARING: 3}


def test_exporters_sharing_counts_only_what_changed_in_the_window() -> None:
    then = replace(ZERO, delivered=1, templates_churned=4, exports_unlearned=3)
    still = assess(
        replace(then, at=10.0, delivered=2), then, closed=False, started_at=0.0, window=10.0
    )
    assert still.status is S.OK
    once = assess(
        replace(then, at=10.0, delivered=2, templates_churned=5),
        then,
        closed=False,
        started_at=0.0,
        window=10.0,
    )
    assert dict(once.problems) == {P.EXPORTERS_SHARING: 1}
