"""A subscription's health in one word, for a consumer's repair messages.

The counters in ``SubscriptionHandle.stats()`` only ever grow; whether
something is wrong *now* needs a window. Every maintenance turn the
listener keeps a snapshot of the counters for each subscription, for
about HEALTH_WINDOW seconds, and :func:`assess` compares the current
counters with the oldest one. A problem that stops is gone from the
health after the window, without anyone resetting anything.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType

from ._frozen import reduce_frozen

#: Seconds of history a health covers, about: snapshots are taken at each
#: maintenance turn, so it covers up to one turn more.
HEALTH_WINDOW = 300.0
#: How long after a listener starts missing NetFlow templates are normal:
#: an exporter sends its templates again only every few minutes.
TEMPLATE_GRACE = HEALTH_WINDOW


class HealthStatus(StrEnum):
    """How a subscription is doing, worst last."""

    OK = "ok"
    #: Something was lost or refused, but data is getting through.
    DEGRADED = "degraded"
    #: Nothing is getting through, or the subscription is closed.
    FAILING = "failing"


class HealthProblem(StrEnum):
    """What makes a subscription's health worse than ``ok``.

    The values are stable, so a consumer can use them as keys, for example
    as translation keys of Home Assistant repair issues.
    """

    #: The subscription is closed. Failing.
    CLOSED = "closed"
    #: Messages or exports were lost and none got through. Failing.
    ALL_LOST = "all_lost"
    #: Every batch delivered raised in the subscription's callback. Failing.
    CALLBACK_FAILING = "callback_failing"
    #: Messages or exports were lost before routing (``Batch.losses``).
    LOSSES = "losses"
    #: Some batches raised in the subscription's callback.
    CALLBACK_ERRORS = "callback_errors"
    #: TCP reading paused because the queue was full: delivery fell behind.
    BACKPRESSURE = "backpressure"
    #: TCP connections were refused because the connection limits were full.
    CONNECTIONS_REJECTED = "connections_rejected"
    #: TLS handshakes with accepted senders failed: a certificate, a CA or
    #: a TLS version that does not fit.
    TLS_HANDSHAKE_FAILURES = "tls_handshake_failures"
    #: A renewed certificate could not be loaded; the old one is still used.
    TLS_RELOAD_FAILURES = "tls_reload_failures"
    #: Exporters' sequence numbers say exports or flows went missing on
    #: the way, and they did not arrive late.
    FLOWS_MISSING = "flows_missing"
    #: Data records arrived for templates the port does not know, past the
    #: first minutes after the start.
    MISSING_TEMPLATES = "missing_templates"
    #: NetFlow templates changed back and forth, or an exporter's sequence
    #: numbers never settled into a rule: most likely two exporting
    #: processes on one address with the same observation domain. Give
    #: each its own observation domain (or its own address).
    EXPORTERS_SHARING = "exporters_sharing"
    #: Senders that sent before have been silent for
    #: ``Subscription.silent_after`` seconds; the count is how many.
    SENDER_SILENT = "sender_silent"
    #: Nothing came from any sender for ``Subscription.silent_after``
    #: seconds. Failing.
    SILENT = "silent"


_FAILING = frozenset(
    {
        HealthProblem.CLOSED,
        HealthProblem.ALL_LOST,
        HealthProblem.CALLBACK_FAILING,
        HealthProblem.SILENT,
    }
)


@dataclass(frozen=True, slots=True)
class Health:
    """A subscription's health over about the last five minutes.

    ``problems`` maps each problem to how often it happened in the window
    (``1`` for ``closed``), worst first.
    """

    status: HealthStatus
    problems: Mapping[HealthProblem, int]
    window: float

    __reduce__ = reduce_frozen

    @property
    def ok(self) -> bool:
        """Whether the status is ``ok``."""
        return self.status is HealthStatus.OK

    def __bool__(self) -> bool:
        # Refused rather than always true: ``if not handle.health():`` would
        # otherwise never see a problem.
        raise TypeError("a Health has no truth value; use health.ok or health.status")


@dataclass(frozen=True, slots=True)
class Sample:
    """The counters health is computed from, at one moment."""

    at: float
    losses: int
    delivered: int
    filtered: int
    batches: int
    callback_errors: int
    paused_reading: int
    connections_rejected: int
    tls_handshake_failures: int
    tls_reload_failures: int
    missing: int
    missing_template: int
    templates_churned: int = 0
    exports_unlearned: int = 0
    sequence_outliers: int = 0


def assess(
    now: Sample,
    then: Sample,
    *,
    closed: bool,
    started_at: float,
    window: float,
    silence: tuple[bool, int] = (False, 0),
) -> Health:
    """The health between two samples of the same subscription.

    ``silence`` is whether nothing came from any sender for the
    subscription's ``silent_after``, and how many senders that sent before
    have been quiet that long."""
    found: dict[HealthProblem, int] = {}
    if closed:
        found[HealthProblem.CLOSED] = 1
    silent, quiet_senders = silence
    if silent:
        found[HealthProblem.SILENT] = 1
    losses = now.losses - then.losses
    received = (now.delivered - then.delivered) + (now.filtered - then.filtered)
    batches = now.batches - then.batches
    errors = now.callback_errors - then.callback_errors
    if losses > 0 and received == 0:
        found[HealthProblem.ALL_LOST] = losses
    if errors > 0 and errors >= batches:
        found[HealthProblem.CALLBACK_FAILING] = errors
    if losses > 0 and received > 0:
        found[HealthProblem.LOSSES] = losses
    if 0 < errors < batches:
        found[HealthProblem.CALLBACK_ERRORS] = errors
    for problem, amount in (
        (HealthProblem.BACKPRESSURE, now.paused_reading - then.paused_reading),
        (
            HealthProblem.CONNECTIONS_REJECTED,
            now.connections_rejected - then.connections_rejected,
        ),
        (
            HealthProblem.TLS_HANDSHAKE_FAILURES,
            now.tls_handshake_failures - then.tls_handshake_failures,
        ),
        (HealthProblem.TLS_RELOAD_FAILURES, now.tls_reload_failures - then.tls_reload_failures),
        (HealthProblem.FLOWS_MISSING, now.missing - then.missing),
    ):
        if amount > 0:
            found[problem] = amount
    templates = now.missing_template - then.missing_template
    if templates > 0 and now.at - started_at > TEMPLATE_GRACE:
        found[HealthProblem.MISSING_TEMPLATES] = templates
    sharing = (
        (now.templates_churned - then.templates_churned)
        + (now.exports_unlearned - then.exports_unlearned)
        + (now.sequence_outliers - then.sequence_outliers)
    )
    if sharing > 0:
        found[HealthProblem.EXPORTERS_SHARING] = sharing
    if quiet_senders and not silent:
        found[HealthProblem.SENDER_SILENT] = quiet_senders
    if not found:
        status = HealthStatus.OK
    elif _FAILING.intersection(found):
        status = HealthStatus.FAILING
    else:
        status = HealthStatus.DEGRADED
    return Health(status, MappingProxyType(found), window)
