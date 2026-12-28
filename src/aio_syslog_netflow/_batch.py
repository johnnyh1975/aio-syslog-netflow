"""What a subscription's callback receives."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from ._frozen import reduce_frozen
from ._netflow.record import FlowRecord
from ._syslog.message import SyslogMessage

_NO_LOSSES: Final[Mapping[str, int]] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class Batch:
    """Messages for one subscription, delivered together.

    ``losses`` counts what the listener lost since this subscription's
    previous batch, by reason (the values of :class:`LossReason`, which
    are also counter names in ``stats()``). Where the listener knows the
    sender of a lost message (``oversize``, ``framing_errors``,
    ``truncated``, ``tls_on_plain_port``), only subscriptions that accept
    that sender see it, so another integration's faulty device on a
    shared port does not show here. Losses whose sender is unknown
    (``ring_overflow``, ``kernel_drops``, ``internal_errors``) reach every
    subscription of the listener.
    """

    messages: tuple[SyslogMessage, ...]
    losses: Mapping[str, int] = _NO_LOSSES

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]
    # Picklable and deep-copyable despite the read-only mappings.
    __reduce__ = reduce_frozen

    def __len__(self) -> int:
        return len(self.messages)

    def __bool__(self) -> bool:
        # Always true: a batch can carry only ``losses`` (every message lost,
        # or filtered), and ``if batch:`` must not drop that.
        return True


@dataclass(frozen=True, slots=True)
class FlowBatch:
    """Flow records for one NetFlow subscription, delivered together.

    ``losses`` counts datagrams the listener lost since this
    subscription's previous batch, by reason, as :attr:`Batch.losses`
    does. ``missing`` estimates, per exporter address, the flows that
    exporter sent since the previous batch and that never arrived,
    wherever they were lost; only exporters this subscription accepts
    appear. Flows in datagrams counted under ``losses`` show up in
    ``missing`` as well (in ``missing_exports`` for an exporter that
    numbers its datagrams).

    An exporter's sequence numbers count either its flows, as NetFlow v5
    specifies, or its export datagrams, as some devices do instead. The
    listener learns which from the first few exports and reports nothing
    until it knows. Losses from an exporter that numbers datagrams are in
    ``missing_exports``, as datagrams; they are never converted into
    flows, since nobody knows how many flows a lost datagram carried.

    ``recovered`` and ``recovered_exports`` count, in the same units,
    late flows that filled a gap an earlier batch reported as missing:
    exports that arrive out of order are reported missing first, and
    ``missing`` minus ``recovered`` over time is the best estimate.

    ``undecoded`` counts, per exporter, data that came and could not be
    read: data sets whose template is not known yet or in doubt, sets
    that ended in a record cut short, and datagrams past the bounds of
    one. How many flows they held nobody knows.

    A batch may hold no flows and only these counts; it is true all the
    same, so test ``batch.flows`` for traffic.
    """

    flows: tuple[FlowRecord, ...]
    losses: Mapping[str, int] = _NO_LOSSES
    missing: Mapping[str, int] = _NO_LOSSES
    missing_exports: Mapping[str, int] = _NO_LOSSES
    recovered: Mapping[str, int] = _NO_LOSSES
    recovered_exports: Mapping[str, int] = _NO_LOSSES
    undecoded: Mapping[str, int] = _NO_LOSSES

    # Comparable, but not hashable: the mappings inside are not.
    __hash__ = None  # type: ignore[assignment]
    # Picklable and deep-copyable despite the read-only mappings.
    __reduce__ = reduce_frozen

    def __len__(self) -> int:
        return len(self.flows)

    def __bool__(self) -> bool:
        # Always true: a batch can carry only ``missing``, which an export
        # of no flows can reveal, and ``if batch:`` must not drop that.
        return True
