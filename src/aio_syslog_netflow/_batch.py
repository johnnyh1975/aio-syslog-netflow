"""What a subscription's callback receives."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from ._netflow.record import FlowRecord
from ._syslog.message import SyslogMessage

_NO_LOSSES: Final[Mapping[str, int]] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class Batch:
    """Messages for one subscription, delivered together.

    ``losses`` counts what the listener lost since this subscription's
    previous batch, by reason (the counter names of :meth:`stats`). The
    listener cannot know whom a lost message was for, so every
    subscription of the listener sees the same losses.
    """

    messages: tuple[SyslogMessage, ...]
    losses: Mapping[str, int] = _NO_LOSSES

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]

    def __len__(self) -> int:
        return len(self.messages)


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

    A batch may hold no flows and only ``missing`` or
    ``missing_exports``; it is true all the same, so test ``batch.flows``
    for traffic.
    """

    flows: tuple[FlowRecord, ...]
    losses: Mapping[str, int] = _NO_LOSSES
    missing: Mapping[str, int] = _NO_LOSSES
    missing_exports: Mapping[str, int] = _NO_LOSSES

    # Comparable, but not hashable: the mappings inside are not.
    __hash__ = None  # type: ignore[assignment]

    def __len__(self) -> int:
        return len(self.flows)

    def __bool__(self) -> bool:
        # Always true: a batch can carry only ``missing``, which an export
        # of no flows can reveal, and ``if batch:`` must not drop that.
        return True
