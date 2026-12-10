"""What a subscription's callback receives."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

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
