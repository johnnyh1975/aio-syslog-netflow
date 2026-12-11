"""Device parsers: what a subscription can ask the library to read from a line.

A parser is passed in the subscription::

    asnf.Subscription("sophos_firewall", ["192.0.2.1"], on_batch,
                      parser=asnf.parsers.SOPHOS_SFOS)

and each message then carries ``fields`` (the line's key=value pairs,
values as text, in the line's order) and ``parser`` (the parser's name).
A message the parser cannot read is delivered all the same, with empty
``fields`` and ``parser=None``, and counted in the subscription's
``parse_errors``.

There is no registry: the parsers are the objects below.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import tzinfo
from typing import NamedTuple

from ._sophos.parser import Parsed, parse_sfos, sfos_kind

__all__ = [
    "SOPHOS_SFOS",
    "Parser",
    "SfosLogId",
    "sfos_kind",
    "sfos_log_id",
    "sfos_occurrence",
]


@dataclass(frozen=True, slots=True)
class Parser:
    """A device parser. Use the ones this module provides."""

    name: str
    _parse: Callable[[str, tzinfo], Parsed] = field(repr=False, compare=False)


#: Sophos Firewall (SFOS), both syslog formats: "Standard syslog
#: protocol" (``device_name=…``) and "Device standard format (legacy)"
#: (``device="SFW"``). Field names stay as the firewall sends them.
#: ``timestamp`` of the message is the line's own time when its header
#: has none: the ``timestamp`` field (standard), or ``date`` and ``time``
#: read in the subscription's time zone (legacy).
SOPHOS_SFOS = Parser("sophos_sfos", parse_sfos)


class SfosLogId(NamedTuple):
    """The parts of an SFOS ``log_id`` (12 digits), as Sophos numbers them."""

    log_type: str  # 2 digits, e.g. "01" for Firewall
    log_component: str  # 2 digits
    log_subtype: str  # 2 digits
    severity: str  # 1 digit
    message_id: str  # 5 digits


def sfos_log_id(fields: Mapping[str, str]) -> SfosLogId | None:
    """``log_id`` split into its parts, or None if it is missing or not
    12 digits."""
    value = fields.get("log_id")
    if value is None or len(value) != 12 or not value.isascii() or not value.isdigit():
        return None
    return SfosLogId(value[0:2], value[2:4], value[4:6], value[6:7], value[7:12])


def sfos_occurrence(fields: Mapping[str, str]) -> int:
    """How many events the line stands for: SFOS sums up repeated events
    in one line with ``log_occurrence``. 1 if absent or not a number."""
    value = fields.get("log_occurrence", "")
    if 0 < len(value) <= 9 and value.isascii() and value.isdigit():
        return max(1, int(value))
    return 1
