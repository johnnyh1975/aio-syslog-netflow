"""What every device parser hands back for one line."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final, Protocol

#: Parsers (by name) that name the fields themselves: the line has the
#: values, but not as pairs under those names.
OWN_NAMES: Final = frozenset(
    {"linux_firewall", "mikrotik", "openwrt", "pf_filterlog", "pf_firewall", "proxmox", "unifi"}
)

#: More pairs than any line holds (the longest real one has about 50);
#: what is beyond is left out and the line counts as partial.
MAX_PAIRS: Final = 256


class ParsedLine(Protocol):
    """What the listener takes from a parser, whatever else its result holds."""

    @property
    def fields(self) -> MappingProxyType[str, str]: ...
    @property
    def timestamp(self) -> datetime | None:
        """The line's own time; None leaves the syslog header's."""

    @property
    def duplicates(self) -> int: ...
    @property
    def partial(self) -> bool: ...
    @property
    def repeated(self) -> frozenset[str]: ...


@dataclass(frozen=True, slots=True)
class DeviceLine:
    """A line that arrives behind a syslog header: the header has the time."""

    fields: MappingProxyType[str, str]
    #: The line ended early or could not be read to its end.
    partial: bool = False
    #: Pairs left out because their key had already come with another value.
    duplicates: int = 0
    repeated: frozenset[str] = frozenset()
    timestamp: datetime | None = None


class Pairs:
    """The pairs of a line: the first value of a name wins."""

    __slots__ = ("duplicates", "fields", "repeated")

    def __init__(self) -> None:
        self.fields: dict[str, str] = {}
        self.duplicates = 0
        self.repeated: set[str] = set()

    def add(self, name: str, value: str) -> None:
        """Keep a pair; an empty value gives no field, as in OUT=."""
        if not value:
            return
        if name in self.fields:
            self.repeated.add(name)
            self.duplicates += self.fields[name] != value
        else:
            self.fields[name] = value

    def line(self, *, partial: bool, timestamp: datetime | None = None) -> DeviceLine:
        return DeviceLine(
            MappingProxyType(self.fields),
            partial,
            self.duplicates,
            frozenset(self.repeated),
            timestamp,
        )
