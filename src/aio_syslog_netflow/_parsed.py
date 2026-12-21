"""What every device parser hands back for one line."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Final, Protocol

#: Parsers (by name) that name the fields themselves: the line has the
#: values, but not as pairs under those names.
OWN_NAMES: Final = frozenset({"pf_filterlog", "unifi"})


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
