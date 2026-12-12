"""What a Sophos Firewall (SFOS) line shows about its format.

Sophos documents the fields, but not how values are quoted or escaped,
whether keys repeat, how long lines get or which frame delimiter a
configured firewall sends. asnf-verify-syslog uses this module to
measure exactly those things on the user's own capture, independently
of the library's SFOS parser, so that a line the parser misreads shows
up as a difference between the two.

Nothing here decides what a field means: it only reads the shape.
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime

#: Sophos Firewall's two formats: "Device standard format (legacy)" starts
#: with device="…" date=… time=… (documented as device="SFW"; SFOS 22.0.3
#: sends another value); the standard format (v19 and later) starts with
#: device_name="<host name>" and names the log type and component.
_LEGACY = re.compile(r'(?:^|\s)device="(?:SFW"|[^"]*"\s+date=\d{4}-\d\d-\d\d\s+time=)')
_STANDARD = re.compile(r'^\s*device_name="[^"]*"\s.*\blog_component=')
#: One record starts here; a message with two holds two records, which
#: is what a delimiter this receiver does not know looks like.
_RECORD_START = re.compile(
    r'(?<!\w)(?:device="(?:SFW"|[^"]*"\s+date=\d{4}-)|device_name="[^"]*"\s+timestamp=)'
)

#: key=value with the value quoted (a backslash escapes) or bare.
_PAIR = re.compile(r'(?<![A-Za-z0-9_])([A-Za-z0-9_]+)=("(?:[^"\\]|\\.)*"|[^\s"]*)')
_TIMESTAMP = re.compile(r'\btimestamp="?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:?\d\d)"?')
_OCCURRENCE = re.compile(r'\blog_occurrence="?(\d{1,9})"?')
#: Control characters other than tab; LF and NUL inside a message mean
#: that framing let a delimiter through.
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")


def sfos_format(text: str) -> str | None:
    """ "standard", "legacy", or None for a line that is not from SFOS."""
    if _STANDARD.search(text):
        return "standard"
    if _LEGACY.search(text):
        return "legacy"
    return None


@dataclass
class Shape:
    """How one SFOS line is built."""

    fields: int
    duplicate_keys: list[str]
    escaped_quotes: bool
    #: Keys whose bare value runs on past a space ("Unknown (0x0000)").
    bare_with_spaces: list[str]
    log_kind: tuple[str, str]
    occurrence: int | None
    timestamp: datetime | None
    records: int


def shape(text: str) -> Shape:
    """Read the shape of one SFOS line; never raises."""
    keys: list[str] = []
    values: dict[str, str] = {}
    bare_with_spaces: list[str] = []
    escaped = False
    position = 0
    previous: str | None = None
    for match in _PAIR.finditer(text):
        gap = text[position : match.start()]
        if previous is not None and gap.strip():
            bare_with_spaces.append(previous)
        key, value = match.group(1), match.group(2)
        keys.append(key)
        if value.startswith('"'):
            escaped = escaped or "\\" in value
            value = value[1:-1]
            previous = None
        else:
            previous = key
        values.setdefault(key, value)
        position = match.end()
    if previous is not None and text[position:].strip():
        bare_with_spaces.append(previous)
    counted = Counter(keys)
    stamp = _TIMESTAMP.search(text)
    occurrence = _OCCURRENCE.search(text)
    return Shape(
        fields=len(keys),
        duplicate_keys=sorted(key for key, n in counted.items() if n > 1),
        escaped_quotes=escaped,
        bare_with_spaces=bare_with_spaces,
        log_kind=(values.get("log_type", ""), values.get("log_component", "")),
        occurrence=int(occurrence.group(1)) if occurrence else None,
        timestamp=_parse_time(stamp.group(1)) if stamp else None,
        records=len(_RECORD_START.findall(text)),
    )


def _parse_time(text: str) -> datetime | None:
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


def control_characters(text: str) -> list[str]:
    """The control characters in ``text``, as readable names (\\x00, \\n)."""
    return [repr(c)[1:-1] for c in _CONTROL.findall(text)]


@dataclass
class SfosStats:
    """What a capture showed about SFOS lines, for the report."""

    lines: int = 0
    formats: Counter[str] = field(default_factory=Counter)
    kinds: Counter[str] = field(default_factory=Counter)
    max_fields: int = 0
    max_bytes: int = 0
    duplicate_keys: Counter[str] = field(default_factory=Counter)
    escaped_quotes: int = 0
    bare_with_spaces: Counter[str] = field(default_factory=Counter)
    aggregated: int = 0
    max_occurrence: int = 0
    several_records: int = 0
    skews: list[float] = field(default_factory=list)

    def take(self, text: str, received_at: float) -> bool:
        """Count one line; whether it looked like a Sophos Firewall line."""
        line_format = sfos_format(text)
        if line_format is None:
            return False
        self.lines += 1
        self.formats[line_format] += 1
        found = shape(text)
        log_type, component = found.log_kind
        self.kinds[f"{log_type or '?'} / {component or '?'}"] += 1
        self.max_fields = max(self.max_fields, found.fields)
        self.max_bytes = max(self.max_bytes, len(text.encode()))
        self.duplicate_keys.update(found.duplicate_keys)
        self.escaped_quotes += found.escaped_quotes
        self.bare_with_spaces.update(found.bare_with_spaces)
        if found.occurrence is not None and found.occurrence > 1:
            self.aggregated += 1
            self.max_occurrence = max(self.max_occurrence, found.occurrence)
        if found.records > 1:
            self.several_records += 1
        if found.timestamp is not None and found.timestamp.tzinfo is not None:
            self.skews.append(received_at - found.timestamp.timestamp())
        return True
