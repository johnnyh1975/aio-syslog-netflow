"""RFC 5424 header and structured data, parsed strictly and in linear time.

Input is the text after ``<PRI>``. Anything that breaks the grammar raises
:class:`ParseError`; the caller then keeps the message as unparsed text,
so nothing is lost to strictness.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType

from ..errors import ParseError

NILVALUE = "-"
_BOM = "﻿"

#: SD-ID to PARAM-NAME to its values, in the order sent. A PARAM-NAME may
#: appear more than once in an element (RFC 5424 section 6.3.3), so every
#: value is kept; most have exactly one.
type StructuredData = Mapping[str, Mapping[str, tuple[str, ...]]]

# Field lengths from the ABNF in RFC 5424 section 6.
MAX_HOSTNAME = 255
MAX_APP_NAME = 48
MAX_PROCID = 128
MAX_MSGID = 32
MAX_SD_NAME = 32
#: Not in the RFC: bounds on what one message may make us build.
MAX_SD_ELEMENTS = 32
MAX_SD_PARAMS = 128

# Bounded quantifiers only, so the match is linear.
_TIMESTAMP = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)


def _printable(token: str) -> bool:
    """PRINTUSASCII: %d33-126."""
    return token.isascii() and token.isprintable() and " " not in token


def _sd_name_ok(name: str) -> bool:
    return 0 < len(name) <= MAX_SD_NAME and _printable(name) and not any(c in name for c in '=]"')


@dataclass(frozen=True, slots=True)
class Envelope5424:
    timestamp: datetime | None
    hostname: str | None
    app_name: str | None
    procid: str | None
    msgid: str | None
    structured_data: StructuredData
    msg: str


class _Scanner:
    __slots__ = ("pos", "text")

    def __init__(self, text: str) -> None:
        self.text = text
        self.pos = 0

    def peek(self) -> str:
        return self.text[self.pos] if self.pos < len(self.text) else ""

    def expect(self, char: str) -> None:
        if self.peek() != char:
            raise ParseError(f"expected {char!r} at offset {self.pos}")
        self.pos += 1

    def token(self, what: str, limit: int) -> str | None:
        """A header field up to the next space; the space is consumed."""
        end = self.text.find(" ", self.pos, self.pos + limit + 1)
        if end == -1:
            raise ParseError(f"{what} is missing or longer than {limit}")
        value = self.text[self.pos : end]
        self.pos = end + 1
        if not value or not _printable(value):
            raise ParseError(f"{what} is empty or not printable ASCII")
        return None if value == NILVALUE else value

    def until(self, stops: str, limit: int) -> str:
        start = self.pos
        while self.pos < len(self.text) and self.text[self.pos] not in stops:
            self.pos += 1
            if self.pos - start > limit:
                raise ParseError("structured data name too long")
        return self.text[start : self.pos]


def _timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    if _TIMESTAMP.fullmatch(value) is None:
        raise ParseError("timestamp is not RFC 3339")
    try:
        parsed = datetime.fromisoformat(value)
        # 0001-01-01T00:00:00+23:59 parses but cannot be converted to UTC;
        # a consumer doing so must not be the one to fail.
        parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ParseError("timestamp is not a valid date and time") from None
    return parsed


def _param_value(scanner: _Scanner) -> str:
    scanner.expect('"')
    text = scanner.text
    parts: list[str] = []
    start = scanner.pos
    while True:
        if scanner.pos >= len(text):
            raise ParseError("unterminated parameter value")
        char = text[scanner.pos]
        if char == '"':
            parts.append(text[start : scanner.pos])
            scanner.pos += 1
            return "".join(parts)
        if char == "\\" and scanner.pos + 1 < len(text) and text[scanner.pos + 1] in '"\\]':
            parts.append(text[start : scanner.pos])
            start = scanner.pos + 1
            scanner.pos += 2
        else:
            scanner.pos += 1


def _structured_data(scanner: _Scanner) -> dict[str, dict[str, list[str]]]:
    if scanner.peek() == NILVALUE:
        scanner.pos += 1
        return {}
    elements: dict[str, dict[str, list[str]]] = {}
    params = 0
    while scanner.peek() == "[":
        scanner.pos += 1
        if len(elements) >= MAX_SD_ELEMENTS:
            raise ParseError(f"more than {MAX_SD_ELEMENTS} structured data elements")
        sd_id = scanner.until(" ]", MAX_SD_NAME)
        if not _sd_name_ok(sd_id):
            raise ParseError("invalid SD-ID")
        if sd_id in elements:
            raise ParseError(f"SD-ID {sd_id!r} appears twice")
        element: dict[str, list[str]] = {}
        while scanner.peek() == " ":
            scanner.pos += 1
            name = scanner.until("=", MAX_SD_NAME)
            if not _sd_name_ok(name):
                raise ParseError("invalid PARAM-NAME")
            scanner.expect("=")
            params += 1
            if params > MAX_SD_PARAMS:
                raise ParseError(f"more than {MAX_SD_PARAMS} structured data parameters")
            # RFC 5424 6.3.3: a PARAM-NAME may repeat within an element.
            element.setdefault(name, []).append(_param_value(scanner))
        scanner.expect("]")
        elements[sd_id] = element
    if not elements:
        raise ParseError("structured data is neither '-' nor '['")
    return elements


def parse_rfc5424(text: str) -> Envelope5424:
    """Parse ``VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]``."""
    if not text.startswith("1 "):
        raise ParseError("not RFC 5424: version 1 expected")
    scanner = _Scanner(text)
    scanner.pos = 2
    timestamp = _timestamp(scanner.token("TIMESTAMP", 32))
    hostname = scanner.token("HOSTNAME", MAX_HOSTNAME)
    app_name = scanner.token("APP-NAME", MAX_APP_NAME)
    procid = scanner.token("PROCID", MAX_PROCID)
    msgid = scanner.token("MSGID", MAX_MSGID)
    structured = _structured_data(scanner)
    if scanner.pos == len(text):
        msg = ""
    else:
        scanner.expect(" ")
        msg = text[scanner.pos :].removeprefix(_BOM)
    return Envelope5424(
        timestamp=timestamp,
        hostname=hostname,
        app_name=app_name,
        procid=procid,
        msgid=msgid,
        structured_data=MappingProxyType(
            {
                sd_id: MappingProxyType({name: tuple(values) for name, values in params.items()})
                for sd_id, params in structured.items()
            }
        ),
        msg=msg,
    )
