"""RFC 5424 header and structured data, parsed strictly and in linear time.

Input is the text after ``<PRI>``. Anything that breaks the grammar raises
:class:`ParseError`; the caller then keeps the message as unparsed text,
so nothing is lost to strictness.
"""

from __future__ import annotations

import re
from collections.abc import Container, Mapping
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
#: Longer SD-IDs and PARAM-NAMEs are read all the same, as syslog-ng does
#: (it relaxed the limit to 255 for compatibility): Remote Logger, the
#: usual way to send Home Assistant's own log, writes OpenTelemetry names
#: such as ``event.data.new_state.attributes.friendly_name``. The message
#: says so in :attr:`Envelope5424.long_names`.
MAX_SD_NAME_READ = 255
#: Not in the RFC: bounds on what one message may make us build.
MAX_SD_ELEMENTS = 32
MAX_SD_PARAMS = 128

# Bounded quantifiers only, so the match is linear.
#: RFC 3339 as RFC 5424 allows it, except that the fraction may have up to
#: nine digits (Go and Java senders write nanoseconds); digits beyond the
#: sixth are dropped.
_TIMESTAMP = re.compile(
    r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})",
    re.ASCII,
)


# SD-NAME (RFC 5424 section 6.3): 1 to 32 of PRINTUSASCII except
# '=', SP, ']' and '"', read up to MAX_SD_NAME_READ. A longer name fails
# at the character after that.
_SD_NAME = rf"[!#-<>-\\^-~]{{1,{MAX_SD_NAME_READ}}}"
_SD_NAME_RUN = re.compile(_SD_NAME)
_SD_ID = re.compile(r"\[(" + _SD_NAME + r")(?=[ \]])")
_PARAM_START = re.compile(" (" + _SD_NAME + ')="')


def _printable(token: str) -> bool:
    """PRINTUSASCII: %d33-126."""
    return token.isascii() and token.isprintable() and " " not in token


# Not frozen: built once per message and never handed out, and a frozen
# dataclass's __init__ costs a Python call per field.
@dataclass(slots=True)
class Envelope5424:
    timestamp: datetime | None
    hostname: str | None
    app_name: str | None
    procid: str | None
    msgid: str | None
    structured_data: StructuredData
    msg: str
    #: An SD-ID or PARAM-NAME is longer than the RFC's 32 characters.
    long_names: bool = False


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


def _timestamp(value: str | None) -> datetime | None:
    if value is None:
        return None
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        raise ParseError("timestamp is not RFC 3339")
    whole, fraction, offset = match.groups()
    if fraction is not None:
        whole += "." + fraction[:6]
    try:
        parsed = datetime.fromisoformat(whole + offset)
        # 0001-01-01T00:00:00+23:59 parses but cannot be converted to UTC;
        # a consumer doing so must not be the one to fail. Offsets are
        # under a day, so only the first and the last year can.
        if parsed.year in (1, 9999):
            parsed.astimezone(UTC)
    except (ValueError, OverflowError):
        raise ParseError("timestamp is not a valid date and time") from None
    return parsed


def _param_value(text: str, start: int) -> tuple[str, int]:
    """The value starting after its opening quote, and where it ends."""
    end = text.find('"', start)
    if end == -1:
        raise ParseError("unterminated parameter value")
    value = text[start:end]
    if "\\" not in value:
        # Most values have no backslash, and then the first quote ends them.
        return value, end + 1
    return _escaped_value(text, start, end)


def _escaped_value(text: str, start: int, quote: int) -> tuple[str, int]:
    """A value with backslashes: ``\\"``, ``\\\\`` and ``\\]`` lose theirs, others stay.

    ``quote`` is the next ``"``. It is searched again only once passed,
    and each search starts after the last, so this stays linear.
    """
    parts: list[str] = []
    pos = start
    while True:
        if quote < pos:
            quote = text.find('"', pos)
            if quote == -1:
                raise ParseError("unterminated parameter value")
        backslash = text.find("\\", pos, quote)
        if backslash == -1:
            parts.append(text[start:quote])
            return "".join(parts), quote + 1
        if text[backslash + 1] in '"\\]':
            parts.append(text[start:backslash])
            start = backslash + 1
            pos = backslash + 2
        else:
            pos = backslash + 1


def _structured_data(scanner: _Scanner) -> dict[str, dict[str, list[str]]]:
    """The elements; a name over the RFC's limit is checked when the message is built."""
    text = scanner.text
    pos = scanner.pos
    if text.startswith(NILVALUE, pos):
        scanner.pos = pos + 1
        return {}
    elements: dict[str, dict[str, list[str]]] = {}
    params = 0
    while text.startswith("[", pos):
        if len(elements) >= MAX_SD_ELEMENTS:
            raise ParseError(f"more than {MAX_SD_ELEMENTS} structured data elements")
        match = _SD_ID.match(text, pos)
        if match is None:
            raise _sd_id_error(text, pos + 1, elements)
        sd_id = match.group(1)
        if sd_id in elements:
            raise ParseError(f"SD-ID {sd_id!r} appears twice")
        pos = match.end()
        element: dict[str, list[str]] = {}
        while (match := _PARAM_START.match(text, pos)) is not None:
            params += 1
            if params > MAX_SD_PARAMS:
                raise ParseError(f"more than {MAX_SD_PARAMS} structured data parameters")
            value, pos = _param_value(text, match.end())
            # RFC 5424 6.3.3: a PARAM-NAME may repeat within an element.
            element.setdefault(match.group(1), []).append(value)
        if not text.startswith("]", pos):
            raise _element_error(text, pos, params)
        pos += 1
        elements[sd_id] = element
    if not elements:
        raise ParseError("structured data is neither '-' nor '['")
    scanner.pos = pos
    return elements


def _name_run(text: str, start: int, stops: str) -> str:
    """The name from ``start`` up to a stop, or ParseError if too long."""
    end = start
    while end < len(text) and text[end] not in stops:
        end += 1
        if end - start > MAX_SD_NAME_READ:
            raise ParseError("structured data name too long")
    return text[start:end]


def _sd_id_error(text: str, start: int, elements: Container[str]) -> ParseError:
    """Why no SD-ID matched at ``start``; only runs on failure."""
    name = _name_run(text, start, " ]")
    if _SD_NAME_RUN.fullmatch(name) is None:
        return ParseError("invalid SD-ID")
    if name in elements:  # the grammar finds the repeat before the end
        return ParseError(f"SD-ID {name!r} appears twice")
    return ParseError(f"expected ']' at offset {start + len(name)}")


def _element_error(text: str, pos: int, params: int) -> ParseError:
    """Why an element does not go on at ``pos``; only runs on failure.

    The fast path matched what is valid; this reads the rest as the
    grammar does, to name the first thing that is wrong.
    """
    if not text.startswith(" ", pos):
        return ParseError(f"expected ']' at offset {pos}")
    name = _name_run(text, pos + 1, "=")
    end = pos + 1 + len(name)
    if _SD_NAME_RUN.fullmatch(name) is None:
        return ParseError("invalid PARAM-NAME")
    if end == len(text):
        return ParseError(f"expected '=' at offset {end}")
    if params >= MAX_SD_PARAMS:  # the grammar counts a parameter at its '='
        return ParseError(f"more than {MAX_SD_PARAMS} structured data parameters")
    return ParseError(f"expected '\"' at offset {end + 1}")


def parse_rfc5424(text: str) -> Envelope5424:
    """Parse ``VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]``."""
    if not text.startswith("1 "):
        raise ParseError("not RFC 5424: version 1 expected")
    scanner = _Scanner(text)
    scanner.pos = 2
    timestamp = _timestamp(scanner.token("TIMESTAMP", 35))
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
    long_names = any(
        len(sd_id) > MAX_SD_NAME or max(map(len, params), default=0) > MAX_SD_NAME
        for sd_id, params in structured.items()
    )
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
        long_names=long_names,
    )
