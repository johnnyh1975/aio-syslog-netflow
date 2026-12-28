"""One received syslog message, and how bytes become one."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, fields
from datetime import UTC, datetime, tzinfo
from enum import StrEnum
from types import MappingProxyType
from typing import Final

from .._frozen import reduce_frozen
from .._names import Facility, Severity
from .._tls import TlsPeer
from .._transport import Transport
from ..errors import ParseError
from .pri import has_leading_zero, split_pri
from .rfc3164 import parse_rfc3164
from .rfc5424 import StructuredData, parse_rfc5424

_EMPTY: Final[Mapping[str, str]] = MappingProxyType({})
_EMPTY_SD: Final[StructuredData] = MappingProxyType({})
_BOM = "﻿"
_BOM_BYTES = _BOM.encode()

#: Longest ``raw`` kept when a consumer asks for it.
RAW_LIMIT = 1024


class Format(StrEnum):
    """Which syslog header a message carried."""

    RFC5424 = "rfc5424"
    RFC3164 = "rfc3164"
    NONE = "none"


class Problem(StrEnum):
    """Something wrong with a message that did not stop it from being delivered."""

    NO_PRI = "no_pri"
    #: A PRI such as ``<013>``, read as 13 although RFC 5424 forbids the zero.
    PRI_LEADING_ZERO = "pri_leading_zero"
    RFC5424_INVALID = "rfc5424_invalid"
    #: An RFC 5424 SD-ID or PARAM-NAME over 32 characters, read up to 255
    #: as syslog-ng does.
    RFC5424_LONG_NAME = "rfc5424_long_name"
    NOT_UTF8 = "not_utf8"


@dataclass(frozen=True, slots=True)
class SyslogMessage:
    """A syslog message as received.

    ``received_at`` is when it arrived and is the time to rely on;
    ``timestamp`` is what the sender claims. ``None`` means the sender did
    not send the value, never zero or empty.
    """

    received_at: float
    source: str
    transport: Transport
    facility: Facility | None
    severity: Severity | None
    format: Format
    timestamp: datetime | None
    hostname: str | None
    app_name: str | None
    procid: str | None
    msgid: str | None
    structured_data: StructuredData
    msg: str
    fields: Mapping[str, str] = _EMPTY
    parser: str | None = None
    raw: str | None = None
    #: The parser read only part of the line (cut short, cut to the
    #: listener's ``max_message``, or over a limit): ``fields`` holds
    #: what it could read.
    fields_partial: bool = False
    #: The sender's verified certificate, on a TLS port with ``client_ca``.
    tls_peer: TlsPeer | None = None
    #: Fields whose key came more than once in the line; ``fields`` holds
    #: the first value. A device that escapes nothing (Sophos) lets text it
    #: logs, such as a user name from a failed login, carry pairs of its
    #: own, so do not act on these fields alone. Empty for most lines.
    fields_repeated: frozenset[str] = frozenset()
    #: The line came over TCP or TLS and may be, wholly or at its end,
    #: text from inside another line: it does not start with the serial
    #: number that the lines of this Sophos firewall start with, or the
    #: next one does not. A line feed in a user name splits a line that
    #: way, so anyone who can try to log in may have written it. False
    #: says only that no such sign was seen.
    maybe_spliced: bool = False

    # Comparable, but not hashable: the mappings inside are not.
    __hash__ = None  # type: ignore[assignment]
    # Picklable and deep-copyable despite the read-only mappings.
    __reduce__ = reduce_frozen


# Messages are built past the frozen dataclass's generated __init__, which
# sets each of the twenty fields through object.__setattr__ (about as
# costly as reading an RFC 3164 header). The slot descriptors are called
# directly instead, as FlowRecord's make_record does. The unpacking fails
# at import if a field is added or removed.
_FIELDS: Final = tuple(f.name for f in fields(SyslogMessage))
_SETTERS: Final = tuple(getattr(SyslogMessage, name).__set__ for name in _FIELDS)
(
    _set_received_at,
    _set_source,
    _set_transport,
    _set_facility,
    _set_severity,
    _set_format,
    _set_timestamp,
    _set_hostname,
    _set_app_name,
    _set_procid,
    _set_msgid,
    _set_structured_data,
    _set_msg,
    _set_fields,
    _set_parser,
    _set_raw,
    _set_fields_partial,
    _set_tls_peer,
    _set_fields_repeated,
    _set_maybe_spliced,
) = _SETTERS
_new = object.__new__


def make_message(  # noqa: PLR0913 -- one parameter per field
    received_at: float,
    source: str,
    transport: Transport,
    facility: Facility | None,
    severity: Severity | None,
    format: Format,  # noqa: A002 -- the field's name
    timestamp: datetime | None,
    hostname: str | None,
    app_name: str | None,
    procid: str | None,
    msgid: str | None,
    structured_data: StructuredData,
    msg: str,
    fields: Mapping[str, str],
    parser: str | None,
    raw: str | None,
    fields_partial: bool,  # noqa: FBT001 -- positional, as the fields
    tls_peer: TlsPeer | None,
    fields_repeated: frozenset[str] = frozenset(),
    maybe_spliced: bool = False,  # noqa: FBT001, FBT002
) -> SyslogMessage:
    """The same as ``SyslogMessage(...)`` with every field given in order."""
    message: SyslogMessage = _new(SyslogMessage)
    _set_received_at(message, received_at)
    _set_source(message, source)
    _set_transport(message, transport)
    _set_facility(message, facility)
    _set_severity(message, severity)
    _set_format(message, format)
    _set_timestamp(message, timestamp)
    _set_hostname(message, hostname)
    _set_app_name(message, app_name)
    _set_procid(message, procid)
    _set_msgid(message, msgid)
    _set_structured_data(message, structured_data)
    _set_msg(message, msg)
    _set_fields(message, fields)
    _set_parser(message, parser)
    _set_raw(message, raw)
    _set_fields_partial(message, fields_partial)
    _set_tls_peer(message, tls_peer)
    _set_fields_repeated(message, fields_repeated)
    _set_maybe_spliced(message, maybe_spliced)
    return message


def with_fields(  # noqa: PLR0913
    message: SyslogMessage,
    fields: Mapping[str, str],
    parser: str,
    timestamp: datetime | None,
    hostname: str | None,
    fields_partial: bool,  # noqa: FBT001
    fields_repeated: frozenset[str] = frozenset(),
) -> SyslogMessage:
    """``dataclasses.replace(message, ...)`` for what a device parser read,
    without replace()'s field walk and keyword __init__."""
    return make_message(
        message.received_at,
        message.source,
        message.transport,
        message.facility,
        message.severity,
        message.format,
        timestamp,
        hostname,
        message.app_name,
        message.procid,
        message.msgid,
        message.structured_data,
        message.msg,
        fields,
        parser,
        message.raw,
        fields_partial,
        message.tls_peer,
        fields_repeated,
        message.maybe_spliced,
    )


def decode_syslog(
    data: bytes,
    *,
    source: str,
    transport: Transport,
    received_at: float,
    zone: tzinfo,
    keep_raw: bool = False,
    legacy_encoding: str | None = None,
    strip_control: bool = False,
    tls_peer: TlsPeer | None = None,
    maybe_spliced: bool = False,
) -> tuple[SyslogMessage, list[Problem]]:
    """Decode one message. Never raises for bad input: problems are returned instead.

    ``data`` is one message as framing produced it. ``zone`` is the time
    zone RFC 3164 timestamps are read in. ``received_at`` is the arrival
    time as a POSIX timestamp from the receiver's own clock, never from
    the sender; it must be finite and within the years 1 to 9999.

    Text is UTF-8. A message that is not valid UTF-8 is decoded in
    ``legacy_encoding`` (an ASCII-compatible codec such as ``cp1252``),
    or with U+FFFD for each invalid byte if there is none or the message
    carries the UTF-8 byte order mark, which RFC 5424 reserves for UTF-8.
    Text that holds UTF-8 characters and is only cut inside its last one
    stays UTF-8, with U+FFFD for the incomplete character.

    With ``strip_control`` the text is cleaned before it is parsed: see
    :func:`clean_control`.
    """
    problems: list[Problem] = []
    pri = split_pri(data)
    if pri is None:
        problems.append(Problem.NO_PRI)
        facility = severity = None
        body = data
    else:
        facility, severity, offset = pri
        body = data[offset:]
        if has_leading_zero(data):
            problems.append(Problem.PRI_LEADING_ZERO)
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        problems.append(Problem.NOT_UTF8)
        if (
            error.end == len(body)
            and error.reason == "unexpected end of data"
            and not body[: error.start].isascii()
        ):
            # Valid UTF-8 cut inside its last character, as a sender's
            # size limit or our own does: the text is UTF-8 all the same,
            # and reading it as a legacy codec would garble every
            # non-ASCII character before the cut. Only text that already
            # holds a multi-byte character counts as UTF-8: a lone high
            # byte after ASCII is as likely one legacy character.
            text = body[: error.start].decode("utf-8") + "\ufffd"
        elif legacy_encoding is None or _BOM_BYTES in body:
            text = body.decode("utf-8", errors="replace")
        else:
            text = body.decode(legacy_encoding, errors="replace")
    if strip_control:
        text = clean_control(text)
    raw = text[:RAW_LIMIT] if keep_raw else None

    if text.startswith("1 "):
        try:
            modern = parse_rfc5424(text)
        except ParseError:
            # Without a PRI, "1 " is as likely the start of plain text.
            if pri is not None:
                problems.append(Problem.RFC5424_INVALID)
            modern = None
        if modern is not None and (pri is not None or modern.timestamp is not None):
            if modern.long_names:
                problems.append(Problem.RFC5424_LONG_NAME)
            # Without a PRI (some relays strip it), a valid header with a
            # timestamp is read as RFC 5424 all the same: facility and
            # severity None, counted in no_pri. All-nil text such as
            # "1 - - - - - - hi" stays plain text.
            return make_message(
                received_at,
                source,
                transport,
                facility,
                severity,
                Format.RFC5424,
                modern.timestamp,
                modern.hostname,
                modern.app_name,
                modern.procid,
                modern.msgid,
                modern.structured_data,
                modern.msg,
                _EMPTY,
                None,
                raw,
                False,  # noqa: FBT003
                tls_peer,
                maybe_spliced=maybe_spliced,
            ), problems

    text = text.removeprefix(_BOM)
    legacy = parse_rfc3164(text, received=datetime.fromtimestamp(received_at, UTC), zone=zone)
    if legacy is None:
        return make_message(
            received_at, source, transport, facility, severity, Format.NONE,
            None, None, None, None, None, _EMPTY_SD, text, _EMPTY, None, raw, False, tls_peer,
        maybe_spliced=maybe_spliced,
        ), problems  # fmt: skip
    return make_message(
        received_at, source, transport, facility, severity, Format.RFC3164,
        legacy.timestamp, legacy.hostname, legacy.app_name, legacy.procid, None,
        _EMPTY_SD, legacy.msg, _EMPTY, None, raw, False, tls_peer,
        maybe_spliced=maybe_spliced,
    ), problems  # fmt: skip


#: Terminal escape sequences: CSI (``ESC [`` parameters, then a final
#: byte, as for colours), OSC and the other string commands (``ESC ]``,
#: ``P``, ``^``, ``_``, ``X`` up to BEL or ``ESC \\``; a window title, a
#: hyperlink), and two-character escapes. Only a whole sequence goes: a
#: string command without its end, or a CSI without its final byte, is
#: text from someone else rather than a sequence, so only its ESC is
#: replaced (with the other control characters) and the text after it
#: stays. No sequence takes a double quote or a space: removing one
#: would change where the key="value" pairs of the line start and end
#: (a space ends a bare value). Each part is bounded or a plain
#: character class, so the pattern is linear.
_ESCAPE = re.compile(
    # Intermediate bytes 0x21-0x2F but the double quote, written out.
    r"\x1b\[[0-?]{0,64}[!#$%&'()*+,\-./]{0,16}[@-~]"
    r'|\x1b[\]P^_X][^\x07\x1b" ]{0,1024}(?:\x07|\x1b\\)'
    r"|\x1b(?![\[\]P^_X])[!#-~]?"
    r"|\x9b[0-?]{0,64}[!#$%&'()*+,\-./]{0,16}[@-~]"
)
#: Control characters left after escapes are gone: C0 but tab, DEL, C1;
#: and the Unicode characters that change how text around them reads
#: without being seen: the bidirectional controls (which can turn
#: "logged in" around), zero-width space, the line and paragraph
#: separators (a second line in a log view) and a byte order mark inside
#: the text. Zero-width joiners stay: emoji need them.
_CONTROL = re.compile(
    r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]"
)


def clean_control(text: str) -> str:
    """``text`` without terminal escape sequences, and with every other
    control character but tab, and every invisible character that changes
    how text reads (bidirectional controls, zero-width space, line and
    paragraph separators, byte order mark), replaced by U+FFFD."""
    if _CONTROL.search(text) is None:
        return text
    return _CONTROL.sub("\ufffd", _ESCAPE.sub("", text))
