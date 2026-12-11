"""Split an SFOS line into its key=value pairs, in one pass.

What real lines look like (a capture of SFOS 22, "Standard syslog
protocol", December 2026, and Sophos' documentation):

- After PRI the line starts with ``device_name="…"`` (standard format)
  or ``device="SFW"`` (legacy format); there is no RFC 3164 or 5424
  header.
- Pairs are separated by one space, sometimes two
  (``packets_sent=12  packets_received=13``).
- Most values are quoted. Numbers often are not (``log_version=1``),
  System Health values never are (``system=5.30%``), and older firmware
  sent bare values with spaces (``ether_type=Unknown (0x0000)``). A bare
  value therefore runs to the next `` key=``, not to the next space.
- Sophos documents no escaping, and a value can hold a quote
  (``message="User "admin" failed"``) or end in a backslash (a Windows
  path). A quoted value therefore ends at the quote that ends the line or
  is followed by spaces and the next ``key=``; backslashes are text.
- Pairs are separated by spaces only. A tab is part of a value.
- Keys may repeat (Sophos NC-118327); the first value wins and the line
  says how many repeated.

The scan is linear in the length of the line: every character is looked
at a bounded number of times, whatever a sender puts in it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from ..errors import ParseError

#: Firewall lines carry about 60 to 80 fields; room for new ones.
MAX_FIELDS: Final = 256
MAX_KEY: Final = 64
#: The longest syslog message the library accepts.
MAX_VALUE: Final = 8192

_KEY = re.compile(r"[A-Za-z0-9_]+=")
_SPACE = " "
#: The common line, in C: pairs with plain quoted values (no quote
#: inside) or bare values without spaces, one or more spaces
#: apart. Possessive quantifiers, so a line that is not of this shape
#: fails in linear time and goes the long way.
#: The limits are part of the pattern: a longer key or value is not plain.
_PLAIN_VALUE = rf'(?:"[^"]{{0,{MAX_VALUE}}}+"|[^\s"]{{0,{MAX_VALUE}}}+)'
_PLAIN_PAIR = rf"[A-Za-z0-9_]{{1,{MAX_KEY}}}+={_PLAIN_VALUE}"
_PLAIN_LINE = re.compile(rf"{_PLAIN_PAIR}(?: ++{_PLAIN_PAIR})*+")
_PLAIN_PAIRS = re.compile(r'([A-Za-z0-9_]++)=(?:"([^"]*+)"|([^\s"]*+))')


@dataclass(frozen=True, slots=True)
class Tokens:
    """The pairs of one line, in their order, the first of a repeated key."""

    fields: MappingProxyType[str, str]
    #: Pairs whose key had already been seen and were left out.
    duplicates: int


def tokenize(text: str) -> Tokens:
    """The key=value pairs of ``text``.

    Raises :class:`~aio_syslog_netflow.ParseError` for a line that is
    not a sequence of pairs, or that exceeds the limits above.
    """
    fields: dict[str, str] = {}
    duplicates = 0
    end = len(text)
    while end and text[end - 1] in " \t\r\n\0":
        end -= 1
    at = 0
    while at < end and text[at] == _SPACE:
        at += 1
    if at == end:
        raise ParseError("no key=value pairs")
    if _PLAIN_LINE.fullmatch(text, at, end):
        plain = _plain(text, at, end)
        if plain is not None:
            return plain
    while at < end:
        key_match = _KEY.match(text, at, end)
        if key_match is None:
            raise ParseError(f"expected key=value at offset {at}")
        key = text[at : key_match.end() - 1]
        if len(key) > MAX_KEY:
            raise ParseError(f"key longer than {MAX_KEY} characters at offset {at}")
        at = key_match.end()
        if at < end and text[at] == '"':
            value, at = _quoted(text, at, end)
        else:
            value, at = _bare(text, at, end)
        if len(value) > MAX_VALUE:
            raise ParseError(f"value of {key} longer than {MAX_VALUE} characters")
        if key in fields:
            duplicates += 1
        else:
            if len(fields) == MAX_FIELDS:
                raise ParseError(f"more than {MAX_FIELDS} fields")
            fields[key] = value
        while at < end and text[at] == _SPACE:
            at += 1
    return Tokens(MappingProxyType(fields), duplicates)


def _plain(text: str, start: int, end: int) -> Tokens | None:
    """A line of the common shape, or None if it needs the long way: a
    repeated key, or more fields than allowed (the long way says so)."""
    pairs = _PLAIN_PAIRS.findall(text, start, end)
    if len(pairs) > MAX_FIELDS:
        return None
    fields = {key: quoted or bare for key, quoted, bare in pairs}
    if len(fields) != len(pairs):
        return None
    return Tokens(MappingProxyType(fields), 0)


def _quoted(text: str, start: int, end: int) -> tuple[str, int]:
    """The value of a quote at ``start``: up to the quote that ends the
    line or is followed by spaces and the next ``key=``. A quote inside a
    value (``message="User "admin" failed"``) and backslashes stay as
    they are: Sophos documents no escaping."""
    search = start + 1
    while True:
        close = text.find('"', search, end)
        if close < 0:
            raise ParseError(f"unterminated quote at offset {start}")
        after = close + 1
        if after == end:
            break
        if text[after] == _SPACE:
            while after < end and text[after] == _SPACE:
                after += 1
            if after == end or _KEY.match(text, after, end):
                break
        search = close + 1
    return text[start + 1 : close], close + 1


def _bare(text: str, start: int, end: int) -> tuple[str, int]:
    """An unquoted value: up to the next space that a ``key=`` follows."""
    search = start
    while True:
        space = text.find(_SPACE, search, end)
        if space < 0:
            return text[start:end], end
        after = space + 1
        while after < end and text[after] == _SPACE:
            after += 1
        if after == end or _KEY.match(text, after, end):
            return text[start:space], space
        search = after
