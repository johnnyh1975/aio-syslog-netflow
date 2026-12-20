"""Split an SFOS line into its key=value pairs, in one pass.

What real lines look like (a capture of SFOS 22, "Standard syslog
protocol", December 2026, and Sophos' documentation):

- After PRI the line starts with ``device_name="…"`` (standard format)
  or ``device="…" date=… time=…`` (legacy format); there is no RFC 3164 or 5424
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
- Text the firewall logs (a user name, a URL) can carry ``" key="value``
  pairs of its own. Such a pair can also swallow the real one that
  follows: ``user_name="x" zz=" src_ip="192.0.2.50" …`` reads as one value
  of ``zz`` that holds the real ``src_ip``. A key named inside a value
  (after a space or a quote, before ``=``) therefore counts as repeated,
  whether or not it is in the line as a pair as well.

A line that starts with pairs but breaks a rule further on is not thrown
away, as syslog-ng's key=value scanner never fails: a line cut short (an
unterminated quote, the rest of the line is its value), a key over
MAX_KEY (left out), a value over MAX_VALUE (cut) or pairs beyond
MAX_FIELDS (left out, but their keys count as repeated) give the pairs
that could be read, marked ``partial``.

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
#: The longest syslog message the library accepts (ListenerSpec.max_message).
MAX_VALUE: Final = 65536

_KEY = re.compile(r"[A-Za-z0-9_]+=")
_SPACE = " "
#: The common line, in C: pairs with plain quoted values (no quote
#: inside) or bare values, one or more spaces apart. A bare value runs,
#: as in _bare, to the next space that a ``key=`` follows, so legacy
#: lines with ``ether_type=IPv4 (0x0800)`` stay plain: on the long way
#: they took about five times as long (70 against 15 µs for a real
#: firewall line, December 2026). Possessive quantifiers, so a line that
#: is not of this shape fails in linear time and goes the long way.
#: The key limit is part of the pattern; a line longer than MAX_VALUE
#: goes the long way, so no plain value can exceed it.
_PLAIN_BARE = r'[^\s"]*+(?: ++(?![A-Za-z0-9_]+=)[^\s"]++)*+'
_PLAIN_VALUE = rf'(?:"[^"]*+"|{_PLAIN_BARE})'
_PLAIN_PAIR = rf"[A-Za-z0-9_]{{1,{MAX_KEY}}}+={_PLAIN_VALUE}"
_PLAIN_LINE = re.compile(rf"{_PLAIN_PAIR}(?: ++{_PLAIN_PAIR})*+")
_PLAIN_PAIRS = re.compile(rf'([A-Za-z0-9_]++)=(?:"([^"]*+)"|({_PLAIN_BARE}))')
#: A key named inside a value: a pair the value holds or swallowed.
_INNER_KEY = re.compile(rf'[ "]([A-Za-z0-9_]{{1,{MAX_KEY}}})=')


@dataclass(frozen=True, slots=True)
class Tokens:
    """The pairs of one line, in their order, the first of a repeated key."""

    fields: MappingProxyType[str, str]
    #: Pairs whose key had already been seen with another value, left out.
    #: The same pair again is left out without being counted.
    duplicates: int
    #: The line broke a rule after its first pair: these are the pairs
    #: that could be read (see the module's text).
    partial: bool = False
    #: The keys that came more than once, or were named inside a value.
    #: Sophos escapes no quote, so text the firewall logs (a user name, a
    #: URL) can carry ``" key="value`` pairs of its own, and the first
    #: value of a key wins: a field named here may hold such text instead
    #: of what the firewall meant, or may be missing because a value
    #: swallowed it.
    repeated: frozenset[str] = frozenset()


def tokenize(text: str) -> Tokens:
    """The key=value pairs of ``text``.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for a line that does
    not start with a pair; a line that breaks a rule later on gives the
    pairs read, marked ``partial``.
    """
    fields: dict[str, str] = {}
    duplicates = 0
    repeated: set[str] = set()
    partial = False
    end = len(text)
    while end and text[end - 1] in " \t\r\n\0":
        end -= 1
    at = 0
    while at < end and text[at] == _SPACE:
        at += 1
    if at == end:
        raise ParseError("no key=value pairs")
    if end - at <= MAX_VALUE and _PLAIN_LINE.fullmatch(text, at, end):
        plain = _plain(text, at, end)
        if plain is not None:
            return plain
    while at < end:
        key_match = _KEY.match(text, at, end)
        if key_match is None:
            # After a value comes the end or the next key=, so only the
            # line's start can be no pair.
            raise ParseError(f"expected key=value at offset {at}")
        key = text[at : key_match.end() - 1]
        at = key_match.end()
        if at < end and text[at] == '"':
            value, at, cut_short = _quoted(text, at, end)
            partial |= cut_short
        else:
            value, at = _bare(text, at, end)
        if len(value) > MAX_VALUE:
            value = value[:MAX_VALUE]
            partial = True
        if len(key) > MAX_KEY:
            if not fields:
                # The line does not start with a usable pair: no SFOS line,
                # and a later key must not make it look like one.
                raise ParseError(f"the first key is longer than {MAX_KEY} characters")
            partial = True  # left out: no consumer expects such a key
        elif key in fields:
            if fields[key] != value:
                # The same pair again changes nothing whichever comes
                # first: only a different value can be injected text.
                duplicates += 1
                repeated.add(key)
        elif len(fields) == MAX_FIELDS:
            # Left out, but still a key the line carries: a pair injected
            # ahead of it may have taken its place, so it counts as
            # repeated.
            partial = True
            repeated.add(key)
        else:
            fields[key] = value
            value = ""
        if "=" in value:
            # A value left out can still have swallowed the real pairs it
            # names (``user_name=" src_ip="..."``): they count as repeated.
            repeated.update(_INNER_KEY.findall(value))
        while at < end and text[at] == _SPACE:
            at += 1
    return Tokens(
        MappingProxyType(fields), duplicates, partial, _inner_keys(fields, frozenset(repeated))
    )


def _plain(text: str, start: int, end: int) -> Tokens | None:
    """A line of the common shape, or None if it needs the long way: a
    repeated key, or more fields than allowed (the long way says so)."""
    pairs = _PLAIN_PAIRS.findall(text, start, end)
    if len(pairs) > MAX_FIELDS:
        return None
    fields = {key: quoted or bare for key, quoted, bare in pairs}
    if len(fields) != len(pairs):
        return None
    return Tokens(MappingProxyType(fields), 0, repeated=_inner_keys(fields, frozenset()))


def _inner_keys(fields: dict[str, str], repeated: frozenset[str]) -> frozenset[str]:
    """``repeated`` and the keys named inside values (see the module's
    text). Only a value with an ``=`` is searched, so a common line costs
    one test per value."""
    inner = [
        found for value in fields.values() if "=" in value for found in _INNER_KEY.findall(value)
    ]
    return repeated.union(inner) if inner else repeated


def _quoted(text: str, start: int, end: int) -> tuple[str, int, bool]:
    """The value of a quote at ``start``: up to the quote that ends the
    line or is followed by spaces and the next ``key=``. A quote inside a
    value (``message="User "admin" failed"``) and backslashes stay as
    they are: Sophos documents no escaping. Without such a quote the line
    was cut short: the rest of it is the value, and the flag says so."""
    search = start + 1
    while True:
        close = text.find('"', search, end)
        if close < 0:
            return text[start + 1 : end], end, True
        after = close + 1
        if after == end:
            break
        if text[after] == _SPACE:
            while after < end and text[after] == _SPACE:
                after += 1
            if after == end or _KEY.match(text, after, end):
                break
        search = close + 1
    return text[start + 1 : close], close + 1, False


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
