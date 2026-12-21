"""No regular expression in the library or its tools backtracks for long.

Every compiled pattern found in the modules is run over 64 KiB inputs
(the largest message ``ListenerSpec(max_message=)`` takes)
built to make a backtracking engine stumble: long runs of the
characters patterns are made of (hex digits, colons, dots, quotes,
backslashes, equals signs, spaces), alone, alternating, and ending in a
character that makes the match fail at the last moment. A sender
controls such text; one slow pattern is a stalled event loop, or a tool
that never finishes. The bound is loose (a slow CI runner, coverage):
it catches the minutes a catastrophic pattern takes, not noise.
"""

from __future__ import annotations

import importlib
import pkgutil
import re
import time
from collections.abc import Iterator
from typing import Any

import pytest

import aio_syslog_netflow

#: The largest syslog message (MAX_MESSAGE_LIMIT); NetFlow strings are shorter.
SIZE = 65536
#: Seconds one pattern may take over one input.
BOUND = 0.25

#: Patterns the library only runs anchored (``match`` at a position it
#: chose, never a search over the whole text), run here the same way:
#: from every place the library may start them, at most once per
#: character in total. A search over 64 KiB of one run is quadratic for
#: them and says nothing about the library.
_ANCHORED = {
    "aio_syslog_netflow._sophos.tokenize._KEY",
    "aio_syslog_netflow._syslog.rfc3164._HOSTNAME",
    "aio_syslog_netflow._syslog.rfc3164._TAG",
}
#: Patterns the library only runs once a guard has matched the whole text.
_GUARDED = {
    "aio_syslog_netflow._sophos.tokenize._PLAIN_PAIRS": (
        "aio_syslog_netflow._sophos.tokenize._PLAIN_LINE"
    ),
}

_UNITS = (
    "a",
    "ab:",
    "1.",
    "a.",
    "1:",
    "ff:fe:",
    ":",
    "a=",
    'a="',
    "\\",
    '\\"',
    " ",
    "a ",
    "a@",
    "a@b.",
    "-",
    "%",
    "a=b ",
    "<1>",
    "[a",
)
_ENDINGS = ("", "!", "x_", "\x00", '"', "=")


def _inputs() -> Iterator[str]:
    for unit in _UNITS:
        body = unit * (SIZE // len(unit))
        for ending in _ENDINGS:
            yield body[: SIZE - len(ending)] + ending


def _modules() -> Iterator[object]:
    names = [aio_syslog_netflow.__name__]
    names += [
        info.name
        for info in pkgutil.walk_packages(aio_syslog_netflow.__path__, "aio_syslog_netflow.")
    ]
    try:
        import aio_syslog_netflow_tools  # noqa: PLC0415

        names += [
            info.name
            for info in pkgutil.walk_packages(
                aio_syslog_netflow_tools.__path__, "aio_syslog_netflow_tools."
            )
        ]
    except ImportError:  # the library tested without its tools
        pass
    for name in names:
        yield importlib.import_module(name)


def _patterns() -> list[tuple[str, re.Pattern[Any]]]:
    found: dict[tuple[str | bytes, int], tuple[str, re.Pattern[Any]]] = {}
    for module in _modules():
        for attribute, value in vars(module).items():
            if isinstance(value, re.Pattern):
                found[(value.pattern, value.flags)] = (
                    f"{module.__name__}.{attribute}",  # type: ignore[attr-defined]
                    value,
                )
    # The event rules a parser brings: their patterns run on every line.
    for parser_name in ("SOPHOS_SFOS", "PF_FILTERLOG", "UNIFI", "OPENWRT"):
        parser = getattr(aio_syslog_netflow.parsers, parser_name)
        for rule in parser.rules:
            for field_name, condition in rule.match.items():
                if isinstance(condition, re.Pattern):
                    found[(condition.pattern, condition.flags)] = (
                        f"parsers.{parser_name}.{rule.name}.{field_name}",
                        condition,
                    )
    return sorted(found.values(), key=lambda entry: entry[0])


def _run(name: str, pattern: re.Pattern[Any], text: str | bytes) -> None:
    if name in _ANCHORED:
        # At the text's start and after each space, as the library does:
        # every character is in one run from there at most.
        at = 0
        while True:
            pattern.match(text, at)
            following = text.find(" ", at) if isinstance(text, str) else text.find(b" ", at)
            if following < 0:
                break
            at = following + 1
        return
    guard = _GUARDED.get(name)
    if guard is not None and not GUARDS[guard].fullmatch(text):
        return
    for _ in pattern.finditer(text):
        pass


PATTERNS = _patterns()
GUARDS = dict(PATTERNS)


def test_patterns_are_found() -> None:
    # The library and the tools each have dozens; a broken search would
    # make the test below pass on nothing.
    assert len(PATTERNS) >= 20
    for name in (*_ANCHORED, *_GUARDED, *_GUARDED.values()):
        assert name in GUARDS, name


@pytest.mark.parametrize(("name", "pattern"), PATTERNS, ids=[name for name, _ in PATTERNS])
def test_no_pattern_backtracks_for_long(name: str, pattern: re.Pattern[Any]) -> None:
    for text in _inputs():
        subject: str | bytes = text if isinstance(pattern.pattern, str) else text.encode()
        started = time.perf_counter()
        _run(name, pattern, subject)
        elapsed = time.perf_counter() - started
        assert elapsed < BOUND, (name, repr(text[:24]), len(text), elapsed)
