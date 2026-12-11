"""No regular expression in the library or its tools backtracks for long.

Every compiled pattern found in the modules is run over 8 KiB inputs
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

import pytest

import aio_syslog_netflow

#: The largest syslog message; NetFlow strings are shorter.
SIZE = 8192
#: Seconds one pattern may take over one input.
BOUND = 0.25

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


def _patterns() -> list[tuple[str, re.Pattern[str]]]:
    found: dict[tuple[str, int], tuple[str, re.Pattern[str]]] = {}
    for module in _modules():
        for attribute, value in vars(module).items():
            if isinstance(value, re.Pattern) and isinstance(value.pattern, str):
                found[(value.pattern, value.flags)] = (
                    f"{module.__name__}.{attribute}",  # type: ignore[attr-defined]
                    value,
                )
    return sorted(found.values(), key=lambda entry: entry[0])


PATTERNS = _patterns()


def test_patterns_are_found() -> None:
    # The library and the tools each have dozens; a broken search would
    # make the test below pass on nothing.
    assert len(PATTERNS) >= 20


@pytest.mark.parametrize(("name", "pattern"), PATTERNS, ids=[name for name, _ in PATTERNS])
def test_no_pattern_backtracks_for_long(name: str, pattern: re.Pattern[str]) -> None:
    for text in _inputs():
        started = time.perf_counter()
        for _ in pattern.finditer(text):
            pass
        elapsed = time.perf_counter() - started
        assert elapsed < BOUND, (name, repr(text[:24]), len(text), elapsed)
