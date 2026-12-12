"""Long runs of digits before a half timestamp end quickly ("timestamp spinning").

syslog-ng keeps a regression test for this shape: 65,548 digits, a line
feed, then a timestamp cut short. A parser that retries a timestamp at
every digit, or a framer that rescans its buffer, turns it into seconds
of a stalled event loop. Each step here must finish well within a bound
that a slow CI runner with coverage still meets.
"""

from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest

from aio_syslog_netflow import Transport
from aio_syslog_netflow._sophos.tokenize import tokenize
from aio_syslog_netflow._syslog.framing import TcpFramer
from aio_syslog_netflow._syslog.message import decode_syslog
from aio_syslog_netflow._syslog.rfc3164 import parse_rfc3164
from aio_syslog_netflow._syslog.rfc5424 import parse_rfc5424
from aio_syslog_netflow.errors import ParseError

#: Seconds one step may take; the work itself takes milliseconds.
BOUND = 0.5
DIGITS = "1" * 65_548
#: What follows the digits: half timestamps of every format we read.
TAILS = (
    "\n<167>2022-08-21T00:07:06.7",
    "\n<167>1 2022-08-21T00:07:06.",
    "\n<167>Aug 21 00:07:0",
    "\n<167>*Aug 21 2022 00:07:06.",
    " 2022-08-21 00:07",
    ":00:00:00:00:00.",
)
_RECEIVED = datetime(2022, 8, 21, tzinfo=UTC)


def _timed(step: str, call: object, *args: object, **kwargs: object) -> object:
    started = time.perf_counter()
    try:
        result = call(*args, **kwargs)  # type: ignore[operator]
    except ParseError as error:
        result = error
    elapsed = time.perf_counter() - started
    assert elapsed < BOUND, (step, elapsed)
    return result


@pytest.mark.parametrize("tail", TAILS)
@pytest.mark.parametrize("head", ["", "<14>", "<14>1 ", "<14>Aug 21 "])
def test_parsers_end_quickly(head: str, tail: str) -> None:
    text = head + DIGITS + tail
    _timed("rfc5424", parse_rfc5424, text)
    _timed("rfc3164", parse_rfc3164, text, received=_RECEIVED, zone=UTC)
    _timed("sfos", tokenize, text)
    _timed("sfos value", tokenize, "a=" + text)
    decoded = _timed(
        "decode",
        decode_syslog,
        text.encode(),
        source="192.0.2.1",
        transport=Transport.TCP,
        received_at=_RECEIVED.timestamp(),
        zone=UTC,
    )
    assert isinstance(decoded, tuple)
    assert decoded[0].msg


#: SFOS lines built to keep the scanners for quoted and bare values busy:
#: quotes and spaces with no key after them, keys without values, a quote
#: that never closes, and the same behind the fast path's limits.
SFOS_LINES = (
    'device_name="' + '" ' * 32_000 + "x",
    'device_name="' + DIGITS,
    "device_name=" + "a " * 32_000 + "!",
    "device_name=" + " " * 65_000 + "a",
    'device_name=x a="' + '"  "' * 16_000,
    "device_name=x " + "a=" * 32_000,
    "device_name=x " + "k" * 65 + "=" + "1 " * 32_000,
    'device_name=x a="' + "b= " * 21_000 + '"',
)


@pytest.mark.parametrize("line", SFOS_LINES, ids=range(len(SFOS_LINES)))
def test_the_sfos_scanners_end_quickly(line: str) -> None:
    tokens = _timed("sfos", tokenize, line)
    assert not isinstance(tokens, ParseError)
    assert tokens.fields["device_name"] is not None  # type: ignore[attr-defined]


@pytest.mark.parametrize("tail", TAILS)
@pytest.mark.parametrize("head", ["", "<14>"])
def test_the_framer_ends_quickly_and_cuts_the_digits(head: str, tail: str) -> None:
    framer = TcpFramer(65_536)
    data = (head + DIGITS + tail).encode()
    frames: list[bytes] = []
    started = time.perf_counter()
    # In reads of 4 KiB, as a socket delivers them, then the end of stream.
    for at in range(0, len(data), 4096):
        frames += framer.feed(data[at : at + 4096])
    last, _ = framer.finish()
    elapsed = time.perf_counter() - started
    assert elapsed < BOUND, elapsed
    if last is not None:
        frames.append(last)
    assert all(len(frame) <= 65_536 for frame in frames)
    if not tail.startswith("\n"):
        return
    if head:
        # A line too long: cut to the limit, the rest skipped to its end.
        assert frames == [data[:65_536], tail[1:].encode()]
        assert framer.cut == 1
    else:
        # Digits first read as an octet count far past the limit: skipped.
        assert frames == [tail[1:].encode()]
        assert framer.resyncs == 1
