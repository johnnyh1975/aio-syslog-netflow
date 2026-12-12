"""Work grows linearly with input, for the inputs that are hardest to parse.

A sender controls every byte, so a parser that is quadratic on some
input is a way to stall the event loop. Each test times the same
worst-case shape at two sizes, eight times apart, and fails if the time
grows more than about four times faster than the input. The bound is
loose on purpose: it catches n squared (64 times), not noise.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime

import pytest

from aio_syslog_netflow._syslog.framing import TcpFramer
from aio_syslog_netflow._syslog.message import decode_syslog
from aio_syslog_netflow._syslog.rfc3164 import parse_rfc3164
from aio_syslog_netflow._syslog.rfc5424 import parse_rfc5424
from aio_syslog_netflow._transport import Transport
from aio_syslog_netflow.errors import ParseError

SMALL = 20_000
FACTOR = 8
#: Allowed growth of time for FACTOR times the input (linear would be 8).
MAX_RATIO = 32


def _seconds(work: Callable[[], object]) -> float:
    best = float("inf")
    for _ in range(5):
        start = time.perf_counter()
        work()
        best = min(best, time.perf_counter() - start)
    return best


def _assert_linear(make: Callable[[int], Callable[[], object]]) -> None:
    small = _seconds(make(SMALL))
    large = _seconds(make(SMALL * FACTOR))
    # Below the timer's resolution a ratio says nothing; both are fast.
    if large < 0.001:
        return
    assert large / max(small, 1e-6) < MAX_RATIO, (small, large)


def _framer_feed(data: bytes, step: int) -> Callable[[], object]:
    def run() -> object:
        framer = TcpFramer(max_message=len(data) + 10)
        for start in range(0, len(data), step):
            framer.feed(data[start : start + step])
        return framer

    return run


@pytest.mark.parametrize(
    "shape",
    [
        pytest.param(lambda n: b"\n" * n, id="separators"),
        pytest.param(lambda n: b"<1>x\n" * n, id="short-lines"),
        pytest.param(lambda n: b"3 abc" * n, id="short-counted"),
        pytest.param(lambda n: b"<1>" + b"x" * n * 4, id="one-long-unfinished-line"),
    ],
)
def test_framer_is_linear(shape: Callable[[int], bytes]) -> None:
    _assert_linear(lambda n: _framer_feed(shape(n), 64))


def _framer_one_read(prefix: bytes, data: bytes) -> Callable[[], object]:
    """One large read framed a portion at a time, as a connection does."""

    def run() -> object:
        framer = TcpFramer()
        framer.feed(prefix)
        framer.feed(data, 500)
        while framer.more:
            framer.feed(b"", 500)
        return framer

    return run


# Bad and empty frames in one read: each resync once searched the whole
# rest of the read for its line end (review 3, S-1).
@pytest.mark.parametrize(
    ("prefix", "unit"),
    [
        pytest.param(b"", b"1\x00", id="digit-nul"),
        pytest.param(b"", b"1x\n", id="bad-length-lf"),
        pytest.param(b"", b"1 \n", id="empty-counted"),
        pytest.param(b"5 <14>a", b"1>Z1 <1>", id="counted-resync"),
        pytest.param(b"5 <14>a", b"1\x00", id="counted-digit-nul"),
    ],
)
def test_framer_resyncs_in_one_read_are_linear(prefix: bytes, unit: bytes) -> None:
    _assert_linear(lambda n: _framer_one_read(prefix, unit * (n // 2)))


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"1\x00" * 131_072, id="digit-nul"),
        pytest.param(b"1 \n" * 87_381, id="empty-counted"),
        pytest.param(b"\n" * 262_144, id="separators"),
    ],
)
def test_one_portion_of_a_hostile_read_is_short(data: bytes) -> None:
    """Frames that yield no message still end a portion: one call frames
    a bounded number of them, not the whole read (review 3, S-2)."""
    framer = TcpFramer()
    started = time.perf_counter()
    framer.feed(data, 500)
    first = time.perf_counter() - started
    assert framer.more or not framer.buffered
    portions = 1
    while framer.more:
        framer.feed(b"", 500)
        portions += 1
    assert portions > 1 or data.strip(b"\n") == b""
    # 2,000 steps; generous for slow CI runners, far below the 300 ms before.
    assert first < 0.05, first


def _parse_5424(text: str) -> Callable[[], object]:
    def run() -> object:
        try:
            return parse_rfc5424(text)
        except ParseError:
            return None

    return run


@pytest.mark.parametrize(
    "shape",
    [
        pytest.param(lambda n: '1 - - - - - [id a="' + "\\]" * n + '"]', id="escapes"),
        pytest.param(lambda n: '1 - - - - - [id a="' + "x" * n, id="unterminated-value"),
        pytest.param(lambda n: "1 - - - - - " + '[i p="v"]' * n, id="many-elements"),
        pytest.param(lambda n: "1 - - - - - [id" + ' p="v"' * n + "]", id="many-params"),
        pytest.param(lambda n: "1 - - - - - - " + "x" * n * 4, id="long-msg"),
    ],
)
def test_rfc5424_is_linear(shape: Callable[[int], str]) -> None:
    _assert_linear(lambda n: _parse_5424(shape(n)))


@pytest.mark.parametrize(
    "shape",
    [
        pytest.param(lambda n: "Dec 10 07:58:01 " + "h" * n * 4, id="long-host"),
        pytest.param(lambda n: "Dec 10 07:58:01 h " + "t[" * n, id="tag-like"),
        pytest.param(lambda n: "Dec 10 07:58:01 " + " " * n * 4, id="spaces"),
    ],
)
def test_rfc3164_is_linear(shape: Callable[[int], str]) -> None:
    received = datetime(2026, 12, 10, tzinfo=UTC)
    _assert_linear(lambda n: lambda: parse_rfc3164(shape(n), received=received, zone=UTC))


def test_decode_syslog_is_linear() -> None:
    _assert_linear(
        lambda n: (
            lambda: decode_syslog(
                b"<14>" + b"\xff" * n * 4,
                source="192.0.2.1",
                transport=Transport.UDP,
                received_at=0.0,
                zone=UTC,
            )
        )
    )
