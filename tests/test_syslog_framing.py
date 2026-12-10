from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow.errors import FramingError
from aio_syslog_netflow.syslog.framing import MAX_MESSAGE, TcpFramer, strip_datagram


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"<14>hi\n", b"<14>hi"),
        (b"<14>hi\x00", b"<14>hi"),
        (b"<14>hi\r\n", b"<14>hi"),
        (b"x", b"x"),
    ],
)
def test_strip_datagram(data: bytes, expected: bytes) -> None:
    assert strip_datagram(data) == expected


def test_line_framing() -> None:
    framer = TcpFramer()
    assert framer.feed(b"<14>one\n<14>two\r\n<14>th") == [b"<14>one", b"<14>two"]
    assert framer.buffered == len(b"<14>th")
    assert framer.feed(b"ree\n") == [b"<14>three"]
    assert framer.buffered == 0


def test_octet_counting() -> None:
    framer = TcpFramer()
    assert framer.feed(b"7 <14>one8 <14>two!") == [b"<14>one", b"<14>two!"]


def test_octet_counting_across_chunks() -> None:
    framer = TcpFramer()
    stream = b"11 <14>1 hello"
    messages = [message for byte in stream for message in framer.feed(bytes([byte]))]
    assert messages == [b"<14>1 hello"]


def test_framing_is_detected_per_frame_and_separators_between_frames_are_skipped() -> None:
    framer = TcpFramer()
    data = b"5 <14>a\n<14>line\n\n\x006 <14>bc"
    assert framer.feed(data) == [b"<14>a", b"<14>line", b"<14>bc"]


def test_empty_lines_are_not_messages() -> None:
    assert TcpFramer().feed(b"\n\r\n\n") == []


def test_message_of_exactly_the_limit_is_accepted() -> None:
    body = b"<14>" + b"x" * (MAX_MESSAGE - 4)
    assert TcpFramer().feed(body + b"\n") == [body]
    assert TcpFramer().feed(str(MAX_MESSAGE).encode() + b" " + body) == [body]


def test_line_without_end_beyond_the_limit_is_an_error() -> None:
    framer = TcpFramer(max_message=16)
    assert framer.feed(b"<14>" + b"x" * 12) == []
    with pytest.raises(FramingError, match="no line feed"):
        framer.feed(b"x")


def test_announced_length_beyond_the_limit_is_an_error() -> None:
    with pytest.raises(FramingError, match="exceeds"):
        TcpFramer(max_message=100).feed(b"101 ")


@pytest.mark.parametrize("data", [b"123456 <14>x", b"12a <14>", b"01 x", b"1x"])
def test_malformed_length_is_an_error(data: bytes) -> None:
    with pytest.raises(FramingError):
        TcpFramer().feed(data)


def test_a_sixth_length_digit_is_an_error_even_when_it_arrives_later() -> None:
    framer = TcpFramer()
    assert framer.feed(b"12345") == []
    with pytest.raises(FramingError, match="1 to 5 digits"):
        framer.feed(b"6")


def test_incomplete_length_waits_for_more() -> None:
    framer = TcpFramer()
    assert framer.feed(b"9") == []
    assert framer.feed(b" <14>1 -") == []
    assert framer.feed(b" -") == [b"<14>1 - -"]


@given(st.lists(st.binary(min_size=1, max_size=200).filter(lambda b: b"\n" not in b), max_size=5))
def test_octet_counted_messages_round_trip_in_any_chunking(messages: list[bytes]) -> None:
    stream = b"".join(str(len(m)).encode() + b" " + m for m in messages)
    framer = TcpFramer()
    out: list[bytes] = []
    for start in range(0, len(stream), 7):
        out += framer.feed(stream[start : start + 7])
    assert out == messages


@given(st.binary(max_size=2000))
def test_any_stream_yields_bounded_messages_or_a_framing_error(data: bytes) -> None:
    framer = TcpFramer(max_message=256)
    try:
        messages = framer.feed(data)
    except FramingError:
        return
    assert all(len(message) <= 256 for message in messages)
    assert framer.buffered <= 256 + 6
