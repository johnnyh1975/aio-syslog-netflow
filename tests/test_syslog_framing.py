from __future__ import annotations

import re

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.framing import MAX_MESSAGE, TcpFramer, strip_datagram
from aio_syslog_netflow.errors import FramingError


def _broken(framer: TcpFramer, data: bytes, match: str = "") -> FramingError:
    """Feed ``data``, expect no message and a framing error matching ``match``."""
    assert framer.feed(data) == []
    error = framer.error
    assert isinstance(error, FramingError)
    assert re.search(match, str(error)), str(error)
    return error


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
    _broken(framer, b"xxx", "no line feed")


def test_announced_length_beyond_the_limit_is_an_error() -> None:
    _broken(TcpFramer(max_message=100), b"101 ", "exceeds")


@pytest.mark.parametrize("data", [b"123456 <14>x", b"12a <14>", b"01 x", b"1x"])
def test_malformed_length_is_an_error(data: bytes) -> None:
    _broken(TcpFramer(), data)


def test_a_sixth_length_digit_is_an_error_even_when_it_arrives_later() -> None:
    framer = TcpFramer()
    assert framer.feed(b"12345") == []
    _broken(framer, b"6", "1 to 5 digits")


def test_incomplete_length_waits_for_more() -> None:
    framer = TcpFramer()
    assert framer.feed(b"9") == []
    assert framer.feed(b" <14>1 -") == []
    assert framer.feed(b" -") == [b"<14>1 - -"]


@given(
    st.lists(
        st.binary(min_size=1, max_size=200).filter(
            lambda b: b"\n" not in b and b.rstrip(b"\r\n\x00") == b
        ),
        max_size=5,
    )
)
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
    messages = framer.feed(data)
    if framer.error is not None:
        assert framer.buffered == 0
        assert framer.feed(b"<14>more\n") == []
    assert all(len(message) <= 256 for message in messages)
    assert framer.buffered <= 256 + 6


# --- Boundaries and error reasons (found by mutation testing) ---------------


def test_several_frames_in_one_chunk_come_out_together() -> None:
    framer = TcpFramer()
    assert framer.feed(b"3 abc3 defxyz\nuvw\n2 gh") == [b"abc", b"def", b"xyz", b"uvw", b"gh"]
    assert framer.buffered == 0


def test_two_character_line_is_split_at_its_line_feed() -> None:
    framer = TcpFramer()
    assert framer.feed(b"a\nbc\n") == [b"a", b"bc"]


def test_six_digit_length_is_rejected_even_if_the_limit_allows_it() -> None:
    _broken(
        TcpFramer(max_message=10**7), b"100000 x", "^octet-counting length is not 1 to 5 digits"
    )


def test_length_with_leading_zero_names_the_reason() -> None:
    _broken(TcpFramer(), b"012 x", "^octet-counting length is not a number without leading zero$")


def test_byte_after_the_digits_is_not_a_digit() -> None:
    """ ":" (0x3A) follows "9" in ASCII and starts a line, not a length."""
    assert TcpFramer().feed(b":x\n") == [b":x"]


# --- Found by the independent review -----------------------------------------


def test_bad_frame_keeps_the_good_messages_before_it() -> None:
    framer = TcpFramer()
    assert framer.feed(b"<13>good one\n<13>good two\n123456 x") == [
        b"<13>good one",
        b"<13>good two",
    ]
    assert framer.error is not None
    assert framer.buffered == 0


def test_after_an_error_the_stream_stays_broken() -> None:
    framer = TcpFramer()
    _broken(framer, b"012 x")
    assert framer.feed(b"<14>fine\n") == []


def test_counted_trailing_line_feed_is_removed() -> None:
    body = b'<13>1 - h a p m [x@1 a="b"]'
    framer = TcpFramer()
    assert framer.feed(str(len(body) + 1).encode() + b" " + body + b"\n") == [body]
    assert framer.feed(b"5 \r\n\x00\r\n") == []


def test_crlf_line_of_exactly_the_limit_is_accepted() -> None:
    assert TcpFramer(max_message=10).feed(b"<1>4567890\r\n") == [b"<1>4567890"]


def test_line_one_over_the_limit_is_an_error_even_with_its_line_feed() -> None:
    _broken(TcpFramer(max_message=10), b"<1>45678901\n", "longer than 10")


def test_nul_ends_a_line_framed_message() -> None:
    # Sophos firmware 19.5 MR-3 and 20.0 GA end messages with NUL (NC-120503).
    framer = TcpFramer()
    assert framer.feed(b"<14>one\x00<14>two\x00<14>th") == [b"<14>one", b"<14>two"]
    assert framer.feed(b"ree\n<14>four\x00") == [b"<14>three", b"<14>four"]
    assert framer.buffered == 0


def test_nul_inside_a_counted_frame_is_part_of_the_message() -> None:
    assert TcpFramer().feed(b"9 <14>a\x00bcd") == [b"<14>a\x00bcd"]


def test_nul_found_after_a_long_line_arrives_in_pieces() -> None:
    framer = TcpFramer(max_message=20)
    assert framer.feed(b"<14>" + b"x" * 10) == []
    assert framer.feed(b"y" * 5 + b"\x00") == [b"<14>" + b"x" * 10 + b"y" * 5]


def test_the_earlier_of_nul_and_line_feed_ends_the_line() -> None:
    assert TcpFramer().feed(b"<14>a\n<14>b\x00") == [b"<14>a", b"<14>b"]
    assert TcpFramer().feed(b"<14>a\x00<14>b\n") == [b"<14>a", b"<14>b"]


def test_nul_inside_a_line_splits_it() -> None:
    # A line-framed message cannot carry NUL: the rest is the next frame,
    # and a rest that starts with a digit is read as octet counting.
    framer = TcpFramer()
    assert framer.feed(b"<14>a\x00b c\n") == [b"<14>a", b"b c"]
    assert framer.feed(b"<14>a\x001x\n") == [b"<14>a"]
    assert isinstance(framer.error, FramingError)


def test_a_line_without_any_end_names_both() -> None:
    _broken(TcpFramer(max_message=10), b"x" * 12, "no line feed or NUL within 10 bytes")
