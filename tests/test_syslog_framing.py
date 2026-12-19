from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.framing import (
    MAX_MESSAGE,
    CutMessage,
    TcpFramer,
    _could_begin,
    strip_datagram,
)


def _resynced(framer: TcpFramer, data: bytes) -> None:
    """Feed ``data``, expect no message, one skipped frame, and framing to go on."""
    before = framer.resyncs
    assert framer.feed(data) == []
    assert framer.resyncs == before + 1
    assert framer.feed(b"\n<14>next\n") == [b"<14>next"]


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


def test_line_without_end_beyond_the_limit_is_cut_and_the_rest_skipped() -> None:
    framer = TcpFramer(max_message=16)
    assert framer.feed(b"<14>" + b"x" * 12) == []
    assert framer.feed(b"xxx") == [b"<14>" + b"x" * 12]
    assert framer.cut == 1
    # The rest of the line goes, up to its line feed, in any number of pieces.
    assert framer.feed(b"y" * 40) == []
    assert framer.buffered == 0
    assert framer.feed(b"yy\n<14>next\n") == [b"<14>next"]
    assert (framer.cut, framer.resyncs) == (1, 0)


def test_announced_length_beyond_the_limit_is_cut_and_the_rest_skipped() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"15 <14>456") == []
    assert framer.feed(b"7890ab") == [b"<14>456789"]
    assert framer.feed(b"cd") == []
    assert framer.feed(b"5 <14>x") == [b"<14>x"]
    assert (framer.cut, framer.resyncs, framer.buffered) == (1, 0, 0)


def test_a_long_frame_skipped_across_many_reads() -> None:
    framer = TcpFramer(max_message=10)
    out = framer.feed(b"99999 " + b"a" * 10)
    for _ in range(99):
        out += framer.feed(b"b" * 1000)
    out += framer.feed(b"b" * 989 + b"<14>after\n")
    assert out == [b"a" * 10, b"<14>after"]


@pytest.mark.parametrize("data", [b"123456 <14>x", b"12a <14>", b"01 x", b"1x"])
def test_a_malformed_length_skips_to_the_next_line(data: bytes) -> None:
    _resynced(TcpFramer(), data)


def test_a_sixth_length_digit_is_skipped_even_when_it_arrives_later() -> None:
    framer = TcpFramer()
    assert framer.feed(b"12345") == []
    _resynced(framer, b"6")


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
def test_any_stream_yields_bounded_messages_and_framing_goes_on(data: bytes) -> None:
    framer = TcpFramer(max_message=256)
    messages = framer.feed(data)
    assert all(len(message) <= 256 for message in messages)
    assert framer.buffered <= 256 + 6
    # Whatever came before, a line feed and a good line get through, unless
    # a counted frame (cut or not) is still taking bytes.
    if not framer._skip and not framer.buffered:
        assert framer.feed(b"\n<14>more\n")[-1:] == [b"<14>more"]


# --- Boundaries and error reasons (found by mutation testing) ---------------


def test_several_frames_in_one_chunk_come_out_together() -> None:
    framer = TcpFramer()
    assert framer.feed(b"3 abc3 defxyz\nuvw\n2 gh") == [b"abc", b"def", b"xyz", b"uvw", b"gh"]
    assert framer.buffered == 0


def test_two_character_line_is_split_at_its_line_feed() -> None:
    framer = TcpFramer()
    assert framer.feed(b"a\nbc\n") == [b"a", b"bc"]


def test_six_digit_length_is_skipped_even_if_the_limit_allows_it() -> None:
    _resynced(TcpFramer(max_message=10**7), b"100000 x")


def test_length_with_leading_zero_is_skipped() -> None:
    _resynced(TcpFramer(), b"012 x")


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
    assert framer.resyncs == 1
    assert framer.buffered == 0


def test_a_bad_frame_that_ends_the_read_leaves_the_framer_empty() -> None:
    # Found by the property test: the skipped line's end was the last byte.
    framer = TcpFramer()
    assert framer.feed(b"012 x\n") == []
    assert framer.feed(b"012 x\x00") == []
    assert (framer.resyncs, framer.buffered) == (2, 0)
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"x" * 12 + b"\n") == [b"x" * 10]
    assert framer.buffered == 0


def test_after_a_bad_frame_the_stream_goes_on() -> None:
    framer = TcpFramer()
    assert framer.feed(b"012 x\n<14>fine\n") == [b"<14>fine"]
    assert framer.feed(b"012 y\x00<14>also\n") == [b"<14>also"]
    assert framer.resyncs == 2


def test_counted_trailing_line_feed_is_removed() -> None:
    body = b'<13>1 - h a p m [x@1 a="b"]'
    framer = TcpFramer()
    assert framer.feed(str(len(body) + 1).encode() + b" " + body + b"\n") == [body]
    assert framer.feed(b"5 \r\n\x00\r\n") == []


def test_crlf_line_of_exactly_the_limit_is_accepted() -> None:
    assert TcpFramer(max_message=10).feed(b"<1>4567890\r\n") == [b"<1>4567890"]


def test_line_one_over_the_limit_is_cut_even_with_its_line_feed() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"<1>45678901\n<1>next\n") == [b"<1>4567890", b"<1>next"]
    assert framer.cut == 1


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
    assert framer.feed(b"<14>a\x001x\n<14>c\n") == [b"<14>a", b"<14>c"]
    assert framer.resyncs == 1


def test_a_line_ends_at_nul_too_when_cut() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"x" * 12 + b"\x00<14>b\n") == [b"x" * 10, b"<14>b"]


def test_the_end_of_a_stream_cuts_a_long_last_line() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"<14>4567") == []
    assert framer.finish() == (b"<14>4567", False)
    framer = TcpFramer(max_message=10)
    framer._buffer += b"<14>4567890123"
    assert framer.finish() == (b"<14>456789", False)
    assert framer.cut == 1


def test_the_end_of_a_stream_while_skipping_gives_nothing() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"20 " + b"a" * 12) == [b"a" * 10]
    assert framer.finish() == (None, False)
    framer = TcpFramer()
    assert framer.feed(b"012 x") == []
    assert framer.finish() == (None, False)


# --- Octet-counted streams recover at the next frame -------------------------


def _octet_stream(count: int) -> tuple[list[bytes], bytes]:
    messages = [b"<14>message %d" % n for n in range(count)]
    return messages, b"".join(b"%d %s" % (len(m), m) for m in messages)


def _feed_in_pieces(framer: TcpFramer, data: bytes, step: int) -> list[bytes]:
    out: list[bytes] = []
    for at in range(0, len(data), step):
        out += framer.feed(data[at : at + step])
    return out


@pytest.mark.parametrize("step", [1, 2, 3, 7, 10, 64, 4096, 1 << 20])
def test_a_bad_length_on_an_octet_stream_skips_to_the_next_frame(step: int) -> None:
    messages, stream = _octet_stream(500)
    framer = TcpFramer()
    head, tail = stream[:200], stream[200:]
    # A frame with a bad length prefix right after a good frame boundary.
    cut = tail.index(b"<14>") - len(b"13 ")
    data = head + tail[:cut] + b"0x9 junk!" + tail[cut:]
    out = _feed_in_pieces(framer, data, step)
    assert framer.resyncs == 1
    assert framer.skipped == len(b"0x9 junk!")
    assert len(out) == len(messages)


@pytest.mark.parametrize("step", [1, 2, 5, 11, 4096, 1 << 20])
def test_a_miscounted_length_on_an_octet_stream_loses_one_message(step: int) -> None:
    messages, stream = _octet_stream(2000)
    bad = b"<14>this one was counted short"
    data = b"%d %s" % (len(bad) - 10, bad) + stream
    out = _feed_in_pieces(framer := TcpFramer(), data, step)
    assert out[0] == bad[:-10]
    assert out[1:] == messages
    assert framer.resyncs == 1
    assert framer.cut == 0
    assert framer.skipped == 10


def test_a_line_after_octet_frames_stays_a_line() -> None:
    framer = TcpFramer()
    assert framer.feed(b"5 <14>a") == [b"<14>a"]
    assert framer.feed(b"plain text 12 <13> inside\n") == [b"plain text 12 <13> inside"]
    assert framer.resyncs == 0


def test_a_frame_start_cut_by_the_read_is_kept_while_skipping() -> None:
    framer = TcpFramer()
    assert framer.feed(b"5 <14>a0x junk 1") == [b"<14>a"]
    assert framer.feed(b"1 <14>") == []
    assert framer.feed(b"after12") == [b"<14>after12"]
    assert framer.skipped == len(b"0x junk ")


@pytest.mark.parametrize("junk", [b"123456 <14>", b"12345678 <14>", b"999999999999 <14>"])
def test_digits_before_a_cut_frame_start_are_not_lost(junk: bytes) -> None:
    # Six or more digits before " <PRI>" are no frame start, wherever the
    # reads split them; reading on from the five last would take the
    # following frames as one long frame.
    frame = b"9 <14>hello"
    stream = frame + b"12x junk " + junk + frame * 50
    for cut in range(len(frame), len(frame) + 9 + len(junk) + 1):
        framer = TcpFramer()
        messages = framer.feed(stream[:cut]) + framer.feed(stream[cut:])
        assert messages == [b"<14>hello"] * 51, cut
        assert framer.cut == 0


def test_skipped_counts_the_rest_of_a_cut_line() -> None:
    framer = TcpFramer(max_message=10)
    assert framer.feed(b"<14>" + b"x" * 20 + b"\n") == [b"<14>xxxxxx"]
    assert framer.cut == 1
    assert framer.skipped == 15  # the rest and its line feed


# --- review 3 mutation test -------------------------------------------------


def small() -> TcpFramer:
    """A framer with a limit of four bytes: a window of six."""
    return TcpFramer(max_message=4)


def octet_counted() -> TcpFramer:
    framer = small()
    assert framer.feed(b"4 abcd") == [b"abcd"]
    return framer


def test_more_is_false_until_a_limit_stops_a_feed() -> None:
    framer = TcpFramer()
    assert framer.more is False
    assert framer.feed(b"a\n") == [b"a"]
    assert framer.more is False


def test_the_limit_counts_messages_and_steps_exactly() -> None:
    assert TcpFramer().feed(b"a\nb\n", limit=1) == [b"a"]
    # Two steps for a bad frame, one for a separator run, one for the line.
    assert TcpFramer().feed(b"0x\n\ra\n", limit=1) == [b"a"]
    framer = TcpFramer()
    assert framer.feed(b"0x\n0y\na\n", limit=1) == []
    assert framer.more is True


def test_skipped_bytes_add_up() -> None:
    framer = small()
    assert framer.feed(b"8 abcdefgh8 abcdefgh") == [b"abcd", b"abcd"]
    assert framer.skipped == 8
    framer = small()
    assert framer.feed(b"abcdefgh\nabcdefgh\n") == [b"abcd", b"abcd"]
    assert (framer.skipped, framer.cut) == (10, 2)


@pytest.mark.parametrize(
    ("data", "last"),
    [
        (b"a\n\x00b", (b"b", False)),  # a separator left by the limit
        (b"a\nb\x00", (b"b", False)),
        (b"a\n0123", (None, True)),  # an unfinished frame, from 0 ...
        (b"a\n9123", (None, True)),  # ... to 9
        (b"a\n:abc", (b":abc", False)),
    ],
)
def test_finish_after_a_limit(data: bytes, last: tuple[bytes | None, bool]) -> None:
    framer = TcpFramer()
    assert framer.feed(data, limit=1) == [b"a"]
    assert framer.finish() == last


def test_finish_while_skipping_returns_nothing_and_resets() -> None:
    framer = small()
    assert framer.feed(b"abcdefghij", limit=1) == [b"abcd"]
    assert framer.finish() == (None, False)
    assert framer.more is False
    assert framer.feed(b"ab\n") == [b"ab"]
    framer = octet_counted()
    framer.finish()
    assert framer.feed(b"0bad 4 <14>") == []  # no longer octet-counted: skips to a line end


def test_finish_cuts_only_past_the_limit_and_counts_each() -> None:
    framer = small()
    framer.feed(b"abcd")
    line, _ = framer.finish()
    assert (line, type(line), framer.cut) == (b"abcd", bytes, 0)
    for cut in (1, 2):
        framer.feed(b"abcde")
        assert framer.finish() == (b"abcd", False)
        assert framer.cut == cut


def test_a_line_skip_keeps_no_frame_start_without_octet_counting() -> None:
    framer = small()
    assert framer.feed(b"abcdefgh 12") == [b"abcd"]
    assert framer.skipped == 7


def test_octet_counted_frames_at_and_past_the_limit() -> None:
    framer = small()
    assert framer.feed(b"4 abcd") == [b"abcd"]
    assert framer.cut == 0
    assert type(small().feed(b"4 abcd")[0]) is bytes
    assert small().feed(b"8 abcd") == [CutMessage(b"abcd")]
    assert small().feed(b"8 abc\x00wxyz") == [b"abc"]


def test_a_cut_frame_makes_the_connection_octet_counted() -> None:
    framer = small()
    assert framer.feed(b"8 abcdefgh") == [b"abcd"]
    assert framer.feed(b"0bad 4 <14>") == [b"<14>"]


def test_lines_at_and_past_the_limit() -> None:
    assert small().feed(b"abcdef") == [CutMessage(b"abcd")]
    assert small().feed(b"abc efgh") == [b"abc "]
    assert small().feed(b"abc\refgh") == [b"abc"]
    framer = small()
    assert framer.feed(b"abcd\n") == [b"abcd"]
    assert framer.cut == 0
    assert framer.feed(b"abcde\nabcde\n") == [b"abcd", b"abcd"]
    assert framer.cut == 2


def test_octet_counting_checks_the_first_byte_of_a_line() -> None:
    assert octet_counted().feed(b"<abcdefg") == [CutMessage(b"<abc")]


def test_resyncs_and_skips_on_an_octet_counted_connection_add_up() -> None:
    framer = octet_counted()
    assert framer.feed(b"0bad xyz") == []
    assert framer.skipped == 8  # no frame start at the end to keep
    framer = octet_counted()
    framer.feed(b"xxxxxxxx")
    framer.feed(b"\nyyyyyyyy")
    assert framer.resyncs == 2


@pytest.mark.parametrize(
    ("text", "could"),
    [
        (b"x", False),
        (b"0", False),
        (b"12345", True),
        (b"123456", False),
        (b"1 a", False),
        (b"1 <x", False),
        (b"1 <123", True),
        (b"1 <1234", False),
    ],
)
def test_could_begin_a_frame_start(text: bytes, could: bool) -> None:
    assert _could_begin(text) is could


def test_digits_after_a_line_feed_in_logged_text_take_no_real_lines() -> None:
    # A user name of "x", a line feed, "99999 ": on a line-framed connection
    # that is a line starting with digits, skipped as a bad frame, not a
    # frame that swallows the next 99,999 bytes of real lines.
    lines = [b"<14>line %d\n" % n for n in range(2000)]
    stream = b'<14>user_name="x\n99999 " src_ip="192.0.2.1"\n' + b"".join(lines)
    for size in (1, 7, 4096, len(stream)):
        framer = TcpFramer()
        messages = []
        for at in range(0, len(stream), size):
            messages += framer.feed(stream[at : at + size])
        assert messages[1:] == [line.rstrip(b"\n") for line in lines], size
        assert (framer.resyncs, framer.cut) == (1, 0)


def test_a_line_that_looks_like_a_frame_start_after_octet_counting_is_skipped() -> None:
    # Both framings seen, then "7 <1>" and its line end inside the frame:
    # skipped once to its line end, not found again as the next frame start.
    framer = TcpFramer(64)
    assert framer.feed(b"3 >x y\x007 <1>\n<14>next\n") == [b">x ", b"y", b"<14>next"]
    assert (framer.resyncs, framer.skipped) == (1, 6)


def test_a_bad_length_after_lines_is_a_bad_frame() -> None:
    framer = TcpFramer(64)
    assert framer.feed(b"<14>a\n1x <14>bad\n<14>next\n") == [b"<14>a", b"<14>next"]
    assert (framer.resyncs, framer.skipped) == (1, 11)


def _framed(stream: bytes, sizes: list[int]) -> tuple[list[bytes], int, int]:
    framer = TcpFramer(64)
    messages: list[bytes] = []
    at = 0
    for size in [*sizes, len(stream)]:
        messages += framer.feed(stream[at : at + size])
        at += size
    framer.finish()
    return messages, framer.resyncs, framer.skipped


def test_skipped_bytes_do_not_depend_on_how_reads_split_the_stream() -> None:
    # The end of a skipped line, kept for a frame start that never comes,
    # counts as skipped when the stream ends.
    stream = b"5 <13>abcd\r\n<14>9\x009hello12 "
    whole = _framed(stream, [])
    for cut in range(1, len(stream)):
        assert _framed(stream, [cut]) == whole, cut
    assert _framed(stream, [1] * len(stream)) == whole


def test_a_long_length_after_a_line_feed_in_logged_text_takes_no_real_lines() -> None:
    # The logged text fills the kept part without a line end: only the
    # kept part could be checked, so so long a frame is refused outright.
    lines = [b"<14>line %d\n" % n for n in range(300)]
    stream = b'<14>user_name="x\n99999 ' + b"y" * 9000 + b'"\n' + b"".join(lines)
    for size in (1, 7, 4096, len(stream)):
        framer = TcpFramer(8192)
        messages = []
        for at in range(0, len(stream), size):
            messages += framer.feed(stream[at : at + size])
        assert messages[1:] == [line.rstrip(b"\n") for line in lines], size
        assert (framer.resyncs, framer.cut) == (1, 0)


def test_frames_that_count_their_line_feed_still_count_after_a_line() -> None:
    framer = TcpFramer()
    # A line first (the rest of a frame counted short), then frames whose
    # length takes in their trailing line feed.
    stream = b"<14>a line\n" + b"".join(
        b"%d %s" % (len(m) + 1, m + b"\n") for m in (b"<14>x", b"<14>y")
    )
    assert framer.feed(stream) == [b"<14>a line", b"<14>x", b"<14>y"]
    assert framer.resyncs == 0


def test_a_counted_frame_after_lines_still_counts() -> None:
    framer = TcpFramer()
    assert framer.feed(b"<14>a line\n10 <14>framed") == [b"<14>a line", b"<14>framed"]
    # Without its end yet, the frame waits.
    assert framer.feed(b"<14>b\n20 <14>not") == [b"<14>b"]
    assert framer.feed(b" yet complete") == [b"<14>not yet complete"]
