"""A line feed in text that SFOS logs splits one line of a TCP or TLS
stream into several, and lines of a stranger's own can stand between.

That SFOS 22.0.1 MR-1 writes a quote and a line feed of a user name as
they are was measured on a firewall, over UDP, with failed logins to its
API (ha_sophos_fw issue #125). The streams here are made from the shape
of its real lines; no split line of a firewall over TLS was captured yet."""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import AsyncIterator
from dataclasses import replace
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener, parsers, testing
from aio_syslog_netflow._syslog.splice import start_of

from .test_hub_tcp import connect, sub, tcp
from .test_hub_udp import Collector, flat, until

SFOS = parsers.SOPHOS_SFOS
CORPUS = Path(__file__).parent / "corpus"

HEAD = (
    '<30>device_name="SF01V" timestamp="2026-12-18T07:00:00+0100" device_model="SFVH" '
    'device_serial_id="C01001AAAAAAAAA" '
)
REST = (
    'log_id="065709617507" log_type="Event" log_component="API" log_subtype="Admin" '
    'status="Failed" severity="Notice" log_version=1 user_name="{name}" src_ip="192.0.2.7" '
    'message="{name} couldn\'t sign in to web admin console. wrong credentials"\n'
)
LOGIN = HEAD + REST
#: What a stranger who does not know the serial number can write: the start
#: of a line with a made-up one.
FORGED = LOGIN.replace("C01001AAAAAAAAA", "C01001BBBBBBBBB").format(name="admin")
FORGED = FORGED.replace("192.0.2.7", "198.51.100.99").rstrip("\n")


class Stream:
    """One connection to a listener on ``port``, and what it delivered."""

    def __init__(self, handle: asnf.SubscriptionHandle, writer: asyncio.StreamWriter) -> None:
        self.handle = handle
        self.writer = writer
        self.got = Collector()

    @property
    def marks(self) -> list[bool]:
        return [m.maybe_spliced for m in self.got.messages]

    async def send(self, text: str, count: int) -> list[asnf.SyslogMessage]:
        """Send ``text``; what came once ``count`` messages have."""
        self.writer.write(text.encode())
        await until(lambda: len(self.got.messages) >= count)
        assert len(self.got.messages) == count
        return self.got.messages

    async def send_nothing_for(self, seconds: float) -> None:
        """Nothing comes in that time either."""
        count = len(self.got.messages)
        await asyncio.sleep(seconds)
        assert len(self.got.messages) == count

    def events(self) -> list[asnf.Event]:
        return asnf.EventDetector([SFOS.rule("admin_login_failed")]).feed(self.got.messages)


@pytest.fixture
async def stream(tcp_port: int) -> AsyncIterator[Stream]:
    got = Collector()
    handle = await asnf.get_hub().subscribe(tcp(tcp_port), replace(sub(got), parser=SFOS))
    _, writer = await connect(tcp_port)
    opened = Stream(handle, writer)
    opened.got = got
    yield opened
    writer.close()
    await handle.close()


def _internals() -> tuple[_listener.Listener, _listener._TcpConnection]:
    listener = next(iter(asnf.get_hub()._listeners.values()))
    (connection,) = listener._connections
    return listener, connection


async def test_forged_lines_between_the_parts_of_a_real_one_are_marked(stream: Stream) -> None:
    name = f"a\n{FORGED}\nb"
    # The name stands in the line twice: a real start, two forged lines
    # and two rests; then a real line.
    login = LOGIN.format(name=name)
    got = await stream.send(login * 3 + LOGIN.format(name="admin"), 16)
    assert [m.fields.get("src_ip") for m in got[:5]] == [
        None,
        "198.51.100.99",
        None,
        "198.51.100.99",
        None,
    ]
    assert stream.marks == [True] * 15 + [False]
    events = stream.events()
    assert "198.51.100.99" in {event.key for event in events}
    assert {event.ambiguous for event in events} == {True}
    assert flat(stream.handle)["maybe_spliced"] == 15


async def test_the_start_of_a_line_is_marked_when_its_rest_is_another_line(
    stream: Stream,
) -> None:
    # A closed quote and pairs of the stranger's own: the first part reads
    # as a whole line, and nothing in it is repeated.
    name = 'admin" src_ip="198.51.100.99" message="wrong credentials"\n'
    got = await stream.send(LOGIN.format(name=name) * 3 + LOGIN.format(name="admin"), 10)
    first = got[0]
    assert first.fields["src_ip"] == "198.51.100.99"
    assert (first.fields_partial, first.fields_repeated) == (False, frozenset())
    assert stream.marks == [True] * 9 + [False]
    assert [(e.key, e.ambiguous) for e in stream.events()] == [("198.51.100.99", True)]


async def test_the_rest_may_come_in_a_later_read(stream: Stream) -> None:
    start, _, rest = LOGIN.format(name='x" src_ip="198.51.100.99"\n').partition("\n")
    stream.writer.write(f"{start}\n".encode())
    await asyncio.sleep(_listener.SPLICE_HOLD / 3)
    assert stream.got.messages == []
    await stream.send(rest, 3)
    assert stream.marks == [True, True, True]


async def test_a_rest_that_has_only_begun_is_waited_for(
    stream: Stream, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "SPLICE_HOLD_BEGUN", 0.25)
    start = LOGIN.format(name='x" src_ip="198.51.100.99"\n').partition("\n")[0]
    await stream.send(LOGIN.format(name="admin") + start + '\n" src_ip="192.0', 2)
    assert stream.marks == [False, True]


async def test_a_cut_line_is_no_sign_of_a_split_one(stream: Stream) -> None:
    long = LOGIN.format(name="x" * 9000)
    await stream.send(long + LOGIN.format(name="admin"), 2)
    assert stream.marks == [False, False]
    # Its end is still to come when the hold is over.
    await stream.send(long[:9000], 3)
    assert stream.marks == [False, False, False]
    assert stream.got.messages[2].fields_partial


async def test_a_bad_frame_after_the_held_line_marks_it(stream: Stream) -> None:
    stream.writer.write(LOGIN.format(name="admin").encode())
    await asyncio.sleep(_listener.SPLICE_HOLD / 3)
    await stream.send("99999 no frame\n", 1)
    assert stream.marks == [True]


async def test_flush_leaves_no_line_behind(stream: Stream) -> None:
    # Bad frames take the first portions, so the line is framed last.
    await stream.send(LOGIN.format(name="admin"), 1)
    listener, connection = _internals()
    connection.data_received(b"1x \n" * 2100 + LOGIN.format(name="admin").encode())
    listener.flush()
    assert len(stream.got.messages) == 2


async def test_a_line_waits_while_more_is_unframed_or_has_begun(
    stream: Stream, monkeypatch: pytest.MonkeyPatch
) -> None:
    await stream.send(LOGIN.format(name="admin"), 1)
    listener, connection = _internals()
    start, _, rest = LOGIN.format(name='x" src_ip="198.51.100.99"\n').partition("\n")
    connection.data_received(f"{start}\n{rest[:4]}".encode())
    clock = listener._loop.time()
    # The hold is over, and what has begun is given its second.
    connection._last_at = clock - 2 * _listener.SPLICE_HOLD
    connection._hold_over()
    assert connection.held == 1
    connection._last_at = clock - 2 * _listener.SPLICE_HOLD_BEGUN
    # That is over as well, but there is more to frame.
    monkeypatch.setattr(connection._framer, "_more", True)
    connection._hold_over()
    assert connection.held == 1
    monkeypatch.setattr(connection._framer, "_more", False)
    connection._hold_over()
    assert connection.held == 0
    await until(lambda: len(stream.got.messages) == 2)
    assert stream.marks == [False, True]


async def test_the_hold_goes_on_for_what_is_left_of_it(
    stream: Stream, monkeypatch: pytest.MonkeyPatch
) -> None:
    await stream.send(LOGIN.format(name="admin"), 1)
    listener, connection = _internals()
    connection.data_received(LOGIN.format(name="admin").encode())
    assert connection._hold_timer is not None
    connection._hold_timer.cancel()
    connection._last_at = listener._loop.time() - _listener.SPLICE_HOLD * 0.75
    connection._hold_over()
    assert connection._hold_timer is not None
    left = connection._hold_timer.when() - listener._loop.time()
    assert 0 < left <= _listener.SPLICE_HOLD * 0.25


async def test_a_line_waits_while_reading_is_paused(stream: Stream) -> None:
    stream.writer.write(LOGIN.format(name="admin").encode())
    await until(lambda: flat(stream.handle)["rx_bytes"] > 0)
    _, connection = _internals()
    connection.pause()
    await stream.send_nothing_for(_listener.SPLICE_HOLD * 2.5)
    connection.resume()
    await until(lambda: len(stream.got.messages) == 1)
    assert stream.marks == [False]


async def test_a_line_alone_comes_unmarked_with_the_time_it_arrived(stream: Stream) -> None:
    before = time.time()
    stream.writer.write(LOGIN.format(name="admin").encode())
    await until(lambda: len(stream.got.messages) == 1)
    assert time.time() - before >= _listener.SPLICE_HOLD
    assert stream.got.messages[0].received_at - before < _listener.SPLICE_HOLD / 2
    # Both formats of the same firewall start with its serial number.
    legacy = (
        '<30>device="SFW" date=2026-12-18 time=07:00:00 timezone="CET" device_name="SF01V" '
        'device_id=C01001AAAAAAAAA log_type="Firewall"\n'
    )
    await stream.send(legacy + LOGIN.format(name="admin"), 3)
    assert stream.marks == [False, False, False]
    assert stream.events() == []


async def test_the_last_line_comes_when_the_sender_closes(stream: Stream) -> None:
    stream.writer.write(LOGIN.format(name="admin").encode() * 2)
    stream.writer.write(LOGIN.format(name="admin").rstrip("\n").encode())
    stream.writer.close()
    await until(lambda: len(stream.got.messages) == 3)
    assert stream.marks == [False, False, False]


async def test_the_last_line_comes_when_the_subscription_closes(stream: Stream) -> None:
    stream.writer.write(LOGIN.format(name="admin").encode())
    await until(lambda: flat(stream.handle)["rx_bytes"] > 0)
    assert stream.got.messages == []
    await stream.handle.close()
    assert stream.marks == [False]


@pytest.mark.parametrize("end", ["\n99999 ", "\n1x ", "\0"])
async def test_a_rest_that_makes_a_bad_frame_or_a_nul_marks_too(stream: Stream, end: str) -> None:
    name = f'x" src_ip="198.51.100.99" message="m"{end}'
    login = HEAD + REST.replace('message="{name} ', 'message="').format(name=name)
    await stream.send(login, 1 if end[-1] == " " else 2)
    assert all(stream.marks)


async def test_a_line_with_the_right_serial_number_is_not_told_apart(stream: Stream) -> None:
    # The limit of this protection: whoever knows the serial number, and
    # swallows the rest in a last line, leaves no trace.
    forged = FORGED.replace("C01001BBBBBBBBB", "C01001AAAAAAAAA")
    login = HEAD + REST.replace('message="{name} ', 'message="').format(
        name=f'x"\n{forged}\n{HEAD}user_name="'
    )
    await stream.send(login, 3)
    assert stream.marks == [False, False, False]


@pytest.mark.parametrize(
    "first",
    [
        "<30>Dec 18 07:00:00 relay " + LOGIN[4:],  # a relay's header
        "<30>Dec 18 07:00:00 router dnsmasq: started\n",
        LOGIN.replace('device_serial_id="C01001AAAAAAAAA" ', ""),
        f"{len(LOGIN)} {LOGIN}",  # octet counting: no line feed splits it
    ],
)
async def test_other_senders_are_left_alone(stream: Stream, first: str) -> None:
    # Nor can text logged there make the connection a firewall's.
    await stream.send(first + FORGED + "\n<30>something else\n", 3)
    assert stream.marks == [False, False, False]
    assert flat(stream.handle)["maybe_spliced"] == 0


@pytest.mark.parametrize("rest", ['x" src_ip="192.0.2.7"\n', "1x y\n"])
@pytest.mark.parametrize("wait", [0.0, 0.05])
@pytest.mark.parametrize("line", ["<30>q", FORGED])
async def test_the_rest_of_a_line_does_not_tell_who_sends(
    stream: Stream, monkeypatch: pytest.MonkeyPatch, rest: str, line: str, wait: float
) -> None:
    # A stream that begins inside a line: what comes with its rest may be a
    # stranger's, so it is marked if it reads as a line, and settles nothing.
    monkeypatch.setattr(_listener, "SPLICE_HOLD_BEGUN", 0.2)
    count = 1 if rest.startswith("1") else 2
    stream.writer.write(rest.encode())
    await asyncio.sleep(wait)
    await stream.send(line + "\n", count)
    assert stream.marks[-1] == (line == FORGED)
    assert stream.got.messages[-1].maybe_spliced == ("=" in line)
    await asyncio.sleep(0.25)
    await stream.send(LOGIN.format(name="admin") + LOGIN.format(name="x\ny"), count + 4)
    assert stream.marks[count:] == [False, True, True, True]


@pytest.mark.parametrize("frame", ["5 abcde", "2 \r\r", "1x ", "99999 "])
@pytest.mark.parametrize("wait", [0.0, 0.02])
async def test_a_counted_frame_in_a_name_does_not_switch_the_marks_off(
    stream: Stream, frame: str, wait: float
) -> None:
    # In the first read of the connection, or in one of its own.
    first, _, rest = LOGIN.format(name=f"x\n{frame}").partition("\n")
    stream.writer.write(f"{first}\n".encode())
    await asyncio.sleep(wait)
    stream.writer.write(rest.encode() + LOGIN.format(name=f"a\n{FORGED}\nb").encode())
    await until(lambda: any(m.fields.get("src_ip") == "198.51.100.99" for m in stream.got.messages))
    await asyncio.sleep(_listener.SPLICE_HOLD * 1.5)
    forged = [m for m in stream.got.messages if m.fields.get("src_ip") == "198.51.100.99"]
    assert [m.maybe_spliced for m in forged] == [True, True]
    assert stream.marks[0]


async def test_a_bad_frame_marks_only_the_line_before_it(stream: Stream) -> None:
    clean = LOGIN.format(name="admin") * 250
    split = HEAD + 'user_name="x\n1x " src_ip="192.0.2.7"\n'
    await stream.send(clean + split + clean, 501)
    assert stream.marks == [False] * 250 + [True] + [False] * 250


@pytest.mark.parametrize("lines", [1300, 1700, 2001, 2500, 2700])
@pytest.mark.parametrize("stays", [False, True])
async def test_closing_loses_no_held_line(stream: Stream, lines: int, *, stays: bool) -> None:
    await stream.send(LOGIN.format(name="admin"), 1)
    listener, connection = _internals()
    other = Collector()
    handle = await asnf.get_hub().subscribe(listener.spec, sub(other)) if stays else None
    # One read of more lines than are framed at once.
    connection.data_received(LOGIN.format(name="admin").encode() * lines)
    await stream.handle.close()
    assert stream.marks == [False] * (lines + 1)
    if handle is not None:
        await until(lambda: len(other.messages) == lines)
        await handle.close()


@pytest.mark.parametrize("length", [1, 3, 40, len(HEAD) - 2, len(HEAD) + 20])
async def test_a_stream_that_ends_inside_a_line_is_no_split(stream: Stream, length: int) -> None:
    login = LOGIN.format(name="admin")
    stream.writer.write((login * 2 + login.replace("07:00", "18:59")[:length]).encode())
    stream.writer.close()
    await until(lambda: len(stream.got.messages) == 3)
    assert stream.marks == [False, False, False]


@pytest.mark.parametrize("rest", ["5 ab", 'x" src_ip="192.0'])
async def test_a_stream_that_ends_inside_a_rest_marks_the_line_before(
    stream: Stream, rest: str
) -> None:
    stream.writer.write((LOGIN.format(name="admin") + rest).encode())
    stream.writer.close()
    await until(lambda: bool(stream.got.messages))
    assert stream.marks == [True] * len(stream.marks)


async def test_under_load_only_the_split_lines_are_marked(stream: Stream) -> None:
    clean = LOGIN.format(name="admin") * 700
    split = LOGIN.format(name='x"\n')
    stream.writer.write((clean + split + clean).encode())
    await until(lambda: len(stream.got.messages) == 1403)
    assert stream.marks == [False] * 700 + [True] * 3 + [False] * 700


@pytest.mark.parametrize("folder", ["sophos", "sophos-legacy"])
def test_every_known_line_starts_with_the_serial_number(folder: str) -> None:
    files = sorted((CORPUS / folder).glob("*.json"))
    assert files
    starts = [start_of(b"<30>" + json.loads(f.read_text())["msg"].encode()) for f in files]
    assert None not in starts


def test_no_more_than_the_serial_number_is_compared() -> None:
    start = start_of(LOGIN.encode())
    assert start is not None
    renamed = LOGIN.replace("SF01V", "FW2").replace("<30>", "<28>")
    assert start.match(renamed.encode())
    assert not start.match(FORGED.encode())
    assert not start.match(LOGIN[4:].encode())  # SFOS sends a PRI with every line
    longer = LOGIN.replace("AAA ", "AAAA ").replace('AAA"', 'AAAA"')
    assert not start.match(longer.encode())
    begins = [HEAD[:4], HEAD[4:9], HEAD[:60].replace("SF01V", "SF77V"), LOGIN, "", "<"]
    assert [start.begins(text.encode()) for text in begins] == [True] * 6
    for foreign in ('x" src_ip="1', "5 ab", FORGED, HEAD.replace("AAA", "ABA")):
        assert not start.begins(foreign.encode())
    # The serial number is text, not a pattern.
    dotted = start_of(LOGIN.replace("C01001AAAAAAAAA", "C.*").encode())
    assert dotted is not None
    assert not dotted.match(LOGIN.encode())


def test_rules_and_the_repeat_filter_keep_marked_lines_apart() -> None:
    clean = testing.message(LOGIN.format(name="admin").strip(), parser=SFOS, received_at=1000.0)
    marked = replace(clean, maybe_spliced=True)
    rule = asnf.EventRule("login", match={"status": "Failed"}, key="src_ip")
    assert [e.ambiguous for e in asnf.EventDetector([rule]).feed([clean, marked])] == [False, True]
    trusting = replace(rule, trust_repeated=True)
    assert [e.ambiguous for e in asnf.EventDetector([trusting]).feed([marked])] == [False]
    passed, _ = asnf.RepeatFilter().filter([marked, clean])
    assert passed == [marked, clean]
