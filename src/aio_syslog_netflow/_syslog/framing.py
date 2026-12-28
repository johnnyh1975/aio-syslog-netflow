"""Splitting syslog transport units into messages.

UDP carries one message per datagram (RFC 5426). TCP carries a byte
stream in one of two framings (RFC 6587): octet counting
(``MSG-LEN SP MSG``) or a line feed after each message. Senders differ, so
the framing is detected per frame, as rsyslog does: a frame that starts
with a digit is octet-counted, anything else runs to the next line feed
or NUL. Sophos firmware 19.5 MR-3 and 20.0 GA ended messages with NUL
instead of a line feed (Sophos NC-120503); a NUL never belongs in a
line-framed message, so it ends one too.
A message without PRI that starts with a digit is therefore read as a
length, the same limitation rsyslog has.

A bad frame never ends the stream: some senders (Sophos SFOS over TLS)
do not connect again once a collector closed on them. As syslog-ng does,
a message longer than the limit is cut to it and the rest of its frame
or line is skipped; a length prefix that is no number skips to the next
line feed or NUL. Both are counted (:attr:`TcpFramer.cut`,
:attr:`TcpFramer.resyncs`, and the bytes skipped in
:attr:`TcpFramer.skipped`).

Octet-counted senders (RFC 5425 over TLS) put no line feed between
frames, so a skip that waited for one would never end. Once a connection
has sent an octet-counted frame, a skip also ends at the next frame
start (``MSG-LEN SP <PRI>``). Text there that starts with neither a
digit nor ``<`` and has no line end within the limit (the rest of a
frame whose length was miscounted) is skipped the same way instead of
being cut and read as a line; text with a line end stays a line, so
senders that mix both framings keep working.
"""

from __future__ import annotations

import re

from ..errors import FramingError

#: Largest message accepted, in bytes. RFC 5424 asks receivers to take at
#: least 2048; 8 KiB holds every Sophos line seen so far with room to spare.
MAX_MESSAGE = 8192

#: Digits in MSG-LEN: five cover every length up to MAX_MESSAGE and more.
_MAX_LENGTH_DIGITS = 5

_SEPARATORS = b"\r\n\x00"
#: Where an octet-counted frame could start: a length, a space, a PRI.
#: Not after a digit, so that "123456 <14>" is not read as "23456 <14>".
_FRAME_START = re.compile(rb"(?<![0-9])[1-9][0-9]{0,4} <[0-9]{1,3}>")
_PRI_START = 0x3C  # "<"
#: The first line feed or NUL: a skip ends there, and is searched no further.
_LINE_END = re.compile(rb"[\n\x00]")
#: On an octet-counted connection a skip also ends at a frame start:
#: whichever comes first, found in one search.
_SKIP_END_OCTETS = re.compile(rb"(?P<end>[\n\x00])|" + _FRAME_START.pattern)
#: The first byte that is not a separator: a run of them is dropped at once.
_NOT_SEPARATOR = re.compile(rb"[^\r\n\x00]")
#: Steps (messages, separator runs, bad frames, skips) per message of the
#: limit that one :meth:`TcpFramer.feed` may take: empty frames and bad
#: frames produce no message, but take time all the same.
STEPS_PER_MESSAGE = 4


class CutMessage(bytes):
    """A message cut to the limit: the rest of its frame or line is gone,
    so what a parser reads from it may be incomplete."""

    __slots__ = ()


def strip_datagram(data: bytes) -> bytes:
    """A UDP datagram's message without the line feed or NUL some senders append."""
    return data.rstrip(_SEPARATORS)


class TcpFramer:
    """Turns a TCP byte stream into messages; one instance per connection.

    Without a limit, the buffer never holds more than one message plus its
    length prefix (or its CR LF) between calls. With one, it also holds
    the rest of the last read until :meth:`feed` is called again, so that
    a large read is framed a portion at a time (see :attr:`more`).
    """

    __slots__ = (
        "_buffer",
        "_more",
        "_lines",
        "_octets",
        "_scanned",
        "_skip",
        "_skip_line",
        "_skip_to_lf",
        "breaks",
        "cut",
        "first_by_line",
        "max_message",
        "resyncs",
        "skipped",
    )

    def __init__(self, max_message: int = MAX_MESSAGE) -> None:
        self.max_message = max_message
        self._buffer = bytearray()
        # How far the current line has been searched for its line feed, so
        # a long line arriving in small pieces is scanned once, not again
        # with every piece.
        self._scanned = 0
        self._more = False
        # Bytes of a cut octet-counted frame still to skip.
        self._skip = 0
        # The rest of a cut line, or of a bad frame, is skipped up to the
        # next line feed or NUL.
        self._skip_line = False
        # The line skipped is one that began with digits: it ends at its
        # line feed or NUL, not at a frame start inside it.
        self._skip_to_lf = False
        #: Messages cut to ``max_message`` so far.
        self.cut = 0
        #: Bad frames skipped so far.
        self.resyncs = 0
        #: Bytes skipped so far: the rest of cut messages and bad frames.
        self.skipped = 0
        #: Whether the first message was framed by its line end; None before it.
        self.first_by_line: bool | None = None
        #: Where the last :meth:`feed` skipped bad frames: after how many
        #: of the messages it returned.
        self.breaks: list[int] = []
        # The sender has used octet counting on this connection.
        self._octets = False
        # The sender has framed a message by its line end on this
        # connection. A line of such a sender that starts with digits is
        # taken for a length only if it is a whole, plausible frame (see
        # _looks_counted): text the device logged (a user name of "x", a
        # line feed, then "99999 ") must not make the next 99,999 bytes of
        # its real lines one frame, cut and skipped.
        self._lines = False

    @property
    def more(self) -> bool:
        """The last :meth:`feed` stopped at its limit: call it again (with
        no data) for the messages still buffered."""
        return self._more

    @property
    def buffered(self) -> int:
        return len(self._buffer)

    def begun(self) -> bytes | None:
        """What has come of the next message, if anything."""
        if self._skip_line or self._skip:
            return None  # the rest of the last one
        return bytes(self._buffer).lstrip(_SEPARATORS) or None

    def feed(self, data: bytes, limit: int = 0) -> list[bytes]:
        """Messages completed by ``data``, in order. Empty messages are dropped.

        With ``limit``, at most that many, and at most
        ``STEPS_PER_MESSAGE * limit`` steps of any kind (an empty frame or a
        bad one is a step too, so a stream of them is also framed a portion
        at a time); the rest stays buffered and :attr:`more` says so. Never
        raises for bad input and never stops: a bad frame is cut or skipped
        and counted, and framing goes on.
        """
        self._more = False
        buffer = self._buffer
        buffer += data
        messages: list[bytes] = []
        steps = 0
        max_steps = STEPS_PER_MESSAGE * limit
        resyncs = self.resyncs
        self.breaks = []
        while buffer:
            if self.resyncs != resyncs:
                resyncs = self.resyncs
                self.breaks.append(len(messages))
            if limit and (len(messages) >= limit or steps >= max_steps):
                self._more = True
                break
            steps += 1
            if self._skip:
                skipped = min(self._skip, len(buffer))
                del buffer[:skipped]
                self._skip -= skipped
                self.skipped += skipped
                continue
            if self._skip_line:
                if not self._skip_to_line_end():
                    break
                continue  # the line end may have been the last byte
            first = buffer[0]
            if first in _SEPARATORS:
                found = _NOT_SEPARATOR.search(buffer)
                del buffer[: len(buffer) if found is None else found.start()]
                continue
            by_line = not 0x30 <= first <= 0x39
            if not by_line:
                try:
                    if self._lines:
                        counted = self._looks_counted()
                        if counted is None:
                            break  # the rest of the frame, or the line end, has not come
                        if not counted:
                            # A line that starts with digits: skipped to
                            # its own end, which _looks_counted has seen. A
                            # search for the next frame start would find
                            # this one again.
                            found = _LINE_END.search(buffer)
                            self.resyncs += 1
                            if found is None:
                                # Its end has not come yet.
                                self.skipped += len(buffer)
                                buffer.clear()
                                self._skip_line = self._skip_to_lf = True
                                break
                            self.skipped += found.end()
                            del buffer[: found.end()]
                            continue
                    message = self._octet_counted()
                except FramingError:
                    self.resyncs += 1
                    self._skip_line = True
                    continue
            else:
                message = self._line()
                self._lines |= bool(message)
            if message is None:
                break
            if message:
                messages.append(message)
                if self.first_by_line is None:
                    self.first_by_line = by_line
        if self.resyncs != resyncs:
            self.breaks.append(len(messages))
        return messages

    def finish(self) -> tuple[bytes | None, bool]:
        """The stream has ended: ``(last line, truncated)``.

        A last line without its line feed is a message; senders such as
        ``printf ... | nc`` end that way, and rsyslog accepts it. A last
        line over the limit is cut (and counted in :attr:`cut`). An
        unfinished octet-counted frame cannot be a message, and is reported
        as truncated. The framer is empty afterwards.
        """
        buffered = bytes(self._buffer).lstrip(_SEPARATORS)
        skipping = self._skip_line or self._skip
        if skipping:
            # What was kept for a frame start that never came is skipped
            # too, so the count does not depend on how reads split it.
            self.skipped += len(self._buffer)
        self._buffer.clear()
        self._scanned = self._skip = 0
        self._skip_line = self._skip_to_lf = self._more = self._octets = False
        if skipping or not buffered:
            return None, False
        line = buffered.rstrip(_SEPARATORS)
        if 0x30 <= buffered[0] <= 0x39:
            return None, True
        if len(line) > self.max_message:
            self.cut += 1
            line = CutMessage(line[: self.max_message])
        return line, False

    def _skip_to_line_end(self) -> bool:
        """Drop bytes up to and with the next line feed or NUL, or up to
        the next frame start on an octet-counted connection; ``True`` once
        found, ``False`` while it has not come yet (the buffer is emptied,
        but for what could be the beginning of a frame start)."""
        buffer = self._buffer
        # One search that stops at the first line end (or frame start): a
        # NUL early and a line feed far away must not cost a scan of the
        # whole buffer per skip.
        if self._octets and not self._skip_to_lf:
            found = _SKIP_END_OCTETS.search(buffer)
            # A bad frame never matches where it starts: it would be a good one.
            if found is not None and found.group("end") is None:
                self.skipped += found.start()
                del buffer[: found.start()]
                self._skip_line = False
                return True
        else:
            found = _LINE_END.search(buffer)
        end = -1 if found is None else found.start()
        if end == -1:
            # A frame start cut by the read: its first bytes are kept.
            keep = _partial_frame_start(buffer) if self._octets and not self._skip_to_lf else 0
            self.skipped += len(buffer) - keep
            del buffer[: len(buffer) - keep]
            return False
        self.skipped += end + 1
        del buffer[: end + 1]
        self._skip_line = self._skip_to_lf = False
        return True

    def _looks_counted(self) -> bool | None:
        """Whether the digits that start the buffer, on a connection that
        framed lines before, begin an octet-counted frame rather than a
        line: a frame of at most ``max_message`` bytes that holds no line
        end. A line ends at its line feed, so a
        frame that holds one (or is too long to check whole) is a line
        that began with digits, to be skipped as a bad frame
        (``framing_errors``). None while that cannot be told yet."""
        buffer = self._buffer
        space = buffer.find(b" ", 0, _MAX_LENGTH_DIGITS + 1)
        if space == -1:
            head = buffer[: _MAX_LENGTH_DIGITS + 1]
            return None if len(head) <= _MAX_LENGTH_DIGITS and head.isdigit() else True
        digits = buffer[:space]
        if not digits.isdigit():
            return True  # a bad frame either way
        start = space + 1
        length = int(digits)
        if length > self.max_message:
            # Only the kept part could be checked for a line end, and the
            # rest would be dropped unseen: on a connection that framed
            # lines, so long a frame is a line that began with digits.
            return False
        end = start + length
        # Some senders count their trailing line feed in MSG-LEN: one as
        # the frame's last byte does not make it a line.
        if buffer.find(b"\n", start, end - 1) != -1 or buffer.find(b"\x00", start, end) != -1:
            return False
        return None if len(buffer) < end else True

    def _octet_counted(self) -> bytes | None:
        buffer = self._buffer
        space = buffer.find(b" ", 0, _MAX_LENGTH_DIGITS + 1)
        if space == -1:
            head = buffer[: _MAX_LENGTH_DIGITS + 1]
            if len(head) > _MAX_LENGTH_DIGITS or not head.isdigit():
                raise FramingError("octet-counting length is not 1 to 5 digits followed by a space")
            return None
        digits = buffer[:space]
        if not digits.isdigit() or digits.startswith(b"0"):
            raise FramingError("octet-counting length is not a number without leading zero")
        length = int(digits)
        if length > self.max_message:
            # Cut to the limit once that much has come; the rest is skipped.
            end = space + 1 + self.max_message
            if len(buffer) < end:
                return None
            message = bytes(buffer[space + 1 : end]).rstrip(_SEPARATORS)
            del buffer[:end]
            self._skip = length - self.max_message
            self.cut += 1
            self._octets = True
            return CutMessage(message)
        end = space + 1 + length
        if len(buffer) < end:
            return None
        # Some senders count their trailing line feed in MSG-LEN.
        message = bytes(buffer[space + 1 : end]).rstrip(_SEPARATORS)
        del buffer[:end]
        self._octets = True
        return message

    def _line(self) -> bytes | None:
        buffer = self._buffer
        # Room for the message, a CR and the LF.
        window = self.max_message + 2
        # A line ends at LF or at NUL; two bounded finds are about three
        # times faster than one regular expression for both.
        newline = buffer.find(b"\n", self._scanned, window)
        nul = buffer.find(b"\x00", self._scanned, window if newline == -1 else newline)
        if nul != -1:
            newline = nul
        if newline == -1:
            if len(buffer) < window:
                self._scanned = len(buffer)
                return None
            self._scanned = 0
            if self._octets and buffer[0] != _PRI_START:
                # No line on an octet-counted connection: the rest of a
                # frame whose length was miscounted. Skip to the next frame.
                self.resyncs += 1
                self._skip_line = True
                return b""
            # No end within the limit: cut, and skip the rest of the line.
            message = bytes(buffer[: self.max_message])
            del buffer[:window]
            self.skipped += window - self.max_message
            self._skip_line = True
            self.cut += 1
            return CutMessage(message.rstrip(_SEPARATORS))
        self._scanned = 0
        message = bytes(buffer[:newline]).rstrip(_SEPARATORS)
        del buffer[: newline + 1]
        if len(message) > self.max_message:
            self.cut += 1
            message = CutMessage(message[: self.max_message])
        return message


#: The longest beginning of a frame start: five digits, a space, "<", three digits.
_FRAME_START_HEAD = 10


def _partial_frame_start(buffer: bytearray) -> int:
    """How many bytes at the end of ``buffer`` to keep for a frame start
    that the next read completes (0 if none). A frame start follows no
    digit, so the byte before it is kept too: without it the next search
    could not tell ``123456 <14>`` (no frame start, six digits) from
    ``23456 <14>``. For the same reason a run of digits at the end is
    kept, up to one more than MSG-LEN may have: digits that the next read
    continues are no frame start either."""
    tail = bytes(buffer[-_FRAME_START_HEAD - 1 :])
    digits = len(tail) - len(tail.rstrip(b"0123456789"))
    for at in range(len(tail)):
        if at and 0x30 <= tail[at - 1] <= 0x39:  # noqa: PLR2004 -- a digit
            continue
        if _could_begin(tail[at:]):
            return len(tail) - at + (1 if at else 0)
    return min(digits, _MAX_LENGTH_DIGITS + 1)


def _could_begin(text: bytes) -> bool:
    """Whether ``text`` is a beginning of ``MSG-LEN SP <PRI>``."""
    digits = len(text) - len(text.lstrip(b"0123456789"))
    if digits == 0 or text[0] == 0x30 or digits > 5:  # noqa: PLR2004 -- MSG-LEN digits
        return False
    rest = text[digits:]
    return rest in {b"", b" ", b" <"} or (
        rest.startswith(b" <") and rest[2:].isdigit() and len(rest) <= 5  # noqa: PLR2004 -- " <" + 3
    )
