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
"""

from __future__ import annotations

from ..errors import FramingError

#: Largest message accepted, in bytes. RFC 5424 asks receivers to take at
#: least 2048; 8 KiB holds every Sophos line seen so far with room to spare.
MAX_MESSAGE = 8192

#: Digits in MSG-LEN: five cover every length up to MAX_MESSAGE and more.
_MAX_LENGTH_DIGITS = 5

_SEPARATORS = b"\r\n\x00"


def strip_datagram(data: bytes) -> bytes:
    """A UDP datagram's message without the line feed or NUL some senders append."""
    return data.rstrip(_SEPARATORS)


class TcpFramer:
    """Turns a TCP byte stream into messages; one instance per connection.

    Without a limit, the buffer never holds more than one message plus its
    length prefix (or its CR LF) between calls. With one, it also holds
    the rest of the last read until :meth:`feed` is called again, so that
    a large read is framed a portion at a time (see :attr:`more`). A
    violation is reported through :attr:`error`.
    """

    __slots__ = ("_buffer", "_error", "_more", "_scanned", "max_message")

    def __init__(self, max_message: int = MAX_MESSAGE) -> None:
        self.max_message = max_message
        self._buffer = bytearray()
        self._error: FramingError | None = None
        # How far the current line has been searched for its line feed, so
        # a long line arriving in small pieces is scanned once, not again
        # with every piece.
        self._scanned = 0
        self._more = False

    @property
    def more(self) -> bool:
        """The last :meth:`feed` stopped at its limit: call it again (with
        no data) for the messages still buffered."""
        return self._more

    @property
    def buffered(self) -> int:
        return len(self._buffer)

    @property
    def error(self) -> FramingError | None:
        """Why the stream broke, once it has; the connection should then be closed."""
        return self._error

    def feed(self, data: bytes, limit: int = 0) -> list[bytes]:
        """Messages completed by ``data``, in order. Empty messages are dropped.

        With ``limit``, at most that many; the rest stays buffered and
        :attr:`more` says so.

        Never raises for bad input. A framing violation sets :attr:`error`
        and still returns the messages completed before it, so a bad frame
        does not take the good ones of the same chunk with it. After that
        the stream position is lost: the buffer is cleared and every later
        call returns nothing.
        """
        self._more = False
        if self._error is not None:
            return []
        self._buffer += data
        messages: list[bytes] = []
        try:
            while self._buffer:
                if limit and len(messages) >= limit:
                    self._more = True
                    break
                first = self._buffer[0]
                if first in _SEPARATORS:
                    del self._buffer[0]
                    continue
                if 0x30 <= first <= 0x39:
                    message = self._octet_counted()
                else:
                    message = self._line()
                if message is None:
                    break
                if message:
                    messages.append(message)
        except FramingError as error:
            self._error = error
            self._buffer.clear()
        return messages

    def finish(self) -> tuple[bytes | None, bool]:
        """The stream has ended: ``(last line, truncated)``.

        A last line without its line feed is a message; senders such as
        ``printf ... | nc`` end that way, and rsyslog accepts it. An
        unfinished octet-counted frame cannot be, and is reported as
        truncated. The framer is empty afterwards.
        """
        buffered = bytes(self._buffer).lstrip(_SEPARATORS)
        self._buffer.clear()
        self._scanned = 0
        self._more = False
        if self._error is not None or not buffered:
            return None, False
        line = buffered.rstrip(_SEPARATORS)
        if 0x30 <= buffered[0] <= 0x39 or len(line) > self.max_message:
            return None, True
        return line, False

    def _octet_counted(self) -> bytes | None:
        space = self._buffer.find(b" ", 0, _MAX_LENGTH_DIGITS + 1)
        if space == -1:
            head = self._buffer[: _MAX_LENGTH_DIGITS + 1]
            if len(head) > _MAX_LENGTH_DIGITS or not head.isdigit():
                raise FramingError("octet-counting length is not 1 to 5 digits followed by a space")
            return None
        digits = self._buffer[:space]
        if not digits.isdigit() or digits.startswith(b"0"):
            raise FramingError("octet-counting length is not a number without leading zero")
        length = int(digits)
        if length > self.max_message:
            raise FramingError(f"announced message of {length} bytes exceeds {self.max_message}")
        end = space + 1 + length
        if len(self._buffer) < end:
            return None
        # Some senders count their trailing line feed in MSG-LEN.
        message = bytes(self._buffer[space + 1 : end]).rstrip(_SEPARATORS)
        del self._buffer[:end]
        return message

    def _line(self) -> bytes | None:
        # Room for the message, a CR and the LF.
        window = self.max_message + 2
        # A line ends at LF or at NUL; two bounded finds are about three
        # times faster than one regular expression for both.
        newline = self._buffer.find(b"\n", self._scanned, window)
        nul = self._buffer.find(b"\x00", self._scanned, window if newline == -1 else newline)
        if nul != -1:
            newline = nul
        if newline == -1:
            if len(self._buffer) >= window:
                raise FramingError(f"no line feed or NUL within {self.max_message} bytes")
            self._scanned = len(self._buffer)
            return None
        self._scanned = 0
        message = bytes(self._buffer[:newline]).rstrip(_SEPARATORS)
        if len(message) > self.max_message:
            raise FramingError(f"line longer than {self.max_message} bytes")
        del self._buffer[: newline + 1]
        return message
