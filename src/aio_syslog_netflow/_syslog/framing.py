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
:attr:`TcpFramer.resyncs`).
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
    a large read is framed a portion at a time (see :attr:`more`).
    """

    __slots__ = (
        "_buffer",
        "_more",
        "_scanned",
        "_skip",
        "_skip_line",
        "cut",
        "max_message",
        "resyncs",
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
        #: Messages cut to ``max_message`` so far.
        self.cut = 0
        #: Bad length prefixes skipped so far.
        self.resyncs = 0

    @property
    def more(self) -> bool:
        """The last :meth:`feed` stopped at its limit: call it again (with
        no data) for the messages still buffered."""
        return self._more

    @property
    def buffered(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes, limit: int = 0) -> list[bytes]:
        """Messages completed by ``data``, in order. Empty messages are dropped.

        With ``limit``, at most that many; the rest stays buffered and
        :attr:`more` says so. Never raises for bad input and never stops:
        a bad frame is cut or skipped and counted, and framing goes on.
        """
        self._more = False
        buffer = self._buffer
        buffer += data
        messages: list[bytes] = []
        while buffer:
            if self._skip:
                skipped = min(self._skip, len(buffer))
                del buffer[:skipped]
                self._skip -= skipped
                continue
            if self._skip_line:
                if not self._skip_to_line_end():
                    break
                continue  # the line end may have been the last byte
            if limit and len(messages) >= limit:
                self._more = True
                break
            first = buffer[0]
            if first in _SEPARATORS:
                del buffer[0]
                continue
            if 0x30 <= first <= 0x39:
                try:
                    message = self._octet_counted()
                except FramingError:
                    self.resyncs += 1
                    self._skip_line = True
                    continue
            else:
                message = self._line()
            if message is None:
                break
            if message:
                messages.append(message)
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
        self._buffer.clear()
        self._scanned = self._skip = 0
        self._skip_line = self._more = False
        if skipping or not buffered:
            return None, False
        line = buffered.rstrip(_SEPARATORS)
        if 0x30 <= buffered[0] <= 0x39:
            return None, True
        if len(line) > self.max_message:
            self.cut += 1
            line = line[: self.max_message]
        return line, False

    def _skip_to_line_end(self) -> bool:
        """Drop bytes up to and with the next line feed or NUL; ``True``
        once found, ``False`` (buffer emptied) while it has not come yet."""
        buffer = self._buffer
        newline = buffer.find(b"\n")
        nul = buffer.find(b"\x00", 0, len(buffer) if newline == -1 else newline)
        end = nul if nul != -1 else newline
        if end == -1:
            buffer.clear()
            return False
        del buffer[: end + 1]
        self._skip_line = False
        return True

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
            return message
        end = space + 1 + length
        if len(buffer) < end:
            return None
        # Some senders count their trailing line feed in MSG-LEN.
        message = bytes(buffer[space + 1 : end]).rstrip(_SEPARATORS)
        del buffer[:end]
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
            # No end within the limit: cut, and skip the rest of the line.
            message = bytes(buffer[: self.max_message])
            del buffer[:window]
            self._scanned = 0
            self._skip_line = True
            self.cut += 1
            return message.rstrip(_SEPARATORS)
        self._scanned = 0
        message = bytes(buffer[:newline]).rstrip(_SEPARATORS)
        del buffer[: newline + 1]
        if len(message) > self.max_message:
            self.cut += 1
            message = message[: self.max_message]
        return message
