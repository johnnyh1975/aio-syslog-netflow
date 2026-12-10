"""Splitting syslog transport units into messages.

UDP carries one message per datagram (RFC 5426). TCP carries a byte
stream in one of two framings (RFC 6587): octet counting
(``MSG-LEN SP MSG``) or a line feed after each message. Senders differ, so
the framing is detected per frame, as rsyslog does: a frame that starts
with a digit is octet-counted, anything else runs to the next line feed.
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

    The buffer never holds more than one message plus its length prefix.
    Any violation raises :class:`FramingError`; the connection should then
    be closed, because the stream position is lost.
    """

    __slots__ = ("_buffer", "max_message")

    def __init__(self, max_message: int = MAX_MESSAGE) -> None:
        self.max_message = max_message
        self._buffer = bytearray()

    @property
    def buffered(self) -> int:
        return len(self._buffer)

    def feed(self, data: bytes) -> list[bytes]:
        """Messages completed by ``data``, in order. Empty messages are dropped."""
        self._buffer += data
        messages: list[bytes] = []
        while self._buffer:
            first = self._buffer[0]
            if first in _SEPARATORS:
                del self._buffer[0]
            elif 0x30 <= first <= 0x39:
                message = self._octet_counted()
                if message is None:
                    break
                messages.append(message)
            else:
                # Never empty: its first byte is not a separator.
                message = self._line()
                if message is None:
                    break
                messages.append(message)
        return messages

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
        message = bytes(self._buffer[space + 1 : end])
        del self._buffer[:end]
        return message

    def _line(self) -> bytes | None:
        newline = self._buffer.find(b"\n", 0, self.max_message + 1)
        if newline == -1:
            if len(self._buffer) > self.max_message:
                raise FramingError(f"no line feed within {self.max_message} bytes")
            return None
        message = bytes(self._buffer[:newline]).rstrip(_SEPARATORS)
        del self._buffer[: newline + 1]
        return message
