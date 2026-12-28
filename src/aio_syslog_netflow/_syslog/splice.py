"""Lines that may be text from inside another line of a Sophos firewall.

SFOS writes a user name into its lines as it was typed, quotes and line
feeds included (measured on SFOS 22.0.1 MR-1 with logins to the API). On
a TCP or TLS stream framed by line ends, such a line feed splits one real
line: the first part ends where the stranger wants it to, whole lines of
the stranger's own may follow, and the rest of the real line comes last.

What the stranger cannot do without knowing the firewall's serial number
is begin a line as the firewall does. Every line SFOS sends, in both of
its formats, starts with the same few fields, and the serial number is
one of them (all lines of the captures and of the test corpus do). So on
a connection whose first line begins that way, a line that does not begin
with the same serial number may be such text, and so may the line before
it: its end may be missing, and what stands there instead may be the
stranger's.

The serial number is no secret, only something a stranger has to find
out: this narrows the hole and does not close it.
"""

from __future__ import annotations

import re

_SERIAL = rb'[^" ]{1,64}'
#: How a line starts, with the serial number: "Standard syslog protocol"
#: and the legacy "Device standard format". The names in front of it are
#: the firewall's own (host name, model, time zone).
_START = (
    rb"<[0-9]{1,3}>(?:"
    rb'device_name="[^"]*" timestamp="[^"]*" device_model="[^"]*" device_serial_id="(%(s)s)" '
    rb'|device="[^"]*" date=[^ ]* time=[^ ]* timezone="[^"]*" device_name="[^"]*" '
    rb"device_id=(%(s)s) "
    rb")"
)
_ANY_START = re.compile(_START % {b"s": _SERIAL})


_PRI = re.compile(rb"\A<[0-9]{0,3}>?")
_DIGITS = bytes.maketrans(b"123456789", b"0" * 9)


def _shape(line: bytes) -> bytes:
    """``line`` without its PRI, every digit alike: what stays the same
    from one line of a firewall to the next, its serial number aside."""
    return _PRI.sub(b"", line, count=1).translate(_DIGITS)


class LineStart:
    """How the lines of one firewall start."""

    __slots__ = ("_pattern", "_shape")

    def __init__(self, head: bytes, serial: bytes) -> None:
        self._pattern = re.compile(_START % {b"s": re.escape(serial)})
        self._shape = _shape(head)

    def match(self, line: bytes) -> bool:
        """Whether ``line`` starts as every line of the firewall, in either format."""
        return self._pattern.match(line) is not None

    def begins(self, text: bytes) -> bool:
        """The same of a line that is still coming, or was cut off: text
        too short to tell is taken for the firewall's own if it is like
        the beginning of its lines. A stranger's text normally has come
        whole by then: the rest of the real line is sent with it."""
        shape = _shape(text)
        if len(shape) < len(self._shape):
            return self._shape.startswith(shape)
        return self.match(text)


def start_of(line: bytes) -> LineStart | None:
    """What every line of the firewall that sent ``line`` starts with;
    ``None`` if ``line`` is not one of an SFOS firewall that sends to the
    collector itself (a relay adds a header)."""
    found = _ANY_START.match(line)
    return None if found is None else LineStart(found[0], found[1] or found[2])
