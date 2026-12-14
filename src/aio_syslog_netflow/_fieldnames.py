"""Names that rules and aggregators read from a message.

A plain name is a field the parser read (``message.fields``). A name
starting with ``@`` is the message's own attribute: ``@source`` (the
sender's address), ``@hostname``, ``@app_name``, ``@procid``,
``@msgid`` and ``@msg``. The two never collide, so a device field
called ``app_name`` (Sophos sends one) stays reachable.
"""

from __future__ import annotations

from typing import Final

from ._syslog.message import SyslogMessage
from .errors import ConfigError

#: ``@name`` -> the attribute of :class:`SyslogMessage` it reads.
ATTRIBUTES: Final = {
    f"@{name}": name for name in ("source", "hostname", "app_name", "procid", "msgid", "msg")
}


def check(name: str, what: str) -> None:
    """Raise :class:`ConfigError` for an ``@`` name that is not an attribute."""
    if name.startswith("@") and name not in ATTRIBUTES:
        known = ", ".join(ATTRIBUTES)
        raise ConfigError(what, f"{name!r}: names starting with @ are one of {known}")


def read(message: SyslogMessage, name: str, attribute: str | None) -> object:
    """The value ``name`` names; ``attribute`` is ``ATTRIBUTES.get(name)``,
    looked up once by the caller."""
    return getattr(message, attribute) if attribute is not None else message.fields.get(name)
