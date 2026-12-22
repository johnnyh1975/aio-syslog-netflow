"""What the ready-made settings of several device parsers share."""

from __future__ import annotations

from ._syslog.message import SyslogMessage


def device(message: SyslogMessage) -> str:
    """The device a state belongs to: ``<sender>/<host name>``, as several
    may send through one relay, or the sender alone."""
    if message.hostname is None:
        return message.source
    return f"{message.source}/{message.hostname}"
