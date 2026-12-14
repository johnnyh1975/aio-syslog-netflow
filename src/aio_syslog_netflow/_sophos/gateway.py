"""Which gateway an SFOS gateway line is about, and its state.

SFOS reports a gateway going down or coming back (WAN failover) as an
Event line of component "Gateway", message ID 17814, whose ``message``
says ``Gateway <name> is <Up|Down>`` (the samples of the SFOS syslog
guides 19.0 to 23.0). The name and the state are only in that text, so
this reads them from it. Not yet checked against lines of a device.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import NamedTuple

from .._syslog.message import SyslogMessage

_MESSAGE = re.compile(r"\AGateway (?P<name>\S(?:.{0,62}\S)?) is (?P<state>Up|Down)\Z")


class SfosGateway(NamedTuple):
    """A gateway and its state as an SFOS gateway line reports it."""

    name: str
    state: str  # "Up" or "Down"


def sfos_gateway(fields: Mapping[str, str]) -> SfosGateway | None:
    """The gateway and state of an SFOS gateway line (component
    ``Gateway``), or None for any other line or a text of another form."""
    if fields.get("log_component") != "Gateway":
        return None
    match = _MESSAGE.match(fields.get("message", ""))
    if match is None:
        return None
    return SfosGateway(match["name"], match["state"])


def gateway_state(message: SyslogMessage) -> str | None:
    """For an :class:`EventRule` state: ``Up`` or ``Down``."""
    gateway = sfos_gateway(message.fields)
    return None if gateway is None else gateway.state
