"""What the ready-made settings of several device parsers share."""

from __future__ import annotations

import re
from typing import Final

from ._events import EventRule
from ._syslog.message import SyslogMessage

_VPN: Final = {"vpn_connected": "up", "vpn_disconnected": "down"}


def device(message: SyslogMessage) -> str:
    """The device a state belongs to: ``<sender>/<host name>``, as several
    may send through one relay, or the sender alone."""
    if message.hostname is None:
        return message.source
    return f"{message.source}/{message.hostname}"


def device_address(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<address>``: somebody who signs in to several
    devices gives an event for each."""
    return f"{device(message)}/{message.fields.get('src_ip', '')}"


def device_user(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<user>``: every device has an "admin"."""
    return f"{device(message)}/{message.fields['user']}"


def device_interface(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<interface>``."""
    return f"{device(message)}/{message.fields['interface']}"


def vpn_peer(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<VPN>/<tunnel or user>``, the address for a
    client without a name. The VPN is ``ipsec`` or the program's name, which
    some systems give each OpenVPN server (``openvpn_server1``)."""
    fields = message.fields
    peer = fields.get("tunnel") or fields.get("user") or fields.get("src_ip", "")
    vpn, program = fields["vpn"], message.app_name or ""
    return f"{device(message)}/{program if program.startswith(vpn) else vpn}/{peer}"


def vpn_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _VPN.get(message.fields.get("event", ""))


#: OpenSSH's logins (:mod:`._sshd`).
SSH_RULES: Final = (
    # Somebody signed in by SSH, per device and address.
    EventRule(
        "ssh_login",
        match={"event": "login"},
        key=device_address,
        cooldown=300,
        max_per_minute=10,
    ),
    # A refused SSH login, per address, whatever devices it tries.
    EventRule(
        "ssh_login_failed",
        match={"event": "login_failed"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
)

#: What :mod:`._vpn` reads.
VPN_RULES: Final = (
    # A VPN's tunnel or client coming or going: a state for each. Clients
    # that share a name share the state, as the line of one that is lost names
    # nobody else: a user with two devices, everybody behind one IPsec
    # connection. An IPsec tunnel closed in an orderly way (vpn_closed) stays
    # "up", as one that is renewed says the same.
    EventRule(
        "vpn_tunnel",
        match={"event": re.compile(r"\Avpn_(?:dis)?connected\Z")},
        key=vpn_peer,
        state=vpn_state,
        cooldown=300,
        max_per_minute=20,
    ),
    # A refused VPN login; IPsec names the tunnel, not the address.
    EventRule(
        "vpn_login_failed",
        match={"event": "vpn_login_failed"},
        key=vpn_peer,
        cooldown=300,
        max_per_minute=10,
    ),
)

#: The kernel killed a program because the memory was full.
MEMORY_RULE: Final = EventRule(
    "out_of_memory",
    match={"event": "out_of_memory"},
    key=device,
    cooldown=300,
    max_per_minute=10,
)
