"""Ready-made settings for the lines of pfSense and OPNsense beyond the
firewall's: fields worth summing per window and event rules. They follow
the source of the programs and what another project found on its OPNsense;
none was checked on a device here yet.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import device, device_address
from .._syslog.message import SyslogMessage
from . import presets

_INTERFACE: Final = {
    "link_up": "up",
    "interface_up": "up",
    "link_down": "down",
    "interface_down": "down",
}
_VPN: Final = {"vpn_connected": "up", "vpn_disconnected": "down"}


def device_gateway(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<gateway>``."""
    return f"{device(message)}/{message.fields['gateway']}"


def device_interface(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<interface>``."""
    return f"{device(message)}/{message.fields['interface']}"


def interface_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _INTERFACE.get(message.fields.get("event", ""))


def carp_address(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<group>@<interface>``: two firewalls that
    share an address each have a state of their own."""
    fields = message.fields
    return f"{device(message)}/{fields['vhid']}@{fields['interface']}"


def vpn_peer(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<tunnel or user>``, the address for a client
    without a name."""
    fields = message.fields
    peer = fields.get("tunnel") or fields.get("user") or fields.get("src_ip", "")
    return f"{device(message)}/{peer}"


def vpn_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _VPN.get(message.fields.get("event", ""))


def device_user(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<user>``."""
    return f"{device(message)}/{message.fields['user']}"


#: For :class:`SyslogAggregator`: what the lines are about.
FIELDS: Final = ("event", *presets.FIELDS, "signature", "gateway")

RULES: Final = (
    *presets.RULES,
    # A gateway going down, getting worse or coming back: a state per
    # gateway, so every change arrives.
    EventRule(
        "gateway_status",
        match={"event": "gateway", "gateway_state": re.compile(".")},
        key=device_gateway,
        state="gateway_state",
        cooldown=30,
        max_per_minute=20,
    ),
    # Somebody signed in to the web interface, per device and address.
    EventRule(
        "web_login",
        match={"event": "web_login"},
        key=device_address,
        cooldown=300,
        max_per_minute=10,
    ),
    # A refused login there, per address, whatever devices it tries.
    EventRule(
        "web_login_failed",
        match={"event": "web_login_failed"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # The same for SSH.
    EventRule(
        "ssh_login",
        match={"event": "login"},
        key=device_address,
        cooldown=300,
        max_per_minute=10,
    ),
    EventRule(
        "ssh_login_failed",
        match={"event": "login_failed"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # Somebody changed the settings; not what the firewall writes there
    # itself. One form often saves several times.
    EventRule(
        "config_change",
        match={"event": "config_change", "user": re.compile(r"\A(?!\(system\))")},
        key=device_user,
        cooldown=60,
        max_per_minute=10,
    ),
    # An alert of Suricata or Snort, per source address. Priority 3 and
    # below is what networks have all day, such as packets out of order.
    EventRule(
        "ips_alert",
        match={"event": "ips_alert", "priority": re.compile(r"\A[12]\Z")},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # A VPN's tunnel or client coming or going: a state for each.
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
    # High availability (CARP): which firewall holds a shared address.
    EventRule(
        "ha_status",
        match={"event": "ha_state"},
        key=carp_address,
        state="ha_state",
        cooldown=30,
        max_per_minute=60,
    ),
    # A link or a PPPoE connection going down or coming back. A start of
    # the firewall brings one line for each.
    EventRule(
        "interface_status",
        match={"event": re.compile(r"\A(?:link|interface)_(?:up|down)\Z")},
        key=device_interface,
        state=interface_state,
        cooldown=30,
        max_per_minute=60,
    ),
    # Somebody restarts the firewall or switches it off.
    EventRule("shutdown", match={"event": "shutdown"}, key=device, cooldown=60, max_per_minute=10),
)
