"""Ready-made settings for the lines of pfSense and OPNsense beyond the
firewall's: fields worth summing per window and event rules. They follow
the source of the programs and what another project found on its OPNsense;
none was checked on a device here yet.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import SSH_RULES, VPN_RULES, device, device_address, device_interface, device_user
from .._syslog.message import SyslogMessage
from . import presets

_INTERFACE: Final = {
    "link_up": "up",
    "interface_up": "up",
    "link_down": "down",
    "interface_down": "down",
}


def device_gateway(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<gateway>``."""
    return f"{device(message)}/{message.fields['gateway']}"


def interface_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _INTERFACE.get(message.fields.get("event", ""))


def carp_address(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<group>@<interface>``: two firewalls that
    share an address each have a state of their own."""
    fields = message.fields
    return f"{device(message)}/{fields['vhid']}@{fields['interface']}"


#: For :class:`SyslogAggregator`: what the lines are about.
FIELDS: Final = ("event", *presets.FIELDS, "signature", "gateway")

RULES: Final = (
    *presets.RULES,
    # A gateway going down, getting worse or coming back: a state per
    # gateway, so every change arrives. pfSense starts dpinger anew when the
    # connection itself came back, and that one reports only an alarm of its
    # own: the state then stays "down" until the next.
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
    *SSH_RULES,
    # Somebody changed the settings; not what is saved while nobody is
    # signed in, by the firewall or at its console: "(system)", "(root)".
    # One form often saves several times.
    EventRule(
        "config_change",
        match={"event": "config_change", "user": re.compile(r"\A(?!\(\w+\)\Z)")},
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
    *VPN_RULES,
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
