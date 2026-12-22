"""Ready-made settings for MikroTik lines: fields worth summing per
window, fields that differ on every repeat, and event rules. They follow
MikroTik's documentation and lines other projects publish; none was
checked on a device here yet.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import device
from .._syslog.message import SyslogMessage

_LINK: Final = {"link_up": "up", "link_down": "down"}


def device_interface(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<interface>``; the default format has no host name."""
    return f"{device(message)}/{message.fields['interface']}"


def login_source(message: SyslogMessage) -> str:
    """The address, or the MAC address of a WinBox without IP, or
    ``<sender>/<host name>/local`` for the router's own console."""
    fields = message.fields
    return (
        fields.get("src_ip")
        or fields.get("src_mac")
        or f"{device(message)}/{fields.get('service', '')}"
    )


def login_device(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<address>``: somebody who signs in to several
    routers gives an event for each."""
    fields = message.fields
    source = fields.get("src_ip") or fields.get("src_mac") or fields.get("service", "")
    return f"{device(message)}/{source}"


def device_user(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<user>``: every router has an "admin"."""
    return f"{device(message)}/{message.fields['user']}"


def link_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _LINK.get(message.fields.get("event", ""))


#: For :class:`SyslogAggregator`: what the lines are about.
FIELDS: Final = (
    "topics",
    "event",
    "chain",
    "rule_description",
    "in_interface",
    "protocol",
    "interface",
)

#: For :class:`RepeatFilter`: what changes when the same thing is
#: reported again. A packet's line has no such number.
REPEAT_IGNORE: Final = ("signal_strength",)

RULES: Final = (
    # Logged packets of rules whose log prefix begins with such a word, per
    # source address. RouterOS itself does not say what a rule did.
    EventRule(
        "denied_traffic",
        match={
            "chain": re.compile(r"\A(?!output\Z)."),  # what the router sends itself
            "rule_description": re.compile(r"\A(?:drop|block|reject|deny)", re.IGNORECASE),
            "src_ip": re.compile("."),  # not in a line cut short
        },
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
    # Somebody signed in to the router (WinBox, SSH, web, API), per router
    # and address.
    EventRule(
        "login",
        match={"event": "login"},
        key=login_device,
        cooldown=300,
        max_per_minute=10,
    ),
    # A refused login, per address, whatever routers it tries.
    EventRule(
        "login_failed",
        match={"event": "login_failed"},
        key=login_source,
        cooldown=300,
        max_per_minute=10,
    ),
    # A user changed the settings; what scripts change is left out.
    EventRule(
        "config_change",
        match={"event": "config_change", "user": re.compile(".")},
        key=device_user,
        cooldown=60,
        max_per_minute=10,
    ),
    # An interface that lost its link or got it back; a switch that starts
    # has many.
    EventRule(
        "interface_status",
        match={"event": re.compile(r"\Alink_(?:up|down)\Z")},
        key=device_interface,
        state=link_state,
        cooldown=30,
        max_per_minute=60,
    ),
    # Another DHCP server in the network; needs a DHCP alert on the router.
    EventRule(
        "unknown_dhcp_server",
        match={"event": "dhcp_unknown_server"},
        key="src_mac",
        cooldown=3600,
        max_per_minute=10,
    ),
    EventRule(
        "syn_flood",
        match={"event": "syn_flood"},
        key=device,
        cooldown=600,
        max_per_minute=10,
    ),
)
