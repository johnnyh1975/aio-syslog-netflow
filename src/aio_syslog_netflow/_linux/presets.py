"""Ready-made settings for what a Linux firewall logs: fields worth summing
per window, fields that differ on every repeat, and event rules.
They follow the source of the systems that write the lines; none was checked
on a device here yet.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import (
    MEMORY_RULE,
    SSH_RULES,
    VPN_RULES,
    device,
    device_interface,
    device_user,
)
from .._syslog.message import SyslogMessage


def link_state(message: SyslogMessage) -> str:
    """ "up" or "down"."""
    return message.fields["event"].removeprefix("link_")


def vrrp_address(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<instance>``."""
    return f"{device(message)}/{message.fields['vrrp_instance']}"


#: For :class:`SyslogAggregator`: which rule logged, and what for.
FIELDS: Final = ("event", "action", "rule_description", "in_interface", "protocol")

#: For :class:`RepeatFilter`: what changes when the same packet is sent
#: again. The source port stays in: another one is another connection.
REPEAT_IGNORE: Final = (
    "ip_id",
    "flow_label",
    "tcp_seq",
    "tcp_ack",
    "tcp_window",
    "icmp_seq",
)

RULES: Final = (
    # Packets the firewall dropped or rejected, per source address: a scan,
    # or a misconfigured device. Needs logging on those rules. A packet of
    # the device itself has no interface it came in by.
    EventRule(
        "denied_traffic",
        match={
            "action": re.compile(r"\A(?:block|reject)\Z"),
            "in_interface": re.compile("."),
        },
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
    *SSH_RULES,
    *VPN_RULES,
    # Somebody changed the settings (EdgeOS, VyOS).
    EventRule(
        "config_change",
        match={"event": "config_change"},
        key=device_user,
        cooldown=60,
        max_per_minute=10,
    ),
    # A network card losing its cable or getting it back.
    EventRule(
        "interface_status",
        match={"event": re.compile(r"\Alink_(?:up|down)\Z")},
        key=device_interface,
        state=link_state,
        cooldown=30,
        max_per_minute=60,
    ),
    # A router taking over from the other one of a pair, or leaving to it
    # (keepalived; VRRP on VyOS and EdgeOS).
    EventRule(
        "ha_status",
        match={"event": "ha_state"},
        key=vrrp_address,
        state="ha_state",
        cooldown=30,
        max_per_minute=60,
    ),
    MEMORY_RULE,
)
