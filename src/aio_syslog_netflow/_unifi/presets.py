"""Ready-made settings for UniFi lines: fields worth summing per window,
fields that differ on every repeat, and event rules. They follow lines
other projects publish from their gateways (UniFi Network 9.4 to 11.1);
none was checked on a device here yet.

Events are matched by their number: UniFi renamed several between
versions ("Admin Accessed UniFi Network", later "Network Accessed").
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import device, device_address
from .._syslog.message import SyslogMessage

_INTERNET: Final = {"100": "down", "107": "up"}


def threat_source(message: SyslogMessage) -> str | None:
    """Who a detected threat came from: some versions leave the address
    out and name the client's MAC address alone."""
    fields = message.fields
    return fields.get("src_ip") or fields.get("UNIFIsrcClientMac")


def internet_connection(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<connection>``: every gateway has a WAN1."""
    return f"{device(message)}/{message.fields.get('UNIFIwanId', '')}"


def internet_state(message: SyslogMessage) -> str | None:
    """ "down" or "up" for the two events about an internet connection."""
    return _INTERNET.get(message.fields.get("event_id", ""))


#: For :class:`SyslogAggregator`: what a gateway's lines are about.
FIELDS: Final = ("event_id", "action", "chain", "rule_id", "in_interface", "protocol")

#: For :class:`RepeatFilter`: what changes when the same packet is sent
#: again or the same event is reported again. The source port stays in:
#: another one is another connection.
REPEAT_IGNORE: Final = (
    "ip_id",
    "flow_label",
    "tcp_seq",
    "tcp_ack",
    "tcp_window",
    "icmp_seq",
    "UNIFIutcTime",
    "UNIFIflowStartTime",
    "UNIFIflowId",
    "UNIFIipsSessionId",
)

RULES: Final = (
    # Traffic the gateway dropped, per source address: a scan, or a
    # misconfigured device.
    EventRule(
        "denied_traffic",
        match={"action": re.compile(r"\A(?:block|reject)\Z")},
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
    # Intrusion prevention, "Threat Detected and Blocked" (201), and
    # detection alone, "Threat Detected" (200), per source.
    EventRule(
        "ips_alert",
        match={"event_id": re.compile(r"\A20[01]\Z")},
        key=threat_source,
        cooldown=300,
        max_per_minute=10,
    ),
    # Somebody opened UniFi Network, per gateway and address: an event for
    # each visit, not only for a sign-in.
    EventRule(
        "admin_access",
        match={"event_id": "544"},
        key=device_address,
        cooldown=300,
        max_per_minute=10,
    ),
    # Settings created, modified, paused, resumed or removed: every one.
    EventRule(
        "config_change",
        match={"event_id": re.compile(r"\A54[5-9]\Z")},
        key="UNIFIsettingsSection",
        max_per_minute=10,
    ),
    # An internet connection going down or coming back: a state per
    # connection, so every change arrives.
    EventRule(
        "internet_status",
        match={"event_id": re.compile(r"\A10[07]\Z")},
        key=internet_connection,
        state=internet_state,
        cooldown=30,
        max_per_minute=10,
    ),
)
