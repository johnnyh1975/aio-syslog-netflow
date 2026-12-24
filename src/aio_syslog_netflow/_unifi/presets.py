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

_STATES: Final = {
    **{"100": "down", "107": "up"},  # an internet connection
    **{"512": "down", "515": "down", "513": "up", "516": "up"},  # a UniFi device, or several
    **{"520": "up", "522": "up", "521": "down", "523": "down"},  # a VPN or Teleport client
    **{"400": "connected", "412": "connected", "401": "disconnected"},  # by Wi-Fi
    **{"403": "connected", "404": "disconnected"},  # by cable
}


def threat_source(message: SyslogMessage) -> str | None:
    """Who a detected threat came from: some versions leave the address
    out and name the client's MAC address alone."""
    fields = message.fields
    return fields.get("src_ip") or fields.get("UNIFIsrcClientMac")


def internet_connection(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<connection>``: every gateway has a WAN1."""
    return f"{device(message)}/{message.fields.get('UNIFIwanId', '')}"


def unifi_device(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<MAC address>``, or the names where an event is
    about several devices."""
    fields = message.fields
    which = fields.get("UNIFIdeviceMac") or fields.get("UNIFIdeviceList", "")
    return f"{device(message)}/{which}"


def client(message: SyslogMessage) -> str:
    """``<MAC address>@<sender>/<host name>``: a client that goes from one
    site to another is known to both for a while."""
    return f"{message.fields['UNIFIclientMac']}@{device(message)}"


def vpn_client(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<VPN>/<user>``."""
    fields = message.fields
    return f"{device(message)}/{fields.get('UNIFIvpnName', '')}/{fields.get('suser', '')}"


def event_state(message: SyslogMessage) -> str | None:
    """What an event says of what it is about: "up" or "down",
    "connected" or "disconnected"."""
    return _STATES.get(message.fields.get("event_id", ""))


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
        state=event_state,
        cooldown=30,
        max_per_minute=10,
    ),
    # High latency or packet loss on it, which UniFi reports without an end.
    EventRule(
        "internet_quality",
        match={"event_id": re.compile(r"\A11[23]\Z")},
        key=internet_connection,
        cooldown=1800,
        max_per_minute=10,
    ),
    # An access point, switch or gateway going offline or coming back. UniFi
    # reports several at once by their names alone, so such an event has a
    # state of its own and leaves those of the single devices as they are.
    EventRule(
        "device_status",
        match={"event_id": re.compile(r"\A51[2356]\Z")},
        key=unifi_device,
        state=event_state,
        cooldown=30,
        max_per_minute=30,
    ),
    # Somebody touched the honeypot: a client of the network that looks around.
    EventRule(
        "honeypot",
        match={"event_id": "202", "UNIFIclientMac": re.compile(":")},
        key=client,
        cooldown=300,
        max_per_minute=10,
    ),
    # A foreign access point with the name of the own Wi-Fi.
    EventRule(
        "wifi_impersonation",
        match={"event_id": "529"},
        key="UNIFIbssid",
        cooldown=3600,
        max_per_minute=10,
    ),
    # A client of the gateway's VPN server or of Teleport.
    EventRule(
        "vpn_client",
        match={"event_id": re.compile(r"\A52[0-3]\Z")},
        key=vpn_client,
        state=event_state,
        cooldown=300,
        max_per_minute=20,
    ),
    # A client coming or going by Wi-Fi; one that roams stays connected.
    EventRule(
        "wifi_client",
        match={"event_id": re.compile(r"\A4(?:0[01]|12)\Z"), "UNIFIclientMac": re.compile(":")},
        key=client,
        state=event_state,
        cooldown=300,
        max_per_minute=120,
    ),
    # One the network has not seen before.
    EventRule(
        "new_wifi_client",
        match={"event_id": "412", "UNIFIclientMac": re.compile(":")},
        key=client,
        cooldown=3600,
        max_per_minute=30,
    ),
    # The same by cable.
    EventRule(
        "wired_client",
        match={"event_id": re.compile(r"\A40[34]\Z"), "UNIFIclientMac": re.compile(":")},
        key=client,
        state=event_state,
        cooldown=300,
        max_per_minute=120,
    ),
)
