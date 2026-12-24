"""Ready-made settings for OpenWrt lines: fields worth summing per
window, fields that differ on every repeat, and event rules. They follow
the source of the programs that write the lines. Rules named in CHECKED
were matched against lines of a real access point with OpenWrt 25.12
(tests/corpus/openwrt-device).
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import MEMORY_RULE, VPN_RULES, device, device_address, device_interface
from .._syslog.message import SyslogMessage

_WIFI: Final = {"AP-STA-CONNECTED": "connected", "AP-STA-DISCONNECTED": "disconnected"}
_INTERFACE: Final = {"interface_up": "up", "interface_down": "down", "interface_lost": "down"}
_WAN: Final = {"wan_online": "up", "wan_offline": "down"}


def wifi_link(message: SyslogMessage) -> str:
    """A client on one radio, ``<MAC address>@<device>/<interface>``. A
    client that moves connects to the new radio before the old one lets
    it go, so one state for the client alone would end in
    "disconnected"; the interfaces have the same names on every device."""
    fields = message.fields
    return f"{fields['client_mac']}@{device(message)}/{fields['interface']}"


def wifi_state(message: SyslogMessage) -> str | None:
    """ "connected" or "disconnected"."""
    return _WIFI.get(message.fields.get("event", ""))


def interface_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"; a lost connection is down too."""
    return _INTERFACE.get(message.fields.get("event", ""))


def wan_state(message: SyslogMessage) -> str | None:
    """ "up" or "down"."""
    return _WAN.get(message.fields.get("event", ""))


#: For :class:`SyslogAggregator`: what the lines are about.
FIELDS: Final = ("event", "module", "interface", "action", "zone", "in_interface", "protocol")

#: For :class:`RepeatFilter`: what changes when the same packet or DHCP
#: request comes again. The source port stays in: another one is
#: another connection.
REPEAT_IGNORE: Final = (
    "ip_id",
    "flow_label",
    "tcp_seq",
    "tcp_ack",
    "tcp_window",
    "icmp_seq",
    "transaction_id",
)

RULES: Final = (
    # Traffic a zone's policy dropped or rejected, per source address: a
    # scan, or a misconfigured device. Needs logging on that zone. A packet
    # of the router itself has no interface it came in by.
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
    # A Wi-Fi client coming or going: a state per client and radio, so
    # every change arrives. One access point's restart brings many.
    EventRule(
        "wifi_client",
        match={"event": re.compile(r"\AAP-STA-(?:DIS)?CONNECTED\Z"), "client_mac": re.compile(":")},
        key=wifi_link,
        state=wifi_state,
        cooldown=300,
        max_per_minute=120,
    ),
    # A network interface (wan, lan) going down or coming back. A start of
    # the device brings one line for each.
    EventRule(
        "interface_status",
        match={"event": re.compile(r"\Ainterface_(?:up|down|lost)\Z")},
        key=device_interface,
        state=interface_state,
        cooldown=30,
        max_per_minute=60,
    ),
    # An internet connection that answers no more, or again (mwan3); its
    # interface may stay up all the while.
    EventRule(
        "wan_status",
        match={"event": re.compile(r"\Awan_(?:online|offline)\Z")},
        key=device_interface,
        state=wan_state,
        cooldown=30,
        max_per_minute=20,
    ),
    # An address banIP blocked for what it tried.
    EventRule(
        "address_blocked",
        match={"event": "address_blocked"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # A radar on the channel: the radio has to leave it, and its clients
    # lose their connection.
    EventRule(
        "radar_detected",
        match={"event": "DFS-RADAR-DETECTED"},
        key=device_interface,
        cooldown=60,
        max_per_minute=10,
    ),
    *VPN_RULES,
    MEMORY_RULE,
)

#: Rules matched against lines of a real device.
CHECKED: Final = frozenset({"wifi_client", "web_login", "ssh_login", "ssh_login_failed"})
