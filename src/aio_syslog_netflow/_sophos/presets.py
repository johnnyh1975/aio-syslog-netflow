"""Ready-made settings for Sophos Firewall (SFOS) lines: fields worth
summing per window, fields that differ on every repeat, and event rules.

The field names are SFOS's standard format ("Standard syslog protocol");
the parser adds them to legacy lines too (see LEGACY_NAMES).
Rules marked CHECKED were matched against lines of a real SFOS 22.0.3
(tests/corpus/sophos); the others follow Sophos's log documentation and
the naming the real lines show, and are not yet checked on a device:
they are a starting point an integration may adjust.

Every rule gives at most 10 events a minute, whatever its key: keys such
as ``src_ip`` come from whoever sends the traffic. Rules keyed by the
message text have a short cooldown, so a flapping gateway is one event
per change, not one per line.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule

#: For :class:`SyslogAggregator`: what a firewall's lines are about.
FIELDS: Final = (
    "log_type",
    "log_component",
    "log_subtype",
    "severity",
    "fw_rule_id",
    "src_zone",
    "dst_zone",
)

#: For :class:`RepeatFilter`: fields that differ between repeats of the
#: same event (its own time, in either format, and SFOS's own repeat
#: count).
REPEAT_IGNORE: Final = ("timestamp", "date", "time", "log_occurrence")

_SEVERE = re.compile(r"\A(?:Emergency|Alert|Critical)\Z")

RULES: Final = (
    # Traffic the firewall dropped, per source address: a scan, or a
    # misconfigured device. CHECKED (Firewall Rule, Invalid Traffic and
    # Appliance Access lines all carry log_subtype="Denied").
    EventRule(
        "denied_traffic",
        match={"log_type": "Firewall", "log_subtype": "Denied"},
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
    # Failed logins to the admin console or API, per source address. The
    # successful line is CHECKED (log_subtype="Admin",
    # status="Successful"); the failed one is not yet.
    EventRule(
        "admin_login_failed",
        match={"log_type": "Event", "log_subtype": "Admin", "status": "Failed"},
        key="src_ip",
        count=3,
        within=300,
        cooldown=900,
        max_per_minute=10,
    ),
    # Failed user authentication (VPN, captive portal, client), per
    # source address. Not checked on a device.
    EventRule(
        "user_login_failed",
        match={"log_subtype": "Authentication", "status": "Failed"},
        key="src_ip",
        count=5,
        within=300,
        cooldown=900,
        max_per_minute=10,
    ),
    # Intrusion prevention and advanced threat protection, per source.
    # Not checked on a device.
    EventRule(
        "ips_alert", match={"log_type": "IDP"}, key="src_ip", cooldown=300, max_per_minute=10
    ),
    EventRule(
        "atp_alert", match={"log_type": "ATP"}, key="src_ip", cooldown=300, max_per_minute=10
    ),
    # A gateway going down or coming back (WAN failover), per message so
    # that down and up both arrive: log_component "Gateway", message ID
    # 17814 in the SFOS syslog guides 19.0 to 23.0. Matching "gateway" in
    # the message instead also caught IPsec errors about the remote
    # gateway. Not checked on a device.
    EventRule(
        "gateway_status",
        match={"log_type": "Event", "log_component": "Gateway"},
        key="message",
        cooldown=30,
        max_per_minute=10,
    ),
    # SD-WAN health checks (a gateway available or unavailable, SLA met
    # or not, message IDs 19021 to 19024) and route changes (19026), per
    # message; log_type "SD-WAN" in the syslog guides 19.0 to 23.0. Not
    # checked on a device.
    EventRule(
        "sdwan_status",
        match={"log_type": "SD-WAN", "log_component": re.compile(r"\A(?:Profile|Route)\Z")},
        key="message",
        cooldown=30,
        max_per_minute=10,
    ),
    # VPN tunnels and connections coming up or going down, per message,
    # by their status field: IPsec 17801/17802, SSL VPN 17824/17825,
    # L2TP and PPTP 17803 to 17806, RED 18014/18015 in the syslog guides
    # 19.0 to 23.0. WireGuard is not in the guides yet. Not checked on a
    # device.
    EventRule(
        "vpn_tunnel",
        match={
            "log_type": "Event",
            "log_component": re.compile(r"\A(?:IPSec|SSL VPN|WireGuard|L2TP|PPTP|RED)\Z"),
            "status": re.compile(r"\A(?:Established|Terminated|Connected|Disconnected)\Z"),
        },
        key="message",
        cooldown=60,
        max_per_minute=10,
    ),
    # High availability changes. Not checked on a device.
    EventRule(
        "ha_status",
        match={"log_type": "Event", "log_component": "HA"},
        key="message",
        cooldown=30,
        max_per_minute=10,
    ),
    # Anything the firewall rates Critical or worse (the severity field:
    # SFOS lines carry their own). The field is real; no real line has
    # yet had Critical or worse, so the value's spelling is unchecked
    # (real lines say "Notice" where the documentation says
    # "Notification").
    EventRule(
        "severe",
        match={"severity": _SEVERE},
        key="log_component",
        cooldown=300,
        max_per_minute=10,
    ),
)

#: Rules matched against real SFOS lines.
CHECKED: Final = frozenset({"denied_traffic"})
