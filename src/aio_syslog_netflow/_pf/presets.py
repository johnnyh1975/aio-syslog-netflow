"""Ready-made settings for filterlog lines: fields worth summing per
window, fields that differ on every repeat, and event rules. They follow
the format as the source of filterlog has it; none was checked on a
device yet."""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule

#: For :class:`SyslogAggregator`: what a firewall's lines are about.
FIELDS: Final = ("action", "direction", "interface", "rule_id", "protocol_id")

#: For :class:`RepeatFilter`: what changes when the same packet is sent
#: again. The source port stays in: another one is another connection.
REPEAT_IGNORE: Final = ("ip_id", "flow_label", "tcp_seq", "tcp_ack", "tcp_window", "icmp_seq")

RULES: Final = (
    # Traffic the firewall dropped, per source address: a scan, or a
    # misconfigured device. pf writes "block" for a reject too. What it
    # blocks on the way out often has the firewall's own address.
    EventRule(
        "denied_traffic",
        match={
            "action": "block",
            "direction": re.compile(r"\A(?!out\Z)"),
            "src_ip": re.compile("."),  # not in a line about a broken header
        },
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
)
