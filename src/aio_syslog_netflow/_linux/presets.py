"""Ready-made settings for the packets a Linux firewall logs: fields worth
summing per window, fields that differ on every repeat, and an event rule.
They follow the source of the systems that write the lines; none was checked
on a device here yet.
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule

#: For :class:`SyslogAggregator`: which rule logged, and what for.
FIELDS: Final = ("action", "rule_description", "in_interface", "protocol")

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
)
