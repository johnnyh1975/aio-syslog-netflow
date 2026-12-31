"""Ready-made settings for what a Proxmox VE host logs: fields worth summing
per window, fields that differ on every repeat, and event rules.
They follow Proxmox's source; ``CHECKED`` names those that lines of real hosts
confirmed (tests/corpus/proxmox).
"""

from __future__ import annotations

import re
from typing import Final

from .._events import EventRule
from .._presets import MEMORY_RULE, SSH_RULES, device, device_interface, device_user
from .._syslog.message import SyslogMessage


def link_state(message: SyslogMessage) -> str:
    """ "up" or "down"."""
    return message.fields["event"].removeprefix("link_")


def device_guest(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<number of the guest>``, without a number for
    a whole backup job."""
    return f"{device(message)}/{message.fields.get('guest_id', '')}"


def device_target_user(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<user whose password it is>``."""
    return f"{device(message)}/{message.fields['target_user']}"


def console(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<user>/<number of the guest>``, without a
    number for the shell of the host."""
    return f"{device_user(message)}/{message.fields.get('guest_id', '')}"


def disk_problem(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<disk>/<problem>``."""
    fields = message.fields
    return f"{device(message)}/{fields['disk']}/{fields['problem']}"


def pool_disk(message: SyslogMessage) -> str:
    """``<sender>/<host name>/<pool>/<disk>``."""
    fields = message.fields
    return f"{device(message)}/{fields.get('pool', '')}/{fields.get('disk', '')}"


#: For :class:`SyslogAggregator`: what happened, and where.
FIELDS: Final = ("event", "action", "task", "guest_id", "chain", "protocol")

#: For :class:`RepeatFilter`: what changes when the same packet is sent
#: again. The source port stays in: another one is another connection.
REPEAT_IGNORE: Final = ("ip_id", "flow_label", "tcp_seq", "tcp_ack", "tcp_window", "icmp_seq")

RULES: Final = (
    # Packets the firewall dropped or rejected, per source address, also
    # what a guest may not send. Needs a log level on the firewall.
    EventRule(
        "denied_traffic",
        match={"action": re.compile(r"\A(?:block|reject)\Z")},
        key="src_ip",
        count=20,
        within=60,
        cooldown=600,
        max_per_minute=10,
    ),
    *SSH_RULES,
    # Somebody sent the login form of the web interface, per address. The line
    # does not say who, nor whether it was refused.
    EventRule(
        "web_login_form",
        match={"event": "web_login_form"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # Somebody has a session there, once a day per device and user: an open
    # page logs the same line every 15 minutes.
    EventRule(
        "web_session",
        match={"event": "web_session", "user": re.compile(r"\S")},
        key=device_user,
        cooldown=86400,
        max_per_minute=10,
    ),
    # Somebody signed in through OpenID, per device and user.
    EventRule(
        "web_login",
        match={"event": "web_login"},
        key=device_user,
        cooldown=300,
        max_per_minute=10,
    ),
    # A refused login there, per address.
    EventRule(
        "web_login_failed",
        match={"event": "web_login_failed"},
        key="src_ip",
        cooldown=300,
        max_per_minute=10,
    ),
    # Somebody changed the settings of a guest.
    EventRule(
        "config_change",
        match={"event": "config_change"},
        key=device_user,
        cooldown=60,
        max_per_minute=10,
    ),
    EventRule(
        "password_change",
        match={"event": "password_change"},
        key=device_target_user,
        cooldown=60,
        max_per_minute=10,
    ),
    # A guest and its disks are gone.
    EventRule(
        "guest_deleted",
        match={"event": "task_ended", "task": re.compile(r"\A(?:qm|vz)destroy\Z")},
        key=device_guest,
        cooldown=60,
        max_per_minute=10,
    ),
    # Somebody opened the console of a guest or the shell of the host.
    EventRule(
        "console_opened",
        match={
            "event": "task_started",
            "task": re.compile(r"\A(?:vncproxy|vncshell|spiceproxy|spiceshell)\Z"),
        },
        key=console,
        cooldown=300,
        max_per_minute=10,
    ),
    EventRule(
        "backup_failed",
        match={"event": "backup_failed"},
        key=device_guest,
        cooldown=300,
        max_per_minute=20,
    ),
    # A disk fails or is about to. The host says it again at every check, so
    # once a day per disk and problem, but at once when the number changes.
    EventRule(
        "disk_problem",
        match={"event": "disk_problem"},
        key=disk_problem,
        state="count",
        cooldown=86400,
        max_per_minute=20,
    ),
    # A disk of a ZFS pool going or coming back, or errors on it. Errors come
    # as many lines at once and have no state, so they wait for the cooldown.
    EventRule(
        "zfs_status",
        match={"event": re.compile(r"\Azfs_(?:disk_state|error)\Z")},
        key=pool_disk,
        state="disk_state",
        cooldown=3600,
        max_per_minute=60,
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
    MEMORY_RULE,
)

#: The rules whose lines real hosts sent, with Proxmox VE 9.3.
CHECKED: Final = frozenset(
    {
        "console_opened",
        "disk_problem",
        "guest_deleted",
        "interface_status",
        "ssh_login",
        "web_login_form",
        "web_session",
    }
)
