"""What a Proxmox VE host logs: logins to its web interface, tasks and who
started them, changed settings, backups and the packets of its firewall. Disks
that fail (:mod:`.disks`), SSH logins (:mod:`.._sshd`), links and programs
killed for want of memory (:mod:`.._linux_kernel`) are those of any Linux.

The daemons write to the journal, which rsyslog forwards::

    pvedaemon[9]: authentication failure; rhost=::ffff:192.0.2.7 user=root@pam msg=...
    pvedaemon[9]: <root@pam> successful auth for user 'root@pam'
    pvedaemon[9]: <root@pam> end task UPID:pve:0001A2B3:0123ABCD:69536F00:qmstart:101:root@pam: OK
    pvescheduler[9]: ERROR: Backup of VM 101 failed - ...

The firewall and the web server write files of their own, which rsyslog reads
under a name docs/proxmox.md sets (``pve-firewall``, ``pveproxy-access``)::

    pve-firewall: 101 6 tap101i0-IN 30/Dec/2026:09:00:00 +0100 policy DROP: IN=... SRC=... ...
    pveproxy-access: ::ffff:192.0.2.7 - - [30/12/2026:09:00:00 +0100] "POST /api2/..." 200 748

Each line is read only from the program that writes it, and from its start:
a user name or an error message can hold the text of any other line.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import datetime, tzinfo
from typing import Final

from .. import _linux_kernel, _sshd
from .._netfilter import read_packet
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError
from . import disks

#: Daemons and commands that start tasks, all through one function.
_TASKS: Final = (
    "pvedaemon",
    "pveproxy",
    "pvescheduler",
    "pvesh",
    "pve-guests",
    "qm",
    "qmrestore",
    "pct",
    "vzdump",
)
_PROGRAM: Final = re.compile(
    r"\A(?P<name>kernel|sshd(?:-session|-auth)?|pve-firewall|pveproxy-access|smartd|zed|"
    + "|".join(_TASKS)
    + r")(?:\[\d{1,10}\])?: ",
    re.ASCII,
)
#: How the web server and the daemons write an IPv4 address.
_MAPPED: Final = "::ffff:"
_IP: Final = r"[0-9A-Fa-f:.]{2,45}"

#: AccessControl.pm, create_ticket. The user is what somebody typed.
_REFUSED: Final = re.compile(
    rf"authentication failure; rhost=(?P<src_ip>{_IP})? user=(?P<user>[^\n]{{0,256}}?)"
    r" msg=(?P<reason>[^\n]{0,1024})",
    re.ASCII,
)
#: OpenId.pm: nobody is named.
_REFUSED_OPENID: Final = re.compile(
    rf"openid authentication failure; rhost=(?P<src_ip>{_IP})? msg=(?P<reason>[^\n]{{0,1024}})",
    re.ASCII,
)
#: Cluster.pm, log_msg(): who did it stands first.
_ACTOR: Final = re.compile(r"<(?P<user>[^\s<>]{1,128})> ", re.ASCII)
#: AccessControl.pm: also when an open page renews its session. OpenId.pm: a login.
_ACCEPTED: Final = re.compile(
    r"successful (?P<openid>openid )?auth for user '(?P<user>[^\s']{1,128})'", re.ASCII
)
_PASSWORD: Final = re.compile(
    r"changed password for user '(?P<target_user>[^\s']{1,128})'", re.ASCII
)
#: Qemu.pm and LXC.pm. What was changed may hold secrets and is left out.
_UPDATE: Final = re.compile(r"update (?:VM|CT) (?P<guest_id>\d{1,10}): [^\n]*", re.ASCII)
#: RESTEnvironment.pm, fork_worker(), and UPID.pm.
_TASK: Final = re.compile(
    r"(?P<what>starting|end) task "
    r"(?P<upid>UPID:[A-Za-z0-9-]{1,63}:[0-9A-Fa-f]{8}:[0-9A-Fa-f]{8,9}:[0-9A-Fa-f]{8}"
    r":(?P<task>[^:\s/]{1,64}):(?P<target>[^:\s/]{0,128}):(?P<user>[^:\s/]{1,128}):)"
    r"(?: (?P<status>[^\n]{1,1024}))?",
    re.ASCII,
)
_WARNINGS: Final = re.compile(r"WARNINGS: \d{1,10}", re.ASCII)
#: VZDump.pm.
_BACKUP: Final = re.compile(
    r"INFO: Finished Backup of VM (?P<guest_id>\d{1,10}) \((?P<duration>[\d:]{1,16})\)", re.ASCII
)
_BACKUP_FAILED: Final = re.compile(
    r"ERROR: Backup (?:of VM (?P<guest_id>\d{1,10})|job) failed - (?P<reason>[^\n]{0,1024})",
    re.ASCII,
)

#: pvefw-logger.c: guest (0 is the host), level, chain, time, the rule's text.
_FIREWALL: Final = re.compile(
    r"(?P<guest_id>\d{1,10}) (?P<log_level>[0-7]) (?P<chain>[^\s:]{1,64}) "
    r"(?P<time>\d\d/[A-Z][a-z][a-z]/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}) "
    r"(?P<rule_description>(?:policy )?(?P<verdict>ACCEPT|DROP|REJECT)): (?=\S)",
    re.ASCII,
)
_VERDICTS: Final = {"ACCEPT": "allow", "DROP": "block", "REJECT": "reject"}
_DIRECTION: Final = re.compile(r"-(IN|OUT)\Z", re.ASCII | re.IGNORECASE)
#: pvefw-logger writes the offset of a fragment its own way.
_FRAGMENT: Final = " FRAG="
_MONTHS: Final = {
    name: number
    for number, name in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"), 1
    )
}

#: AnyEvent.pm, log_request(), of the calls that begin or renew a session. Only
#: the login form asks in the format "extjs" (LoginWindow.js), and then the
#: status is 200 also when refused (Standard.pm). An open page renews its session
#: in "json" (Workspace.js), in which other programs sign in, too.
_ACCESS: Final = re.compile(
    rf"(?P<src_ip>{_IP}) - \S{{1,256}} "
    r"\[(?P<time>\d\d/\d\d/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\] "
    r'"POST /api2/(?P<format>[a-z]{1,16})/access/(?:ticket|openid/login) HTTP/[\d.]{1,3}" '
    r"(?P<http_status>\d{3}) (?:\d{1,20}|-)",
    re.ASCII,
)


def parse_proxmox(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one line.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    program = _PROGRAM.match(text)
    if program is not None:
        for read in _READERS[program["name"]]:
            line = read(text[program.end() :])
            if line is not None:
                return line
    raise ParseError("not a line of a Proxmox VE host this parser reads")


def _event(event: str, **fields: str | None) -> DeviceLine:
    pairs = Pairs()
    pairs.add("event", event)
    for name, value in fields.items():
        pairs.add(name, value or "")
    return pairs.line(partial=False)


def _address(value: str | None) -> str:
    value = value or ""
    return value.removeprefix(_MAPPED) if "." in value else value


def _refused_login(text: str) -> DeviceLine | None:
    found = _REFUSED.fullmatch(text)
    if found is None:
        found = _REFUSED_OPENID.fullmatch(text)
        if found is None:
            return None
        return _event(
            "web_login_failed", src_ip=_address(found["src_ip"]), reason=found["reason"].rstrip()
        )
    # The server wrote the address. Behind it stands what was typed, and the
    # reason may repeat it: with a second " msg=" nobody knows where it ends.
    if text.count(" msg=") > 1:
        return _event("web_login_failed", src_ip=_address(found["src_ip"]))
    return _event(
        "web_login_failed",
        user=found["user"],
        src_ip=_address(found["src_ip"]),
        reason=found["reason"],
    )


def _daemon(text: str) -> DeviceLine | None:
    """What stands behind ``<who>``, which commands leave out for tasks."""
    actor = _ACTOR.match(text)
    if actor is not None:
        text = text[actor.end() :]
        if (found := _ACCEPTED.fullmatch(text)) is not None:
            return _event("web_login" if found["openid"] else "web_session", user=found["user"])
        if (found := _PASSWORD.fullmatch(text)) is not None:
            return _event("password_change", target_user=found["target_user"])
        if (found := _UPDATE.fullmatch(text)) is not None:
            return _event("config_change", user=actor["user"], guest_id=found["guest_id"])
    return _task(text, named=actor is not None)


def _task(text: str, *, named: bool) -> DeviceLine | None:
    found = _TASK.fullmatch(text)
    if found is None:
        return None
    status = found["status"]
    if found["what"] == "starting":
        if status is not None:
            return None
        event = "task_started"
    elif status is None:
        # Nodes.pm, stopping or moving all guests: the task is over, and
        # nothing says how it went. Only there nobody is named.
        if named:
            return None
        event = "task_ended"
    elif status == "OK" or _WARNINGS.fullmatch(status):
        event = "task_ended"
    else:
        event = "task_failed"
    target = found["target"]
    return _event(
        event,
        task=found["task"],
        user=found["user"],
        status=status,
        upid=found["upid"],
        **{"guest_id" if target.isdigit() else "task_target": target},
    )


def _backup(text: str) -> DeviceLine | None:
    if (found := _BACKUP.fullmatch(text)) is not None:
        return _event("backup_finished", **found.groupdict())
    if (found := _BACKUP_FAILED.fullmatch(text)) is not None:
        return _event("backup_failed", **found.groupdict())
    return None


def _firewall(text: str) -> DeviceLine | None:
    found = _FIREWALL.match(text)
    if found is None:
        return None
    pairs = Pairs()
    pairs.add("action", _VERDICTS[found["verdict"]])
    for name in ("guest_id", "log_level", "chain", "rule_description"):
        pairs.add(name, found[name])
    direction = _DIRECTION.search(found["chain"])
    if direction is not None:
        pairs.add("direction", direction[1].lower())
    packet = text[found.end() :].replace(_FRAGMENT, " FRAG:", 1)
    day, month, rest = found["time"].split("/", 2)
    return pairs.line(
        partial=read_packet(pairs, packet),
        timestamp=_time(f"{day}/{_MONTHS.get(month, 0):02}/{rest}"),
    )


def _access(text: str) -> DeviceLine | None:
    found = _ACCESS.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    pairs.add("event", "web_login_form" if found["format"] == "extjs" else "web_session")
    pairs.add("src_ip", _address(found["src_ip"]))
    pairs.add("http_status", found["http_status"])
    return pairs.line(partial=False, timestamp=_time(found["time"]))


def _time(text: str) -> datetime | None:
    try:
        return datetime.strptime(text, "%d/%m/%Y:%H:%M:%S %z")
    except ValueError:
        return None


_READERS: Final[dict[str, tuple[Callable[[str], DeviceLine | None], ...]]] = {
    **dict.fromkeys(_TASKS, (_daemon, _backup)),
    "pvedaemon": (_refused_login, _daemon, _backup),
    "pve-firewall": (_firewall,),
    "pveproxy-access": (_access,),
    "smartd": (disks.read_smartd,),
    "zed": (disks.read_zed,),
    "kernel": (_linux_kernel.read_link, _linux_kernel.read_memory),
    **dict.fromkeys(_sshd.NAMES, (_sshd.read_login,)),
}
