"""parsers.PROXMOX: what a Proxmox VE host logs.

The lines follow the source that writes them (docs/references.md, Proxmox VE);
those of real hosts are in test_proxmox_host_lines.py."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

PROXMOX = parsers.PROXMOX
RECEIVED = datetime(2026, 12, 30, 9, tzinfo=UTC).timestamp()
HEAD = "<30>2026-12-30T09:00:00.123456+01:00 pve "
UPID = "UPID:pve:0001A2B3:0123ABCD:69536F00"
WHEN = "30/Dec/2026:09:00:00 +0100"
CET = timezone(timedelta(hours=1))


def read(text: str) -> asnf.SyslogMessage:
    return testing.message(HEAD + text, parser=PROXMOX, received_at=RECEIVED)


def fired(*texts: str) -> list[tuple[str, str | None]]:
    found = asnf.EventDetector(PROXMOX.rules).feed([read(text) for text in texts])
    return [(event.rule, event.key) for event in found]


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        (
            "pvedaemon[9]: authentication failure; rhost=::ffff:192.0.2.7 user=root@pam "
            "msg=Authentication failure",
            {
                "event": "web_login_failed",
                "user": "root@pam",
                "src_ip": "192.0.2.7",
                "reason": "Authentication failure",
            },
        ),
        (
            "pvedaemon[9]: authentication failure; rhost=2001:db8::7 user=eve@pve "
            "msg=no such user ('eve@pve')",
            {
                "event": "web_login_failed",
                "user": "eve@pve",
                "src_ip": "2001:db8::7",
                "reason": "no such user ('eve@pve')",
            },
        ),
        (
            "pvedaemon[9]: authentication failure; rhost= user=root@pam msg=x",
            {"event": "web_login_failed", "user": "root@pam", "reason": "x"},
        ),
        (
            "pvedaemon[9]: openid authentication failure; rhost=192.0.2.7 msg=no such realm",
            {"event": "web_login_failed", "src_ip": "192.0.2.7", "reason": "no such realm"},
        ),
        (
            "pvedaemon[9]: <root@pam> successful auth for user 'admin@pve'",
            {"event": "web_session", "user": "admin@pve"},
        ),
        (
            "pvedaemon[9]: <root@pam> successful openid auth for user 'admin@sso'",
            {"event": "web_login", "user": "admin@sso"},
        ),
        (
            "pvedaemon[9]: <root@pam> changed password for user 'admin@pve'",
            {"event": "password_change", "target_user": "admin@pve"},
        ),
        (
            "pvedaemon[9]: <admin@pve> update VM 101: -cipassword secret -memory 8192",
            {"event": "config_change", "user": "admin@pve", "guest_id": "101"},
        ),
        (
            "pvedaemon[9]: <admin@pve> update CT 107: resize --disk rootfs --size 8G",
            {"event": "config_change", "user": "admin@pve", "guest_id": "107"},
        ),
        (
            f"pvedaemon[9]: <admin@pve> starting task {UPID}:qmstart:101:admin@pve:",
            {
                "event": "task_started",
                "task": "qmstart",
                "user": "admin@pve",
                "upid": f"{UPID}:qmstart:101:admin@pve:",
                "guest_id": "101",
            },
        ),
        (
            f"pvesh[9]: <root@pam!job> end task {UPID}:srvrestart:ssh:root@pam!job: OK",
            {
                "event": "task_ended",
                "task": "srvrestart",
                "user": "root@pam!job",
                "status": "OK",
                "upid": f"{UPID}:srvrestart:ssh:root@pam!job:",
                "task_target": "ssh",
            },
        ),
        # A command writes no "<who>"; a host up for over 497 days a longer start.
        (
            "qm[9]: end task UPID:pve:0001A2B3:10123ABCD:69536F00:aptupdate::root@pam: WARNINGS: 2",
            {
                "event": "task_ended",
                "task": "aptupdate",
                "user": "root@pam",
                "status": "WARNINGS: 2",
                "upid": "UPID:pve:0001A2B3:10123ABCD:69536F00:aptupdate::root@pam:",
            },
        ),
        (
            f"pvedaemon[9]: end task {UPID}:vncproxy:101:root@pam: Failed to run vncproxy.",
            {
                "event": "task_failed",
                "task": "vncproxy",
                "user": "root@pam",
                "status": "Failed to run vncproxy.",
                "upid": f"{UPID}:vncproxy:101:root@pam:",
                "guest_id": "101",
            },
        ),
        (
            "pvescheduler[9]: ERROR: Backup of VM 101 failed - exit code 32",
            {"event": "backup_failed", "guest_id": "101", "reason": "exit code 32"},
        ),
        (
            "vzdump[9]: ERROR: Backup job failed - could not get storage",
            {"event": "backup_failed", "reason": "could not get storage"},
        ),
        (
            "pvescheduler[9]: INFO: Finished Backup of VM 101 (00:01:02)",
            {"event": "backup_finished", "guest_id": "101", "duration": "00:01:02"},
        ),
        (
            "sshd-session[9]: Accepted password for root from 192.0.2.7 port 50122 ssh2",
            {
                "event": "login",
                "method": "password",
                "user": "root",
                "src_ip": "192.0.2.7",
                "src_port": "50122",
            },
        ),
        (
            "kernel: igc 0000:02:00.0 enp2s0: NIC Link is Down",
            {"event": "link_down", "interface": "enp2s0"},
        ),
        (
            "kernel: Out of memory: Killed process 12 (kvm) total-vm:1kB",
            {"event": "out_of_memory", "process": "kvm"},
        ),
    ],
)
def test_the_lines_of_a_host(text: str, fields: dict[str, str]) -> None:
    message = read(text)
    assert (message.parser, dict(message.fields)) == ("proxmox", fields)
    assert not message.fields_partial


PACKET = (
    "IN=fwbr101i0 OUT=fwbr101i0 PHYSIN=fwln101i0 PHYSOUT=tap101i0 "
    "MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC=192.0.2.7 DST=192.0.2.5 LEN=52 "
    "TOS=0x00 PREC=0x00 TTL=64 ID=1 DF PROTO=TCP SPT=50000 DPT=22 SEQ=1 ACK=0 WINDOW=1 SYN "
)


def test_a_packet_of_the_firewall() -> None:
    message = read(f"pve-firewall: 101 6 tap101i0-IN {WHEN} policy DROP: {PACKET}")
    assert dict(message.fields) == {
        "action": "block",
        "guest_id": "101",
        "log_level": "6",
        "chain": "tap101i0-IN",
        "rule_description": "policy DROP",
        "direction": "in",
        "in_interface": "fwbr101i0",
        "out_interface": "fwbr101i0",
        "physin": "fwln101i0",
        "physout": "tap101i0",
        "dst_mac": "02:00:00:00:00:01",
        "src_mac": "02:00:00:00:00:02",
        "ether_type": "0x0800",
        "src_ip": "192.0.2.7",
        "dst_ip": "192.0.2.5",
        "length": "52",
        "tos": "0x00",
        "prec": "0x00",
        "ttl": "64",
        "ip_id": "1",
        "protocol": "TCP",
        "src_port": "50000",
        "dst_port": "22",
        "tcp_seq": "1",
        "tcp_ack": "0",
        "tcp_window": "1",
        "ip_flags": "DF",
        "tcp_flags": "S",
    }
    assert not message.fields_partial
    # The line's own time, not that of the header rsyslog put before it.
    assert message.timestamp == datetime(2026, 12, 30, 9, tzinfo=CET)


@pytest.mark.parametrize(
    ("chain", "rule", "action", "direction"),
    [
        ("PVEFW-HOST-IN", "ACCEPT", "allow", "in"),
        ("tap101i0-OUT", "policy REJECT", "reject", "out"),
        ("PVEFW-smurflog", "DROP", "block", None),
    ],
)
def test_verdict_and_direction(chain: str, rule: str, action: str, direction: str | None) -> None:
    fields = read(f"pve-firewall: 0 6 {chain} {WHEN} {rule}: {PACKET}").fields
    assert (fields["action"], fields["rule_description"]) == (action, rule)
    assert (fields.get("direction"), fields["guest_id"]) == (direction, "0")


def test_a_later_fragment_has_no_ports_and_is_whole() -> None:
    packet = "IN=vmbr0 SRC=192.0.2.7 DST=192.0.2.5 LEN=52 TTL=64 ID=1 FRAG=185 PROTO=UDP "
    message = read(f"pve-firewall: 0 6 PVEFW-HOST-IN {WHEN} DROP: {packet}")
    assert message.fields["fragment"] == "185"
    assert not message.fields_partial


def test_a_packet_cut_short_is_partial() -> None:
    message = read(f"pve-firewall: 0 6 PVEFW-HOST-IN {WHEN} DROP: IN=vmbr0 SRC=192.0.2.7 ")
    assert message.fields["src_ip"] == "192.0.2.7"
    assert message.fields_partial


@pytest.mark.parametrize("when", ["30/Xyz/2026:09:00:00 +0100", "31/Feb/2026:09:00:00 +0100"])
def test_a_time_that_does_not_exist_leaves_the_header_s(when: str) -> None:
    message = read(f"pve-firewall: 0 6 PVEFW-HOST-IN {when} DROP: {PACKET}")
    assert message.fields["action"] == "block"
    assert message.timestamp == datetime(2026, 12, 30, 9, 0, 0, 123456, tzinfo=CET)


@pytest.mark.parametrize(
    ("path", "event"),
    [
        ("extjs/access/ticket", "web_login_form"),
        ("extjs/access/openid/login", "web_login_form"),
        ("json/access/ticket", "web_session"),
    ],
)
def test_the_address_of_a_login_form_and_of_a_session(path: str, event: str) -> None:
    line = (
        "pveproxy-access: ::ffff:192.0.2.7 - - [30/12/2026:08:59:58 +0100] "
        f'"POST /api2/{path} HTTP/1.1" 200 748'
    )
    message = read(line)
    assert dict(message.fields) == {"event": event, "src_ip": "192.0.2.7", "http_status": "200"}
    assert message.timestamp == datetime(2026, 12, 30, 8, 59, 58, tzinfo=CET)


@pytest.mark.parametrize(
    "text",
    [
        "pve-firewall[9]: starting server",
        f"pve-firewall: 0 5 - {WHEN} starting pvefw logger",
        "pvedaemon[9]: worker 12 started",
        "pvedaemon[9]: starting vnc proxy UPID:pve",
        f"pvedaemon[9]: <root@pam> starting task {UPID}:qmstart:101:root@pam: OK",
        f"pvedaemon[9]: <root@pam> end task {UPID}:qmstart:101:root@pam:",
        '192.0.2.7 - - [30/12/2026:08:59:58 +0100] "GET /api2/json/nodes HTTP/1.1" 200 1',
        # The words of one program in the mouth of another.
        "sshd[9]: <root@pam> successful auth for user 'root@pam'",
        "pvestatd[9]: authentication failure; rhost=192.0.2.7 user=root@pam msg=x",
        "pvescheduler[9]: authentication failure; rhost=192.0.2.7 user=root@pam msg=x",
        f"CRON[9]: pve-firewall: 0 6 PVEFW-HOST-IN {WHEN} DROP: {PACKET}",
        # Not from the start of the line.
        "pvedaemon[9]: error: <root@pam> successful auth for user 'root@pam'",
        'pveproxy-access: 192.0.2.7 - - [30/12/2026:08:59:58 +0100] "GET /pve2/ext6/ext-all.js',
    ],
)
def test_other_lines_have_no_fields(text: str) -> None:
    message = read(text)
    assert (message.parser, dict(message.fields)) == (None, {})


def test_a_typed_name_cannot_forge_address_or_user() -> None:
    """The login form takes any text for a name; the server writes the
    address before it, and the reason may repeat the name."""
    name = "root@pam msg=x rhost=198.51.100.1 user=other@pam"
    message = read(
        f"pvedaemon[9]: authentication failure; rhost=192.0.2.7 user={name} "
        f"msg=value '{name}' does not look like a valid user name"
    )
    assert dict(message.fields) == {"event": "web_login_failed", "src_ip": "192.0.2.7"}


def test_the_events() -> None:
    task = f"{UPID}:{{}}:{{}}:root@pam:"
    assert fired(
        "pvedaemon[9]: <root@pam> successful auth for user 'admin@pve'",
        "pvedaemon[9]: <root@pam> successful auth for user 'admin@pve'",
        "pvedaemon[9]: <root@pam> successful openid auth for user 'admin@sso'",
        "pveproxy-access: 192.0.2.7 - - [30/12/2026:08:59:58 +0100] "
        '"POST /api2/extjs/access/ticket HTTP/1.1" 200 748',
        "pveproxy-access: 192.0.2.7 - - [30/12/2026:08:59:58 +0100] "
        '"POST /api2/json/access/ticket HTTP/1.1" 200 748',
        "pvedaemon[9]: authentication failure; rhost=192.0.2.7 user=root@pam msg=x",
        "pvedaemon[9]: <root@pam> update VM 101: -memory 1",
        "pvedaemon[9]: <root@pam> changed password for user 'admin@pve'",
        f"pvedaemon[9]: <root@pam> starting task {task.format('qmdestroy', 105)}",
        f"pvedaemon[9]: <root@pam> end task {task.format('qmdestroy', 105)} OK",
        f"pvedaemon[9]: <root@pam> end task {task.format('vzdestroy', 106)} CT is running",
        f"pvedaemon[9]: <root@pam> starting task {task.format('vncproxy', 101)}",
        f"pvedaemon[9]: <root@pam> starting task {task.format('vncshell', '')}",
        f"pvedaemon[9]: <root@pam> starting task {task.format('qmstart', 101)}",
        "pvescheduler[9]: ERROR: Backup of VM 101 failed - x",
        "pvescheduler[9]: ERROR: Backup job failed - x",
        "sshd-session[9]: Accepted password for root from 192.0.2.7 port 50122 ssh2",
        "sshd-session[9]: Failed password for root from 192.0.2.8 port 50122 ssh2",
        "kernel: igc 0000:02:00.0 enp2s0: NIC Link is Down",
        "kernel: Out of memory: Killed process 12 (kvm) total-vm:1kB",
    ) == [
        ("web_session", "192.0.2.1/pve/admin@pve"),
        ("web_login", "192.0.2.1/pve/admin@sso"),
        ("web_login_form", "192.0.2.7"),
        ("web_login_failed", "192.0.2.7"),
        ("config_change", "192.0.2.1/pve/root@pam"),
        ("password_change", "192.0.2.1/pve/admin@pve"),
        ("guest_deleted", "192.0.2.1/pve/105"),
        ("console_opened", "192.0.2.1/pve/root@pam/101"),
        ("console_opened", "192.0.2.1/pve/root@pam/"),
        ("backup_failed", "192.0.2.1/pve/101"),
        ("backup_failed", "192.0.2.1/pve/"),
        ("ssh_login", "192.0.2.1/pve/192.0.2.7"),
        ("ssh_login_failed", "192.0.2.8"),
        ("interface_status", "192.0.2.1/pve/enp2s0"),
        ("out_of_memory", "192.0.2.1/pve"),
    ]


def test_blocked_packets_make_one_event_also_for_a_guest_that_may_not_send() -> None:
    line = f"pve-firewall: 101 6 tap101i0-OUT {WHEN} policy DROP: {PACKET}"
    assert fired(*[line] * 19) == []
    assert fired(*[line] * 20) == [("denied_traffic", "192.0.2.7")]
    allowed = f"pve-firewall: 101 6 tap101i0-OUT {WHEN} ACCEPT: {PACKET}"
    assert fired(*[allowed] * 40) == []
