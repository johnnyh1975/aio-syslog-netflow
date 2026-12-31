# Proxmox VE

What a Proxmox VE host logs about logins, tasks, changed settings, backups,
failing disks and its firewall, and what `parsers.PROXMOX` makes of it.

The formats are read from the source of Proxmox, smartmontools and OpenZFS of
December 2026 ([references](references.md#proxmox-ve)). **Checked with lines of two hosts
with Proxmox VE 9.3.1**: tasks, consoles, a deleted container, a backup that
succeeded, the login form and the renewed sessions, SSH logins, network
cards, and a disk with unreadable sectors. Those lines came from the journal, not by syslog. Not checked on a host:
refused logins to the web interface, OpenID, changed settings and passwords,
failed backups and tasks, other problems of disks, the events of ZFS, and
packets of the firewall.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        fields = message.fields  # empty for lines the parser does not read
        if fields.get("event") == "web_login_failed":
            print(message.source, fields.get("src_ip"), fields.get("user"))

subscription = asnf.Subscription(
    "my_hypervisor", ["192.0.2.1"], on_batch, parser=parsers.PROXMOX
)
```

## Send the lines

Proxmox VE has no setting for a syslog server. It logs to the journal, which
Debian's `rsyslog` forwards. Two logs are files of their own, which
`rsyslog` has to read: the firewall's, and the web server's, the only
one that tells a login from a renewed session, and its address. **The
parser knows them by the names `pve-firewall` and `pveproxy-access`**, set here in
`/etc/rsyslog.d/10-forward.conf`:

```
module(load="imfile")
input(type="imfile" File="/var/log/pve-firewall.log" Tag="pve-firewall:"
      Facility="local3" Severity="info" freshStartTail="on" ruleset="forward")
input(type="imfile" File="/var/log/pveproxy/access.log" Tag="pveproxy-access:"
      Facility="local4" Severity="info" freshStartTail="on" ruleset="logins")

# Of the web server's log only the logins
ruleset(name="logins") {
  if $msg contains "\"POST /api2/" and ($msg contains "/access/ticket" or $msg contains "/access/openid/login") then call forward
}
ruleset(name="forward") {
  action(type="omfwd" target="192.0.2.10" port="5140" protocol="udp"
         template="RSYSLOG_ForwardFormat")
}
if $syslogseverity <= 6 then call forward
```

- Use the template `RSYSLOG_ForwardFormat`. `RSYSLOG_SyslogProtocol23Format`
  puts a space before the text, and the lines are then not read.
- Over TCP or TLS, set `queue.type="LinkedList"` and
  `queue.timeoutEnqueue="0"`, so that a receiver that is away does not slow
  down the host's own logging. For TLS, `rsyslog-openssl` and
  `StreamDriver="ossl"`, `StreamDriverMode="1"`,
  `StreamDriverAuthMode="x509/name"`, `StreamDriverPermittedPeers` (the name
  in the receiver's certificate) and `StreamDriver.CAFile`, with
  `TCP_Framing="octet-counted"`. Tried with rsyslog 8.2312 on Ubuntu.
- The firewall logs a packet only with a log level set, on the host or the
  guest under *Firewall > Options*, or on a rule.

## Fields

`parser` is `"proxmox"`. A line is read only from the program that writes it.
All other lines arrive as ordinary messages with empty `fields`, and each
counts in the subscription's `parse_errors`. Here a rising count does not
mean that something is wrong.

`guest_id` is the number of a virtual machine or container.

| `event` | Program | Fields |
|---|---|---|
| `web_session` | `pvedaemon` | `user` (`root@pam`). Somebody signed in, **or an open page renewed its session**, which it does every 15 minutes. With a second factor the line comes for the password alone, too |
| `web_login_failed` | `pvedaemon` | `src_ip`, `user`, `reason`. **Whoever tries chooses the name.** Where it makes the line ambiguous, `user` and `reason` are missing. A login by OpenID names no user |
| `web_login` | `pvedaemon` | `user`, who signed in through OpenID |
| `web_login_form` | `pveproxy-access` | `src_ip`, `http_status`. Somebody sent the login form, **successfully or not**: the status is `200` either way. A refused one also gives `web_login_failed` |
| `web_session` | `pveproxy-access` | `src_ip`, `http_status`. A session renewed by an open page, or another program that signed in with a password. Refused with `401` |
| `task_started` | `pvedaemon`, `pvescheduler`, `qm`, `pct`, `vzdump` and others | `task` (`qmstart`, `vzdestroy`, `vncproxy`, ...), `user`, `guest_id`, or `task_target` for what is no guest, and `upid`, the same at the start and the end |
| `task_ended`, `task_failed` | the same | and `status`: `OK` or `WARNINGS: 2` for the first, the error for the second. Where all guests are stopped or moved at once, `status` is missing: Proxmox does not log how it went |
| `config_change` | `pvedaemon` and others | `user`, `guest_id`. What was changed is only in the text, as it may hold secrets. Proxmox logs it for virtual machines; for containers only a resized disk |
| `password_change` | the same | `target_user`, whose password it is. Not who changed it |
| `backup_finished`, `backup_failed` | `pvescheduler`, `pvedaemon`, `vzdump` | `guest_id`, `duration` or `reason`. A whole job that failed has no `guest_id` |
| `disk_problem` | `smartd` | `disk` (`/dev/sdc`), `problem`, and `count` or `reason` where the line has one, see [below](#disks) |
| `zfs_disk_state` | `zed` | `pool`, `disk`, `disk_state`: `ONLINE`, `DEGRADED`, `FAULTED`, `OFFLINE`, `REMOVED`, `UNAVAIL` |
| `zfs_error` | `zed` | `pool`, `disk`, `problem`: the class of the ZFS event, such as `checksum`, `io`, `data` or `vdev.open_failed` |
| `login`, `login_failed`, `login_aborted` | `sshd` | as on [any Linux](linux-firewall.md#the-other-lines) |
| `link_up`, `link_down`, `out_of_memory` | `kernel` | as on [any Linux](linux-firewall.md#the-other-lines) |

**Proxmox does not log everything.** No line says that a login with a password
succeeded: a sent login form without a refusal is the closest. No line says
that somebody changed users, groups, roles or permissions.

### Disks

`smartd` asks each disk about its health, every half hour if nothing else is
set, and `zed` logs what happens to ZFS pools. **Without these two services
running, no line comes, and no event does not mean that the disks are fine.**

| `problem` of `disk_problem` | Meaning |
|---|---|
| `pending_sectors` | Sectors the disk could not read, `count` of them. Repeated at every check |
| `uncorrectable_sectors` | The same, found by the disk's own test |
| `smart_failed` | The disk itself says that it fails |
| `attribute_failed` | A value is below the maker's limit, named in `reason` |
| `self_test_failed` | A self-test found an error |
| `errors_logged` | The disk's error log has grown, to `count` |
| `too_hot` | The limit set in `smartd.conf` is reached |
| `not_readable` | `smartd` could not open the disk or read its values |

What `smartd` says about healthy disks, and slow disks (`delay`), scrubs and
other events of ZFS, are not read. `disk` is the name the host uses. After a
restart `/dev/sdc` can be another disk, and in a ZFS pool the name often holds
the disk's serial number.

### Packets

A packet of the firewall has no `event`:

```
pve-firewall: 101 6 tap101i0-IN 30/Dec/2026:09:00:00 +0100 policy DROP: IN=fwbr101i0 OUT=fwbr101i0 PHYSIN=fwln101i0 PHYSOUT=tap101i0 MAC=... SRC=192.0.2.7 DST=192.0.2.5 LEN=52 ... PROTO=TCP SPT=50000 DPT=22 ...
```

| Fields | Note |
|---|---|
| `action` | `allow`, `block` or `reject` |
| `guest_id` | `0` is the host itself |
| `chain`, `direction` | `direction` is `in` or `out`, seen from the guest or host. Missing if the chain's name does not say |
| `log_level`, `rule_description` | `rule_description` is `policy DROP` for the default, `DROP` for a rule |
| `in_interface`, `src_ip`, `dst_port`, `tcp_flags`, ... | The packet, with the same names as in [unifi.md](unifi.md#firewall-lines) |

`message.timestamp` is the time in the line for packets and `web_session`.

## Presets

`parsers.PROXMOX` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)). `rules_checked`
names the rules that lines of a real host have confirmed.

- `summary_fields` for `SyslogAggregator`: `event`, `action`, `task`,
  `guest_id`, `chain`, `protocol`
- `repeat_ignore` for `RepeatFilter`: the values that change when the same
  packet comes again
- `rules` for `EventDetector`:

| Rule | Event |
|---|---|
| `denied_traffic` | 20 dropped or rejected packets from one address within a minute, then quiet for ten minutes. Also what a guest may not send |
| `web_login_form` | Somebody sent the login form, per address, then quiet for five minutes |
| `web_session` | A user has a session, key `<sender>/<host name>/<user>`, then quiet for a day, as an open page repeats the line |
| `web_login` | A login through OpenID, same key, then quiet for five minutes |
| `web_login_failed` | A refused one, per address, then quiet for five minutes |
| `ssh_login`, `ssh_login_failed` | As for [Linux firewalls](linux-firewall.md#presets) |
| `config_change` | Changed settings of a guest, per device and user, then quiet for a minute |
| `password_change` | Per device and user whose password it is, then quiet for a minute |
| `guest_deleted` | A virtual machine or container was deleted, key `<sender>/<host name>/<guest>` |
| `console_opened` | The console of a guest or the shell of the host, key `<sender>/<host name>/<user>/<guest>`, then quiet for five minutes |
| `backup_failed` | Per device and guest, then quiet for five minutes |
| `disk_problem` | A disk fails or is about to, key `<sender>/<host name>/<disk>/<problem>`: at once when `count` changes, otherwise once a day |
| `zfs_status` | The state of a disk in a ZFS pool, or errors on it, key `<sender>/<host name>/<pool>/<disk>`: every change of state at once, errors and repeats at most once an hour |
| `interface_status` | `up` or `down` per network card, key `<sender>/<host name>/<interface>`: every change, at most 60 a minute |
| `out_of_memory` | Per device, then quiet for five minutes |
