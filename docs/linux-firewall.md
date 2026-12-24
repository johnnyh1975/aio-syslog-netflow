# Linux firewalls: EdgeRouter, VyOS, DD-WRT, ufw, firewalld

What a router or host with a Linux firewall logs about packets, SSH logins,
VPN, links and its memory, and what
`parsers.LINUX_FIREWALL` makes of it.

**Not checked on a device yet.** The formats are read from the source of
these systems ([references](references.md#linux-firewalls)), and two real lines
that another project publishes are tests. If you run an EdgeRouter, a VyOS or
DD-WRT router or a Linux host, a
[device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
would settle it.

For OpenWrt use [`parsers.OPENWRT`](openwrt.md), for a UniFi gateway
[`parsers.UNIFI`](unifi.md): they read what only these send. This one reads no
DHCP leases, name lookups or web logins.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        fields = message.fields  # empty for lines the parser does not read
        if fields.get("action") == "block":
            print(message.source, fields.get("src_ip"), fields.get("dst_port"))

subscription = asnf.Subscription(
    "my_router", ["192.0.2.1"], on_batch, parser=parsers.LINUX_FIREWALL
)
```

A firewall logs a packet only for rules with logging switched on. Where to
send the log:

| System | Log on the rule | Send it |
|---|---|---|
| EdgeRouter | `log enable` on a rule, `enable-default-log` on a rule set | System > System Log > *Log to remote server*, or `set system syslog host 192.0.2.10 facility all level info`. Always to UDP port 514 |
| VyOS 1.5 | `log` on a rule, `default-log` on a chain | `set system syslog remote 192.0.2.10 facility all level info`, and `port`, `protocol` |
| DD-WRT | Security > Firewall > Log Management, not in micro builds | Services > System Log, *Remote Server*; the kernel's log (`klogd`) must be on |
| ufw | `ufw logging on` | rsyslog: `kern.* @192.0.2.10:5140` |
| firewalld | `firewall-cmd --set-log-denied=all` | the same |

A VyOS rule with `log-options group` sends its packets to a program instead
of the kernel's log; those are not read.

## Lines

```
<4>Dec 24 10:00:00 edge kernel: [WAN_LOCAL-default-D]IN=eth0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC=198.51.100.7 DST=203.0.113.5 LEN=52 TOS=0x00 PREC=0x00 TTL=115 ID=26925 DF PROTO=TCP SPT=59867 DPT=445 WINDOW=8192 RES=0x00 SYN URGP=0
<4>Dec 24 10:00:00 host kernel: [ 1234.567890] [UFW BLOCK] IN=ens3 OUT= MAC=... SRC=... DST=... LEN=52 ...
```

`parser` is `"linux_firewall"`. A packet is read only behind the name `kernel`,
and every line [below](#the-other-lines) only behind the name of its program:
others log text that strangers choose, which could hold a whole packet. All other lines arrive as ordinary messages with empty `fields`, and
each counts in the subscription's `parse_errors`. Here a rising count does not
mean that something is wrong.

The kernel does not say what became of a packet. The rule's log prefix does,
if whoever wrote it put it there:

| Fields | Note |
|---|---|
| `rule_description` | The prefix, without the space or colon at its end |
| `chain`, `rule_id` | From the labels of EdgeOS and VyOS, below |
| `action` | `allow`, `block` or `reject`. **Missing if the prefix does not say** |
| `in_interface`, `src_ip`, `dst_port`, `tcp_flags`, ... | The packet, with the same names as in [unifi.md](unifi.md#firewall-lines) |

**EdgeOS and VyOS** write a label, `[<chain>-<rule>-<letter>]`:

| Label | `chain` | `rule_id` | `action` |
|---|---|---|---|
| `[WAN_IN-10-A]` | `WAN_IN` | `10` | `allow` |
| `[WAN_LOCAL-default-D]` | `WAN_LOCAL` | `default` | `block` |
| `[ipv4-FWD-filter-10-R]` (VyOS from 1.4) | `ipv4-FWD-filter` | `10` | `reject` |
| `[STATE-POLICY-INV-D]` (VyOS) | `STATE-POLICY` | `INV` | `block` |
| `[SRC-NAT-20-MASQ]` (VyOS, a NAT rule) | `SRC-NAT` | `20` | missing |

- EdgeOS cuts a chain's name to 19 characters, and then writes `DEFLT` for
  `default`.
- VyOS writes only the first letter of the action, so `return` looks like
  `reject` and is read as such. Do not log rules with `return` if you count
  rejected packets.
- Actions that decide nothing yet (`jump`, `continue`, `queue`, `offload`,
  `synproxy`; `inspect` and `modify` on EdgeOS) give no `action`.

**Everywhere else** a word in the prefix tells: accept, allow, pass; drop,
deny, block; reject (also `dropped`, `denied` and so on), in any case. A
verdict at the prefix's end wins (`filter_FWD_allow-host_DROP`); elsewhere
the prefix must hold only one kind.

| System | Prefixes |
|---|---|
| DD-WRT | `DROP`, `ACCEPT`, `REJECT`, `[DROP BRUTEFORCE]`; `portscan` and `FLOOD` have no `action` |
| ufw | `[UFW BLOCK]`, `[UFW ALLOW]`, `[UFW LIMIT BLOCK]`; `[UFW AUDIT]` has no `action` |
| firewalld | `FINAL_REJECT`, `STATE_INVALID_DROP`, `rpfilter_DROP`, `filter_IN_public_REJECT` |
| Shorewall | `net-fw DROP`, `Shorewall:net2fw:DROP` |
| Your own rules | What you write: `iptables ... -j LOG --log-prefix "DROP wan: "` |

A packet without its addresses, protocol or ports was cut short: the message
has `fields_partial` and counts in `parse_partial`. Only an IPv6 packet with
ESP (a VPN) has no `protocol` and is whole. An ARP packet, which a bridge may
log, has no such addresses either and counts as cut short.

## The other lines

They have a field `event`; packets have none.

| Program | `event` | Fields |
|---|---|---|
| `sshd` (OpenSSH) | `login`, `login_failed`, `login_aborted` | `user`, `src_ip`, `src_port`, `method`, for keys `key_type` and `key_fingerprint`; `reason` for a user who is not allowed or tried too often. **The name of a failed login is chosen by whoever tried.** It is missing, with the address, where a certificate's text makes them uncertain. Where only keys are allowed, sshd logs a refused key from the fourth on (half of `MaxAuthTries`): a scan for `root` that tries fewer shows only as `login_aborted`, which gives no event of its own, as a client that changes its mind looks the same |
| `openvpn` | `vpn_connected`, `vpn_disconnected`, `vpn_login_failed` | `vpn` (`openvpn`), `user`, `src_ip`, `src_port`, `tunnel_ip`, `reason`. A login refused before it was complete has the address, not the `user` |
| `charon`, `charon-systemd`, `ipsec` (strongSwan) | the same and `vpn_closed`, which also comes when a connection is renewed | `vpn` (`ipsec`), `tunnel`, `src_ip`, `remote_id`, `reason` |
| `kernel` | `link_up`, `link_down` | `interface`: a network card's cable. Not every driver says so in these words (`Link is Down`) |
| `kernel` | `out_of_memory` | `process`, the program the kernel killed |
| `Keepalived_vrrp` | `ha_state` | `vrrp_instance`, `ha_state` (`MASTER`, `BACKUP`, `FAULT`): two routers that share an address |
| `commit` (EdgeOS, VyOS) | `config_change` | `user`. The line does not say what changed |

DD-WRT's SSH server is Dropbear, whose lines are not read here. On ufw and
firewalld hosts, send these programs too: `*.info @192.0.2.10:5140`.

## Presets

`parsers.LINUX_FIREWALL` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)). `rules_checked`
is empty until lines of a real device have confirmed a rule.

- `summary_fields` for `SyslogAggregator`: `event`, `action`,
  `rule_description`, `in_interface`, `protocol`
- `repeat_ignore` for `RepeatFilter`: the values that change when the same
  packet comes again
- `rules` for `EventDetector`:

| Rule | Event |
|---|---|
| `denied_traffic` | 20 dropped or rejected packets from one address within a minute, then quiet for ten minutes. Not what the device sends itself. Late packets of closed connections count too, so an event need not be an attack |
| `ssh_login` | A login, per device and address, key `<sender>/<host name>/<address>`, then quiet for five minutes |
| `ssh_login_failed` | A refused login, per address alone, then quiet for five minutes |
| `vpn_tunnel` | `up` or `down` per tunnel or client, key `<sender>/<host name>/<VPN>/<tunnel or user>`, the VPN being `ipsec` or OpenVPN's program name (on VyOS `openvpn-vtun0`): every change, at most 20 a minute. See [below](#vpn-states) for what stays `up` |
| `vpn_login_failed` | A refused VPN login, keyed the same way, by the address if nobody is named, then quiet for five minutes. IPsec names neither before it knows the connection: such logins share a key |
| `config_change` | Per device and user, key `<sender>/<host name>/<user>`, then quiet for a minute |
| `interface_status` | `up` or `down` per network card, key `<sender>/<host name>/<interface>`: every change, at most 60 a minute |
| `ha_status` | `MASTER`, `BACKUP` or `FAULT` per VRRP instance, key `<sender>/<host name>/<instance>`: every change |
| `out_of_memory` | Per device, then quiet for five minutes |

ufw's own rules log at most three packets a minute after the first ten, all
addresses together, unless `ufw logging` is `high` or `full`: below that the
rule hardly ever gets to 20. Use an `EventRule` of your own with a lower `count`.

### VPN states

- **Clients with one name share a state.** Somebody with two devices, or
  everybody behind one IPsec connection for mobile clients: the first to leave
  gives `down` for all, as the line of a lost connection names nobody else.
- **An IPsec tunnel closed in an orderly way stays `up`.** strongSwan writes the
  same words when it renews one, every few hours (`vpn_closed`, without an
  event). `down` means that the other side no longer answers.
- **strongSwan has to name its tunnels for that.** The line of a lost tunnel says
  which one only with `ike_name = yes` in strongSwan's `syslog` settings;
  without it that line is not read, and there is no `down`.
