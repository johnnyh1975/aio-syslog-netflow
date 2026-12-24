# pfSense and OPNsense

What pfSense and OPNsense log, and what the library makes of it. There are
two parsers:

| Parser | Reads |
|---|---|
| `parsers.PF_FIREWALL` | The firewall log and [the other programs](#the-other-programs): gateways, logins, changed settings, VPN, intrusion detection, high availability, interfaces |
| `parsers.PF_FILTERLOG` | The firewall log alone. Every line it reads is a packet |

Both name the fields of the firewall log alike.

**Not checked on a device yet.** The formats are read from the source of the
programs both systems run
([references](references.md#pfsense-and-opnsense)); three firewall log
lines another project publishes as real ones of OPNsense are read as expected. If you
run one of them, a [device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
would settle it.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        if message.parser is None:
            continue  # a line of another program, see below
        if message.fields["action"] == "block":
            print(message.fields.get("src_ip"), message.fields.get("dst_port"))

subscription = asnf.Subscription(
    "my_firewall", ["192.0.2.1"], on_batch, parser=parsers.PF_FILTERLOG
)
```

Only packets that match a rule with logging switched on are logged.

**With `PF_FILTERLOG`, send the firewall log alone if you can.** Both systems can also send
the logs of their other programs (DHCP, DNS, VPN, the web interface) to
the same server. Those lines arrive as ordinary syslog messages with
empty `fields`, and each counts in the subscription's `parse_errors`, so
here a rising count does not mean that something is wrong. In the remote
logging settings choose the firewall events (pfSense) or the application
`filterlog` (OPNsense).

## The firewall log's line

```
<134>1 2026-12-10T07:58:01+01:00 fw.example.com filterlog 52341 - - 5,,,1000000103,igb1,match,block,in,4,0x0,,64,4711,0,DF,6,tcp,60,192.0.2.10,198.51.100.5,49724,22,0,S,1891286705,,64240,,mss
```

The syslog header is RFC 5424 or RFC 3164, as set on the firewall; the
message keeps the header's time and host name. pfSense leaves the host
name out in the RFC 3164 format, so `hostname` is None there. A line behind
the name of another program than `filterlog` is not read, whatever its text.

The line itself is a list of values without names. The names below are
the library's; `parser` is `"pf_filterlog"` or `"pf_firewall"`. Values stay as sent, as
text, and an empty value gives no field.

| Fields | Of | Note |
|---|---|---|
| `rule_number`, `sub_rule_number`, `anchor` | every line | The rule's place in the loaded rule set. It changes when rules are added: use `rule_id` to recognise a rule |
| `rule_id` | every line | pfSense: the rule's tracker number. OPNsense: its label, 32 hex digits or a UUID. Missing if the firewall names none (`0`) |
| `interface`, `reason`, `action`, `direction` | every line | The system's name of the interface (`igb1.12`), why it was logged (`match`), `pass` (`allow` in the other parsers) or `block` (also for a reject) and others for NAT, `in` or `out`. On pfSense a floating rule with the action Match has the action `unkn(%u)`, as filterlog has no word for it |
| `in_interface` or `out_interface` | every line | `interface` again, by `direction`: the names the other parsers use |
| `ip_version` | every line | `4` or `6` |
| `tos`, `ecn`, `ttl`, `ip_id`, `ip_offset`, `ip_flags` | IPv4 | `ecn` is `0` for ECT(0), `1` for ECT(1) or `CE`, and missing without ECN |
| `traffic_class`, `flow_label`, `hop_limit` | IPv6 | |
| `protocol`, `protocol_id` | both | The name's spelling differs by system and IP version (`tcp`, `TCP`): compare `protocol_id` (`6`) |
| `length` | both | The packet with its header for IPv4, without it for IPv6 |
| `src_ip`, `dst_ip` | both | |
| `src_port`, `dst_port`, `data_length` | TCP, UDP; pfSense also SCTP | `data_length` alone for other protocols. For UDP it includes the header (8 bytes); missing for SCTP over IPv6 |
| `tcp_flags`, `tcp_seq`, `tcp_ack`, `tcp_window`, `tcp_urgent`, `tcp_options` | TCP | Flags as letters: `S`, `SA`, `FA`, `R` |
| `icmp_message`, `icmp_id`, `icmp_seq`, `icmp_data` | ICMP over IPv4, pfSense | `icmp_message` is a word (`request`, `reply`, `unreachport`), not the number other parsers have as `icmp_type`; `icmp_id` and `icmp_seq` for pings and timestamps, `icmp_data` is the rest of the text |
| `carp_type`, `carp_ttl`, `carp_vhid`, `carp_version`, `carp_advskew`, `carp_advbase` | CARP | |
| `protocol_data` | IPv6 extension headers, tunnels | What filterlog writes for them, unread |
| `error` | a broken packet | What filterlog noted, such as `truncated-ip=60` |

Worth knowing:

- A fragment after the first has no ports.
- pfSense writes the ICMP payload's length right behind the last value,
  without a comma: `request,37728,164` is sequence number 1 and 64
  bytes. The parser takes it off where the packet's length confirms it.
  Where it does not (an IPv4 header with options), the last value is left
  out and the message has `fields_partial`, so events from such packets
  are `ambiguous`.
- For an IPv6 packet with extension headers, pfSense does not write the
  protocol behind them. Its ports stand at the end of `protocol_data`,
  after the headers: `HBH,RTALERT,0x0000,PADN,546,547,40`.
- OPNsense misreads IPv6 packets with an extension header. Those with a
  hop-by-hop header, such as the multicast reports every network has, come
  with the `protocol_id` `1` or `0` and an `error` (`truncated-ip6=36`) or
  `INVALIDOPT` in `protocol_data`. For fragments and ESP or AH (VPNs) the
  protocol is read from a byte that differs from packet to packet, mostly
  without an `error`. Nothing is wrong with these packets.
- A line cut short gives the fields it holds, with `fields_partial` set
  and counted in `parse_partial`. A cut within the last value cannot be
  seen.

## The other programs

`parsers.PF_FIREWALL` reads the lines below. Each has a field `event`; a
line of the firewall log has none, so tell them apart by it:

```python
def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        if message.parser is None:
            continue
        match message.fields.get("event"):
            case None:
                print("packet", message.fields["action"])
            case "gateway":
                print(message.fields["gateway"], message.fields.get("gateway_state"))
```

In the remote logging settings choose what you want to read: on pfSense
the system, firewall, authentication, PPP, VPN and gateway monitor
events; on OPNsense the applications named in the table, or none for all.

| `event` | Program | Fields |
|---|---|---|
| `gateway` | `dpinger` | `gateway`, `gateway_state` (`up`, `degraded`, `down`), `gateway_status` as sent, `previous_status` (OPNsense), `monitor_ip`, `rtt_ms`, `rtt_deviation_ms`, `loss_percent` |
| `web_login`, `web_login_failed` | `audit` (OPNsense), `php-fpm` (pfSense) | `user`, `src_ip`, `path`, `auth_source` (pfSense), `reason` |
| `config_change` | the same | `user`, `src_ip`, `path`, `message`, `auth_source` (pfSense) |
| `login`, `login_failed`, `login_aborted` | `sshd` | `user`, `src_ip`, `src_port`, `method`, `key_type`, `key_fingerprint`, `reason`. `login_aborted`: the client gave up before a login. Where only keys are allowed, a scan shows only as that |
| `vpn_connected`, `vpn_disconnected`, `vpn_login_failed` | `openvpn` | `vpn` (`openvpn`), `user`, `src_ip`, `src_port`, `tunnel_ip`, `reason`; `interface` from pfSense's own line |
| `vpn_connected`, `vpn_disconnected`, `vpn_closed`, `vpn_login_failed` | `charon` (IPsec) | `vpn` (`ipsec`), `tunnel`, `src_ip`, `remote_id`, `reason` |
| `ips_alert` | `suricata`, `snort` | `signature`, `signature_id`, `signature_revision`, `gid`, `category`, `priority` (1 is the most serious), `protocol`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `action` (`block` or `allow`, if sent); from JSON (EVE) also `in_interface` and `application` |
| `ha_state` | `kernel` (CARP) | `vhid`, `interface`, `previous_state`, `ha_state` (`MASTER`, `BACKUP`, `INIT`), `reason` |
| `link_up`, `link_down` | `kernel` | `interface` |
| `interface_up`, `interface_down` | `ppp` (PPPoE) | `interface` |
| `shutdown` | `shutdown`, `reboot`, `halt` | `action` (`reboot`, `power-down`, ...), `user`, `message` |

Worth knowing:

- pfSense names a gateway's trouble `Alarm`, for delay and loss alike, and
  takes such a gateway out of use, so `gateway_state` is `down`. OPNsense
  tells `delay` and `loss` (`degraded`) from `down`.
- pfSense starts its gateway monitor anew when a WAN connection comes back
  (a new address, a cable). The new one reports only an alarm of its own, so
  after such an outage `gateway_status` stays `down` until the next alarm
  ends. Read `interface_status` with it, or ask the firewall.
- `config_change` has the user `(system)` or `(root)` for what is saved while
  nobody is signed in to the web interface: by the firewall itself or at its
  console.
- **Do not act on a `web_login` or `config_change` alone.** The login page writes
  the name somebody typed into the log before anybody is signed in, and no
  parser can tell a line apart that such a text imitates in full. Take it as a
  reason to look at the firewall.
- pfSense writes logins and changed settings in the language it is set to.
  Only English is read.
- An IPsec connection logs the same words when it ends and when a new one
  replaces it, every few hours. That is `vpn_closed`, which makes no event, so
  `vpn_tunnel` stays `up`; `vpn_disconnected` means that the other side no
  longer answers.
- Clients with one name share a state of `vpn_tunnel`: a user with two
  devices, everybody behind one IPsec connection for mobile clients
  (`con-mobile` on pfSense). The first to leave gives `down`.
- An OpenVPN client is `vpn_disconnected` once the server notices: at once
  if it says so, otherwise after the ping timeout. `reason` has OpenVPN's word
  for it and is missing if an administrator ended the session. A client gone
  before it had a name is not read.
- A refused OpenVPN login can come as two lines, one with the user's name
  and one with the address, so as two events. pfSense also logs clients that
  connect and leave in a line of its own, besides OpenVPN's; both have the
  same `user` unless the certificate has another name.
- OpenVPN logs who connects and leaves from verbosity 3 on, the default on
  OPNsense and pfSense's recommendation. pfSense's own lines and refused user names
  come at any level.
- `Peer Connection Initiated` is not read: both systems check the password
  after it.
- Suricata's alerts come as a line or as JSON, as chosen on the firewall;
  both give the same fields. Its other JSON events (DNS, flows, TLS) are not
  read.
- Not read, and counted in `parse_errors`: DHCP leases, DNS queries,
  WireGuard (it logs no connections), and what the programs above say
  besides these lines.

## Presets

`parsers.PF_FIREWALL` has the settings of `PF_FILTERLOG` below, with
`event`, `signature` and `gateway` in `summary_fields`, and these rules:

| Rule | Event for | Quiet after it |
|---|---|---|
| `denied_traffic` | as below | 10 minutes |
| `gateway_status` | a gateway's change of state | 30 seconds in one state |
| `web_login`, `ssh_login` | somebody signed in, per address | 5 minutes |
| `web_login_failed`, `ssh_login_failed` | a refused login, per address | 5 minutes |
| `config_change` | somebody changed the settings, per user; not `(system)` and `(root)` | 1 minute |
| `ips_alert` | an alert of priority 1 or 2, per source address | 5 minutes |
| `vpn_tunnel` | a VPN client or tunnel coming or going, key `<sender>/<host name>/<VPN>/<tunnel or user>`; the VPN is `ipsec` or OpenVPN's program name, which OPNsense gives each server (`openvpn_server1`) | 5 minutes in one state |
| `vpn_login_failed` | a refused VPN login, keyed the same way, by the address if nobody is named | 5 minutes |
| `ha_status` | a shared address changing sides | 30 seconds in one state |
| `interface_status` | a link or PPPoE connection going down or coming back | 30 seconds in one state |
| `shutdown` | somebody restarts the firewall or switches it off | 1 minute |

`rules_checked` is empty here too.

`parsers.PF_FILTERLOG` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)):

- `summary_fields` for `SyslogAggregator`: `action`, `direction`,
  `interface`, `rule_id`, `protocol_id`
- `repeat_ignore` for `RepeatFilter`: the values that change when the same
  packet is sent again (`ip_id`, `flow_label`, `tcp_seq`, `tcp_ack`,
  `tcp_window`, `icmp_seq`). Another source port is another connection
  and no repeat
- `rules` for `EventDetector`: `denied_traffic`, 20 blocked packets from one
  address within a minute, then quiet for ten minutes; not those blocked on
  their way out, which often have the firewall's own address. The default
  rule also logs what every network has (DHCP and multicast from any device,
  late packets of closed connections), so an event need not be an attack.
  `rules_checked` is empty: no real line has confirmed it yet
