# MikroTik: the log of RouterOS

What a MikroTik router sends by syslog, and what `parsers.MIKROTIK` makes
of it.

**Not checked on a device yet.** The formats are read from MikroTik's
documentation and from lines users post ([references](references.md#mikrotik)),
and tested against 27 real lines that other projects publish. If you run a
MikroTik router, a
[device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
would settle it.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        fields = message.fields
        if fields.get("event") == "login_failed":
            print(fields.get("user"), fields.get("src_ip"), fields["service"])
        elif "chain" in fields:
            print(fields.get("rule_description"), fields.get("src_ip"), fields.get("dst_port"))

subscription = asnf.Subscription(
    "my_router", ["192.0.2.1"], on_batch, parser=parsers.MIKROTIK
)
```

On the router (RouterOS 7.18 or later):

```
/system logging action add name=library target=remote remote=192.0.2.10 remote-port=5140 remote-log-format=default
/system logging add topics=firewall,!debug action=library
/system logging add topics=system,!debug action=library
/system logging add topics=dhcp,!debug action=library
/system logging add topics=interface,!debug action=library
/system logging add topics=wireless,!debug action=library
```

`!debug` keeps debug messages off the network: they are many, and
MikroTik warns that they can hold secrets.

**Which format?** All three are read.

| `remote-log-format` | Topics | Time and host name | Note |
|---|---|---|---|
| `default` | yes | no | Recommended over UDP, for one router per address. `severity` is empty; the topics hold it |
| `cef` | yes | yes | Recommended behind a relay, and the only one for TCP and TLS |
| `syslog` | only with `add-topics-string=yes` | yes | Without topics, an entry the parser does not know has no `fields` and counts in the subscription's `parse_errors`. The router's name (`/system identity`) must not hold spaces |

Over TCP and TLS, RouterOS writes nothing between two entries of the
`default` and `syslog` formats, so no receiver can tell them apart.

**Without topics, an entry is told by its text alone**, and strangers choose
parts of some texts, such as the name of a DHCP client. The parser reads the
known messages with such names first, but only topics make sure. For the
same reason a DHCP server's name must not hold a colon or a comma.

Leave the `prefix` of the logging rules (not of the firewall rules) empty:
it stands in front of the text, so most messages are not read further, and
an interface's name would begin with it.

## Every entry

| Field | Note |
|---|---|
| `topics` | As sent, `system,error,critical`: subject and severity. Their order varies |
| `message` | The text, if the entry is none of those below. CEF events always have it |

`message.app_name` can be wrong in the `syslog` format: a text that begins
with `input:` or a MAC address looks as if a program had this name.
`fields` are not affected.

## Firewall

```
firewall,info drop-in input: in:ether1 out:(unknown 0), connection-state:new src-mac 02:00:00:00:00:0a, proto TCP (SYN), 203.0.113.7:59388->198.51.100.5:23, len 40
```

Rules log only where `log=yes` is set.

| Fields | Note |
|---|---|
| `rule_description` | The rule's `log-prefix` |
| `chain`, `in_interface`, `out_interface` | An interface is missing if it is the router itself (`(unknown 0)`) |
| `connection_state`, `connection_mark` | `new`, `established`, `established,snat`, ...; the mark a mangle rule set |
| `src_mac`, `protocol`, `length` | |
| `dst_mac`, `ether_type` | Bridge filter: `0x0800` for IPv4 |
| `src_ip`, `src_port`, `dst_ip`, `dst_port` | |
| `tcp_flags` | As letters, as in [pf.md](pf.md): `S`, `SA`, `PA` |
| `icmp_type`, `icmp_code` | |
| `nat`, `nat_src_ip`, `nat_src_port` | `nat` as sent, `(192.0.2.10:5655->203.0.113.2:5655)->198.51.100.5:443`; the other two for source NAT |
| `priority` | `2->0` |

A packet mark (`packet-mark:`) is not read.

**There is no `action`**: RouterOS does not say whether a rule dropped or
accepted the packet. Give each rule that drops a `log-prefix` that begins
with `drop`, `block`, `reject` or `deny`; the `denied_traffic` rule below
goes by it.

A line without its length, or an IP packet without its addresses, was cut
short: it has `fields_partial` and counts in `parse_partial`.

## Events

| `event` | Fields |
|---|---|
| `login`, `logout`, `login_failed` | `user`, `src_ip` (or `src_mac`, WinBox without IP), `service` (`winbox`, `ssh`, `web`, ...; `local` is the router's own console, which has no address). **The name of a failed login is chosen by whoever tried**, and `user` is missing if it was empty |
| `config_change` | `object` (`filter rule`), `change` (`added`, `changed`, `moved`, `removed`, `scheduled`), `changed_by` as sent, and from it `user`, `src_ip`, `service`; some versions name only the `user`, and a script has none. `service` is longer here than at a login (`tcp-msg(winbox)`, `ssh-cmd`). `command` is what stands in brackets, the setting as a command; treat it as confidential |
| `syn_flood` | `dst_port` |
| `dhcp_assigned`, `dhcp_deassigned`, `dhcp_offer_failed` | `dhcp_server`, `client_ip`, `client_mac`, `client_name` (the client chooses it) |
| `dhcp_unknown_server` | `interface`, `src_mac`, `src_ip`. Needs `/ip dhcp-server alert` |
| `link_up`, `link_down` | `interface`, `link_speed` |
| `wifi_connected`, `wifi_disconnected`, `wifi_roamed` | `client_mac`, `interface` (after roaming: the new one, `from_interface` the old), `ssid` (`wifi` package), `signal_strength`, `reason` |
| `vpn_connected`, `vpn_disconnected`, `vpn_login_failed` | Topic `ppp`: `user`, `vpn` (`l2tp`, `ovpn`, `pppoe`, `pptp`, `sstp`, where a topic says so), `tunnel_ip`, `src_ip` (missing in some versions), `duration` in seconds. WireGuard and IPsec without L2TP are not read |
| `restart` | `reason`, if the router was not shut down properly (`without proper shutdown, probably power outage`) |

CEF events also have `product` (the board), `product_version`, `event_id`,
`event_severity`, `outcome`, `dvchost` and `dvc`.

## Presets

`parsers.MIKROTIK` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)). `rules_checked`
is empty: no line received here has confirmed them yet.

- `summary_fields` for `SyslogAggregator`: `topics`, `event`, `chain`,
  `rule_description`, `in_interface`, `protocol`, `interface`
- `repeat_ignore` for `RepeatFilter`: `signal_strength`. It has no effect
  on CEF events, whose `message` holds the value too
- `rules` for `EventDetector`, each at most 10 events a minute:

| Rule | Event |
|---|---|
| `denied_traffic` | 20 packets from one address within a minute whose `log-prefix` begins with `drop`, `block`, `reject` or `deny`, then quiet for ten minutes. Not what the router sends itself (chain `output`) |
| `login` | Per router and address (MAC address for WinBox without IP, `local` for the console), key `<sender>/<host name>/<address>`, then quiet for five minutes |
| `login_failed` | Per address alone, so somebody who tries several routers is one event, then quiet for five minutes. For the console the key is `<sender>/<host name>/local` |
| `config_change` | Per router and user, key `<sender>/<host name>/<user>`, then quiet for a minute; not what scripts change |
| `interface_status` | `up` or `down` per interface, key `<sender>/<host name>/<interface>` (the `default` format has no host name): every change, at most 60 a minute; [`EventDetector.due()`](usage.md) brings the rest |
| `unknown_dhcp_server` | Per MAC address, then quiet for an hour |
| `syn_flood` | Per router, key `<sender>/<host name>`, then quiet for ten minutes |
| `wifi_client` | `connected` or `disconnected` per client and radio, key `<MAC address>@<sender>/<host name>/<interface>`: every change, at most 120 a minute |
| `vpn_client` | `up` or `down` per router, VPN and user, key `<sender>/<host name>/<vpn>/<user>` (`192.0.2.1/l2tp/ann`; the VPN is empty where the topics do not name it), PPPoE clients too: every change, at most 20 a minute. A user connected twice has one state, so the first to leave gives `down` |
| `vpn_login_failed` | Keyed the same way, then quiet for five minutes |
| `restart` | Per router, then quiet for a minute |

A Wi-Fi client is connected as long as one radio has it. The lines seen do not
show whether the old radio still reports a client that has moved: its state
may stay `connected` there.
