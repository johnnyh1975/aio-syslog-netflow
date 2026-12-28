# UniFi gateways: firewall lines and events

What a UniFi gateway (Dream Machine, Cloud Gateway, Express) sends by
syslog, and what `parsers.UNIFI` makes of it.

**Not checked on a device yet.** The formats are read from real lines
that other projects publish, UniFi Network 9.4 to 11.1
([references](references.md#unifi)); the parser is tested against them. If you run a UniFi gateway, a
[device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
would settle it.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        if message.parser is None:
            continue  # the gateway's own system log, see below
        fields = message.fields
        if "event_id" in fields:
            print(fields["event_name"], fields.get("message"))
        elif fields.get("action") == "block":
            print(fields.get("src_ip"), fields.get("dst_port"))

subscription = asnf.Subscription(
    "my_gateway", ["192.0.2.1"], on_batch, parser=parsers.UNIFI
)
```

In UniFi Network 10 the setting is CyberSecure > Traffic Logging >
Activity Logging (Syslog) > SIEM Server. Choose the contents there:

- **Events** (clients, security, admin activity and others) arrive as
  one CEF line each.
- **Firewall Default Policy** logs every packet that no other rule
  decided. One home network measured about 360 lines a minute, nearly
  all of them allowed. Leave it off unless you need it.
- The gateway's own system log can come along. Those lines arrive as
  ordinary messages with empty `fields`, and each counts in the
  subscription's `parse_errors`, so here a rising count does not mean that
  something is wrong.

Access points and switches that send their own syslog are not covered.
A line in which another program is named is not read, whatever its text:
such programs also log names that strangers choose.

## Firewall lines

```
<13>Dec 12 10:57:33 gateway gateway [WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Other Tra" IN=eth8 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:0d:08:00 SRC=198.51.100.7 DST=203.0.113.5 LEN=103 TOS=00 PREC=0x00 TTL=58 ID=27807 DF PROTO=TCP SPT=443 DPT=38584 SEQ=658052053 ACK=589986118 WINDOW=281 ACK PSH URGP=0 MARK=1a0000
```

Linux writes the packet, the gateway the label in front. `parser` is
`"unifi"`, values are text as sent, and an empty value (`OUT=`) gives no
field.

| Fields | From | Note |
|---|---|---|
| `chain`, `rule_id` | the label | `WAN_LOCAL`, `2147483647` |
| `action` | the label's letter, the first if there are two (`WAN_IN-B-4000000003-D`) | `allow` (A), `block` (D, B), `reject` (R), `return` (RET), `dnat`. **Missing if the label has no letter**, as for some zone rules |
| `rule_description` | `DESCR` | Cut short by the gateway; the user can edit it, so do not read a verdict from it |
| `in_interface`, `out_interface` | `IN`, `OUT` | |
| `dst_mac`, `src_mac`, `ether_type` | `MAC` | `mac` as sent if it is shorter than an Ethernet header |
| `src_ip`, `dst_ip`, `length`, `protocol` | `SRC`, `DST`, the first `LEN`, `PROTO` | `protocol` is a name (`UDP`) or a number (`2`) |
| `tos`, `prec`, `ttl`, `ip_id`, `ip_flags`, `fragment` | IPv4 | |
| `traffic_class`, `hop_limit`, `flow_label` | IPv6 | |
| `src_port`, `dst_port` | TCP, UDP | |
| `data_length` | UDP, the second `LEN` | |
| `tcp_flags`, `tcp_seq`, `tcp_ack`, `tcp_window`, `tcp_urgent` | TCP | Flags as letters, as in [pf.md](pf.md): `S`, `SA`, `PA` |
| `icmp_type`, `icmp_code`, `icmp_id`, `icmp_seq`, `inner_packet` | ICMP | `inner_packet` is the packet an ICMP error answers, unread |
| `error` | a broken packet | `INCOMPLETE [8 bytes]` |

What else the kernel writes keeps its name in lower case (`mark`, `mtu`,
`ttl`); pairs it does not write are left out.

`return` means that the packet left the rule set without a verdict there.
In the lines seen it was the default policy's accept; on older gateways a
rule of yours that accepts can have it too.

A line without its addresses, protocol or ports was cut short: it has
`fields_partial` and counts in `parse_partial`. Only an IPv6 packet with ESP
(a VPN) has no `protocol` and is whole.

## Events

```
Dec 12 10:57:33 gateway CEF:0|Ubiquiti|UniFi Network|11.1.61|100|Internet Down|10|UNIFIcategory=Internet and WAN UNIFIwanId=WAN1 UNIFIutcTime=2026-12-12T10:57:33.190Z msg=Internet connection WAN1 (Example ISP) on port 5 is down.
```

| Fields | From |
|---|---|
| `product`, `product_version`, `event_id`, `event_name`, `event_severity` | the part between the bars; severity 0 to 10, 10 the worst. Events of UniFi OS itself (`product` is `UniFi OS`) have no `event_id`, and their `event_name` is a word such as `admins` |
| `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol` | `src`, `dst`, `spt`, `dpt`, `proto` |
| `action` | `act`: `blocked` becomes `block`, `allowed` becomes `allow`. Always `block` if the event's name says "Blocked" |
| `application`, `count`, `message` | `app`, `cnt`, `msg` |
| `in_interface`, `out_interface` | `deviceInboundInterface`, `deviceOutboundInterface` (names of networks here) |
| everything else | under UniFi's key: `UNIFIclientMac`, `UNIFIwifiName`, `UNIFIfirewallPolicy`, ... |

An event without `src` or `dst` gets `src_ip` from `UNIFIsrcClientIp` and
`dst_ip` from `UNIFIdstClientIp` or `UNIFIdstDeviceIp`, where these are
addresses. The message's `timestamp` is `UNIFIutcTime`, which has the
zone and fraction the header lacks.

The rule that blocked (event 203) is in `UNIFIfirewallPolicy`: every real
line seen has it, from Network 10.6.106 to 11.1.61. `UNIFIpolicyName` repeats
it in some of them only; in event 201 it names the threat policy. Event 203
can also come without protocol and ports.

Compare `event_id`, not `event_name`: names change between versions. Seen
in real lines (those marked * by [another
project](references.md#unifi)):

| ID | Event |
|---|---|
| 100, 107 | Internet Down, Internet Restored |
| 112, 113 | High Latency Detected, Packet Loss Detected * |
| 200 | Threat Detected: seen, **not blocked** (`action` is `allow`). From a description, not from a real line |
| 202 | Honeypot Triggered * |
| 201, 203 | Threat Detected and Blocked, Blocked by Firewall |
| 400, 401, 402 | WiFi Client Connected, Disconnected, Roamed |
| 403, 404, 405 | Wired Client Connected, Disconnected *, Hotspot Guest Connected |
| 412 | New WiFi Client Connected: one the network has not seen before * |
| 512, 513, 515, 516 | Device Offline, Device Reconnected, the same for several devices * |
| 520, 521, 522, 523 | VPN Client Connected, Disconnected, Teleport Client Connected, Disconnected * |
| 529 | WiFi Impersonation Detected |
| 544 | Network Accessed (before: Admin Accessed UniFi Network) |
| 545, 546, 548, 549 | Config Created, Modified, Resumed, Removed (547, Paused, not seen) |

**Names are chosen by devices.** Values are not quoted, so a phone that
calls itself `x src=203.0.113.9` adds a pair to the event. UniFi mostly
writes such a name several times; a key that comes more than once is
listed in `message.fields_repeated`, and an event rule that reads it
marks its events `ambiguous`. Listed there too are:

- `src_ip`, `action` and the other fields under CEF's own keys (`src`,
  `act`), if they first come behind a client's or a network's name: UniFi
  writes them before it;
- `src_ip` and `dst_ip`, if UniFi's own keys (`UNIFIsrcClientIp`) name
  another address, and `action`, if it contradicts the event's name.

A pair under one of UniFi's own keys that comes only once cannot be told from
a real one. That holds for `src_ip` and `dst_ip` too where they come from such
a key: an event about a blocked threat that names the client's MAC address
alone can get its address from the client's name. Do not block or unlock anything on an event alone.

## Presets

`parsers.UNIFI` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)). `rules_checked`
is empty: no line received here has confirmed them yet.

- `summary_fields` for `SyslogAggregator`: `event_id`, `action`, `chain`,
  `rule_id`, `in_interface`, `protocol`
- `repeat_ignore` for `RepeatFilter`: the values that change when the
  same packet or event comes again
- `rules` for `EventDetector`, each at most 10 events a minute
  unless it says otherwise:

| Rule | Event |
|---|---|
| `denied_traffic` | 20 blocked or rejected packets or connections from one address within a minute, then quiet for ten minutes. A packet logged both as a line and as event 203 counts twice |
| `ips_alert` | ID 200 and 201, per source address (or the client's MAC address), then quiet for five minutes |
| `admin_access` | ID 544, per gateway and address, key `<sender>/<host name>/<address>`: UniFi sends it for each visit of the console, not only for a sign-in, then quiet for five minutes |
| `config_change` | ID 545 to 549, every one; the key is the section of the settings |
| `internet_status` | ID 100 and 107, with the state `down` or `up` per connection, key `<sender>/<host name>/<UNIFIwanId>`: every change |
| `internet_quality` | ID 112 and 113, per connection, key as above, then quiet for half an hour. UniFi does not say when it is over |
| `device_status` | ID 512, 513, 515 and 516, `down` or `up` per access point, switch or gateway, key `<sender>/<host name>/<MAC address>`; an event about several has their names instead of the address and leaves the state of each one as it was, so do not take a single device for offline on its last state alone. At most 30 a minute |
| `honeypot` | ID 202, per client, key `<MAC address>@<sender>/<host name>`, then quiet for five minutes |
| `wifi_impersonation` | ID 529, per `UNIFIbssid`, then quiet for an hour |
| `vpn_client` | ID 520 to 523, `up` or `down` per user, key `<sender>/<host name>/<UNIFIvpnName>/<suser>`: every change, at most 20 a minute |
| `wifi_client` | ID 400, 401 and 412, `connected` or `disconnected` per client, key `<MAC address>@<sender>/<host name>`: every change, at most 120 a minute. A client that roams stays connected |
| `new_wifi_client` | ID 412, per client, key as above, then quiet for an hour, at most 30 a minute. A phone with a new random address is new too |
| `wired_client` | ID 403 and 404, as `wifi_client` |

Events of UniFi OS itself, such as a sign-in to the console, have no
`event_id` and so no rule.
