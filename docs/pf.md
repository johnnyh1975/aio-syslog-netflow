# pfSense and OPNsense: the firewall log

What pfSense and OPNsense send for each packet their firewall logs, and
what `parsers.PF_FILTERLOG` makes of it.

**Not checked on a device yet.** The format is read from the source of
`filterlog`, the program both systems run
([references](references.md#pfsense-and-opnsense)). If you run one of
them, a [device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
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

**Send the firewall log alone if you can.** Both systems can also send
the logs of their other programs (DHCP, DNS, VPN, the web interface) to
the same server. Those lines arrive as ordinary syslog messages with
empty `fields`, and each counts in the subscription's `parse_errors`, so
here a rising count does not mean that something is wrong. In the remote
logging settings choose the firewall events (pfSense) or the application
`filterlog` (OPNsense).

## The line

```
<134>1 2026-12-10T07:58:01+01:00 fw.example.com filterlog 52341 - - 5,,,1000000103,igb1,match,block,in,4,0x0,,64,4711,0,DF,6,tcp,60,192.0.2.10,198.51.100.5,49724,22,0,S,1891286705,,64240,,mss
```

The syslog header is RFC 5424 or RFC 3164, as set on the firewall; the
message keeps the header's time and host name. pfSense leaves the host
name out in the RFC 3164 format, so `hostname` is None there.

The line itself is a list of values without names. The names below are
the library's; `parser` is `"pf_filterlog"`. Values stay as sent, as
text, and an empty value gives no field.

| Fields | Of | Note |
|---|---|---|
| `rule_number`, `sub_rule_number`, `anchor` | every line | The rule's place in the loaded rule set. It changes when rules are added: use `rule_id` to recognise a rule |
| `rule_id` | every line | pfSense: the rule's tracker number. OPNsense: its label, 32 hex digits or a UUID. Missing if the firewall names none (`0`) |
| `interface`, `reason`, `action`, `direction` | every line | The system's name of the interface (`igb1.12`), why it was logged (`match`), `pass` or `block` (also for a reject) and others for NAT, `in` or `out` |
| `ip_version` | every line | `4` or `6` |
| `tos`, `ecn`, `ttl`, `ip_id`, `ip_offset`, `ip_flags` | IPv4 | |
| `traffic_class`, `flow_label`, `hop_limit` | IPv6 | |
| `protocol`, `protocol_id` | both | The name's spelling differs by system and IP version (`tcp`, `TCP`): compare `protocol_id` (`6`) |
| `length` | both | The packet with its header for IPv4, without it for IPv6 |
| `src_ip`, `dst_ip` | both | |
| `src_port`, `dst_port`, `data_length` | TCP, UDP; pfSense also SCTP | `data_length` alone for other protocols |
| `tcp_flags`, `tcp_seq`, `tcp_ack`, `tcp_window`, `tcp_urgent`, `tcp_options` | TCP | Flags as letters: `S`, `SA`, `FA`, `R` |
| `icmp_type`, `icmp_id`, `icmp_seq`, `icmp_data` | ICMP over IPv4, pfSense | `icmp_id` and `icmp_seq` for pings and timestamps, `icmp_data` is the text of the other types |
| `carp_type`, `carp_ttl`, `carp_vhid`, `carp_version`, `carp_advskew`, `carp_advbase` | CARP | |
| `protocol_data` | pfSense | What it writes for IPv6 extension headers and tunnels, unread |
| `error` | a broken packet | What filterlog noted, such as `truncated-ip=60` |

Worth knowing:

- A fragment after the first has no ports.
- pfSense writes the ICMP payload's length right behind the last value,
  without a comma: `request,37728,164` is sequence number 1 and 64
  bytes. The parser takes it off where the packet's length confirms it.
  Where it does not (an IPv4 header with options), the last value is left
  out and the message has `fields_partial`.
- For an IPv6 packet with extension headers, pfSense writes neither the
  protocol behind them nor its ports.
- A line cut short gives the fields it holds, with `fields_partial` set
  and counted in `parse_partial`. A cut within the last value cannot be
  seen.

## Presets

`parsers.PF_FILTERLOG` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)):

- `summary_fields` for `SyslogAggregator`: `action`, `direction`,
  `interface`, `rule_id`, `protocol_id`
- `repeat_ignore` for `RepeatFilter`: the values that change when the same
  packet is sent again (`ip_id`, `flow_label`, `tcp_seq`, `tcp_ack`,
  `tcp_window`, `icmp_seq`). Another source port is another connection
  and no repeat
- `rules` for `EventDetector`: `denied_traffic`, 20 blocked packets from one
  address within a minute, then quiet for ten minutes. `rules_checked` is
  empty: no real line has confirmed it yet
