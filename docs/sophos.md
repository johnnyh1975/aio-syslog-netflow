# Sophos Firewall (SFOS) syslog

What a Sophos Firewall sends and what `parsers.SOPHOS_SFOS` makes of
it. The rules below come from a real capture of SFOS 22 ("Standard
syslog protocol", UDP, December 2026, 13 log types), Sophos'
documentation and other collectors' reports. The golden files in
`tests/corpus/sophos/` are lines of that capture, anonymised.

For syslog over TLS from a Sophos Firewall see [sophos-tls.md](sophos-tls.md);
for which logs to tick in the firewall's log settings see
[sophos-log-settings.md](sophos-log-settings.md).

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        if message.parser is None:
            continue  # not an SFOS line; counted in parse_errors
        fields = message.fields
        log = parsers.sfos_log_id(fields)          # log_id split, or None
        count = parsers.sfos_occurrence(fields)    # log_occurrence, at least 1
        if fields.get("log_type") == "Firewall":
            ...

subscription = asnf.Subscription(
    "sophos_firewall", ["192.0.2.1"], on_batch, parser=parsers.SOPHOS_SFOS
)
```

## The line

A Sophos Firewall sends key=value pairs right after PRI, with no RFC 3164
or RFC 5424 header:

```
<30>device_name="SFW" timestamp="2026-12-11T20:12:02+0100" device_model="SFVH" log_id="010101600001" log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" log_version=1 severity="Information" ... packets_sent=12  packets_received=13 ...
```

So the message arrives with `format="none"` and the line in `msg`. The
parser adds:

| Message field | Value |
|---|---|
| `fields` | the pairs, values as text without their quotes, in the line's order |
| `parser` | `"sophos_sfos"`; `None` if the line could not be read |
| `timestamp` | the line's own time (below); `None` if it has none that can be read |

`msg` keeps the whole line, and `received_at` stays the time to rely on.

What the tokenizer accepts:

- values in quotes (`log_type="Firewall"`) and without (`log_version=1`,
  `system=5.30%`, `interface=PortA`); a value without quotes runs to the
  next ` key=`, so `ether_type=Unknown (0x0000)` of older firmware stays whole
- one or more spaces between pairs (the capture has double spaces); a
  tab is part of a value, not a separator
- quotes inside a quoted value: Sophos documents no escaping, so a
  quoted value ends only at the quote that ends the line or is followed
  by spaces and the next `key=`. `message="User "admin" failed"` reads as
  `User "admin" failed`, and backslashes are text (`path="C:\dir\"`). A
  value that itself holds `" key=` is cut there; no rule can tell that
  from the next pair
- repeated keys (Sophos NC-118327): the first value wins, the
  subscription counts the others in `duplicate_keys`, and the message
  names the keys in `fields_repeated`. A key repeated with the same value
  is neither counted nor named: whichever pair came first, the field
  holds what the firewall meant. Because nothing is escaped, text
  the firewall logs can carry pairs of its own: a failed VPN or portal
  login with the user name `x" src_ip="198.51.100.99` gives a line whose
  first `src_ip` is the injected one, ahead of the real one further on.
  A key named inside a value counts as repeated too: an injected open
  quote can make a value swallow the real pair after it. In legacy
  lines, a standard name that appears as a pair of its own beside the
  legacy field it stands for, with another value, is marked the same way.
  Do not act on a field named in `fields_repeated`; event rules count
  such lines apart, in events marked `ambiguous`
  (`EventDetector.ambiguous` counts the lines), unless a rule sets
  `trust_repeated=True`
- line feeds in a value: SFOS writes a user name as it was typed, line
  feeds included (measured on SFOS 22.0.1 with logins to its API). A UDP
  datagram stays one message. A TCP or TLS stream is framed by its line
  ends, so such a name splits the line, and whole lines of someone
  else's may stand between its parts. Every line SFOS sends starts with
  the firewall's serial number, so a line on that connection that does not,
  and the line before it, have `maybe_spliced` set (counted in the
  listener's `maybe_spliced`); event rules count them apart, in events marked
  `ambiguous`. The last line of a read therefore waits up to 0.1 s for
  the next one (up to 1 s once that has begun).
  This does not stop someone who knows the serial number, which
  is no secret, and it is off where the first line does not
  start as SFOS starts its lines, such as behind a relay that adds a
  header. (If the first message has no PRI, as the rest of a line that
  began on an earlier connection, the first one after a second tells
  instead, and until then all with a `=` are marked.) A relay that sends the lines of several firewalls over one
  connection without a header has those of all but the first marked. As
  for repeated fields, act on no single line alone
- at most 256 fields, keys of 64 and values of 65,536 characters

A line that starts right but breaks a rule further on gives the fields
it holds, as syslog-ng's key=value scanner does: a line cut short (an
unterminated quote; the rest of the line is the value), a pair beyond
256, a longer key (left out; a first key that long makes the line no
SFOS line) or value (cut), or a message the listener
cut to `max_message` on TCP or TLS. The message then has
`fields_partial` set, and the subscription counts it in
`parse_partial`. A line that starts with something other than
`device_name=` or `device="…" date=… time=…`, or carries a syslog header, is
delivered unchanged and counted in `parse_errors`.

The firewall's `device_name` becomes the message's `hostname`, since the
line has no syslog header to name it, if it can be a host name
(printable ASCII without spaces, at most 255 characters).
Both counters count every message from the subscription's senders,
also those its `max_severity` then filters out, and also lines from
other programs on the same address.

A time stamp that a consumer could not convert to UTC (year 1 or 9999
at the edge of the range) is left out (`None`). Legacy lines read in
the host's local time keep the offset that applied when they were read.

## Two formats

| Format | In SFOS | Line starts with | Time |
|---|---|---|---|
| standard | "Standard syslog protocol" (was "Central Reporting Format") | `device_name=` | `timestamp="2026-12-11T20:12:02+0100"` |
| legacy | "Device standard format (legacy)" | `device="…" date=… time=…` | `date=2026-12-11 time=20:12:02`, read in the subscription's `timezone` |

`parsers.sfos_kind(fields)` tells them apart. Field names stay as the
firewall sends them in both formats. A legacy line also gets the
standard name of every field whose mapping real lines of one firewall in
both formats confirm (`priority` → `severity`, `sent_bytes` →
`bytes_sent`, `srczone` → `src_zone`, `src_country_code` →
`src_country`, `application` → `app_name`, 24 pairs, listed in
`aio_syslog_netflow._sophos.parser.LEGACY_NAMES`), added after the
line's own fields. An empty legacy value gets no standard name, as the
standard format leaves empty fields out, and a standard name the line
already carries keeps its own value. So the presets and rules work on
both formats; `RepeatFilter` presets also ignore legacy `date` and
`time`. `device` and the legacy `timestamp` (epoch seconds in SSL
lines) are not mapped. Prefer the standard format.

Real legacy lines (SFOS 22.0.3, December 2026, in
`tests/corpus/sophos-legacy/`) differ from the documentation in three
ways: `device=` does not hold `SFW` (so the value is not checked: a line
is legacy when `date=` and `time=` follow `device=`); Content Filtering
SSL lines carry `key_type` twice (the capture hid both values, so
whether they differ is not known; a key repeated with the same value is
not counted in `duplicates`); and the API login
line has a word without a key after `src_ip` (`src_ip=192.0.2.3 N/A
message=…`), which the bare-value rule reads as part of `src_ip`. The
presets use names both formats share (`log_type`, `log_subtype`,
`src_ip`), and `denied_traffic` fires on real legacy lines too.

The legacy `timezone` field holds an abbreviation such as `CET`, which
names no zone a program can look up, so the subscription's `timezone`
dates legacy lines. Set it to the firewall's zone.

## Fields seen in the capture

All values are text. Convert them where you need numbers.

| Log type / component | Typical fields |
|---|---|
| Firewall / Firewall Rule | `fw_rule_id`, `fw_rule_name`, `nat_rule_id`, `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol`, `src_mac`, `in_interface`, `out_interface`, `bytes_sent`, `bytes_received`, `packets_sent`, `packets_received`, `app_name`, `con_event` (`Start`, `Interim`, `Stop`), `con_id`, `log_occurrence` |
| Firewall / Invalid Traffic, Appliance Access, ICMP ERROR MESSAGE | as above, with `message`, `icmp_type`, `icmp_code` |
| Content Filtering / HTTP | `url`, `domain`, `http_category`, `http_category_type`, `http_status`, `used_quota` |
| Content Filtering / SSL | `sni`, `tls_version`, `cipher_suite`, `rule_name`, `profile_name`, `bitmask` |
| Event / API | `status`, `user_name`, `src_ip`, `message` |
| System Health / CPU | `system`, `user`, `idle` (percent, as `5.30%`) |
| System Health / Memory | `unit`, `total_memory`, `free`, `used` |
| System Health / Disk | one field per partition (`Configuration=16.00%`, `Reports=…`) |
| System Health / Interface | `interface`, `receivedkbytes`, `transmittedkbytes`, `…drops`, `…errors`, `collisions` |
| System Health / Live User, SSL | `users`; `ssl_count`, `non_ssl_count`, `decrypted_count` |

Every line has `device_name`, `timestamp`, `device_model`,
`device_serial_id`, `log_id`, `log_type`, `log_component`,
`log_subtype`, `log_version` and `severity`.

`log_id` is 12 digits: log type (2), component (2), subtype (2),
severity (1), message id (5). `parsers.sfos_log_id(fields)` splits it.
SFOS sums up repeated events in one line. `log_occurrence="4"` stands
for four events, and `parsers.sfos_occurrence(fields)` returns that
count (1 when the field is absent).

## Presets: summaries, repeats and events

`parsers.SOPHOS_SFOS` carries settings for its lines, so an integration
does not have to know SFOS's field names:

```python
sfos = asnf.parsers.SOPHOS_SFOS
aggregator = asnf.SyslogAggregator(fields=sfos.summary_fields)
repeats = asnf.RepeatFilter(ignore_fields=sfos.repeat_ignore)
detector = asnf.EventDetector(sfos.rules)
```

Feed the detector and the aggregator the whole batch, not what the repeat
filter lets through ([usage.md](usage.md#repeated-messages-repeatfilter)).

- `summary_fields`: `log_type`, `log_component`, `log_subtype`, `severity`,
  `fw_rule_id`, `src_zone`, `dst_zone`, what a window of lines was about.
- `repeat_ignore`: `timestamp` and `log_occurrence`, which differ
  between repeats of one event.
- `rules`: `denied_traffic` (20 denied lines from one source within a
  minute), `admin_login_failed` (3 within 5 minutes), `admin_login` (a
  successful one, web admin console or command line, per user and address; not
  through the API, where [every poll is one](sophos-log-settings.md#an-admin-login-every-half-minute)),
  `config_change` (an administrator changed a setting), `user_login_failed`
  (5 within 5 minutes), `ips_alert`, `atp_alert`, `gateway_status`
  (`log_component="Gateway"`), `sdwan_status` (SD-WAN health checks and
  route changes), `vpn_tunnel` (IPsec, SSL VPN, L2TP, PPTP, RED and
  WireGuard by their `status`), `ha_status` and `severe` (Critical or worse, by the
  line's own `severity` field: SFOS lines carry it there). Every rule
  gives at most 10 events a minute.
- `gateway_status` follows a state per gateway: its events have the
  gateway's name as `key` (two firewalls with a `WAN1` share it: give each a
  detector of its own) and `Up` or `Down` as `state`. Every change is an
  event at once, a repeat of the same state is quiet for 30 seconds, so
  the last event always says how the gateway is. A gateway line of
  another form than "Gateway <name> is <Up|Down>" arrives keyed by its
  text, without a state. `vpn_tunnel` and `ha_status` name the tunnel or
  node only in a text whose form varies: every line is an event (no
  cooldown), so a change back is never swallowed. `sdwan_status` keeps a
  30 second cooldown per text.
- `parsers.sfos_gateway(fields)` reads the gateway and its state from a
  line (`SfosGateway(name, state)`, or None), and `SOPHOS_SFOS.rule(name)`
  gives one preset rule, for example to call `rule.matches(message)`.
- The rules read parsed fields: they match only in a subscription with
  `parser=parsers.SOPHOS_SFOS`. Without it the fields are empty and no
  rule fires, without an error.

`rules_checked` names the rules matched against real lines of SFOS
22.0.3: `denied_traffic`. The others follow Sophos's syslog guides
19.0 to 23.0 ([references.md](references.md#sophos-firewall-sfos)),
whose log types, components and statuses for these messages are the
same in every version; `tests/test_sfos_presets.py` holds a case per
message ID
and the naming the real lines show (`severe` reads a real field, but no
real line has had Critical or worse yet); a capture with a gateway
failover, a VPN reconnect, an HA switch and a failed login will check
them (see "Seeing your own firewall's lines"). Rules are plain
`EventRule` objects: replace or add to them as needed,
`[*sfos.rules, my_rule]`. A later version may bring a rule with the name of
yours: [usage.md](usage.md#rules-of-a-parser-and-your-own) shows how to be safe
from that.

## Seeing your own firewall's lines

```bash
pip install aio-syslog-netflow-tools
asnf-verify-syslog --source <firewall address> --duration 600 --dump --report
```

This reports the formats, log types, line shapes and clock offset, and
writes anonymised lines for a bug report.
