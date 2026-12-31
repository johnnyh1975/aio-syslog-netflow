# Using aio-syslog-netflow

The full reference for consumers: subscribing, what a batch holds, what is
counted, health, TLS, NetFlow and the flow aggregator. For a Home Assistant
integration, read the [integration guide](integration-guide.md) first; it
says which of these to use and when.

- [Syslog](#syslog)
- [Syslog over TLS](#syslog-over-tls)
- [NetFlow](#netflow)
- [Who talks to whom: FlowAggregator](#who-talks-to-whom-flowaggregator)

## Syslog

```python
import aio_syslog_netflow as asnf


def on_batch(batch: asnf.Batch) -> None:
    # Runs in the event loop: count and buffer, never block.
    for message in batch.messages:
        ...
    if batch.losses:
        ...  # e.g. {"ring_overflow": 12} since the previous batch


hub = asnf.get_hub()
handle = await hub.subscribe(
    asnf.ListenerSpec(asnf.Transport.UDP, 5140),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_batch, max_severity=asnf.Severity.WARNING),
)
...
print(handle.stats())  # {"listener": {...}, "subscription": {...}}, no addresses
await handle.close()  # the last subscription releases the port
```

A second consumer that subscribes to the same `ListenerSpec` shares the
port and receives only its own senders. Different settings for a port
already in use raise `ListenerConflictError`; a port held by another
process raises `PortInUseError`.

The senders a subscription lists are single addresses or networks no
wider than /8 (IPv4) or /48 (IPv6); wider ones raise `ConfigError`.
List single device addresses where you can. For IPv6, list a device's
global or unique local address (ULA), not its link-local
one: the scope of a link-local address (`fe80::1%eth0`) is dropped, so
the entry accepts that address arriving on any interface. Every limit
that counts per sender, such as the connections per source, counts per
address: a host that may pick any address in its /64 counts as many
senders.

`message.facility` and `message.severity` are `asnf.Facility` and
`asnf.Severity` members (or None without PRI). A PRI with a leading
zero (`<013>`), which RFC 5424 forbids but some senders write, is read
and counted in `pri_leading_zero`. A message without PRI that starts
with a valid RFC 5424 header and a timestamp (some relays strip the PRI)
is read as RFC 5424, still counted in `no_pri`. SD-IDs and
PARAM-NAMEs over RFC 5424's 32 characters are read up to 255, as
syslog-ng does, and counted in `rfc5424_long_name`. Both are ints, so
`message.severity <= 4` and `max_severity=4` keep working, and
`message.severity.name` gives `"WARNING"` for a label.

A syslog message may be up to 8 KiB by default;
`ListenerSpec(..., max_message=...)` sets 2 to 64 KiB for that port.
Longer messages are cut to the limit on TCP and TLS (`messages_cut`)
and dropped on UDP (`oversize`).

Text is read as UTF-8. Older devices that send another character set
are read correctly with `legacy_encoding`, for example
`Subscription(..., legacy_encoding="cp1252")`: messages that are valid
UTF-8 stay UTF-8, only the others are decoded in that codec. Without it,
their invalid bytes become U+FFFD. Either way, messages that are not
valid UTF-8 are counted as `not_utf8`. The codec
must be ASCII-compatible, since the syslog header is ASCII.

Message text is delivered as the sender sent it. For text shown to
people, `strip_control=True` removes terminal escape sequences (colours,
window titles) and replaces every other control character but tab with
U+FFFD, in every field. So are the invisible Unicode characters that
change how text reads: bidirectional controls (U+202A to U+202E, U+2066
to U+2069, U+200E, U+200F, U+061C), which can show "logged out" for
text that says otherwise, zero-width space, the line and paragraph
separators U+2028 and U+2029, and a byte order mark inside the text.

A Sophos Firewall sends key=value pairs and no syslog header. With
`parser=asnf.parsers.SOPHOS_SFOS` each of its messages carries `fields`
(the pairs, values as text, in the line's order), `parser="sophos_sfos"`
the line's own time in `timestamp`, and the firewall's `device_name` as
`hostname`. A line cut short, cut to `max_message` on TCP or TLS, or
over a limit gives the fields it holds,
with `fields_partial` set and counted in `parse_partial`. A line the
parser cannot read is delivered unchanged and counted in the
subscription's `parse_errors`.
See [sophos.md](sophos.md).

pfSense and OPNsense log each packet as a list of values behind a syslog
header. `parser=asnf.parsers.PF_FILTERLOG` names them (`action`,
`src_ip`, `dst_port`, ...); header time and host name stay. Lines of the
firewall's other programs have no `fields` and count in `parse_errors`.
`parser=asnf.parsers.PF_FIREWALL` reads the most telling of those too: gateways,
logins, changed settings, VPN, intrusion detection; `event` names what
happened. See [pf.md](pf.md); neither is checked on a device yet.

A UniFi gateway sends its firewall's lines and events in the Common
Event Format. `parser=asnf.parsers.UNIFI` reads both, with the same names
where they mean the same (`action`, `src_ip`, `dst_port`, ...) and UniFi's
own keys as sent (`UNIFIfirewallPolicy`). See [unifi.md](unifi.md); not checked
on a device yet either.

`parser=asnf.parsers.OPENWRT` reads what an OpenWrt router or access
point says about Wi-Fi clients, DHCP leases, SSH and web logins, its interfaces
and dropped packets; `event` names what happened. See
[openwrt.md](openwrt.md); only Wi-Fi, web and SSH
logins are checked on a device yet.

`parser=asnf.parsers.MIKROTIK` reads the log of RouterOS in each format
it can send: its topics, and further what firewall lines, logins, changed
settings, DHCP, VPN, links and Wi-Fi clients say. See
[mikrotik.md](mikrotik.md); not checked on a device yet.

`parser=asnf.parsers.LINUX_FIREWALL` reads the packets that EdgeRouter,
VyOS, DD-WRT and Linux hosts (ufw, firewalld, your own rules) log, and SSH logins, VPN,
links and high availability there. The verdict on a packet comes from the
rule's log prefix. See [linux-firewall.md](linux-firewall.md);
not checked on a device yet.

`parser=asnf.parsers.PROXMOX` reads what a Proxmox VE host logs: logins to
the web interface and by SSH, tasks and who started them, changed settings,
backups, failing disks and the packets of its firewall. See
[proxmox.md](proxmox.md), also for how to send them; checked in part with lines of two hosts.

Batches reach a subscription at most ten times a second, earlier when
1,000 messages or 1 MiB are waiting. The callback must be a plain
function: it runs in the event loop and is never awaited, so a coroutine
function is refused with `ConfigError`.

Everything not delivered is counted by reason. Losses before routing
reach the subscriptions on
the port in `batch.losses`: `oversize`, `framing_errors` (a TCP frame
with a bad length, skipped to the next line feed, NUL or frame start),
`truncated` (a TCP connection ended inside an octet-counted frame, or
was closed by this side, to make room or on a revoked certificate, in
the middle of a line; a last line without its line feed is delivered
when the sender ends the connection), `tls_on_plain_port` (a sender speaks
TLS to a plain TCP port), `ring_overflow` (UDP only; TCP stops
reading instead), `internal_errors` and, on Linux, `kernel_drops` read
from `/proc/net/udp`. `oversize`, `framing_errors`, `truncated`,
`tls_on_plain_port` and, on a NetFlow port, `malformed` and
`unsupported_version` come from a sender that was let in, and go only to
the subscriptions that accept that sender: another integration's faulty
device on a shared port is not this subscription's loss, and does not
turn its `health()` to failing. The others go to every subscription on
the port. Losses arrive even when nothing else does, within the
delivery interval: a batch may hold no messages and only losses (it is
still true in `if batch:`).
Losses that concern no current subscription
(`unrouted`, `discarded_on_close`) appear only in the statistics.

Every limit (ring, connections, batch size, tracked exporters) is
listed with what happens when it is reached in
[limits.md](limits.md).

What the library defends against, and what it leaves to consumers, is in
[threat-model.md](threat-model.md).

`handle.stats()` returns two groups: `listener` (counters of the shared
port) and `subscription` (`delivered`, `filtered`, `pending`, `batches`,
`callback_errors`, `discarded_on_close`, and how long the callback took).
`handle.health()` sums that up for about the last five minutes:
`status` is `ok`, `degraded` (something was lost or refused, but data
gets through) or `failing` (nothing gets through, every batch raised in
the callback, or the handle is closed), and `problems` says why, with
stable names (`losses`, `all_lost`, `callback_failing`, `backpressure`,
`connections_rejected`, `tls_handshake_failures`, `tls_reload_failures`,
`flows_missing`, `missing_templates`, `exporters_sharing`, ...) that a Home Assistant
integration can use as repair-issue keys. On a shared port, losses,
refused connections and failed handshakes count for the subscriptions
that accept the sender concerned, not for the others. A problem that stops drops out
by itself after the window, so wait for it to persist across a few
updates before raising an issue.

A device that simply stops sending loses nothing and refuses nothing.
To hear about that, give the subscription `silent_after` (seconds, 60
to 86,400): the health turns `failing` with `silent` when nothing came
from any sender for that long, and `degraded` with `sender_silent` when
some senders that sent before went quiet. Silence is measured with a
monotonic clock, so a wall clock set by NTP after boot does not fake it.
`handle.last_seen()` maps each sender to the wall-clock time of its last
message or export. It holds addresses, unlike `stats()`, so keep it out
of diagnostics users share. The first 64 senders are tracked; when the
table is full, a sender heard from only once makes room for a new one
(`senders_replaced`), so addresses that each send one datagram cannot
keep a device out. Messages of senders that find no room are counted in
`stats()["subscription"]["senders_not_tracked"]`.
`update()` forgets senders the new `sources` no longer accept. A Sophos Firewall sending over TLS needs this:
after the receiver restarted it reconnects only at its next 45-minute
mark ([sophos-tls.md](sophos-tls.md)).

`handle.clock_offsets()` estimates, for the same senders, how far each
sender's clock lags behind this host's: arrival time minus the time in
the message, the least of a minute's messages, since network delay and a
backlog sent after a reconnect only add to it. Negative means the sender
is ahead. RFC 3164 times carry no zone and are read in the subscription's
`timezone`, so a sender set to another zone shows up as whole hours; a
Sophos line counts with its `timestamp` field. A value is as of the
sender's last message: compare with `last_seen()` before trusting an old
one. It holds addresses too.

An RFC 3164 time has no year either. The library takes the latest year
that puts the time at most 31 days after its arrival, counted on the
calendar and clock of the subscription's `timezone`. A line whose time
would then lie more than 366 days back is delivered without a header
(`Format.NONE`, the whole line as `msg`). So a sender whose
clock runs more than 31 days ahead is read as almost a year behind, and
`clock_offsets()` shows it as about 11 months late, not 1 month early.
So is a line whose time a consumer could not convert to UTC (the first
and last hours of year 1 and 9999).

`handle.close()` delivers what was queued when it was called;
`close(flush=False)`, or a close that is cancelled, counts it as
`discarded_on_close` instead. Close every handle before the event loop
ends: an open one keeps its port bound until the process exits.

## Messages per window: SyslogAggregator

`SyslogAggregator` sums the messages of a window per severity, per
sender (with that sender's severities) and, for the fields you name,
per value: the counts behind "messages per minute", "which device
logs errors" and "top blocked sources" views. Like `FlowAggregator` it
has no socket: feed it in the callback (about 0.4 µs per message, 0.2 µs
more per field) and close a window on your own schedule.

```python
aggregator = asnf.SyslogAggregator(fields=("log_type", "src_ip"))

def on_batch(batch: asnf.Batch) -> None:
    aggregator.add(batch)          # losses come along

summary = aggregator.rotate()      # once a minute, say
summary.messages, summary.per_second(summary.messages)
summary.severities                 # (SeverityCount(Severity.ERROR, 3), ...)
summary.top_senders(5)             # SenderTotals: source, messages, severities, worst
summary.field("src_ip").top(10)    # ValueCount("192.0.2.10", 42), ...
```

`fields` names keys of `SyslogMessage.fields` (what a parser such as
`parsers.SOPHOS_SFOS` read) or, starting with `@`, the message's own
attributes `@source`, `@hostname`, `@app_name`, `@procid`, `@msgid` and
`@msg`, the same names `EventRule` reads; at most 16. The prefix keeps
the two apart: a Sophos line's `app_name` field is `"app_name"`, the
syslog header's APP-NAME is `"@app_name"`. Values are cut to 256 characters.
The tables hold `max_senders` senders and `max_values` values per field
(16 to 16,384, default 1,024); when one is full, its least frequent
tenth is folded into `other_senders` or the field's `other`, so the
counts that remain are exact, unless a value had been folded away
earlier in the window and came back (its earlier count stays in
`other`). `missing` counts messages without the field, or with a value
that is not text. `summary.messages` always equals the sum of the
severities, and of the senders plus `other_senders`. `summary.losses`
is a mapping by reason and `summary.incomplete` says whether there were
any, as for flows; `per_second()` is None for a window of no length. `detach()` hands a closed window over to
build its summary in an executor thread, as for flows. Not thread-safe.

## Repeated messages: RepeatFilter

A sender that logs the same line hundreds of times a second floods
whoever reads the lines. `RepeatFilter` lets the first through and counts
the rest, as rsyslog and syslog-ng do with "last message repeated N
times":

```python
repeats = asnf.RepeatFilter(window=30, ignore_fields=asnf.parsers.SOPHOS_SFOS.repeat_ignore)

def on_batch(batch: asnf.Batch) -> None:
    passed, ended = repeats.filter(batch)
    for message in passed:
        show(message)
    for repeat in ended:
        show_count(repeat.message, repeat.repeats, repeat.last)

# Once in a while, for runs that ended without the message coming again:
for repeat in repeats.flush():
    show_count(repeat.message, repeat.repeats, repeat.last)
```

The same message means the same sender, host name, app name, process
id, severity and text (two hosts behind one relay stay apart).
For lines a parser read into fields, the text counts less the
`name=value` pairs named in `ignore_fields`: a Sophos line carries its
own time and a repeat count (`timestamp`, `log_occurrence`), which
differ on every repeat; its `log_id` names the kind of event and stays.
A pfSense, OPNsense, UniFi, OpenWrt, MikroTik, Linux firewall or Proxmox VE line has no
pairs under those names. If it has an ignored field, it is compared by its other
fields and by the names in `fields_repeated`, otherwise by its text.
Times are the messages' `received_at`, so the result does not depend on
when the filter runs; a time more than 5 seconds before a run's start
(the wall clock set back) ends the run. It costs about 3 µs per parsed
Sophos line with the SFOS `repeat_ignore`, 0.4 µs without ignored
fields. At most `max_keys` messages are watched (default 1,024); past
that, the run watched longest ends early and `evicted` counts it. Each
run keeps its first message, so memory is up to `max_keys` times the
listener's `max_message`; a text over 256 characters is keyed by a
16-byte digest, not a second copy. A sender who can forge a copy of a
line makes the real line count as its repeat, reported only when the
run ends. Feed
the `SyslogAggregator` the whole batch, before the filter, if its counts
should include the repeats. An `EventDetector` always needs the whole
batch: behind the filter, "down, up, down" within the window ends in
"up", as the second "down" is a repeat, and a rule that counts to 20 sees
one.

## Events: EventRule and EventDetector

"Five failed logins from one address within a minute" or "every
critical message" are rules: what matches, what it is grouped by, how
many it takes within how long, and how long to stay quiet afterwards.

```python
import re

rules = [
    asnf.EventRule(
        "failed_login",
        match={"log_subtype": "Authentication", "status": re.compile(r"^Fail")},
        key="src_ip",  # a parsed field; default "@source", the sender
        count=5,
        within=60,
        cooldown=600,
    ),
    asnf.EventRule("critical", max_severity=asnf.Severity.CRITICAL),
]
detector = asnf.EventDetector(rules)

def on_batch(batch: asnf.Batch) -> None:
    for event in detector.feed(batch):
        fire(event.rule, event.key, event.count, event.sample)
```

`match` names parsed fields, or with `@` the message's own attributes
(`@source`, `@hostname`, `@app_name`, `@procid`, `@msgid`, `@msg`); any
other name starting with `@` is refused. A string must be equal, a compiled regular
expression must be found (`search`). A message that lacks a value, or
whose value is not text, does not match. A key is cut to 256
characters. Each (rule, key) keeps the times of its last matches; each
rule keeps at most `max_keys` groups (default 1,024), so a rule whose
key a sender controls cannot push out another rule's groups. The group
touched longest ago gives way (`evicted`; `evicted_cooling` counts
those still in their cooldown, which is what rotating keys to get past
a cooldown looks like), and `prune()` drops groups
with nothing left to count. Matches during a cooldown are counted in
`suppressed`. A line that repeated a field the rule reads (a name in
`match`, `key` or `state`, or any field when `key` or `state` is a
function) counts with the first values, but apart from the other
lines, in events marked `event.ambiguous`, and is counted in the
detector's `ambiguous`: the repeat may be text the device logged rather
than its own field (see `SyslogMessage.fields_repeated`), so such an
event is a hint to check, never a reason to act alone. Counting the line
anyway keeps an attacker from hiding a failed login by adding a pair to
it; counting it apart keeps it from making clean events look certain.
The same goes for a line that may be text from inside another one, as a
line feed in a user name makes them over TCP and TLS
(`message.maybe_spliced`, for Sophos firewalls; see
[sophos.md](sophos.md)).
`trust_repeated=True` counts both with the others, unmarked. `max_per_minute` bounds a rule's events over all its keys:
a key such as `src_ip` comes from whoever sends the traffic, and a
thousand sources would otherwise be a thousand events (`limited` counts
the ones held back). An event held back leaves its group as it was, so
the group fires once there is room again instead of going quiet for its
cooldown. All rules together keep at most 262,144 groups (about 0.15 KB
each, 0.9 KB while times are held); `prune()` walks them all on the
loop, about 1 µs per group. A rule with `count=1` and no cooldown keeps no
state at all. Times are the messages' `received_at`; a time more than 5
seconds before what a group saw last is taken as the wall clock set
back, and the group starts afresh instead of staying quiet. A detector
costs about 1 µs per message for three rules and about 3.5 µs for the
twelve Sophos presets. The regular expressions run on every message: keep
them simple and anchored. [limits.md](limits.md) lists what the largest
settings cost.
Baselines and notification policy stay with the integration.

A rule can follow a state instead of counting lines: `state` names
where a message says the state (a name as for `key`, or a function), and
each key remembers the last state it reported. A change is an event at
once, whatever the cooldown; the cooldown only quiets repeats of the
same state. Down, up, down within the cooldown are three events, and the
last says down. The event carries `state` and `previous` (the state
before; `None` the first time), so a repeat after the cooldown
(`state == previous`) can be told from a change. A state rule takes one
message per event (`count=1`). When `max_per_minute` holds a change back,
the key keeps it: it comes with the next message of that state, or from
`detector.due()` once the rule has room again; call `due()` from a
periodic update. A message that reports the old state again drops it.
`prune()` keeps the groups that remember a state, so the next line of
the same state is not taken for a change; only `max_keys` drops them.

```python
asnf.EventRule("link", match={"kind": "link"}, key="port", state="state", cooldown=30)
```

`key` and `state` may also be functions of the message
(`asnf.ValueOf`), for values that are only inside a text, as the Sophos
`gateway_status` rule reads the gateway's name and state from its
message.

### Rules of a parser and your own

A parser may gain rules in a minor version, and a detector refuses two rules
of one name. So leave out the parser's where yours has the name:

```python
own = [asnf.EventRule("restart", match={"event": "reload"}, cooldown=60)]
names = {rule.name for rule in own}
detector = asnf.EventDetector(
    [*(rule for rule in asnf.parsers.MIKROTIK.rules if rule.name not in names), *own]
)
```

To get only events you know, name them instead:
`[parser.rule(name) for name in ("denied_traffic", "ssh_login")]`.

## Syslog over TLS

A TLS port (RFC 5425, usually 6514) is a TCP port with a certificate:

```python
handle = await hub.subscribe(
    asnf.ListenerSpec(
        asnf.Transport.TLS,
        6514,
        tls=asnf.TlsSettings(
            certfile="/ssl/fullchain.pem",
            keyfile="/ssl/privkey.pem",
            client_ca="/ssl/sender-ca.pem",  # optional: mutual TLS
        ),
    ),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_batch),
)
```

An encrypted key needs its password: `key_password="..."`. If your program
writes the key to a file only for the library, encrypt it with a random
password that it keeps in memory. A renewed key must have the same password,
because the settings of an open port do not change. The password is part of
the settings: consumers share a TLS port only if all of them give the same.

Senders are checked against the subscriptions before the handshake, so a
sender nobody wants costs no TLS work. With `client_ca`, a sender must
present a certificate issued by one of those CAs. Any certificate of
those CAs is accepted from any sender the subscriptions allow: it is not
tied to the sender's address, so give `client_ca` a CA that issues only
to your senders, list revoked ones with `crl="/ssl/sender-ca.crl"` (PEM,
only revocation lists, no certificates; keep it current, since OpenSSL
refuses every sender once the list is past its next update; when the
list changes, open connections of senders it now revokes are closed
within 30 s, `tls_closed_revoked`, whether the list revokes their own
certificate or one of their chain, as long as the certificate, key and
CA files can be loaded too: otherwise the old list stays in force,
`tls_reload_failures`; a list the library cannot read for
them (not PEM, or more than 100,000 entries) closes every open
connection, `tls_crl_unreadable`, as it cannot tell which are revoked;
when the file holds a list from every CA in `client_ca`, new connections
are checked along the whole chain, so a revoked intermediate CA is
refused too), or pin the
senders' certificates with `client_fingerprints=["AB:CD:...", ...]`
(SHA-256, as `openssl x509 -noout -fingerprint -sha256 -in sender.pem`
prints it; up to 64). A certificate of the CA that is not pinned is
refused right after the handshake, before anything it sent is read
(`tls_fingerprint_rejected`, which counts for `handle.health()` like a
failed handshake). OpenSSL checks no certificate again when a sender resumes
an earlier TLS 1.2 session. With `client_ca`, the library does: once the
certificate, one of its chain or the revocation list has expired, the sender
is refused (`tls_resumed_refused`, which counts for `handle.health()` too).
With `client_ca`, every message carries the
sender's verified certificate as `message.tls_peer` (`common_name`, the
subject's common name; `names`, its DNS and IP subject alternative names;
`fingerprint`), so a consumer can tell which device sent it whatever
address it came from. TLS 1.2 is the oldest
version accepted (`min_version=asnf.TlsVersion.TLS_1_3` raises it). A
certificate or key that cannot be loaded, or an encrypted key without its
password, raises `TlsError` (a `ConfigError`) naming the field before the port is bound. A
renewed certificate (for example from Let's Encrypt) is loaded within
30 seconds without rebinding (a copy that keeps the modification time
and size, such as `cp -p`, is noticed too); connections already open keep theirs, and
a renewal that cannot be loaded keeps the old one (`tls_reload_failures`).
Write a changed CA or list to a new file and rename it over the old one: a
file read half-written may end between two certificates, and then closes
the senders of the missing ones.
Finished handshakes are counted as `tls_handshakes`, failed ones as
`tls_handshake_failures`; every TCP or TLS connection let in as
`connections_accepted`. Framing is as
for TCP: octet counting or a line feed, and a NUL ends a message too,
for Sophos firmware that sent one instead of a line feed. Once a
connection has framed a message by its line end, a line that starts with
digits counts as a length only if the frame it would make is no longer
than the limit and holds no line end (but for a line feed as its last
byte, which some senders count); otherwise it is a bad frame
(`framing_errors`), skipped to its line end: a logged
user name of a line feed and `99999 ` must not turn the next 99,999
bytes of real lines into one frame.

A message longer than the limit is cut to it and delivered
(`messages_cut`, not counted as a loss); a bad frame costs that frame
only (`framing_errors`, its bytes in `bytes_skipped`), and framing goes
on at the next line feed, NUL or, on an octet-counted connection, the
next frame. The listener does
not close a TCP or TLS connection because it is quiet: Sophos SFOS does not connect again over TLS once a collector
closed on it. TCP keepalive finds a peer that is gone within about two
minutes (`connections_broken`). A port keeps up to 32 connections open,
at most 4 per sender; `ListenerSpec(..., max_connections=...)` sets 1 to
1,024. A connection gives its slot up only when a new one needs it:
one that never sent a message, or, when all slots are taken, the one
silent longest if that is over an hour (`connections_evicted`, the
latter also `connections_gave_way`; see
[limits.md](limits.md)). Other ends are counted by reason too:
`connections_ended` (the sender closed it), `connections_broken` (reset,
or keepalive found it gone), `connections_not_reading` (the sender kept asking for TLS answers and read
none, until 64 KB waited for it here besides what the kernel holds), `connections_closed_acl` (no subscription
wants the sender any more, closed as soon as `update()` or `close()`
changed that), `tls_on_plain_port`, `tls_handshake_failures`,
`tls_fingerprint_rejected`, `tls_resumed_refused`, `tls_closed_for_new_client_ca` and
`tls_closed_revoked` (with those a list could not be read for,
`tls_crl_unreadable`).

For a Sophos Firewall, step by step (certificates, firewall settings,
checking with `asnf-verify-syslog`): [sophos-tls.md](sophos-tls.md).

To try it, make a self-signed certificate:

```bash
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout privkey.pem -out fullchain.pem -days 825 \
  -subj "/CN=syslog.example.org" -addext "subjectAltName=DNS:syslog.example.org"
```

## NetFlow

A NetFlow port is a UDP port with `payload=asnf.Payload.NETFLOW`. Its
subscriptions receive a `FlowBatch` of `FlowRecord`s, one shape for every
NetFlow version: addresses, ports, protocol, packets, bytes, start and
end as seconds since the epoch, interfaces, TCP flags, ToS, sampling
rate, and further fields in `extra` under IANA IPFIX names. Versions 5,
9 and IPFIX (10) are decoded; a subscription gets version 5 unless its
`NetFlowFilter` names others (Sophos Firewall exports only v5).

```python
def on_flows(batch: asnf.FlowBatch) -> None:
    for flow in batch.flows:
        ...
    if batch.missing:
        ...  # e.g. {"192.0.2.1": 30}: flows that exporter sent that never arrived


handle = await hub.subscribe(
    asnf.ListenerSpec(asnf.Transport.UDP, 2055, asnf.Payload.NETFLOW),
    asnf.Subscription("my_integration", ["192.0.2.1"], on_flows=on_flows),
)
```

A NetFlow port calls `on_flows` with a `FlowBatch`, a syslog port
`on_batch` with a `Batch`; the other one is refused with `ConfigError`
when subscribing. Two names, so that a type checker sees which batch a
function gets.

A NetFlow datagram is accepted whole or refused whole and counted
(`malformed`, `unsupported_version`, in `batch.losses` with
`ring_overflow`, `kernel_drops` and `internal_errors`). A datagram
shorter than its header says is refused; bytes after the last record
are padding some exporters add and are ignored (`trailing_bytes` counts
such datagrams), and an export of no records is valid. An exporter whose
clock is more than a day away from the arrival time (no NTP) has its
flows dated from the arrival time instead (`exporter_clock_off`). Exporters number
their flows, as v5 specifies, or some their export datagrams instead; the
listener learns which per exporter from the first exports whose numbers
fit only one rule, learns again after a restart or when the other rule
keeps fitting, and reports no gap before it knows (`exporters_learning` in the statistics). A gap
becomes `batch.missing` (flows) or `batch.missing_exports` (datagrams,
never converted into flows) for the subscriptions that accept that
exporter, and `flows_missing` or `exports_missing` in the statistics. It
is an estimate: an export that arrives late was counted missing first and is
then counted in `flows_recovered` (`exports_recovered`); `out_of_order` and
`exporter_restarts` (a large jump, or three exports in a row behind)
count the rest. A jump of more than 4,096 (in the exporter's unit,
ahead or behind) counts only once exports follow on from it for 10
seconds, with none on the old numbering between; otherwise the jumped
export was an outlier, perhaps forged, and the numbering goes on where
it was (`sequence_outliers`). A late export fills a gap only within 10
seconds of it. Up to 256 exporting processes are tracked per port, 16
per sender address. The listener's counters count datagrams, except
those named `flows…` and `exports_…`; a subscription's `delivered`, `filtered` and
`discarded_on_close` count flows. Syslog options (`max_severity`, `include_no_pri`,
`timezone`, `keep_raw`, `legacy_encoding`, `strip_control`, `parser`) are refused on a NetFlow port, and a
`NetFlowFilter` on a syslog port, with `ConfigError`.

`handle.exporters()` says, per exporter address the subscription
accepts, what the port knows about it (`ExporterStats`): the NetFlow
versions it sent, exports decoded and refused, flows and options
records, flows (or exports) missing and recovered, what its sequence
numbers count (`numbering`, None while learning), the templates held
and data sets that came before their template, the newest sampling
rate, exports with a clock more than a day off, how long after a flow
ended its export arrived (`delay`, seconds) and the decode time per
export (`decode_us`), both averaged over about the last 16 exports, and
when it was first and last heard from. It shows, for example, an
exporter that sends late, one whose templates never came, or one that
costs much more decoding than the others. Like `last_seen()`, it holds
addresses, so keep it out of diagnostics users share. Up to 256
exporters are kept per port.

Version 9 and IPFIX describe their records with templates the exporter
sends every few minutes. Data that arrives before its template cannot
be read and is counted (`missing_template`); after a restart of the
listener, flows of these versions appear once each exporter has sent its
templates again. Templates are bounded per port (256), per sender address
(32, in at most 4 observation domains) and in size (at most 64 fields,
records of at least 8 bytes, no field of 0 bytes; `templates_rejected`
counts the others), so that no sender can push out another's templates;
when the port is full, templates that never decoded data go first, then
the address holding the most gives one up. A template that decoded a
record in the last 30 minutes is in use: new templates of its address do
not push it out (they are refused, `templates_refused`), and a changed
layout replaces it only when a second datagram brings it, at least
10 seconds after the first, with no copy of the old one between
(`templates_held_back` counts the first).

A data set is read only if it is made of whole records of the layout in
use, and, while another layout waits, only if it could not be records of
that one; any other counts as `missing_template`. The data decides, too:
sets that fit only the new layout, 10 seconds after it was first seen or
later, make it the one in use without waiting for the exporter's next
resend. An exporter that restarts and deals out its template IDs anew
therefore costs some seconds of counted data, or up to one resend
interval where the two layouts cannot be told apart by their length or
the first template was lost. A few sets may fit the old layout by chance
before that shows.

A layout that comes back within a day of being replaced means two
senders claim the template, one of them perhaps forged: it is dropped
and refused for five minutes (`templates_conflicted`). After that, data
that either layout could read is not read until only one
of the two has been heard for a resend interval and five minutes (35
minutes where the interval is not known yet).

The same happens when you change an exporter's flow settings and change
them back within a day: its flows are missing for five minutes and until
its next template resend, or up to two intervals longer if both layouts
have the same length.

Forged datagrams with an exporter's address can thus make data go
unread, for as long as they keep coming: one per resend interval is
enough. Wrong values they can cause for one resend interval at most, by
sending a layout of the same length twice at least 10 seconds apart; the
exporter's own next copy shows it. See the
[threat model](threat-model.md) (I1).

An exporter that sends a single flow per datagram never shows whether it
numbers flows or datagrams, so its losses are not reported (`missing`
stays 0). A datagram that the network delivers twice is counted in
`out_of_order` where the numbering shows it, and its flows are delivered
twice.

Templates and sequence
numbers are kept per sender address and observation domain, not per
source port: two exporting processes on one address that use the same
observation domain disturb each other's templates and numbering. That is
counted instead of hidden: a template whose layout changes again within
five minutes of its last change, or whose held-back layout comes and
goes in turn with the old one (`templates_churned`), and exports of an
exporter whose numbering is still not learned after 32 exports
(`exports_unlearned`), and exports far off the numbering that the next
export did not follow on from (`sequence_outliers`, a forger or a second
process), make the health problem `exporters_sharing`. The
fix is on the exporter: give each process its own observation domain.
At most 1,024 records and 4,096 field values are read from one datagram,
and a datagram over 9,216 bytes is dropped as `oversize` (`records_capped`
counts datagrams cut short). A data set whose last record is cut short
(bytes left after the last whole record that are not the zero padding
RFC 7011 allows) does not fit its template and counts as
`missing_template`, as above; from an exporter that is known to end its
sets like that, its whole records are delivered and it counts in
`records_truncated`. A template its exporter has not sent for a day is forgotten
(`templates_expired`): an exporter repeats its templates every few
minutes, so one silent for a day is gone or has changed. Options records describe the exporter and are
not delivered (`option_records`); the sampling rate and the exporter's
start time are taken from them. Like a template's layout, a changed rate
or start time counts only from a second options record at least 10
seconds after the first (`options_held_back` counts the first), and one
that flips back within five minutes is not believed for five minutes
(`options_conflicted`; flows then have no rate). For an exporter that
resends its options less often than every 150 seconds, both times are
twice its resend interval instead (a day at most): a change waits for
the next resend, and a forged pair between two resends shows as a
conflict when the real value comes back. After that, the next
value also needs a second record, and a different one within five
minutes is a conflict again. The old value coming back while a change
waits is counted as `options_churned`. Conflicts and churn of options
make the health problem `exporters_sharing`, as for templates: a sender
that resends a forged rate more often than the exporter can still keep
it, but not unseen. One datagram that brings two rates for the same
sampler, or two for a process without a sampler ID (records scoped to an
interface or line card), says the process has no one rate: none is
believed until five minutes after the last such datagram
(`options_scoped`, no health problem). Flows that name no
sampler, or one not known, take the exporting process's own rate or,
without one, its first sampler's. The rate is a whole number (one packet
in N): a PSAMP `samplingProbability` of 0.4 becomes 2, so counts scaled
by it are an estimate. Packets and bytes always come from the same pair
of counters (delta, total, post-observation delta or total, initiator),
the first the record has. When that pair holds running totals since the
flow began, `flow.totals` is True: adding such records up would count a
long flow's bytes again with every update. `FlowAggregator` leaves them
out and counts them in `summary.totals_skipped`. A flow whose record has no
byte or packet count (`flow.bytes` or `flow.packets` is `None`) is summed as
a flow with 0 for what it lacks; `summary.without_counts` says how many there
were, and with any of them the sums are a lower bound. A flow that names a
sampler whose rate is not known (after a restart, until the exporter's next
options records) is summed unscaled, and `summary.without_rate` counts it:
with 1:100 sampling its bytes are 100 times too low.

So that flows can be read right after a restart, keep the templates:
`handle.export_templates()` gives those of the exporters the subscription
accepts as data JSON can hold (in Home Assistant, put it in a `Store`, for
example when the integration unloads), and `handle.import_templates(state)`
loads them again after `subscribe`. Templates not sent for a day, or
already learned anew, are left out, and so are those that would push out
a live one. A loaded template is only a guess at what the exporter uses
now: data that does not fit it exactly counts as `missing_template`, and
the exporter's next copy then replaces it at once. If the exporter was
set up anew in the meantime with a layout of exactly the same length,
nothing shows that before its next copy: until then its flows are read
wrongly, and then not at all until its second copy or a resend interval
later.
Options (sampling rate, start time) are not saved; they are read again
from the exporter's next options records.

```python
handle = await hub.subscribe(spec, subscription)
if saved := await store.async_load():
    handle.import_templates(saved)
...
await store.async_save(handle.export_templates())
```

`extra` holds every element that is not a
field of `FlowRecord` under its IANA name, `ie<id>` for elements past
IANA's 351, and `e<enterprise>.<id>` for enterprise elements. Text
elements (an interface or sampler name) have control characters and
the invisible characters `strip_control` replaces turned into U+FFFD;
a float that is NaN or infinite stays as the hexadecimal text of its
bytes, since JSON cannot hold it.

## Who talks to whom: FlowAggregator

`FlowAggregator` sums flows per pair (source, destination, protocol) and
per address, for "how much flows" and "who talks to whom" views. It has
no socket of its own: feed it in the callback, which stays cheap (about
0.4 to 0.8 µs per flow while the talkers repeat; 4 to 10 µs per flow
when nearly every flow brings new addresses, as in a scan), and close a
window on your own schedule. `summary()` and `rotate()` build objects for
every entry, a few µs each, and a full table is sorted when it folds
(`max_pairs` and `max_hosts` are at most 16,384: about 6 ms per fold and
55 ms per summary there on a desktop core, four times that on a
Raspberry Pi 4). For large tables, `detach()` closes the window at no
cost and returns a `FlowWindow` whose `summary()` may run in an executor
thread, since the aggregator never touches a detached window again. The
settings (`max_pairs`, `by_port`, ...) are read-only: for other ones,
build a new aggregator. The window's length is measured on the monotonic
clock, so a step of the wall clock does not make it nil or hours long.

```python
aggregator = asnf.FlowAggregator(max_pairs=4096, max_hosts=1024)

def on_flows(batch: asnf.FlowBatch) -> None:
    aggregator.add(batch)

# every minute, say in a coordinator update:
summary = aggregator.rotate()
for pair in summary.top_pairs(10):
    print(pair.src, "->", pair.dst, asnf.protocol_name(pair.protocol), pair.bytes)
for host in summary.top_hosts(10):
    print(host.address, host.bytes_out, host.bytes_in)
```

Memory is bounded by `max_pairs` and `max_hosts`. A full table folds its
smallest tenth (by bytes) into `other_pairs` or `other_hosts`, so the
large talkers stay exact unless they had been folded away earlier in the
window (a pair that comes back starts again from zero), and the sums
still add up: `total` is the sum
of `pairs`, `other_pairs` and `unaddressed` (flows without addresses).
`by_port=True` adds the destination port to a pair. Sampled flows count
with bytes and packets multiplied by their sampling rate.

`summary.protocols` sums every flow per IP protocol (`entry.name` gives
`"TCP"`); it adds up to `total` and folding never touches it. With
`by_port=True`, `summary.ports` sums the addressed flows per (protocol,
destination port), and `other_ports` what of them was folded away with
their pairs; ICMP and ICMPv6 are left out, as exporters put type and
code in the port field. Both are built from the pairs when the summary is made, so
they cost nothing per flow. `summary.bits_per_second(entry)` turns any
of the totals into an average rate over the window (`total` without an
argument; None for a window of no length):

```python
for entry in summary.protocols[:5]:
    print(entry.name, round(summary.bits_per_second(entry) or 0), "bit/s")
for entry in summary.ports[:10]:
    print(asnf.protocol_name(entry.protocol), entry.port, entry.bytes)
```

With `local_networks=["192.0.2.0/24", "2001:db8::/32", ...]` (your own
networks, any width), each
host says whether it is `local`, and `summary.directions` splits the
traffic into `outbound`, `inbound`, `internal` and `external`.

`networks` names networks, and the most specific prefix wins:

```python
aggregator = asnf.FlowAggregator(
    networks={
        "192.0.2.0/24": "LAN",
        "192.0.2.128/25": "IoT",
        "198.51.100.0/24": "Guests",
        "2001:db8:1::/48": "LAN",
    },
    ipv6_prefix=64,
)
summary = aggregator.rotate()
for network in summary.networks:  # one entry per name, None for the rest
    print(network.name, network.bytes_out, network.bytes_in)
for pair in summary.network_pairs:  # "IoT" -> None: IoT to the Internet
    print(pair.src, "->", pair.dst, pair.bytes)
```

Each host says its `network`. `networks` and `network_pairs` are summed
as the flows come in and never folded, so they stay exact however many
hosts there are; they cost about 0.35 µs per flow. `ipv6_prefix=64`
counts every IPv6 address as its /64 (`2001:db8:1:2::/64`), in pairs,
hosts and lookups, so a device that changes its temporary addresses
stays one host. IPv4 addresses stay as they are. An IPv6 network in
`networks` or `local_networks` narrower than the prefix could never
match and is refused with `ConfigError`.

`interfaces=True` sums the flows per exporter interface, by SNMP index:
`summary.interfaces` says, for example, how much entered the firewall on
its WAN port (`bytes_in`) and left on it (`bytes_out`). Divided by
`summary.end - summary.start`, that is the line's load. Every summary
also carries what the batches of the window reported lost (`missing`,
`missing_exports`, `losses`, and the `recovered` counts);
`summary.undecoded` counts data that came and could not be read, for
example before its template was known.
`summary.incomplete` is true when anything was lost and did not come
after all (`missing` beyond `recovered`, per exporter) or could not be
read, so a view can mark
that window instead of showing a dip in traffic.

An exporter that meters each packet both where it enters and where it
leaves reports every forwarded flow twice, and the totals are then double:
the library adds up what it is told. Set the exporter to meter one
direction (usually ingress on every interface). Such records say which
they are, if at all, in `flow.extra["flowDirection"]` (0 in, 1 out), so
a consumer can also leave one kind out before `add()`.

`fan_out=True` (needs `local_networks`) counts, for every local host,
how many different addresses it sent flows to (`host.peer_count`) and how
many different destination ports (`host.port_count`, per protocol, without
ICMP). A camera that suddenly talks to 3,000 addresses, or a host that
tries 500 ports, stands out without keeping every pair: up to 16 values
are counted exactly, above that a 256-byte HyperLogLog sketch estimates
them, off by about 6.5 % typically and up to about 13 % in 95 % of
cases (`host.fan_out_estimated`). The hashes are keyed per process, so
no one can choose ports or addresses that steer the estimate. With
sampled flows only the flows the exporter sampled count: a scan under
1:N sampling shows far fewer peers and ports. It costs about 1.3 µs
more per flow from a local host, about 2 µs once the host's counters are
sketches, and about 0.8 to 0.9 KB of memory per local host. `summary.top_peers(host, 5)` lists the
addresses a host sent the most bytes to, from the pairs the summary
kept:

```python
aggregator = asnf.FlowAggregator(local_networks=["192.0.2.0/24"], fan_out=True)
...
summary = aggregator.rotate()
for host in summary.hosts:
    if host.peer_count is not None and host.peer_count > 500:
        warn(host.address, host.peer_count, summary.top_peers(host.address, 5))
```

With `ipv6_prefix`, IPv6 peers count by their prefix, as everywhere in
the aggregator: a host talking to 3,000 addresses in one /64 has one
peer there. A local host folded into `other_hosts` loses its counts and
starts again if it comes back in the window. `top_peers()` builds an
index of the pairs on its first call, so asking for every host costs one
pass. What counts as unusual for a host stays with the integration.

### Now against before: FlowHistory

`FlowHistory` keeps the last few summaries (default 12, at most 288, a
day of five-minute windows) in reduced form: the totals, every named
network and protocol, and the largest hosts of each window (default 64).
It answers "is this more than usual?" without the integration storing
anything:

```python
history = asnf.FlowHistory(windows=12)

async def every_five_minutes() -> None:
    history.add(aggregator.rotate())
    change = history.change("total")
    if change is not None and change.ratio is not None and change.ratio > 3:
        warn(f"traffic {change.ratio:.1f} times the last hour's mean")
    sparkline = [point.bits_per_second for point in history.series("host", "192.0.2.10")]
    busiest_now = history.top(5)
    busiest_hour = history.top(5, by="peak")
```

Keys are a kind and a name: `("total", None)`, `("host", address)`,
`("network", name)` and `("protocol", number)`. A host outside a
window's largest is unknown there (`None`), not zero, unless the window
had no more hosts than that. A network is unknown in a window whose aggregator
had no `networks` (a window without addressed flows reads zero). The bytes
of a key whose flows all came without a byte count are unknown too. `change()` compares the current window's
rate with the mean of the windows before it that know the key. Baselines
over days and anomaly scores stay with the integration.
