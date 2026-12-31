# Limits

Everything this library keeps, and every piece of work it does, has a
ceiling. Senders choose what they send and UDP senders choose the address
they claim, so anything without a ceiling is something a sender can pull
on. This page lists them in one place (idea from netflume's README).

The allowlist keeps unlisted senders out before anything is parsed. It
cannot keep out a sender who forges the address of a device you listed:
UDP carries no proof of origin. The limits below are what hold in that
case.

All values are module constants. They are not configuration: a consumer
that needs different values has found a design question, so please open
an issue.

## Per listener (one per transport and port)

| Constant | Default | What it bounds | When it is reached |
| --- | --- | --- | --- |
| `_listener.RING_BYTES` | 4 MiB | received data waiting to be decoded, payload plus 320 bytes per entry | UDP: the datagram is dropped, `ring_overflow`. TCP: reading pauses (`paused_reading`) until the ring drains |
| `_budget.FAIR_RESERVE` | 1/4 of the ring | the last quarter of the ring, kept for senders below their fair share (the ring divided by the senders in it, at least two) | a sender above its share is refused there, counted as `ring_overflow` and in `ring_fair_share_refusals`; a single sender alone can use three quarters |
| `_bind.DEFAULT_RCVBUF` | 4 MiB (requested; Linux grants twice that, capped at `net.core.rmem_max`) | the kernel receive buffer: at 8 MiB about 3,600 datagrams of a Sophos Firewall, which the kernel holds while the event loop is busy elsewhere | the kernel drops datagrams, `kernel_drops` (Linux). The statistics show the granted size (`rcvbuf_effective`) and the limit (`rmem_max`, Linux) |
| `ListenerSpec(max_message=)` | 8,192 bytes (2,048 to 65,536) | one syslog message; also what one line may cost: a hostile SFOS line takes up to about 2.4 ms to tokenize at the default and about 13 ms at 65,536 (x86), one for the other device parsers at most about three quarters of that, so keep the default unless a sender needs more | UDP: `oversize`. TCP and TLS: the message is cut to the limit and delivered, the rest of its frame or line is skipped, `messages_cut`; the connection stays open. A length prefix that is no number skips to the next line feed or NUL, `framing_errors`; once the connection has sent an octet-counted frame, the skip also ends at the next frame start (`MSG-LEN SP <PRI>`), and text there with neither a digit nor `<` first and no line end within the limit (the rest of a miscounted frame) is skipped the same way. The connection stays open. Skipped bytes are counted in `bytes_skipped`. `messages_cut` is no loss: the message is delivered, only its rest is gone. A TLS ClientHello on a plain TCP port is counted as `tls_on_plain_port` and that connection closed |
| `_listener.READ_BURST` | 64 | UDP datagrams read straight from the socket after each one asyncio hands over | the rest is read in the next loop turn. A datagram read this way is read into `MAX_MESSAGE + 3` bytes (NetFlow: 65,538), so `rx_bytes` counts an oversized syslog datagram as 8,195 bytes (with the default limit). A syslog message of `MAX_MESSAGE` bytes followed by CR LF or NUL is taken |
| `_listener.MAX_NETFLOW_DATAGRAM` | 9,216 bytes (a jumbo frame) | one NetFlow datagram; exporters stay within the path MTU (RFC 7011, section 10.3.3), and a larger datagram would only cost the loop time | `oversize` |
| `_listener.FRAME_PORTION` | 500 messages | messages framed from a TCP or TLS read at once, and at most four times as many steps of any kind (`_syslog.framing.STEPS_PER_MESSAGE`: an empty or bad frame is a step too). A read (up to 256 KiB, a TLS read somewhat more) is kept as bytes and framed a portion per loop turn | the rest waits unframed and all TCP reading pauses until the ring has taken it, so one connection holds at most one read |
| `_listener.RING_BYTES // 2` | 2 MiB | ring use at which TCP stops reading | all TCP connections pause (`paused_reading`) until it drains. A paused TLS connection still holds what asyncio's TLS layer had read, up to about 256 KiB each (about 8 MiB for 32 connections); plain TCP leaves it in the kernel |
| `ListenerSpec(max_connections=)` | 32 (1 to 1,024) | open TCP or TLS connections on the port; each may hold about a third of a MiB (one read and a frame) | the new connection is closed, `connections_rejected` (a stranger counts under `rejected_acl` only; a sender over `CONNECT_RATE` under `connections_rate_limited`) |
| `_listener.SPLICE_HOLD`, `SPLICE_HOLD_BEGUN` | 0.1 s, 1 s | how long the last line of a Sophos firewall on TCP or TLS waits for the next one to start, longer once that has begun | the line is delivered as it is, with `maybe_spliced` if what has begun does not start as the firewall's lines do. The second is also how long a connection that begins inside a line (its first message has no PRI) does not tell who sends: its messages with a `=` are marked until then |
| `_listener.UNREAD_ANSWERS` | 64 KiB | TLS answers (to TLS 1.3 key updates) that wait in the process for a sender to read them, besides the buffers of the kernel and of its socket; the listener itself never writes | the connection is closed (`connections_not_reading`) |
| `_listener.MAX_VERIFIED` | 256 | sender certificates per TLS port whose checked chain is remembered, for senders that resume a TLS 1.2 session | the oldest is forgotten; its sender is refused when it resumes (`tls_resumed_refused`), and the session cache is emptied, so that its next connection makes a full handshake |
| `_listener.MAX_CONNECTIONS_PER_SOURCE` | 4 | TCP connections from one sender (or `max_connections`, if lower) | as above |
| `_listener.CONNECT_RATE`, `CONNECT_BURST` | 10 per s, 20 at once | new TCP or TLS connections from one sender, so that a sender connecting again and again cannot have the loop compute handshakes without end | the new connection is closed before its handshake, `connections_rate_limited` |
| `_tls.MAX_PEER_NAMES`, `MAX_PEER_NAME` | 16 names of up to 253 characters | subject alternative names kept in `message.tls_peer` | further names, and longer ones, are left out |
| `_tls.HANDSHAKE_TIMEOUT` | 10 s | a TLS sender that connects but does not finish the handshake | the connection is closed, `tls_handshake_failures` |
| `_listener.MAINTENANCE_INTERVAL` | 30 s | how soon a renewed TLS certificate is loaded (also kernel drops and health samples) | until then new connections get the previous certificate. When the client CA file changed, open connections whose verified chain holds a certificate the new file still contains stay open (`tls_kept_for_new_client_ca`); the others are closed and reconnect under the new trust (`tls_closed_for_new_client_ca`) |
| `_listener.KEEPALIVE_IDLE`, `KEEPALIVE_INTERVAL`, `KEEPALIVE_COUNT` | 60 s, 10 s, 6 | TCP keepalive on every accepted connection (Linux and macOS) | a peer that is gone is found within about two minutes and the connection ends, `connections_broken`. A quiet connection is never closed for being quiet: some senders, Sophos SFOS over TLS among them, do not connect again |
| `_listener.EVICT_AFTER` | 60 s | when a connection gives its slot to a new one | with all slots taken, the oldest connection that has not sent a complete message for this long since it opened is closed, `connections_evicted`; one that has delivered is never pushed out by another sender, the new one is refused instead. A sender at its 4 connections replaces its own connection that was silent longest, once silent this long |
| `_listener.GIVE_WAY_AFTER` | 1 h | when a connection that has delivered gives its slot up | with all slots taken and none unused, the connection silent longest gives way to a new one if it has been silent this long, `connections_gave_way` (also in `connections_evicted`); a quiet sender is never closed otherwise |
| `_listener.ADMISSION_CACHE` | 4,096 | senders whose admission and routing are remembered per listener | emptied and built again; a change of subscriptions empties it too |
| `_listener.MAX_SENDERS_SEEN` | 64 | senders whose last message each subscription remembers (`last_seen()`, `clock_offsets()`, `sender_silent`) | the first 64 stay, except that a sender heard from only once makes room for a new one, the one heard longest ago (`senders_replaced`); messages of further senders are only counted (`senders_not_tracked`) and those senders do not count for `sender_silent` |
| `_listener.CLOCK_STEP` | 5 s | change of the wall clock against the monotonic clock that counts as the clock being set, looked at before each NetFlow datagram and at each maintenance turn; the aggregators use the same 5 s for the dates of their windows | template ages move with the step, so NTP's first sync on a board without a real-time clock does not expire every template |
| `_listener.CLOCK_WINDOW` | 60 s | window over which `clock_offsets()` takes a sender's least sample | the last whole window's least is reported, so a clock change shows within two minutes |
| `FlowAggregator(max_pairs=, max_hosts=)` | 4,096 / 1,024 (16 to 16,384) | pairs and addresses one aggregator sums per window | the smallest tenth by bytes is folded into `other_pairs` / `other_hosts` |
| `_aggregate.MAX_INTERFACES` | 1,024 | interfaces (exporter, index) one aggregator sums per window with `interfaces=True` | further interfaces count in `other_interfaces` |
| `FlowAggregator(networks=)` | 1,024 prefixes, 64 names of up to 64 characters | named networks | refused (`ConfigError`); the per-name sums are never folded: at most 65 names (with "none") and 65² pairs of names |
| `_budget.WorkBudget` | 2,000 units or 5 ms | work in one event-loop turn (one unit per message or flow, per v9/IPFIX template, options record and data set, at least one per datagram). One datagram is never split across turns: its worst case is bounded by `MAX_RECORDS` | the rest waits for the next turn, `portions_budget_exhausted` |
| `_listener.LOG_INTERVAL` | 60 s | log lines per kind of problem | further ones are not logged; the counters still count |

## Per subscription

| Constant | Default | What it bounds | When it is reached |
| --- | --- | --- | --- |
| `_listener.MAX_BATCH` | 1,000 | messages or flows in one batch | the batch goes out early; more waiting go out as further batches at once |
| `_listener.MAX_BATCH_BYTES` | 1 MiB | message text (or, per flow, 800 bytes plus 40 per `extra` element; a v9 or IPFIX datagram's flows at least 4 times its size) in one batch | the batch goes out early (a threshold: one portion of work may pass it) |
| `_listener.DELIVERY_INTERVAL` | 0.1 s | how often the callback runs | batches are combined |
| `_syslog.message.RAW_LIMIT` | 1,024 characters | `raw` with `keep_raw` | cut |

## Syslog parsing

| Constant | Default | What it bounds | When it is reached |
| --- | --- | --- | --- |
| `_syslog.rfc5424.MAX_SD_ELEMENTS` | 32 | structured data elements per message | not RFC 5424, `rfc5424_invalid`; read as RFC 3164 or plain text |
| `_syslog.rfc5424.MAX_SD_PARAMS` | 128 | structured data parameters per message | as above |
| `_syslog.rfc5424.MAX_HOSTNAME`, `MAX_APP_NAME`, `MAX_PROCID`, `MAX_MSGID` | 255, 48, 128, 32 | header fields (RFC 5424 limits) | as above |
| `_syslog.rfc5424.MAX_SD_NAME_READ` | 255 | SD-ID and PARAM-NAME length (RFC 5424: 32, `MAX_SD_NAME`) | over 32: read and counted in `rfc5424_long_name`; over 255: as above |
| `_sophos.tokenize.MAX_FIELDS` | 256 | key=value pairs in an SFOS line (`parser=parsers.SOPHOS_SFOS`) | further pairs are left out; the message has `fields_partial`, `parse_partial` of the subscription |
| `_sophos.tokenize.MAX_KEY`, `MAX_VALUE` | 64, 65,536 characters | one key, one value of an SFOS line | a longer key's pair is left out, a longer value cut; as above |
| `_parsed.MAX_PAIRS` | 256 | pairs in a CEF event (`UNIFI`, `MIKROTIK`), words of a packet line (`UNIFI`, `OPENWRT`, `LINUX_FIREWALL`, `PROXMOX`) | further ones are left out; the message has `fields_partial`, `parse_partial` of the subscription. The names left out of a CEF event count as repeated (`fields_repeated`) |
| `_pf.parser._MAX_PARTS` | 64 | commas of a filterlog line after its head (`PF_FILTERLOG`, `PF_FIREWALL`) | the rest stays together in the last part |
| `_mikrotik.parser._MAX_UNKNOWN` | 16 | parts of a firewall line `MIKROTIK` does not know | reading stops there, `fields_partial` |
| Names in the patterns of `UNIFI`, `OPENWRT`, `MIKROTIK`, `PF_FILTERLOG`, `PF_FIREWALL`, `LINUX_FIREWALL`, `PROXMOX` | 15 to 1,024 characters each, at or above what the devices allow | one name: an interface, a user, a rule | the line, or that part of it, is not read; no name is cut to fit. The name in a failed login on MikroTik has no limit but the message's: whoever tries chooses it. `tests/test_device_parser_limits.py` lists them |

## NetFlow

| Constant | Default | What it bounds | When it is reached |
| --- | --- | --- | --- |
| `_netflow.sequence.MAX_EXPORTERS` | 256 | exporting processes tracked per port | the one heard from least recently is forgotten, first among those whose numbering is not learned yet, so a sender of a few (or forged) exports cannot push out exporters that follow their sequence, `exporters_evicted`; it is learned again when it sends |
| `_netflow.sequence.MAX_DOMAINS_PER_ADDRESS` | 16 | observation domains per sender address | a domain of that address is forgotten only when it has been silent for `KEEP_HEARD` (10 minutes), the longest silent first; while all 16 were heard within that time a newcomer is not tracked, `exporters_crowded`, part of the health problem `exporters_sharing`; so one address cannot push others out and new domains forged in its name cannot push out its real exporter |
| `_exporters.MAX_EXPORTERS` (same as `_netflow.sequence.MAX_EXPORTERS`) | 256 | exporter addresses `handle.exporters()` describes per port | the one heard from least recently is forgotten and starts from zero when it sends again |
| `_netflow.sequence.OPEN_GAPS` | 4 | gaps per exporter that late exports may still fill, also after a late export splits one | older gaps stay counted as missing |
| `_netflow.sequence.MAX_GAP` | 2^20 | a forward jump still counted as loss, in the exporter's unit (flows or exports) | larger jumps are a restart, `exporter_restarts` |
| `_netflow.sequence.REORDER_WINDOW` | 4,096 | how far behind a late export may be, in the exporter's unit | further behind is a restart |
| `_netflow.sequence.CONFIRM_JUMP` | 4,096 | a jump ahead believed at once, in the exporter's unit | a larger jump, or a restart, waits: once exports have followed on from it (each within 4,096; for exporters that number flows, 4,096 + 9,216 after an export whose flows were not all counted, `UNCOUNTED_JUMP`) for `CONFIRM_AFTER` (10 s), the loss or restart counts; a second far loss ahead of a waiting one adds to it; an export that does not follow on makes the jumped one an outlier, `sequence_outliers` |
| `_netflow.sequence.RECOVER_WITHIN` | 10 s | how long after a gap a late export may fill it | a later one is counted as out of order and fills nothing; a forged "late" export sent within it can still cancel a real loss |
| `_netflow.sequence.RESTART_STREAK` | 3 | late exports in a row | the third is a restart; the exporter's numbering is learned again |
| `_netflow.sequence.LEARN_AFTER`, `LEARN_AFTER_SAME_COUNT` | 3, 8 | exports in a row that must fit one numbering rule, of differing sizes or all the same size | the rule is learned; until then no gap is reported (`exporters_learning`) |
| `_netflow.sequence.UNLEARNED_AFTER` | 32 | exports of one exporting process whose numbering is still not learned (small steps ahead after an export of one flow are left out: nothing can be learned from those) | each further export counts in `exports_unlearned` and the health problem `exporters_sharing`: most likely two processes share an address and observation domain |
| `_netflow.sequence.RELEARN_AFTER` | 3 | exports in a row that fit the other rule exactly | the rule is replaced |
| `_netflow.v5.CLOCK_TOLERANCE` | 1 day | how far the exporter's clock may be off | flows are dated from the arrival time, `exporter_clock_off` (v9 and IPFIX: flow times are moved by the clock's error) |
| `_netflow.ipfix.MAX_TEMPLATES` | 256 | v9 and IPFIX templates per port | templates that never decoded data go first, so that addresses that only send templates cannot push out one in use; among them the least recently used of the address holding the most, `templates_evicted`; its data is `missing_template` until it is sent again. A template in use (`IN_USE_WINDOW`) is never pushed out: if every template of the port is in use, the newcomer is refused, `templates_refused`. v9 and IPFIX templates of one address are kept apart |
| `_netflow.ipfix.MAX_TEMPLATES_PER_EXPORTER` | 32 | templates per sender address | that address's own least recently used template goes, so one address cannot push others out; a template in use (`IN_USE_WINDOW`) is not pushed out: if all are in use, the new one is refused, `templates_refused` |
| `_netflow.ipfix.MAX_DOMAINS_PER_EXPORTER` | 4 | observation domains with templates per sender address | the address's least recently used domain without a template in use goes with all its templates; if every domain has one in use, the new template is refused, `templates_refused` |
| `_netflow.ipfix.MAX_TEMPLATE_FIELDS` | 64 | fields in one template | the template is refused, `templates_rejected`; a refused redefinition of a template not in use also drops the old layout, so its data is `missing_template` |
| `_netflow.ipfix.MIN_DATA_RECORD`, `MIN_OPTIONS_RECORD` | 8, 4 bytes | the shortest data and options record a template may describe; a field of no bytes is refused too | as above |
| `_netflow.ipfix.MAX_RECORDS` | 1,024 | records (data and options) read from one datagram (real exporters send a few hundred per datagram) | the rest of the datagram is left unread, `records_capped` |
| `_netflow.ipfix.MAX_FIELDS_PER_MESSAGE` | 4,096 | field values decoded from one datagram: a record of many short fields costs per field, and MAC or IPv4-mapped IPv6 fields several microseconds each. Together with the datagram size, one datagram holds the loop for about 3 ms at most on the development machine (a jumbo frame of real records holds about 3,000 fields) | as above |
| `_netflow.ipfix.MAX_TEMPLATE_RECORDS`, `MAX_SETS` | 256, 1,024 | template records and sets of any kind in one datagram (real exporters send under 50 templates) | as above |
| `_netflow.ipfix.MAX_SAMPLING_RATE` | 2^24 | the largest sampling rate believed (one packet in 16 million) | a larger one is taken as no rate, so counts are not multiplied past sense |
| `_netflow.ipfix.MAX_OPTIONS_AGE` | 1 day | how long what an options record said (sampling rate, start time) is kept without being said again | forgotten at the next maintenance turn, `option_contexts_expired`: an exporter that stopped sampling usually stops sending its sampler's options too |
| `_netflow.ipfix.MAX_FLOW_TIME_OFFSET` | 366 days | how far an absolute v9/IPFIX flow time may lie from the export time | the time is taken as unset (it stays in `extra`), `flow_times_out_of_range` |
| `_netflow.ipfix.MAX_NEW_TEMPLATES_PER_MESSAGE` | 32 | template IDs one datagram may add (each new one costs a pass over the store) | further new ones are refused, `templates_rejected`, until the exporter sends them again; IDs below 256 are always refused |
| `_netflow.ipfix.MAX_TEMPLATE_AGE` | 1 day | how long ago a template may have been sent last | a held template is forgotten at the next maintenance turn, `templates_expired`; `import_templates` leaves it out |
| `_netflow.ipfix.CONFLICT_QUARANTINE` | 5 min | how long a template that decoded data is refused after its layout came back within a day of being replaced; at most `MAX_TEMPLATES_PER_EXPORTER` such refusals per address and `MAX_TEMPLATES` in all (the one that ends first goes) | its data counts as `missing_template`, `templates_conflicted` |
| `_netflow.ipfix.IN_USE_WINDOW` | 30 min | time since a template last decoded a record, within which it is in use | a different layout for it is held back (`templates_held_back`) until a second datagram brings it, `CONFIRM_SPACING` (10 s) or more after the first, with no copy of the old layout between, or until data comes after those 10 s that only the new layout fits; new templates of its address do not push it out (`templates_refused`). One datagram with a forged exporter address does not garble that exporter's flows; if its layout has records of the same length, they go unread until the exporter's next copy |
| `_netflow.ipfix.USUAL_RESEND`, `KNOWN_LONG` | 30 min, 1 h | the resend interval taken for a template known for less than an hour, or whose interval was never seen; after that the longest seen; another layout's claim to a template counts for one interval and `CHURN_WINDOW` | data that both layouts could read is counted, not decoded, that long after a conflict |
| `_netflow.ipfix.MISFIT`, `MAX_MISFITS` | 3, 8 | what a data set that does not fit its template adds, up to the most, and one that fits takes off by one | above 0 the template's data counts as `missing_template`: one odd set costs the next three, an exporter that restarted with other templates is not read until they come. An exporter whose sets end oddly right after its own template is read as before |
| `_netflow.ipfix.START_JITTER` | 5 s | difference between two start times in an exporter's options that are the same one | a larger one is a change and waits for its second record |
| `_netflow.ipfix.CHURN_WINDOW` | 5 min | time since a template last changed its layout | a further change counts in `templates_churned` and the health problem `exporters_sharing`; a single change (a new configuration) does not |
| `_netflow.ipfix.MAX_CONTEXTS`, `MAX_CONTEXTS_PER_EXPORTER`, `MAX_SAMPLERS` | 256, 4, 16 | exporting processes whose options (sampling rate, start time) are kept, in all and per sender address, samplers per process (a sampler with a change waiting, a recent change or a quarantine counts too; that state goes once `CHURN_WINDOW` or the quarantine is over) | the one heard from least recently (options or data) is forgotten, first the sender's own, `option_contexts_evicted`; a further sampler gets the process's last rate |

`exporters_evicted` should stay at zero. If it grows, something is sending
from many addresses, or forging them.

## Allowlist

| Constant | Default | What it bounds | When it is reached |
| --- | --- | --- | --- |
| `_allowlist.MIN_PREFIX` | /8 (IPv4), /48 (IPv6) | how wide a network a subscription may accept | `ConfigError` |

## Aggregators, history and detectors

These run where the consumer calls them, usually in the callback on the
event loop. Their tables are bounded; the time of a single call at the
largest settings is what to plan for (measured on a cloud x86 machine;
slower hardware takes longer). `detach()` hands a
closed window over unbuilt, so its summary can be built in an executor
thread.

| Setting or constant | Default | What it bounds | When it is reached, and what it costs |
| --- | --- | --- | --- |
| `SyslogAggregator(max_senders=, max_values=)` | 1,024 / 1,024 (16 to 16,384) | senders, and values per field, summed per window | the smallest tenth is folded into `other_senders` / the field's `other`. A fold sorts the table: 1.5 to 4 ms at 16,384 entries, so one `add()` that folds all 16 fields takes 25 to 60 ms (`heapq.nsmallest` was measured and is slower). A summary of 16 full fields takes about 0.3 s |
| `_syslog_aggregate.MAX_FIELDS`, `MAX_VALUE` | 16 fields, 256 characters | fields counted, length of a counted value | refused (`ConfigError`); a longer value is cut |
| `RepeatFilter(window=, max_keys=)` | 30 s (1 to 3,600 s), 1,024 (16 to 16,384) | runs of the same message held back | the run started longest ago ends early, `evicted`. A text longer than 256 characters is keyed by a 16-byte digest; `flush()` walks all runs. A run keeps its first message with its fields: about 9 KB for a real SFOS line, up to about 150 KB for a hostile SFOS line of 8 KiB (nothing but short keys: 256 fields and the names of the rest; about 50 KB for the other device parsers), so about 150 MB at most at the default 1,024 runs and about 2.4 GB at 16,384; a larger `max_message` costs more |
| `EventDetector(max_keys=)`, `_events.MAX_GROUPS` | 1,024 per rule (16 to 16,384), 262,144 in all | groups (rule, key) and their held times (`MAX_HELD_TIMES` 4,194,304) | the group touched longest ago gives way, `evicted`; a detector over `MAX_GROUPS` or `MAX_HELD_TIMES` is refused. A group takes about 0.15 KB, 0.9 KB while times are held; `prune()` walks all groups, about 0.2 s for 262,144 kept, 1.6 s when it drops them all |
| `_events.MAX_KEY`, `MAX_PER_MINUTE` | 256 characters, 1,000 events per rule and minute | a group's key, and the events of a rule | a longer key is cut; further events are held back, `limited` |
| `FlowAggregator(fan_out=True)` | 2 counters per local host | different peers and destination ports per local host | exact up to the counter's limit, then a 256-byte sketch; a host's counters stay under 1 KB |
| `FlowHistory(windows=, max_hosts=)` | 12 (2 to 288), 64 (1 to 1,024) | summaries kept, hosts per kept summary | the oldest window goes; hosts beyond the largest are unknown there. `top(by="peak")` over 288 windows of 1,024 hosts takes about 20 ms |
