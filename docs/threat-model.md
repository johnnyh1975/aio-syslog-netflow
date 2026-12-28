# Threat model

What this library protects, against whom, how, and what it leaves to the
consumer. It is the reasoning behind [limits.md](limits.md), which lists
the values. Review it when a milestone adds a transport, a payload or a
release path.

## What it is, in one paragraph

A library inside a long-running asyncio process (typically Home
Assistant) that binds UDP, TCP or TLS ports, receives syslog and NetFlow
from devices on the local network, and hands parsed batches to callbacks
of consumers in the same process. It has no runtime dependencies; NetFlow
v9/IPFIX decoding is a vendored, patched copy of netflume. A separate
tools package (`aio-syslog-netflow-tools`) checks a setup and can write
anonymised captures that users share in bug reports.

## Assets

| Asset | Why it matters |
| --- | --- |
| A1 The host process's event loop | Home Assistant runs everything on one loop. A stall of 100 ms is visible to users; a stall of seconds breaks automations. |
| A2 The host's memory | A receiver that grows without bound takes the whole home automation down with it. |
| A3 Integrity of delivered data | Consumers turn log lines and flows into sensors, alerts and possibly actions (block a device). Forged or misattributed data leads to wrong decisions. |
| A4 Confidentiality of what is received | Firewall logs and flows name devices, users, domains and visited sites. |
| A5 Honest loss reporting | "Nothing happened" and "we lost what happened" must be told apart, or a consumer reports a quiet network that was in fact flooded. |
| A6 The published packages | A tampered release on PyPI would run inside every Home Assistant that installs an integration using it. |
| A7 Shared captures | Dumps made with the tools leave the user's network in issue reports. |

## Actors and trust boundaries

```
 internet ─┊─ router/firewall ─┊─ LAN senders ──(UDP/TCP/TLS)──▶ Listener ──▶ consumer callbacks
           ┊                   ┊  (listed devices,               (allowlist,     (trusted, same
           ┊                   ┊   other LAN hosts,               bounds,         process)
           ┊                   ┊   forged sources)                budget)
 maintainer ──▶ GitHub (main ruleset, CI) ──▶ release workflow (env pypi, reviewer) ──▶ PyPI ──▶ users
 netflume upstream ──▶ vendor script (pinned tag + sdist hash) ──▶ _vendor/ + patches
```

| Actor | Trusted for | Not trusted for |
| --- | --- | --- |
| T1 Listed device (e.g. the Sophos Firewall) | being the source of its data | well-formed data: firmware bugs, odd formats, bursts |
| T2 Another LAN host | nothing | anything; it can send to the port and forge UDP source addresses |
| T3 The internet | nothing | the ports must not be reachable from it (see assumptions) |
| T4 Consumer code in the process | everything: it shares the process | its callbacks being fast or bug-free |
| T5 Whoever can write the TLS certificate files | the certificate | (same trust as the host's file system) |
| T6 Maintainer, CI, GitHub, PyPI | publishing | acting outside the protected paths |
| T7 netflume upstream | code reviewed at a pinned tag | later releases without review |
| T8 A reader of a shared capture | nothing | anything not anonymised |

## Assumptions

- The listening ports are reachable from the local network only. The
  library cannot tell a port forward from the internet from a LAN sender.
- The host, its file system and the Python interpreter are trusted.
- Consumers in the process are trusted code; their callbacks may be slow
  or raise, but they are not hostile.
- Plain UDP and TCP carry no proof of origin and no confidentiality.
  Only TLS, with a client CA (mutual TLS), proves who sent a syslog line.
  NetFlow has no authenticated transport at all.

## Threats and mitigations

IDs are stable; reference them in issues and pull requests.

### Availability (A1, A2, A5)

| ID | Threat | Mitigation | Evidence | Residual |
| --- | --- | --- | --- | --- |
| D1 | A stranger (T2) floods the port | Allowlist before anything is parsed (`admit`, cached for 4,096 sources); strangers cost one lookup and count under `rejected_acl` | `tests/test_allowlist.py`, `tests/test_hub_udp.py` | Kernel and socket buffer still take the datagrams |
| D2 | A listed or forged sender floods faster than decoding | Byte ring of 4 MiB with a fair-share reserve per sender; UDP drops with `ring_overflow`, TCP pauses reading; losses reach every subscription in `Batch.losses` and in `health()` | `tests/test_listener_internals.py`, `tests/test_load.py` | The last quarter of the ring is kept for senders below their fair share, so a flood from one address leaves room for the others (`ring_fair_share_refusals`, `tests/test_budget.py`). A flood from many forged addresses still shares the ring with them |
| D3 | One message, datagram or connection holds the loop | Work budget of 2,000 units or 5 ms per turn; TCP framed 500 messages or 2,000 framing steps (empty and bad frames included) per turn, each skip searching only up to the next line end; NetFlow datagrams of at most 9,216 bytes, `MAX_RECORDS` 1,024, `MAX_FIELDS_PER_MESSAGE` 4,096, `MAX_TEMPLATE_RECORDS` 256 and `MAX_SETS` 1,024 per datagram (about 3 ms worst case on x86 in the December 2026 input-path review, which found 14 to 28 ms with 64 KiB datagrams of IPv4-mapped IPv6 or one-byte MAC fields; a Raspberry Pi is slower) | `tests/test_budget.py`, `tests/test_netflow_bounds.py`, `scripts/bench_listener.py` | A single NetFlow datagram is not split across turns. Accepted: after a bad octet-counted frame, the search for the next frame start runs over the whole buffered read, about 8 ms for a 256 KiB read of junk on x86, once per read and linear; framing and tokenizing 256 KiB of real SFOS lines takes about 5 ms, so this is no amplification, and only a listed sender with a real TCP connection can send it. Raising `max_message` raises what one line costs: at 65,536 bytes a hostile SFOS line takes up to about 13 ms to tokenize, at the default 8,192 about 2.4 ms. Keep the default unless a sender needs more |
| D4 | Input built to make a parser or regex slow (ReDoS, nested structures, empty sets) | Parsers are linear by construction; every compiled pattern of library and tools (text and bytes) is run over hostile 64 KiB inputs, the largest message `max_message` allows, with a time bound; patterns the library only runs anchored or behind a whole-text guard are run that way; Hypothesis property tests | `tests/test_linear_time.py`, `tests/test_regex_time.py`, `tests/test_properties.py`, `tests/test_device_parser_properties.py` | New patterns are covered automatically; new non-regex loops need their own bound |
| D5 | State tables grown by forged sources (exporters, templates, option contexts, TCP connections) | Every table has a ceiling and a per-address quota, with eviction that prefers what was never used (templates; a template counts as used only once a record was decoded with it, and among used ones the least recently used goes), what never proved a sequence (exporters), or what was heard from least recently | `tests/test_netflow_bounds.py`, `tests/test_netflume_hardening.py`, limits.md | Forged addresses push out each other and newcomers first; only a forger that keeps a consistent sequence per address competes with real exporters. `exporters_evicted` and `templates_evicted` show it |
| D6 | Slow or silent TCP/TLS clients hold connection slots (slowloris) | 32 connections, 4 per source; 10 s TLS handshake timeout; a connection without a complete message gives its slot to a new one after 60 s; a dead peer is found by TCP keepalive in about 2 min (no idle timeout, as SFOS reconnects only every 45 minutes); a refused newcomer pushes nobody out; at most 10 new connections per second and source (burst 20), the rest closed before the handshake (`connections_rate_limited`); one that makes TLS 1.3 answer key updates and reads none of the answers is closed once 64 KB wait for it here (`connections_not_reading`) | `tests/test_hub_tcp.py`, `tests/test_hub_tls.py` | A forged-source TCP connection needs a completed handshake, so only real LAN hosts can do this. Allowlisted hosts that each delivered one message can hold all slots only while they keep sending at least once an hour: a connection silent longer gives way to a new one when all are taken (`connections_gave_way`). `max_connections` sets the slots. An accepted sender that floods TLS 1.3 key updates, reading the answers or connecting again each time, keeps the loop busy: asyncio takes up to 256 KB of them in one step, about 0.3 s, and tells the library nothing of it (measured, `docs/performance.md`). With `client_ca` only the holder of a valid certificate can |
| D7 | A slow or raising consumer callback | Batched delivery at most 10 times a second; slow callbacks are logged; exceptions are caught, counted and logged; `health()` reports them | `tests/test_hub_udp.py`, `tests/test_health.py` | A callback that blocks still blocks the loop: consumers must only count and buffer |
| D8 | Losses that go unnoticed | Kernel drops (Linux), ring overflow, framing errors, NetFlow sequence gaps, losses for nobody (`unrouted`) are all counted; `health()` turns them into `degraded`/`failing` | `tests/test_health.py`, `tests/test_netflow_sequence.py` | Kernel drops are read every 30 s, Linux only |
| D9 | A log file flood from repeated problems | Each kind of problem is logged at most once a minute; counters keep counting | `tests/test_listener_details.py` | — |
| D10 | Senders grow the tables of the consumer-side helpers (event groups keyed by `src_ip`, repeat runs, aggregated values, fan-out counters) | Every table has a ceiling: `max_keys` per rule and `MAX_GROUPS` 262,144 in all, keys cut to 256 characters, `RepeatFilter(max_keys=)`, `SyslogAggregator(max_senders=, max_values=)` with folding, two fixed-size counters per local host; what gives way is counted (`evicted`, `evicted_cooling`, `other`) | `tests/test_events.py`, `tests/test_repeat_filter.py`, `tests/test_syslog_aggregate.py`, `tests/test_fan_out.py` | Folding, `summary()`, `prune()` and `top()` take milliseconds to a few tenths of a second at the largest settings on the loop (limits.md); `detach()` builds a summary in a thread. Forged keys push out real groups: rotating keys to get past a cooldown shows as `evicted_cooling` |
| D11 | A forger spends a rule's event limit so that real events are held back | `max_per_minute` per rule (1,000 by default) bounds the events a key a sender controls can raise; a held-back event leaves its group ready, so it fires once there is room again instead of starting its cooldown | `tests/test_events.py` | The limit is shared by all keys of a rule: a flood of matching forged lines delays real events of that rule (`limited`) |

### Integrity (A3)

| ID | Threat | Mitigation | Evidence | Residual |
| --- | --- | --- | --- | --- |
| I1 | A LAN host forges UDP datagrams with a listed device's address | None possible on UDP. TLS with a client CA for syslog. For v9 and IPFIX, a forged datagram cannot change or push out templates in use (`IN_USE_WINDOW`): a changed layout needs a second datagram at least 10 s later, new templates are refused rather than evicting; while two layouts claim a template, a data set is read only if it fits the one in use exactly and could not be the other's, and is counted otherwise (`missing_template`); a layout that flips back within a day is refused for 5 minutes, and data that both could read is counted, not decoded, until only one of them has been heard for a resend interval (`templates_conflicted`); options records (sampling rate, start time) are held to the same rules (`options_held_back`, `options_conflicted`, `options_churned`, part of `exporters_sharing`; a forger that resends a value faster than the exporter can keep it, but not unseen); a far sequence jump counts only once exports have followed on from it for 10 s, with none on the old numbering between (`sequence_outliers`); a late export fills a gap only within 10 s of it, so forged ones sent later cannot cancel a real loss (one sent within 10 s still can); an export cut short (capped records, a missing template) leaves the next number unknown only if it followed on from the numbering, so a forged one far off cannot hide the next gap, and its outlier counts as `exporters_sharing` | `docs/sophos-tls.md`, `tests/test_netflow_template_poisoning.py` | **Consumers must treat UDP syslog and all NetFlow as claims, not facts.** Do not take irreversible actions (blocking, alerts to the police) on one line alone. The per-sender views are claims too: one forged datagram with a future time stamp sets the skew `clock_offsets()` reports (it keeps the least sample per window), forged datagrams keep `last_seen` fresh and so hide `sender_silent` for a dead device, and with a network in `sources` they can fill the tracked senders (`senders_not_tracked`). Known limits of the NetFlow protections, all against a forger on the LAN: a forged layout with records of the same length as the real one, sent twice at least 10 s apart between two of the exporter's resends, is believed until the exporter's next copy (then a conflict, seen as `templates_conflicted`), so flows of up to one resend interval can carry values from the wrong fields; a single one of the same length costs up to one resend interval of counted data (35 minutes in the first hour of a template), (after a real change, one of the layout before does so for a day whatever its length), and one per interval keeps the exporter's data unread for as long as it goes on, seen as `missing_templates` and `exporters_sharing`; datagrams that do not fit the template cost the three sets after each; a copy of a real datagram sent again is counted as late or as a duplicate only where the numbering shows it, and its flows are delivered twice; a forger that resends an options value more often than the exporter keeps it (seen as `options_churned`); after a conflict, one forged record per cycle keeps the real rate unbelieved, as each second value within five minutes of a quarantine's end is a new quarantine (seen as `options_conflicted`); while a process has no rate, one forged record for a new sampler sets the first-sampler fallback at once; one datagram with two rates for one name leaves the process without a rate for five minutes, counted only in `options_scoped`, because exporters that sample per interface send exactly that; forged observation domains can take the place of a real process of the address that was silent for 10 minutes, and while 16 forged ones are heard a returning or new process is not tracked (`exporters_crowded`, part of `exporters_sharing`); two far losses that add up before the first is confirmed keep one gap for late exports, from the first loss, so late exports of the second loss can count as missing |
| I2 | A sender is attributed to the wrong subscription | Routing by the allowlist of each subscription, per exact source address; a subscription sees only its senders | `tests/test_allowlist.py`, `tests/test_hub_udp.py` | Several subscriptions listing the same sender each get its data (by design) |
| I3 | Crafted fields mislead consumers (timestamps in the far future, hostnames with control characters, huge numbers) | Times outside a day of clock error (v5) or 366 days (v9/IPFIX, absolute and relative) are replaced or unset and counted; sampling rates above 2^24 are no rate; header fields bounded by RFC 5424 limits; integers decoded by size; `raw` cut to 1,024 characters | `tests/test_netflow_v5.py`, `tests/test_netflow_ipfix_details.py`, `tests/test_syslog_rfc5424.py` | Message text is delivered as sent unless the subscription sets `strip_control`, which removes terminal escapes and replaces control characters. Consumers must still escape it before showing it in HTML or using it in templates |
| I4 | Saved NetFlow templates (`import_templates`) poison decoding after a restart | State is validated, limited to accepted exporters, to the port's bounds and to templates sent within a day; a live template always wins; a loaded one reads only data that fits it exactly until the exporter confirmed it | `tests/test_netflow_template_state.py` | The state file is as trusted as the host's file system |
| I5 | A renewed TLS certificate is half written | The new context is loaded first; on failure the old one stays, the attempt is counted (`tls_reload_failures`) and retried | `tests/test_hub_tls.py` | A changed client CA closes, within one maintenance interval (30 s), the connections whose verified chain it no longer contains (`tls_closed_for_new_client_ca`); those it still trusts stay (`tls_kept_for_new_client_ca`); a connection still in its handshake at that moment is checked at the next maintenance |
| I6 | Another certificate of the client CA (another firewall's, or one the CA issued for something else) is used to send in a device's name | `TlsSettings(client_fingerprints=...)` pins the senders' certificates by SHA-256; an unpinned one is refused after the handshake, before its data is taken (`tls_fingerprint_rejected`) | `tests/test_hub_tls.py` | Without pins any certificate of `client_ca` is accepted from the allowed addresses. `TlsSettings(crl=...)` refuses revoked certificates on new connections; when the list changes, open connections whose verified chain it now revokes are closed within one maintenance interval (`tls_closed_revoked`); the others stay. A list the library cannot read for open connections (not PEM, more than 100,000 entries) closes them all (`tls_crl_unreadable`), since none can be shown not to be revoked. A new list takes effect only once certificate, key and CA load too (`tls_reload_failures` until then). OpenSSL checks neither expiry nor list again when a TLS 1.2 sender resumes a session: the listener remembers until when the chain and the lists of the full handshake are good, and refuses the session after that (`tls_resumed_refused`). Changing `client_fingerprints` means a new `ListenerSpec`, which takes effect for new connections |
| I7 | One forged line raises an event (rules with `count=1`, such as the `severe` preset), or many raise a counted one | None beyond I1: an event is a claim about lines, as the lines are. Presets name which rules were checked against real lines (`rules_checked`) | `tests/test_sfos_presets.py` | **An event from UDP syslog is a claim.** Confirm before acting on it, and prefer rules that need several lines |
| I8 | Chosen ports or addresses steer the fan-out estimate up or down | Values are hashed with a key drawn once per process before they land in the sketch, so no one can choose values for chosen registers; exact counting up to 16 values | `tests/test_fan_out.py` | Many real different values still count, as they should; a forger can add peers that were never talked to (I1) |
| I10 | Text a listed device logs (a user name from a failed VPN or portal login, a URL) carries `" key="value` pairs, because Sophos escapes no quote; the first value of a key wins, so an injected `src_ip` comes before the real one | The message names keys that came more than once, or were named inside a value (a value that swallowed the real pair), in `fields_repeated`, and legacy lines mark a standard name that clashes with its legacy field; an `EventRule` that reads such a field counts the line apart, in events marked `Event.ambiguous`, so injected pairs can neither hide an event nor pass as a clean one (`EventDetector.ambiguous` counts such lines; `trust_repeated=True` counts them unmarked). `strip_control` never removes a quote, and removes only whole escape sequences, so it cannot change how a line splits into pairs | `tests/test_sfos_repeated_keys.py` | An injected key the real line does not carry, added with balanced quotes, is neither a repeat nor named inside a value, and is not flagged: rules should match on fields every line of their kind carries. A repeated field whose first value is the injected one can still keep a line from matching a rule at all. SFOS 22.0.1 does log such a user name unescaped (measured over UDP with failed logins to its API; other lines and versions not). A name so long that the firewall itself cuts the line may leave out the real pairs without a trace |
| I11 | Text a listed device logs carries a line feed or NUL, so that a TCP or TLS stream framed by line ends splits one real line into several: the part after the first break can be a whole line of the attacker's choosing, with its own PRI and fields, on the device's own (even mutually authenticated) connection | A line that starts with digits after line-framed messages is a length only if the frame it would make is no longer than `max_message` and holds no line end, otherwise a bad frame (`framing_errors`), so such text cannot swallow the real lines that follow. The rest of the real line after the break has no PRI and no first pair, so it fails to parse (`parse_errors`). For Sophos firewalls, whose every line starts with the serial number: on a connection whose first line does, a line that does not start with the same one, and the line before it (also before a bad frame), whose end may be the stranger's, are marked `maybe_spliced` and make events `ambiguous`; the last line of a read is held up to 0.1 s (`SPLICE_HOLD`; 1 s once the next has begun) to see what follows | `tests/test_syslog_framing.py`, `tests/test_sfos_spliced_lines.py` | **Not prevented, only made harder**: who knows the serial number can write lines that nothing tells from real ones, and it is no secret (the firewall's own certificate may name it). A name so long that the firewall cuts the line before its end leaves no rest to see (I10). A connection that begins inside a line, exactly where a stranger's line starts, is not taken for a firewall's (whether SFOS ever goes on inside a line after a new connection is not known). Lines through a relay that adds a header, and lines of the other parsers, are not marked. SFOS 22.0.1 writes a line feed of a user name into its lines as it is (measured over UDP with failed logins to its API); that a firewall's TCP or TLS stream splits there follows from its framing and has not been tried with one. Whether the devices of the other parsers write one is not verified. So treat events over TCP or TLS as claims, as over UDP (where a program that splits its own text at a line feed sends each part as a message of its own), and read `parse_errors` or `maybe_spliced` on an SFOS port as a possible split line. Octet-counted framing (RFC 5425) is not affected, but SFOS does not offer it |
| I9 | A forged copy of a line, sent first, makes the real line a repeat | `RepeatFilter` keys runs by sender address, host name, app, process, severity and text, so only a copy in the sender's name can fold a line. A line of a device parser other than Sophos's that has an ignored field is keyed by its other fields and the names in `fields_repeated`, so a line whose values a client's name brought cannot fold a real one; the run ends with its count | `tests/test_repeat_filter.py` | The real line is only counted, in the `Repeat` that ends the run up to `window` seconds later; the message that passed is the forged copy, which has the same text and sender address |
| I12 | A device logs text that a stranger chooses (a name looked up in the DNS, a user name at the SSH login, a DHCP client's host name), and that text is a whole line of another program: a firewall drop, a login, an IPS alert | A line is read only as what the program named in front of it can log. `OPENWRT` knows the names of the programs it reads, `PF_FILTERLOG` refuses a line of any program but `filterlog`, `PF_FIREWALL` reads each line as what its program can log and matches a user name up to the program's own last words, an OpenVPN address only at the line's start or behind the name of a client that is in, and gives an SSH login no address where a certificate's text makes it uncertain, `UNIFI` refuses a line that names any program but `kernel` or `CEF`, `LINUX_FIREWALL` reads packets only from `kernel` and does as `PF_FIREWALL` with the other programs, `MIKROTIK` goes by the topics and accepts each message only as a whole. A client's name that adds pairs to a CEF event is marked in `fields_repeated`: a key that comes twice, one of CEF's own that first comes behind such a name, one that only the event's header has (`event_id`), and an address or verdict that UniFi contradicts elsewhere in the event | `tests/test_device_parser_properties.py`, `tests/test_unifi_parser.py`, `tests/test_openwrt_parser.py`, `tests/test_mikrotik_parser.py`, `tests/test_linux_firewall_parser.py`, `tests/test_pf_system.py`, `tests/test_device_events.py` | RouterOS's syslog format sends no topics: there only the message's own words tell what it is. A pair under one of UniFi's own keys that a name adds and the event does not have otherwise is not marked, nor is an address taken from it. On OpenWrt, a script that logs a stranger's text without a process number (`logger "$text"`) can log a line of another program. A line feed in such a text may give a whole line of the same program (I11), such as a web login of `PF_FIREWALL`: whoever acts on one should check the firewall first. Of these parsers only `OPENWRT` has been checked on a device, and only its Wi-Fi, web and SSH logins |

### Confidentiality (A4, A7)

| ID | Threat | Mitigation | Evidence | Residual |
| --- | --- | --- | --- | --- |
| C1 | Log content leaks through the library's own logs | Log lines name ports, owners, counts and, for TLS handshake failures, the sender address; never message content | code review of every `_LOGGER` call | Consumer logs are the consumer's matter |
| C2 | Statistics or diagnostics leak addresses | `stats()` and `health()` carry no addresses | code review; counters only | Consumers' diagnostics must apply their own redaction |
| C3 | Eavesdropping on the LAN | TLS for syslog (TLS 1.2 or later, no session tickets, no renegotiation, optional mutual TLS) | `tests/test_hub_tls.py` | UDP/TCP syslog and all NetFlow are plain text on the wire |
| C4 | Shared captures reveal the user's network | Tools anonymise addresses (v4, v6, MAC), host and user names, e-mail addresses, URLs, key/value pairs by key, certificate names, paths; reports go through the same anonymiser | `tools/tests/` | Anonymisation is best effort on free text: the tools ask users to read a dump before sharing it |
| C5 | Private data committed to the repository | `scripts/check_private_data.py` in CI (private, public and ULA addresses, MACs, e-mail addresses) | `tests/test_check_private_data.py` | Values written in pieces in tests on purpose |

### Supply chain and release (A6)

| ID | Threat | Mitigation | Evidence | Residual |
| --- | --- | --- | --- | --- |
| S1 | A malicious or broken runtime dependency | None: the library has no runtime dependencies | `pyproject.toml` | — |
| S2 | A tampered or changed netflume | Vendored from a pinned tag commit and a checked sdist hash; local patches kept as files; CI checks the copy against tag plus patches | `scripts/vendor_netflume.py --check`, `tests/test_vendor_script.py` | Upstream changes need a manual review before an update |
| S3 | A change reaches main without review | Ruleset on main: pull request required, no force push or deletion, 8 required checks including CodeQL | GitHub settings | The maintainer can bypass as admin |
| S4 | A release from an unreviewed commit or a stolen token | Trusted publishing (OIDC, no stored token); environment `pypi` with a required reviewer and only `main`/`v*`; the workflow refuses commits not on main | `.github/workflows/release.yml` | The reviewer's GitHub account is the key |
| S5 | A release that differs from its source | Reproducible build from a fresh clone with pinned build tools and `SOURCE_DATE_EPOCH`; CI builds twice and compares hashes; an existing version on PyPI is compared, not overwritten | `scripts/normalize_sdist.py`, `scripts/check_published.py`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` | Build tools, their dependencies and the setuptools of the isolated build are pinned by hash (`build-requirements.txt`, `PIP_REQUIRE_HASHES`). The release builds in a job that installs nothing else; the test tools (pinned by version only) run in an earlier job, and every later job checks the files against the digests the build job recorded. Anyone can rebuild and compare (CONTRIBUTING.md) |
| S6 | Compromised GitHub Actions | Actions pinned by commit SHA; `zizmor` and `actionlint` in CI (job "Workflows", both pinned by hash in `workflow-lint-requirements.txt`); Dependabot for updates | `.github/workflows/ci.yml` | Trust in GitHub-hosted runners |
| S7 | Tools pulling in a different library version | The tools pin the library exactly | `tests/test_version_pin.py` | — |

## Out of scope

- Ports reachable from the internet. Do not forward them.
- Hostile code in the same process.
- Authenticating UDP senders; no standard exists for syslog or NetFlow.
- Denial of service against the kernel's network stack or the LAN.
- What consumers do with the data, beyond the advice below.

## Advice for consumers

1. Offer the bind address in the configuration; bind to the LAN
   interface, not every address, where the host has several networks.
   The default binds every address, so a host with a second network
   (a guest network, a VPN) receives from it too; the allowlist still
   drops those senders, but only after the kernel delivered them.
2. List single device addresses, not networks, in subscriptions. For
   IPv6, list global or ULA addresses: a link-local entry's scope is
   dropped, so it matches that address on every interface.
3. Prefer syslog over TLS with a client CA where the device supports it.
4. Treat received data as claims (I1); confirm before acting on it.
5. Set `strip_control` for text that is shown to people, and escape
   message text before showing it in HTML or templates (I3).
6. Keep callbacks short: count, buffer, return (D7).
7. Raise a repair issue from `handle.health()` only after a problem has
   persisted over a few updates, and clear it when health is `ok` again.
8. Store `export_templates()` state where only the process can write it (I4).
9. Build large summaries with `detach()` off the loop, and act on events
   only with the same care as on single lines (D10, I7).

## Open items

- An SBOM (S5), optional.
