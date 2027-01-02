# Changelog

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Diagnose integration: performance of OpenWrt access points. A script for
  the access point (`contrib/openwrt/ap-monitor-install.sh`) sends processor
  load, memory, airtime, cable errors, answer times, driver faults and the
  devices of each Wi-Fi as IPFIX records to a NetFlow entry; the integration
  compares all access points, gives recommendations with the figures behind
  them, looks up a time or a device, shows the last weeks, and shows a
  repair issue when memory or a core is full, a radio crashed, or an access
  point restarted or went silent
  ([docs/access-points.md](docs/access-points.md)).
- `parsers.PROXMOX` reads what a Proxmox VE host logs: logins to the web
  interface and by SSH, tasks and who started them, changed settings, failed
  backups, failing disks (from `smartd` and ZFS) and the packets of its
  firewall, with event rules. The Diagnose integration offers the device. Read
  from Proxmox's source and checked in part with lines of two hosts;
  [docs/proxmox.md](docs/proxmox.md) also says how to send the lines.
- `FlowSummary.without_counts`: how many flows came without a byte or packet
  count. `FlowAggregator` sums them with 0 for what they lack, and until now
  nothing showed that.
- `FlowSummary.without_rate`: how many flows name a sampler whose rate is not
  known, as after a restart until the exporter's next options records.
  `FlowAggregator` sums them unscaled, and until now nothing showed that.

### Changed

- docs/comparison.md: as of 2 January 2027, with 1.6.1 of this library and
  Fluent Bit 5.2.3.

### Fixed

- `FlowHistory`: a host, network or protocol whose flows all came without a
  byte count has unknown bytes (`None`) in that window, no longer 0, and
  `top()` leaves it out.

## [1.6.1] - 2026-12-28

### Added

- The Diagnose integration keeps the NetFlow v9 and IPFIX templates of an
  entry over a restart of Home Assistant, so flows can be read at once.
- `FlowBatch.undecoded` and `FlowSummary.undecoded` count, per exporter, data
  that came and could not be read; `FlowSummary.incomplete` is true with it.
  Before, such a window looked complete. These fields are new in a patch
  release because they belong to that correction; they come last and have a
  default.

### Changed

- `asnf-verify-syslog --dump` and "save anonymised sample lines" of the
  Diagnose integration now replace every word that logs do not usually use
  with `word1`, `word2`, …. Lines of devices the tools do not know are harder
  to read for it.

### Fixed

- NetFlow v9 and IPFIX: after an exporter restarted and dealt out its template
  IDs anew, its data was read with the old layout until the new one was
  believed, up to a whole resend interval: flows with values from the wrong
  fields, with impossible byte counts among them. Data is now read only if it
  fits the layout in use exactly and could not be the waiting one's; the rest
  counts in `missing_template`. The new layout is believed as soon as the data
  shows it. The same holds for templates loaded with `import_templates()`.
- A forged layout that got through was noticed by the exporter's own next copy
  only if that came within five minutes, and could stay for good. Now that copy
  always ends it, and neither layout is believed again before only one of them
  is heard. The price: forged datagrams can keep more data unread than before
  (counted, and shown in `handle.health()`).
- `handle.health()` no longer reports `missing_templates` for data of the first
  five minutes. It left that phase out while it lasted, and showed it for some
  minutes right after it.
- `handle.health()` no longer reports `exporters_sharing` for an exporter that
  sends one flow per datagram and loses a datagram now and then.
- NetFlow v5 and v9: a flow that began more than 24.8 days before its export
  was dated into the future.
- IPFIX: flow times of an exporter that just restarted are None until its new
  start time is believed, instead of being off by its uptime before (by less
  than a day they can still be off until the first new options record). A start
  time that an exporter works out anew each time, some milliseconds apart, is
  one start time.
- The windows of `FlowAggregator` and `SyslogAggregator` follow the wall clock
  after it was set (NTP's first sync). Before, they kept the wrong date until
  the process ended.
- A clock step just before a datagram no longer moves the age of the templates
  in it.
- The documentation of `fan_out` named the wrong limit: counts are exact up to
  16, estimated after.

### Security

- Syslog captures made with `asnf-verify-syslog --dump` could still show names,
  addresses and passwords. The anonymiser replaced what it
  recognised and kept the rest, and it did not recognise user, device and
  network names in the wording of many programs (OpenSSH, sudo, OpenVPN,
  strongSwan, dnsmasq, MikroTik, UniFi, pfSense), `password: …` in free text,
  several spellings of a MAC address, and the last value of a line that was cut
  off. **Do not share a capture that was made with an earlier version.** Read
  every line of a new one as well: a name that is an ordinary word stays.
  Captures of NetFlow were not affected.
- Reports show no user name from a Windows path or a home folder, and no host
  name that was given to `--source`.

## [1.6.0] - 2026-12-28

### Added

- `SyslogMessage.maybe_spliced` marks lines of a Sophos firewall over TCP or
  TLS that may be text from inside another line. SFOS writes a user name into
  its log as it was typed, line feeds included, so a failed login could put
  whole lines of its own into the stream. Lines that do not start with the
  firewall's serial number, and the line before each, are now marked, counted
  in the listener's `maybe_spliced`, and make events `ambiguous`; before,
  events from such lines looked certain. This makes forging harder, not
  impossible: see I11 in [docs/threat-model.md](docs/threat-model.md). UDP is
  not affected, and the lines of other devices are not checked.

### Security

- With `client_ca`, a sender that resumes a TLS 1.2 session is refused once its
  certificate, one of its chain or the revocation list has expired
  (`tls_resumed_refused`, which counts for `handle.health()` like a failed
  handshake). OpenSSL checks none of them again when a session is resumed, so
  the sender could go on for up to two hours. A sender whose certificate is good goes on as
  before.
- A sender that keeps asking for TLS 1.3 key updates and reads none of the
  answers is closed (`connections_not_reading`). Before, the answers filled the
  memory for as long as it sent. A flood of key updates still keeps the event
  loop busy: see D6 in [docs/threat-model.md](docs/threat-model.md).
- `asnf-verify-syslog` and the Diagnose integration name only well-known
  programs in a report. A device that leaves its host name out of its lines had
  its own name, or its MAC address, shown there in clear, in a report meant to be
  shared. Other names are counted as `(other names)` now, and the anonymised
  sample lines show a stand-in for them. The same goes for a
  Sophos log type, component or key that is not a few plain words, or holds a
  MAC address, also in the integration's diagnostics download.
- Diagnose integration: what a device sends is shown on the result page as plain
  text. Before, a link or an image in it would have worked.

### Changed

- The Diagnose integration needs Home Assistant 2025.3 or newer. On 2025.2 an
  entry whose port was taken failed with an error of its own.
- The last line a Sophos firewall sends over TCP or TLS is delivered up to
  0.1 s later (1 s if the next one has begun), to see how the next one starts.
  Its `received_at` stays the time it arrived.
- docs/unifi.md: the rule behind "Blocked by Firewall" is in
  `UNIFIfirewallPolicy`; `UNIFIpolicyName`, which the docs named, is missing
  from some of these events. A real line of Network 10.6.106 joins the tests.

### Fixed

- With `client_ca`, the lines of a sender that sends and closes at once, in one
  segment with the end of its handshake, are delivered. Before, they were
  dropped without being counted.
- With `client_ca`, a sender that resumed a TLS 1.2 session keeps its connection
  when the CA or revocation file changes, unless the change concerns it. Before,
  it was closed at each change.
- A sender's own self-signed certificate listed in `client_ca` keeps its
  connection when the CA or revocation file changes. Before, it was closed at
  each change.
- A new revocation list closes the open connections it revokes also where the
  CA writes its name in another string type there than in its certificates.
- A `client_ca` file that holds only a revocation list, and a path with a NUL
  character, raise a `ConfigError` that names the field.
- A connection that comes in the moment a TCP or TLS listener closes no longer
  leaves an error of asyncio behind (`TypeError` or, in debug mode,
  `AssertionError`) and its socket open until it is freed.
- A private key of another kind than its certificate (an EC key for an RSA
  certificate) is reported as one that does not belong to the certificate.
  Before, an encrypted one was reported as a wrong password.
- Diagnose integration, uploaded TLS files: a new upload overwrites no file in
  use, neither the entry's own when the form then refuses it, nor another
  entry's. The files are deleted with the entry; before, the private key stayed.
- Diagnose integration: an entry whose port is used with other settings, for
  example by a running check, tries again and says so in a repair issue. Before,
  it stayed off until it was reloaded by hand.
- Diagnose integration: a check whose entry is reloaded says that it was
  cancelled, a form sent twice starts one check, a time zone that is a path and
  a network wider than /8 are form errors, the same sender spelled in two ways
  is one entry, and *Reconfigure* keeps a title you gave the entry.
- Diagnose integration: an encrypted TLS key is refused with a message that
  says so. Before, the message named the certificate, and OpenSSL could wait for a
  password on Home Assistant's terminal.

## [1.5.1] - 2026-12-27

### Added

- `TlsSettings(key_password=...)` opens an encrypted private key, so that a
  consumer that has to write the key to a file need not write it in the clear.
  Before, encrypted keys were refused.
- Diagnose integration: an entry whose port is taken says who holds it, in
  English and German: another integration by name (for UDP), Home Assistant,
  or another program on the machine. While the port stays taken, a repair
  issue says the same. Before, it said "port 2055 is already in use (::)".
- Diagnose integration: the diagnostics download of any entry lists all
  entries with their state and why one does not run (`entries`).
- docs/diagnose-integration.md: what to do when
  [the port is in use](docs/diagnose-integration.md#the-port-is-in-use), with
  the OpenWrt integration, which can receive NetFlow and syslog itself.

## [1.5.0] - 2026-12-24

### Added

- `parsers.PF_FIREWALL` reads what pfSense and OPNsense log besides their
  firewall log, which it reads too: gateways, logins to the web interface and
  over SSH, changed settings, OpenVPN and IPsec, alerts of Suricata and
  Snort, high availability (CARP), links and PPPoE, and restarts, with an
  event rule for each ([docs/pf.md](docs/pf.md#the-other-programs)).
  `parsers.PF_FILTERLOG` stays as it is, for the firewall log alone. Read
  from the source of these programs, not checked on a device yet.
- `parsers.LINUX_FIREWALL` reads the packets a Linux firewall logs:
  EdgeRouter (EdgeOS), VyOS, DD-WRT, and Linux hosts with ufw, firewalld,
  Shorewall or rules of their own, and SSH logins, OpenVPN and IPsec, links
  of network cards, high availability (VRRP), full memory and, on EdgeOS
  and VyOS, changed settings, with an event rule for each
  ([docs/linux-firewall.md](docs/linux-firewall.md)). Read from the source of
  these systems, not checked on a device yet.
- Diagnose integration: a listening entry can name a Linux firewall as its
  device, and pfSense or OPNsense with all these programs. Entries set up
  before keep reading the firewall log alone.
- `parsers.OPENWRT` reads an internet connection lost and back (mwan3),
  addresses banIP blocked, OpenVPN and IPsec, and programs killed because
  the memory was full. Event rules `wan_status`, `address_blocked`,
  `radar_detected`, `vpn_tunnel`, `vpn_login_failed` and `out_of_memory`.
- `parsers.MIKROTIK` reads VPN and PPPoE clients, their refused logins and
  restarts, and scheduled scripts as a changed setting. Event rules
  `vpn_client`, `vpn_login_failed`, `restart` and `wifi_client`.
- `parsers.UNIFI`: event rules `internet_quality`, `device_status`,
  `honeypot`, `wifi_impersonation`, `vpn_client`, `wifi_client`,
  `new_wifi_client` and `wired_client`.
- `parsers.SOPHOS_SFOS`: event rules `admin_login` (not through the API) and
  `config_change`. The first follows a real line but for its component, the
  second a line another project publishes; neither is checked on a device.

An `EventDetector` with one of these parsers' `rules` gives the new events
without a change of yours, and so do entries of the Diagnose integration that
have events on; a busy Wi-Fi can give up to 120 `wifi_client` events a minute.
To leave some out, pass it the rules you want.

### Changed

- **If you add rules of your own to a parser's**, check their names: a detector
  refuses two rules of one name with a `ConfigError`. New are `admin_login` and
  `config_change` (Sophos), `wan_status`, `address_blocked`, `radar_detected`,
  `vpn_tunnel`, `vpn_login_failed` and `out_of_memory` (OpenWrt),
  `vpn_client`, `vpn_login_failed`, `restart` and `wifi_client` (MikroTik) and
  the eight of UniFi above. [docs/usage.md](docs/usage.md#rules-of-a-parser-and-your-own)
  shows how to leave the parser's out where yours has the name;
  [docs/api-stability.md](docs/api-stability.md) says for every parser that it may
  gain rules in a minor version.
- `EventDetector`: all rules together may keep 262,144 groups instead of
  131,072, so that each parser's rules still take the largest `max_keys`
  (16,384).
- `parsers.MIKROTIK`: the entries it now reads (VPN and PPPoE, restarts,
  scheduled scripts) have `event` and fields of their own instead of
  `fields["message"]`; the text is still in `message.msg`.
- `parsers.OPENWRT`: SSH logins with a password, accepted and refused, and
  the rules `ssh_login` and `ssh_login_failed` are checked on a real access
  point (OpenWrt 25.12); `rules_checked` names the rules.
- docs/comparison.md: rated again as of 23 December 2026, with 1.4.1 of
  this library, Vector 0.64.0, Fluent Bit 5.2.2 and Telegraf 1.41.0.
- Tests: three lines of OPNsense's firewall log that another project
  publishes as real are test data for `parsers.PF_FILTERLOG`.
- tools/README.md: a volume check with a download of known size, which shows
  traffic exported twice and a wrong sampling rate; the device report form
  has a field for it.

### Fixed

- Diagnose integration: the diagnostics download shows `events_ambiguous`
  as 0 while events are on but none was counted yet. It showed null, which
  means that events are off.

## [1.4.1] - 2026-12-22

### Added

- `parsers.OPENWRT` reads logins to the web interface (LuCI, from OpenWrt
  25.12 on): `event` `web_login` and `web_login_failed` with `user`,
  `src_ip` and `path`, and event rules of the same names.
- Diagnose integration: a listening entry for syslog asks which device
  sends the lines: Sophos Firewall, OpenWrt, UniFi, MikroTik, or pfSense
  and OPNsense, each with its events for automations. Before, only a
  Sophos Firewall could be named. Entries made before keep their setting.

### Changed

- `parsers.OPENWRT`: the Wi-Fi lines, a web login and the rules `wifi_client`
  and `web_login` are checked on a real access point (OpenWrt 25.12);
  `rules_checked` names the rules.
- NetFlow v9 and IPFIX are checked against a real exporter: softflowd 1.1.0
  on an access point with OpenWrt 25.12. 22 of its exports are test data.

### Fixed

- IPFIX from softflowd: lost exports are counted, and its health stays ok.
  softflowd writes the number of flows *with* the export into it where the
  standard wants the number before it, so its numbering was never learned:
  after 32 exports health reported `exporters_sharing` ("two exporters
  share an address"). `numbering` is now `flows` for it.
- `asnf-verify-syslog --dump` and the syslog check of the Diagnose
  integration keep samples of every wording a program uses (five of each,
  40 per program). Until now a program gave five lines in all, unless it was
  a Sophos firewall: an access point's capture could hold the lines of
  clients that left and none of a client that joined.

## [1.4.0] - 2026-12-22

### Added

- `parsers.PF_FILTERLOG` reads the firewall log of pfSense and OPNsense
  (`filterlog`): action, interface, rule, addresses, ports, TCP flags and
  the rest as named fields, with settings for summaries and repeats and a
  `denied_traffic` event rule ([docs/pf.md](docs/pf.md)). Read from the source
  both projects publish, not checked on a device yet.
- `parsers.UNIFI` reads what UniFi gateways send: the firewall's lines
  and UniFi Network's events in the Common Event Format (CEF), with the
  same field names as the other parsers where they mean the same, and event
  rules for blocked traffic, detected threats, admin access, changed
  settings and the internet connection ([docs/unifi.md](docs/unifi.md)). Built
  after real lines other projects publish, not checked on a device yet.
- `parsers.OPENWRT` reads what OpenWrt routers and access points log: Wi-Fi
  clients that connect and leave (hostapd), DHCP leases (dnsmasq), SSH
  logins (dropbear), interfaces going up and down (netifd) and logged
  packets of the firewall, with event rules for each
  ([docs/openwrt.md](docs/openwrt.md)). Read from the source of these
  programs, not checked on a device yet.
- `parsers.MIKROTIK` reads the log of MikroTik's RouterOS in its default,
  syslog and CEF formats: topics, firewall lines with NAT, logins, changed
  settings, DHCP, links and Wi-Fi clients, with event rules
  ([docs/mikrotik.md](docs/mikrotik.md)). Read from MikroTik's documentation
  and lines others publish, not checked on a device yet.
- `RepeatFilter` compares lines without `name=value` pairs, such as those
  of pf, by their fields if they have an ignored one, so `ignore_fields`
  works for them too.
- `disclosure.yaml` for the Diagnose integration, in Barkley's format
  (version 1): it opens no connections, listens only on the ports you
  set up for the senders you name, and writes reports, captures and
  uploaded TLS files under `asnf_diagnose/`. Listeners and file contents
  are given as `x-` fields, which version 1 does not have yet.

### Changed

- docs: the memory `RepeatFilter` can take at worst was given too low. A
  hostile SFOS line of 8 KiB takes about 150 KB, so 1,024 runs take up to
  about 150 MB. Real lines take what they took.
- docs: feed the `EventDetector` the whole batch, not what `RepeatFilter`
  lets through.

## [1.3.1] - 2026-12-20

### Changed

- UDP ports ask for a 4 MiB receive buffer instead of 1 MiB: Linux
  grants 8 MiB where `net.core.rmem_max` allows it, so the kernel holds
  four times as many datagrams while the event loop is busy. On a Home
  Assistant VM the 1 MiB buffer dropped 66 of 726,000 legacy SFOS lines
  in 16 hours.
- SFOS: a key repeated with the same value is no longer counted in
  `duplicate_keys` nor named in `fields_repeated`: whichever pair came
  first, the field holds what the firewall meant. A repeat with another
  value still counts and still makes events `ambiguous`.
- Tools: the anonymiser keeps `key_type` and `key_param` (the
  certificate's key algorithm in SSL/TLS inspection lines, not a secret
  key), so captures show whether a repeat had the same value.
- SFOS: lines with bare values that hold spaces (legacy
  `ether_type=IPv4 (0x0800)`) now take the tokenizer's fast path: a
  real legacy firewall line tokenizes in about 26 instead of 70 µs and
  parses in about 44 instead of 100 µs. Results are unchanged (checked
  against the long way on every real line and on random lines).

### Added

- Statistics key `rmem_max` (Linux, UDP): the largest receive buffer the
  system allows, beside `rcvbuf_effective`.
- Diagnose integration: `drop_log` in the download, when the kernel
  dropped datagrams and how late the event loop ran then.
- docs/sophos-log-settings.md: why the standard format is the safer one
  over UDP (legacy lines often exceed one packet).

## [1.3.0] - 2026-12-19

Fixes for forged log and flow content that got past the threat model's
protections (security advisory, reported by Tim (hdcoffeeboy)), and for
what a full independent review of the library found after it.

### Added

- `Event.ambiguous`: lines that repeated a field the rule reads now
  count, with the fields' first values, apart from the other lines, in
  events marked `ambiguous`. Before, the rule left them out, so a pair
  injected into a logged user name could hide a failed login.
- Counters `tls_crl_unreadable`, `sequence_outliers`,
  `exporters_crowded`, `templates_conflicted`, `options_held_back`,
  `options_conflicted`, `options_churned` and `options_scoped`.

### Changed

- SFOS: a key named inside a value counts as repeated
  (`fields_repeated`): a value can swallow the real pair after it. In
  legacy lines, a standard name beside the legacy field it stands for,
  with another value, is marked too. Keys past the field limit are
  marked as well, and rules that read them give ambiguous events. A
  value left out (a repeated key, a key too long to keep) still marks
  the pairs it names.
- `strip_control` removes only whole escape sequences and never a double
  quote or a space: an unfinished `ESC ]` took up to 1,024 characters of
  the line with it, and an escape could join a value to the next pair.
- TLS: a revocation list that cannot be read for open connections (not
  PEM, over 100,000 entries) closes them all and is counted; open
  connections are checked along their verified chain, so a newly
  revoked intermediate CA closes them too.
- NetFlow v9 and IPFIX: a new layout for a template in use needs a
  second datagram at least 10 s after the first; a layout that flips
  back within five minutes drops the template for five minutes
  (`templates_conflicted`, its data counts as `missing_template`). A
  full store refuses a newcomer rather than push out a template in use
  of another address (netflume patch 0012). Only a template that
  decoded data is quarantined, at most 32 per address and 256 in all. A
  template loaded after a restart is protected once it decodes data, and
  a different layout before that is kept as its last change, so the
  loaded layout coming back is a conflict.
  Options records (sampling rate, start time) follow the same rules; a
  sampler record no longer changes the process rate once one is known,
  and the options state of samplers is bounded and expires. Options
  values taking turns (`options_churned`) and options conflicts count
  towards `exporters_sharing`; after a quarantine the next value needs a
  second record. Two rates in one datagram for one name (records scoped
  to interfaces, no sampler ID) are no churn: no rate is believed for
  five minutes after the last such datagram (`options_scoped`). For an
  exporter that resends its options rarely, a change waits, and a flip
  back counts, for twice its resend interval.
- NetFlow sequence numbers: a jump of more than 4,096, or a restart,
  counts only once exports have followed on from it for 10 s with none
  on the old numbering between; otherwise the jumped export is an
  outlier (`sequence_outliers`, part of the health problem
  `exporters_sharing`). A late export fills a gap only within 10 s of
  it, and an export cut short leaves the next number unknown only if it
  followed on from the numbering (or confirmed a far jump). After an
  export cut short, a far jump may be followed on from by at most what
  one datagram leaves uncounted. Two far losses before the first is
  confirmed add up instead of making an outlier.
- NetFlow: new observation domains of an address no longer push out a
  process of that address heard within the last 10 minutes; an address
  with 16 such processes does not track a newcomer (`exporters_crowded`,
  part of `exporters_sharing`).
- A malformed or unsupported NetFlow datagram is a loss
  (`malformed`, `unsupported_version`) of its exporter's subscriptions
  only, not of every subscription on the port.
- On a shared TCP or TLS port, refused connections and failed or
  refused handshakes count in the health of the subscriptions that
  accept that sender only.
- Kernel drops are added up from the differences of the kernel's 32-bit
  counter, so it may wrap.
- Tools: the anonymiser replaces the names in SFOS gateway lines, VPN
  connection names, users (quoted or by display name), DHCP host names,
  stations, clients, SSIDs and APs, users after "for user", admins by
  display name, and zero-padded addresses; in free text the parts of a
  display name only where they are capitalised; dumps replace names in `app_name`, `procid`
  and `msgid`. Common first labels (vpn, www, ...) are no longer
  scrubbed from other text.
- Diagnose integration: events carry the line's text without control
  sequences and cut to 500 characters.

### Fixed

- TCP and TLS framing: a frame start split by a read after six or more
  digits made the next frames one long frame.
- TCP and TLS framing: on a connection that framed lines, a line that
  starts with digits and a space (text a device logged after a line
  feed) is taken for a length only if it is a whole frame of at most
  `max_message` bytes without a line end (but for its last byte); otherwise it is skipped and counted (`framing_errors`).
  Before, it could make the next 99,999 bytes of real lines one frame,
  cut and dropped without a count.
- `bytes_skipped` no longer depends on how reads split the stream.
- A wall clock step keeps templates in use protected.
- `RepeatFilter` and limits.md give the real memory per run (about 9 KB
  for a real SFOS line, up to about 38 KB for a hostile one).
- Threat model: line breaks in logged text (I11, needs a device check)
  and the per-sender views that forged UDP steers (I1).

## [1.2.0] - 2026-12-18

The rest of the input-path review: hardening against forged NetFlow
templates and senders, invisible Unicode in text, revoked intermediate
CAs, and a narrower IPv6 allowlist. The cost of framing resyncs and of a
larger `max_message` is measured and documented (threat model D3).

### Changed

- An IPv6 network in a subscription's senders may be at most a /48 (was
  /16), the most a single site is given. Wider entries raise
  `ConfigError`. The documentation now advises global or unique local
  IPv6 addresses over link-local ones, whose scope is dropped, and
  binding to the LAN address where a host has several networks.
- `strip_control` also replaces the invisible Unicode characters that
  change how text reads: bidirectional controls, zero-width space, the
  line and paragraph separators and a byte order mark inside the text.
- NetFlow v9 and IPFIX text elements (interface and sampler names) have
  control and those invisible characters replaced by U+FFFD, always; a
  NaN or infinite float element stays as the hexadecimal text of its
  bytes (netflume patch 0010).
- NetFlow v9 and IPFIX: a template that decoded a record in the last 30
  minutes is protected. A different layout for it takes effect only when
  a second datagram brings it (`templates_held_back` counts the first),
  and new templates of its address are refused rather than push it out
  (`templates_refused`). One datagram forged with an exporter's address
  could before garble or empty that exporter's flows until it resent its
  templates. A real change on an exporter now takes effect one template
  resend later.
- When a subscription already tracks 64 senders (`last_seen()`,
  `sender_silent`), a sender heard from only once makes room for a new
  one (`senders_replaced`). Before, addresses that each sent one
  datagram first, forged ones too, kept a real device out for good.

### Added

- TLS: when the `crl` file holds a revocation list from every CA in
  `client_ca`, new connections are checked against the lists along the
  whole chain, so a revoked intermediate CA is refused too. Otherwise
  only the sender's own certificate is checked, as before.
- Diagnose integration: the diagnostics download of a listening entry
  shows `events_ambiguous`, the lines a Sophos event rule left out
  because a field it reads came more than once.

## [1.1.0] - 2026-12-18

Two fixes from an independent security review of the input path, and
more testing of it: fuzzing, a mutation run and processor time on ARM.

### Changed

- NetFlow datagrams over 9,216 bytes (a jumbo frame) are dropped as
  `oversize`, and one datagram decodes at most 1,024 records and 4,096
  field values (were 65,535 bytes, 2,048 and 16,384). Crafted 64 KiB
  datagrams of IPv4-mapped IPv6 or one-byte MAC fields held the event
  loop for up to 28 ms; now about 3 ms. Exporters stay within the path
  MTU (RFC 7011, section 10.3.3).

### Added

- `SyslogMessage.fields_repeated` names the fields whose key came more
  than once in the line. Sophos escapes no quote, so text the firewall
  logs (a user name from a failed login) can carry pairs of its own and
  put an injected `src_ip` ahead of the real one. An `EventRule` that
  reads such a field now leaves the line out, counted in
  `EventDetector.ambiguous`; `EventRule(trust_repeated=True)` counts it
  as before. Threat model I10.

- `scripts/bench_listener.py --cpu` reports the listener's processor time
  as a share of one core, and `--payload sfos` sends real Sophos SFOS
  lines through the SFOS parser. `load.yml` measures both on an ARM
  runner (a stand-in for a Raspberry Pi) and on x86.

- Fuzzing with Atheris: three targets in `fuzz/` (syslog framing and
  parsing with the SFOS parser, NetFlow v5/v9/IPFIX across datagrams,
  loading saved templates), seeded from the test corpus, 60 seconds per
  target on every change and 20 minutes every night (`fuzz.yml`);
  docs/fuzzing.md.

## [1.0.0] - 2026-12-16

First stable release. The library is unchanged since 1.0.0b2; the API is
the one of 1.0.0b1 and stays compatible within 1.x
(docs/api-stability.md). Depend on it with a range, `>=1.0,<2`.

### Fixed

- Diagnose integration: `connection_log` showed `away_seconds` of 45
  minutes for a sender that opens its new connection before it closes
  the old one (a Sophos Firewall over TLS, every 45 minutes); away now
  counts only from a look that found no connection open. Entries carry
  `open`.

### Documentation

- TLS from a Sophos Firewall: it opens its connection on a 45-minute
  cycle (new before old, no gap); after a collector restart it comes back
  at its next 45-minute mark by itself, not never, and the lines in
  between are lost over TLS. TLS guide, test overview and the diagnose
  integration's repair text corrected.

## [1.0.0b3] - 2026-12-16

Third beta. Diagnose integration and documentation only; the library
is unchanged since 1.0.0b2. No API change.

### Added

- Diagnose integration: the diagnostics download has a `connection_log`
  with the times TCP and TLS connections ended and opened again and
  `away_seconds` in between (looked at every 5 seconds), to measure how
  long a sender stays away when it reconnects (a Sophos Firewall reconnected
  over TLS 12 times in a night with no line lost).

### Documentation

- Hardware tests T3 (TLS from a Sophos Firewall into Home Assistant) and T8
  (restart) passed;
  the firewall's missing reconnect after a collector restart is confirmed
  again, and the TLS guide now recommends UDP inside your own network.

## [1.0.0b2] - 2026-12-15

Second beta. One library fix found on a real firewall; the rest is the
diagnose integration and documentation. No API change.

### Fixed

- `EventDetector.prune()` no longer drops the groups that remember a
  reported state: after a prune, the next line of the same state (a
  gateway still down) was taken for a change and fired again with
  `previous` None.
- Diagnose integration: listening entries now call `due()` and `prune()`
  every minute, as the integration guide asks; event groups grew over a
  day on a real firewall (bounded by `max_keys`, never pruned) and
  changes held back by the rate limit were never fired.

### Added

- docs/performance.md: 3.13 and 3.14 compared on one machine (equal);
  the slower 3.14 callbacks on GitHub came from the runner.
- Diagnose integration: `asnf_diagnose_event` carries `state` and
  `previous` for state rules such as `gateway_status`.
- Diagnose integration: a TLS listening entry takes its certificate,
  key and client CA as uploads in the form (kept in
  `asnf_diagnose/tls/`), besides paths.
- Diagnose integration: listening entries can be changed with
  *Reconfigure* (until now only by deleting and adding them again).
- docs/testing.md: every kind of test, where it runs, and the tests with
  a real device; docs/performance.md starts with the current numbers and
  has the long runs on a real Home Assistant.

## [1.0.0b1] - 2026-12-15

The first beta of 1.0: the API as it is meant to stay (see
docs/api-stability.md). Many breaking changes from 0.7.3; see
release-notes/v1.0.0b1.md for how to upgrade.

### Added

- `EventDetector.due()` and `Event.previous`: a change of state that
  `max_per_minute` held back is kept per key and given by `due()` once
  the rule has room, instead of waiting for the next line of that state
  (hours, for a gateway); `previous` tells a change from a repeat after
  the cooldown. Found when the prototype integration re-checked the
  state rules.
- `EventRule(state=...)`: a rule that follows a state per key. Every
  change of state is an event at once, whatever the cooldown; repeats of
  the same state are quiet for the cooldown. `Event.state` carries it.
  `key` and `state` may be functions of the message (`ValueOf`). Found
  by a prototype integration: with a cooldown per message text, down,
  up, down within 30 seconds gave two events and a state built from
  them ended on "up".
- `parsers.sfos_gateway(fields)` and `parsers.SfosGateway`: the gateway
  and its state (`Up`, `Down`) of an SFOS gateway line, from its text.
- `Parser.rule(name)`: one preset rule by name.
- `aio_syslog_netflow.testing`: `message()` turns a line into the
  message a subscription receives, parsed the same way, without a
  socket; `advance_clock(handle, seconds)` moves the clock health and
  silence are measured with, so `silent_after` can be tested without
  waiting or reaching into internals.
- Integration guide: ask for the senders separately from the device's
  host name, `silent` and `sender_silent` with one sender, testing
  without `freezer`; Sophos page: the presets need `parser=`.
- docs/api-stability.md: what stays stable from 1.0 under Semantic
  Versioning (names, signatures, field order, type rules, growing enums,
  errors per call, a documented subset of `stats()`, loss reasons,
  health meaning, `FlowRecord.extra`, stored templates) and what is not
  promised (internal parts, objects the library constructs, preset
  matching, delivery timing, pickled form, texts), the deprecation
  rule, and that from 1.0 consumers ask for a range (`>=1.N,<2`)
  instead of an exact version, also in the integration guide.
- `scripts/soak.py`, a long run without hardware: syslog over UDP, TCP,
  TLS and mutual TLS, NetFlow v5 and IPFIX at once, each port with a
  second subscription that must receive the same and a third whose
  source never sends, senders reconnecting every minute, the collector
  restarting every ten. It compares sent and delivered per stream and
  samples memory, the library's own objects, loop lateness and health
  every minute. Runs every night for an hour on Python 3.13 and 3.14
  (`.github/workflows/soak.yml`).
- The API snapshot (`tests/api/public_api.txt`) also lists the
  attributes of the errors (`field`, `message`, `owners`, `port`) and
  the special methods a class offers (`__len__`, `__iter__`,
  `__match_args__`, not hashable), so a change there shows in review.

### Changed

Breaking, to settle the API before 1.0 (from an independent review):

- Sophos `gateway_status` events are keyed by the gateway's name and
  carry its state (was: keyed by the message text). `vpn_tunnel` and
  `ha_status` have no cooldown: every line is an event, at most 10 a
  minute, so a change back is never swallowed.
- Optional settings are keyword-only: `ListenerSpec` from `bind` on,
  `EventRule` from `match` on, `TlsSettings` from `min_version` on, so
  that 1.x can add settings without a fixed order.
- Internal helpers left the public API: `Subscription.check_payload()`
  and `wants()`, `TlsSettings.files()` and `trust_files()` now start
  with an underscore; `Subscription.validate()` returns None like the
  other `validate()` methods; `parsers.PARSERS` is private.
  `ParseError` is no longer exported: the library catches it itself and
  counts the line (it stays in `aio_syslog_netflow.errors`).
- `SubscriptionHandle`, `FlowWindow` and `SyslogWindow` can only be
  made by the library (`Hub.subscribe()`, `detach()`); constructing one
  raises `TypeError`.
- Names in `EventRule` (`match`, `key`) and `SyslogAggregator(fields=)`
  that mean the message's own attributes start with `@`: `@source`,
  `@hostname`, `@app_name`, `@procid`, `@msgid`, `@msg`. A plain name is
  always a parsed field, so the `app_name` field of Sophos firewall
  lines is reachable; before, the syslog header's APP-NAME hid it. The
  default `EventRule.key` is `"@source"`; an unknown `@` name is refused.
  When upgrading, search your rules and aggregators for `"source"`,
  `"hostname"`, `"app_name"`, `"procid"`, `"msgid"` and `"msg"`: there
  is no error for the old spelling, a rule just stops matching.
- Errors say what kind of mistake they are. `TlsError`, a subclass of
  `ConfigError`, for certificate, key, CA or CRL files that cannot be
  loaded (worth retrying); `PayloadError` (a `TypeError`) for calls that
  do not fit the port's payload; `SubscriptionClosedError` (a
  `RuntimeError`) for `update()` and `import_templates()` on a closed
  handle. Before, all three were `ConfigError`. Read-only calls
  (`clock_offsets()`, `exporters()`, `export_templates()`, like
  `stats()`, `health()` and `last_seen()` before) keep giving the last
  state after closing instead of raising.
- A NetFlow subscription gives its callback as `on_flows=` (a
  `FlowBatch`), a syslog one as `on_batch` (a `Batch`), so type checkers
  see which batch a function gets. The one that does not fit the port is
  refused when subscribing. `OnBatch` and `OnFlows` are exported for
  annotations.
- Types a consumer meets are exported and precise: `LossReason` (the
  keys of `losses`), `Numbering` (now the type of
  `ExporterStats.numbering`, None when the exporting processes of one
  address count differently), `ListenerInfo` (what `Hub.listeners()`
  returns, a tuple instead of a list of dicts), `Condition`,
  `StructuredData`, `HistoryKind`, `HasBytes`, `ExtraValue` (values of
  `FlowRecord.extra`: int, float or str) and `parsers.SfosFormat`.
  `FlowHistory` names and `HistoryRank.name` are `str | int | None`
  instead of `object`.
- Names settled: `HealthProblem.TLS_RELOAD_FAILURES`
  (`"tls_reload_failures"`, like its counter), `Parser.summary_fields`
  (was `fields`, easily taken for `SyslogMessage.fields`),
  `TlsPeer.common_name` (was `subject`, which held only the common
  name), `Repeat.repeats` (was `count`; unlike `Event.count` it leaves
  out the first message).
- The counters of `EventDetector` (`suppressed`, `evicted`,
  `evicted_cooling`, `limited`) and `RepeatFilter` (`held`, `evicted`)
  are read-only.
- `Health` has no truth value: `bool(health)` raises `TypeError` (`if
  handle.health():` read like a None check, and since the change it
  would never have seen a problem); use `health.ok`.
- `import_templates()` loads nothing, without raising, from state a
  newer release saved (after a downgrade), and logs that at info level;
  only data that is not saved templates at all raises.
- `Subscription.versions` is internal now (`_versions`).
- A syslog callback given to a NetFlow port names `on_flows=` in the
  error.
- Between releases main reports a development version (such as
  `1.0.0b2.dev0`), so an install from git does not claim to be the last
  release; the documentation's pins keep naming the last release then
  (`scripts/check_version_pin.py`).
- Development status Beta (was Alpha).
- `Subscription(max_severity=...)` stores a plain int from 0 to 7 as a
  `Severity`, as `EventRule` already did; it still compares like an
  int. The field is typed `Severity | None`, the argument
  `Severity | int | None`.

### Fixed

- docs/api-stability.md and the integration guide promised more than
  the code does (found in an independent review): enterprise elements
  in `FlowRecord.extra` are `e<enterprise>.<id>`, `kernel_drops` can be
  `None`, a port has only the loss counters of its payload, building
  `ListenerSpec` or `Subscription` checks nothing until `validate()` or
  `subscribe()`, and `extra` may lose an element that becomes a field.
- `scripts/bench.py` measured the aggregator on fields that no longer
  exist after the `@` rename; it uses `@app_name` and `@hostname`.
- A closed listener is freed at once. Its transport (through the
  protocol) and its server (through the protocol factory) pointed back
  at it, so its ring and tables stayed in memory until the next full
  garbage collection, which a busy process such as Home Assistant runs
  rarely. Found by the new soak run: about 50 objects more after each
  restart of the collector.

## [0.7.3] - 2026-12-13

### Fixed

- Diagnose integration: the diagnostics download no longer fails with
  500 on Home Assistant, and the memory history fills again. The walk
  over live objects broke on Cython's internal types, whose
  `__module__` is not a string.

## [0.7.2] - 2026-12-13

### Changed

- Sophos presets, checked against the SFOS syslog guides 19.0 to 23.0
  (same log types, components and statuses in every version):
  `gateway_status` matches `log_component="Gateway"` instead of
  "gateway" in the message, which also caught IPsec errors about a
  remote gateway; `vpn_tunnel` matches the `status` (Established,
  Terminated, Connected, Disconnected) instead of words in the message,
  so SSL VPN users, L2TP, PPTP and RED connections count too.

### Added

- Diagnose integration: a listening entry's diagnostics carry Home
  Assistant's memory (`process_memory`: resident now and at its peak,
  in MB) and the library's own live objects by type with their size
  (`library_objects`), so two downloads of a long test show whether
  memory grows and which type keeps more. `memory_history` holds one
  sample of these an hour from the start, for two weeks, so a single
  download shows the curve.
- Sophos preset `sdwan_status`: SD-WAN health checks (gateway available
  or unavailable, SLA met or not) and route changes.
- A snapshot of the public API (`tests/api/public_api.txt`, written by
  `scripts/api_snapshot.py`): signatures, dataclass fields, enum members,
  methods and properties of every exported name. A test fails when it
  changes without the snapshot being written again, so no API change
  slips into a release unnoticed.
- Diagnose integration: the diagnostics of a NetFlow listening entry
  count the flows per protocol and name the ten most common service
  ports (the lower port of a TCP or UDP flow; 49152 and above count as
  `dynamic`), never addresses.

### Documentation

- docs/sophos-log-settings.md: the syslog server's severity (Debug, or
  Information at least) and facility, and the XML API names of the ATP
  switches since SFOS 22.0 and of the event switches.
- docs/sophos-log-settings.md: the XML API's `SyslogServers` log
  switches compared across SFOS 19.0 to 23.0 (only ATP changes, in
  22.0), with the allowed facilities and severities and what the API
  cannot set (SD-WAN, content filtering SSL/TLS).
- docs/references.md: the Sophos syslog guides and XML API references
  for SFOS 19.0 to 23.0, the syslog RFCs and the NetFlow/IPFIX
  documents, linked from the README and the Sophos pages.
- AGENTS.md for coding agents (sources, private data, public API,
  checks); CONTRIBUTING points to the references.

## [0.7.1] - 2026-12-12

### Added

- Sophos parser: legacy lines also get the standard field names that
  real lines of one firewall in both formats confirm (`priority` →
  `severity`, `sent_bytes` → `bytes_sent`, 24 pairs), after their own
  fields, so the SFOS presets and rules work on both formats. The
  repeat preset also ignores legacy `date` and `time`.
- Diagnose integration: a listening entry's diagnostics say when it
  started listening (`started`), when they were downloaded, how long it
  ran and the messages or flows per second since then, so two downloads
  of a long test give rates.
- Diagnose integration: "Show the last result" in the menu. A check
  finishes even when the app lost its connection (a phone that locked),
  and its result page was gone; it can now be opened again.

### Fixed

- `asnf-validate --throughput` stops a step at once when the event loop
  falls 200 ms behind (`STOP_LATENESS`), and reports it as "stopped".
  In Home Assistant an overload step had held the loop for 616 ms.
- Diagnose integration: the diagnostics' recent messages also name the
  parser and, for Sophos lines, `log_type`, `log_component` and
  `log_subtype` (never message text or addresses).
- Sophos parser: real legacy lines ("Device standard format", SFOS
  22.0.3) were not recognised. They start with `device=` and a value
  other than the documented `SFW`; a line is now legacy when `date=` and
  `time=` follow `device=`. The tools' Sophos statistics recognise them
  too. Seven real legacy lines are in `tests/corpus/sophos-legacy/`.
- Diagnose integration: the device time zone may stay empty again in
  "Check a syslog device" and the syslog listening entry. It was a
  required field with an empty default, which the frontend refused as
  not filled in.
- Diagnose integration: the result page showed every apostrophe as
  `&#39;` and every `->` as `-&gt;`; counts per kind now read
  `info (1899), notice (72)`, and nested facts (exporters) read
  `key value; key value` instead of a Python dictionary.

### Documentation

- docs/sophos-log-settings.md: which logs to tick in the Sophos
  Firewall's log settings, what each gives the presets, what it costs
  (with the log mix of a real SFOS 22.0.3 firewall), and the "Log
  firewall traffic" switch that firewall rule lines and NetFlow need.
- docs/performance.md: first measurement on a real Home Assistant
  (Proxmox VM) through the Diagnose integration.

## [0.7.0] - 2026-12-12

### Added

- Home Assistant tests (tests_ha, own CI job): a small integration
  built as the integration guide says, run with
  pytest-homeassistant-custom-component against Home Assistant 2026.2:
  setup and unload free the port, reload binds again, two entries share
  a port and each gets only its sender, events reach the bus, a port
  taken by another program retries, and stopping Home Assistant closes
  without an unload. Every `asnf-validate` check, `--throughput` at low
  rates included, also runs in Home Assistant's own event loop. The
  harness fails on any task or timer left behind.
- Integration guide: close the handle on `EVENT_HOMEASSISTANT_STOP` too,
  since Home Assistant does not unload entries when it stops.
- Tools: `asnf-validate --throughput` measures how many Sophos syslog
  lines and NetFlow v5 flows a second this machine takes without loss,
  sending only to itself on 127.0.0.1 at rising rates (about a minute).
  It replaces the planned `asnf-load`, which would have sent to other
  addresses. The device report form asks for the machine and its result.
- Tools: `verify_syslog.receive` and `verify_netflow.receive` take an
  optional `progress` callback (`aio_syslog_netflow_tools.Progress`:
  elapsed, duration, count, unit, fraction), called about once a second
  instead of writing progress lines. For a caller with its own display,
  such as a Home Assistant config flow. The commands are unchanged.
- Home Assistant diagnose integration `asnf_diagnose` (first step):
  `custom_components/asnf_diagnose` with its config flow, translations
  (en, de), `hacs.json`, docs/diagnose-integration.md, and CI jobs for
  hassfest and the HACS validation. Its manifest names the release
  version and requires the tools at exactly that version;
  `scripts/check_version_pin.py` checks it.
- Diagnose integration: its options are a menu of checks (this machine,
  throughput, a syslog device, a NetFlow device) with Home Assistant's
  progress display and a result page; reports and optional captures are
  written anonymised to `asnf_diagnose/` in the configuration folder.
- Diagnose integration: listening entries for syslog and NetFlow that
  keep receiving, turn the library's health into repair issues, offer a
  diagnostics download (addresses replaced) and optionally fire the
  Sophos Firewall presets as `asnf_diagnose_event`. They replace the
  test-only `asnf_probe`; its Home Assistant tests now run on them.
- README and tools/README: the diagnose integration for testers on Home
  Assistant (install through HACS as a custom repository).
- Fixes from the review before 0.7.0: closing a check's dialog or
  stopping Home Assistant cancels the check without writing files, and
  kills the throughput sender; "Check this machine" reports a port held
  by a listening entry as in use by this program instead of failing (and
  a crashing port check no longer voids the report); minimum Home
  Assistant 2025.2 with the progress bar and live count only where
  available; report names carry milliseconds; UDP and TCP entries on one
  port are distinct; TLS files that do not load are refused in the form,
  and a missing certificate at start retries; recorder hint for events;
  tools export `check_throughput`.
- Mutation test of the tools' new code (514 mutants): new tests for the
  throughput climb and the progress callback; docs/mutation-testing.md
  "0.7.0".
- Tools: captures are written in a thread, so a caller's event loop does
  not block; the tools export `Report` and the status names.

## [0.6.0] - 2026-12-12

### Added

- go-syslog's RFC 5424 test vectors (164, MIT, imported by
  `scripts/import_go_syslog_vectors.py` into tests/corpus/go-syslog):
  our verdict matches theirs everywhere but in four deliberate
  leniencies (non-UTF-8 after a BOM, SD names over 32 characters, an
  unescaped `]` inside a quoted value, a backslash before another
  character); versions other than 1 stay refused. go-syslog's licence
  lies beside them.
- `FlowAggregator(fan_out=True)` (with `local_networks`): per local host,
  how many different addresses (`HostTotals.peer_count`) and destination
  ports (`HostTotals.port_count`) it sent to, exact up to 16 and estimated by
  a 256-byte HyperLogLog sketch above (`fan_out_estimated`, about 6.5 %
  off typically, 13 % in 95 % of cases; hashes keyed per process so no
  one can steer it); about 1.3 µs more per flow, 2 µs once sketched,
  about 0.8 to 0.9 KB per local host. `FlowSummary.top_peers(host,
  count)` (`PeerTotals`) sums a host's pairs per peer. A workload
  `flow_aggregate_fan_out` in `scripts/bench.py`.
- `FlowHistory(windows=12, max_hosts=64)`: the last flow summaries in
  reduced form; `series(kind, name)` (`HistoryPoint` with
  `bits_per_second`), `change(kind, name)` (`FlowChange`: current rate
  against the mean of the windows before) and `top(count, by="current"
  | "peak")` (`HistoryRank`) for totals, hosts, named networks and protocols. A host
  outside a window's largest counts as unknown, not zero, and so does a
  network in a window whose aggregator had no `networks`.
- `parsers.SOPHOS_SFOS` carries presets: `fields` for
  `SyslogAggregator`, `repeat_ignore` for `RepeatFilter` and nine event
  `rules` (denied traffic, failed admin and user logins, IPS, ATP,
  gateway, VPN, HA, severe), each at most 10 events a minute;
  `rules_checked` names the one matched against real SFOS 22.0.3
  lines, the others await a capture. A parser's attributes are
  read-only: every integration in the process shares it.
- `asnf-verify-syslog` runs the SFOS presets over the parsed lines and
  reports which event rules fired (marking those not yet checked on a
  device; the keys, mostly addresses, stay out of the report) and how
  many lines repeated an earlier one: a capture with a gateway
  failover, a VPN reconnect or a failed login checks the rules.
- `SyslogAggregator`: messages of a window per severity, per sender
  (with its severities) and per value of chosen fields (keys of
  `SyslogMessage.fields`, or `source`, `hostname`, `app_name`, `procid`,
  `msgid`, `msg` as `EventRule` names them),
  within fixed bounds, folding the least frequent tenth into `other`
  when a table is full. `rotate()`, `detach()` and `SyslogSummary`
  (`per_second()`, `top_senders()`, `field()`, `losses` as a mapping,
  `incomplete`) as for flows; a value that is not text counts as
  missing. A workload `syslog_aggregate` in `scripts/bench.py`.
- A workload `ipfix_decode` in `scripts/bench.py`: IPFIX data messages
  against a learned template.
- `RepeatFilter` folds repeats of a syslog message into a count, as
  rsyslog and syslog-ng do ("last message repeated N times"): the first
  passes, the same message (sender, host name, app name, process id,
  severity, text) within `window` seconds
  is held back, and the run ends as a `Repeat` (message, count, last
  arrival). Lines a parser read into fields compare by their text less
  the `name=value` pairs of `ignore_fields` (a Sophos line's own time).
  Bounded by `max_keys`, timed by `received_at` (a wall clock set back
  ends the runs instead of holding them), nothing lost from the totals;
  texts over 256 characters are keyed by a digest.
- `EventRule` and `EventDetector`: events from syslog messages, as
  syslog-ng's grouping-by does. A rule matches fields or message
  attributes (exact strings or regular expressions) and a highest
  severity, groups by a key (default the sender), and fires an `Event`
  when `count` matches arrive within `within` seconds, then stays quiet
  for `cooldown` seconds. `max_per_minute` bounds a rule's events over
  all its keys (`limited`); an event it holds back leaves its group
  ready to fire, starting no cooldown. At most 131,072 groups over all
  rules, keys cut to 256 characters, values that are not text never
  match. Up to 64 rules, each with its own `max_keys`
  groups, so one rule cannot push out another's (`evicted`,
  `evicted_cooling`, `suppressed`, `prune()`); a wall clock set back
  resets a group instead of silencing it. Rules and detectors pickle
  and deep-copy. About 1 µs per message for three rules, about 2.4 µs
  for the nine Sophos presets.
- Threat model: D10, D11 and I7 to I9 for the helpers of this release
  (bounded tables, the shared event limit, forged events, the keyed
  fan-out sketch, forged repeats); limits.md lists their bounds and what
  a call costs at the largest settings.

### Changed

- RFC 3164 year: the latest year that puts the timestamp at most 31
  days after the arrival, instead of the closest year. A backlog of up to
  eleven months keeps its year instead of landing in the next one; a
  sender clock up to a month ahead and New Year's Eve both ways behave as
  before. A timestamp further back than 366 days is still not believed.
- NetFlow v9 and IPFIX: a template of fixed-length fields is worked out
  once (offsets and conversions per field), so a record costs about a
  third less (9.5 to 6.3 µs per flow for a 13-field record); records
  without a sampling element skip the sampling lookups. Same results,
  checked by a differential test over the corpus and random templates
  (netflume patch 0009).

### Fixed

- An RFC 3164 time without a year, read at the very ends of the datetime
  range (year 1 or 9999 in a zone with an offset), could not be converted
  to UTC; such a line is now delivered without a header, as one with a
  stated year already was.
- A TCP or TLS connection this side closed (giving way to a new sender,
  a revoked certificate, the listener's own limits) in the middle of a
  line no longer delivers the cut-off rest as a message: it counts as
  `truncated`. A sender that ends its stream after a last line without
  a line feed still has it delivered.

## [0.5.0] - 2026-12-12

### Added

- NetFlow: two exporting processes on one address with the same
  observation domain are reported instead of keyed apart by source port
  (review 3, N-2): `templates_churned` (a template changed again within
  5 minutes of its last change), `exports_unlearned` (numbering still not
  learned after 32 exports) and the health problem `exporters_sharing`.
- docs/comparison.md: a systematic comparison with 13 syslog and
  NetFlow libraries, Home Assistant integrations and collectors, on one
  catalogue of 32 criteria, at their releases of 12 December 2026, with
  the evidence and where the others are better.
- `FlowSummary.protocols` (`ProtocolTotals`, with `.name`) sums every
  flow per IP protocol; with `by_port=True`, `FlowSummary.ports`
  (`PortTotals`) and `other_ports` sum them per (protocol, destination
  port). Both come from the pairs when the summary is built, so adding
  flows costs nothing more. `FlowSummary.bits_per_second(totals)` and
  `.seconds` give rates over the window. `asnf-verify-netflow` names
  protocols with IANA's keywords.
- `handle.clock_offsets()`: per tracked syslog sender, how far its clock
  lags behind the receiver's (arrival minus message time, the least of a
  minute's messages, so delay and backlogs do not inflate it). Holds
  addresses like `last_seen()`.
- Connection ends by reason: `connections_ended` (the sender closed) and
  `connections_closed_acl` (no subscription wants the sender any more),
  next to the existing `connections_broken`, `connections_evicted` and
  TLS counters.
- A PRI with a leading zero (`<013>`) is read instead of being left in
  the text, and counted in `pri_leading_zero`. An RFC 5424 header with a
  timestamp but no PRI is read as RFC 5424 (`no_pri` still counts it);
  without a PRI, a failed RFC 5424 read is plain text, not
  `rfc5424_invalid`.
- `asnf.Facility` and `asnf.Severity`: `SyslogMessage.facility` and
  `.severity` are now these `IntEnum` members, so `severity.name` gives a
  label. They are ints: comparisons, `max_severity=4` and JSON output are
  unchanged. `asnf.protocol_name(6)` returns IANA's keyword (`"TCP"`)
  for an IP protocol number, None for numbers without one. Code that
  builds a `SyslogMessage` itself (in tests, say) passes the members;
  plain ints still work at run time but no longer type-check.
- NetFlow v9 and IPFIX: a data set that ends in a record cut short
  (non-zero bytes after the last whole record, where RFC 7011 allows
  only zero padding) is counted in `records_truncated` instead of being
  passed over silently (netflume patch 0007). Templates not sent for a
  day are forgotten, `templates_expired`.
- `FlowRecord.totals`: True when packets and bytes are running totals
  since the flow began (IPFIX `octetTotalCount`, `postOctetTotalCount`),
  not counts since the exporter's previous record. `FlowAggregator`
  leaves such records out and counts them in
  `FlowSummary.totals_skipped`. The field is keyword-only and comes after
  `extra` in positional patterns, so existing code keeps working.
- `handle.exporters()` and `ExporterStats`: per exporter address on a
  NetFlow port, versions, exports decoded and refused, flows, options,
  losses and recoveries, sequence numbering, templates held, data before
  its template, sampling rate, clock errors, delay from flow end to
  arrival and decode time. Holds addresses, so it is not in `stats()`.
  `asnf-verify-netflow` reports it as the fact `exporters`.
- A corpus of real exporters' NetFlow v5, v9 and IPFIX datagrams
  (`tests/corpus/netflow/telegraf`, from Telegraf's test captures, MIT),
  anonymised by `scripts/import_telegraf_netflow.py`. Every case decodes
  to the same flows and options records as Telegraf reads from it.

- RFC 5424 SD-IDs and PARAM-NAMEs longer than the RFC's 32 characters
  are read up to 255, as syslog-ng does, and counted in
  `rfc5424_long_name` (`asnf-verify-syslog` reports it under Headers).
  Remote Logger, the usual way to send Home Assistant's own log, writes
  OpenTelemetry names such as
  `event.data.new_state.attributes.friendly_name` when it forwards
  events; those messages used to end up as plain text with
  `rfc5424_invalid`.
- Golden files and framing tests for the two usual Home Assistant
  senders, Remote Logger (RFC 5424, octet counting, stack traces in
  structured data, strict mode) and the Syslog app for HAOS (RFC 3164
  ending in NUL, RFC 5424 with BOM).

### Changed

- Mutation test of the modules review 3 changed (aggregator, health,
  IPFIX, sequence numbers, TCP framer): new tests for the gaps it found, the
  equivalent survivors listed in docs/mutation-testing.md, and when to
  run it whole and when only for the changed functions.
- docs/performance.md: re-measured after review 3, main against 0.4.0 on
  the same machine; the earlier TCP/TLS top rates are marked as not
  reached again.
- Release and CI (review 3): the release builds in its own job that
  installs only the hash-pinned build tools; tests run before it in
  another job, and every later job checks the files against the SHA-256
  the build recorded. An upload that broke off half way is completed
  (`check_published.py`: files already there with the same digest are
  skipped), instead of needing a new version. sdists get fixed file
  modes, so the umask of the build no longer changes them. CI runs
  zizmor and actionlint (job "Workflows"). `check_version_pin.py` also
  checks the version pins shown in README.md and docs/. NetFlow
  datagrams in the test corpus are checked for private data.
  CONTRIBUTING.md says how to rebuild and compare a release.
- GitHub releases follow the Roomba+ and Denon AVR Plus standard:
  `scripts/build_release_body.py` wraps the hand-written notes in the
  channel, the files changed per area since the previous release and a
  table of release details; `release-notes/README.md` says how notes
  are written.
- The README is reorganised for integration builders and testers: quick
  start, an outline of the new integration guide
  (`docs/integration-guide.md`), the test commands, known gaps, and links
  to the documentation. The full reference for consumers moved to
  `docs/usage.md` unchanged.
- Objects pickled by 0.4.0 (`FlowRecord`, `FlowSummary`) do not load in
  0.5.0: both gained fields. Pickles are for copies within one version.
- A connection whose sender no subscription wants any more after
  `update()` or `close()` of a subscription is closed at once
  (`connections_closed_acl`), not at its next message, and no longer
  counts in `rejected_acl`.
- Faster syslog path (review 3, measured with `scripts/bench.py ab`):
  RFC 3164 messages about 40 % faster, RFC 5424 about 20 %. Messages are built without the
  frozen dataclass's `__init__`, the listener routes by each sender's
  text, kept once, and RFC 3164 takes this year's date directly when it
  is within half a year of the arrival.
- Review 3, syslog path: a skip after a bad TCP frame searches only up
  to the next line end, and one framing portion takes at most 2,000
  steps, empty and bad frames included (a read of `1\x00` frames held the
  loop for up to 0.8 s); losses whose sender is known (`oversize`,
  `framing_errors`, `truncated`, `tls_on_plain_port`) reach only the
  subscriptions that accept that sender, and every loss is delivered even
  if no message follows it; at most 10 new connections per second and
  sender (`connections_rate_limited`); a TLS connection in its handshake
  when the client CA or CRL changes is checked at the next maintenance.
- Review 3, FlowAggregator: `max_pairs` and `max_hosts` are at most
  16,384 (were 100,000: a fold took 157 ms and a summary 677 ms there).
  `detach()` closes a window at no cost and returns a `FlowWindow` whose
  `summary()` may run in an executor thread. The settings are read-only
  properties. The window's length is measured on the monotonic clock.
  `local_networks` as one string is refused with a clear message, and
  `top_pairs()`/`top_hosts()` take whole numbers only.
- Review 3, NetFlow v9 and IPFIX: relative flow times (`flowStart/End
  DeltaMicroseconds`) are held to the same 366-day bound as absolute ones
  and counted in `flow_times_out_of_range`; one datagram decodes at most
  16,384 field values, 256 template records and 1,024 sets
  (`records_capped`); a template counts as used only once a record was
  decoded with it, and among used ones the least recently used goes, so
  forged addresses with empty data sets no longer push out a real
  exporter's templates; a sampling rate or start time not said again for
  a day is forgotten (`option_contexts_expired`), and rates above 2^24 are
  no rate; NTP times after February 2036 are read; IPv6 addresses are
  written with `inet_ntop` (about twelve times faster, same text);
  `health()` counts gaps and missing templates of the subscription's own
  exporters only. Vendored netflume patch 0008.
- The tools' `--dump` and `--report` replace more (review 3): values of
  keys that hold a secret (`password`, `psk`, `wpa_passphrase`, `api_key`,
  `token`, `community`, `pin`, ...) and bearer tokens, JSON web tokens and
  service keys in free text become `[secret]`; positions (`lat`/`lon`,
  JSON numbers, decimal degree pairs), ICCID/MSISDN/ESN/APN, phone numbers
  and short serial numbers are replaced even when they are numbers; host
  names in free text (resolver logs, certificate names) are replaced, file
  names are not; a bare value keeps a bracket it did not open. Report
  paths from the command line show only their last part, home folders with
  spaces included. `asnf-verify-syslog` over UDP gives a UDP hint, and
  `--duration nan` is refused.

## [0.4.0] - 2026-12-12

### Changed

- TCP and TLS connections are no longer closed for being quiet: the
  1-hour idle timeout and the 60-second first-message timeout are gone,
  because Sophos SFOS does not connect again over TLS once a collector
  closed on it. TCP keepalive now probes after 60 s, every 10 s, six
  times (Linux and macOS), so a peer that is gone is found in about two
  minutes; such ends count as `connections_broken`. The counter
  `connections_idle_closed` is removed.
- A connection gives its slot up only when a new one needs it
  (`_listener.EVICT_AFTER`, 60 s): with every slot taken, only one that
  never sent a complete message; a sender at its 4 connections replaces
  its own quietest one. A connection that has delivered is never pushed
  out by another sender.
- A changed client CA file keeps the TLS connections whose verified
  chain it still contains (`tls_kept_for_new_client_ca`) and closes only
  the others (`tls_closed_for_new_client_ca`).
- A bad TCP or TLS frame no longer closes the connection. A message over
  `MAX_MESSAGE` is cut to it and delivered, and the rest of its frame or
  line is skipped (`messages_cut`, as syslog-ng does); a length prefix
  that is no number skips to the next line feed or NUL
  (`framing_errors`). Both are logged at most once a minute.
- A TLS ClientHello on a plain TCP port is recognised: counted as
  `tls_on_plain_port` (a loss in `batch.losses`), logged with a hint, and
  that connection closed, instead of delivering binary "messages".

### Fixed

- A `crl` file that also holds certificates is refused: they would have
  become trusted CAs next to `client_ca`.
- A changed client CA or CRL no longer closes a connection still in its
  TLS handshake.
- Data a TLS sender sends before its certificate is read counts in
  `rx_bytes`, and is not taken once the connection is closing.
- `TlsSettings(client_fingerprints=None)` means no pins; other values
  that are no fingerprints are named by `validate()` instead of raising
  `TypeError`.
- An octet-counted stream (RFC 5425, no line feeds) recovers from a bad
  or miscounted frame at the next frame start; before, every later
  message on the connection was lost. Skipped bytes are counted in the
  new `bytes_skipped`.
- A refused connection no longer pushes another sender's unused
  connection out.
- A TLS ClientHello whose first byte arrives alone is still recognised
  on a plain TCP port.
- Each keepalive option is set on its own: a system that refuses one
  still gets the others.
- `ListenerSpec(max_message=8192)` equals `ListenerSpec()`, so the two
  no longer conflict on one port.
- A message cut to `max_message` on TCP or TLS has `fields_partial` set
  (and counts in `parse_partial`): a cut inside a bare SFOS value left
  no other trace.
- Cisco's `show-timezone` (`*Mar  1 00:01:02.345 UTC: %SYS-…`): the zone
  is no longer read as the tag; UTC and GMT times are read as UTC.
- An RFC 3339 time with a space for `T` is a header only with an offset:
  application log lines (`2026-12-10 08:00:00 INFO …`) stay text.
- Four digits after the time more than a year from the arrival are the
  host name, not a year.
- An SFOS `device_name` becomes the host name only if it can be one
  (printable ASCII without spaces, at most 255 characters).
- An SFOS line whose first key is over 64 characters is no SFOS line
  (`parse_errors`): a later `device_name=` no longer made it pass.
- IPFIX: packets and bytes come from the same pair of counters;
  `postPacketTotalCount`/`postOctetTotalCount` (171, 172) are read too.
- `FlowAggregator(ipv6_prefix=…)` refuses an IPv6 network in `networks`
  or `local_networks` narrower than the prefix: its flows were silently
  counted in the surrounding network.
- `FlowSummary.incomplete` subtracts what was recovered: a window whose
  missing flows all came late is complete.

### Added

- `ListenerSpec(max_connections=...)` sets how many TCP or TLS
  connections a port keeps open (1 to 1,024, default 32).
- A changed `crl` closes the open connections of senders it now revokes
  (`tls_closed_revoked`); before, they kept sending until they ended.
- When every connection slot is taken, a connection silent for over an
  hour gives its slot to a new one (`connections_gave_way`), so senders
  cannot hold every slot with connections that once sent a message.
- `TlsSettings(client_fingerprints=[...])` pins the senders'
  certificates by SHA-256 (with `client_ca`, up to 64): a certificate of
  the CA that is not pinned is refused right after the handshake,
  before anything it sent is taken (`tls_fingerprint_rejected`, counted
  for `health()` with the failed handshakes).
- With mutual TLS, `SyslogMessage.tls_peer` (`TlsPeer`: common name,
  DNS and IP subject alternative names, SHA-256) names the certificate
  the sender presented. Data that arrives before the handshake task has
  read it is held until then.
- `TlsSettings(crl=...)` checks senders against the client CA's
  revocation lists (with `client_ca`); a file without a PEM CRL is a
  `ConfigError`, since it would refuse every sender. A changed list is
  loaded like a renewed certificate; open connections of revoked senders
  are closed, the others stay.
- A renewed TLS file is also noticed when a copy keeps its modification
  time and size (`cp -p`): the stamp now holds the change time and the
  device as well.
- `FlowAggregator(networks={"192.0.2.0/25": "IoT", ...})` names
  networks (up to 1,024 prefixes and 64 names; the most specific prefix
  wins): each host says its `network`, and `summary.networks` and
  `summary.network_pairs` sum the traffic per name and per pair of
  names, for views such as "IoT -> Internet". They are summed as flows
  come in, so folding never touches them.
- `FlowAggregator(ipv6_prefix=64)` counts IPv6 addresses by their prefix
  (16 to 127), so a device with temporary addresses stays one host.
- `FlowAggregator(interfaces=True)`: `summary.interfaces` sums the flows
  per exporter and interface index (`input_if` in, `output_if` out),
  for WAN and LAN totals; up to `MAX_INTERFACES` (1,024), the rest in
  `other_interfaces`.
- A `FlowSummary` carries what the window's batches reported lost
  (`losses`, `missing`, `missing_exports`, `recovered`,
  `recovered_exports`) and `incomplete`, so a view can mark a window
  with gaps. `FlowSummary` is no longer hashable, as `FlowBatch` is not.
- NetFlow v9 and IPFIX: a record without delta or total counts takes
  `postOctetDeltaCount`/`postPacketDeltaCount`, then a firewall's
  `initiatorOctets`/`initiatorPackets` (Cisco ASA NSEL) as `bytes` and
  `packets`; the responder counts stay in `extra`. A count that is there,
  even 0, is never replaced (OPNsense sends IN and an OUT of 0). PSAMP's
  `samplingProbability` (RFC 5477) gives the sampling rate (0.25 is one
  in 4); it was ignored, so such flows counted as unsampled.
- RFC 3164 headers in the forms real devices send (as syslog-ng and
  rsyslog read them): one space after PRI, the month in any case, a
  Cisco sequence number and `*`/`.` clock marker, a fraction of a second
  (`.` or Aruba's `,`), a year before the time (Cisco ASA) or after it
  (Linksys), a colon after the time, and an RFC 3339 time instead
  (rsyslog's forwarding format; space for `T` and `+hhmm` taken). Tags
  may hold any printable character but `:`, `[` and space
  (`%ASA-6-302013`, `sshd(pam_unix)`, UniFi's device,MAC,firmware). These
  lines were plain text (`format=none`) before. The RFC's own form is
  checked first, so it is as fast as before (~3.5 µs).
- RFC 5424: fractions of a second with up to nine digits (Go and Java
  senders) are read, cut to microseconds; they made the header invalid
  before.
- SFOS parser: a line that starts right but is cut short or over a limit
  is no longer thrown away. It gives the fields it holds, the message has
  `fields_partial` set, and the subscription counts `parse_partial`
  (syslog-ng's key=value scanner never fails either). SFOS values may
  now be up to 65,536 characters, as messages may.
- SFOS parser: the firewall's `device_name` becomes the message's
  `hostname` (the line has no syslog header), as syslog-ng's Fortigate
  parser does with `devname`.
- `ListenerSpec(max_message=...)`: the largest syslog message for a port,
  2,048 to 65,536 bytes (default 8,192 as before); Vector takes 100 KiB,
  syslog-ng 64 KiB. Specs with different limits are different settings
  for a port (`ListenerConflictError`). NetFlow refuses it.
- `FlowAggregator`: sums NetFlow flows per (source, destination,
  protocol), optionally per destination port, and per address, into a
  `FlowSummary` per window (`rotate()`, `summary()`, `top_pairs()`,
  `top_hosts()`). Bounded by `max_pairs` and `max_hosts`; a full table
  folds its smallest tenth into `other_pairs`/`other_hosts`, so sums
  are kept and the largest talkers stay exact. About 0.4 to 0.8 µs per
  flow, 4 to 10 µs when nearly every flow brings new addresses;
  `flow_aggregate` and `flow_aggregate_churn` workloads in
  `scripts/bench.py`. `max_pairs`/`max_hosts` at most 100,000.
  `local_networks` (any width, IPv4-mapped and scoped addresses matched)
  marks hosts as local and splits the traffic into outbound, inbound,
  internal and external (`summary.directions`).
- Silence as a health problem: `Subscription(silent_after=…)` (60 to
  86,400 seconds) makes `health()` report `silent` (failing) when
  nothing came from any sender for that long, and `sender_silent`
  (degraded, with how many) when senders that sent before went quiet.
  Filtered messages count as signs of life; silence is measured with a
  monotonic clock. `handle.last_seen()` maps the first 64 senders to the
  wall-clock time of their last message or export (addresses, so not in
  `stats()`, which counts `senders_tracked` and `senders_not_tracked`).
  `update()` forgets senders the new `sources` refuse. Found with a real Sophos Firewall, which does not reconnect
  over TLS after the receiver restarted.
- Tools: `asnf-verify-netflow` lists the largest pairs and hosts of a
  capture (bytes and flows, anonymised like the rest of the report),
  summed by `FlowAggregator`.
- Tools: `asnf-verify-syslog` reports messages cut to the limit and a
  device that speaks TLS to a plain TCP port (with the hint to turn
  "Secure log transmission" off or use `--transport tls`).

## [0.3.0] - 2026-12-11

### Added

- Listener counters `connections_accepted` (TCP and TLS connections let
  in) and `tls_handshakes` (finished handshakes), so a silent device can
  be told from one that never connected.
- Device parsers: `Subscription(parser=asnf.parsers.SOPHOS_SFOS)` reads
  Sophos Firewall (SFOS) lines into `message.fields` (values as text, in
  the line's order), sets `message.parser="sophos_sfos"` and
  `message.timestamp` to the line's own time. Both SFOS formats are
  recognised; legacy lines keep their field names and are dated in the
  subscription's `timezone`. Lines the parser cannot read are delivered
  unchanged and counted in the subscription's `parse_errors`; repeated
  keys in `duplicate_keys`. Helpers `parsers.sfos_kind`,
  `parsers.sfos_log_id` and `parsers.sfos_occurrence`. docs/sophos.md
  describes the format and the fields of a real capture.
- The tokenizer behind it is linear and bounded: quoted and bare values,
  bare values with spaces, double spaces, quotes inside quoted values,
  backslashes as text, repeated keys; at most 256 fields, keys of 64
  and values of 8 KiB. About 10 µs per real firewall line including the
  time stamp. Golden files from a real SFOS 22 capture (one per log
  type), and a `sfos_tokenize` workload in `scripts/bench.py`.

### Documentation

- docs/sophos-tls.md: results of a TLS test against a real SFOS 22.0.3
  and mutual TLS (no loss, line feed as frame end), and that SFOS
  connects over TLS only when its syslog setting is saved.

### Fixed

- NetFlow listeners stopped their periodic maintenance after the first
  turn (30 s): a KeyError on the TCP-only counter
  `connections_idle_closed` ended it, so `health()` took no more samples
  and kernel drops were no longer updated. Receiving went on. A failing
  maintenance step is now counted in `internal_errors`, logged, and the
  next turn still comes.
- On systems without `/proc/net/udp` (macOS and others) `kernel_drops`
  is `None` (unknown), as documented, instead of a misleading 0.

### Added (tools)

- `asnf-verify-syslog` over TCP or TLS shows connections and TLS
  handshakes in every progress line, and when nothing arrived says
  whether no connection came, or one came and sent nothing.
- `asnf-verify-syslog` reads with the library's SFOS parser and reports
  whether it read every Sophos line ("Sophos parser"); Sophos lines now
  also feed "Device clock". `asnf-validate` checks the parser on a
  sample firewall line ("Sophos Firewall parser").

### Fixed (tools)

- `asnf-verify-syslog` broke its own callback rule under load (24 ms
  for a burst of Sophos lines over TLS): its callback now only counts
  and buffers, the analysis runs in slices between batches. Its report
  also says when mutual TLS (a client CA) was on.
- `asnf-validate` on macOS says how to add the second loopback address
  its shared-port check needs, and its kernel-drop check is skipped there
  instead of claiming `/proc/net/udp`.
- The anonymiser of `--dump` and the reports, from a real SFOS capture:
  `sni` (the server name of a TLS connection) is replaced; built-in
  account names (admin, root, ...) and short numbers or percentages
  under user keys (`user=5.30%` in System Health) stay; category fields
  such as `log_component="API"` are no longer scrubbed by a host's
  first label. Reports say in their header that addresses, also your
  own `--source`, are stand-ins.

## [0.2.0] - 2026-12-11

### Added

- `Subscription(strip_control=True)` removes terminal escape sequences
  and replaces every other control character but tab with U+FFFD in all
  fields of a syslog message, for text shown to people.
- A TLS port whose client CA file changes closes the connections the
  old CA let in, so the new trust applies to every sender within 30 s
  (`tls_closed_for_new_client_ca`).
- Fair share in the ring: its last quarter is kept for senders holding
  less than their share, so one flooding (or forged) sender no longer
  starves the others. New listener statistics `ring_senders` and
  `ring_fair_share_refusals`. A single sender alone now uses at most
  three quarters of the ring (3 MiB).
- docs/threat-model.md: assets, actors, threats with their mitigations,
  tests and residual risks, and advice for consumers.
- `SubscriptionHandle.health()` returns a `Health`: `ok`, `degraded` or
  `failing` over about the last five minutes, with the problems behind it
  as `HealthProblem` values (losses, callback errors, TCP backpressure,
  refused connections, TLS handshake and reload failures, NetFlow
  sequence gaps and missing templates), for a consumer's repair messages.
- `FlowBatch.recovered` and `FlowBatch.recovered_exports`: late flows
  (or exports) per exporter that filled a gap an earlier batch reported
  as missing, so a subscription can tell reordering from loss.
- `SyslogMessage`, `Batch` and `FlowBatch` can be pickled and
  deep-copied; their mappings stay read-only.
- `TlsSettings` takes `pathlib.Path` for its files (stored as strings).

### Added (tools)

- `asnf-verify-syslog --transport tls` with `--tls-cert`, `--tls-key`
  and `--tls-client-ca`, so that a Sophos Firewall, which sends either
  UDP or TLS, can be checked over TLS too; failed TLS handshakes are
  named in the report.
- docs/sophos-tls.md: syslog over TLS from a Sophos Firewall
  (certificates, firewall settings, mutual TLS with its Default CA).
- `asnf-verify-syslog` measures Sophos Firewall lines for the SFOS
  parser: format (standard or legacy), log types and components, most
  fields and bytes per line, aggregated lines (`log_occurrence`),
  repeated keys, backslash escapes, unquoted values with spaces, several
  records in one message, and the clock from the `timestamp` field. For
  every message it reports the longest one and control characters left
  inside (a delimiter it did not split on).
- `asnf-verify-netflow` reports flows per export, flow durations (the
  longest are near the active timeout) and IPv6 flows.

### Changed

- When the exporter table is full, an exporter whose sequence numbering
  was learned is forgotten last: senders of a few (or forged) exports
  make room among themselves first.
- No batch holds more than 1,000 messages or flows: more waiting go out
  as several batches in a row, losses and gaps with the first. A
  callback that closes its own subscription ends the series; the rest
  is counted as `discarded_on_close`.
- Messages admitted only for a subscription that leaves without
  flushing are counted as `discarded_on_close` (listener and
  subscription), not later as `unrouted`.
- A TCP connection from a sender no subscription accepts counts under
  `rejected_acl` only; `connections_rejected` now means the connection
  limits alone.
- `Hub()` raises `TypeError`: hubs come from `get_hub()`.

### Changed (release and packaging)

- Release and CI build tools are pinned by hash: `build-requirements.txt`
  lists build, setuptools and their dependencies with hashes, and the
  build checks the setuptools of its isolated environment against them.
- Release builds are reproducible: files dated at the commit
  (`SOURCE_DATE_EPOCH`), build tools pinned in `build-requirements.txt`,
  sdists normalised by `scripts/normalize_sdist.py`. CI builds twice and
  compares.
- A distribution already on the index is skipped only if its files have
  the same SHA-256 as the run's (`scripts/check_published.py`), for the
  tools too; a differing build stops the run. Replaces `skip-existing`, so
  the GitHub release and its attestation always describe the files on
  PyPI, and "Re-run all jobs" works after a publish.
- A release must be built from a commit on `main`.
- `check_private_data.py` catches addresses, MACs and e-mails before a
  full stop or colon, link-local IPv6 addresses carrying a MAC, and files
  whose names are not ASCII; a tracked file it cannot read is a finding.
  Only `noreply@anthropic.com` is allowed, not the whole domain.
- `check_history_markers.py` fails on a path that does not exist.
- The release workflow runs as four jobs: build and test with read
  access only, attest and publish in the protected environment, then
  push the tag, then create the GitHub release. A failed upload leaves
  no tag and no release behind, and no job holds both the OIDC token and
  write access to the repository.
- A release for a tag that already exists builds that tag, not the head
  of the branch the run was started on.
- The sdists carry their tests, docs and scripts (MANIFEST.in) and their
  tests pass from the unpacked sdist; the build needs setuptools 77 or
  newer for the licence fields (PEP 639).
- The private-data check also flags public and carrier-grade NAT IPv4
  addresses, unique local and global IPv6 addresses and MAC addresses in
  dotted form, reads files that are not UTF-8 instead of skipping them,
  is no longer fooled by an added line that starts with "++", and fails
  when the base revision is missing.

### Fixed

- A TCP or TLS read of many small messages is framed a portion (500) at
  a time instead of whole, so one read no longer holds the event loop for
  about 100 ms nor several MiB of framed messages.
- Connections that send no complete message within 60 s are closed, and
  with every slot taken the longest-silent one gives way
  (`connections_evicted`): idle connections can no longer hold all 32
  slots for an hour.
- Losses reach a subscription even when it has no messages to deliver;
  `Batch` is always true, like `FlowBatch`.
- A UDP syslog message of the largest size followed by CR LF or NUL is no
  longer counted as `oversize`.
- Subscribing while a port's last subscription is closing no longer raises
  a false `ListenerConflictError`; a second `close()` waits for the first.
- Admission and routing are remembered per sender, so a stranger no longer
  costs a scan of every listed network for each message.

- NetFlow v9/IPFIX: every data set counts towards the work budget, also
  an empty one, and a template's layout is worked out once, not per data
  set: a datagram of thousands of empty sets no longer holds the loop for
  about 50 ms at the cost of one unit. `MAX_RECORDS` is 2,048 (was 8,192).
- A full template store pushes out templates that never decoded data
  first, and data keeps its exporter's options (sampling rate) fresh: many
  addresses sending templates or options can no longer wipe out an
  exporter's (`option_contexts_evicted` counts what is forgotten).
- v5, v9 and IPFIX from one address are numbered apart, and v9 and IPFIX
  templates of one address are kept apart. Saved templates carry
  `netflow_version`; those saved by 0.1.0 are loaded as IPFIX.
- Absolute flow times more than a year from the export time are taken as
  unset (`flow_times_out_of_range`).
- A flow's batch size estimate counts its `extra` elements.
- NetFlow v9/IPFIX: a refused template redefinition no longer leaves an
  entry behind in the record of when templates were sent (a sender could
  grow it without bound).
- IPFIX flow times from `flowStartSysUpTime`/`flowEndSysUpTime` with the
  exporter's start time are right after its 32-bit uptime wraps (49.7
  days).
- One datagram adds at most 32 new template IDs (a datagram packed with
  thousands held the event loop for about 0.2 s); template IDs below 256
  are refused.
- Options (sampling rate, start time) are kept for at most 4 exporting
  processes per sender address, so one address cannot push out the
  others'.
- Saved v9 templates with field types of 32768 and above (Cisco NSEL)
  are loaded again.
- With `legacy_encoding`, UTF-8 text cut inside its last character (a
  sender's size limit) stays UTF-8 instead of becoming mojibake.
- An allowlist entry `fe80::%eth0/64` keeps its prefix instead of
  becoming the single host `fe80::`.
- RFC 3164: an IPv6 host name ending in `::` is read as the host, not
  as the tag.
- `include_no_pri` and `keep_raw` must be `True` or `False`; a string
  such as `"false"` is refused instead of meaning true.
- `typing.get_type_hints(Subscription)` works (`OnBatch` exists at run
  time).
- Docs: `ListenerSpec.bind` says that `"::"` binds IPv6 only; SECURITY.md
  describes `SO_REUSEADDR` on TCP correctly; README links work on PyPI
  and no longer promise device parsers as present; CHANGELOG names only
  public API.

### Fixed (tools)

- The anonymiser's key=value and URL patterns no longer start a scan at
  every character of a long word (up to 0.3 s per 8 KiB line). A test now
  runs every pattern of the library and the tools over 8 KiB of hostile
  text.
- `--dump` and `--report` no longer leave addresses in place that end a
  sentence (`… from 192.0.2.7.`), or IPv6 addresses before a colon.
- A long run of hex digits and colons no longer stalls the anonymiser
  (IPv6 is now found in linear time), and scrubbing many names no longer
  takes minutes.
- A quoted value cut off at the end of a long raw line, CEF values with
  spaces, single-quoted values, and a path ending in a backslash are
  replaced whole; more identifying keys count (NT domains, SIDs, CEF custom
  strings, serial numbers, LDAP names, IPsec and RADIUS ids, certificate
  issuers, phone numbers, groups).
- URLs in free text, case variants of replaced names, a host's first label
  and its domain are replaced; numbers are no longer scrubbed.
- The host after an RFC 3339 time stamp (rsyslog's forward format) is
  replaced.
- The printed and the JSON report replace names and addresses with the same
  stand-ins as the capture, give a certificate's names stand-ins, and show
  only file names, not paths.
- NetFlow address elements of an unusual length keep only their length.
- IPv6 addresses get one stand-in however they are spelled.
- `asnf-validate --report` is checked before the run; `--dump` and
  `--report` must differ; `--dump` with `--samples 0` or `--exports 0` is
  refused.
- `--dump` anonymises much more: keys are matched by the stems they
  contain (CEF `suser`/`dvchost`/`fname`, Fortinet `devname`/`unauthuser`,
  Sophos `device_serial_id`/`ep_uuid`/`override_authorizer`/`user_gp`),
  quoted values with escaped quotes, JSON pairs, the Sophos UTM header
  host, IPv6 after a colon, zero-padded IPv4, IPv4 after a letter or
  `_`, dotted and bare MACs. Sophos' `SFW` product marker stays.
- `asnf-verify-syslog` recognises the Sophos Firewall standard format
  (v19 and later, `device_name=` first) as Sophos.
- The JSON report replaces addresses like a capture.
- An unwritable `--dump` or `--report` path stops the command before it
  listens, not after.

## [0.1.0] - 2026-12-10

### Added

- Project skeleton: package `aio_syslog_netflow`, CI (tests on Python
  3.13 and 3.14, ruff, mypy --strict, coverage per module, private-data
  check, build checks), CodeQL, Dependabot, release workflow with
  Trusted Publishing to TestPyPI and PyPI.
- Tests that pin down the socket behaviour the design relies on.
- Syslog core without I/O: sender allowlist (IPv4-mapped addresses
  normalised, networks wider than /8 for IPv4 or /16 for IPv6 refused),
  byte-bounded ring and work budget, PRI parsing, UDP and TCP framing
  (line feed and octet counting; a bad frame does not take the good ones
  before it along), strict RFC 5424 with repeated SD parameters kept,
  well-formed RFC 3164, and a decoder that never raises for bad input.
- Hub with one listener per transport and port, shared by every
  subscription in the event loop: `get_hub`, `ListenerSpec`,
  `Subscription`, `SubscriptionHandle` (`update`, `stats`, `close`),
  `Batch`. UDP and TCP listeners admit senders before decoding, bound
  memory in bytes (ring with realistic per-entry cost) and work per
  loop turn, gather batches per subscription (at most ten a second),
  stop reading TCP instead of dropping, limit TCP connections (32, 4 per
  sender), close idle ones after an hour, and count every loss,
  including kernel drops on Linux. `stats()` reports the shared port and
  the subscription separately; `close()` delivers what was queued when
  it was called unless `flush=False`, and still releases the port when
  it is cancelled. Coroutine callbacks are refused.
- NetFlow v5 over UDP: a parser without I/O that accepts a datagram
  only in its exact shape, flow stamps converted to absolute time across
  the 49.7-day uptime wrap, missing flows estimated from sequence numbers
  per exporting process (at most 256 tracked per port), and delivery as
  `FlowBatch` of `FlowRecord` through the same hub, admission, budget
  (one unit per flow) and loss accounting as syslog. `NetFlowFilter`
  chooses versions (5 by default; 9 and 10 below); options of the other
  payload are refused.
- What an exporter's sequence numbers count, flows or export datagrams,
  is learned per exporting process instead of assumed, and no gap is
  reported until it is known; losses from exporters that number
  datagrams arrive as `FlowBatch.missing_exports` and `exports_missing`
  (idea from netflume's `SequenceWatch`).
- `Subscription(legacy_encoding=...)`: messages that are not valid
  UTF-8 are decoded in that ASCII-compatible codec, e.g. `cp1252` for
  older devices (idea from homeassistant-syslog-receiver). Messages that
  are not valid UTF-8 are counted as `not_utf8`, with or without a
  legacy codec.
- UDP listeners read up to 64 further datagrams per wake-up instead of
  one per event-loop turn, which doubles what a listener takes without
  loss.
- RFC 5424 structured data is parsed about twice as fast (precompiled
  patterns instead of a loop per character); results and error messages
  are unchanged.
- NetFlow v5 decodes about twice as fast (records written without the
  frozen dataclass's per-field `__setattr__`, addresses converted once per
  export); records are unchanged.
- `FlowRecord.extra` is a read-only view of a plain dict kept in the
  record (`_extra`), one object less per flow for the garbage collector;
  at 300,000 flows/s full collections stop and collector time drops by
  about 85 %. Records can now be copied and
  pickled. `dataclasses.replace(record, extra=...)` takes the new
  `extra`; `dataclasses.fields()`, `asdict()` and `astuple()` show the
  field as `_extra`, positional patterns still bind `extra`.
- Syslog over TLS (RFC 5425): `Transport.TLS` with `ListenerSpec(tls=TlsSettings(...))`.
  The allowlist is checked before the handshake, mutual TLS is optional
  (`client_ca`), TLS 1.2 is the minimum, the handshake times out after
  10 s, and a renewed certificate is loaded without rebinding. New
  counters `tls_handshake_failures`, `tls_reloads`, `tls_reload_failures`.
  No session tickets are sent, so a sender that closes without
  `close_notify` loses nothing; renegotiation is refused. A key file
  that is missing, unreadable or does not match is reported against
  `tls.keyfile`.
- TCP: a NUL ends a line-framed message like a line feed, for Sophos
  firmware that ended messages with NUL (19.5 MR-3, 20.0 GA; Sophos
  NC-120503).
- `scripts/bench_listener.py`: end-to-end UDP throughput of a listener at
  fixed rates, with a baseline in `docs/performance.md`; payloads `tcp`
  and `tls` measure RFC 5424 over one TCP or TLS connection.
- `scripts/bench.py` and a Benchmark workflow: decoding speed of a pull
  request against its base, back to back on one runner, failing above
  20 % slower (idea from netflume).
- NetFlow v5 tolerates what real exporters send (ideas from netflume):
  padding after the last record is ignored and counted
  (`trailing_bytes`), an export of no records is valid, and an exporter
  clock more than a day off is replaced by the arrival time
  (`exporter_clock_off`).
- Tools as a separate distribution, `aio-syslog-netflow-tools`, as in
  roombapy-prime: `asnf-validate` checks the library on the machine
  without any device; `asnf-verify-syslog` reports what a device sends
  and can write an anonymised capture. The library registers no
  commands; the extra `[tools]` installs them. Both are released from
  one tag, and CI keeps their versions in step.
- `asnf-verify-netflow`: what a device exports (exporters, flows, refused
  exports, missing flows or exports, sampling, clock), with an anonymised
  `--dump`; it names the numbering rule learned for each exporter, and for v9
  and IPFIX the NetFlow versions and how templates arrive. The dump replaces
  IPv6 and MAC addresses, names and octet arrays too. `asnf-validate` checks
  NetFlow v5, v9 and IPFIX (templates, both address families, a restart) on
  loopback too. `scripts/bench_listener.py --payload ipfix`.
- `asnf-validate` reports the OpenSSL version and TLS 1.3 support, and
  with `--tls-cert` (`--tls-key`, `--tls-client-ca`) serves TLS with that
  certificate to itself: one message must arrive, or with a client CA a
  sender without a client certificate must be refused. It also reports
  the certificate's validity dates and names, and warns 30 days before
  it expires.
- NetFlow v9 and IPFIX: `NetFlowFilter([9, 10])` subscribes to them
  (the default stays version 5). Records become `FlowRecord`s like v5
  ones: the address family that is filled in, delta counts (total counts
  if that is all there is), absolute flow times from whichever time
  elements a record has, the sampling rate from options records (per
  sampler), every other element in `extra` under its IANA name. A
  datagram whose sets do not fit is refused whole. Data before its
  template is counted (`missing_template`) and does not turn into a gap
  in the sequence numbers. One budget unit per record. New statistics:
  `templates`, `templates_learned`, `templates_rejected`,
  `templates_redefined`, `templates_evicted`, `option_records`,
  `records_capped`. Hardened after the milestone review: fields of no
  bytes and options records under 4 bytes are refused, at most 8,192
  records per datagram, a full port evicts from the address with the
  most templates, a refused redefinition drops the old layout, unsigned
  values over 8 bytes become hexadecimal text, and templates and options
  records count towards the work budget.
- `SubscriptionHandle.export_templates()` and `import_templates(state)`
  keep v9 and IPFIX templates across a restart, as data JSON can hold,
  limited to the exporters the subscription accepts. Templates not sent
  for a day or learned anew since the start are not loaded; a loaded one
  is replaced by the exporter's next copy without counting as redefined.
- netflume 0.6.0 (MIT) embedded, in a private module, for NetFlow v9
  and IPFIX, made only by
  `scripts/vendor_netflume.py` (tag and PyPI sdist checked against each
  other, collector left out, patches applied, upstream tests run with
  ours). CI remakes the copy and fails on a difference; a weekly
  workflow opens an issue for a new netflume release or advisory.
  Patched: the template store takes bounds per exporter (templates,
  observation domains) and per template (fields, shortest data record),
  counts refused and redefined templates, and logs nothing; the parser
  takes a table of element names (the library passes IANA's).
  The weekly watch reports only advisories that affect the embedded
  version.
- Public API: `get_hub`, `Hub`, `ListenerSpec`, `Subscription`,
  `SubscriptionHandle`, `Batch`, `SyslogMessage`, `FlowBatch`,
  `FlowRecord`, `NetFlowFilter`, `TlsSettings`, `TlsVersion`, `Format`,
  `Payload`, `Transport` and the error classes (`AioSyslogNetflowError`,
  `ConfigError`, `ParseError`, `BindError` and its kinds). Everything
  else, the parsers included, is private and may change.
- Test rigour: 100 % line and branch coverage required for every module
  that reads untrusted input, property tests with Hypothesis (200
  examples per push, 20,000 in a nightly run), a corpus of RFC examples
  and device-format lines with hand-written expectations, and a
  documented mutation-testing run (docs/mutation-testing.md), and
  linear-time tests for the worst-case inputs of every parser.
