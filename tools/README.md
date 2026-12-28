# aio-syslog-netflow-tools

Self-test and field-test commands for
[aio-syslog-netflow](https://github.com/johnnyh1975/aio-syslog-netflow).

> **A separate distribution on purpose.** The library is installed into Home
> Assistant by every integration that uses it. Commands that bind network
> ports have no business on the PATH of each of those installations, so the
> library registers no commands at all. They are all here.

## What this is for

Two questions come up whenever syslog or NetFlow does not arrive:

1. Does the library work on this machine at all?
2. What does my device actually send?

`asnf-validate` answers the first without any device. `asnf-verify-syslog`
and `asnf-verify-netflow` answer the second with your own device. They only
receive: none sends anything to a device or changes anything on it.

The anonymised captures `--dump` writes are also what the library's device
parsers and NetFlow decoding are tested against. Sharing one in an issue is the
most useful thing you can contribute.

## Install

One command; it pulls the library in as a dependency:

```bash
python3 -m venv ~/asnf-venv
source ~/asnf-venv/bin/activate

pip install aio-syslog-netflow-tools
```

Python 3.13 or newer. Re-run the `source` line in each new terminal.

**These are not part of Home Assistant.** Run them on the machine Home
Assistant runs on, but outside it. If an integration already receives on a
port, the commands report that port as in use: pick another one with `--port`,
or stop the integration for the test.

## Start here

```bash
asnf-validate
```

Everything happens on the loopback interface. It sends syslog to itself over
UDP and TCP, and NetFlow over UDP, and checks:

- that RFC 5424, RFC 3164 and lines without PRI are decoded, and that
  oversized and empty datagrams are counted;
- TCP framing: line feed, octet counting, a last line without line feed;
- NetFlow v5: flows decoded with plausible times, missing flows found from the
  sequence numbers, a broken export counted;
- NetFlow v9 and IPFIX: data before its template counted, IPv4 and IPv6 flows
  from one template, the sampling rate from an options record, and templates
  kept across a restart of the port;
- that two subscriptions share a port and each gets only its senders, and that
  an unknown sender is rejected before anything is decoded;
- that other settings on a port in use are refused;
- IPv6, and what the default bind (every address) does here;
- a burst of 20,000 datagrams: every one delivered or counted;
- the UDP receive buffer the kernel grants, and whether kernel drops can be
  read (Linux);
- port 514, and whether 5140 (syslog) and 2055 (NetFlow) are free;
- which OpenSSL this Python uses, and whether it speaks TLS 1.3.

To check the certificate for syslog over TLS before you configure it,
give it to the command:

```bash
asnf-validate --tls-cert server.pem --tls-key server.key
```

It reports when the certificate is valid and for which names (a warning
30 days before it runs out), serves TLS with it on the loopback interface
and sends itself one message over it. That proves the certificate and
key can be served, not that a device will trust them: the test client
does not check the chain or the names. A certificate or key that cannot be loaded
(wrong format, a key that does not match, a key with a password) fails
with the reason. With `--tls-client-ca ca.pem` (mutual TLS, as Sophos
Firewall uses) it checks instead that a sender without a client
certificate is refused; whether your device's client certificate gets
in shows only with the device itself.

To find out how much this machine takes, add `--throughput`:

```bash
asnf-validate --throughput
```

It sends Sophos syslog lines over UDP, then NetFlow v5 exports, to
itself on 127.0.0.1 at rising rates (two seconds each, about a minute in
all) and reports the highest rate that arrived without loss, in lines and
flows a second, and how late the event loop ran meanwhile. It sends
nothing to any other address. Below 1,000 lines or 3,000 flows a second
it warns: a busy firewall can send that much. A home firewall usually
sends tens to a few hundred lines a second; compare with what
`asnf-verify-syslog` measures from your device.

`--report validate.json` also writes the report as JSON, to attach to an issue.
In it and in the printed report, addresses and names are replaced as in a
capture (with the same stand-ins as the command's `--dump`, a certificate's
names too), and file paths are cut to the file name. An output file that
cannot be written stops the command before it starts listening.

## Your device

```bash
asnf-verify-syslog --source 192.0.2.1 --port 5140 --duration 120
```

Point the device's syslog at this machine first: its address, the port, and the
protocol (`--transport udp`, `tcp` or `tls`, as the device sends; `tls` takes
`--tls-cert`, `--tls-key` and optionally `--tls-client-ca`). For a Sophos
Firewall over TLS see [docs/sophos-tls.md](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/sophos-tls.md). `--source` is the
address the device sends from; repeat it for several, or give a network.

The report says how many messages arrived and how fast (average and peak per
second), which formats and severities, the most frequent app names (well-known
programs only: a device can send its own name there), whether every header
parsed, whether anything was lost, and whether the device's clock agrees with
this machine's. RFC 3164 time stamps carry no time zone: give the device's with
`--timezone Europe/Berlin` if it is not this machine's.

It also names the longest message and any control characters left inside
messages: a NUL or a line feed there means the device ends its messages with a
delimiter this receiver did not split on.

For Sophos Firewall lines it measures what the library's SFOS parser has to
handle: which of the two formats arrive (standard or legacy), how many lines
per log type and component, the most fields and bytes in one line, lines that
Sophos aggregated (`log_occurrence` above 1), repeated keys, backslash escapes,
unquoted values with spaces, messages holding more than one record (a
delimiter set on the firewall, configurable since 19.5 MR4 and 20.0 MR1), and
the firewall's clock from its `timestamp` field.

With nothing arriving, it says whether other senders tried (usually: the device
sends from another interface's address than `--source`).

Ctrl-C ends the listening early; the report still comes. `--duration 0` listens
until Ctrl-C.

### NetFlow

```bash
asnf-verify-netflow --source 192.0.2.1 --port 2055 --duration 300
```

Point the device's NetFlow export at this machine and port first (on Sophos
Firewall: version 5, the only one it exports; other devices may send v9 or
IPFIX, which are decoded too). `--source` is the address the device exports
from.

The report says how many exports and flows arrived and how fast, from which
exporters in which NetFlow versions, which protocols and destination ports,
whether the device samples, whether every export decoded, for v9 and IPFIX
whether its templates arrived and fit the library's bounds, how many flows an
export holds, how long flows last (the longest are near the device's active
timeout), whether any flow is IPv6, whether flows went missing between the device
and this machine (from the exports' sequence numbers), whether anything was
lost here, and whether the device's clock agrees with this machine's.

Some exporters number their exports instead of their flows. The library
learns which rule each exporter follows from its first exports (about ten)
and counts no gap before that; the report names the rule it learned. For an
exporter that numbers exports, missing exports are counted, but not the
flows they held. A capture of such a device is especially welcome.

```bash
asnf-verify-netflow --source 192.0.2.1 --dump netflow.jsonl
```

writes up to `--exports` (default 100) exports as JSON lines: every flow with
its ports, protocol, counters, interfaces and times (relative to the export's
arrival) and the further elements a v9 or IPFIX device sends. Every address,
IPv4 and IPv6, the exporter's, the flows' and any other, is replaced by one
from the documentation ranges, the same address the same way throughout; MAC
addresses and names (interfaces, SSIDs, users) get stand-ins, and octet arrays
(packet sections, certificates) and elements the library does not know keep
only their length.

### Do the volumes fit?

Everything can arrive and decode while the volumes are still wrong: a device
that exports the same traffic on two interfaces reports it twice, and one that
states a wrong sampling rate reports a multiple or a fraction. Neither shows in
the checks above. A download of known size shows both:

1. Start `asnf-verify-netflow` with `--duration 900`.
2. On a computer whose traffic passes the device, download one large file, 200 MB
   to 1 GB, from a server on the internet that is not otherwise in use:

   ```bash
   curl -4 -L -o /dev/null -w '%{size_download} bytes from %{remote_ip}\n' https://server.example/large-file
   ```

   curl prints how many bytes came and from which address.
3. Let the command listen until its time is up. A device exports a flow only when
   it has ended or its timeout has passed, up to 30 minutes on some.
4. Find the download under "largest pairs (bytes, flows)". The report replaces the
   addresses, but a file this size is usually the largest pair by far.

| the pair shows | what it means |
| --- | --- |
| 1.02 to 1.07 times the file | right; the extra is IP and TCP headers and what was sent again |
| about twice the file | the traffic is exported twice, for example on LAN and WAN: export on one interface only |
| two pairs of about the file's size each | the device exports before and after address translation (NAT): each pair is right, the total is not |
| a fixed multiple or fraction | the sampling rate in the exports is not the one the device uses |
| much less, without sampling | flows not exported yet (listen longer), flows lost (see "Sequence numbers"), or traffic the device forwards in hardware and does not count |

With sampling the volume is an estimate, so expect it to be further off. Do not
use a file above 4 GB: NetFlow v5 counts bytes in 32 bits.

### Sharing a capture

```bash
asnf-verify-syslog --source 192.0.2.1 --dump capture.jsonl
```

writes up to `--samples` (default 200) varied sample lines as JSON lines, with
identical lines kept once. Before writing, it replaces:

- IPv4 addresses with addresses from the documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24), zero-padded ones too, IPv6 addresses with
  2001:db8::/32;
- MAC addresses (`aa:bb:…`, `aa-bb-…`, `aa_bb_…`, `aa bb …`,
  `aabb.ccdd.eeff`, `aabbcc-ddeeff`, inside a DHCP client id, and twelve bare
  hex digits with a letter among them or as the value of a `…mac…` key) with
  02:00:00:00:00:NN;
- e-mail addresses with userN@example.com;
- the values of keys that name a user, host, device, serial number, URL, file,
  hash or place, in `key="…"`, `key=…` and JSON `"key": "…"` form, with
  `user1`, `host2`, …. Keys are matched by what they contain, so Sophos'
  `user_name`, `device_name`, `device_serial_id`, `ep_uuid`, CEF's `suser`,
  `dvchost`, `fname` and Fortinet's `devname`, `unauthuser` all count. Also
  `'single-quoted'` values, CEF values with spaces, and a value cut off at the
  end of a long line;
- the values of keys that hold a secret (`password`, `passwd`, `psk`,
  `wpa_passphrase`, `secret`, `token`, `api_key`, `community`, `key`, `pin`,
  `otp`, ...) with `[secret]`, numbers too, and bearer tokens, JSON web
  tokens, HTTP Basic credentials and prefixed service keys (`sk_live_…`,
  `ghp_…`) anywhere; in free text what follows `password:`, and a value with a
  digit after `password`, `PIN` or `code`, but not a count of up to three
  digits;
- positions (`latitude`, `lat`, `lon`, `gps`, JSON numbers and decimal
  degree pairs in free text), and device and phone numbers (`serial`,
  `iccid`, `msisdn`, `phone`, an IMEI or serial number named in free text,
  telephone numbers with a country's or an area's code), even when they are
  short numbers;
- URLs and host names in free text (`query[A] nas.home.example`), but not
  file names such as `dnsmasq.conf`;
- the host name in the syslog header (also in a Sophos UTM header and after an
  RFC 3339 time stamp, as rsyslog forwards), and every replaced name wherever
  else it appears in the capture, in any case, with a host's first label and
  its domain. Numbers are never replaced this way, apart from the secrets,
  positions and device numbers above;
- every word that is left and that logs do not usually use, with `word1`,
  `word2`, …, the names of keys too (`jdoe=home`). The tool has a list of about
  2,700 words that logs are written in (`accepted`, `disassociated`,
  `established`, protocols, services); any other word may be the name of a
  person, a room or a device, and there is no way to tell. In lines of a device
  the tools do not know, ordinary words of that device become stand-ins too,
  which makes them harder to read.

The `raw` text of a line of 1,024 characters or more is cut there; it loses its
last word, because half a name or address is not recognised.

What stays: times, ports, byte counts, rule and session numbers, the usual names
of interfaces (`eth0`, `br-lan`), a port or version of a device, the product,
and:

- a name that is itself an ordinary word (a user called `backup`, a network
  called `Guest`);
- a password, a serial or telephone number that is only digits, where no word
  says what it is.

Who has other logs of the same network can match lines by times and numbers.
Read every line of a capture before you share it.

Product markers such as Sophos' `device="SFW"` stay, so the capture still
shows which device sent it. On Sophos Firewall v19 and later `device_name` is
the firewall's host name and is replaced.

The same value gets the same stand-in throughout, so the capture still shows
which lines are about the same device.

**Read the file before you share it.** Free text can name anything, and a
best effort is not a guarantee.

## Inside Home Assistant

The [Diagnose integration](https://github.com/johnnyh1975/aio-syslog-netflow/blob/main/docs/diagnose-integration.md)
runs these checks from Home Assistant's configuration pages, on Home
Assistant OS too. It imports this package as a library and uses only
what `aio_syslog_netflow_tools` exports (`Report`, the status names,
`Progress`), plus `validate.validate`, `verify_syslog.receive` and
`verify_netflow.receive` with a `progress` callback instead of console
lines. The commands stay as they are.

## Versioning

This distribution pins the library to the exact same version. The commands
check the library's behaviour in detail, so a mismatched pair would report
failures that are not there. `scripts/check_version_pin.py` in the repository
keeps the two in step.

## Developing from a checkout

Install the library editable first, then the tools without resolving their
dependencies:

```bash
pip install -e ".[test]"             # from the repository root
pip install -e ./tools --no-deps
pytest tools/tests
```

Without `--no-deps`, pip looks for the pinned library version on PyPI and, if
it finds one, installs a second copy that shadows the editable one.
