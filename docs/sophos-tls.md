# Syslog over TLS from a Sophos Firewall

How to receive a Sophos Firewall's (SFOS) logs over TLS with this
library or with `asnf-verify-syslog`. What Sophos documents is marked as
such; what comes from community reports and is not confirmed by Sophos
is marked **unconfirmed**. A capture from a real firewall settles those
points, and corrections are welcome.

## Tested with a real firewall

SFOS 22.0.3 (SFVH), "Standard syslog protocol", December 2026, with
`asnf-verify-syslog` on macOS and the steps below (own CA, the collector's
IP address as CN and SAN, no mutual TLS):

- 484 lines in 121 s arrived over TLS, none lost, all in the standard
  format; no control characters and one record per message, so SFOS 22
  ends each message with a line feed.
- Mutual TLS works: with `--tls-client-ca` and the firewall's Default
  CA, 3,058 lines in 180 s arrived without loss.
- **The firewall opens its TLS connection on a 45-minute cycle.** On a
  real Home Assistant (16 December 2026, diagnose integration 1.0.0b3,
  which logs when connections open and end) it opened a new connection
  every 45 minutes (45:00 to 45:07 apart) and closed the old one a few
  seconds later, so the stream never paused and no line was lost in 14
  hours with 18 such changes. Between two of these times it does not try
  to connect. Saving the syslog server setting on the firewall connects
  at once (within about 25 s).
- **After a collector restart the firewall stays away until its next
  45-minute mark**, then comes back by itself: in a test without saving,
  Home Assistant restarted at 20:08:49 UTC and the firewall came back at
  20:25:20, one second after the time predicted from its last change
  (19:40:14 plus 45:05). So a restart costs up to 45 minutes of TLS
  logs. **Those lines are lost:** the UDP entry fed by the same firewall
  received about 63,000 more lines in that hour than the TLS entry, the
  lines of the gap (Home Assistant's own restart makes many). Earlier
  runs that waited only a few minutes took this for "never reconnects";
  reported in the
  [Sophos Community](https://community.sophos.com/sophos-xg-firewall/f/discussions/152194/sfos-22-0-3-tls-syslog-secure-log-transmission-connects-only-when-the-syslog-server-is-saved-never-reconnects).
  A syslog sender normally retries within a minute (syslog-ng's default
  is 60 s), so the wait looks like a firewall shortcoming. UDP is not
  affected.
- 30 minutes over one connection on Home Assistant (15 December 2026,
  1.0.0b2): 31,229 lines, none lost.
- About 90 minutes on Home Assistant with version 1.6.0 (28 December 2026):
  180 lines, none counted as lost, none marked as possibly forged
  (`maybe_spliced`), through the firewall's change of connection.
- Not tested yet: the legacy "Device standard format".

**Which to choose.** Inside your own network, UDP is the more robust
choice: the firewall keeps sending through collector restarts. Use TLS
when the logs cross a network you do not trust, and accept that each
collector restart loses up to 45 minutes of logs unless someone saves the
syslog server setting on the firewall (the diagnose integration raises a
repair issue after the configured minutes of silence).

## What the firewall does

- **One switch.** A syslog server on the firewall (*System services >
  Log settings > Add*) has a "Secure log transmission" switch, on or off;
  on means TLS over TCP. There is no separate choice of UDP or TCP
  (Sophos help). Whether plain TCP without TLS is possible at all is
  **unconfirmed**; this guide assumes it is not. The port is free to
  choose; 6514 is usual for TLS (RFC 5425).
- **The firewall checks the collector.** It verifies the collector's
  certificate and its chain, and the certificate's common name (CN) must
  match the name or address entered for the syslog server. Community
  reports say the subject alternative name is not used for this
  (**unconfirmed**), so put the name in the CN *and* in the SAN.
- **The firewall presents a certificate of its own**, issued by its
  "Default" CA (*Certificates > Certificate authorities > Default*). It
  cannot be chosen in the settings (**unconfirmed**). Requiring it on the
  collector (mutual TLS) is optional.
- **TLS 1.2** was seen in a user's capture from SFOS 20 (unconfirmed for
  other versions); the library accepts 1.2 and 1.3.
- **Frame end.** Firmware before 19.5 MR4 and 20.0 MR1 ended every TLS
  message with a NUL byte instead of a line feed (Sophos bug NC-120503).
  The library accepts both. Since those releases the delimiter can be
  configured; a delimiter the library does not know shows up in
  `asnf-verify-syslog` as "Control characters" or "Sophos records per
  message".
- At most five syslog servers per firewall.

## 1. Certificates for the collector

The firewall only trusts a collector whose certificate comes from a CA it
knows. The simplest way is a small CA of your own, used for nothing else.
Replace `collector.example.org` with the name (or address) you will enter
on the firewall.

```bash
# A CA of your own, only for this
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout syslog-ca.key -out syslog-ca.pem -days 3650 \
  -subj "/CN=Syslog CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

# The collector's key and certificate: CN and SAN = the name on the firewall
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout collector.key -out collector.csr \
  -subj "/CN=collector.example.org"
openssl x509 -req -in collector.csr -CA syslog-ca.pem -CAkey syslog-ca.key \
  -CAcreateserial -out collector.pem -days 825 \
  -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:collector.example.org\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")

# What the collector serves: its certificate, then the CA
cat collector.pem syslog-ca.pem > collector-chain.pem
```

For an IP address instead of a name, use `/CN=192.0.2.10` and
`subjectAltName=IP:192.0.2.10`. Keep `syslog-ca.key` offline once the
certificate is made.

A certificate from a public CA (for example Let's Encrypt) works too if
the firewall trusts that CA; the library reloads a renewed certificate
within 30 seconds.

## 2. On the firewall

1. *Certificates > Certificate authorities > Add*: import `syslog-ca.pem`
   (the CA certificate only, never its key).
2. *Certificates > Certificate authorities*: download the **Default** CA
   (`Default.pem`). It is needed only for mutual TLS (step 3).
3. *System services > Log settings > Add* (syslog server): the
   collector's name or address exactly as in its CN, the port (6514),
   "Secure log transmission" on, the facility and severity you want, and
   the format: "Standard syslog protocol" (the newer format) or "Device
   standard format" (legacy).
4. Tick which logs go to this server in the log settings table.

## 3. Check it with asnf-verify-syslog

```bash
asnf-verify-syslog --source 192.0.2.1 --transport tls --port 6514 \
  --tls-cert collector-chain.pem --tls-key collector.key \
  --tls-client-ca Default.pem --duration 120
```

`--source` is the address the firewall sends from. `--tls-client-ca` is
optional: with it, only a sender presenting a certificate of the
firewall's Default CA gets in. Make sure the file you give is your own
firewall's CA (its subject names your firewall), since any certificate of
that CA is accepted from the addresses in `--source`. In the library,
`TlsSettings(client_fingerprints=[...])` narrows that to the firewall's
own syslog certificate: read its SHA-256 with
`openssl x509 -noout -fingerprint -sha256 -in firewall.pem`. Each
message then carries that certificate in `message.tls_peer`, which tells
several firewalls apart even behind one address.

Every progress line shows the connections and TLS handshakes so far,
so you see whether the firewall connected at all. The report shows
whether messages arrived, `tls_handshake_failures` when the handshake
failed, and for the Sophos lines their format and shape.
With `--dump capture.jsonl` it writes anonymised samples for the SFOS
parser; read the file before you share it.

If nothing arrives:

- `tls_handshake_failures` counted: the firewall does not trust the
  collector (CA not imported, CN not the name entered on the firewall)
  or, with `--tls-client-ca`, the firewall sent a certificate of another
  CA. Try once without `--tls-client-ca`.
- `rejected_acl` counted: the firewall sends from another address than
  `--source`.
- TLS handshakes ok, but no messages: the firewall connected; check
  which logs are ticked for this server.
- No connection at all: save the syslog server setting on the firewall
  again (otherwise it waits for its next 45-minute mark, see above), then
  check the
  port, the host firewall on the collector, and that the log types are
  ticked on the firewall.

## 4. In an integration

```python
handle = await asnf.get_hub().subscribe(
    asnf.ListenerSpec(
        asnf.Transport.TLS,
        6514,
        tls=asnf.TlsSettings(
            "/ssl/collector-chain.pem",
            "/ssl/collector.key",
            client_ca="/ssl/sophos-default-ca.pem",  # optional
        ),
    ),
    asnf.Subscription("sophos_firewall", ["192.0.2.1"], on_batch),
)
```

Each firewall has its own Default CA. With several firewalls, put all
their CA certificates into one `client_ca` file.

## Sources

- Sophos Firewall help, "Add a syslog server" (21.0) and the syslog API
  (22.0): the secure-transmission switch, facilities, severities.
- Sophos release notes 19.5 MR4 and 20.0 MR1: "You can customize the
  delimiter in syslog event messages."
- Sophos community, "Sophos XG Syslog over TCP/TLS possibly broken?"
  (NC-120503) and "TLS on syslog" (mutual TLS).
- Avanet knowledge base, "Send Sophos Firewall Syslog securely to a
  SIEM" (Default CA, CN check, five servers).
