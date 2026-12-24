# Sophos Firewall: which logs to send

Which rows of the Sophos Firewall log settings to tick for a syslog
server that this library receives, what each one gives you, and what it
costs. The settings are in *System services > Log settings*: one column
per syslog server (up to five), one row per log. For the syslog server
itself (address, port, format, TLS) see [sophos-tls.md](sophos-tls.md)
and [sophos.md](sophos.md).

Row names below are the ones the log settings table shows; the names in
brackets are the same settings in the Ansible module (`log_settings`),
which names them more plainly. The XML API's `SyslogServers` entity
uses its own names again; they are listed under
[The XML API names, SFOS 19.0 to 23.0](#the-xml-api-names-sfos-190-to-230).

## Short version

Tick these for a Home Assistant integration that wants security events
and firewall state:

| Section | Rows | Gives you |
|---|---|---|
| Security policy | Firewall rules (`policy_rules`), Invalid traffic, Local ACLs, ICMP error message, DoS attack, IP spoof prevention | Denied and dropped traffic (`denied_traffic`), connection counts |
| IPS | Anomaly, Signatures | `ips_alert` |
| ATP | all ATP rows | `atp_alert` |
| Events | Admin, Authentication, System | Failed admin and user logins, gateway changes, VPN tunnels, HA changes |
| System health | Usage | CPU, memory, disk and interface figures every few minutes |

Leave out, unless you know you want them: the content filtering rows
(Web filter, Application filter, SSL/TLS, Web content policy). They are
the second biggest source of lines and carry the URLs, domains and
server names people visit. Nothing in `parsers.SOPHOS_SFOS` needs them.

Keep **log suppression** on. SFOS then sums up repeats in one line with
`log_occurrence`, which the parser reads (`parsers.sfos_occurrence`).

## The syslog server itself

The library reads every facility and severity, so these settings only
decide what the firewall sends:

- **Severity: Debug** (or Information at least). The level is the
  lowest one sent; firewall rule and content filtering lines are
  Information, ICMP error messages Notice. A higher level silently drops
  most lines. Sophos support also advises Debug, with facility Kernel,
  when firewall lines are missing
  ([community answer](https://community.sophos.com/sophos-xg-firewall/f/discussions/146708/no-syslog-forwarding)).
- **Facility:** any. The parser does not use it; Kernel is what Sophos
  support suggests.
- **Format:** see below.

Use the **Standard syslog protocol** format. Legacy ("Device standard
format") lines are read too, and get the standard names after their own
([sophos.md](sophos.md#two-formats)), but the standard format is what
the presets were checked against first.

Over UDP the standard format is also the safer one. Legacy lines are
longer: on one SFOS 22.0.3 they averaged 1,480 bytes against 1,078 for
the same traffic in the standard format (December 2026). A UDP datagram
over 1,472 bytes does not fit one packet on a network with the usual
MTU of 1,500 bytes; it travels as two IP fragments, and losing either
loses the line. In 16 hours that firewall's legacy port had 66 kernel
drops in 726,000 lines, its standard port none.

## Firewall rules need their own switch

The *Firewall rules* row sends lines only for rules that have **Log
firewall traffic** switched on, in the rule itself (*Rules and
policies > Firewall rules*). The same switch decides which connections
SFOS exports over NetFlow. So:

- For blocked traffic, switch it on for your drop and reject rules.
- For a picture of the network (NetFlow, connection counts), switch it on
  for the allow rules you want to see. This is where the volume comes
  from.

Invalid traffic, Local ACLs (lines with `log_component="Appliance
Access"`) and ICMP error messages are logged without that switch.

## Every row

The `log_type` column comes from real SFOS 22.0.3 lines where there
are some, otherwise from Sophos' syslog guide
([references.md](references.md#sophos-firewall-sfos)); it is empty where
neither says.

| Section (API name) | Rows | `log_type` in the lines | Used by | Notes |
|---|---|---|---|---|
| Security policy (`security_policy`) | Firewall rules | `Firewall` / `Firewall Rule` | `denied_traffic` on Denied lines; summaries by rule and zone | Biggest source of lines; only rules with "Log firewall traffic" |
| | Invalid traffic, Local ACLs | `Firewall` / `Invalid Traffic`, `Appliance Access` | `denied_traffic` | Seen on SFOS 22.0.3: scans and stray packets from outside, a few per second at most |
| | ICMP error message, DoS attack, IP spoof prevention, Dropped fragmented traffic, Dropped ICMP redirected packet, Dropped source routed packet | `Firewall` | `denied_traffic` when Denied | Few lines; signs of attacks or broken hosts |
| | MAC filtering, IP-MAC pair filtering, Protected application server, SSL VPN tunnel, Bridge ACLs, Heartbeat | `Firewall` | | Only if you use those features |
| IPS (`ips`) | Anomaly, Signatures | `IDP` | `ips_alert` | Only lines when IPS finds something |
| ATP (`atp`) | ATP events; in the XML API since SFOS 22.0 three switches, `ATRDestMatch`, `ATRSourceInboundMatch` and `ATRSourceOutboundMatch` (before: `ATPEvents`) | `ATP` | `atp_alert` | A host that contacts known malware servers; tick all three |
| Events (`events`; XML API `AdminEvents`, `AuthenticationEvents`, `SystemEvents`) | Admin | `Event`, subtype `Admin` (component `API`, …) | `admin_login_failed`, `admin_login`, `config_change` | Also every successful admin login, including integrations that log in by API (see below) |
| | Authentication | `Event` / … `Authentication` | `user_login_failed` | Firewall, VPN, captive portal and user portal logins |
| | System | `Event` / `Gateway`, `HA`, `IPSec`, `SSL VPN`, `L2TP`, `PPTP`, `RED`, … | `gateway_status`, `vpn_tunnel`, `ha_status` | Few lines; the ones Home Assistant most likely wants |
| System health (`system_health`) | Usage | `System Health` / `CPU`, `Memory`, `Disk`, `Interface`, `Live User`, `SSL` | | One set every few minutes; values like `5.30%` ([sophos.md](sophos.md#fields-seen-in-the-capture)) |
| Content filtering (`content_filtering`) | Web filter, Application filter, SSL/TLS, Web content policy | `Content Filtering` / `HTTP`, `SSL`, … | | Many lines with URLs, domains and SNI: personal data |
| Anti-virus, Anti-spam (`anti_virus`, `anti_spam`) | per protocol | | | Only if the firewall scans those protocols |
| Zero-day protection (`zeroday_protection`) | Zero-day protection events | | | Optional; only if that service is licensed |
| SD-WAN (`sdwan`) | Profile, Route, SLA | `SD-WAN` / `Profile`, `Route`, `SLA` | `sdwan_status` | Gateway available or unavailable, SLA met or not, route changes: possibly the earliest sign of a WAN switch; not yet checked with real lines. Not in the XML API (19.0 to 23.0): tick it in the web admin |
| Web server protection (`web_server_protection`) | WAF events | `WAF` | | Only if the firewall publishes web servers |
| Heartbeat (`heartbeat`) | Endpoint status | `Heartbeat` | | Only with Sophos Central endpoints |
| Wireless (`wireless`) | Access points and SSID | | | Only with Sophos access points |

Only the rule `denied_traffic` has been checked against real lines
(SFOS 22.0.3); the other rules follow Sophos' log documentation, see
[sophos.md](sophos.md#presets-summaries-repeats-and-events). Lines from
a gateway failover, a VPN reconnect, an HA switch or a failed login are
welcome in [issue #85](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85).

## The XML API names, SFOS 19.0 to 23.0

For a program that sets up the syslog server through the XML API
(`<SyslogServers>`, operations Add and Update), from the API
documentation of SFOS 19.0, 20.0, 21.0, 21.5, 22.0 and 23.0
([references.md](references.md#sophos-firewall-sfos); there is none
for 19.5). The entity is the same in all of them, except for ATP:

| `LogSettings` element | Sub-elements | Versions |
|---|---|---|
| `SecurityPolicy` | `PolicyRules`, `InvalidTraffic`, `LocalACLs`, `DoSAttack`, `DroppedICMPRedirectedPacket`, `DroppedSourceRoutedPacket`, `DroppedFragmentedTraffic`, `MACFiltering`, `IP-MACPairFiltering`, `IPSpoofPrevention`, `SSLVPNTunnel`, `ProtectedApplicationServer`, `Heartbeat`, `ICMPErrorMessage`, `BridgeACLs` | all |
| `IPS` | `Anomaly`, `Signatures` | all |
| `ATP` | `ATPEvents` | 19.0 to 21.5 |
| `ATP` | `ATRDestMatch`, `ATRSourceInboundMatch`, `ATRSourceOutboundMatch` | 22.0 and 23.0 |
| `Events` | `AdminEvents`, `AuthenticationEvents`, `SystemEvents` | all |
| `SystemHealth` | `Usage` | all |
| `ContentFiltering` | `WebFilter`, `ApplicationFilter`, `WebContentPolicy` | all (no SSL/TLS element) |
| `AntiVirus` | `HTTP`, `FTP`, `SMTP`, `POP3`, `IMAP`, `IM`, `HTTPS`, `SMTPS`, `POPS`, `IMAPS` | all |
| `AntiSpam` | `SMTP`, `POP3`, `IMAP`, `SMTPS`, `POPS`, `IMAPS` | all |
| `ZeroDayProtection` | `ZeroDayProtectionEvents` | all |
| `WebServerProtection` | `WAFEvents` | all |
| `Heartbeat` | `EndpointStatus` | all |
| `Wireless` | `AccessPoints_SSID` | all |

Every element takes `Enable` or `Disable`. Each section also has
`SendLogs`, the switch for the whole section (the documentation says to
leave it out when every sub-element is given), and its own
`Log_suppress`, so log suppression is set per section.

On the server itself the API allows `Facility` `DAEMON`, `KERNEL`,
`USER` and `LOCAL0` to `LOCAL7` only, and calls the severity
`Notification` where syslog says Notice. The documentation shows
`DeviceStandardFormat` as the only `Format` value and does not name the
value for the standard syslog format; read it from a server set up in
the web admin before writing one. A program that writes this entity
should check the firewall's version first: a 22.0 or later firewall does
not know `ATPEvents`, an older one not the three `ATR` elements. SD-WAN
and the content filtering SSL/TLS row have no element in any of these
versions.

## How many lines to expect

A home firewall on SFOS 22.0.3 sent 597 lines in 71 seconds, 8.4 a
second on average and 31 at most, in this mix:

| Log type / component | Share |
|---|---|
| Firewall / Firewall Rule | 54 % |
| Content Filtering / HTTP | 20 % |
| Firewall / Invalid Traffic | 10 % |
| Firewall / Appliance Access | 9 % |
| Content Filtering / SSL | 4 % |
| Everything else (ICMP, Events, System Health) | 3 % |

The library handles far more (see [performance.md](performance.md)), so
the volume matters for the firewall and the network, not for the
receiver. To see your own mix, run

```bash
asnf-verify-syslog --source <firewall address> --duration 600 --report
```

or the syslog check of the Diagnose integration
([diagnose-integration.md](diagnose-integration.md)); both list the log
types they received.

## An admin login every half minute

With *Events > Admin* ticked, a line like "Administrator 'admin' logged
in successfully to Web Admin Console" (`log_component="API"`) can arrive
every 30 to 40 seconds from one address. That is a program polling the
firewall's API with the admin account, for example a Home Assistant
integration. It is harmless, but it hides real admin logins among
hundreds of others. Give such a program its own API user with only the
rights it needs; then real admin logins stand out again. The event rule
`admin_login` leaves out logins through the API.
