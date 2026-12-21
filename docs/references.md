# References

The outside documents this library and its documentation rely on. Where
a page here says "Sophos's documentation" or names an RFC, it means
one of these.

## Sophos Firewall (SFOS)

| Document | Versions | Used for |
|---|---|---|
| Syslog guide (syslog reference guide from 21.5 on) | [19.0](https://docs.sophos.com/nsg/sophos-firewall/19.0/syslog/index.html), [20.0](https://docs.sophos.com/nsg/sophos-firewall/20.0/syslog/index.html), [21.0](https://docs.sophos.com/nsg/sophos-firewall/21.0/syslog/index.html), [21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/syslog/index.html), [22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/syslog/index.html), [23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/syslog/index.html) | `log_id` layout, log types, components, subtypes and message IDs; the source of the SFOS presets except `denied_traffic`, which real lines confirmed ([sophos.md](sophos.md#presets-summaries-repeats-and-events)) |
| XML API reference | [19.0](https://docs.sophos.com/nsg/sophos-firewall/19.0/api/index.html), [20.0](https://docs.sophos.com/nsg/sophos-firewall/20.0/api/index.html), [21.0](https://docs.sophos.com/nsg/sophos-firewall/21.0/api/index.html), [21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/api/index.html), [22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/index.html), [23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/api/index.html) | The `SyslogServers` log switches by version ([sophos-log-settings.md](sophos-log-settings.md#the-xml-api-names-sfos-190-to-230)) |
| XML API `NetFlowConfiguration` | [19.0](https://docs.sophos.com/nsg/sophos-firewall/19.0/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html), [20.0](https://docs.sophos.com/nsg/sophos-firewall/20.0/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html), [21.0](https://docs.sophos.com/nsg/sophos-firewall/21.0/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html), [21.5](https://docs.sophos.com/nsg/sophos-firewall/21.5/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html), [22.0](https://docs.sophos.com/nsg/sophos-firewall/22.0/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html), [23.0](https://docs.sophos.com/nsg/sophos-firewall/23.0/api/SYSTEM/Administration/NetFlow/operations/ConfigureNetflow&ConfigureNetflow.html) | Same in every version: up to five collectors, each with name, address (IPv4, IPv6 or domain) and UDP port (default 2055). No setting for version, sampling or timeouts |
| Help: [Log settings](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/SystemServices/LogSettings/) and [NetFlow](https://docs.sophos.com/nsg/sophos-firewall/22.0/Help/en-us/webhelp/onlinehelp/AdministratorHelp/Administration/NetflowConfiguration/) | 22.0 | Setting up syslog servers and NetFlow collectors in the web admin |
| [REST API](https://docs.sophos.com/nsg/sophos-firewall/rest-api/) | 23.0 and later | Not used here; the API a Home Assistant integration may use to set up syslog and NetFlow |
| [Ansible collection](https://github.com/sophos/sophosfirewall-ansible) (`log_settings`) | | The plainer names of the log settings rows ([sophos-log-settings.md](sophos-log-settings.md)) |
| [Community answer on missing firewall lines](https://community.sophos.com/sophos-xg-firewall/f/discussions/146708/no-syslog-forwarding) | | Severity Debug and facility Kernel |

Sophos has no NetFlow reference like the syslog guide: what SFOS
exports (NetFlow v5 only, IPv4 only, only for rules with
"Log firewall traffic") comes from the export format itself and from real
captures ([sophos-log-settings.md](sophos-log-settings.md#firewall-rules-need-their-own-switch)).
There is no separate documentation for 19.5; use the 19.0 pages. Each
guide also has a PDF under `/nsg/sophos-firewall/<version>/pdf/`.

## pfSense and OPNsense

| Document | Used for |
|---|---|
| OPNsense, [`opnsense/filterlog`](https://github.com/opnsense/ports/tree/master/opnsense/filterlog/files) in its ports tree: `description.txt` and the source, read December 2026 | The filterlog line of OPNsense ([pf.md](pf.md)) |
| pfSense, [`sysutils/filterlog`](https://github.com/pfsense/FreeBSD-ports/tree/devel/sysutils/filterlog/files) in its ports tree: `description.txt` and the source, read December 2026 | The filterlog line of pfSense ([pf.md](pf.md)) |
| Netgate forum, [a line of a Match rule](https://forum.netgate.com/post/1213736), and pfSense, [issue 12872](https://redmine.pfsense.org/issues/12872) | `unkn(%u)` as action and as direction, in lines as pfSense wrote them |
| Netgate, [Raw Filter Log Format](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html) | The same as a grammar, by its own words not complete. It lists advbase before advskew for CARP; the source writes advskew first |

## UniFi

| Document | Used for |
|---|---|
| Ubiquiti, [UniFi System Logs & SIEM Integration](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs) | Which events UniFi Network sends in CEF, with two examples. It does not describe the firewall's lines |
| Real lines, anonymised, that other projects publish, read December 2026: [tapwatch](https://github.com/barnabys-drew/tapwatch) (`tests/test_syslog.py`, `docs/setup/router-syslog.md`; Network 10.6.106), [wazuh-unifi](https://github.com/Halino/wazuh-unifi) (`tests/sample_logs.txt`; 11.0.104 and 11.1.61), [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/unifi-cef`, `.tests/unifi-logs`; 9.4.19 and 10.0.140) | The shape of both kinds of lines ([unifi.md](unifi.md)). `scripts/import_unifi_lines.py` copies them to `tests/corpus/unifi/`, with the projects' licences |
| Linux, [`nf_log_syslog.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_log_syslog.c) | The rest of what a netfilter line can hold: fragments, ICMP errors, broken packets |

## Syslog

| RFC | Title | Used for |
|---|---|---|
| [RFC 5424](https://www.rfc-editor.org/rfc/rfc5424) | The Syslog Protocol | The standard format and its structured data |
| [RFC 3164](https://www.rfc-editor.org/rfc/rfc3164) | The BSD syslog Protocol | The older format many devices still send |
| [RFC 5426](https://www.rfc-editor.org/rfc/rfc5426) | Transmission of Syslog Messages over UDP | UDP: one message per datagram |
| [RFC 6587](https://www.rfc-editor.org/rfc/rfc6587) | Transmission of Syslog Messages over TCP | Octet counting and newline framing |
| [RFC 5425](https://www.rfc-editor.org/rfc/rfc5425) | TLS Transport Mapping for Syslog | TLS ([sophos-tls.md](sophos-tls.md)) |

## NetFlow and IPFIX

| Document | Used for |
|---|---|
| Cisco NetFlow version 5 export format (Cisco documentation; no RFC) | NetFlow v5, the only version SFOS exports |
| [RFC 3954](https://www.rfc-editor.org/rfc/rfc3954) Cisco Systems NetFlow Services Export Version 9 | NetFlow v9 |
| [RFC 7011](https://www.rfc-editor.org/rfc/rfc7011) IPFIX Protocol Specification | IPFIX |
| [IANA IPFIX Information Elements](https://www.iana.org/assignments/ipfix/ipfix.xhtml) | Names of the IPFIX and v9 fields |
