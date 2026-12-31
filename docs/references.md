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
| Test lines of [Elastic's Sophos integration](https://github.com/elastic/integrations/tree/main/packages/sophos), read only | How a changed setting looks (`Event`, `Admin`, `Successful`); not copied |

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
| [opnsense2otel](https://github.com/rknightion/opnsense2otel) (`internal/logship/syslog/filterlog_test.go`), read December 2026 | Tests: three lines its author names real, the first from OPNsense 26.7. `scripts/import_real_lines.py` copies them to `tests/corpus/pf/`, with the project's licence. The ICMPv6 line has a `datalength` 40 above what the source writes, kept as published |
| OPNsense, [`core`](https://github.com/opnsense/core/tree/6279452) (`src/opnsense/scripts/routes/gateway_watcher.php`, `src/www/authgui.inc`, `src/opnsense/mvc/app/library/OPNsense/Core/Config.php`, `.../OPNsense/Auth/AuthenticationFactory.php`), read December 2026 | The lines of `dpinger` and `audit` on OPNsense |
| pfSense, [`pfsense`](https://github.com/pfsense/pfsense/tree/9363ac5) (`src/etc/inc/authgui.inc`, `util.inc`, `config.lib.inc`), read December 2026 | Logins and changed settings on pfSense (`php-fpm`) |
| [dpinger](https://github.com/dennypage/dpinger/blob/6585990/dpinger.c), read December 2026 | `Alarm` and `Clear` of a gateway on pfSense |
| [OpenSSH](https://github.com/openssh/openssh-portable/blob/fd66e88/auth.c) (`auth_log()`, `format_method_key()`) and `monitor.c`, the wording before 7.3 from the tag `V_7_2_P2`, read December 2026 | SSH logins |
| [OpenVPN](https://github.com/OpenVPN/openvpn/tree/f363d0c/src/openvpn) (`multi.c`, `ssl.c`, `ssl_verify.c`, `sig.c`, `push.c`, `forward.c`), OPNsense's `src/opnsense/scripts/openvpn/user_pass_verify.php`, pfSense's `src/etc/inc/openvpn.auth-user.php` and `src/usr/local/sbin/openvpn.connect_async.sh`, read December 2026 | Clients that connect, leave or are refused |
| [strongSwan](https://github.com/strongswan/strongswan/tree/master/src/libcharon) (`bus/listeners/sys_logger.c`, `src/charon-systemd/charon-systemd.c`, `sa/ikev2/tasks/ike_delete.c`, `sa/ikev2/task_manager_v2.c`, `sa/ikev2/authenticators/eap_authenticator.c`, `sa/ikev1/tasks/xauth.c`), read December 2026 | IPsec connections (`charon`) |
| [Suricata](https://github.com/OISF/suricata/blob/master/src/alert-syslog.c) and [`output-json-alert.c`](https://github.com/OISF/suricata/blob/master/src/output-json-alert.c), read December 2026 | Alerts, as a line and as JSON |
| [FreeBSD](https://github.com/freebsd/freebsd-src) (`sys/netinet/ip_carp.c`, `sys/net/if.c`, `sbin/shutdown/shutdown.c`, `sbin/reboot/reboot.c`), read December 2026 | High availability, links, restarts |
| Test lines of [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests`) and [Elastic's pfSense integration](https://github.com/elastic/integrations/tree/main/packages/pfsense), read only | Compared with what the parser reads; not copied |
| [opnsense2otel](https://github.com/rknightion/opnsense2otel/tree/8857df4/internal/logship/syslog), read only | How the lines of these programs look on its author's OPNsense |

## UniFi

| Document | Used for |
|---|---|
| Ubiquiti, [UniFi System Logs & SIEM Integration](https://help.ui.com/hc/en-us/articles/33349041044119-UniFi-System-Logs) | Which events UniFi Network sends in CEF, with two examples. It does not describe the firewall's lines |
| Real lines, anonymised, that other projects publish, read December 2026: [tapwatch](https://github.com/barnabys-drew/tapwatch) (`tests/test_syslog.py`, `docs/setup/router-syslog.md`; Network 10.6.106), [wazuh-unifi](https://github.com/Halino/wazuh-unifi) (`tests/sample_logs.txt`; 11.0.104 and 11.1.61), [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/unifi-cef`, `.tests/unifi-logs`; 9.4.19 and 10.0.140), [unifi-insights-hub](https://github.com/Tjindarr/unifi-insights-hub) (`server/syslog/unifi-firewall.test.ts`; 10.6.106) | The shape of both kinds of lines ([unifi.md](unifi.md)), and that event 544 comes with each visit of the console (tapwatch). `scripts/import_real_lines.py` copies them to `tests/corpus/unifi/`, with the projects' licences |
| [unifi-insights-plus](https://github.com/jmasarweh/unifi-insights-plus) (`receiver/firewall_policy_matcher.py`), read only | Labels with a letter on both sides of the number, and `B` for block |
| [unifi-wazuh](https://github.com/xcod3/unifi-wazuh) (its README) | Event 200, detection without blocking |
| Mind the Log, [CEF, but not quite](https://mindthelog.blogspot.com/2025/08/cef-but-not-quite-unifi-os-events-break.html) | The header of UniFi OS events, one part short |
| Graylog community, [a USG's lines](https://community.graylog.org/t/34475) | A `MAC=` with the start of the IP header behind it |
| Linux, [`nf_log_syslog.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_log_syslog.c) | The rest of what a netfilter line can hold: fragments, ICMP errors, broken packets, and that an IPv6 packet with ESP has no `PROTO=` |
| [wazuh-unifi-decoder](https://github.com/evangress/wazuh-unifi-decoder/blob/b38a9de/samples/events.log), read December 2026 | Events 112, 113, 202, 404, 412, 512 to 516 and 520 to 523 with their pairs, in lines its author calls live and anonymised (Network 10.6 and 11.0). Compared with the event rules; not copied |

## OpenWrt

All read December 2026, on the main branch.

| Document | Used for |
|---|---|
| OpenWrt, [`ubox`](https://github.com/openwrt/ubox/blob/master/log/logread.c) (`log/logread.c`) and [its init script](https://github.com/openwrt/openwrt/blob/main/package/system/ubox/files/log.init) | How the system log is sent: the header, `kernel:`, `log_prefix`, UDP and TCP |
| OpenWrt, [patches for hostapd](https://github.com/openwrt/openwrt/tree/main/package/network/services/hostapd/patches) (`600-ubus_support.patch`) | `AP-STA-CONNECTED` with its pairs, `AP-STA-DISCONNECTED` ([openwrt.md](openwrt.md)) |
| A [log in OpenWrt's forum](https://forum.openwrt.org/t/systematic-connection-drops-reception-problems-with-cudy-m1800/244288) | The other lines of hostapd as they arrive (2025) |
| [dnsmasq](https://github.com/imp/dnsmasq/blob/master/src/rfc2131.c) (`log_packet` in `src/rfc2131.c`, `log6_packet` in `src/rfc3315.c`) | The DHCP lines |
| [Dropbear](https://github.com/mkj/dropbear/tree/master/src) (`src/svr-auth*.c`, `src/svr-session.c`, `src/svr-main.c`) | The SSH lines |
| OpenWrt, [LuCI](https://github.com/openwrt/luci/blob/openwrt-25.12/modules/luci-base/ucode/dispatcher.uc) (`session_setup` in `modules/luci-base/ucode/dispatcher.uc`, branches 21.02 to 25.12) | The lines about logins to the web interface, and why older versions' are not read |
| OpenWrt, [`netifd`](https://github.com/openwrt/netifd) (`interface.c`, `device.c`) | The lines about interfaces |
| OpenWrt, [`firewall4`](https://github.com/openwrt/firewall4) (`templates/zone-verdict.uc`, `zone-drop-invalid.uc`, `fw4.uc`) and the older [`firewall3`](https://github.com/openwrt/firewall3) (`zones.c`) | What stands before a logged packet; the packet itself is Linux's (`nf_log_syslog.c` above) |
| Lines of an access point with OpenWrt 25.12, received 22 December 2026, addresses and names replaced (`tests/corpus/openwrt-device/`) | Tests: a phone leaves the Wi-Fi and joins again; logins to the web interface and by SSH ([openwrt.md](openwrt.md)) |
| Lines from real routers: [ha-syslog-devtracker](https://github.com/Bun/ha-syslog-devtracker) (`syslog.py`), [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/dropbear-logs`) | Tests. `scripts/import_real_lines.py` copies them to `tests/corpus/openwrt/`, with the projects' licences |
| OpenWrt's packages, [`mwan3`](https://github.com/openwrt/packages/tree/master/net/mwan3/files) (`usr/sbin/mwan3track`, `lib/mwan3/common.sh`) and [`banip`](https://github.com/openwrt/packages/blob/master/net/banip/files/banip-functions.sh) (`f_log`, `f_monitor`) | An internet connection that is lost, an address that is blocked |
| Linux, [`oom_kill.c`](https://github.com/torvalds/linux/blob/master/mm/oom_kill.c) | A program killed because the memory was full. For OpenVPN and strongSwan see [above](#pfsense-and-opnsense) |
| Home Assistant's OpenWrt integration, [ha-openwrt](https://github.com/FaserF/ha-openwrt/tree/v2.6.1/custom_components/openwrt) (`const.py`, `push_receiver.py`; 2.6.1), read December 2026 | The ports it can receive on itself ([diagnose-integration.md](diagnose-integration.md#the-port-is-in-use)) |

## MikroTik

All read December 2026.

| Document | Used for |
|---|---|
| MikroTik, [Log](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/) | The formats (`default`, `syslog`, `cef`) with one login failure in each, `add-topics-string`, `prefix` ([mikrotik.md](mikrotik.md)) |
| MikroTik, [User](https://manual.mikrotik.com/docs/authentication-authorization-accounting/user) | That a user's name may hold `@` |
| MikroTik, [Syslog with Elasticsearch](https://manual.mikrotik.com/docs/diagnostics-monitoring-and-troubleshooting/log/syslog-with-elasticsearch) | The messages about logins, DHCP, unknown DHCP servers and links, from the patterns of its pipeline |
| MikroTik, [Wireless Debug Logs](https://help.mikrotik.com/docs/x/K4BLBw) | Wi-Fi clients of the older `wireless` package |
| Kaspars Dambis, [Remote Logging for MikroTik RouterOS](https://kaspars.net/blog/remote-logging-mikrotik-routeros/md) | A changed setting in every format: ISO 8601 time, escaped `=` in CEF |
| MikroTik, Manual: System/Log, for RouterOS 3 ([copy](https://studylib.net/doc/12927709/manual-system-log-summary)) | `moved by`, a rule put in another place |
| MikroTik forum: [NAT in a firewall line](https://forum.mikrotik.com/t/logging-only-src-on-nat-traslations/112910), [with both sides changed](https://forum.mikrotik.com/t/possible-to-map-networks-per-wifi-client-if-so-how/273402) and [with TCP flags](https://forum.mikrotik.com/t/connection-nat-state-srcnat/143538), [ICMP and `prio`](https://forum.mikrotik.com/t/no-snat-rules-applied-for-packets-from-vlan-interface/102676), [a line without interfaces](https://forum.mikrotik.com/t/firewall-is-dropping-traffic-on-ccr1009-8g-1s-1s-tile/173891), [DHCP](https://forum.mikrotik.com/t/assigned-deassigned-log/75222), [Wi-Fi clients](https://forum.mikrotik.com/t/wifi-clients-randomly-get-disconnected/183034), [a connection mark](https://forum.mikrotik.com/t/tool-using-splunk-to-analyse-mikrotik-logs-4-0-graphing-everything/153043?page=8), [a bridge filter](https://forum.mikrotik.com/t/bridge-filter-rules-not-working/173417), [the network's name](https://forum.mikrotik.com/t/hap-ax-frequent-wifi-disconnections/273204), [a refused](https://forum.mikrotik.com/t/login-failure-via-local/77612) and [a successful login on the console](https://forum.mikrotik.com/t/bug-default-configuration-fails-on-7-1beta6/150934), [a change by a user alone](https://forum.mikrotik.com/t/strange-entries-in-logs/87465), [roaming](https://forum.mikrotik.com/t/finally-success-802-11r-k-v-fast-roaming-works-reliably-with-wifiwave2/169733) | Lines as routers wrote them |
| Real lines, anonymised: [wazuh-mikrotik-decoder](https://github.com/H2FSpawn/wazuh-mikrotik-decoder) (`test-logs/test-logs.txt`; those its author marks as unconfirmed are left out), [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/mikrotik-logs`) | Tests. `scripts/import_real_lines.py` copies them to `tests/corpus/mikrotik/`, with the projects' licences |
| The patterns of the same Elasticsearch page | VPN and PPPoE clients (topic `ppp`) and restarts |
| Patterns of [Wazuh-MikroTik-Integration](https://github.com/xArshh/Wazuh-MikroTik-Integration), [WazuhMikrotik](https://github.com/angolo40/WazuhMikrotik), [panel-zabbix-wazuh](https://github.com/ivanorzu/panel-zabbix-wazuh) and [Splunk_TA-mikrotik](https://github.com/TheKourosh/Splunk_TA-mikrotik), read only | Compared with what the parser reads: a scheduled script, and OpenVPN's refused login with the address in brackets, came from there |

## Linux firewalls

[linux-firewall.md](linux-firewall.md) covers EdgeRouter, VyOS, DD-WRT and
Linux hosts. All read December 2026.

| Document | Used for |
|---|---|
| Linux, [`nf_log_syslog.c`](https://github.com/torvalds/linux/blob/master/net/netfilter/nf_log_syslog.c) | The packet behind the prefix |
| VyOS, [`vyatta-cfg-firewall`](https://github.com/vyos/vyatta-cfg-firewall) (`lib/Vyatta/IpTables/Rule.pm`, `scripts/firewall/vyatta-firewall.pl`) | The labels of VyOS up to 1.3. EdgeOS comes from the same code (Vyatta); its own source was not read |
| VyOS, [`vyos-1x`](https://github.com/vyos/vyos-1x) (`python/vyos/firewall.py`, `template.py`, `nat.py`, `interface-definitions/include/firewall/action.xml.i`; `nftables-nat.tmpl` of 1.3) | The labels from 1.4 on, those of NAT rules, and the actions |
| VyOS, [Syslog](https://docs.vyos.io/en/1.5/configuration/system/syslog.html) and [IPv4 firewall](https://docs.vyos.io/en/1.5/configuration/firewall/ipv4.html) | How to log and to send |
| Ubiquiti, [EdgeRouter: Remote Syslog Server](https://help.uisp.com/hc/en-us/articles/22591220015511-EdgeRouter-Remote-Syslog-Server-for-System-Logs) | How to send, and the fixed port |
| DD-WRT, [`firewall.c`](https://github.com/mirror/dd-wrt/blob/master/src/router/services/networking/generic/firewall.c), `src/router/services/services/syslog.c` and `src/router/busybox/sysklogd/syslogd.c` | The prefixes, the options logged with them, and a header without a host name |
| ufw, [`backend_iptables.py`](https://github.com/jbq/ufw/blob/master/src/backend_iptables.py) (a copy) | The prefixes and the limit of three a minute |
| [firewalld](https://github.com/firewalld/firewalld) (`src/firewall/core/nftables.py`, `ipXtables.py`) | The prefixes |
| [Shorewall](https://gitlab.com/shorewall/code) (`Shorewall/Perl/Shorewall/Chains.pm`) | The prefixes (`LOGFORMAT`) |
| Real lines, anonymised: [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/iptables-logs`) | Tests: `scripts/import_real_lines.py` copies them to `tests/corpus/linux/`, with the project's licence |
| Linux, [`phy.c`](https://github.com/torvalds/linux/blob/master/drivers/net/phy/phy.c), `phylink.c`, `igb_main.c` and [`oom_kill.c`](https://github.com/torvalds/linux/blob/master/mm/oom_kill.c) | Links of network cards, programs killed because the memory was full |
| [keepalived](https://github.com/acassen/keepalived/blob/master/keepalived/vrrp/vrrp.c) (`vrrp.c`, `vrrp_scheduler.c`), versions 2.3.1, 1.3.9 and 1.2.24 | VRRP states |
| VyOS, [`vyatta-cfg`](https://github.com/vyos/vyatta-cfg/blob/current/scripts/vyatta-log-commit.pl) (`scripts/vyatta-log-commit.pl`) | A committed change. For OpenSSH, OpenVPN and strongSwan see [above](#pfsense-and-opnsense) |
| Test lines of [Wazuh](https://github.com/wazuh/wazuh/tree/v4.14.0/ruleset/testing/tests) (`sshd.ini`, `iptables.ini`, `dropbear.ini`) and [CrowdSec's hub](https://github.com/crowdsecurity/hub) (`.tests/sshd-logs`, `charon-ipsec-logs`), read only | Compared with what the parsers read; not copied |

## Proxmox VE

[proxmox.md](proxmox.md). All read December 2026, Proxmox's in its own mirrors.

| Document | Used for |
|---|---|
| [`pve-access-control`](https://github.com/proxmox/pve-access-control) (`API2/AccessControl.pm`, `API2/OpenId.pm`) | Logins to the web interface, changed passwords |
| [`pve-cluster`](https://github.com/proxmox/pve-cluster) (`Cluster.pm`, `log_msg`) | Who did it, in front of the text |
| [`pve-common`](https://github.com/proxmox/pve-common) (`RESTEnvironment.pm`, `UPID.pm`) | The start and end of a task, and what its ID holds |
| [`qemu-server`](https://github.com/proxmox/qemu-server) (`API2/Qemu.pm`), [`pve-container`](https://github.com/proxmox/pve-container) (`API2/LXC.pm`), [`pve-manager`](https://github.com/proxmox/pve-manager) (`API2/Nodes.pm`) | Changed settings, and the names of tasks |
| [`pve-manager`](https://github.com/proxmox/pve-manager) (`VZDump.pm`), [`pve-guest-common`](https://github.com/proxmox/pve-guest-common) (`VZDump/Plugin.pm`) | Backups |
| [`pve-firewall`](https://github.com/proxmox/pve-firewall) (`pvefw-logger.c`, `Firewall.pm`) | The firewall's log |
| [`pve-http-server`](https://github.com/proxmox/pve-http-server) (`APIServer/AnyEvent.pm`, `APIServer/Formatter/Standard.pm`), `pve-manager` (`www/manager6/window/LoginWindow.js`, `Workspace.js`) | The web server's log, and what tells the login form from a renewed session |
| [smartmontools](https://github.com/smartmontools/smartmontools) (`smartd.cpp`) | What `smartd` says about disks that fail |
| [OpenZFS](https://github.com/openzfs/zfs/blob/master/cmd/zed/zed.d/all-syslog.sh) (`cmd/zed/zed.d/all-syslog.sh`) | The events of ZFS pools |
| Lines of two hosts with Proxmox VE 9.3.1, December 2026, names and addresses replaced (`tests/corpus/proxmox/`) | Tests: tasks, sessions, SSH logins, network cards, a disk with unreadable sectors |
| Proxmox forum, [Proxmox Audit logins?](https://forum.proxmox.com/threads/proxmox-audit-logins.79462/) | The web server's line of a login |
| rsyslog, [`omfwd`](https://www.rsyslog.com/doc/configuration/modules/omfwd.html) | How to send |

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
| softflowd 1.1.0, [`ipfix.c`](https://github.com/irino/softflowd/blob/softflowd-v1.1.0/ipfix.c) | How it numbers exports: v9 counts them; for IPFIX the header carries `records_sent` after this export's flows were added, options records left out |
| Exports of softflowd 1.1.0 on an access point with OpenWrt 25.12, captured 22 December 2026, addresses replaced (`tests/corpus/netflow/softflowd/`, written by `scripts/import_softflowd_netflow.py`) | Tests: v9 and IPFIX, IPv4 and IPv6, ICMP |
| [IANA IPFIX Information Elements](https://www.iana.org/assignments/ipfix/ipfix.xhtml) | Names of the IPFIX and v9 fields |
