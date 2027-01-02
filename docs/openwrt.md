# OpenWrt: Wi-Fi clients, DHCP, SSH, web interface, interfaces, firewall

What an OpenWrt router or access point sends by syslog, and what
`parsers.OPENWRT` makes of it.

**Wi-Fi, web and SSH logins are checked on a device, the rest not yet.** On
an access point with OpenWrt 25.12 the lines of hostapd come out right, a
phone leaving and joining, and so do a login to the web interface and SSH
logins with a password, accepted and refused. SSH logins with a key, a
refused web login, DHCP, interfaces, firewall and
[the other programs](#other-programs) are read from the source of
the programs that write them
([references](references.md#openwrt)) and tested against real lines that
other projects publish, where there are any. If you run an OpenWrt router, a
[device report](https://github.com/johnnyh1975/aio-syslog-netflow/issues/85)
would settle those.

## Use

```python
import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

def on_batch(batch: asnf.Batch) -> None:
    for message in batch.messages:
        fields = message.fields  # empty for lines the parser does not read
        if fields.get("event") == "AP-STA-CONNECTED":
            print(message.source, fields["interface"], fields["client_mac"])

subscription = asnf.Subscription(
    "my_access_points", ["192.0.2.2", "192.0.2.3"], on_batch, parser=parsers.OPENWRT
)
```

On the device, in LuCI under System > System > Logging, or by SSH:

```sh
uci set system.@system[0].log_ip='192.0.2.10'     # where the library listens
uci set system.@system[0].log_port='5140'
uci set system.@system[0].log_proto='udp'
uci commit system
service log restart
```

The device sends its whole system log. Lines of other programs, and lines
of these programs that are not listed here, arrive as ordinary messages
with empty `fields`, and each counts in the subscription's `parse_errors`.
Here a rising count does not mean that something is wrong.

## Lines

`parser` is `"openwrt"`, and `app_name` is the program, unless
`log_prefix` is set: then it is the prefix, or empty if that has spaces.

A line is read only behind the name of its program, as OpenWrt sends it.
Other programs also log text that strangers choose, such as the names a
client looks up, and such text could look like a login or a packet. A relay
between device and library must keep these names. A script of yours that
logs such text with `logger "$text"` should name itself with a process
number (`logger -t name[$$]`): `log_prefix` may put any words before a
program's name, so without a number any of the names above in the text counts.

`log_prefix` itself must have at most 64 characters and must not hold a
colon or end in `]`; behind any other no line is read.

`event` says what happened. It is the program's own word where there is
one (in capitals), otherwise one of those below in lower case.

### Wi-Fi (hostapd)

```
<29>Dec 12 10:57:33 ap1 hostapd: phy1-ap0: AP-STA-CONNECTED 02:00:00:00:00:0a auth_alg=ft
<30>Dec 12 10:57:33 ap1 hostapd: phy1-ap0: STA 02:00:00:00:00:0a IEEE 802.11: associated (aid 1)
```

| Fields | Note |
|---|---|
| `interface` | The radio's interface; it stands for one Wi-Fi network on one band |
| `event` | `AP-STA-CONNECTED`, `AP-STA-DISCONNECTED`, `AP-ENABLED`, `DFS-RADAR-DETECTED`, ... |
| `client_mac` | Phones use another, random address for each network |
| `auth_alg`, `keyid`, `vlanid`, `freq`, `chan`, `width`, ... | What hostapd says of the client or the channel. `auth_alg=ft` is fast roaming from another access point |
| `module`, `message` | The second kind of line, which has no `event`: `IEEE 802.11`, `WPA`, `RADIUS` and its text, such as `deauthenticated due to inactivity (timer DEAUTH/REMOVE)`. In an event, `message` is the rest of its text; a device that asks for WPS can choose part of it, so a WPS event has no other fields |

**Is a client at home?** A client that moves connects to the new radio
before the old one reports it gone, sometimes minutes later. So it is
connected as long as one interface of one access point has it. When an
access point restarts, no `AP-STA-DISCONNECTED` comes for its clients;
`AP-ENABLED` shows that a radio has started again. Over UDP a line can
also get lost.

### DHCP (dnsmasq)

```
<30>Dec 12 10:57:33 router dnsmasq-dhcp[1]: DHCPACK(br-lan) 192.0.2.10 02:00:00:00:00:0a phone
```

`event` (`DHCPDISCOVER`, `DHCPOFFER`, `DHCPREQUEST`, `DHCPACK`, `DHCPNAK`,
`DHCPRELEASE`, ...), `interface`, `client_ip`, `client_mac` (DHCPv6:
`client_duid`), `client_name` (only `DHCPACK`; the client chooses it),
`message` (a reason; for DHCPv6 also the name) and `transaction_id`
(with `log-dhcp`). OpenWrt's `odhcpd` is not read.

### SSH (dropbear)

```
<28>Dec 12 10:57:33 router dropbear[2811]: Bad password attempt for 'root' from 192.0.2.10:50122
```

| `event` | |
|---|---|
| `connection` | Somebody connected |
| `login`, `login_failed` | with `method`: `password`, `pubkey` or `none` (blank password). Missing if the line does not say. A connection that ended after refused logins is a `login_failed` too, with `failed_attempts` and `message`: where passwords are switched off, it is the only line about them. So is one that ended with `Max auth tries reached` |
| `logout` | with the reason in `message` |
| `login_aborted` | The connection ended without a login and without a refused one: `message` |

Beside them `user`, `src_ip`, `src_port`, and for keys `key_type` and
`key_fingerprint`. dropbear does not log the name of a user the device
does not have. Refusals that name no address are not read, such as `root
login rejected`, `User 'root' has blank password, rejected` and `User
account 'root' does not accept password`. Nor is a line that ends in `extra
auth required`: that login is not complete yet.

### Web interface (LuCI)

```
<84>Dec 12 10:57:33 ap1 dispatcher.uc: luci: failed login on / for root from 192.0.2.10
```

`event` is `web_login` or `web_login_failed`, with `user`, `src_ip` and
`path` (the page asked for). `user` and `path` are encoded as in a URL
(`%20` for a space), because whoever tries chooses them.

Only from OpenWrt 25.12 on. Older versions write these lines through the web
server (`uhttpd`), at first with the user's name as typed, line breaks
included: such a name could forge a login, so those lines are not read.

### Interfaces (netifd)

`interface` with the `event` `interface_up`, `interface_down` or
`interface_lost` ("has lost the connection") for networks such as `wan`,
and `link_up` or `link_down` for devices such as `eth0` or `br-lan`.

### Firewall

```
<4>Dec 12 10:57:33 router kernel: [ 1234.567890] reject wan in: IN=eth0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:0d:08:00 SRC=198.51.100.7 DST=203.0.113.5 LEN=40 TOS=0x00 PREC=0x00 TTL=245 ID=54321 PROTO=TCP SPT=43210 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0
```

OpenWrt logs a packet only where logging is switched on, for a zone or a
rule. These lines have no `event`.

| Fields | Note |
|---|---|
| `rule_description` | What stands before the packet: `reject wan in`, or a rule's name |
| `action`, `zone`, `direction` | For a zone's policy: `allow`, `block` (drop) or `reject`; `in`, `out` or `forward`. **Missing for rules**: their line has only the name. A rule whose name reads like a policy's (`drop wan in`) is taken for one |
| `in_interface`, `src_ip`, `dst_port`, `tcp_flags`, ... | The packet, with the same names as in [unifi.md](unifi.md#firewall-lines) |

The kernel writes IPv6 addresses in full (`2001:0db8:0000:...`), dropbear
and dnsmasq short: use Python's `ipaddress` to compare them.

A packet without its addresses, protocol or ports was cut short: the
message has `fields_partial` and counts in `parse_partial`. Only an IPv6
packet with ESP (a VPN) has no `protocol` and is whole.

### Other programs

| Program | `event` | Fields |
|---|---|---|
| `mwan3track` (mwan3, several internet connections) | `wan_online`, `wan_offline` | `interface`, `device_name`. It asks hosts in the internet, so it notices an outage while the interface stays up |
| `banIP` | `address_blocked` | `src_ip`, an address it blocked for what the log says it tried |
| `openvpn` | `vpn_connected`, `vpn_disconnected`, `vpn_login_failed` | `vpn`, `user`, `src_ip`, `src_port`, `tunnel_ip`, `reason` |
| `charon`, `ipsec` (strongSwan) | the same and `vpn_closed`, which also comes when a connection is renewed | `vpn`, `tunnel`, `src_ip`, `remote_id`, `reason` |
| `kernel` | `out_of_memory` | `process`, the program the kernel killed because the memory was full |

WireGuard logs neither clients nor logins. A restart has no line of its own
that is sure to arrive: the log starts before the network does.

## Presets

`parsers.OPENWRT` carries settings like the Sophos parser
([sophos.md](sophos.md#presets-summaries-repeats-and-events)). `rules_checked`
holds `wifi_client`, `web_login`, `ssh_login` and `ssh_login_failed`, the
rules that lines of a real device have confirmed.

- `summary_fields` for `SyslogAggregator`: `event`, `module`, `interface`,
  `action`, `zone`, `in_interface`, `protocol`
- `repeat_ignore` for `RepeatFilter`: the values that change when the
  same packet or DHCP request comes again
- `rules` for `EventDetector`:

| Rule | Event |
|---|---|
| `denied_traffic` | 20 dropped or rejected packets from one address within a minute, then quiet for ten minutes. Not what the device sends itself. `drop wan invalid ct state` also stands for late packets of closed connections, so an event need not be an attack. A zone with a `log_limit` below 20 a minute never gets there |
| `ssh_login` | A login, per device and address, key `<sender>/<host name>/<address>`, then quiet for five minutes |
| `ssh_login_failed` | A refused login, per address alone, so somebody who tries several devices is one event, then quiet for five minutes |
| `web_login` | A login to the web interface, per device and address, key as for `ssh_login`, then quiet for five minutes |
| `web_login_failed` | A refused one, per address alone, then quiet for five minutes |
| `wifi_client` | `connected` or `disconnected` per client and radio, key `<MAC address>@<sender>/<host name>/<interface>`: every change, at most 120 a minute |
| `interface_status` | `up` or `down` per network, key `<sender>/<host name>/<interface>` (`192.0.2.2/ap1/wan`): every change, at most 60 a minute |
| `wan_status` | `up` or `down` per internet connection of mwan3, key as for `interface_status`: every change, at most 20 a minute |
| `address_blocked` | An address banIP blocked, per address, then quiet for five minutes |
| `radar_detected` | A radar on the channel of a radio (`DFS-RADAR-DETECTED`), which makes it change the channel, key as for `interface_status`, then quiet for a minute |
| `vpn_tunnel` | `up` or `down` per tunnel or client, key `<sender>/<host name>/<VPN>/<tunnel or user>`, the VPN being `ipsec` or OpenVPN's program name (`openvpn(office)`): every change, at most 20 a minute. See [below](#vpn-states) for what stays `up` |
| `vpn_login_failed` | A refused VPN login, keyed the same way, by the address if nobody is named, then quiet for five minutes. IPsec names neither before it knows the connection: such logins share a key |
| `out_of_memory` | Per device, then quiet for five minutes |

The host name keeps devices behind one relay apart; without one in the
header the key is `<sender>/<interface>`. Changes beyond these limits are held back, not lost:
[`EventDetector.due()`](usage.md) brings them.

### VPN states

- **Clients with one name share a state.** Somebody with two devices, or
  everybody behind one IPsec connection for mobile clients: the first to leave
  gives `down` for all, as the line of a lost connection names nobody else.
- **An IPsec tunnel closed in an orderly way stays `up`.** strongSwan writes the
  same words when it renews one, every few hours (`vpn_closed`, without an
  event). `down` means that the other side no longer answers.
- **strongSwan has to name its tunnels for that.** The line of a lost tunnel says
  which one only with `ike_name = yes` in strongSwan's `syslog` settings (OpenWrt's `/etc/init.d/swanctl` does not set it);
  without it that line is not read, and there is no `down`.

## How busy the access points are

The Diagnose integration can also measure airtime, processor load and signal
on several access points and compare them:
[Performance of OpenWrt access points](access-points.md).
