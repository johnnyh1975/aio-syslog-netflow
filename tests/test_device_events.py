"""Events beyond packets: OpenWrt, Linux, MikroTik, UniFi and Sophos.

The lines follow the source of the programs or, for RouterOS and UniFi, what
others published (docs/references.md), with invented values.
"""

from __future__ import annotations

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

HOST = "<30>Dec 24 10:00:00 gw "
CEF = "<14>Dec 24 10:00:00 gw CEF:0|Ubiquiti|UniFi Network|10.0.1|{}|x|5|{}"


def read(parser: parsers.Parser, text: str) -> asnf.SyslogMessage:
    return testing.message(text, parser=parser, received_at=1_798_725_600.0)


def fired(parser: parsers.Parser, *lines: str) -> list[tuple[str, str | None, str | None]]:
    detector = asnf.EventDetector(parser.rules)
    events = detector.feed([read(parser, line) for line in lines])
    return [(event.rule, event.key, event.state) for event in events]


MULTI = "MULTI: primary virtual IP for ann/198.51.100.7:4711: 192.0.2.130"
BOTH = [
    (
        f"ann/198.51.100.7:4711 {MULTI}",
        {
            "event": "vpn_connected",
            "vpn": "openvpn",
            "user": "ann",
            "src_ip": "198.51.100.7",
            "src_port": "4711",
            "tunnel_ip": "192.0.2.130",
        },
    ),
]
KILLED = (
    "Out of memory: Killed process 812 (python3) total-vm:91828kB, anon-rss:51200kB, "
    "file-rss:0kB, shmem-rss:0kB, UID:0 pgtables:120kB oom_score_adj:0"
)
CHARON = (
    "09[IKE] <site-b|7> IKE_SA site-b[7] established between "
    "192.0.2.1[gw.example]...198.51.100.7[b.example]"
)
CHARON_FIELDS = {
    "event": "vpn_connected",
    "vpn": "ipsec",
    "tunnel": "site-b",
    "src_ip": "198.51.100.7",
    "remote_id": "b.example",
}
MEMORY = {"event": "out_of_memory", "process": "python3"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "mwan3track[812]: Interface wan (eth1) is offline",
            {"event": "wan_offline", "interface": "wan", "device_name": "eth1"},
        ),
        (
            "mwan3track[812]: Interface wan6 () is online",
            {"event": "wan_online", "interface": "wan6"},
        ),
        (
            "banIP-1.5.6-r3[812]: add IP '198.51.100.7' (cnt: 3, expiry: 0) to blocklistv4 Set",
            {"event": "address_blocked", "src_ip": "198.51.100.7"},
        ),
        (
            "banIP-1.8.0-r1[812]: add IP '2001:db8::7' (cnt: 3, expiry: 1h) to blocklist.v6 set",
            {"event": "address_blocked", "src_ip": "2001:db8::7"},
        ),
        (
            "dropbear[812]: Pubkey auth succeeded for 'root' with key md5 02:0a from "
            "192.0.2.10:50122",
            {
                "event": "login",
                "method": "pubkey",
                "user": "root",
                "key_fingerprint": "md5 02:0a",
                "src_ip": "192.0.2.10",
                "src_port": "50122",
            },
        ),
        *((f"openvpn(office)[812]: {text}", fields) for text, fields in BOTH),
        *((f"openvpn[812]: {text}", fields) for text, fields in BOTH),
        (f"charon: {CHARON}", CHARON_FIELDS),
        (f"ipsec: {CHARON}", CHARON_FIELDS),
        # strongSwan's own setting, which OpenWrt keeps: no name in front.
        (f"ipsec: {CHARON.replace('<site-b|7> ', '')}", CHARON_FIELDS),
        (f"kernel: [ 1234.567890] {KILLED}", MEMORY),
    ],
)
def test_openwrt(text: str, expected: dict[str, str]) -> None:
    message = read(parsers.OPENWRT, HOST + text)
    assert (message.fields, message.parser) == (expected, "openwrt")


@pytest.mark.parametrize(
    "text",
    [
        "mwan3track[812]: Interface wan (eth1) is connecting",
        "mwan3track[812]: Skip disconnected event for wan (eth1)",
        "banIP-1.8.0-r1[812]: failed to add IP '192.0.2.7' to blocklistv4 Set with rc '1'",
        "banIP-1.8.0-r1[812]: start banIP log service (/sbin/logread)",
        # Another program that repeats a stranger's words.
        f"dnsmasq[1]: query[A] mwan3track: Interface wan (eth1) is offline{'x' * 3}",
        f"openvpn(a b)[812]: {BOTH[0][0]}",
        "openvpn(office)[812]: Initialization Sequence Completed",
        "kernel: [ 1.0] eth0: Link is Down",  # netifd says so
    ],
)
def test_openwrt_leaves_the_rest(text: str) -> None:
    assert read(parsers.OPENWRT, HOST + text).parser is None


def test_the_rules_of_openwrt() -> None:
    assert fired(
        parsers.OPENWRT,
        f"{HOST}mwan3track[812]: Interface wan (eth1) is offline",
        f"{HOST}mwan3track[812]: Interface wan (eth1) is online",
        f"{HOST}banIP-1.8.0-r1[8]: add IP '198.51.100.7' (cnt: 3, expiry: 0) to blocklistv4 Set",
        f"{HOST}hostapd: phy1-ap0: DFS-RADAR-DETECTED freq=5500 ht_enabled=1 chan_offset=0",
        f"{HOST}openvpn(office)[812]: {BOTH[0][0]}",
        f"{HOST}openvpn(office)[812]: ann/198.51.100.7:4711 SENT CONTROL [ann]: "
        "'AUTH_FAILED' (status=1)",
        f"{HOST}kernel: [ 1234.567890] {KILLED}",
    ) == [
        ("wan_status", "192.0.2.1/gw/wan", "down"),
        ("wan_status", "192.0.2.1/gw/wan", "up"),
        ("address_blocked", "198.51.100.7", None),
        ("radar_detected", "192.0.2.1/gw/phy1-ap0", None),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn(office)/ann", "up"),
        ("vpn_login_failed", "192.0.2.1/gw/openvpn(office)/ann", None),
        ("out_of_memory", "192.0.2.1/gw", None),
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "sshd[812]: Accepted password for ann from 192.0.2.10 port 50122 ssh2",
            {
                "event": "login",
                "method": "password",
                "user": "ann",
                "src_ip": "192.0.2.10",
                "src_port": "50122",
            },
        ),
        (
            # Whoever tries chooses the name.
            "sshd-session[812]: Failed password for invalid user a from 192.0.2.99 port 1 ssh2 "
            "from 198.51.100.7 port 50122 ssh2",
            {
                "event": "login_failed",
                "method": "password",
                "user": "a from 192.0.2.99 port 1 ssh2",
                "src_ip": "198.51.100.7",
                "src_port": "50122",
            },
        ),
        (
            "sshd[812]: error: maximum authentication attempts exceeded for invalid user ann "
            "from 198.51.100.7 port 50122 ssh2 [preauth]",
            {
                "event": "login_failed",
                "user": "ann",
                "src_ip": "198.51.100.7",
                "src_port": "50122",
                "reason": "maximum authentication attempts exceeded",
            },
        ),
        (
            "sshd[812]: User ann from 198.51.100.7 not allowed because listed in DenyUsers",
            {
                "event": "login_failed",
                "user": "ann",
                "src_ip": "198.51.100.7",
                "reason": "listed in DenyUsers",
            },
        ),
        (
            "sshd-session[812]: Connection closed by authenticating user root 198.51.100.7 "
            "port 50122 [preauth]",
            {
                "event": "login_aborted",
                "user": "root",
                "src_ip": "198.51.100.7",
                "src_port": "50122",
            },
        ),
        (
            # Whoever tries chooses this name too.
            "sshd[812]: Disconnected from invalid user a 192.0.2.99 port 1 [preauth] "
            "198.51.100.7 port 50122 [preauth]",
            {
                "event": "login_aborted",
                "user": "a 192.0.2.99 port 1 [preauth]",
                "src_ip": "198.51.100.7",
                "src_port": "50122",
            },
        ),
        (
            "openvpn[812]: 198.51.100.7:4711 VERIFY ERROR: depth=0, "
            "error=certificate has expired: CN=ann, serial=7",
            {
                "event": "vpn_login_failed",
                "vpn": "openvpn",
                "src_ip": "198.51.100.7",
                "src_port": "4711",
                "reason": "certificate has expired",
            },
        ),
        (
            "commit: Successful change to active configuration by user vyos on /dev/pts/0",
            {"event": "config_change", "user": "vyos"},
        ),
        *((f"openvpn-vtun0[812]: {text}", fields) for text, fields in BOTH),
        *((f"openvpn[812]: {text}", fields) for text, fields in BOTH),
        (f"charon[812]: {CHARON}", CHARON_FIELDS),
        (f"charon-systemd[812]: {CHARON.partition('> ')[2]}", CHARON_FIELDS),
        (
            "Keepalived_vrrp[812]: (LAN) Entering MASTER STATE",
            {"event": "ha_state", "vrrp_instance": "LAN", "ha_state": "MASTER"},
        ),
        (
            "Keepalived_vrrp[812]: VRRP_Instance(vyos-LAN) Entering FAULT STATE",
            {"event": "ha_state", "vrrp_instance": "vyos-LAN", "ha_state": "FAULT"},
        ),
        (
            "Keepalived_vrrp[812]: VRRP_Instance(LAN): Entering BACKUP STATE",
            {"event": "ha_state", "vrrp_instance": "LAN", "ha_state": "BACKUP"},
        ),
        (
            "Keepalived_vrrp[812]: VRRP_Instance(LAN) Now in FAULT state",
            {"event": "ha_state", "vrrp_instance": "LAN", "ha_state": "FAULT"},
        ),
        (
            "Keepalived_vrrp[812]: (LAN): entering FAULT state (src address not configured)",
            {"event": "ha_state", "vrrp_instance": "LAN", "ha_state": "FAULT"},
        ),
        (
            "Keepalived_vrrp[812]: (LAN) Entering BACKUP STATE (init)",
            {"event": "ha_state", "vrrp_instance": "LAN", "ha_state": "BACKUP"},
        ),
        (
            "kernel: [ 1234.567890] igb 0000:01:00.0 eth0: igb: eth0 NIC Link is Up "
            "1000 Mbps Full Duplex, Flow Control: RX",
            {"event": "link_up", "interface": "eth0"},
        ),
        (
            "kernel: r8169 0000:02:00.0 enp2s0: Link is Down",
            {"event": "link_down", "interface": "enp2s0"},
        ),
        ("kernel: eth1: Link is Down", {"event": "link_down", "interface": "eth1"}),
        (
            "kernel: e1000: eth0 NIC Link is Up 1000 Mbps Full Duplex, Flow Control: RX",
            {"event": "link_up", "interface": "eth0"},
        ),
        (f"kernel: [ 1234.567890] {KILLED}", MEMORY),
        (
            "kernel: Memory cgroup out of memory: Kill process 812 (python3) score 900 or "
            "sacrifice child",
            MEMORY,
        ),
    ],
)
def test_linux(text: str, expected: dict[str, str]) -> None:
    message = read(parsers.LINUX_FIREWALL, HOST + text)
    assert (message.fields, message.parser) == (expected, "linux_firewall")


@pytest.mark.parametrize(
    "text",
    [
        "commit: Failed commit by user vyos on /dev/pts/0",
        "Keepalived_vrrp[812]: (LAN) Backup received priority 0 advertisement",
        "sshd[812]: Connection closed by 192.0.2.10 port 50122 [preauth]",
        # The right words from the wrong program.
        "commit: Accepted password for ann from 192.0.2.10 port 50122 ssh2",
        "sshd[812]: eth1: Link is Down",
        "app[812]: kernel: eth1: Link is Down",
        "kernel: usb 1-1: Gadget: Link is Down",  # a USB device names itself
    ],
)
def test_linux_leaves_the_rest(text: str) -> None:
    assert read(parsers.LINUX_FIREWALL, HOST + text).parser is None


CERTIFICATE = "ED25519-CERT SHA256:abc ID {} (serial 0) CA ED25519 SHA256:def"
FORGED = CERTIFICATE.format("x from 192.0.2.99 port 1 ssh2: y")
FROM = "from 198.51.100.7 port 50122 ssh2"
ADDRESS = {"src_ip": "198.51.100.7", "src_port": "50122"}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # auth.c, format_method_key(): a certificate's ID stands behind the
        # address, and whoever made the certificate chose it.
        (
            f"Failed publickey for root {FROM}: {FORGED}",
            {"event": "login_failed", "method": "publickey", "user": "root", **ADDRESS},
        ),
        (
            f"Accepted publickey for ann {FROM}: {FORGED}",
            {"event": "login", "method": "publickey", "user": "ann", **ADDRESS},
        ),
        # The name and the ID may both be a stranger's: no telling them apart.
        (
            f"Failed publickey for invalid user bob {FROM}: {FORGED}",
            {"event": "login_failed", "method": "publickey"},
        ),
        (
            f"Failed publickey for invalid user bob {FROM}: {CERTIFICATE.format('me')}",
            {"event": "login_failed", "method": "publickey", "user": "bob", **ADDRESS},
        ),
        (
            f"Failed publickey for invalid user a from 192.0.2.99 port 1 ssh2: RSA SHA256:x {FROM}"
            ": RSA SHA256:abc",
            {
                "event": "login_failed",
                "method": "publickey",
                "user": "a from 192.0.2.99 port 1 ssh2: RSA SHA256:x",
                "key_type": "RSA",
                "key_fingerprint": "SHA256:abc",
                **ADDRESS,
            },
        ),
        # A user without a password, let in by PermitEmptyPasswords.
        (
            f"Accepted none for ann {FROM}",
            {"event": "login", "method": "none", "user": "ann", **ADDRESS},
        ),
        # Before OpenSSH 7.3.
        (
            "Invalid user ann from 198.51.100.7",
            {"event": "login_failed", "user": "ann", "src_ip": "198.51.100.7"},
        ),
        ("Failed none for ann " + FROM, None),
        ("Failed none for invalid user ann " + FROM, None),
    ],
)
def test_a_stranger_does_not_choose_an_ssh_logins_address(
    text: str, expected: dict[str, str] | None
) -> None:
    message = read(parsers.LINUX_FIREWALL, f"{HOST}sshd-session[8]: {text}")
    assert (message.fields or None) == expected


SEEN = "198.51.100.7:4711"
END = "received, client-instance exiting"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        # A name before its password was checked (deferred), a certificate's
        # subject, and the name a refusal repeats.
        (
            f"{SEEN} TLS: Username/Password authentication deferred for username "
            "'a/192.0.2.99:1 VERIFY ERROR: depth=0, error=x: y' [CN SET]",
            None,
        ),
        (
            f"{SEEN} VERIFY ERROR: depth=0, error=self signed certificate: "
            "CN=a/192.0.2.99:1 MULTI: primary virtual IP for a/192.0.2.99:1: 192.0.2.130",
            {"event": "vpn_login_failed", "reason": "self signed certificate"},
        ),
        (
            f"{SEEN} SENT CONTROL [a/192.0.2.99:1 SENT CONTROL [b]: 'AUTH_FAILED' (status=1)",
            {"event": "vpn_login_failed"},
        ),
        # A user who is in and has such a name.
        (
            f"a/192.0.2.99:1 b/{SEEN} MULTI: primary virtual IP for a/192.0.2.99:1 b/{SEEN}: "
            "192.0.2.130",
            {"event": "vpn_connected", "user": "a/192.0.2.99:1 b", "tunnel_ip": "192.0.2.130"},
        ),
        (
            f"a/{SEEN} MULTI: primary virtual IP for b/{SEEN}: 192.0.2.130",
            None,
        ),
        (f"ann/{SEEN} SENT CONTROL [bob]: 'AUTH_FAILED' (status=1)", None),
        (f"ann/{SEEN} VERIFY ERROR: depth=0, error=a: b/{SEEN}", None),
        # Every way a session ends.
        *(
            (
                f"ann/{SEEN} SIGTERM[soft,{reason}] {END}",
                {"event": "vpn_disconnected", "user": "ann", "reason": reason},
            )
            for reason in ("delayed-exit", "ovpn-dco: ping expired", "inactive", "tls-error")
        ),
        (f"ann/{SEEN} SIGTERM[soft,] {END}", {"event": "vpn_disconnected", "user": "ann"}),
        (f"{SEEN} SIGTERM[soft,delayed-exit] {END}", None),  # never got in
    ],
)
def test_a_stranger_does_not_choose_a_vpn_clients_address(
    text: str, expected: dict[str, str] | None
) -> None:
    if expected is not None:
        expected = {"vpn": "openvpn", "src_ip": "198.51.100.7", "src_port": "4711", **expected}
    for parser in (parsers.LINUX_FIREWALL, parsers.OPENWRT, parsers.PF_FIREWALL):
        assert (read(parser, f"{HOST}openvpn[8]: {text}").fields or None) == expected


def test_a_lost_tunnel_without_a_name_is_nobodys() -> None:
    lost = "giving up after 5 retransmits"
    for text in (f"09[IKE] {lost}", f"09[IKE] <7> {lost}"):
        assert read(parsers.OPENWRT, f"{HOST}charon: {text}").parser is None
    assert fired(parsers.OPENWRT, f"{HOST}charon: 09[IKE] <site-b|7> {lost}") == [
        ("vpn_tunnel", "192.0.2.1/gw/ipsec/site-b", "down")
    ]


def test_vpns_of_one_name_have_states_of_their_own() -> None:
    client = f"site-b/{SEEN} MULTI: primary virtual IP for site-b/{SEEN}: 192.0.2.130"
    gone = f"site-b/{SEEN} SIGTERM[soft,delayed-exit] {END}"
    assert fired(
        parsers.PF_FIREWALL,
        f"{HOST}charon[8]: {CHARON}",
        f"{HOST}openvpn_server1[8]: {client}",
        f"{HOST}openvpn_server2[8]: {client}",
        f"{HOST}openvpn_server1[8]: {gone}",
        # pfSense's script says it for OpenVPN once more.
        f"{HOST}openvpn[8]: {client}",
        f"{HOST}openvpn[8]: openvpn server 'ovpns1' user 'site-b' address '{SEEN}' - connected",
    ) == [
        ("vpn_tunnel", "192.0.2.1/gw/ipsec/site-b", "up"),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn_server1/site-b", "up"),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn_server2/site-b", "up"),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn_server1/site-b", "down"),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn/site-b", "up"),
    ]


def test_a_refused_client_without_a_name_is_known_by_its_address() -> None:
    line = f"{HOST}openvpn[8]: {SEEN} SENT CONTROL [UNDEF]: 'AUTH_FAILED' (status=1)"
    assert fired(parsers.LINUX_FIREWALL, line) == [
        ("vpn_login_failed", "192.0.2.1/gw/openvpn/198.51.100.7", None)
    ]


def test_the_rules_of_linux() -> None:
    assert fired(
        parsers.LINUX_FIREWALL,
        f"{HOST}sshd[8]: Accepted password for ann from 192.0.2.10 port 50122 ssh2",
        f"{HOST}sshd[8]: Failed password for ann from 198.51.100.7 port 50122 ssh2",
        f"{HOST}commit: Successful change to active configuration by user vyos on ttyS0",
        f"{HOST}openvpn-vtun0[812]: {BOTH[0][0]}",
        f"{HOST}Keepalived_vrrp[812]: (LAN) Entering MASTER STATE",
        f"{HOST}Keepalived_vrrp[812]: (LAN) Entering BACKUP STATE",
        f"{HOST}kernel: eth1: Link is Down",
        f"{HOST}kernel: {KILLED}",
    ) == [
        ("ssh_login", "192.0.2.1/gw/192.0.2.10", None),
        ("ssh_login_failed", "198.51.100.7", None),
        ("config_change", "192.0.2.1/gw/vyos", None),
        ("vpn_tunnel", "192.0.2.1/gw/openvpn-vtun0/ann", "up"),
        ("ha_status", "192.0.2.1/gw/LAN", "MASTER"),
        ("ha_status", "192.0.2.1/gw/LAN", "BACKUP"),
        ("interface_status", "192.0.2.1/gw/eth1", "down"),
        ("out_of_memory", "192.0.2.1/gw", None),
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "l2tp,ppp,info,account ann logged in, 192.0.2.130 from 198.51.100.7",
            {
                "event": "vpn_connected",
                "vpn": "l2tp",
                "user": "ann",
                "tunnel_ip": "192.0.2.130",
                "src_ip": "198.51.100.7",
            },
        ),
        (
            "pppoe,ppp,info,account ann logged in, 192.0.2.130",
            {
                "event": "vpn_connected",
                "vpn": "pppoe",
                "user": "ann",
                "tunnel_ip": "192.0.2.130",
            },
        ),
        (
            "l2tp,ppp,info,account ann logged out, 3661 1200 3400 12 34 from 198.51.100.7",
            {
                "event": "vpn_disconnected",
                "vpn": "l2tp",
                "user": "ann",
                "duration": "3661",
                "src_ip": "198.51.100.7",
            },
        ),
        (
            "l2tp,ppp,error <l2tp-3>: user ann authentication failed",
            {"event": "vpn_login_failed", "vpn": "l2tp", "user": "ann"},
        ),
        (
            "l2tp,ppp,error <198.51.100.7>: user ann authentication failed",
            {
                "event": "vpn_login_failed",
                "vpn": "l2tp",
                "user": "ann",
                "src_ip": "198.51.100.7",
            },
        ),
        (
            "ovpn,info <198.51.100.7>: disconnected <user ann authentication failed>",
            {
                "event": "vpn_login_failed",
                "vpn": "ovpn",
                "user": "ann",
                "src_ip": "198.51.100.7",
            },
        ),
        (
            "system,info new script scheduled by ann",
            {
                "event": "config_change",
                "object": "new script",
                "change": "scheduled",
                "changed_by": "ann",
                "user": "ann",
            },
        ),
        (
            "ppp,error user ann authentication failed",
            {"event": "vpn_login_failed", "user": "ann"},
        ),
        ("system,info router rebooted", {"event": "restart"}),
        (
            "system,error,critical router was rebooted without proper shutdown, probably "
            "kernel failure",
            {"event": "restart", "reason": "without proper shutdown, probably kernel failure"},
        ),
    ],
)
def test_mikrotik(text: str, expected: dict[str, str]) -> None:
    fields = dict(read(parsers.MIKROTIK, text).fields)
    assert fields.pop("topics") == text.partition(" ")[0]
    assert fields == expected


def test_the_rules_of_mikrotik() -> None:
    assert fired(
        parsers.MIKROTIK,
        "l2tp,ppp,info,account ann logged in, 192.0.2.130 from 198.51.100.7",
        "l2tp,ppp,info,account ann logged out, 3661 1200 3400 12 34 from 198.51.100.7",
        "l2tp,ppp,error <l2tp-3>: user ann authentication failed",
        "system,info router rebooted",
        "wireless,info 02:00:00:00:00:0A@wlan1: connected, signal strength -60",
        "wireless,info 02:00:00:00:00:0A@wlan1: disconnected, received disassoc",
    ) == [
        ("vpn_client", "192.0.2.1/l2tp/ann", "up"),
        ("vpn_client", "192.0.2.1/l2tp/ann", "down"),
        ("vpn_login_failed", "192.0.2.1/l2tp/ann", None),
        ("restart", "192.0.2.1", None),
        ("wifi_client", "02:00:00:00:00:0A@192.0.2.1/wlan1", "connected"),
        ("wifi_client", "02:00:00:00:00:0A@192.0.2.1/wlan1", "disconnected"),
    ]


def test_a_client_that_roams_is_connected() -> None:
    client = "02:00:00:00:00:0A"
    assert fired(
        parsers.MIKROTIK,
        f"wireless,info {client}@wlan1 roamed to {client}@wlan2, signal strength -60",
    ) == [("wifi_client", f"{client}@192.0.2.1/wlan2", "connected")]


def test_a_refused_login_without_a_name_is_no_event() -> None:
    assert fired(parsers.MIKROTIK, "ppp,error user  authentication failed") == []


CLIENT = "UNIFIclientMac=02:00:00:00:00:0a"
AP = "UNIFIdeviceMac=02:00:00:00:00:0b"


@pytest.mark.parametrize(
    ("number", "pairs", "expected"),
    [
        (112, "UNIFIwanId=WAN1", [("internet_quality", "192.0.2.1/gw/WAN1", None)]),
        (113, "UNIFIwanId=WAN1", [("internet_quality", "192.0.2.1/gw/WAN1", None)]),
        (512, AP, [("device_status", "192.0.2.1/gw/02:00:00:00:00:0b", "down")]),
        (513, AP, [("device_status", "192.0.2.1/gw/02:00:00:00:00:0b", "up")]),
        (515, "UNIFIdeviceList=a, b", [("device_status", "192.0.2.1/gw/a, b", "down")]),
        (516, "UNIFIdeviceList=a, b", [("device_status", "192.0.2.1/gw/a, b", "up")]),
        (202, CLIENT, [("honeypot", "02:00:00:00:00:0a@192.0.2.1/gw", None)]),
        (529, "UNIFIbssid=02:00:00:00:00:0c", [("wifi_impersonation", "02:00:00:00:00:0c", None)]),
        (520, "UNIFIvpnName=Home suser=ann", [("vpn_client", "192.0.2.1/gw/Home/ann", "up")]),
        (521, "UNIFIvpnName=Home suser=ann", [("vpn_client", "192.0.2.1/gw/Home/ann", "down")]),
        (522, "suser=ann", [("vpn_client", "192.0.2.1/gw//ann", "up")]),
        (523, "suser=ann", [("vpn_client", "192.0.2.1/gw//ann", "down")]),
        (400, CLIENT, [("wifi_client", "02:00:00:00:00:0a@192.0.2.1/gw", "connected")]),
        (401, CLIENT, [("wifi_client", "02:00:00:00:00:0a@192.0.2.1/gw", "disconnected")]),
        (
            412,
            CLIENT,
            [
                ("wifi_client", "02:00:00:00:00:0a@192.0.2.1/gw", "connected"),
                ("new_wifi_client", "02:00:00:00:00:0a@192.0.2.1/gw", None),
            ],
        ),
        (403, CLIENT, [("wired_client", "02:00:00:00:00:0a@192.0.2.1/gw", "connected")]),
        (404, CLIENT, [("wired_client", "02:00:00:00:00:0a@192.0.2.1/gw", "disconnected")]),
        (402, CLIENT, []),  # roamed: still connected
        (400, "UNIFIwifiName=x", []),  # nobody to name
        (412, "UNIFIwifiName=x", []),
        (202, "UNIFIwifiName=x", []),
    ],
)
def test_the_rules_of_unifi(
    number: int, pairs: str, expected: list[tuple[str, str | None, str | None]]
) -> None:
    assert fired(parsers.UNIFI, CEF.format(number, pairs)) == expected


SFOS = (
    '<30>device_name="fw" timestamp="2026-12-24T10:00:00+0100" device_model="SFVH" '
    'device_serial_id="x" log_id="{}" log_type="Event" log_component="{}" log_subtype="Admin" '
    'log_version=1 severity="Information" user_name="admin" src_ip="192.0.2.10" '
    'status="Successful" message="{}"'
)
LOGIN = "User admin logged in successfully to Web Admin Console"
CHANGE = "SysLog Server 'x' settings were changed by 'admin' from '192.0.2.10' using 'GUI'"


@pytest.mark.parametrize(
    ("number", "component", "message", "rules"),
    [
        ("062009617507", "GUI", LOGIN, ["admin_login"]),
        ("062009617507", "CLI", LOGIN, ["admin_login"]),
        ("062009617507", "API", LOGIN, []),
        ("062009617508", "GUI", "User admin logged out of Web Admin Console", []),
        ("062009617502", "GUI", CHANGE, ["config_change"]),
        ("062009617502", "API", CHANGE, ["config_change"]),
        ("062009617508", "GUI", "Administrator 'admin' was logged out", []),
        # The words in an object's name hide no change.
        ("062009617502", "GUI", f"Rule 'Allow logged in users' x. {CHANGE}", ["config_change"]),
    ],
)
def test_the_rules_of_sophos(number: str, component: str, message: str, rules: list[str]) -> None:
    found = fired(parsers.SOPHOS_SFOS, SFOS.format(number, component, message))
    assert [rule for rule, _, _ in found] == rules
    assert {key for _, key, _ in found} <= {"192.0.2.1/fw/admin@192.0.2.10"}


@pytest.mark.parametrize(
    ("parser", "text", "rule", "key"),
    [
        (parsers.UNIFI, CEF.format(100, "a=b"), "internet_status", "192.0.2.1/gw/"),
        (parsers.UNIFI, CEF.format(512, "a=b"), "device_status", "192.0.2.1/gw/"),
        (parsers.UNIFI, CEF.format(520, "a=b"), "vpn_client", "192.0.2.1/gw//"),
        (
            parsers.MIKROTIK,
            "ppp,info,account ann logged in, 192.0.2.130",
            "vpn_client",
            "192.0.2.1//ann",
        ),
        (
            parsers.SOPHOS_SFOS,
            SFOS.format("062009617502", "GUI", CHANGE)
            .replace('user_name="admin" ', "")
            .replace('src_ip="192.0.2.10" ', ""),
            "config_change",
            "192.0.2.1/fw/@",
        ),
        (
            parsers.OPENWRT,
            f"{HOST}charon: 09[ENC] <3> generating IKE_AUTH response 1 [ N(AUTH_FAILED) ]",
            "vpn_login_failed",
            "192.0.2.1/gw/ipsec/",
        ),
    ],
)
def test_a_key_without_what_the_line_does_not_say(
    parser: parsers.Parser, text: str, rule: str, key: str
) -> None:
    assert [(name, found) for name, found, _ in fired(parser, text)] == [(rule, key)]


def test_a_change_that_failed_is_none() -> None:
    line = SFOS.format("062009617502", "GUI", CHANGE)
    assert fired(parsers.SOPHOS_SFOS, line.replace("Successful", "Failed")) == []


def test_a_login_with_other_words_is_no_change() -> None:
    line = SFOS.format("062009617507", "API", "Something new")
    assert fired(parsers.SOPHOS_SFOS, line) == []


@pytest.mark.parametrize(
    "parser",
    [value for value in vars(parsers).values() if isinstance(value, parsers.Parser)],
    ids=lambda parser: parser.name,
)
def test_every_parsers_rules_fit_the_largest_detector(parser: parsers.Parser) -> None:
    detector = asnf.EventDetector(parser.rules, max_keys=16_384)
    assert detector.rules == parser.rules
