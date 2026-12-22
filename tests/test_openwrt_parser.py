"""parsers.OPENWRT: lines of hostapd, dnsmasq, dropbear, netifd and the
firewall on OpenWrt.

The lines follow the source of the programs (docs/references.md), with
invented values; real ones are in tests/test_openwrt_real_lines.py.
"""

from __future__ import annotations

import json
import pickle
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._openwrt.parser import parse_openwrt
from aio_syslog_netflow.errors import ParseError

from .conftest import send_udp
from .test_hub_udp import Collector, flat, sub, udp, until

OPENWRT = parsers.OPENWRT
CORPUS = Path(__file__).parent / "corpus" / "syslog"

CLIENT = "02:00:00:00:00:0a"
PACKET = (
    "IN=eth0 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:0d:08:00 SRC=198.51.100.7 "
    "DST=203.0.113.5 LEN=40 TOS=0x00 PREC=0x00 TTL=245 ID=54321 PROTO=TCP SPT=43210 DPT=22 "
    "WINDOW=1024 RES=0x00 SYN URGP=0 "
)
PACKET_FIELDS = {
    "in_interface": "eth0",
    "dst_mac": "02:00:00:00:00:01",
    "src_mac": "02:00:00:00:00:0d",
    "ether_type": "0x0800",
    "src_ip": "198.51.100.7",
    "dst_ip": "203.0.113.5",
    "length": "40",
    "tos": "0x00",
    "prec": "0x00",
    "ttl": "245",
    "ip_id": "54321",
    "protocol": "TCP",
    "src_port": "43210",
    "dst_port": "22",
    "tcp_window": "1024",
    "res": "0x00",
    "tcp_urgent": "0",
    "tcp_flags": "S",
}


#: How OpenWrt marks the lines of each program.
HOSTAPD, DNSMASQ, DROPBEAR = "hostapd: ", "dnsmasq-dhcp[1]: ", "dropbear[2811]: "
NETIFD, KERNEL, LUCI = "netifd: ", "kernel: ", "dispatcher.uc: luci: "


def read(text: str) -> Mapping[str, str]:
    """The fields of a whole line that repeats nothing."""
    line = parse_openwrt(text, UTC)
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())
    assert line.timestamp is None
    return line.fields


# --- Wi-Fi ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            f"phy1-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft",
            {"event": "AP-STA-CONNECTED", "client_mac": CLIENT, "auth_alg": "ft"},
        ),
        (
            f"phy1-ap0: AP-STA-CONNECTED {CLIENT} keyid=guest vlanid=20 auth_alg=open",
            {
                "event": "AP-STA-CONNECTED",
                "client_mac": CLIENT,
                "keyid": "guest",
                "vlanid": "20",
                "auth_alg": "open",
            },
        ),
        (
            f"phy1-ap0: AP-STA-DISCONNECTED {CLIENT}",
            {"event": "AP-STA-DISCONNECTED", "client_mac": CLIENT},
        ),
        ("phy1-ap0: AP-ENABLED ", {"event": "AP-ENABLED"}),
        (
            "phy1-ap0: DFS-RADAR-DETECTED freq=5500 chan_width=3",
            {"event": "DFS-RADAR-DETECTED", "freq": "5500", "chan_width": "3"},
        ),
        (
            "phy1-ap0: DFS-CAC-START freq=5500 chan=100 sec_chan=1, width=1, cac_time=60s",
            {
                "event": "DFS-CAC-START",
                "freq": "5500",
                "chan": "100",
                "sec_chan": "1",
                "width": "1",
                "cac_time": "60s",
            },
        ),
        # What is neither an address nor a pair stays readable.
        (
            f"phy1-ap0: BEACON-REQ-TX-STATUS {CLIENT} 3 ack=1 x",
            {
                "event": "BEACON-REQ-TX-STATUS",
                "client_mac": CLIENT,
                "ack": "1",
                "message": "3 x",
            },
        ),
        (
            f"phy1-ap0: STA {CLIENT} IEEE 802.11: associated (aid 1)",
            {"client_mac": CLIENT, "module": "IEEE 802.11", "message": "associated (aid 1)"},
        ),
        (
            f"phy1-ap0: STA {CLIENT} WPA: pairwise key handshake completed (RSN)",
            {
                "client_mac": CLIENT,
                "module": "WPA",
                "message": "pairwise key handshake completed (RSN)",
            },
        ),
    ],
)
def test_wifi(text: str, expected: dict[str, str]) -> None:
    assert read(HOSTAPD + text) == {"interface": "phy1-ap0"} | expected


# --- DHCP -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            f"DHCPACK(br-lan) 192.0.2.10 {CLIENT} phone",
            {"client_ip": "192.0.2.10", "client_mac": CLIENT, "client_name": "phone"},
        ),
        (f"DHCPACK(br-lan) 192.0.2.10 {CLIENT}", {"client_ip": "192.0.2.10", "client_mac": CLIENT}),
        # With log-dhcp, dnsmasq writes the transaction's number in front.
        (
            f"3713124841 DHCPREQUEST(br-lan) 192.0.2.10 {CLIENT} ",
            {"transaction_id": "3713124841", "client_ip": "192.0.2.10", "client_mac": CLIENT},
        ),
        # Without an address, and with a reason.
        (
            f"DHCPDISCOVER(br-lan) {CLIENT} no address available",
            {"client_mac": CLIENT, "message": "no address available"},
        ),
        (
            f"DHCPNAK(br-lan) 192.0.2.10 {CLIENT} wrong network",
            {"client_ip": "192.0.2.10", "client_mac": CLIENT, "message": "wrong network"},
        ),
        # DHCPv6 names a client by its DUID; what follows is a name or a reason.
        (
            f"DHCPREPLY(br-lan) 2001:db8::10 00:01:00:01:2a:{CLIENT} phone",
            {
                "client_ip": "2001:db8::10",
                "client_duid": f"00:01:00:01:2a:{CLIENT}",
                "message": "phone",
            },
        ),
        # Neither a hardware address nor a DUID.
        ("DHCPSOLICIT(br-lan) <null> ", {}),
        (
            "DHCPACK(br-lan) 192.0.2.10 <null> phone",
            {"client_ip": "192.0.2.10", "client_name": "phone"},
        ),
        ("BOOTP(br-lan) disabled", {"message": "disabled"}),
        # As short as a MAC address, but DHCPv6 has none.
        (f"DHCPINFORMATION-REQUEST(br-lan) {CLIENT} ", {"client_duid": CLIENT}),
    ],
)
def test_dhcp(text: str, expected: dict[str, str]) -> None:
    fields = dict(read(DNSMASQ + text))
    assert fields.pop("event") == text.split("(")[0].split()[-1]
    assert fields.pop("interface") == "br-lan"
    assert fields == expected


# --- SSH --------------------------------------------------------------------------

SOURCE = {"src_ip": "192.0.2.10", "src_port": "50122"}
PASSWORD = {"method": "password", "user": "root"} | SOURCE


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Child connection from 192.0.2.10:50122", {"event": "connection"} | SOURCE),
        (
            "Child connection from [fe80::1%br-lan]:50122",
            {"event": "connection", "src_ip": "fe80::1%br-lan", "src_port": "50122"},
        ),
        (
            "Password auth succeeded for 'root' from 192.0.2.10:50122",
            {"event": "login"} | PASSWORD,
        ),
        (
            "PAM password auth succeeded for 'root' from 192.0.2.10:50122",
            {"event": "login"} | PASSWORD,
        ),
        (
            "Auth succeeded with blank password for 'root' from 192.0.2.10:50122",
            {"event": "login"} | PASSWORD | {"method": "none"},
        ),
        (
            "Pubkey auth succeeded for 'root' with ssh-ed25519 key SHA256:abc+/ from "
            "[2001:db8::10]:50122",
            {
                "event": "login",
                "method": "pubkey",
                "user": "root",
                "key_type": "ssh-ed25519",
                "key_fingerprint": "SHA256:abc+/",
                "src_ip": "2001:db8::10",
                "src_port": "50122",
            },
        ),
        (
            "Bad password attempt for 'root' from 192.0.2.10:50122",
            {"event": "login_failed"} | PASSWORD,
        ),
        (
            "Bad PAM password attempt for 'root' from 192.0.2.10:50122",
            {"event": "login_failed"} | PASSWORD,
        ),
        (
            "Too-long password attempt for 'root' from 192.0.2.10:50122",
            {"event": "login_failed"} | PASSWORD,
        ),
        (
            "Pubkey auth bad signature for 'root' with key SHA256:abc from 192.0.2.10:50122",
            {"event": "login_failed", "key_fingerprint": "SHA256:abc"}
            | PASSWORD
            | {"method": "pubkey"},
        ),
        (
            "Login attempt for nonexistent user from 192.0.2.10:50122",
            {"event": "login_failed"} | SOURCE,
        ),
        (
            "Login attempt with wrong user admin from 192.0.2.10:50122",
            {"event": "login_failed", "user": "admin"} | SOURCE,
        ),
        (
            "Exit (root) from <192.0.2.10:50122>: Disconnect received",
            {"event": "logout", "user": "root", "message": "Disconnect received"} | SOURCE,
        ),
        # Older versions leave the address out.
        (
            "Exit (root): Disconnect received",
            {"event": "logout", "user": "root", "message": "Disconnect received"},
        ),
        (
            "Exit before auth from <192.0.2.10:50122>: (user 'root', 3 fails): Exited normally",
            {
                "event": "login_failed",
                "user": "root",
                "failed_attempts": "3",
                "message": "Exited normally",
            }
            | SOURCE,
        ),
        (
            "Exit before auth from <192.0.2.10:50122>: No matching algo hostkey",
            {"event": "login_aborted", "message": "No matching algo hostkey"} | SOURCE,
        ),
    ],
)
def test_ssh(text: str, expected: dict[str, str]) -> None:
    assert read(DROPBEAR + text) == expected


# --- interfaces -------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "event", "interface"),
    [
        ("Interface 'wan' is now up", "interface_up", "wan"),
        ("Interface 'wan' is now down", "interface_down", "wan"),
        ("Interface 'wan' has lost the connection", "interface_lost", "wan"),
        ("Network device 'eth0' link is up", "link_up", "eth0"),
        ("Network device 'eth0' link is down", "link_down", "eth0"),
        ("VLAN 'br-lan.20' link is down", "link_down", "br-lan.20"),
        ("bridge 'br-lan' link is up", "link_up", "br-lan"),
        ("8021q 'eth0.2' link is up", "link_up", "eth0.2"),
    ],
)
def test_interfaces(text: str, event: str, interface: str) -> None:
    assert read(NETIFD + text) == {"event": event, "interface": interface}


# --- the firewall -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("prefix", "expected"),
    [
        ("reject wan in: ", {"action": "reject", "zone": "wan", "direction": "in"}),
        ("drop lan out: ", {"action": "block", "zone": "lan", "direction": "out"}),
        ("drop wan forward: ", {"action": "block", "zone": "wan", "direction": "forward"}),
        ("drop wan invalid ct state: ", {"action": "block", "zone": "wan"}),
        # firewall3, up to OpenWrt 21.02.
        ("REJECT wan in: ", {"action": "reject", "zone": "wan", "direction": "in"}),
        ("ACCEPT wan out: ", {"action": "allow", "zone": "wan", "direction": "out"}),
        # A rule's own name says nothing of the verdict.
        ("Drop everything: ", {}),
        ("@rule[2]: ", {}),
        ("MSSFIX wan out: ", {}),
    ],
)
def test_the_prefix(prefix: str, expected: dict[str, str]) -> None:
    label = {"rule_description": prefix.rstrip(" :")}
    assert read(KERNEL + prefix + PACKET) == expected | label | PACKET_FIELDS
    assert read(f"{KERNEL}[ 1234.567890] {prefix}{PACKET}") == expected | label | PACKET_FIELDS


def test_a_rule_without_a_prefix() -> None:
    assert read(KERNEL + PACKET) == PACKET_FIELDS


def test_a_packet_cut_short_is_partial() -> None:
    line = parse_openwrt(KERNEL + "drop wan in: " + PACKET[: PACKET.index("PROTO")], UTC)
    assert line.partial
    assert line.fields["src_ip"] == "198.51.100.7"


# --- which lines ------------------------------------------------------------------


LINES = (
    (HOSTAPD, f"phy1-ap0: AP-STA-DISCONNECTED {CLIENT}"),
    (DNSMASQ, f"DHCPACK(br-lan) 192.0.2.10 {CLIENT} phone"),
    (DROPBEAR, "Exit (root): Disconnect received"),
    (NETIFD, "Interface 'wan' is now down"),
    (KERNEL, "reject wan in: " + PACKET),
)


@pytest.mark.parametrize(("program", "text"), LINES)
@pytest.mark.parametrize("prefix", ["site1", "my site"])
def test_with_a_log_prefix(prefix: str, program: str, text: str) -> None:
    """The header's reader takes one without spaces for the program's name."""
    message = testing.message(f"<30>Dec 12 10:57:33 ap1 {prefix}: {program}{text}", parser=OPENWRT)
    assert message.app_name == ("site1" if prefix == "site1" else None)
    assert message.fields == read(program + text)


@pytest.mark.parametrize(("own", "text"), LINES)
@pytest.mark.parametrize("program", ["", "logger: ", *(program for program, _ in LINES)])
def test_only_the_program_itself_is_believed(own: str, text: str, program: str) -> None:
    """Other programs log what strangers choose, as dnsmasq does the names
    they look up."""
    if program != own:
        with pytest.raises(ParseError):
            parse_openwrt(program + text, UTC)


FORGED = "IN=eth0 OUT= SRC=198.51.100.7 DST=192.0.2.1 PROTO=2 EVENT=login ACTION=block USER=root"


@pytest.mark.parametrize(
    "text",
    [
        f"dnsmasq[1]: possible DNS-rebind attack detected: {FORGED}",
        f"dnsmasq[1]: possible DNS-rebind attack detected: kernel: {FORGED}",
        f"dnsmasq[1]: kernel: {FORGED}",
        f"dnsmasq-dhcp[1]: 3713124841 vendor class: {FORGED}",
        f"dnsmasq-dhcp[1]: 3713124841 vendor class: hostapd: phy0-ap0: AP-STA-CONNECTED {CLIENT}",
    ],
)
def test_a_name_somebody_looks_up_is_no_packet(text: str) -> None:
    assert testing.message(f"<30>Dec 12 10:57:33 ap1 {text}", parser=OPENWRT).fields == {}


def test_a_packet_has_no_fields_but_the_kernels() -> None:
    fields = read(f"{KERNEL}{FORGED}")
    assert not fields.keys() & {"event", "action", "user"}
    assert fields["src_ip"] == "198.51.100.7"


def test_a_wps_device_cannot_choose_fields() -> None:
    """It names itself in the brackets."""
    device = "[x action=block src_ip=198.51.100.7 freq=2 keyid=y |maker|1-0050F204-1]"
    fields = read(f"{HOSTAPD}phy0-ap0: WPS-PIN-NEEDED 12345678-9abc {CLIENT} {device}")
    assert fields == {
        "interface": "phy0-ap0",
        "event": "WPS-PIN-NEEDED",
        "message": f"12345678-9abc {CLIENT} {device}",
    }


@pytest.mark.parametrize(
    "text",
    [
        "",
        "hostapd: phy1-ap0: interface state ENABLED->DISABLED",
        f"hostapd: phy1-ap0: Prune association for {CLIENT}",
        f"hostapd: Beacon request: {CLIENT} is not connected",
        "dnsmasq[1]: query[A] example.org from 192.0.2.10",
        "dnsmasq-dhcp[1]: read /etc/hosts - 12 names",
        "dropbear[1]: User account 'root' is locked",
        "dropbear[1]: root login rejected",
        "netifd: Interface 'wan' is setting up now",
        "kernel: [   13.508821] br-lan: port 1(lan1) entered forwarding state",
        "dropbear[1]: someone wrote: Bad password attempt for 'root' from 192.0.2.10:50122",
        "dropbear[1]: Bad password attempt for 'root' from 192.0.2.10:50122 or so",
        "crond[1]: (root) CMD (/usr/bin/true)",
    ],
)
def test_other_lines_are_refused(text: str) -> None:
    with pytest.raises(ParseError):
        parse_openwrt(text, UTC)


# --- behind a syslog header -------------------------------------------------------


@pytest.mark.parametrize("program", ["hostapd", "dnsmasq", "dropbear", "firewall"])
def test_the_corpus_lines(program: str) -> None:
    case = json.loads((CORPUS / f"openwrt-{program}.json").read_text())
    received = datetime.fromisoformat(case["received"]).timestamp()
    message = testing.message(case["input"], parser=OPENWRT, received_at=received, timezone=UTC)
    assert message.parser == "openwrt"
    assert message.timestamp == datetime(2026, 12, 12, 10, 57, 33, tzinfo=UTC)
    assert message.fields == read(case["input"].partition(" 10:57:33 ")[2].partition(" ")[2])


async def test_a_subscription_counts_the_other_programs(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        udp(udp_port), sub(got, owner="openwrt", parser=OPENWRT)
    )
    try:
        header = "<30>Dec 12 10:57:33 ap1 "
        send_udp(
            udp_port,
            f"{header}hostapd: phy1-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft".encode(),
            f"{header}crond[1]: USER root pid 2 cmd true".encode(),
        )
        await until(lambda: len(got.messages) == 2)
        assert [m.parser for m in got.messages] == ["openwrt", None]
        stats = flat(handle)
        assert (stats["parse_errors"], stats["parse_partial"]) == (1, 0)
    finally:
        await handle.close()


# --- the web interface (LuCI) -----------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "accepted login on / for root from 192.0.2.10",
            {"event": "web_login", "path": "/", "user": "root", "src_ip": "192.0.2.10"},
        ),
        (
            "failed login on /admin/system/flash for root from 2001:db8::10",
            {
                "event": "web_login_failed",
                "path": "/admin/system/flash",
                "user": "root",
                "src_ip": "2001:db8::10",
            },
        ),
        (  # what somebody typed as the user's name, encoded
            "failed login on / for x%20from%20198.51.100.7%0a from 192.0.2.10",
            {
                "event": "web_login_failed",
                "path": "/",
                "user": "x%20from%20198.51.100.7%0a",
                "src_ip": "192.0.2.10",
            },
        ),
        ("failed login on / for ? from ?", {"event": "web_login_failed", "path": "/"}),
    ],
)
def test_a_login_to_the_web_interface(text: str, expected: dict[str, str]) -> None:
    """LuCI, dispatcher.uc, session_setup()."""
    assert read(LUCI + text) == expected


@pytest.mark.parametrize(
    "text",
    [
        # Before 25.12, by another program; the name was not always encoded.
        "uhttpd[2646]: [info] luci: accepted login on / for root from 192.0.2.10",
        f"{LUCI}failed login on / for x from 198.51.100.7 from 192.0.2.10",
        f"{LUCI}accepted login on / for root from 192.0.2.10 today",
        f"{LUCI}accepted login on / for root from somewhere",
        "dispatcher.uc: accepted login on / for root from 192.0.2.10",
    ],
)
def test_other_lines_about_the_web_interface_are_not_read(text: str) -> None:
    with pytest.raises(ParseError):
        parse_openwrt(text, UTC)


# --- the presets ------------------------------------------------------------------


def message(text: str, at: float) -> asnf.SyslogMessage:
    return testing.message(f"<30>Dec 12 10:57:33 ap1 {text}", parser=OPENWRT, received_at=at)


def events(*messages: asnf.SyslogMessage) -> list[tuple[str, str | None, str | None]]:
    found = asnf.EventDetector(OPENWRT.rules).feed(messages)
    return [(one.rule, one.key, one.state) for one in found]


def test_twenty_dropped_packets_from_one_source_make_one_event() -> None:
    dropped = KERNEL + "drop wan in: " + PACKET
    assert events(*(message(dropped, 1000.0 + n) for n in range(25))) == [
        ("denied_traffic", "198.51.100.7", None)
    ]
    assert events(*(message(KERNEL + "web: " + PACKET, 1000.0 + n) for n in range(25))) == []


def test_ssh_logins() -> None:
    assert events(
        message(f"{DROPBEAR}Child connection from 192.0.2.10:50122", 1.0),
        message(f"{DROPBEAR}Bad password attempt for 'root' from 192.0.2.10:50122", 2.0),
        message(f"{DROPBEAR}Bad password attempt for 'root' from 192.0.2.10:50122", 3.0),
        message(f"{DROPBEAR}Password auth succeeded for 'root' from 192.0.2.10:50122", 4.0),
    ) == [
        ("ssh_login_failed", "192.0.2.10", None),
        ("ssh_login", "192.0.2.1/ap1/192.0.2.10", None),
    ]


def test_logins_to_the_web_interface() -> None:
    failed = f"{LUCI}failed login on / for root from 192.0.2.10"
    assert events(
        message(failed, 1.0),
        message(failed, 2.0),
        message(f"{LUCI}accepted login on / for root from 192.0.2.10", 3.0),
    ) == [
        ("web_login_failed", "192.0.2.10", None),
        ("web_login", "192.0.2.1/ap1/192.0.2.10", None),
    ]


def test_a_login_on_each_device_is_an_event() -> None:
    line = "<28>Dec 12 10:57:33 {} dropbear[1]: Password auth succeeded for 'root' from {}"
    assert events(
        *(
            testing.message(line.format(name, "192.0.2.10:50122"), parser=OPENWRT, received_at=at)
            for at, name in enumerate(("ap1", "ap2", "ap1"), 1000)
        )
    ) == [
        ("ssh_login", "192.0.2.1/ap1/192.0.2.10", None),
        ("ssh_login", "192.0.2.1/ap2/192.0.2.10", None),
    ]


def test_too_many_logins_of_a_user_that_does_not_exist() -> None:
    """dropbear, svr-auth.c, send_msg_userauth_failure()."""
    text = "Max auth tries reached - user 'is invalid'"
    line = message(f"{DROPBEAR}Exit before auth from <192.0.2.10:50122>: {text}", 1.0)
    assert (line.fields["event"], line.fields["message"]) == ("login_failed", text)


def test_a_client_that_moves_stays_connected_somewhere() -> None:
    assert events(
        message(f"{HOSTAPD}phy0-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=open", 1.0),
        message(f"{HOSTAPD}phy1-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft", 9.0),
        message(f"{HOSTAPD}phy0-ap0: AP-STA-DISCONNECTED {CLIENT}", 9.1),
        message(f"{HOSTAPD}phy1-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft", 9.2),
        message(f"{HOSTAPD}phy1-ap0: AP-STA-CONNECTED", 9.3),
    ) == [
        ("wifi_client", f"{CLIENT}@192.0.2.1/ap1/phy0-ap0", "connected"),
        ("wifi_client", f"{CLIENT}@192.0.2.1/ap1/phy1-ap0", "connected"),
        ("wifi_client", f"{CLIENT}@192.0.2.1/ap1/phy0-ap0", "disconnected"),
    ]


def test_an_interface_that_goes_and_comes_back() -> None:
    assert events(
        message(f"{NETIFD}Interface 'wan' has lost the connection", 1.0),
        message(f"{NETIFD}Interface 'wan' is now down", 2.0),
        message(f"{NETIFD}Interface 'wan' is now up", 3.0),
        message(f"{NETIFD}Interface 'lan' is now down", 3.5),
        message(f"{NETIFD}Network device 'eth0' link is up", 4.0),
    ) == [
        ("interface_status", "192.0.2.1/ap1/wan", "down"),
        ("interface_status", "192.0.2.1/ap1/wan", "up"),
        ("interface_status", "192.0.2.1/ap1/lan", "down"),
    ]


def test_a_start_with_many_interfaces_loses_none() -> None:
    lines = [message(f"{NETIFD}Interface 'lan{n}' is now up", 1.0 + n / 10) for n in range(20)]
    assert len(events(*lines)) == 20


def test_two_devices_behind_one_relay_have_states_of_their_own() -> None:
    def sent(host: str, text: str, at: float) -> asnf.SyslogMessage:
        return testing.message(f"<30>Dec 12 10:57:33 {host} {text}", parser=OPENWRT, received_at=at)

    assert events(
        sent("r1", f"{NETIFD}Interface 'wan' is now down", 1.0),
        sent("r2", f"{NETIFD}Interface 'wan' is now down", 2.0),
        sent("r1", f"{NETIFD}Interface 'wan' is now up", 3.0),
        sent("r1", f"{HOSTAPD}phy0-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft", 4.0),
        sent("r2", f"{HOSTAPD}phy0-ap0: AP-STA-CONNECTED {CLIENT} auth_alg=ft", 5.0),
        sent("r1", f"{HOSTAPD}phy0-ap0: AP-STA-DISCONNECTED {CLIENT}", 6.0),
    ) == [
        ("interface_status", "192.0.2.1/r1/wan", "down"),
        ("interface_status", "192.0.2.1/r2/wan", "down"),
        ("interface_status", "192.0.2.1/r1/wan", "up"),
        ("wifi_client", f"{CLIENT}@192.0.2.1/r1/phy0-ap0", "connected"),
        ("wifi_client", f"{CLIENT}@192.0.2.1/r2/phy0-ap0", "connected"),
        ("wifi_client", f"{CLIENT}@192.0.2.1/r1/phy0-ap0", "disconnected"),
    ]


def test_guesses_where_passwords_are_switched_off_are_failed_logins() -> None:
    """dropbear counts them and logs only the number, as the client gives up."""
    end = "Exit before auth from <198.51.100.7:4001>: (user 'root', {} fails): Exited normally"
    assert events(message(DROPBEAR + end.format(0), 1.0)) == []
    assert events(message(DROPBEAR + end.format(10), 1.0)) == [
        ("ssh_login_failed", "198.51.100.7", None)
    ]


def test_what_the_router_sends_itself_makes_no_event() -> None:
    own = PACKET.replace("IN=eth0 OUT=", "IN= OUT=eth0")
    lines = [message(f"{KERNEL}reject wan out: {own}", 1000.0 + n) for n in range(25)]
    assert lines[0].fields["action"] == "reject"
    assert events(*lines) == []


@pytest.mark.parametrize("options", ["", "OPT ( ESP SPI=0x1f )"])
def test_an_ipv6_packet_with_esp_has_no_protocol_and_is_whole(options: str) -> None:
    """nf_log_syslog.c, dump_ipv6_packet(): it returns there."""
    packet = "IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 LEN=100 TC=0 HOPLIMIT=60 FLOWLBL=0 "
    assert not parse_openwrt(f"{KERNEL}drop wan in: {packet}{options}", UTC).partial
    for cut in (packet[:-10], f"{packet}OPT ( ESP SPI=0x1f"):
        assert parse_openwrt(f"{KERNEL}drop wan in: {cut}", UTC).partial


def test_the_presets_name_fields_the_parser_gives() -> None:
    known = set(PACKET_FIELDS) | {"event", "module", "interface", "action", "zone"}
    assert set(OPENWRT.summary_fields) <= known
    assert OPENWRT.rules_checked == {
        "wifi_client",
        "web_login",
        "ssh_login",
        "ssh_login_failed",
    }


def test_the_same_packet_again_is_a_repeat() -> None:
    line = KERNEL + "drop wan in: " + PACKET
    repeats = asnf.RepeatFilter(ignore_fields=OPENWRT.repeat_ignore)
    first, second = message(line, 1.0), message(line.replace("ID=54321", "ID=54322"), 2.0)
    other = message(line.replace("DPT=22", "DPT=23"), 3.0)
    assert repeats.filter([first, second, other])[0] == [first, other]


def test_the_parser_is_the_same_object_after_pickling() -> None:
    assert pickle.loads(pickle.dumps(OPENWRT)) is OPENWRT  # noqa: S301 -- our own bytes
