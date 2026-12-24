"""OpenWrt lines: Wi-Fi clients, DHCP leases, SSH logins, interfaces and
the firewall.

OpenWrt's ``logread`` sends the system log on behind an RFC 3164 header.
Each program there writes lines of its own; these are read, each from its
source (docs/references.md):

- **hostapd** (Wi-Fi), ``phy0-ap0: AP-STA-CONNECTED 02:... auth_alg=ft`` and
  ``phy0-ap0: STA 02:... IEEE 802.11: associated (aid 1)``;
- **dnsmasq** (DHCP), ``DHCPACK(br-lan) 192.0.2.10 02:... phone``;
- **dropbear** (SSH), ``Bad password attempt for 'root' from 192.0.2.10:50122``;
- **LuCI** (web interface), named ``dispatcher.uc``,
  ``luci: failed login on / for root from 192.0.2.10``;
- **netifd** (interfaces), ``Interface 'wan' is now down``;
- the **kernel** (firewall), ``reject wan in: IN=eth0 OUT= ... SRC=...``, and a
  program it killed for want of memory (:mod:`.._linux_kernel`);
- **mwan3track** (several internet connections),
  ``Interface wan (eth1) is offline``;
- **banIP**, ``add IP '192.0.2.10' (cnt: 3, expiry: 0) to blocklistv4 Set``;
- **openvpn** and **charon** (VPN, :mod:`.._vpn`).

Strangers choose parts of the text: dnsmasq writes the name a client asked
for and its vendor class as they came, hostapd a WPS device's name. So
the name of the program decides which patterns a line may match, and only
the kernel writes packets. The listener leaves that name in the text
(``Parser._whole``); with ``log_prefix`` set, the prefix stands before
it. Within a program's own lines, dnsmasq lets only letters, digits,
``-``, ``_`` and dots into a client's name, dropbear logs a user's name only
if the system has that user, LuCI encodes the user's name and the path as in
a URL, and of hostapd's pairs only those in ``_PAIRS`` become fields. Before
OpenWrt 25.12 LuCI wrote through ``uhttpd``, at first without encoding, so a
name with a line break in it made a line of its own: those are not read.
"""

from __future__ import annotations

import re
from datetime import tzinfo
from typing import Final

from .. import _linux_kernel, _vpn
from .._netfilter import PACKET, read_packet
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError

_MAC = r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}"
#: The kernel allows 15 characters.
_IFNAME = r"[^\s:()]{1,15}"

#: The prefix may hold spaces. A program that writes its process number does
#: not pass for one; a script that logs without it (``logger "$text"``) does.
_PROGRAM: Final = re.compile(
    r"\A(?:[^:\n]{0,63}[^:\n\]]: )??"
    r"(?P<name>hostapd|dnsmasq-dhcp|dropbear|dispatcher\.uc|netifd|kernel|mwan3track"
    r"|banIP|openvpn|charon|ipsec)"
    # banIP adds its version, OpenVPN the name of the connection.
    r"(?:(?<=banIP)-[\w.-]{1,32}|(?<=openvpn)\([\w.-]{1,64}\))?"
    r"(?:\[\d{1,10}\])?: ",
    re.ASCII,
)

#: hostapd, wpa_ctrl.h: AP-STA-CONNECTED, DFS-RADAR-DETECTED, ...
_WIFI_EVENT: Final = re.compile(
    rf"(?P<interface>{_IFNAME}): (?P<event>[A-Z][A-Z0-9]{{0,31}}+(?:-[A-Z0-9]{{1,32}}+){{1,8}}+)"
    rf"(?: (?P<client_mac>{_MAC})(?![^ ]))?(?: (?P<rest>.*))?",
    re.ASCII | re.DOTALL,
)
#: hostapd_logger(): the module's name, then its text.
_WIFI_CLIENT: Final = re.compile(
    rf"(?P<interface>{_IFNAME}): STA (?P<client_mac>{_MAC}) "
    r"(?P<module>IEEE 802\.11|IEEE 802\.1X|RADIUS|WPA|DRIVER|MLME): (?P<message>.*)",
    re.ASCII | re.DOTALL,
)
#: What hostapd says of a client, a channel or a radar check.
_PAIRS: Final = frozenset(
    {
        "ack",
        "auth_alg",
        "cac_time",
        "cf1",
        "cf2",
        "ch_offset",
        "ch_width",
        "chan",
        "chan_offset",
        "chan_width",
        "channel",
        "dfs",
        "dpp_pkhash",
        "freq",
        "ht_enabled",
        "is_dfs0",
        "keyid",
        "sec_chan",
        "seg0",
        "seg1",
        "success",
        "timeout",
        "vlanid",
        "width",
    }
)

#: dnsmasq, log_packet() and log6_packet(); with ``log-dhcp``, the
#: transaction's number comes first.
_DHCP: Final = re.compile(
    r"(?:(?P<transaction_id>\d{1,10}) )?(?P<event>DHCP[A-Z]{3,16}(?:-REQUEST)?|BOOTP|PXE|NOANSWER)"
    r"\((?P<interface>[^\s()]{1,32})\) (?P<rest>.*)",
    re.ASCII | re.DOTALL,
)
_ADDRESS: Final = re.compile(
    r"\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f:]{0,40}::?[0-9a-f:.]{0,40}", re.ASCII
)
_HEX: Final = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){0,255}", re.ASCII)
_ETHERNET: Final = 17  # characters of a MAC address
#: Events only DHCPv6 has: it names a client by its DUID, of any length.
_ONLY_V6: Final = frozenset(
    {
        "DHCPSOLICIT",
        "DHCPADVERTISE",
        "DHCPREPLY",
        "DHCPCONFIRM",
        "DHCPRENEW",
        "DHCPREBIND",
        "DHCPINFORMATION-REQUEST",
    }
)
_NO_HARDWARE: Final = "<null>"  # dnsmasq, print_mac()

#: dropbear, svr-session.c: ``192.0.2.10:50122`` or ``[2001:db8::10]:50122``.
_FROM = (
    r"(?:(?P<v4>[0-9.]{7,15})|\[(?P<v6>[0-9A-Fa-f:.]{2,45}(?:%[^\s\]]{1,15})?)\])"
    r":(?P<src_port>\d{1,5})"
)
_ADDRESS_GROUPS: Final = frozenset({"v4", "v6"})
_USER = r"'(?P<user>[^'\n]{1,255})'"
_SSH: Final = tuple(
    (event, method, re.compile(pattern, re.ASCII | re.DOTALL))
    for event, method, pattern in (
        ("connection", "", rf"Child connection from {_FROM}"),
        ("login", "password", rf"(?:PAM p|P)assword auth succeeded for {_USER} from {_FROM}"),
        ("login", "none", rf"Auth succeeded with blank password for {_USER} from {_FROM}"),
        (
            "login",
            "pubkey",
            # Older versions do not name the key's type.
            rf"Pubkey auth succeeded for {_USER} with (?:(?P<key_type>\S{{1,64}}) )?key "
            rf"(?P<key_fingerprint>.{{1,128}}) from {_FROM}",
        ),
        (
            "login_failed",
            "password",
            rf"(?:Bad|Too-long) password attempt for {_USER} from {_FROM}",
        ),
        ("login_failed", "password", rf"Bad PAM password attempt for {_USER} from {_FROM}"),
        (
            "login_failed",
            "pubkey",
            rf"Pubkey auth bad signature for {_USER} with key "
            rf"(?P<key_fingerprint>.{{1,128}}) from {_FROM}",
        ),
        ("login_failed", "", rf"Login attempt for nonexistent user from {_FROM}"),
        ("login_failed", "", rf"Login attempt with wrong user (?P<user>\S{{1,255}}) from {_FROM}"),
        (
            "logout",
            "",
            rf"Exit \((?P<user>[^()\n]{{1,255}})\)(?: from <{_FROM}>)?: (?P<message>.*)",
        ),
        (
            # Where passwords are switched off, the only line about them.
            "login_failed",
            "",
            rf"Exit before auth from <{_FROM}>: "
            rf"\(user {_USER}, (?P<failed_attempts>[1-9]\d{{0,9}}) fails\): (?P<message>.*)",
        ),
        (
            # The user does not exist, so it has no name to give.
            "login_failed",
            "",
            rf"Exit before auth from <{_FROM}>: (?P<message>Max auth tries reached - .*)",
        ),
        (
            "login_aborted",
            "",
            rf"Exit before auth from <{_FROM}>: "
            rf"(?:\(user {_USER}, (?P<failed_attempts>0) fails\): )?(?P<message>.*)",
        ),
    )
)

#: LuCI, dispatcher.uc, session_setup(). ``?`` stands for what it does not
#: know; a question mark somebody typed is ``%3F``.
_WEB: Final = re.compile(
    r"luci: (?P<result>accepted|failed) login on (?P<path>/\S{0,1024}) "
    r"for (?:(?P<user>[^\s?]{1,1024})|\?) from (?:(?P<src_ip>[0-9A-Fa-f:.]{2,45})|\?)",
    re.ASCII,
)
_WEB_EVENTS: Final = {"accepted": "web_login", "failed": "web_login_failed"}

#: netifd, interface.c and device.c; the latter begins with the kind of
#: device (``bridge``, ``8021q``, ``Network device``).
_INTERFACE: Final = re.compile(
    r"Interface '(?P<name>[^'\n]{1,64})' (?P<what>is now up|is now down|has lost the connection)"
    rf"|[A-Za-z0-9][A-Za-z0-9 ]{{0,31}} '(?P<device>{_IFNAME})' link is (?P<state>up|down)",
    re.ASCII,
)
#: Groups that say which event it is.
_HELPERS: Final = frozenset({"name", "what", "device", "state", "result"})
_INTERFACE_EVENTS: Final = {
    "is now up": "interface_up",
    "is now down": "interface_down",
    "has lost the connection": "interface_lost",
}

#: mwan3track, connected() and disconnected(). In between it says
#: "connecting" and "disconnecting", which decide nothing.
_WAN: Final = re.compile(
    rf"Interface (?P<interface>[\w.-]{{1,64}}) \((?P<device_name>{_IFNAME})?\) "
    r"is (?P<state>online|offline)",
    re.ASCII,
)
#: banip-functions.sh, f_monitor().
_BLOCKED: Final = re.compile(
    r"add IP '(?P<src_ip>[0-9A-Fa-f:.]{2,45})' \([^()\n]{0,128}\) to blocklist\.?v[46] [Ss]et",
    re.ASCII,
)

#: What firewall4 (and, in capitals, the older firewall3) writes for a
#: zone's policy; any other prefix is the name of a rule.
_ZONE: Final = re.compile(
    r"(?P<verdict>accept|reject|drop) (?P<zone>\S{1,64}) (?:(?P<direction>in|out|forward)"
    r"|invalid ct state)",
    re.ASCII | re.IGNORECASE,
)
_ACTIONS: Final = {"accept": "allow", "reject": "reject", "drop": "block"}


def parse_openwrt(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one line of a program above.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    program = _PROGRAM.match(text)
    if program is not None:
        for read in _READERS[program["name"]]:
            line = read(text[program.end() :])
            if line is not None:
                return line
    raise ParseError("not an OpenWrt line this parser reads")


def _wifi_client(text: str) -> DeviceLine | None:
    found = _WIFI_CLIENT.fullmatch(text)
    return None if found is None else _line(found)


def _wifi_event(text: str) -> DeviceLine | None:
    found = _WIFI_EVENT.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    for name in ("interface", "event", "client_mac"):
        pairs.add(name, found[name] or "")
    others = []
    # What a device that asks for WPS says of itself is no pair of hostapd's.
    known = frozenset[str]() if found["event"].startswith("WPS-") else _PAIRS
    for token in (found["rest"] or "").split():
        name, equals, value = token.partition("=")
        if equals and name in known:
            pairs.add(name, value.rstrip(","))
        else:
            others.append(token)
    pairs.add("message", " ".join(others))
    return pairs.line(partial=False)


def _dhcp(text: str) -> DeviceLine | None:
    found = _DHCP.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    for name in ("event", "interface", "transaction_id"):
        pairs.add(name, found[name] or "")
    # The address, who it is for, and a name or a reason; each may be missing.
    rest = found["rest"]
    first, _, others = rest.partition(" ")
    if _HEX.fullmatch(first) is None and _ADDRESS.fullmatch(first) is not None:
        pairs.add("client_ip", first)
        rest = others
    first, _, others = rest.partition(" ")
    if _HEX.fullmatch(first) is not None:
        is_mac = len(first) == _ETHERNET and found["event"] not in _ONLY_V6
        pairs.add("client_mac" if is_mac else "client_duid", first)
        rest = others
    elif first == _NO_HARDWARE:
        rest = others
    # Only for DHCPACK is it always the client's name.
    pairs.add("client_name" if found["event"] == "DHCPACK" else "message", rest.strip())
    return pairs.line(partial=False)


def _ssh(text: str) -> DeviceLine | None:
    for event, method, pattern in _SSH:
        found = pattern.fullmatch(text)
        if found is not None:
            return _line(found, event=event, method=method)
    return None


def _web(text: str) -> DeviceLine | None:
    found = _WEB.fullmatch(text)
    return None if found is None else _line(found, event=_WEB_EVENTS[found["result"]])


def _interface(text: str) -> DeviceLine | None:
    found = _INTERFACE.fullmatch(text)
    if found is None:
        return None
    if found["name"] is not None:
        return _line(found, event=_INTERFACE_EVENTS[found["what"]], interface=found["name"])
    return _line(found, event=f"link_{found['state']}", interface=found["device"])


def _wan(text: str) -> DeviceLine | None:
    found = _WAN.fullmatch(text)
    return None if found is None else _line(found, event=f"wan_{found['state']}")


def _blocked(text: str) -> DeviceLine | None:
    found = _BLOCKED.fullmatch(text)
    return None if found is None else _line(found, event="address_blocked")


def _firewall(text: str) -> DeviceLine | None:
    found = PACKET.match(text)
    if found is None:
        return None
    pairs = Pairs()
    prefix = found["prefix"].rstrip(" :")
    zone = _ZONE.fullmatch(prefix)
    if zone is not None:
        pairs.add("action", _ACTIONS[zone["verdict"].lower()])
        pairs.add("zone", zone["zone"])
        pairs.add("direction", (zone["direction"] or "").lower())
    pairs.add("rule_description", prefix)
    return pairs.line(partial=read_packet(pairs, text[found.end() :]))


def _line(found: re.Match[str], **own: str) -> DeviceLine:
    """``own`` fields first, then the pattern's groups under their names."""
    pairs = Pairs()
    groups = found.groupdict(default="")
    for name, value in (own | groups).items():
        if name in _ADDRESS_GROUPS:
            pairs.add("src_ip", value)
        elif name not in _HELPERS:
            pairs.add(name, value)
    return pairs.line(partial=False)


_READERS: Final = {
    "hostapd": (_wifi_event, _wifi_client),
    "dnsmasq-dhcp": (_dhcp,),
    "dropbear": (_ssh,),
    "dispatcher.uc": (_web,),
    "netifd": (_interface,),
    "kernel": (_firewall, _linux_kernel.read_memory),
    "mwan3track": (_wan,),
    "banIP": (_blocked,),
    "openvpn": (_vpn.read_openvpn,),
    "charon": (_vpn.read_ipsec,),
    "ipsec": (_vpn.read_ipsec,),
}
