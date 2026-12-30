"""Properties of the device parsers besides Sophos, for any input
Hypothesis finds: what a device writes comes back as it was, any other
text fails only the way it should, and a text that strangers choose
never becomes a line of another program.

The examples next to each parser pin known cases; the nightly run
repeats these with many more inputs (HYPOTHESIS_PROFILE=nightly).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._mikrotik.parser import parse_mikrotik
from aio_syslog_netflow._openwrt.parser import parse_openwrt
from aio_syslog_netflow._parsed import MAX_PAIRS, DeviceLine
from aio_syslog_netflow._pf.parser import parse_filterlog
from aio_syslog_netflow._pf.system import parse_pf_system
from aio_syslog_netflow._unifi.parser import parse_unifi
from aio_syslog_netflow.errors import ParseError

Parse = Callable[..., DeviceLine]
Fields = dict[str, str]

PARSERS = (
    parsers.UNIFI,
    parsers.OPENWRT,
    parsers.MIKROTIK,
    parsers.PF_FILTERLOG,
    parsers.PF_FIREWALL,
    parsers.LINUX_FIREWALL,
    parsers.PROXMOX,
)

# --- what devices write ---------------------------------------------------------------

_V4 = st.ip_addresses(v=4).map(str)
_V6 = st.ip_addresses(v=6).map(str)
_PORT = st.integers(0, 65535).map(str)
_BYTE = st.integers(0, 255).map(str)
_LONG = st.integers(0, 2**32 - 1).map(str)
_LENGTH = st.integers(20, 65535).map(str)
_MAC = st.binary(min_size=6, max_size=6).map(lambda raw: raw.hex(":"))
_IFNAME = st.from_regex(r"[a-z][a-z0-9.-]{0,14}", fullmatch=True)
#: Text of a user: anything on one line.
_TEXT = st.text(st.characters(codec="utf-8", exclude_categories=["Cc"]), max_size=40)
_WORD = st.from_regex(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}", fullmatch=True)


@st.composite
def _kernel_packets(draw: st.DrawFn) -> tuple[str, Fields]:
    """A packet as nf_log_syslog.c writes it, and its fields."""
    fields: Fields = {"in_interface": draw(_IFNAME), "out_interface": draw(_IFNAME)}
    to, origin = draw(_MAC), draw(_MAC)
    fields |= {"dst_mac": to, "src_mac": origin}
    ip6 = draw(st.booleans())
    address = _V6 if ip6 else _V4
    fields |= {
        "ether_type": "0x86dd" if ip6 else "0x0800",
        "src_ip": draw(address),
        "dst_ip": draw(address),
        "length": draw(_LENGTH),
    }
    ether = "86:dd" if ip6 else "08:00"
    line = (
        f"IN={fields['in_interface']} OUT={fields['out_interface']} MAC={to}:{origin}:{ether} "
        f"SRC={fields['src_ip']} DST={fields['dst_ip']} LEN={fields['length']} "
    )
    if ip6:
        fields |= {
            "traffic_class": draw(_BYTE),
            "hop_limit": draw(_BYTE),
            "flow_label": draw(_LONG),
        }
        line += "TC={traffic_class} HOPLIMIT={hop_limit} FLOWLBL={flow_label} ".format(**fields)
    else:
        fields |= {"tos": "0x00", "prec": "0x00", "ttl": draw(_BYTE), "ip_id": draw(_PORT)}
        line += "TOS={tos} PREC={prec} TTL={ttl} ID={ip_id} ".format(**fields)
        flags = [flag for flag in ("CE", "DF", "MF") if draw(st.booleans())]
        if flags:
            fields["ip_flags"] = "+".join(flags)
            line += " ".join(flags) + " "
    kind = draw(st.sampled_from(["TCP", "UDP", "ICMP", "2"]))
    fields["protocol"] = kind
    line += f"PROTO={kind} "
    if kind in ("TCP", "UDP"):
        fields |= {"src_port": draw(_PORT), "dst_port": draw(_PORT)}
        line += f"SPT={fields['src_port']} DPT={fields['dst_port']} "
    if kind == "UDP":
        fields["data_length"] = draw(_PORT)
        line += f"LEN={fields['data_length']} "
    elif kind == "TCP":
        fields |= {
            "tcp_seq": draw(_LONG),
            "tcp_ack": draw(_LONG),
            "tcp_window": draw(_PORT),
            "res": "0x00",
            "tcp_urgent": draw(_PORT),
        }
        line += f"SEQ={fields['tcp_seq']} ACK={fields['tcp_ack']} WINDOW={fields['tcp_window']} "
        line += "RES=0x00 "
        # The kernel's order, and pf's letters in pf's.
        kernel = ("CWR", "ECE", "URG", "ACK", "PSH", "RST", "SYN", "FIN")
        flags = [flag for flag in kernel if draw(st.booleans())]
        line += "".join(f"{flag} " for flag in flags) + f"URGP={fields['tcp_urgent']} "
        letters = {"CWR": "C", "ECE": "E"} | {name: name[0] for name in kernel[2:]}
        if flags:
            order = "FSRPAUEC"
            fields["tcp_flags"] = "".join(sorted((letters[one] for one in flags), key=order.index))
    elif kind == "ICMP":
        fields |= {"icmp_type": "8", "icmp_code": "0"}
        fields |= {"icmp_id": draw(_PORT), "icmp_seq": draw(_PORT)}
        line += f"TYPE=8 CODE=0 ID={fields['icmp_id']} SEQ={fields['icmp_seq']} "
    return line, fields


#: A rule's description: its first quote with IN= behind it ends it.
_DESCRIPTIONS = _TEXT.filter(lambda text: text and '" IN=' not in f'{text}" IN'[:-4])


@given(_kernel_packets(), _DESCRIPTIONS, _WORD, st.sampled_from(["", "gateway ", "kernel: "]))
def test_a_unifi_packet_comes_back(
    packet: tuple[str, Fields], description: str, chain: str, lead: str
) -> None:
    line = parse_unifi(f'{lead}[{chain}-D-7] DESCR="{description}" {packet[0]}', UTC)
    own = {"chain": chain, "action": "block", "rule_id": "7", "rule_description": description}
    assert line.fields == own | packet[1]
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())


@given(_kernel_packets(), _IFNAME, st.sampled_from(["in", "out", "forward"]))
def test_an_openwrt_packet_comes_back(
    packet: tuple[str, Fields], zone: str, direction: str
) -> None:
    line = parse_openwrt(f"kernel: [ 1234.567890] drop {zone} {direction}: {packet[0]}", UTC)
    own = {"action": "block", "zone": zone, "direction": direction}
    own["rule_description"] = f"drop {zone} {direction}"
    assert line.fields == own | packet[1]
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())


@given(_kernel_packets(), st.data())
def test_a_packet_cut_anywhere_gives_no_other_address(
    packet: tuple[str, Fields], data: st.DataObject
) -> None:
    """A line cut short holds the beginnings of the same values."""
    text, fields = packet
    cut = text[: data.draw(st.integers(0, len(text)))]
    try:
        line = parse_openwrt(f"kernel: {cut}", UTC)
    except ParseError:
        return
    for name in ("src_ip", "dst_ip", "in_interface", "out_interface", "protocol"):
        assert fields[name].startswith(line.fields.get(name, ""))
    # An IPv6 packet with ESP ends in its flow label.
    if "PROTO=" not in cut and "FLOWLBL=" not in cut:
        assert line.partial


#: Names and values of CEF pairs: a value ends before " word=".
_CEF_KEY = st.from_regex(r"UNIFI[a-zA-Z]{1,20}", fullmatch=True).filter(
    lambda key: key not in ("UNIFIutcTime", "UNIFIsrcClientIp", "UNIFIdstClientIp")
)
_CEF_VALUE = _TEXT.map(str.strip).filter(bool)


def _escaped(value: str) -> str:
    return value.replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|")


@given(st.dictionaries(_CEF_KEY, _CEF_VALUE, min_size=1, max_size=20), _TEXT, _TEXT)
def test_the_pairs_of_a_cef_event_come_back(pairs: Fields, product: str, name: str) -> None:
    header = f"CEF:0|Ubiquiti|x{_escaped(product)}|1|7|x{_escaped(name)}|3|"
    line = parse_unifi(
        header + " ".join(f"{key}={_escaped(value)}" for key, value in pairs.items()), UTC
    )
    fields = dict(line.fields)
    fields.pop("action", None)  # from "Blocked" in the event's name
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())
    assert fields.pop("product") == f"x{product}"
    assert fields.pop("event_name") == f"x{name}"
    assert (fields.pop("product_version"), fields.pop("event_id")) == ("1", "7")
    assert fields.pop("event_severity") == "3"
    assert fields == pairs


_LABEL = st.from_regex(r"[A-Za-z0-9_. -]{1,63}", fullmatch=True)


@given(
    st.builds(
        lambda **fields: fields,
        interface=_IFNAME,
        reason=st.sampled_from(["match", "bad-offset", "fragment", "short"]),
        action=st.sampled_from(["pass", "block", "rdr"]),
        direction=st.sampled_from(["in", "out"]),
        rule_number=st.integers(0, 99999).map(str),
        rule_id=_LABEL.filter(lambda text: text != "0"),
        ttl=_BYTE,
        ip_id=_PORT,
        length=_LENGTH,
        src_port=_PORT,
        dst_port=_PORT,
        data_length=_PORT,
        tcp_flags=st.sampled_from(["S", "SA", "FPA", "R"]),
        tcp_seq=_LONG,
        tcp_window=_PORT,
    ),
    _V4,
    _V4,
)
def test_a_filterlog_line_comes_back(fields: Fields, src: str, dst: str) -> None:
    text = (
        "{rule_number},,,{rule_id},{interface},{reason},{action},{direction},4,0x0,,{ttl},{ip_id},"
        "0,DF,6,tcp,{length},{src},{dst},{src_port},{dst_port},{data_length},{tcp_flags},{tcp_seq},"
        ",{tcp_window},,mss;nop"
    ).format(src=src, dst=dst, **fields)
    line = parse_filterlog(text, UTC)
    assert not line.partial
    assert line.fields == fields | {
        f"{fields['direction']}_interface": fields["interface"],
        "ip_version": "4",
        "tos": "0x0",
        "ip_offset": "0",
        "ip_flags": "DF",
        "protocol_id": "6",
        "protocol": "tcp",
        "src_ip": src,
        "dst_ip": dst,
        "tcp_options": "mss;nop",
    }


@given(
    st.builds(
        lambda **fields: fields,
        chain=_WORD,
        in_interface=_IFNAME,
        out_interface=_IFNAME,
        connection_state=st.sampled_from(["new", "established,snat", "invalid"]),
        src_mac=_MAC,
        src_port=_PORT,
        dst_port=_PORT,
        length=_LENGTH,
    ),
    st.tuples(_V4, _V4) | st.tuples(_V6, _V6),
)
def test_a_mikrotik_packet_comes_back(fields: Fields, ends: tuple[str, str]) -> None:
    src, dst = (f"[{end}]" if ":" in end else end for end in ends)
    text = (
        "firewall,info drop {chain}: in:{in_interface} out:{out_interface}, "
        "connection-state:{connection_state} src-mac {src_mac}, proto UDP, "
        "{src}:{src_port}->{dst}:{dst_port}, len {length}"
    ).format(src=src, dst=dst, **fields)
    line = parse_mikrotik(text, UTC)
    assert (line.partial, line.duplicates, line.repeated) == (False, 0, frozenset())
    assert line.fields == fields | {
        "topics": "firewall,info",
        "rule_description": "drop",
        "protocol": "UDP",
        "src_ip": ends[0],
        "dst_ip": ends[1],
    }


# --- any other text -------------------------------------------------------------------

#: Pieces of real lines, so that some inputs get far into a parser.
_PIECES = st.sampled_from(
    [
        " ", ",", ", ", ": ", ":", "=", "|", '"', "[", "]", "(", ")", "\\", "->", "@", "\t", "\0",
        "kernel: ", "hostapd: ", "netifd: ", "dropbear[1]: ", "dnsmasq-dhcp[1]: ", "CEF:0|",
        "Ubiquiti|", "MikroTik|", "UniFi OS|", "UniFi Network|1|201|x|6|", "x|1|2|system,info|Low|",
        "[W-D-1]", "[W-1] ", 'DESCR="', '" IN=', "IN=", " OUT=", " SRC=192.0.2.1",
        " DST=2001:db8::1",
        " PROTO=TCP", " PROTO=ICMP", " SPT=1", " DPT=2", " MAC=", "src=192.0.2.1", " msg=", " act=",
        "UNIFIutcTime=2026-12-01T05:57:31Z", "AP-STA-CONNECTED ", "02:00:00:00:00:0a",
        "DHCPACK(lan) ", "Exit (root)", " from <192.0.2.1:1>", "Interface 'wan' is now up",
        "firewall,info ", "system,error ", "input: ", "in:a out:b, ", "proto UDP, ",
        "proto TCP (SYN)",
        "192.0.2.1:1->192.0.2.2:2", "len 60", "NAT ", "login failure for user ", " via ssh",
        " from 192.0.2.1", "x added by ", " link down", "@wlan1 connected",
        "1,,,1,em0,match,block,in,4,", "1,,,1,em0,match,block,in,6,", "0x0,,64,1,0,DF,6,tcp,60,",
        "0x0,,64,1,0,,1,icmp,64,", "192.0.2.1,192.0.2.2,", "error=", "datalength=", "request,",
    ]
)  # fmt: skip
#: Whole lines, one of each kind that a preset makes an event of.
_LINES = st.sampled_from(
    [
        "CEF:0|Ubiquiti|UniFi Network|1|201|x|6|src=192.0.2.1 act=blocked",
        "CEF:0|Ubiquiti|UniFi OS|1|admins|1|msg=x",
        '[W-D-1] DESCR="x" IN=a OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP SPT=1 DPT=2 SYN',
        "kernel: drop wan in: IN=a OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=TCP SPT=1 DPT=2 SYN",
        "hostapd: phy0-ap0: AP-STA-CONNECTED 02:00:00:00:00:0a auth_alg=open",
        "dropbear[1]: Password auth succeeded for 'root' from 192.0.2.1:1",
        "netifd: Interface 'wan' is now down",
        "dnsmasq-dhcp[1]: DHCPACK(lan) 192.0.2.1 02:00:00:00:00:0a x",
        "system,error,critical login failure for user x from 192.0.2.1 via ssh",
        "firewall,info drop input: in:a out:b, proto UDP, 192.0.2.1:1->192.0.2.2:2, len 60",
        "1,,,1,em0,match,block,in,4,0x0,,64,1,0,DF,17,udp,60,192.0.2.1,192.0.2.2,1,2,40",
        "dpinger: ALERT: WAN (Addr: 192.0.2.1 Alarm: none -> down RTT: 1 ms RTTd: 1 ms Loss: 9 %)",
        "dpinger: WAN 192.0.2.1: Alarm latency 1us stddev 1us loss 22%",
        "audit: /index.php: Successful login for user 'root' from: 192.0.2.1",
        "audit: user root@192.0.2.1 changed configuration to /c.xml in /x /x made changes",
        "php-fpm[1]: /index.php: webConfigurator authentication error for user 'x' from: 192.0.2.1",
        "php-fpm[1]: /x.php: Configuration Change: admin@192.0.2.1 (Local Database): x",
        "sshd[1]: Accepted password for root from 192.0.2.1 port 1 ssh2",
        "openvpn[1]: b/192.0.2.1:1 MULTI: primary virtual IP for b/192.0.2.1:1: 192.0.2.2",
        "openvpn[1]: user 'x' could not authenticate.",
        "charon[1]: 01[IKE] <c|1> IKE_SA c[1] established between 192.0.2.1[a]...192.0.2.2[b]",
        "suricata[1]: [1:2:3] x [Classification: y] [Priority: 1] {TCP} 192.0.2.1:1 -> 192.0.2.2:2",
        'suricata: {"event_type":"alert","src_ip":"::1","alert":{"signature":"x","severity":1}}',
        "kernel: <6>[1] carp: 1@em0: BACKUP -> MASTER (master timed out)",
        "kernel: em0: link state changed to DOWN",
        "ppp: [wan] IFACE: Down event",
        "shutdown: reboot by root: ",
        "mwan3track[1]: Interface wan (eth1) is offline",
        "banIP-1[1]: add IP '192.0.2.1' (cnt: 3, expiry: 0) to blocklistv4 Set",
        "openvpn(a)[1]: b/192.0.2.1:1 MULTI: primary virtual IP for b/192.0.2.1:1: 192.0.2.2",
        "kernel: [1.000000] Out of memory: Killed process 1 (x) total-vm:1kB",
        "kernel: r8169 0000:02:00.0 eth0: Link is Down",
        "Keepalived_vrrp[1]: (LAN) Entering MASTER STATE",
        "commit: Successful change to active configuration by user a on /dev/pts/0",
        "l2tp,ppp,info,account a logged in, 192.0.2.1 from 192.0.2.2",
        "l2tp,ppp,info,account a logged out, 1 2 3 4 5 from 192.0.2.2",
        "l2tp,ppp,error <a>: user a authentication failed",
        "system,error,critical router was rebooted without proper shutdown",
    ]
)
_SHORT = st.lists(_PIECES | st.text(max_size=6), max_size=5).map("".join)


@st.composite
def _changed_lines(draw: st.DrawFn) -> str:
    """A whole line, perhaps with something in it, perhaps cut."""
    line = draw(_LINES)
    at, to = draw(st.integers(0, len(line))), draw(st.integers(0, len(line)))
    return line[:at] + draw(_SHORT) + line[to if draw(st.booleans()) else at :]


_ANY_TEXT = st.one_of(
    _changed_lines(),
    st.lists(_PIECES | st.text(max_size=6), max_size=25).map("".join),
    st.text(max_size=300),
)
#: What somebody can look up or sign in with: a whole line, too.
_CHOSEN = st.tuples(st.sampled_from(["", " ", "x ", "query from ", "x y "]), _LINES, _SHORT).map(
    "".join
)


@pytest.mark.parametrize("parser", PARSERS, ids=lambda one: one.name)
@given(text=_ANY_TEXT)
def test_any_text_is_read_or_refused(parser: Any, text: str) -> None:
    try:
        line = parser._parse(text, UTC)
    except ParseError:
        return
    assert 0 < len(line.fields) <= MAX_PAIRS + 12  # the header's, and names for the same
    for name, value in line.fields.items():
        assert name
        assert value
    assert line.duplicates >= 0
    assert line.timestamp is None or line.timestamp.utcoffset() is not None


_ONE_LINE = (_CHOSEN | _ANY_TEXT).map(lambda text: "".join(text.splitlines()))


@pytest.mark.parametrize(
    "parser",
    [parsers.UNIFI, parsers.OPENWRT, parsers.LINUX_FIREWALL, parsers.PF_FIREWALL, parsers.PROXMOX],
    ids=lambda one: one.name,
)
@given(
    text=_ONE_LINE,
    program=st.sampled_from(["unbound[45]", "dnsmasq[1]", "crond[9]", "uhttpd[12]"]),
    host=st.sampled_from(["", "gateway "]),
)
def test_what_another_program_logs_is_never_believed(
    parser: Any, text: str, program: str, host: str
) -> None:
    """Whatever name somebody looks up or signs in with."""
    line = f"<30>Dec 12 10:57:33 gateway {host}{program}: {text}"
    message = testing.message(line, parser=parser)
    assert (message.parser, message.fields) == (None, {})
    assert asnf.EventDetector(parser.rules).feed([message]) == []


@given(_ONE_LINE.filter(lambda text: "'" not in text))
def test_a_user_name_stays_a_user_name(name: str) -> None:
    """Whoever fails to sign in chooses it."""
    text = f"dropbear[7]: Bad password attempt for '{name}' from 192.0.2.99:1"
    try:
        line = parse_openwrt(text, UTC)
    except ParseError:
        return
    assert (line.fields["event"], line.fields["src_ip"]) == ("login_failed", "192.0.2.99")
    assert line.fields["user"] == name


@given(_ONE_LINE)
def test_a_user_name_moves_no_address(name: str) -> None:
    topics = "system,error,critical "
    line = parse_mikrotik(f"{topics}login failure for user {name} from 192.0.2.99 via ssh", UTC)
    if "event" in line.fields:
        assert (line.fields["event"], line.fields["src_ip"]) == ("login_failed", "192.0.2.99")
        assert line.fields["service"] == "ssh"


@given(_ONE_LINE)
@pytest.mark.parametrize(
    ("before", "behind", "event"),
    [
        (
            "sshd[1]: Failed password for invalid user ",
            " from 192.0.2.99 port 1 ssh2",
            "login_failed",
        ),
        ("sshd[1]: Invalid user ", " from 192.0.2.99 port 1", "login_failed"),
        (
            "audit: /index.php: Web GUI authentication error for '",
            "' from 192.0.2.99",
            "web_login_failed",
        ),
        (
            "php-fpm[1]: /index.php: webConfigurator authentication error for user '",
            "' from: 192.0.2.99",
            "web_login_failed",
        ),
    ],
)
def test_a_user_name_moves_no_address_of_a_pf_firewall(
    before: str, behind: str, event: str, name: str
) -> None:
    line = parse_pf_system(f"{before}{name}{behind}", UTC)
    assert (line.fields["event"], line.fields["src_ip"]) == (event, "192.0.2.99")
    assert line.fields.get("user", "") == name


@given(_ONE_LINE)
@pytest.mark.parametrize(
    "behind",
    [
        "could not authenticate for WebGui. [using A + B] at 192.0.2.99",
        "failed authentication for WebGui on A via B at 192.0.2.99",
    ],
)
def test_a_refused_login_is_no_changed_setting(behind: str, name: str) -> None:
    """OPNsense begins both lines with the user's name."""
    with pytest.raises(ParseError):
        parse_pf_system(f"audit: user {name} {behind}", UTC)


@given(_ONE_LINE)
def test_a_vpn_user_name_makes_no_other_event(name: str) -> None:
    line = parse_pf_system(f"openvpn[1]: user '{name}' could not authenticate.", UTC)
    assert line.fields == {"event": "vpn_login_failed", "vpn": "openvpn"} | (
        {"user": name} if name else {}
    )
    line = parse_pf_system(f"charon[1]: 07[IKE] <c|3> EAP method X failed for peer x{name}", UTC)
    assert (line.fields["event"], line.fields["tunnel"]) == ("vpn_login_failed", "c")
