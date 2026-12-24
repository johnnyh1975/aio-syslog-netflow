"""What Linux's netfilter logs for a packet, the same on every device whose
firewall is Linux's (UniFi gateways, OpenWrt, EdgeRouter, VyOS, ...)::

    IN=eth8 OUT= MAC=... SRC=... DST=... LEN=103 ... ID=1 DF PROTO=TCP SPT=443 ...

Written by ``net/netfilter/nf_log_syslog.c`` (docs/references.md).
``LEN`` and ``ID`` come twice, for the IP packet and for UDP or ICMP in
it, and ``ACK`` is both a number and a flag: what stands behind
``PROTO=`` belongs to the protocol. An ICMP error carries the packet it
answers in square brackets, with the same names.
"""

from __future__ import annotations

import re
from collections.abc import Collection
from typing import Final

from ._parsed import MAX_PAIRS, Pairs

#: The kernel's own clock, the rule's log prefix (at most 127 characters),
#: then the packet.
PACKET: Final = re.compile(
    r"\A(?:\[ {0,12}\d{1,12}\.\d{1,9}\] ?)?(?P<prefix>.{0,127}?)(?=IN=\S{0,15} OUT=)", re.ASCII
)

#: Before PROTO=, what netfilter says of the interfaces and the IP header.
_PACKET: Final = {
    "IN": "in_interface",
    "OUT": "out_interface",
    "SRC": "src_ip",
    "DST": "dst_ip",
    "LEN": "length",
    "ID": "ip_id",
    "TC": "traffic_class",
    "HOPLIMIT": "hop_limit",
    "FLOWLBL": "flow_label",
    "PROTO": "protocol",
}
#: From PROTO= on, what it says of the protocol.
_PAYLOAD: Final = {
    "SPT": "src_port",
    "DPT": "dst_port",
    "LEN": "data_length",
    "SEQ": "tcp_seq",
    "ACK": "tcp_ack",
    "WINDOW": "tcp_window",
    "URGP": "tcp_urgent",
}
#: The other names the kernel writes; they become fields in lower case. Any
#: other word with "=" is none of its own and is left out.
_OTHERS: Final = frozenset(
    {
        "GATEWAY",
        "GID",
        "HTYPE",
        "IPDST",
        "IPSRC",
        "MACDST",
        "MACPROTO",
        "MACSRC",
        "MARK",
        "MTU",
        "OPCODE",
        "PARAMETER",
        "PHYSIN",
        "PHYSOUT",
        "POINTER",
        "PREC",
        "PTYPE",
        "RES",
        "SPI",
        "TOS",
        "TTL",
        "TUNNEL",
        "UID",
        "VID",
        "VPROTO",
    }
)
_ICMP: Final = {
    "TYPE": "icmp_type",
    "CODE": "icmp_code",
    "ID": "icmp_id",
    "SEQ": "icmp_seq",
}
_IP_FLAGS: Final = frozenset({"DF", "MF", "CE"})
#: TCP flags as pf writes them, in its order.
_TCP_FLAGS: Final = {
    "FIN": "F",
    "SYN": "S",
    "RST": "R",
    "PSH": "P",
    "ACK": "A",
    "URG": "U",
    "ECE": "E",
    "CWR": "C",
}
_WITH_PORTS: Final = frozenset({"TCP", "UDP", "UDPLITE"})
_FLOW_LABEL: Final = re.compile(r"FLOWLBL=\d{1,7}", re.ASCII)
_FRAGMENT: Final = "FRAG:"
_INCOMPLETE: Final = "INCOMPLETE"
_MAC_BYTES: Final = 14  # destination, source, EtherType


def read_packet(pairs: Pairs, text: str) -> bool:
    """Add the packet's fields to ``pairs``; ``text`` starts at ``IN=``.
    Returns whether the line was cut short."""
    text, partial = _inner_packet(pairs, text)
    tokens = text.split(None, MAX_PAIRS)
    if len(tokens) > MAX_PAIRS:
        del tokens[MAX_PAIRS:]
        partial = True
    names = _PACKET
    ip_flags: list[str] = []
    tcp_flags: set[str] = set()
    for token in tokens:
        key, equals, value = token.partition("=")
        if equals:
            if key == "MAC":
                _mac(pairs, value)
            elif key in names:
                pairs.add(names[key], value)
            elif key in _OTHERS:
                pairs.add(key.lower(), value)
            if key == "PROTO":
                names = _ICMP if value.startswith("ICMP") else _PAYLOAD
        elif token in _TCP_FLAGS:
            tcp_flags.add(token)
        elif token in _IP_FLAGS:
            ip_flags.append(token)
        elif token.startswith(_FRAGMENT):
            pairs.add("fragment", token.removeprefix(_FRAGMENT))
    pairs.add("ip_flags", "+".join(ip_flags))
    pairs.add("tcp_flags", flag_letters(tcp_flags))
    return partial or _ends_early(pairs.fields, tokens[-1] if tokens else "")


def flag_letters(names: Collection[str]) -> str:
    """``S`` for ``SYN``, ``SA`` for ``SYN`` and ``ACK``."""
    return "".join(letter for name, letter in _TCP_FLAGS.items() if name in names)


def _inner_packet(pairs: Pairs, text: str) -> tuple[str, bool]:
    """Take out what stands in square brackets: the packet an ICMP error
    answers, or how much of a broken packet there was. Returns the rest,
    and whether the line ends within the brackets."""
    start = text.find("[")
    if start < 0:
        return text, False
    end = text.rfind("]")
    cut = end < start
    if cut:
        end = len(text)
    before = text[:start]
    inner = text[start + 1 : end].strip()
    if before.endswith(_INCOMPLETE + " "):
        pairs.add("error", f"{_INCOMPLETE} [{inner}]")
    else:
        pairs.add("inner_packet", inner)
    return f"{before} {text[end + 1 :]}", cut


def _mac(pairs: Pairs, value: str) -> None:
    """``MAC=`` is the Ethernet header: to, from, EtherType. Older kernels
    write the start of the IP header behind it."""
    octets = value.split(":")
    if len(octets) < _MAC_BYTES:
        pairs.add("mac", value)
        return
    pairs.add("dst_mac", ":".join(octets[:6]))
    pairs.add("src_mac", ":".join(octets[6:12]))
    pairs.add("ether_type", "0x" + "".join(octets[12:_MAC_BYTES]))


def _ends_early(fields: dict[str, str], last: str) -> bool:
    """Whether a line lacks what netfilter always writes: the addresses,
    the protocol, and the ports unless it is a later fragment. Of a TCP
    packet it writes the window behind them."""
    if "dst_ip" not in fields:
        return True
    if "protocol" not in fields:
        # Of an IPv6 packet with ESP it writes only the header, and with
        # its options logged "OPT ( ESP SPI=0x1 )".
        return not (_FLOW_LABEL.fullmatch(last) or (last == ")" and "spi" in fields))
    return (
        fields["protocol"] in _WITH_PORTS
        and ("tcp_window" if fields["protocol"] == "TCP" else "dst_port") not in fields
        and "fragment" not in fields
        and "error" not in fields
    )
