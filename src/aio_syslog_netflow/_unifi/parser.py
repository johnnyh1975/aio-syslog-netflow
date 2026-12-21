"""UniFi lines: the gateway's firewall log and UniFi Network's CEF events.

A UniFi gateway sends two kinds of lines that say something about the
network, both behind an RFC 3164 header (docs/unifi.md, sources in
docs/references.md). The shapes below are those of real lines that
other open-source projects publish (tests/corpus/unifi); none was
checked on a device here.

**Firewall lines** are what Linux's netfilter logs for a packet, behind a
label the gateway writes::

    [WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Traffic" IN=eth8 OUT= MAC=... SRC=...

- The label holds the chain, a letter for the verdict and the rule's
  number; older versions write the number (or ``default``) before the
  letter, and some rules have no letter at all. Then ``action`` is
  missing: the description may say "Block", but the user can edit it.
- Often the host name comes twice; the second one is left in the text by
  the syslog header's reader, as is a ``kernel:`` without a header.
- ``LEN`` and ``ID`` come twice, for the IP packet and for UDP or ICMP
  in it, and ``ACK`` is both a number and a flag. What stands behind
  ``PROTO=`` belongs to the protocol.
- An ICMP error carries the packet it answers in square brackets, with
  the same names.

**Events** ("Activity Logging", a SIEM server) are in the Common Event
Format, ``CEF:0|Ubiquiti|UniFi Network|<version>|<id>|<name>|<severity>|``
and then ``key=value`` pairs:

- Values are not quoted and hold spaces, so a value runs to the next
  `` key=``. Names a device or guest picks for itself (a client's host
  name, a Wi-Fi network next door) are such values, and one that holds
  `` src=192.0.2.1`` reads as a pair of its own. UniFi writes these names
  more than once in most events, so a key that comes twice counts as
  repeated even with the same value.
- The header's reader takes ``CEF`` for the program's name, so the text
  can start with the ``0``.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from ipaddress import ip_address
from types import MappingProxyType
from typing import Final

from .._parsed import DeviceLine
from ..errors import ParseError

#: More pairs than any line holds (the longest real event has about 50);
#: what is beyond is left out and the line counts as partial.
MAX_PAIRS: Final = 256

#: The host name again, or the program's name of a line without a header.
_LEAD = r"(?:[^\s\[|]{1,255}+[ \t]++){0,2}+"
_LABEL: Final = re.compile(
    rf"\A{_LEAD}(?:\[ {{0,12}}\d{{1,12}}\.\d{{1,9}}\][ \t]*+)?"
    r"\[(?P<label>[^\s\[\]]{1,128}+)\][ \t]*+",
    re.ASCII,
)
_DESCRIPTION: Final = 'DESCR="'
_DESCRIPTION_END: Final = '" IN='
_PART = r"((?:[^|\\]++|\\.)*+)\|"
_CEF: Final = re.compile(rf"\A{_LEAD}(?:CEF:)?+\d{{1,2}}\|Ubiquiti\|{_PART * 5}", re.ASCII)
_CEF_KEY: Final = re.compile(r"(?:\A|[ \t])([A-Za-z][A-Za-z0-9_]{0,63}+)=", re.ASCII)
_CEF_ESCAPE: Final = re.compile(r"\\([\\=|nr])")
_ESCAPED: Final = {"n": "\n", "r": "\r"}
_UTC_TIME: Final = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)", re.ASCII
)

#: The letters in a label. ``RET`` leaves the rule set: it ends in what
#: the calling chain does next, for the built-in rules mostly an accept.
_ACTIONS: Final = {
    "A": "allow",
    "D": "block",
    "R": "reject",
    "RET": "return",
    "DNAT": "dnat",
}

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
_FRAGMENT: Final = "FRAG:"
_INCOMPLETE: Final = "INCOMPLETE"
_MAC_BYTES: Final = 14  # destination, source, EtherType

#: CEF's own keys, by the names the other parsers use. UniFi's keys
#: (UNIFI...) stay as they are sent.
_CEF_NAMES: Final = {
    "src": "src_ip",
    "dst": "dst_ip",
    "spt": "src_port",
    "dpt": "dst_port",
    "proto": "protocol",
    "act": "action",
    "app": "application",
    "cnt": "count",
    "msg": "message",
    "deviceInboundInterface": "in_interface",
    "deviceOutboundInterface": "out_interface",
}
_CEF_ACTIONS: Final = {"blocked": "block", "allowed": "allow"}
#: In the name of an event about blocked traffic ("Threat Detected and
#: Blocked", "Blocked by Firewall"); some versions send no ``act``.
_BLOCKED: Final = "Blocked"
#: Where an address stands when an event has no ``src`` or ``dst``.
_ADDRESSES: Final = (
    ("src_ip", ("UNIFIsrcClientIp",)),
    ("dst_ip", ("UNIFIdstClientIp", "UNIFIdstDeviceIp")),
)


class _Pairs:
    """The pairs of a line: the first value of a name wins."""

    __slots__ = ("duplicates", "fields", "repeated")

    def __init__(self) -> None:
        self.fields: dict[str, str] = {}
        self.duplicates = 0
        self.repeated: set[str] = set()

    def add(self, name: str, value: str) -> None:
        """Keep a pair; an empty value gives no field, as in OUT=."""
        if not value:
            return
        if name in self.fields:
            self.repeated.add(name)
            self.duplicates += self.fields[name] != value
        else:
            self.fields[name] = value

    def line(self, *, partial: bool, timestamp: datetime | None = None) -> DeviceLine:
        return DeviceLine(
            MappingProxyType(self.fields),
            partial,
            self.duplicates,
            frozenset(self.repeated),
            timestamp,
        )


def parse_unifi(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one firewall line or CEF event.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    event = _CEF.match(text)
    if event is not None:
        return _event(event, text[event.end() :])
    label = _LABEL.match(text)
    if label is not None:
        rest = text[label.end() :]
        if rest.startswith((_DESCRIPTION, "IN=")):
            return _firewall(label["label"], rest)
    raise ParseError("neither a UniFi firewall line nor a UniFi CEF event")


# --- firewall lines ---------------------------------------------------------------


def _firewall(label: str, text: str) -> DeviceLine:
    pairs = _Pairs()
    _label(pairs, label)
    if text.startswith(_DESCRIPTION):
        # Its text is the user's; the first quote with IN= behind it ends it.
        end = text.find(_DESCRIPTION_END)
        if end < 0:
            pairs.add("rule_description", text[len(_DESCRIPTION) :].rstrip('"'))
            return pairs.line(partial=True)
        pairs.add("rule_description", text[len(_DESCRIPTION) : end])
        text = text[end + 2 :]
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
            else:
                pairs.add(names.get(key) or key.lower(), value)
            if key == "PROTO":
                names = _ICMP if value.startswith("ICMP") else _PAYLOAD
        elif token in _TCP_FLAGS:
            tcp_flags.add(token)
        elif token in _IP_FLAGS:
            ip_flags.append(token)
        elif token.startswith(_FRAGMENT):
            pairs.add("fragment", token.removeprefix(_FRAGMENT))
    pairs.add("ip_flags", "+".join(ip_flags))
    pairs.add("tcp_flags", "".join(s for name, s in _TCP_FLAGS.items() if name in tcp_flags))
    return pairs.line(partial=partial or _ends_early(pairs.fields))


def _label(pairs: _Pairs, label: str) -> None:
    """Chain, verdict and rule of ``WAN_LOCAL-D-2147483647``, its older
    order ``WAN_LOCAL-default-D``, or ``GUEST_WAN-30004`` without a verdict."""
    chain, _, last = label.rpartition("-")
    before, _, middle = chain.rpartition("-")
    if before and middle in _ACTIONS:
        chain, action, rule = before, middle, last
    elif before and last in _ACTIONS:
        chain, action, rule = before, last, middle
    elif chain and last in _ACTIONS:
        action, rule = last, ""
    elif chain and last.isdigit():
        action, rule = "", last
    else:
        chain, action, rule = label, "", ""
    pairs.add("chain", chain)
    pairs.add("action", _ACTIONS.get(action, ""))
    pairs.add("rule_id", rule)


def _inner_packet(pairs: _Pairs, text: str) -> tuple[str, bool]:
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


def _mac(pairs: _Pairs, value: str) -> None:
    """``MAC=`` is the Ethernet header: to, from, EtherType."""
    octets = value.split(":")
    if len(octets) != _MAC_BYTES:
        pairs.add("mac", value)
        return
    pairs.add("dst_mac", ":".join(octets[:6]))
    pairs.add("src_mac", ":".join(octets[6:12]))
    pairs.add("ether_type", "0x" + "".join(octets[12:]))


def _ends_early(fields: dict[str, str]) -> bool:
    """Whether a line lacks what netfilter always writes: the addresses,
    the protocol, and the ports unless it is a later fragment."""
    if "dst_ip" not in fields or "protocol" not in fields:
        return True
    return (
        fields["protocol"] in _WITH_PORTS
        and "dst_port" not in fields
        and "fragment" not in fields
        and "error" not in fields
    )


# --- CEF events -------------------------------------------------------------------


def _event(head: re.Match[str], text: str) -> DeviceLine:
    pairs = _Pairs()
    product, version, event_id, name, severity = (_unescape(part) for part in head.groups())
    pairs.add("product", product)
    pairs.add("product_version", version)
    pairs.add("event_id", event_id)
    pairs.add("event_name", name)
    pairs.add("event_severity", severity)
    keys = list(_CEF_KEY.finditer(text))
    # Text before the first pair, or none at all, is not what UniFi writes.
    partial = bool(text[: keys[0].start()].strip() if keys else text)
    if len(keys) > MAX_PAIRS:
        partial = True
        # Left out, but still keys the line carries, perhaps the real ones.
        pairs.repeated.update(_CEF_NAMES.get(key[1], key[1]) for key in keys[MAX_PAIRS:])
        text = text[: keys[MAX_PAIRS].start()]
        del keys[MAX_PAIRS:]
    ends = [*(key.start() for key in keys), len(text)]
    for key, end in zip(keys, ends[1:], strict=True):
        value = _unescape(text[key.end() : end].strip())
        pairs.add(_CEF_NAMES.get(key[1], key[1]), value)
    _complete(pairs)
    return pairs.line(partial=partial, timestamp=_time(pairs))


def _unescape(value: str) -> str:
    if "\\" not in value:
        return value
    return _CEF_ESCAPE.sub(lambda found: _ESCAPED.get(found[1], found[1]), value)


def _complete(pairs: _Pairs) -> None:
    """Give ``action`` and the addresses their usual names where the event
    has them under UniFi's own."""
    fields = pairs.fields
    if "action" in fields:
        fields["action"] = _CEF_ACTIONS.get(fields["action"], fields["action"])
    elif _BLOCKED in fields.get("event_name", ""):
        fields["action"] = "block"
    for name, others in _ADDRESSES:
        if name in fields:
            continue
        for other in others:
            if _is_address(fields.get(other, "")):
                fields[name] = fields[other]
                if other in pairs.repeated:
                    pairs.repeated.add(name)
                break


def _is_address(value: str) -> bool:
    try:
        ip_address(value)
    except ValueError:
        return False
    return True


def _time(pairs: _Pairs) -> datetime | None:
    """The event's own time, exact and with its zone, unlike the header's."""
    value = pairs.fields.get("UNIFIutcTime", "")
    if "UNIFIutcTime" in pairs.repeated or _UTC_TIME.fullmatch(value) is None:
        return None
    try:
        stamp = datetime.fromisoformat(value)
        stamp.astimezone(UTC)  # as a consumer would
    except (ValueError, OverflowError):
        return None
    return stamp
