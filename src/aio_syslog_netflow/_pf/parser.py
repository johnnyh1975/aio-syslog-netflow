"""filterlog lines: the packet filter log of pfSense and OPNsense.

Both systems run a small program, ``filterlog``, that reads the packets
pf logs and writes one comma-separated line for each to syslog. The
layout below is read from the two programs' source, which each project
publishes with a ``description.txt`` (see docs/references.md); no line
here was checked on a device.

The line has no field names. Its start is the same for every packet::

    rule number, sub rule number, anchor, rule id, interface, reason,
    action, direction, IP version

then come the fields of the IP version, then those of the protocol. What
differs between the two systems, or is easy to misread in the source:

- The fourth field is the rule's tracker number on pfSense and its label
  on OPNsense (32 hex digits, or a UUID). ``0`` means there is none.
- IPv4 has the protocol's number before its name, IPv6 after it. The
  names differ in spelling (``tcp``, ``TCP``), the numbers do not, so the
  number decides how the rest is read.
- CARP: the source writes advskew before advbase (Netgate's page lists
  them the other way round).
- ICMP on pfSense: the length of the IP payload follows the last field
  without a comma, so sequence number 1 of a ping of 64 bytes reads
  ``164``. It is taken off where the line's own length confirms it (an
  IPv4 header without options); elsewhere the last field is left out.
- OPNsense writes ``datalength=`` for every protocol but TCP, UDP and
  CARP; pfSense writes IPv6 extension headers as a list of their own, and
  the ports behind them at its end, without the protocol.
- A reason, action or direction pfSense has no word for is the text
  ``unkn(%u)``: its source prints the format, not the number. Its Match
  rules have such an action.
- A packet shorter than its header says puts a note in the place of the
  next field.
"""

from __future__ import annotations

import re
from datetime import tzinfo
from types import MappingProxyType
from typing import Final

from .._parsed import DeviceLine
from ..errors import ParseError

_UNKNOWN = r"(?:unkn\(%u\)|unknown\(\d{1,10}\))"  # pfSense, OPNsense
#: The part every line has, behind the program's name; behind any other
#: name it is not read. The lengths are generous: pf's own limits are
#: 16 characters for an interface, 64 for a label, 1,024 for an anchor.
_HEAD: Final = re.compile(
    r"(?:filterlog(?:\[\d{1,10}\])?: ?)?+"
    r"(?P<rule_number>\d{0,10}),(?P<sub_rule_number>\d{0,10}),(?P<anchor>[^,]{0,1024}),"
    r"(?P<rule_id>[^,]{0,64}),(?P<interface>[^,\s]{1,64}),"
    rf"(?P<reason>[a-z-]{{1,32}}|{_UNKNOWN}),(?P<action>[a-z-]{{1,32}}|{_UNKNOWN}),"
    rf"(?P<direction>in/out|in|out|{_UNKNOWN}),(?P<ip_version>\d{{1,2}})(?:,|\Z)",
    re.ASCII,
)
#: More than any line holds; what is beyond stays in the last part.
_MAX_PARTS: Final = 64

_IPV4: Final = (
    "tos",
    "ecn",
    "ttl",
    "ip_id",
    "ip_offset",
    "ip_flags",
    "protocol_id",
    "protocol",
    "length",
    "src_ip",
    "dst_ip",
)
_IPV6: Final = (
    "traffic_class",
    "flow_label",
    "hop_limit",
    "protocol",
    "protocol_id",
    "length",
    "src_ip",
    "dst_ip",
)
_TCP: Final = (
    "src_port",
    "dst_port",
    "data_length",
    "tcp_flags",
    "tcp_seq",
    "tcp_ack",
    "tcp_window",
    "tcp_urgent",
    "tcp_options",
)
_PORTS: Final = ("src_port", "dst_port", "data_length")
#: Fields by protocol number: TCP, UDP, SCTP (pfSense), CARP.
_BY_PROTOCOL: Final = {
    "6": _TCP,
    "17": _PORTS,
    "132": _PORTS,
    "112": (
        "carp_type",
        "carp_ttl",
        "carp_vhid",
        "carp_version",
        "carp_advskew",
        "carp_advbase",
    ),
}
_ICMP: Final = "1"
_SCTP: Final = "132"
#: ICMP messages that carry an identifier and a sequence number.
_ICMP_WITH_ID: Final = frozenset({"request", "reply", "tstamp", "tstampreply"})
#: The lifetime follows the name without a comma.
_ROUTER_ADVERTISEMENT: Final = re.compile(r"(routeradv)(\d[\d:]{0,15})", re.ASCII)
#: How a note about a broken packet starts, where a field was due.
_NOTES: Final = (
    "truncated-ip",
    "error=",
    "errormsg=",
    "bad-hlen=",
    "bad-len=",
    "[|ip]",
    "IP(truncated-ip",
)
_DATA_LENGTH: Final = "datalength="
_NO_RULE: Final = "4294967295"  # -1, as pfSense writes "no rule"


def parse_filterlog(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one filterlog line; empty ones are left out.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    head = _HEAD.match(text)
    if head is None:
        raise ParseError("not a filterlog line")
    fields = {name: value for name, value in head.groupdict().items() if value}
    if fields.get("rule_id") == "0":
        del fields["rule_id"]
    if fields.get("rule_number") == _NO_RULE:
        del fields["rule_number"]
    # Under the names other parsers use, beside filterlog's own.
    if fields["direction"] in ("in", "out"):
        fields[f"{fields['direction']}_interface"] = fields["interface"]
    partial = _packet(fields, text[head.end() :].rstrip(" \t\r\n\0"))
    return DeviceLine(MappingProxyType(fields), partial)


def _packet(fields: dict[str, str], text: str) -> bool:
    """Add what the line says of the packet; True if it ends too early."""
    version = fields["ip_version"]
    if version not in ("4", "6"):
        return False  # what filterlog writes then is no such packet's
    parts = text.split(",", _MAX_PARTS)
    notes = 0
    while notes < len(parts) and parts[notes].lstrip().startswith(_NOTES):
        notes += 1
    if notes:
        fields["error"] = ",".join(part.strip() for part in parts[:notes])
        parts = parts[notes:]
        if parts in ([], [""]):
            return False  # the note is all there is to say
    names = _IPV4 if version == "4" else _IPV6
    _add(fields, names, parts)
    if " " in fields.get("src_ip", "") + fields.get("dst_ip", ""):
        # The start of an IPv6 address was read as a program's name.
        raise ParseError("not a filterlog line")
    rest = parts[len(names) :]
    # A comma follows the last address, so a line without one was cut.
    return not rest or _payload(fields, rest)


def _payload(fields: dict[str, str], parts: list[str]) -> bool:
    """Add the protocol's fields; True if the line ends too early."""
    if parts == [""]:
        return False  # a later fragment, or a protocol with nothing to add
    protocol = fields.get("protocol_id", "")
    first = parts[0]
    if first.startswith(_DATA_LENGTH):
        _add(fields, ("data_length",), [first.removeprefix(_DATA_LENGTH)])
        return False
    if first.startswith(_NOTES):
        _note(fields, parts)
        return False
    if protocol == _SCTP and fields["ip_version"] == "6":
        # pfSense goes on with more of the packet, without a comma between.
        _add(fields, _PORTS[:2], parts)
        return len(parts) < len(_PORTS)
    names = _BY_PROTOCOL.get(protocol)
    if names is not None:
        for at, part in enumerate(parts):
            if part.startswith(_NOTES):  # a TCP header that breaks off
                _note(fields, parts[at:])
                _add(fields, names[:at], parts)
                return False
        _add(fields, names, parts)
        return len(parts) < len(names)
    if protocol == _ICMP and fields["ip_version"] == "4":
        return _icmp(fields, parts)
    _add(fields, ("protocol_data",), [",".join(parts).rstrip(",")])
    return False


def _icmp(fields: dict[str, str], parts: list[str]) -> bool:
    """pfSense's ICMP fields; True if the last one cannot be read."""
    unread = False
    length = fields.get("length", "")
    # The payload's length: 20 bytes less than the packet's.
    glued = str(int(length) - 20) if re.fullmatch(r"\d{1,5}", length, re.ASCII) else ""
    cut = parts[0] in _ICMP_WITH_ID and len(parts) < 3  # noqa: PLR2004 -- name, id, sequence
    if glued and parts[-1].endswith(glued) and not cut:
        parts = [*parts[:-1], parts[-1].removesuffix(glued)]
    else:
        parts = parts[:-1]
        unread = True
    if not parts:
        return unread
    kind, rest = parts[0], parts[1:]
    advertisement = _ROUTER_ADVERTISEMENT.fullmatch(kind)
    if advertisement is not None:
        kind, rest = advertisement[1], [advertisement[2], *rest]
    _add(fields, ("icmp_message",), [kind])
    if kind in _ICMP_WITH_ID:
        _add(fields, ("icmp_id", "icmp_seq"), [part.strip() for part in rest])
        rest = rest[2:]
    data = ",".join(rest).strip(" ,")
    if data:
        fields["icmp_data"] = data
    return unread


def _note(fields: dict[str, str], parts: list[str]) -> None:
    """Behind a note about the IP header, if there was one."""
    note = ",".join(parts).rstrip(",")
    fields["error"] = f"{fields['error']},{note}" if "error" in fields else note


def _add(fields: dict[str, str], names: tuple[str, ...], parts: list[str]) -> None:
    for name, value in zip(names, parts, strict=False):
        if value:
            fields[name] = value
