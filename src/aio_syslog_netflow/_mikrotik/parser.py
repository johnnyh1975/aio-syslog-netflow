"""MikroTik lines: the log of RouterOS, in each format it can send.

A log entry has topics and a message (docs/mikrotik.md, sources in
docs/references.md)::

    firewall,info drop-in input: in:ether1 out:(unknown 0), connection-state:new ...

A logging action sends it (``remote-log-format``, RouterOS 7.18):

- ``default``: just that, with no header at all;
- ``syslog``: behind an RFC 3164 header, without the topics unless
  ``add-topics-string`` is on;
- ``cef``: in the Common Event Format, with the topics as the event's
  name and ``=`` escaped in the message.

The header's reader takes a first word with a colon for a program's name:
``input: in:ether1 ...`` or the first byte of a MAC address. The listener
puts it back in front of the text (``Parser._whole``).

What a stranger chooses can be part of a message: the user of a failed
login, a DHCP client's name. Each pattern is anchored to the words
RouterOS writes around it, and those that such a name could fill come
first. Where a line has topics, a pattern also needs the right one;
without them, what a client names itself is told from a changed setting by
the MAC address before it. The firewall's line begins with the user's own
prefix, so it goes last.
"""

from __future__ import annotations

import re
from datetime import tzinfo
from ipaddress import ip_address
from typing import Final

from .. import _cef as cef
from .._netfilter import flag_letters
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError

_CEF: Final = cef.header("MikroTik")
#: Always more than one: a subject and a severity. A relay may have put a
#: program's name in front.
_TOPICS: Final = re.compile(
    r"\A(?:[^\s:,]{1,48}: )?([a-z0-9-]{1,32}(?:,[a-z0-9-]{1,32}){1,9}):? ", re.ASCII
)
#: One of these is among them; other words with commas are a rule's prefix.
_SEVERITIES: Final = frozenset({"critical", "error", "warning", "info", "debug", "packet", "raw"})
#: "02:00:..." read as a program called "02".
_SPLIT_MAC: Final = re.compile(
    r"\A([0-9A-Fa-f]{2}): (?=[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){4}@)", re.ASCII
)

_MAC = r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}"
#: Names of interfaces and DHCP servers are the user's and may hold spaces.
_NAME = r"[^\n]{1,64}?"
#: Without what stands in other messages before a name a stranger chose.
_DHCP_SERVER = r"(?P<dhcp_server>[^\n:,]{1,64}?)"
#: The wifi package adds the network's name: ``wifi1(Home)``.
_RADIO = r"{interface}>[^\n,]{{1,64}}?)(?:\({ssid}[^\n]{{1,32}}?)\))?"
_TO_RADIO = _RADIO.format(interface="(?P<interface", ssid="(?P<ssid>")
_FROM_RADIO = _RADIO.format(interface="(?P<from_interface", ssid="(?:")
#: ``local`` is the router's own console, which has no address.
_FROM_ADDRESS = r"from (?P<source>\S{1,64}) via (?P<service>(?!local\Z)\S{1,32})"
#: Who asks for a VPN, in brackets: an address, or the name of an interface.
_CLIENT = r"(?P<source>(?=[^<>\n]{0,45}[.:])[0-9A-Fa-f.:]{2,45})"
_BY = r"(?P<changed_by>\S{1,255})(?: \((?P<command>.*)\))?"

#: The topic a line must have if it has any, and its patterns by event.
_MESSAGES: Final = tuple(
    (topics, event, re.compile(pattern, re.ASCII | re.DOTALL))
    for topics, event, pattern in (
        # The last "from" is RouterOS's own, whatever a user name holds.
        (
            {"system"},
            "login_failed",
            rf"login failure for user (?P<user>.*) {_FROM_ADDRESS}",
        ),
        # On the router's own console.
        (
            {"system"},
            "login_failed",
            r"login failure for user (?P<user>.*) via (?P<service>local)",
        ),
        (
            {"system"},
            "login",
            rf"user (?P<user>.{{1,255}}) logged in {_FROM_ADDRESS}",
        ),
        ({"system"}, "login", r"user (?P<user>.{1,255}) logged in via (?P<service>local)"),
        (
            {"system"},
            "logout",
            rf"user (?P<user>.{{1,255}}) logged out {_FROM_ADDRESS}",
        ),
        ({"system"}, "logout", r"user (?P<user>.{1,255}) logged out via (?P<service>local)"),
        (
            {"system"},
            "syn_flood",
            r"possible SYN flooding on tcp port (?P<dst_port>\d{1,5})",
        ),
        # "to" in some versions, "for" in others.
        (
            {"dhcp"},
            "dhcp_",
            rf"{_DHCP_SERVER} (?P<what>assigned|deassigned) (?P<client_ip>[0-9.]{{7,15}})"
            rf" (?:for|to|from) (?P<client_mac>{_MAC})(?: (?P<client_name>.*))?",
        ),
        (
            {"dhcp"},
            "dhcp_offer_failed",
            rf"{_DHCP_SERVER} offering lease (?P<client_ip>[0-9.]{{7,15}})"
            rf" for (?P<client_mac>{_MAC}) without success",
        ),
        (
            {"dhcp"},
            "dhcp_unknown_server",
            rf"dhcp alert on (?P<interface>{_NAME}): discovered unknown dhcp server,"
            rf" mac (?P<src_mac>{_MAC}), ip (?P<src_ip>[0-9.]{{7,15}})",
        ),
        (
            {"interface"},
            "link_",
            rf"(?P<interface>{_NAME}) link (?P<what>up|down)(?: \(speed (?P<link_speed>[^()]*)\))?",
        ),
        (
            {"wireless", "wifi", "caps"},
            "wifi_",
            rf"(?P<client_mac>{_MAC})@{_TO_RADIO}:? (?P<what>connected|disconnected)"
            r"(?:, (?P<reason>.*?))??(?:, signal strength (?P<signal_strength>-?\d{1,3}))?",
        ),
        (
            {"wireless", "wifi", "caps"},
            "wifi_roamed",
            rf"(?P<client_mac>{_MAC})@{_FROM_RADIO} roamed to (?P=client_mac)@"
            rf"{_TO_RADIO}(?:, signal strength (?P<signal_strength>-?\d{{1,3}}))?",
        ),
        # Never a MAC address before "by": that is a DHCP client's name.
        (
            {"system"},
            "config_change",
            rf"(?P<object>[^\n:]{{1,100}}?) "
            rf"(?P<change>added|changed|moved|removed|scheduled) by {_BY}",
        ),
        (
            {"system"},
            "config_change",
            rf"(?P<change>changed) (?P<object>[^\n:]{{1,100}}?) by {_BY}",
        ),
        # A user of the VPN or PPPoE server. No colon: a DHCP client's name
        # stands behind its MAC address.
        (
            {"ppp"},
            "vpn_connected",
            r"(?P<user>[^\n:]{1,255}) logged in, (?P<tunnel_ip>[0-9A-Fa-f.:]{2,45})"
            r"(?: from (?P<source>\S{1,64}))?",
        ),
        # Seconds, bytes and packets in both directions.
        (
            {"ppp"},
            "vpn_disconnected",
            r"(?P<user>[^\n:]{1,255}) logged out, (?P<duration>\d{1,12})(?: \d{1,20}){4}"
            r"(?: from (?P<source>\S{1,64}))?",
        ),
        (
            {"ppp"},
            "vpn_login_failed",
            rf"(?:<(?:{_CLIENT}|[^<>\n]{{1,64}})>: )?user (?P<user>.*) authentication failed",
        ),
        (
            {"ppp", "ovpn"},
            "vpn_login_failed",
            rf"<(?:{_CLIENT}|[^<>\n]{{1,64}})>: disconnected "
            r"<user (?P<user>.*) authentication failed>",
        ),
        (
            {"system"},
            "restart",
            r"router (?:was )?rebooted(?: (?P<reason>(?:without|by) [^\n]{1,256}))?",
        ),
    )
)
#: The server a user of ``ppp`` came to, by its topic.
_VPNS: Final = ("l2tp", "ovpn", "pppoe", "pptp", "sstp")
#: ``web:admin@192.0.2.10/action:228``: how, who and from where. A user's
#: name may hold ``@``, so the last one counts.
_CHANGED_BY: Final = re.compile(
    r"\A(?:(?P<service>[^\s:@]{1,64}):)?(?P<user>[^\s:/]{1,255})@(?P<source>[^\s/@]{1,64})(?:/\S*)?",
    re.ASCII,
)

#: Not a script, ``dhcp-lease/script:name``.
_USER: Final = re.compile(r"[^\s:/]{1,255}", re.ASCII)

# --- the firewall's line, part by part --------------------------------------------

#: The user's prefix, then the chain, which only these can follow.
_CHAIN: Final = re.compile(
    r"(?<!\S)(?P<chain>[^\s:]{1,64}+): "
    r"(?=in:|connection-(?:mark|state):|packet-mark:|src-mac|eth-proto |proto )",
    re.ASCII,
)
#: ``[2001:db8::1]:53``, ``192.0.2.1:53`` or an address alone.
_END = r"(?:\[[0-9A-Fa-f:.]{2,45}\]:\d{1,5}|[0-9A-Fa-f:.]{2,45})"
#: In this order; each may be missing. ``dst-mac`` and ``eth-proto`` are the
#: bridge filter's, which names the protocol without ``proto``.
_PARTS: Final = tuple(
    re.compile(pattern, re.ASCII)
    for pattern in (
        r"in:(?P<in_interface>[^\n]{1,64}?) out:(?P<out_interface>[^\n]{1,64}?)(?:, |\Z)",
        r"connection-mark:(?P<connection_mark>[^\s,]{1,64})(?:,? |\Z)",
        r"connection-state:(?P<connection_state>[a-z]{1,32}(?:,[a-z]{1,32}){0,8})(?:,? |\Z)",
        rf"src-mac:? (?P<src_mac>{_MAC})(?:, |\Z)",
        rf"dst-mac:? (?P<dst_mac>{_MAC})(?:, |\Z)",
        r"eth-proto (?P<ether_type>[0-9A-Fa-f]{4})(?:, |\Z)",
        r"(?:proto |(?=[A-Z]{2,12}[ ,]))(?P<protocol>[^\s,()]{1,32})"
        r"(?: \((?P<details>[^()\n]{0,64})\))?(?:, |\Z)",
        rf"(?P<source>{_END})->(?P<destination>{_END})(?:, |\Z)",
        r"NAT (?P<nat>[^\s,]{1,256})(?:, |\Z)",
        r"prio (?P<priority>\d{1,3}->\d{1,3})(?:, |\Z)",
        r"len (?P<length>\d{1,6})\Z",
    )
)
#: Parts between them that this parser does not know are passed over.
_UNKNOWN: Final = re.compile(r"[^\s,]{1,64}+,? ", re.ASCII)
_MAX_UNKNOWN: Final = 16
_IP: Final = frozenset({"", "0800", "86dd"})
#: No interface: the router itself.
_NO_INTERFACE: Final = frozenset({"(unknown 0)", "(none)"})
_ICMP: Final = re.compile(r"type (\d{1,3}), code (\d{1,3})", re.ASCII)
#: Source NAT: ``(old->new)->destination``, which may be a pair too.
_SOURCE_NAT: Final = re.compile(rf"\({_END}->({_END})\)->(?:{_END}|\({_END}->{_END}\))", re.ASCII)


def parse_mikrotik(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one log entry.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for a line that
    has neither topics nor a message this module knows.
    """
    text = text.rstrip(" \t\r\n\0")
    pairs = Pairs()
    partial = False
    event = _CEF.match(text)
    if event is not None:
        cef.add_header(pairs, event)
        partial = cef.add_pairs(pairs, text[event.end() :])
        _cef_names(pairs)
        topics, text = pairs.fields.get("topics", ""), pairs.fields.get("message", "")
    else:
        text = _SPLIT_MAC.sub(r"\1:", text)
        found = _TOPICS.match(text)
        topics = ""
        if found is not None and not _SEVERITIES.isdisjoint(found[1].split(",")):
            topics = found[1]
            text = text[found.end() :]
            pairs.add("topics", topics)
    known = _message(text, frozenset(topics.split(",")) if topics else None)
    if known is not None:
        # CEF's own pairs win: a value there is told from text by its escapes.
        for name, value in known[0].items():
            pairs.fields.setdefault(name, value)
        return pairs.line(partial=partial or known[1])
    if not topics:
        raise ParseError("not a RouterOS message this parser reads")
    if text:
        pairs.fields.setdefault("message", text)
    return pairs.line(partial=partial)


def _cef_names(pairs: Pairs) -> None:
    fields = pairs.fields
    for old, new in (("event_name", "topics"), ("application", "service"), ("duser", "user")):
        if old in fields:
            fields[new] = fields.pop(old)
        if old in pairs.repeated:
            pairs.repeated.remove(old)
            pairs.repeated.add(new)
    _no_interface(fields)


def _message(text: str, topics: frozenset[str] | None) -> tuple[dict[str, str], bool] | None:
    """The fields of a message and whether it was cut short, or None."""
    for wanted, event, pattern in _MESSAGES:
        if topics is not None and topics.isdisjoint(wanted):
            continue
        found = pattern.fullmatch(text)
        if found is not None:
            fields = {"event": event}
            fields |= {name: value for name, value in found.groupdict().items() if value}
            fields["event"] += fields.pop("what", "")
            if _origin(fields):
                if event.startswith("vpn_") and topics is not None:
                    fields |= [("vpn", name) for name in _VPNS if name in topics]
                return fields, False
    if topics is None or "firewall" in topics:
        return _firewall(text)
    return None


def _origin(fields: dict[str, str]) -> bool:
    """Name where a login or a change came from. False if that is no
    address, so the line is not what it looked like."""
    changed_by = fields.get("changed_by", "")
    by = _CHANGED_BY.fullmatch(changed_by)
    if by is not None and _source(fields, by["source"]):
        fields |= {name: by[name] for name in ("service", "user") if by[name]}
    elif _USER.fullmatch(changed_by):  # versions that name only the user
        fields["user"] = changed_by
    elif by is not None:
        return False
    source = fields.pop("source", "")
    return not source or _source(fields, source)


def _source(fields: dict[str, str], source: str) -> bool:
    if re.fullmatch(_MAC, source):  # WinBox and telnet reach a router without IP
        fields["src_mac"] = source
        return True
    try:
        fields["src_ip"] = str(ip_address(source))
    except ValueError:
        return False
    return True


def _firewall(text: str) -> tuple[dict[str, str], bool] | None:
    found = _CHAIN.search(text)
    if found is None:
        return None
    fields = {"rule_description": text[: found.start()].rstrip(" ,:"), "chain": found["chain"]}
    fields |= _parts(text, found.end())
    _no_interface(fields)
    _protocol(fields, fields.pop("details", ""))
    for side, name in (("source", "src"), ("destination", "dst")):
        _endpoint(fields, name, fields.pop(side, ""))
    translated = _SOURCE_NAT.fullmatch(fields.get("nat", ""))
    if translated is not None:
        _endpoint(fields, "nat_src", translated[1])
    # Every line ends in its length, and every IP packet has addresses.
    ether_type = fields.get("ether_type", "")
    partial = "length" not in fields or (not fields["src_ip"] and ether_type.lower() in _IP)
    if ether_type:
        fields["ether_type"] = f"0x{ether_type}"
    return {name: value for name, value in fields.items() if value}, partial


def _parts(text: str, at: int) -> dict[str, str]:
    fields: dict[str, str] = {}
    unknown = 0
    left = list(_PARTS)
    while left:
        for number, part in enumerate(left):
            match = part.match(text, at)
            if match is not None:
                fields |= {name: value for name, value in match.groupdict().items() if value}
                del left[: number + 1]
                break
        else:
            match = _UNKNOWN.match(text, at)
            unknown += 1
            if match is None or unknown > _MAX_UNKNOWN:
                break
        at = match.end()
    return fields


def _no_interface(fields: dict[str, str]) -> None:
    for name in ("in_interface", "out_interface"):
        if fields.get(name) in _NO_INTERFACE:
            del fields[name]


def _protocol(fields: dict[str, str], details: str) -> None:
    icmp = _ICMP.fullmatch(details)
    if icmp is not None:
        fields["icmp_type"], fields["icmp_code"] = icmp.groups()
    elif details:
        fields["tcp_flags"] = flag_letters(details.split(","))


def _endpoint(fields: dict[str, str], name: str, value: str) -> None:
    """``192.0.2.1:53``, ``[2001:db8::1]:53`` or an address alone."""
    if value.startswith("["):
        address, _, port = value[1:].partition("]:")
    elif value.count(":") == 1:
        address, _, port = value.partition(":")
    else:
        address, port = value, ""
    fields[f"{name}_ip"] = address
    fields[f"{name}_port"] = port
