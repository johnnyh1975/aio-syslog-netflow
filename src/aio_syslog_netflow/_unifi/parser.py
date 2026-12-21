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
- The rest is Linux's own format, read by :mod:`.._netfilter`.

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
from typing import Final

from .._netfilter import read_packet
from .._parsed import MAX_PAIRS, DeviceLine, Pairs
from ..errors import ParseError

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
    pairs = Pairs()
    _label(pairs, label)
    if text.startswith(_DESCRIPTION):
        # Its text is the user's; the first quote with IN= behind it ends it.
        end = text.find(_DESCRIPTION_END)
        if end < 0:
            pairs.add("rule_description", text[len(_DESCRIPTION) :].rstrip('"'))
            return pairs.line(partial=True)
        pairs.add("rule_description", text[len(_DESCRIPTION) : end])
        text = text[end + 2 :]
    return pairs.line(partial=read_packet(pairs, text))


def _label(pairs: Pairs, label: str) -> None:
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


# --- CEF events -------------------------------------------------------------------


def _event(head: re.Match[str], text: str) -> DeviceLine:
    pairs = Pairs()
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


def _complete(pairs: Pairs) -> None:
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


def _time(pairs: Pairs) -> datetime | None:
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
