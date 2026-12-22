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
- Some labels have a letter on both sides of the number,
  ``WAN_IN-B-4000000003-D``: the first is the verdict.
- A line behind any other program's name is refused: sshd and dnsmasq
  log text that strangers choose, a whole label or event included.
- The rest is Linux's own format, read by :mod:`.._netfilter`.

**Events** ("Activity Logging", a SIEM server) are in the Common Event
Format, ``CEF:0|Ubiquiti|UniFi Network|<version>|<id>|<name>|<severity>|``
and then ``key=value`` pairs:

- Values are not quoted and hold spaces, so a value runs to the next
  `` key=``. Names a device or guest picks for itself (a client's host
  name, a Wi-Fi network next door) are such values, and one that holds
  `` src=192.0.2.1`` reads as a pair of its own. UniFi writes these names
  more than once in most events, so a key that comes twice counts as
  repeated even with the same value. UniFi writes CEF's own keys before
  such a name, so one that first comes behind it counts as repeated too.
- Without the listener, which puts the program's name back, the text can
  start with the ``0``: the header's reader takes ``CEF`` for that name.
- UniFi OS, the console's own system, sends ``CEF:0|Ubiquiti|UniFi
  OS|<version>|<name>|<severity>|``: a part less, so no number.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, tzinfo
from ipaddress import ip_address
from typing import Final

from .. import _cef as cef
from .._netfilter import read_packet
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError

#: The host name again, and the kernel's name. No other program's: sshd and
#: dnsmasq log names that strangers choose.
_LEAD = r"(?:[^\s\[|:]{1,255}+[ \t]++)?+(?:kernel:[ \t]++)?+"
_LABEL: Final = re.compile(
    rf"\A{_LEAD}(?:\[ {{0,12}}\d{{1,12}}\.\d{{1,9}}\][ \t]*+)?"
    r"\[(?P<label>[^\s\[\]]{1,128}+)\][ \t]*+",
    re.ASCII,
)
_DESCRIPTION: Final = 'DESCR="'
_DESCRIPTION_END: Final = '" IN='
_CEF: Final = cef.header("Ubiquiti", _LEAD)
#: UniFi OS, the console's own system, leaves out one part of the header.
_OS_CEF: Final = cef.header(
    "Ubiquiti", _LEAD, r"(UniFi OS)\|([^|\\]{1,64})\|([^|\\]{1,128})\|(\d{1,2})\|"
)
_OS_HEADER: Final = ("product", "product_version", "event_name", "event_severity")
_UTC_TIME: Final = re.compile(
    r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?(?:Z|[+-]\d\d:\d\d)", re.ASCII
)

#: The letters in a label. ``RET`` leaves the rule set: it ends in what
#: the calling chain does next, for the built-in rules mostly an accept.
_ACTIONS: Final = {
    "A": "allow",
    "B": "block",
    "D": "block",
    "R": "reject",
    "RET": "return",
    "DNAT": "dnat",
}


_CEF_ACTIONS: Final = {"blocked": "block", "allowed": "allow"}
#: In the name of an event about blocked traffic ("Threat Detected and
#: Blocked", "Blocked by Firewall"); some versions send no ``act``.
_BLOCKED: Final = "Blocked"
_VERDICTS: Final = frozenset({"block", "reject"})
#: Ends of the keys whose value a device or a neighbour chooses.
_CHOSEN: Final = ("Hostname", "Alias", "wifiName")
#: CEF's own keys, ``msg`` aside: UniFi writes it last.
_BEFORE_NAMES: Final = frozenset(
    {
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "protocol",
        "action",
        "application",
        "count",
        "in_interface",
        "out_interface",
    }
)
#: Where an address stands too, or alone when an event has no ``src`` or ``dst``.
_ADDRESSES: Final = (
    ("src_ip", ("UNIFIsrcClientIp",)),
    ("dst_ip", ("UNIFIdstClientIp", "UNIFIdstDeviceIp")),
)


def parse_unifi(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one firewall line or CEF event.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    event = _OS_CEF.match(text) or _CEF.match(text)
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
    first, _, second = label.rpartition("-")
    if second in _ACTIONS and re.search(r"-[ABDR]-\d+\Z", first, re.ASCII):
        label = first  # a letter on both sides of the number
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
    cef.add_header(pairs, head, *((_OS_HEADER,) if head.re is _OS_CEF else ()))
    partial = cef.add_pairs(pairs, text)
    _complete(pairs)
    return pairs.line(partial=partial, timestamp=_time(pairs))


def _complete(pairs: Pairs) -> None:
    """Give ``action`` and the addresses their usual names where the event
    has them under UniFi's own, and mark what may be part of a name."""
    fields = pairs.fields
    named = False
    for name in fields:
        if named and name in _BEFORE_NAMES:
            pairs.repeated.add(name)
        named = named or name.endswith(_CHOSEN)
    if "action" in fields:
        fields["action"] = _CEF_ACTIONS.get(fields["action"], fields["action"])
    if _BLOCKED in fields.get("event_name", "") and fields.get("action") not in _VERDICTS:
        # The name stands in the header, where no device writes.
        if "action" in fields:
            pairs.repeated.add("action")
        fields["action"] = "block"
    for name, others in _ADDRESSES:
        found = [other for other in others if _is_address(fields.get(other, ""))]
        if not found:
            continue
        if name not in fields:
            fields[name] = fields[found[0]]
            if found[0] in pairs.repeated:
                pairs.repeated.add(name)
        elif fields[name] not in [fields[other] for other in found]:
            # One of the two may be part of a client's name.
            pairs.repeated.add(name)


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
