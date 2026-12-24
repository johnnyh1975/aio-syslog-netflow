"""The packets a Linux firewall logs: EdgeRouter (EdgeOS), VyOS, DD-WRT and
hosts with ufw, firewalld, Shorewall or rules of their own.

The kernel writes them all, behind the rule's log prefix::

    kernel: [WAN_LOCAL-default-D]IN=eth0 OUT= MAC=... SRC=... DST=... LEN=60 ...
    kernel: [ 1234.567890] [UFW BLOCK] IN=ens3 OUT= MAC=... SRC=... DST=... LEN=60 ...

The packet is read by :mod:`.._netfilter`. The kernel does not say what
became of it, so ``action`` comes from the prefix (sources in
docs/references.md):

- **A label** in square brackets, EdgeOS and VyOS: chain, rule and the first
  letter of the action. ``R`` is reject; VyOS writes it for "return" too.
  Letters of actions that decide nothing (jump, continue, queue, ...) give
  no ``action``, and neither do labels of NAT rules, which have no letter.
- **A word**, everywhere else: ``DROP``, ``[UFW BLOCK]``,
  ``filter_IN_public_REJECT``. The last word decides if it is one of
  ``_WORDS``, as the tools write the verdict there; otherwise it takes one
  verdict in the prefix and no second one that differs.

Any other prefix gives a line without ``action``: whoever wrote the rule
knows what it means.

Only the kernel's own lines are read. Other programs log text that strangers
choose, and such text can hold a whole packet.
"""

from __future__ import annotations

import re
from datetime import tzinfo
from typing import Final

from .._netfilter import PACKET, read_packet
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError

_PROGRAM: Final = re.compile(r"\Akernel(?:\[\d{1,10}\])?: ", re.ASCII)

#: ``WAN_LOCAL-default-D``, ``ipv4-FWD-filter-10-A``, ``STATE-POLICY-INV-D``.
#: EdgeOS shortens ``default`` where the chain's name is long.
_LABEL: Final = re.compile(
    r"\[(?P<chain>[^\s\[\]]{1,96})-(?P<rule_id>\d{1,6}|default|DEFLT|EST|INV|REL)"
    r"-(?P<action>[A-Z])\]",
    re.ASCII,
)
#: VyOS, ``DST-NAT-10``, ``SRC-NAT66-20-MASQ``, before 1.4 ``NAT-SRC-10``.
_NAT: Final = re.compile(
    r"\[(?P<chain>(?:STATIC-)?(?:DST|SRC)-NAT(?:66)?|NAT-(?:DST|SRC))"
    r"-(?P<rule_id>\d{1,6})(?:-(?:MASQ|EXCL))?\]",
    re.ASCII,
)
_LETTERS: Final = {"A": "allow", "D": "block", "R": "reject"}

_WORD: Final = re.compile(r"[A-Za-z]+", re.ASCII)
_WORDS: Final = {
    word: action
    for action, words in {
        "allow": ("accept", "accepted", "allow", "allowed", "pass", "passed"),
        "block": ("block", "blocked", "deny", "denied", "drop", "dropped"),
        "reject": ("reject", "rejected"),
    }.items()
    for word in words
}


def parse_linux_firewall(text: str, _zone: tzinfo) -> DeviceLine:
    """The fields of one logged packet.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    program = _PROGRAM.match(text)
    if program is not None:
        text = text[program.end() :]
        found = PACKET.match(text)
        if found is not None:
            pairs = Pairs()
            _prefix(pairs, found["prefix"].rstrip(" :"))
            return pairs.line(partial=read_packet(pairs, text[found.end() :]))
    raise ParseError("not a packet logged by a Linux firewall")


def _prefix(pairs: Pairs, prefix: str) -> None:
    label = _LABEL.fullmatch(prefix)
    nat = _NAT.fullmatch(prefix)
    if label is not None:
        pairs.add("action", _LETTERS.get(label["action"], ""))
    elif nat is None:
        pairs.add("action", _verdict(prefix))
    rule = label or nat
    if rule is not None:
        pairs.add("chain", rule["chain"])
        pairs.add("rule_id", rule["rule_id"])
    pairs.add("rule_description", prefix)


def _verdict(prefix: str) -> str:
    words = [_WORDS.get(word.lower(), "") for word in _WORD.findall(prefix)]
    if words and words[-1]:
        return words[-1]
    found = set(words) - {""}
    return found.pop() if len(found) == 1 else ""
