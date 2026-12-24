"""What a Linux firewall logs: EdgeRouter (EdgeOS), VyOS, DD-WRT and hosts
with ufw, firewalld, Shorewall or rules of their own. Packets first, then SSH
logins (:mod:`.._sshd`), VPN clients and tunnels (:mod:`.._vpn`), links and
programs killed for want of memory (:mod:`.._linux_kernel`), high availability
(keepalived) and, on EdgeOS and VyOS, changed settings.

The kernel writes the packets, behind the rule's log prefix::

    kernel: [WAN_LOCAL-default-D]IN=eth0 OUT= MAC=... SRC=... DST=... LEN=60 ...
    kernel: [ 1234.567890] [UFW BLOCK] IN=ens3 OUT= MAC=... SRC=... DST=... LEN=60 ...

The packet is read by :mod:`.._netfilter`. The kernel does not say what
became of it, so ``action`` comes from the prefix (sources in
docs/references.md):

- **A label** in square brackets, EdgeOS and VyOS: chain, rule and the first
  letter of the action. ``R`` is reject; VyOS writes it for "return" too.
  Letters of actions that decide nothing (jump, continue, queue, ...) give
  no ``action``, and neither do labels of NAT rules and policy routes, which
  have no letter.
- **A word**, everywhere else: ``DROP``, ``[UFW BLOCK]``,
  ``filter_IN_public_REJECT``. The last word decides if it is one of
  ``_WORDS``, as the tools write the verdict there; otherwise it takes one
  verdict in the prefix and no second one that differs.

Any other prefix gives a line without ``action``: whoever wrote the rule
knows what it means.

A packet is read only from the kernel, a login only from ``sshd``, and so on.
Other programs log text that strangers choose, and such text can hold a whole
packet.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from datetime import tzinfo
from typing import Final

from .. import _linux_kernel, _sshd, _vpn
from .._netfilter import PACKET, read_packet
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError

_PROGRAM: Final = re.compile(
    r"\A(?P<name>kernel|commit|sshd(?:-session|-auth)?|openvpn|charon(?:-systemd)?"
    r"|ipsec|Keepalived_vrrp)"
    # VyOS names the interface, systemd's unit may name the connection.
    r"(?:(?<=openvpn)-[\w.@-]{1,64})?(?:\[\d{1,10}\])?: ",
    re.ASCII,
)
#: keepalived, vrrp.c and vrrp_scheduler.c; before 2.0
#: ``VRRP_Instance(VI_1)``, with a colon or ``Now in`` for some changes.
_VRRP: Final = re.compile(
    r"(?:VRRP_Instance)?\((?P<vrrp_instance>[^\n]{1,128})\):? (?:[Ee]ntering|Now in) "
    r"(?P<ha_state>MASTER|BACKUP|FAULT) (?:STATE|state)(?: \([^()\n]{1,64}\))?",
    re.ASCII,
)
#: vyatta-log-commit.pl, on EdgeOS and VyOS.
_COMMIT: Final = re.compile(
    r"Successful change to active configuration by user (?P<user>\S{1,256}) on \S{1,64}", re.ASCII
)

#: ``WAN_LOCAL-default-D``, ``ipv4-FWD-filter-10-A``, ``STATE-POLICY-INV-D``.
#: EdgeOS shortens ``default`` where the chain's name is long.
_LABEL: Final = re.compile(
    r"\[(?P<chain>[^\s\[\]]{1,96})-(?P<rule_id>\d{1,6}|default|DEFLT|EST|INV|REL)"
    r"-(?P<action>[A-Z])\]",
    re.ASCII,
)
#: VyOS, ``DST-NAT-10``, ``SRC-NAT66-20-MASQ``, before 1.4 ``NAT-SRC-10``,
#: and what no rule of a policy route matched, ``ipv4-<name>-default``.
_NO_ACTION: Final = re.compile(
    r"\[(?:(?P<nat>(?:STATIC-)?(?:DST|SRC)-NAT(?:66)?|NAT-(?:DST|SRC))"
    r"-(?P<nat_rule>\d{1,6})(?:-(?:MASQ|EXCL))?"
    r"|(?P<route>ipv[46]-[^\s\[\]]{1,64})-(?P<default>default))\]",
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
    """The fields of one logged packet, or of one line of a program above.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    text = text.rstrip(" \t\r\n\0")
    program = _PROGRAM.match(text)
    if program is not None:
        for read in _READERS[program["name"]]:
            line = read(text[program.end() :])
            if line is not None:
                return line
    raise ParseError("not a line of a Linux firewall this parser reads")


def _packet(text: str) -> DeviceLine | None:
    found = PACKET.match(text)
    if found is None:
        return None
    pairs = Pairs()
    _prefix(pairs, found["prefix"].rstrip(" :"))
    return pairs.line(partial=read_packet(pairs, text[found.end() :]))


def _commit(text: str) -> DeviceLine | None:
    found = _COMMIT.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    pairs.add("event", "config_change")
    pairs.add("user", found["user"])
    return pairs.line(partial=False)


def _vrrp(text: str) -> DeviceLine | None:
    found = _VRRP.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    pairs.add("event", "ha_state")
    for name, value in found.groupdict().items():
        pairs.add(name, value)
    return pairs.line(partial=False)


def _prefix(pairs: Pairs, prefix: str) -> None:
    label = _LABEL.fullmatch(prefix)
    other = _NO_ACTION.fullmatch(prefix)
    if label is not None:
        pairs.add("action", _LETTERS.get(label["action"], ""))
        pairs.add("chain", label["chain"])
        pairs.add("rule_id", label["rule_id"])
    elif other is not None:
        pairs.add("chain", other["nat"] or other["route"])
        pairs.add("rule_id", other["nat_rule"] or other["default"])
    else:
        pairs.add("action", _verdict(prefix))
    pairs.add("rule_description", prefix)


def _verdict(prefix: str) -> str:
    words = [_WORDS.get(word.lower(), "") for word in _WORD.findall(prefix)]
    if words and words[-1]:
        return words[-1]
    found = set(words) - {""}
    return found.pop() if len(found) == 1 else ""


_READERS: Final[dict[str, tuple[Callable[[str], DeviceLine | None], ...]]] = {
    "kernel": (_packet, _linux_kernel.read_link, _linux_kernel.read_memory),
    "commit": (_commit,),
    "openvpn": (_vpn.read_openvpn,),
    "charon": (_vpn.read_ipsec,),
    "charon-systemd": (_vpn.read_ipsec,),
    "ipsec": (_vpn.read_ipsec,),
    "Keepalived_vrrp": (_vrrp,),
    **dict.fromkeys(_sshd.NAMES, (_sshd.read_login,)),
}
