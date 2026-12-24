"""Logins that OpenSSH's ``sshd`` logs, on every system that runs it.

``auth.c``, ``auth_log()`` writes one line for each attempt::

    Accepted publickey for root from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:...
    Failed password for invalid user admin from 192.0.2.10 port 50122 ssh2

A stranger chooses the name of a user the system does not have, which may
hold spaces and look like the rest of the line; it reaches as far as it can.
Behind ``ssh2`` a certificate's ID stands, which its owner wrote, and the
names a client gives with a host's key. For a user the system has, the first
address is therefore sshd's own. For one it does not have, both ends may be
the stranger's: if the line then holds more than one address, it is read
without address and user. ``Failed none`` is no attempt: a client asks that way
which methods there are.

Where only keys are allowed, the first refused keys are not logged. What
remains is that the client gave up (``login_aborted``) or tried too often::

    Connection closed by authenticating user root 192.0.2.10 port 50122 [preauth]
"""

from __future__ import annotations

import re
from typing import Final

from ._parsed import DeviceLine, Pairs

#: What the program is called: one part for each connection since 9.8, one
#: for its login since 10.0.
NAMES: Final = ("sshd", "sshd-session", "sshd-auth")

_FROM = r"from (?P<src_ip>[0-9A-Fa-f:.]{2,45}(?:%\S{1,15})?) port (?P<src_port>\d{1,5})"
_METHOD = r"(?P<result>Accepted|Failed) (?P<method>[a-z-]{1,32}(?:/\S{1,64})?) for "
#: A key without anything of the client's behind it.
_KEY = (
    r"(?:: (?P<key_type>[A-Z0-9-]{1,32}) "
    r"(?P<key_fingerprint>[A-Z0-9]{1,16}:[A-Za-z0-9+/=:]{1,128}))?"
)
_ATTEMPT: Final = tuple(
    re.compile(pattern, re.ASCII | re.DOTALL)
    for pattern in (
        rf"{_METHOD}(?!invalid user )(?P<user>.*?) {_FROM} ssh2(?:{_KEY}|: [^\n]{{0,1024}})",
        rf"{_METHOD}invalid user (?P<user>.*) {_FROM} ssh2{_KEY}",
    )
)
#: The same with more behind the key.
_UNSURE: Final = re.compile(
    rf"{_METHOD}invalid user (?P<user>.*?) {_FROM} ssh2: (?P<rest>[^\n]{{0,1024}})",
    re.ASCII | re.DOTALL,
)
_ADDRESS: Final = re.compile(r" from [0-9A-Fa-f:.]{2,45}(?:%\S{1,15})? port \d", re.ASCII)
#: Written first for a user the system does not have; the only line of a
#: client that has no method the server offers. Without the port before 7.3.
_UNKNOWN_USER: Final = re.compile(
    r"Invalid user (?P<user>.*) from (?P<src_ip>[0-9A-Fa-f:.]{2,45}(?:%\S{1,15})?)"
    r"(?: port (?P<src_port>\d{1,5}))?",
    re.ASCII | re.DOTALL,
)
#: auth.c, auth_maxtries_exceeded() and allowed_user().
_REFUSED: Final = (
    re.compile(
        r"(?:error: )?(?P<reason>maximum authentication attempts exceeded) "
        rf"for (?:invalid user )?(?P<user>.*) {_FROM} ssh2(?: \[preauth\])?",
        re.ASCII | re.DOTALL,
    ),
    re.compile(
        r"User (?P<user>.*) from (?P<src_ip>[0-9A-Fa-f:.]{2,45}) "
        r"not allowed because (?P<reason>[^\n]{1,256})",
        re.ASCII | re.DOTALL,
    ),
)
#: packet.c, sshpkt_vfatal(): the user as far as the login had come.
_ABORTED: Final = re.compile(
    r"(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user "
    r"(?P<user>.*) (?P<src_ip>[0-9A-Fa-f:.]{2,45}(?:%\S{1,15})?) port (?P<src_port>\d{1,5})"
    r"(?: \[preauth\])?",
    re.ASCII | re.DOTALL,
)


def read_login(text: str) -> DeviceLine | None:
    """A login (``event`` ``login``, ``login_failed`` or ``login_aborted``),
    or None."""
    event = "login_failed"
    for pattern in (*_ATTEMPT, _UNSURE, _UNKNOWN_USER, *_REFUSED):
        found = pattern.fullmatch(text)
        if found is not None:
            break
    else:
        found = _ABORTED.fullmatch(text)
        if found is None:
            return None
        event = "login_aborted"
    groups = found.groupdict(default="")
    if groups.pop("result", "") == "Accepted":
        event = "login"
    elif groups.get("method") == "none":
        return None
    if groups.pop("rest", "") and len(_ADDRESS.findall(text)) > 1:
        groups = {"method": groups["method"]}
    pairs = Pairs()
    pairs.add("event", event)
    for name, value in groups.items():
        pairs.add(name, value)
    return pairs.line(partial=False)
