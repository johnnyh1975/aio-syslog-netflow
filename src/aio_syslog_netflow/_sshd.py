"""Logins that OpenSSH's ``sshd`` logs, on every system that runs it.

``auth.c``, ``auth_log()`` writes one line for each attempt::

    Accepted publickey for root from 192.0.2.10 port 50122 ssh2: ED25519 SHA256:...
    Failed password for invalid user admin from 192.0.2.10 port 50122 ssh2

A stranger chooses the user name, which may hold spaces and look like the
rest of the line. sshd's own words come last, so the name reaches as far as
it can. ``Failed none`` is no attempt: a client asks that way which methods
there are.
"""

from __future__ import annotations

import re
from typing import Final

from ._parsed import DeviceLine, Pairs

#: What the program is called: one part for each connection since 9.8, one
#: for its login since 10.0.
NAMES: Final = ("sshd", "sshd-session", "sshd-auth")

_FROM = r"from (?P<src_ip>[0-9A-Fa-f:.]{2,45}(?:%\S{1,15})?) port (?P<src_port>\d{1,5})"
_ATTEMPT: Final = re.compile(
    r"(?P<result>Accepted|Failed) (?P<method>(?!none )[a-z-]{1,32}(?:/\S{1,64})?) "
    rf"for (?:invalid user )?(?P<user>.*) {_FROM} ssh2"
    r"(?:: (?P<key_type>[A-Z0-9-]{1,32}) (?P<key_fingerprint>[A-Z0-9]{1,16}:\S{1,128})"
    r"|: [^\n]{0,1024})?",
    re.ASCII | re.DOTALL,
)
#: Written first for a user the system does not have; the only line of a
#: client that has no method the server offers.
_UNKNOWN_USER: Final = re.compile(rf"Invalid user (?P<user>.*) {_FROM}", re.ASCII | re.DOTALL)


def read_login(text: str) -> DeviceLine | None:
    """A login (``event`` ``login`` or ``login_failed``), or None."""
    found = _ATTEMPT.fullmatch(text) or _UNKNOWN_USER.fullmatch(text)
    if found is None:
        return None
    groups = found.groupdict(default="")
    pairs = Pairs()
    pairs.add("event", "login" if groups.pop("result", "") == "Accepted" else "login_failed")
    for name, value in groups.items():
        pairs.add(name, value)
    return pairs.line(partial=False)
