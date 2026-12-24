"""VPN clients and tunnels, as OpenVPN and strongSwan (IPsec) log them on
every system that runs them, and as the scripts of pfSense and OPNsense do.

``event`` is ``vpn_connected``, ``vpn_disconnected`` or ``vpn_login_failed``.
Strangers choose the names in these lines, also before a password or a
certificate was checked. So an address is read only where the program itself
puts it: at the line's start, or behind the name of a client it let in.
"""

from __future__ import annotations

import re
from typing import Final

from ._parsed import DeviceLine, Pairs

#: pfSense puts the level and the subject first since 2.9.
LEVEL = r"(?:[A-Z]{4,9} (?:\[[^\]\n]{1,64}\] )?)?"
_IP = r"[0-9A-Fa-f:.]{2,45}(?:%[^\s\]]{1,15})?"

#: multi.c, multi_instance_string(): the client's address, since 2.7 behind
#: the protocol, and before it the certificate's or the user's name, once the
#: client is in. A line that starts with the address has no such name: what
#: looks like one further on is text of the client's.
_ADDRESS = (
    r"(?:(?:udp|tcp)[46](?:-server)?:)?"
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]{2,45})\]|(?P<v4>[0-9.]{7,15}|[0-9A-Fa-f:]{2,45}))"
    r":(?P<src_port>\d{1,5})"
)
_STARTS_WITH_ADDRESS = re.sub(r"\?P<\w+>", "?:", _ADDRESS)
_CLIENT = rf"(?P<client>(?:(?!{_STARTS_WITH_ADDRESS} )(?P<user>[^\n]{{1,256}})/)?{_ADDRESS}) "
_OPENVPN: Final = tuple(
    (event, re.compile(pattern, re.ASCII))
    for event, pattern in (
        # "Peer Connection Initiated" comes before the password is checked.
        # The client stands here twice, so its name can't move the address.
        (
            "vpn_connected",
            rf"{_CLIENT}MULTI: primary virtual IP(?:v6)? for (?P=client): (?P<tunnel_ip>{_IP})",
        ),
        (
            "vpn_login_failed",
            _CLIENT + r"SENT CONTROL \[(?(user)(?P=user)|[^\n]{0,256})\]: "
            r"'AUTH_FAILED[^\n]{0,256}' \(status=\d{1,5}\)",
        ),
        # ssl_verify_openssl.c: a certificate that is not or no longer valid.
        # The reason is OpenSSL's, the name behind it the client's.
        (
            "vpn_login_failed",
            _ADDRESS
            + r" VERIFY ERROR: depth=\d{1,3}, error=(?P<reason>[^:\n]{1,128}): [^\n]{0,1024}",
        ),
        # sig.c, print_signal(). Why is OpenVPN's own word (ping-restart,
        # delayed-exit, "ovpn-dco: ping expired", ...), and empty where an
        # administrator ended it.
        (
            "vpn_disconnected",
            _CLIENT + r"SIG(?:USR1|TERM)\[(?:soft|hard),(?P<reason>[^\[\]\n]{0,64})\] received, "
            r"client-instance (?:restarting|exiting)",
        ),
    )
)
#: What the scripts say that both systems give OpenVPN to check a password;
#: they do not know the address.
_OPENVPN_USER: Final = re.compile(
    rf"{LEVEL}user '(?P<user>.*)' could not authenticate\.", re.ASCII | re.DOTALL
)
#: openvpn.connect_async.sh of pfSense, whatever OpenVPN itself is set to log.
_OPENVPN_SESSION: Final = re.compile(
    rf"{LEVEL}openvpn server '(?P<interface>[\w.-]{{1,15}})' user (?:cert CN )?'(?P<user>.*)' "
    r"address '(?P<src_ip>[0-9A-Fa-f:.]{2,45}):(?P<src_port>\d{1,5})' "
    r"- (?P<state>connected|disconnected)",
    re.ASCII | re.DOTALL,
)


def read_openvpn(text: str) -> DeviceLine | None:
    """What OpenVPN says of a client, or None."""
    found = _OPENVPN_USER.fullmatch(text)
    if found is not None:
        return _line(found, "vpn_login_failed")
    found = _OPENVPN_SESSION.fullmatch(text)
    if found is not None:
        return _line(found, f"vpn_{found['state']}")
    for event, pattern in _OPENVPN:
        found = pattern.fullmatch(text)
        if found is None:
            continue
        fields = found.groupdict(default="")
        user = fields.get("user", "")
        if event == "vpn_disconnected" and not user:
            return None  # never got as far as a login
        pairs = Pairs()
        pairs.add("event", event)
        pairs.add("vpn", "openvpn")
        pairs.add("user", user)
        pairs.add("src_ip", fields["v4"] or fields["v6"])
        pairs.add("src_port", fields["src_port"])
        pairs.add("tunnel_ip", fields.get("tunnel_ip", ""))
        pairs.add("reason", fields.get("reason", ""))
        return pairs.line(partial=False)
    return None


#: sys_logger.c: the thread, the subsystem and, with ``ike_name = yes`` in
#: strongSwan's settings, the connection's name. systemd's journal gets the
#: text alone (charon-systemd.c).
_CHARON: Final = re.compile(
    r"(?:\d{2,5}\[(?P<group>[A-Z]{3})\d?\] )?"
    r"(?:<(?:(?P<tunnel>[^\s<>|]{1,128})\|)?\d{1,10}> )?(?P<text>.+)",
    re.ASCII | re.DOTALL,
)
_IKE_NAME = r"(?P<tunnel>[^\s\[\]]{1,128})\[\d{1,10}\]"
_IPSEC: Final = tuple(
    (group, event, re.compile(pattern, re.ASCII | re.DOTALL))
    for group, event, pattern in (
        (
            "IKE",
            "vpn_connected",
            rf"IKE_SA {_IKE_NAME} established between {_IP}\[.{{0,512}}?\]\.\.\."
            rf"(?P<src_ip>{_IP})\[(?P<remote_id>.{{0,512}})\]",
        ),
        # Also when it was replaced by a new one: no sign that the VPN is down.
        (
            "IKE",
            "vpn_closed",
            rf"deleting IKE_SA {_IKE_NAME} between {_IP}\[.{{0,512}}?\]\.\.\."
            rf"(?P<src_ip>{_IP})\[(?P<remote_id>.{{0,512}})\]",
        ),
        ("IKE", "vpn_disconnected", r"(?P<reason>giving up after \d{1,5} retransmits)"),
        (
            "ENC",
            "vpn_login_failed",
            r"generating IKE_AUTH response \d{1,10} \[ (?:[^\n]{1,512} )?N\(AUTH_FAILED\) "
            r"(?:[^\n]{1,512} )?\]",
        ),
        # A user name and password (EAP); strongSwan then sends no AUTH_FAILED.
        (
            "IKE",
            "vpn_login_failed",
            r"EAP (?:method|vendor specific method) [^\n]{1,128}? failed for peer "
            r"(?P<remote_id>.{1,512})",
        ),
        ("IKE", "vpn_login_failed", r"XAuth authentication of '(?P<remote_id>.{1,512})' failed"),
    )
)


def read_ipsec(text: str) -> DeviceLine | None:
    """What strongSwan's ``charon`` says of a tunnel, or None."""
    head = _CHARON.fullmatch(text)
    if head is None:
        return None
    for group, event, pattern in _IPSEC:
        found = pattern.fullmatch(head["text"]) if head["group"] in (None, group) else None
        if found is not None:
            fields = found.groupdict()
            fields.setdefault("tunnel", head["tunnel"] or "")
            if event == "vpn_disconnected" and not fields["tunnel"]:
                return None  # does not say which
            pairs = Pairs()
            pairs.add("event", event)
            pairs.add("vpn", "ipsec")
            for name, value in fields.items():
                pairs.add(name, value)
            return pairs.line(partial=False)
    return None


def _line(found: re.Match[str], event: str) -> DeviceLine:
    pairs = Pairs()
    pairs.add("event", event)
    pairs.add("vpn", "openvpn")
    for name, value in found.groupdict(default="").items():
        if name != "state":  # in the event's name
            pairs.add(name, value)
    return pairs.line(partial=False)
