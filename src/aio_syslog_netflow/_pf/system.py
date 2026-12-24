"""What pfSense and OPNsense log besides packets: gateways, logins, changed
settings, VPN, intrusion detection, high availability and interfaces.

Each program writes lines of its own, and each is read from its source
(docs/references.md), those of OPNsense also from what another project
found on its firewalls:

- **dpinger** (gateways). OPNsense's watcher writes
  ``ALERT: WAN_GW (Addr: 192.0.2.1 Alarm: none -> down RTT: ...)``, pfSense
  leaves it to dpinger itself: ``WAN_DHCP 192.0.2.1: Alarm latency ...``;
- **audit** (OPNsense) and **php-fpm** (pfSense): logins to the web
  interface and changed settings;
- **sshd**: SSH logins;
- **openvpn** and **charon** (IPsec): connections;
- **suricata** and **snort**: alerts, as a line or as JSON (EVE);
- the **kernel**: high availability (CARP) and links; **ppp**: PPPoE;
- **shutdown**: a restart somebody asked for.

The name of the program decides which patterns a line may match, as strangers
choose parts of the text: the user of a failed login, a certificate's name.
Where they do, the program's own words behind it are matched at the line's end.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import tzinfo
from ipaddress import ip_address
from typing import Final

from .. import _sshd
from .._parsed import DeviceLine, Pairs
from ..errors import ParseError
from .parser import parse_filterlog

#: OPNsense gives each OpenVPN instance a name of its own (``openvpn_server1``).
_PROGRAM: Final = re.compile(
    r"(?P<name>audit|charon|dpinger|kernel|openvpn|php-fpm|ppp|shutdown|snort"
    r"|sshd(?:-session|-auth)?|suricata)"
    r"(?:(?<=openvpn)_\w{1,32})?(?:\[\d{1,10}\])?: ",
    re.ASCII,
)
#: pfSense puts the level and the subject first since 2.9.
_LEVEL = r"(?:[A-Z]{4,9} (?:\[[^\]\n]{1,64}\] )?)?"
_IP = r"[0-9A-Fa-f:.]{2,45}(?:%[^\s\]]{1,15})?"

# --- gateways ---------------------------------------------------------------------

#: gateway_watcher.php. A figure is ``~`` while there is none.
_WATCHER: Final = re.compile(
    r"(?:ALERT|MONITOR): (?P<gateway>[^\s()]{1,64}) \(Addr: (?P<monitor_ip>[^\s()]{1,64}) "
    r"Alarm: (?P<previous>[a-z_+]{1,16}) -> (?P<status>[a-z_+]{1,16}) "
    r"RTT: (?P<rtt>[0-9.~]{1,16})(?: ms)? RTTd: (?P<rtt_deviation>[0-9.~]{1,16})(?: ms)? "
    r"Loss: (?P<loss>[0-9.~]{1,16})(?: %)?\)",
    re.ASCII,
)
#: dpinger.c, alert_thread().
_DPINGER: Final = re.compile(
    rf"(?P<gateway>\S{{1,64}}) (?P<monitor_ip>{_IP}): (?P<status>Alarm|Clear) "
    r"latency (?P<rtt>\d{1,12})us stddev (?P<rtt_deviation>\d{1,12})us loss (?P<loss>\d{1,3})%",
    re.ASCII,
)
#: What the status means; any other gives no ``gateway_state``. pfSense
#: treats a gateway with an alarm as down, whether by delay or by loss.
_GATEWAY_STATES: Final = {
    "none": "up",
    "Clear": "up",
    "delay": "degraded",
    "loss": "degraded",
    "delay+loss": "degraded",
    "down": "down",
    "force_down": "down",
    "Alarm": "down",
}


def _gateway(text: str) -> DeviceLine | None:
    found = _WATCHER.fullmatch(text)
    micro = found is None
    if found is None:
        found = _DPINGER.fullmatch(text)
        if found is None:
            return None
    fields = found.groupdict()
    pairs = Pairs()
    pairs.add("event", "gateway")
    pairs.add("gateway", fields["gateway"])
    pairs.add("gateway_state", _GATEWAY_STATES.get(fields["status"], ""))
    pairs.add("gateway_status", fields["status"])
    pairs.add("previous_status", fields.get("previous", ""))
    pairs.add("monitor_ip", fields["monitor_ip"])
    for name in ("rtt", "rtt_deviation"):
        value = fields[name]
        # Both in milliseconds.
        pairs.add(f"{name}_ms", f"{int(value) / 1000:g}" if micro else value.strip("~"))
    pairs.add("loss_percent", fields["loss"].strip("~"))
    return pairs.line(partial=False)


# --- the web interface ------------------------------------------------------------

_SCRIPT = r"(?P<path>/[\w./-]{1,256}): "
#: authgui.inc, and util.inc, log_auth_event(). pfSense adds in brackets
#: what the client says of itself (X-Forwarded-For), then how the user was
#: looked up or why not.
_WEB: Final = tuple(
    (event, re.compile(_SCRIPT + pattern, re.ASCII | re.DOTALL))
    for event, pattern in (
        (
            "web_login",
            rf"Successful login for user '(?P<user>.*)' from: (?P<src_ip>{_IP})"
            r"(?:\[[^\]\n]{0,64}\])?(?: \((?P<auth_source>[^()\n]{1,128})\))?",
        ),
        (
            "web_login_failed",
            rf"(?:webConfigurator|Web GUI) authentication error for (?:user )?'(?P<user>.*)' "
            rf"from:? (?P<src_ip>{_IP})(?:\[[^\]\n]{{0,64}}\])?(?: - (?P<reason>[^'\n]{{1,256}}))?",
        ),
    )
)
#: Config.php, auditLogChange().
_AUDIT_CHANGE: Final = re.compile(
    r"user (?P<who>\S{1,320})(?: \([^()\n]{1,255}\))? changed configuration to \S{1,256} "
    r"in (?P<path>\S{1,1024})(?: (?P<message>.*))?",
    re.ASCII | re.DOTALL,
)
#: AuthenticationFactory.php begins its lines with the same words, and
#: with whatever name was typed into the login form.
_AUDIT_LOGIN: Final = re.compile(
    r"(?:authenticated successfully|could not authenticate|failed authentication) for ", re.ASCII
)
#: config.lib.inc, write_config(); the script's name before pfSense 2.9.
_PHP_CHANGE: Final = re.compile(
    rf"(?:{_SCRIPT})?{_LEVEL}"
    r"Configuration Change: (?P<who>\S{1,320}?)(?: \((?P<auth_source>[^()\n]{1,128})\))?: "
    r"(?P<message>.*)",
    re.ASCII | re.DOTALL,
)


def _web(text: str) -> DeviceLine | None:
    for event, pattern in _WEB:
        found = pattern.fullmatch(text)
        if found is not None:
            return _line(found, event=event)
    found = _AUDIT_CHANGE.fullmatch(text)
    if found is not None and _AUDIT_LOGIN.search(text) is not None:
        return None
    found = found or _PHP_CHANGE.fullmatch(text)
    if found is None:
        return None
    fields = found.groupdict(default="")
    user, _, address = fields.pop("who").rpartition("@")
    address = address.partition("[")[0]
    pairs = Pairs()
    pairs.add("event", "config_change")
    if user and _is_address(address):
        pairs.add("user", user)
        pairs.add("src_ip", address)
    else:
        pairs.add("user", found["who"])
    for name, value in fields.items():
        pairs.add(name, value)
    return pairs.line(partial=False)


# --- VPN --------------------------------------------------------------------------

#: multi.c, multi_instance_string(): the certificate's or the user's name once
#: known, then the client's address, since 2.7 behind the protocol.
_CLIENT = (
    r"(?:(?P<user>[^\n]{1,256})/)?(?:(?:udp|tcp)[46](?:-server)?:)?"
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]{2,45})\]|(?P<v4>[0-9.]{7,15}|[0-9A-Fa-f:]{2,45}))"
    r":(?P<src_port>\d{1,5}) "
)
_OPENVPN: Final = tuple(
    (event, re.compile(_CLIENT + pattern, re.ASCII))
    for event, pattern in (
        # "Peer Connection Initiated" comes before the password is checked.
        (
            "vpn_connected",
            rf"MULTI: primary virtual IP(?:v6)? for [^\n]{{1,512}}: (?P<tunnel_ip>{_IP})",
        ),
        (
            "vpn_login_failed",
            r"SENT CONTROL \[[^\n]{0,256}\]: 'AUTH_FAILED[^\n]{0,256}' \(status=\d{1,5}\)",
        ),
        (
            "vpn_disconnected",
            r"SIG(?:USR1|TERM)\[(?:soft|hard),(?P<reason>ping-restart|ping-exit|remote-exit"
            r"|connection-reset)\] received, client-instance (?:restarting|exiting)",
        ),
    )
)
#: What the scripts say that both systems give OpenVPN to check a password;
#: they do not know the address.
_OPENVPN_USER: Final = re.compile(
    rf"{_LEVEL}user '(?P<user>.*)' could not authenticate\.", re.ASCII | re.DOTALL
)
#: openvpn.connect_async.sh of pfSense, whatever OpenVPN itself is set to log.
_OPENVPN_SESSION: Final = re.compile(
    rf"{_LEVEL}openvpn server '(?P<interface>[\w.-]{{1,15}})' user (?:cert CN )?'(?P<user>.*)' "
    r"address '(?P<src_ip>[0-9A-Fa-f:.]{2,45}):(?P<src_port>\d{1,5})' "
    r"- (?P<state>connected|disconnected)",
    re.ASCII | re.DOTALL,
)


def _openvpn(text: str) -> DeviceLine | None:
    found = _OPENVPN_USER.fullmatch(text)
    if found is not None:
        return _line(found, event="vpn_login_failed", vpn="openvpn")
    found = _OPENVPN_SESSION.fullmatch(text)
    if found is not None:
        return _line(found, event=f"vpn_{found['state']}", vpn="openvpn")
    for event, pattern in _OPENVPN:
        found = pattern.fullmatch(text)
        if found is None:
            continue
        fields = found.groupdict(default="")
        user = fields["user"]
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


#: sys_logger.c: the thread, the subsystem and the connection's name.
_CHARON: Final = re.compile(
    r"\d{2,5}\[(?P<group>[A-Z]{3})\] <(?:(?P<tunnel>[^\s<>|]{1,128})\|)?\d{1,10}> (?P<text>.*)",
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


def _ipsec(text: str) -> DeviceLine | None:
    head = _CHARON.fullmatch(text)
    if head is None:
        return None
    for group, event, pattern in _IPSEC:
        found = pattern.fullmatch(head["text"]) if head["group"] == group else None
        if found is not None:
            fields = found.groupdict()
            fields.setdefault("tunnel", head["tunnel"] or "")
            pairs = Pairs()
            pairs.add("event", event)
            pairs.add("vpn", "ipsec")
            for name, value in fields.items():
                pairs.add(name, value)
            return pairs.line(partial=False)
    return None


# --- intrusion detection ----------------------------------------------------------

#: alert-syslog.c, and Snort's alert_syslog.
_ALERT: Final = re.compile(
    r"(?:\[(?P<drop>w?Drop)\] )?\[(?P<gid>\d{1,10}):(?P<signature_id>\d{1,10}):"
    r"(?P<signature_revision>\d{1,10})\] (?P<signature>[^\n]{1,1024}?)"
    r"(?: \[Classification: (?P<category>[^\]\n]{0,256})\])?"
    r"(?: \[Priority: (?P<priority>\d{1,3})\])?:? "
    r"\{(?P<protocol>[^{}\s]{1,32})\} (?P<source>\S{2,64}) -> (?P<destination>\S{2,64})",
    re.ASCII,
)
#: EVE's keys and those here, for the event and for what it says of the rule.
_EVE: Final = {
    "in_iface": "in_interface",
    "src_ip": "src_ip",
    "src_port": "src_port",
    "dest_ip": "dst_ip",
    "dest_port": "dst_port",
    "proto": "protocol",
    "app_proto": "application",
}
_EVE_ALERT: Final = {
    "gid": "gid",
    "signature_id": "signature_id",
    "rev": "signature_revision",
    "signature": "signature",
    "category": "category",
    "severity": "priority",
}
_EVE_ACTIONS: Final = {"allowed": "allow", "blocked": "block"}


def _suricata(text: str) -> DeviceLine | None:
    return _eve(text) if text.startswith("{") else _alert(text, numbered=True)


def _alert(text: str, *, numbered: bool = False) -> DeviceLine | None:
    """``numbered``: a number stands behind every address, for ICMP its type."""
    found = _ALERT.fullmatch(text)
    if found is None:
        return None
    fields = found.groupdict(default="")
    pairs = Pairs()
    pairs.add("event", "ips_alert")
    pairs.add("action", "block" if fields.pop("drop") == "Drop" else "")
    ports = "ICMP" not in fields["protocol"].upper()
    for side, name in (("source", "src"), ("destination", "dst")):
        address, port = _endpoint(fields.pop(side), numbered=numbered or ports)
        pairs.add(f"{name}_ip", address)
        pairs.add(f"{name}_port", port if ports else "")
    for name, value in fields.items():
        pairs.add(name, value)
    return pairs.line(partial=False)


def _eve(text: str) -> DeviceLine | None:
    try:
        event = json.loads(text)
    except (ValueError, RecursionError):
        return None
    alert = event.get("alert") if event.get("event_type") == "alert" else None
    if not isinstance(alert, dict):
        return None
    pairs = Pairs()
    pairs.add("event", "ips_alert")
    pairs.add("action", _EVE_ACTIONS.get(str(alert.get("action")), ""))
    for source, names in ((event, _EVE), (alert, _EVE_ALERT)):
        for key, name in names.items():
            value = source.get(key)
            # JSON can spell characters that are none: control characters, half pairs.
            if type(value) is int or (isinstance(value, str) and value.isprintable()):
                pairs.add(name, str(value))
    return pairs.line(partial=False)


def _endpoint(text: str, *, numbered: bool) -> tuple[str, str]:
    """An address and the number behind it. Neither program puts an IPv6
    address in brackets."""
    address, _, number = text.rpartition(":")
    if numbered and number.isdecimal() and _is_address(address):
        return address, number
    return text, ""


def _is_address(text: str) -> bool:
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


# --- the system -------------------------------------------------------------------

#: The kernel's level and clock may stand before its text.
_KERNEL = r"(?:<\d{1,3}>)?(?:\[ {0,10}[\d.]{1,20}\] )?"
#: ip_carp.c; older ones say ``VHID 1@em0``.
_CARP: Final = re.compile(
    _KERNEL + r"carp: (?:VHID )?(?P<vhid>\d{1,3})@(?P<interface>\S{1,15}): "
    r"(?P<previous_state>INIT|BACKUP|MASTER) -> (?P<ha_state>INIT|BACKUP|MASTER)"
    r"(?: \((?P<reason>[^()\n]{1,128})\))?",
    re.ASCII,
)
#: if.c, do_link_state_change().
_LINK: Final = re.compile(
    _KERNEL + r"(?P<interface>[A-Za-z][\w.-]{0,14}): link state changed to (?P<state>UP|DOWN)",
    re.ASCII,
)
#: mpd5, for the interface it makes out of a PPPoE connection.
_PPP: Final = re.compile(
    r"\[(?P<interface>[\w.-]{1,64})\] IFACE: (?P<state>Up|Down) event", re.ASCII
)
#: shutdown.c.
_SHUTDOWN: Final = re.compile(
    r"(?P<action>reboot|halt|power-down|power-cycle|shutdown) by (?P<user>[^\s:]{1,64}): ?"
    r"(?P<message>.*)",
    re.ASCII | re.DOTALL,
)


def _carp(text: str) -> DeviceLine | None:
    found = _CARP.fullmatch(text)
    return None if found is None else _line(found, event="ha_state")


def _link(text: str) -> DeviceLine | None:
    found = _LINK.fullmatch(text)
    if found is None:
        return None
    return _line(found, event=f"link_{found['state'].lower()}")


def _ppp(text: str) -> DeviceLine | None:
    found = _PPP.fullmatch(text)
    if found is None:
        return None
    return _line(found, event=f"interface_{found['state'].lower()}")


def _shutdown(text: str) -> DeviceLine | None:
    found = _SHUTDOWN.fullmatch(text)
    return None if found is None else _line(found, event="shutdown")


def _line(found: re.Match[str], *, event: str, vpn: str = "") -> DeviceLine:
    pairs = Pairs()
    pairs.add("event", event)
    pairs.add("vpn", vpn)
    for name, value in found.groupdict(default="").items():
        if name != "state":  # in the event's name
            pairs.add(name, value)
    return pairs.line(partial=False)


_READERS: Final[dict[str, tuple[Callable[[str], DeviceLine | None], ...]]] = {
    "audit": (_web,),
    "charon": (_ipsec,),
    "dpinger": (_gateway,),
    "kernel": (_carp, _link),
    "openvpn": (_openvpn,),
    "php-fpm": (_web,),
    "ppp": (_ppp,),
    "shutdown": (_shutdown,),
    "snort": (_alert,),
    "suricata": (_suricata,),
    **dict.fromkeys(_sshd.NAMES, (_sshd.read_login,)),
}


def parse_pf_system(text: str, zone: tzinfo) -> DeviceLine:
    """The fields of one line of a program above, or of filterlog.

    Raises :class:`~aio_syslog_netflow.errors.ParseError` for any other text.
    """
    program = _PROGRAM.match(text)
    if program is None:
        return parse_filterlog(text, zone)
    text = text[program.end() :].strip(" \t\r\n\0")
    for read in _READERS[program["name"]]:
        line = read(text)
        if line is not None:
            return line
    raise ParseError("not a pfSense or OPNsense line this parser reads")
