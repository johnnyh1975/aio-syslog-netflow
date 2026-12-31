"""No regular expression in the library or its tools backtracks for long.

Every compiled pattern found in the modules is run over 64 KiB inputs
(the largest message ``ListenerSpec(max_message=)`` takes)
built to make a backtracking engine stumble: long runs of the
characters patterns are made of (hex digits, colons, dots, quotes,
backslashes, equals signs, spaces), alone, alternating, and ending in a
character that makes the match fail at the last moment. A sender
controls such text; one slow pattern is a stalled event loop, or a tool
that never finishes. The bound is loose (a slow CI runner, coverage):
it catches the minutes a catastrophic pattern takes, not noise.
"""

from __future__ import annotations

import contextlib
import importlib
import pkgutil
import re
import time
from collections.abc import Iterator
from datetime import UTC
from typing import Any

import pytest

import aio_syslog_netflow
from aio_syslog_netflow.errors import ParseError

#: The largest syslog message (MAX_MESSAGE_LIMIT); NetFlow strings are shorter.
SIZE = 65536
#: Seconds one pattern may take over one input.
BOUND = 0.25

#: Patterns the library only runs anchored (``match`` at a position it
#: chose, never a search over the whole text), run here the same way:
#: from every place the library may start them, at most once per
#: character in total. A search over 64 KiB of one run is quadratic for
#: them and says nothing about the library.
_ANCHORED = {
    "aio_syslog_netflow._sophos.tokenize._KEY",
    "aio_syslog_netflow._syslog.rfc3164._HOSTNAME",
    "aio_syslog_netflow._syslog.rfc3164._TAG",
}
#: Patterns the library only runs once a guard has matched the whole text.
_GUARDED = {
    "aio_syslog_netflow._sophos.tokenize._PLAIN_PAIRS": (
        "aio_syslog_netflow._sophos.tokenize._PLAIN_LINE"
    ),
}

_UNITS = (
    "a",
    "ab:",
    "1.",
    "a.",
    "1:",
    "ff:fe:",
    ":",
    "a=",
    'a="',
    "\\",
    '\\"',
    " ",
    "a ",
    "a@",
    "a@b.",
    "-",
    "%",
    "a=b ",
    "<1>",
    "[a",
)
_ENDINGS = ("", "!", "x_", "\x00", '"', "=")


def _inputs() -> Iterator[str]:
    for unit in _UNITS:
        body = unit * (SIZE // len(unit))
        for ending in _ENDINGS:
            yield body[: SIZE - len(ending)] + ending


def _modules() -> Iterator[object]:
    names = [aio_syslog_netflow.__name__]
    names += [
        info.name
        for info in pkgutil.walk_packages(aio_syslog_netflow.__path__, "aio_syslog_netflow.")
    ]
    try:
        import aio_syslog_netflow_tools  # noqa: PLC0415

        names += [
            info.name
            for info in pkgutil.walk_packages(
                aio_syslog_netflow_tools.__path__, "aio_syslog_netflow_tools."
            )
        ]
    except ImportError:  # the library tested without its tools
        pass
    for name in names:
        yield importlib.import_module(name)


def _patterns() -> list[tuple[str, re.Pattern[Any]]]:
    found: dict[tuple[str | bytes, int], tuple[str, re.Pattern[Any]]] = {}
    for module in _modules():
        for attribute, value in vars(module).items():
            if isinstance(value, re.Pattern):
                found[(value.pattern, value.flags)] = (
                    f"{module.__name__}.{attribute}",  # type: ignore[attr-defined]
                    value,
                )
    # The event rules a parser brings: their patterns run on every line.
    for parser_name in (
        "SOPHOS_SFOS",
        "PF_FILTERLOG",
        "PF_FIREWALL",
        "UNIFI",
        "OPENWRT",
        "MIKROTIK",
        "LINUX_FIREWALL",
        "PROXMOX",
    ):
        parser = getattr(aio_syslog_netflow.parsers, parser_name)
        for rule in parser.rules:
            for field_name, condition in rule.match.items():
                if isinstance(condition, re.Pattern):
                    found[(condition.pattern, condition.flags)] = (
                        f"parsers.{parser_name}.{rule.name}.{field_name}",
                        condition,
                    )
    return sorted(found.values(), key=lambda entry: entry[0])


def _run(name: str, pattern: re.Pattern[Any], text: str | bytes) -> None:
    if name in _ANCHORED:
        # At the text's start and after each space, as the library does:
        # every character is in one run from there at most.
        at = 0
        while True:
            pattern.match(text, at)
            following = text.find(" ", at) if isinstance(text, str) else text.find(b" ", at)
            if following < 0:
                break
            at = following + 1
        return
    guard = _GUARDED.get(name)
    if guard is not None and not GUARDS[guard].fullmatch(text):
        return
    for _ in pattern.finditer(text):
        pass


PATTERNS = _patterns()
GUARDS = dict(PATTERNS)


def test_patterns_are_found() -> None:
    # The library and the tools each have dozens; a broken search would
    # make the test below pass on nothing.
    assert len(PATTERNS) >= 20
    for name in (*_ANCHORED, *_GUARDED, *_GUARDED.values()):
        assert name in GUARDS, name


@pytest.mark.parametrize(("name", "pattern"), PATTERNS, ids=[name for name, _ in PATTERNS])
def test_no_pattern_backtracks_for_long(name: str, pattern: re.Pattern[Any]) -> None:
    for text in _inputs():
        subject: str | bytes = text if isinstance(pattern.pattern, str) else text.encode()
        started = time.perf_counter()
        _run(name, pattern, subject)
        elapsed = time.perf_counter() - started
        assert elapsed < BOUND, (name, repr(text[:24]), len(text), elapsed)


#: How lines begin that lead a parser into its longer patterns, which it
#: tries in turn (some are kept in tuples the search above does not see).
_LEADS = {
    "sophos_sfos": ('device_name="', 'device="'),
    "pf_filterlog": ("1,,,", "1,,,1,em0,match,block,in,4,"),
    "pf_firewall": (
        "dpinger: ALERT: ",
        "dpinger: ",
        "audit: /index.php: Successful login for user '",
        "audit: user ",
        "audit: user a changed configuration to b in c ",
        "php-fpm[1]: /index.php: webConfigurator authentication error for user '",
        "php-fpm[1]: NOTICE [Config] Configuration Change: ",
        "sshd[1]: Failed password for ",
        "sshd[1]: Invalid user ",
        "openvpn: ",
        "openvpn: a/192.0.2.1:1 MULTI: primary virtual IP for ",
        "openvpn: user '",
        "openvpn: openvpn server 'a' user '",
        "openvpn: 192.0.2.1:1 SENT CONTROL [",
        "charon: 01[IKE] <",
        "charon: 01[IKE] <a|1> IKE_SA a[1] established between 192.0.2.1[",
        "charon: 01[IKE] <a|1> EAP method ",
        "charon: 01[ENC] <a|1> generating IKE_AUTH response 1 [ ",
        "suricata: [1:1:1] ",
        "suricata: [1:1:1] a [Classification: ",
        "suricata: [1:1:1] a {TCP} ",
        'suricata: {"',
        'suricata: {"a":',
        "kernel: carp: ",
        "kernel: ",
        "ppp: [",
        "shutdown: reboot by ",
    ),
    "unifi": ("[WAN_IN-D-1] IN=", '[WAN_IN-D-1] DESCR="', "CEF:0|Ubiquiti|"),
    "openwrt": (
        "hostapd: phy0-ap0: ",
        "hostapd: phy0-ap0: STA ",
        "hostapd: phy0-ap0: AP-STA-CONNECTED ",
        "dnsmasq-dhcp[1]: DHCPACK(br-lan) ",
        "netifd: Interface '",
        "dropbear[1]: Bad password attempt for '",
        "dropbear[1]: Pubkey auth succeeded for 'a' with a key ",
        "dropbear[1]: Exit before auth from <192.0.2.1:1>: (user '",
        "kernel: drop wan in: IN=",
        "kernel: [1.000000] Out of memory: Killed process 1 (",
        "mwan3track[1]: Interface wan (",
        "banIP-1[1]: add IP '",
        "banIP-",
        "openvpn(",
        "openvpn(a)[1]: a/192.0.2.1:1 MULTI: primary virtual IP for ",
        "charon: 01[IKE] <a|1> EAP method ",
    ),
    "linux_firewall": (
        "kernel: ",
        "kernel: [",
        "kernel: [WAN-1-D]IN=",
        "kernel: DROP IN=",
        "kernel: igb 0000:01:00.0 eth0: ",
        "kernel: eth0: Link is Up ",
        "kernel: Out of memory",
        "kernel: Out of memory: Killed process 1 (",
        "sshd[1]: Failed password for ",
        "sshd[1]: maximum authentication attempts exceeded for ",
        "sshd[1]: User ",
        "sshd[1]: Connection closed by authenticating user ",
        "sshd[1]: Failed publickey for invalid user ",
        "sshd[1]: Failed publickey for invalid user a from 192.0.2.1 port 1 ssh2: RSA-CERT A:b ID ",
        "openvpn[1]: a/192.0.2.1:1 SIGTERM[soft,",
        "openvpn[1]: a/192.0.2.1:1 SENT CONTROL [",
        "charon-systemd[1]: IKE_SA a[1] established between 192.0.2.1[",
        "openvpn[1]: 192.0.2.1:1 VERIFY ERROR: depth=0, error=",
        "openvpn-",
        "openvpn[1]: ",
        "charon[1]: 01[IKE] <a|1> IKE_SA a[1] established between 192.0.2.1[",
        "Keepalived_vrrp[1]: (",
        "commit: Successful change to active configuration by user ",
    ),
    "proxmox": (
        "pvedaemon[1]: ",
        "pvedaemon[1]: authentication failure; rhost=",
        "pvedaemon[1]: authentication failure; rhost=192.0.2.1 user=",
        "pvedaemon[1]: authentication failure; rhost=192.0.2.1 user=a msg=",
        "pvedaemon[1]: openid authentication failure; rhost=",
        "pvedaemon[1]: <",
        "pvedaemon[1]: <a@pam> successful auth for user '",
        "pvedaemon[1]: <a@pam> update VM 1: ",
        "pvedaemon[1]: <a@pam> end task UPID:",
        "pvedaemon[1]: <a@pam> end task UPID:a:00000001:00000001:00000001:qmstart:1:a@pam: ",
        "vzdump[1]: ERROR: Backup of VM 1 failed - ",
        "pve-firewall: 1 6 ",
        "pve-firewall: 1 6 tap1i0-IN 30/Dec/2026:09:00:00 +0100 policy DROP: ",
        "pveproxy-access: ",
        "pveproxy-access: 192.0.2.1 - ",
        "smartd[1]: Device: ",
        "smartd[1]: Device: /dev/sda, SMART Failure: ",
        "smartd[1]: Device: /dev/sda, NVMe error count increased from 1 to 2 (1 new, ",
        "zed: eid=1 class=",
        "zed: eid=1 class=io pool='",
        "zed: eid=1 class=io pool='a' vdev=",
        "zed: eid=1 class=io pool='a' vdev=a size=",
    ),
    "mikrotik": (
        "system,info ",
        "login failure for user ",
        "user ",
        "l2tp,ppp,info,account a logged in, 192.0.2.1 from ",
        "l2tp,ppp,info,account ",
        "l2tp,ppp,error <",
        "ovpn,info <192.0.2.1>: disconnected <user ",
        "ppp,error user ",
        "router was rebooted without ",
        "changed ",
        "a added by ",
        "a: system,info ",
        "dhcp alert on ",
        "a assigned 192.0.2.1 for ",
        "02:00:00:00:00:01@",
        "02:00:00:00:00:01@a disconnected, ",
        "input: in:",
        "input: in:a out:",
        "input: in:a out:b, connection-state:",
        "input: in:a out:b, connection-mark:",
        "input: in:a out:b, x ",
        "input: in:a out:b, proto TCP, ",
        "input: in:a out:b, proto TCP, 192.0.2.1->192.0.2.2, NAT ",
        "CEF:0|MikroTik|",
    ),
}


@pytest.mark.parametrize("parser", aio_syslog_netflow.parsers._PARSERS, ids=lambda one: one.name)
def test_no_parser_takes_long_over_a_line(parser: aio_syslog_netflow.parsers.Parser) -> None:
    for lead in ("", *_LEADS[parser.name]):
        for text in _inputs():
            line = lead + text[: SIZE - len(lead)]
            started = time.perf_counter()
            with contextlib.suppress(ParseError):
                parser._parse(line, UTC)
            elapsed = time.perf_counter() - started
            assert elapsed < BOUND, (lead, repr(text[:24]), elapsed)
