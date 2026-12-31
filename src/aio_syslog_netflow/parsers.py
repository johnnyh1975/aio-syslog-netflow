"""Device parsers: what a subscription can ask the library to read from a line.

A parser is passed in the subscription::

    asnf.Subscription("sophos_firewall", ["192.0.2.1"], on_batch,
                      parser=asnf.parsers.SOPHOS_SFOS)

and each message then carries ``fields`` (the line's values by name, as
text; the device's page in docs/ lists the names) and ``parser`` (the parser's name).
A message the parser cannot read is delivered all the same, with empty
``fields`` and ``parser=None``, and counted in the subscription's
``parse_errors``. A device that also sends other logs (pfSense, OPNsense, UniFi,
OpenWrt, any Linux) adds each of those lines to that count.

There is no registry: the parsers are the objects below.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from datetime import tzinfo
from typing import NamedTuple

from ._events import EventRule
from ._linux import presets as _linux_presets
from ._linux.parser import parse_linux_firewall
from ._mikrotik import presets as _mikrotik_presets
from ._mikrotik.parser import parse_mikrotik
from ._openwrt import presets as _openwrt_presets
from ._openwrt.parser import parse_openwrt
from ._parsed import ParsedLine
from ._pf import presets as _pf_presets
from ._pf import system_presets as _pf_system_presets
from ._pf.parser import parse_filterlog
from ._pf.system import parse_pf_system
from ._proxmox import presets as _proxmox_presets
from ._proxmox.parser import parse_proxmox
from ._sophos import presets as _sfos_presets
from ._sophos.gateway import SfosGateway, sfos_gateway
from ._sophos.parser import SfosFormat, parse_sfos, sfos_kind
from ._unifi import presets as _unifi_presets
from ._unifi.parser import parse_unifi

__all__ = [
    "LINUX_FIREWALL",
    "MIKROTIK",
    "OPENWRT",
    "PF_FILTERLOG",
    "PF_FIREWALL",
    "PROXMOX",
    "SOPHOS_SFOS",
    "UNIFI",
    "Parser",
    "SfosLogId",
    "SfosFormat",
    "SfosGateway",
    "sfos_gateway",
    "sfos_kind",
    "sfos_log_id",
    "sfos_occurrence",
]


class Parser:
    """A device parser: one of the objects this module provides.

    Not to be made elsewhere; a subscription refuses any other. Two
    parsers are equal only if they are the same object.

    Each carries ready-made settings for the device's lines:
    ``summary_fields`` for :class:`SyslogAggregator`, ``repeat_ignore`` for
    :class:`RepeatFilter` and ``rules`` for :class:`EventDetector`
    (``rules_checked`` names those matched against real lines).
    """

    __slots__ = (
        "_header",
        "_parse",
        "_whole",
        "name",
        "repeat_ignore",
        "rules",
        "rules_checked",
        "summary_fields",
    )

    name: str
    #: The device's lines come behind a syslog header.
    _header: bool
    _parse: Callable[[str, tzinfo], ParsedLine]
    #: The parser gets what the syslog header's reader took for the
    #: program's name in front of the text.
    _whole: bool
    summary_fields: tuple[str, ...]
    repeat_ignore: tuple[str, ...]
    rules: tuple[EventRule, ...]
    rules_checked: frozenset[str]

    def __init__(  # noqa: PLR0913 -- one keyword per preset
        self,
        name: str,
        parse: Callable[[str, tzinfo], ParsedLine],
        *,
        _key: object,
        header: bool = False,
        whole: bool = False,
        summary_fields: tuple[str, ...] = (),
        repeat_ignore: tuple[str, ...] = (),
        rules: tuple[EventRule, ...] = (),
        rules_checked: frozenset[str] = frozenset(),
    ) -> None:
        if _key is not _BUILTIN:
            raise TypeError("use a parser from aio_syslog_netflow.parsers")
        # Set once: the parsers are shared by every integration in the process.
        for slot, value in (
            ("name", name),
            ("_header", header),
            ("_parse", parse),
            ("_whole", whole),
            ("summary_fields", summary_fields),
            ("repeat_ignore", repeat_ignore),
            ("rules", rules),
            ("rules_checked", rules_checked),
        ):
            object.__setattr__(self, slot, value)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"{self!r} is shared and read-only")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"{self!r} is shared and read-only")

    def rule(self, name: str) -> EventRule:
        """The preset event rule called ``name``; :class:`KeyError` if there
        is none (the device's page in docs/ lists the names)."""
        for rule in self.rules:
            if rule.name == name:
                return rule
        raise KeyError(name)

    def __repr__(self) -> str:
        return f"<Parser {self.name}>"

    def __reduce__(self) -> str:
        # Pickled by name, so that a copy is this module's object again.
        return _NAMES[self.name]


_BUILTIN = object()


#: Sophos Firewall (SFOS), both syslog formats: "Standard syslog
#: protocol" (``device_name=…``) and "Device standard format (legacy)"
#: (``device="…" date=… time=…``). Field names stay as the firewall sends them;
#: legacy lines also get the standard names real lines confirm.
#: ``timestamp`` of the message is the line's own time when its header
#: has none: the ``timestamp`` field (standard), or ``date`` and ``time``
#: read in the subscription's time zone (legacy). Its presets use the
#: standard format's names, which legacy lines then carry too; of its rules, ``denied_traffic`` and
#: ``severe`` are checked against real lines, the others (failed
#: logins, IPS/ATP, gateway, VPN, HA) follow Sophos's documentation.
SOPHOS_SFOS = Parser(
    "sophos_sfos",
    parse_sfos,
    _key=_BUILTIN,
    summary_fields=_sfos_presets.FIELDS,
    repeat_ignore=_sfos_presets.REPEAT_IGNORE,
    rules=_sfos_presets.RULES,
    rules_checked=_sfos_presets.CHECKED,
)

#: The firewall log of pfSense and OPNsense: the comma-separated lines
#: their ``filterlog`` writes, one per logged packet. The lines have no
#: field names; docs/pf.md lists those used here, and which of them each
#: system fills. Read from the source both projects publish, not checked
#: on a device yet, so ``rules_checked`` is empty.
PF_FILTERLOG = Parser(
    "pf_filterlog",
    parse_filterlog,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_pf_presets.FIELDS,
    repeat_ignore=_pf_presets.REPEAT_IGNORE,
    rules=_pf_presets.RULES,
)

#: pfSense and OPNsense with everything worth knowing: the packets of
#: ``PF_FILTERLOG``, with the same fields, and what the other programs log
#: of gateways, logins, changed settings, VPN, intrusion detection, high
#: availability and interfaces. ``event`` says what happened, except in
#: packets; docs/pf.md lists the fields. Read from the source of the
#: programs, not checked on a device yet, so ``rules_checked`` is empty.
PF_FIREWALL = Parser(
    "pf_firewall",
    parse_pf_system,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_pf_system_presets.FIELDS,
    repeat_ignore=_pf_presets.REPEAT_IGNORE,
    rules=_pf_system_presets.RULES,
)

#: UniFi gateways: the firewall's lines and the events UniFi Network
#: sends in the Common Event Format (CEF). Both get the field names of
#: the other parsers where they mean the same; UniFi's own keys stay as
#: sent, and docs/unifi.md lists them. ``timestamp`` of an event is its
#: own time (``UNIFIutcTime``). Read from lines other projects publish,
#: not checked on a device yet, so ``rules_checked`` is empty.
UNIFI = Parser(
    "unifi",
    parse_unifi,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_unifi_presets.FIELDS,
    repeat_ignore=_unifi_presets.REPEAT_IGNORE,
    rules=_unifi_presets.RULES,
)

#: OpenWrt routers and access points: the lines of hostapd (Wi-Fi
#: clients), dnsmasq (DHCP), dropbear (SSH), LuCI (web interface), netifd
#: (interfaces) and the firewall; docs/openwrt.md lists the fields.
#: ``event`` says what happened, except in firewall lines. Read from the
#: source of these programs; the lines of hostapd, logins to LuCI and
#: SSH logins with a password are checked on an access point.
OPENWRT = Parser(
    "openwrt",
    parse_openwrt,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_openwrt_presets.FIELDS,
    repeat_ignore=_openwrt_presets.REPEAT_IGNORE,
    rules=_openwrt_presets.RULES,
    rules_checked=_openwrt_presets.CHECKED,
)

#: MikroTik routers: the log of RouterOS in each format it can send
#: (default, BSD syslog, CEF); docs/mikrotik.md lists the fields. Every
#: entry with topics gets ``topics``; firewall lines, logins, changed
#: settings, DHCP, links and Wi-Fi clients are read further. Read from
#: MikroTik's documentation and lines other projects publish, not checked
#: on a device yet, so ``rules_checked`` is empty.
MIKROTIK = Parser(
    "mikrotik",
    parse_mikrotik,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_mikrotik_presets.FIELDS,
    repeat_ignore=_mikrotik_presets.REPEAT_IGNORE,
    rules=_mikrotik_presets.RULES,
)

#: The packets a Linux firewall logs: EdgeRouter (EdgeOS), VyOS, DD-WRT, and
#: Linux hosts with ufw, firewalld, Shorewall or rules of their own.
#: ``action`` comes from the rule's log prefix, the kernel does not say what
#: became of a packet; docs/linux-firewall.md lists what is understood. For
#: OpenWrt and UniFi gateways use their parsers, which read more. Read from
#: the source of these systems, not checked on a device yet, so
#: ``rules_checked`` is empty.
LINUX_FIREWALL = Parser(
    "linux_firewall",
    parse_linux_firewall,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_linux_presets.FIELDS,
    repeat_ignore=_linux_presets.REPEAT_IGNORE,
    rules=_linux_presets.RULES,
)

#: A Proxmox VE host: logins to the web interface and by SSH, tasks and who
#: started them, changed settings, failed backups, and the packets of the
#: Proxmox firewall; docs/proxmox.md lists the fields and how to send the
#: lines. Read from Proxmox's source and partly checked on two hosts;
#: ``rules_checked`` names the rules.
PROXMOX = Parser(
    "proxmox",
    parse_proxmox,
    _key=_BUILTIN,
    header=True,
    whole=True,
    summary_fields=_proxmox_presets.FIELDS,
    repeat_ignore=_proxmox_presets.REPEAT_IGNORE,
    rules=_proxmox_presets.RULES,
    rules_checked=_proxmox_presets.CHECKED,
)

#: Every parser, by name; also what pickling refers to.
_NAMES = {
    "sophos_sfos": "SOPHOS_SFOS",
    "pf_filterlog": "PF_FILTERLOG",
    "pf_firewall": "PF_FIREWALL",
    "unifi": "UNIFI",
    "openwrt": "OPENWRT",
    "mikrotik": "MIKROTIK",
    "linux_firewall": "LINUX_FIREWALL",
    "proxmox": "PROXMOX",
}
_PARSERS: tuple[Parser, ...] = (
    SOPHOS_SFOS,
    PF_FILTERLOG,
    PF_FIREWALL,
    UNIFI,
    OPENWRT,
    MIKROTIK,
    LINUX_FIREWALL,
    PROXMOX,
)


class SfosLogId(NamedTuple):
    """The parts of an SFOS ``log_id`` (12 digits), as Sophos numbers them."""

    log_type: str  # 2 digits, e.g. "01" for Firewall
    log_component: str  # 2 digits
    log_subtype: str  # 2 digits
    severity: str  # 1 digit
    message_id: str  # 5 digits


def sfos_log_id(fields: Mapping[str, str]) -> SfosLogId | None:
    """``log_id`` split into its parts, or None if it is missing or not
    12 digits."""
    value = fields.get("log_id")
    if value is None or len(value) != 12 or not value.isascii() or not value.isdigit():
        return None
    return SfosLogId(value[0:2], value[2:4], value[4:6], value[6:7], value[7:12])


def sfos_occurrence(fields: Mapping[str, str]) -> int:
    """How many events the line stands for: SFOS sums up repeated events
    in one line with ``log_occurrence``. 1 if absent or not a number."""
    value = fields.get("log_occurrence", "")
    if 0 < len(value) <= 9 and value.isascii() and value.isdigit():
        return max(1, int(value))
    return 1
