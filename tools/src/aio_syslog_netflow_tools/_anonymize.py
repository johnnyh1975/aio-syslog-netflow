"""Make captured log lines safe to share, keeping their shape.

A captured line is only useful for a parser test if its structure
survives: the keys, the quoting, which values are addresses and which
are names. So values are replaced, not removed, and the same value gets
the same replacement throughout a capture, so that "these two lines are
about the same device" stays true.

What is replaced:

- IPv4 addresses, by addresses from the documentation ranges
  (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Loopback and
  unspecified addresses stay, since they say nothing about a home.
- IPv6 addresses, by addresses from 2001:db8::/32.
- MAC addresses, by 02:00:00:00:00:NN (locally administered).
- E-mail addresses, by userN@example.com.
- The values of ``key=value`` and JSON ``"key": "value"`` pairs whose key
  names a person, host, device, place, file or URL (see
  :func:`is_sensitive_key`), by ``<kind>N``. Keys are matched by the
  stems they contain, so ``suser``, ``dvchost``, ``devname`` or
  ``filePath`` count as well as ``user_name``.
- The syslog header's host name, and the host name in a Sophos UTM
  header (``2026:12:10-10:00:00 <host> app[pid]:``).
- In a dump, every other word that is not on the list of words logs are
  written in (:mod:`._vocabulary`), by ``wordN`` (:meth:`Anonymizer.words`):
  devices write names into free text in more ways than anyone can list.

Product markers such as Sophos' ``SFW`` stay, so a dump still shows
which device sent it.

This is a best effort, not a guarantee: a name may be an ordinary word,
and times, ports, byte counts and ids stay as they are. Every command
that writes a capture says so, and asks for a review before the file is
shared.
"""

from __future__ import annotations

import functools
import ipaddress
import re
from collections.abc import Iterable

from ._vocabulary import NUMBERED, VOCABULARY, WORDS_AND_NAMES

# Digits and dots around it would make it part of a longer number; a
# letter or "_" before it does not (``host_192.0.2.7``), and neither does
# a full stop after it that ends a sentence (``from 192.0.2.7.``).
# Up to three leading zeros are read as the same address
# (``0010.0.0.1``), as some devices write octets zero-padded. Full stops
# before it may be an ellipsis (``...192.0.2.7``), a fifth number after it
# a port (tcpdump's ``192.0.2.7.443``), if it has two digits or more, or
# the first number has: versions and object ids start small.
_IPV4 = re.compile(
    r"(?<!\d)(?<!\d\.)(?:0{0,3}\d{1,3}\.){3}0{0,3}\d{1,3}(?!\d|\.\d(?!\d))"
    r"|(?<!\d)(?<!\d\.)(?<!version )(?<!firmware )[1-9]\d{1,2}(?:\.\d{1,3}){3}(?=\.\d(?!\d|\.\d))"
)
#: The same with hyphens (``ip-192-0-2-7``), and with commas in an FTP
#: command (``PORT 192,0,2,7,195,80``). A small number first is a time or
#: a version (``10-57-33-123``) unless a word says otherwise.
_IPV4_DASHED = re.compile(
    r"(?i)(?<!\d)(?<!\d[_-])"
    r"(?:(?:(?<=\bip[ _-])|(?<=\bhost[ _-])|(?<=\bdhcp[ _-])|(?<=\bpool[ _-])"
    r"|(?<=\bclient[ _-])|(?<=\bdyn[ _-])|(?<=\bstatic[ _-]))(?=\d)"
    r"|(?=[6-9]\d|[12]\d\d)|(?<=[a-z][_-])(?=\d\d))"
    r"\d{1,3}(?P<sep>[_-])\d{1,3}(?:(?P=sep)\d{1,3}){2}(?![_-]?\d)"
)
_IPV4_FTP = re.compile(r"(?i)(?<=port )\d{1,3}(?:,\d{1,3}){3}|(?<=mode \()\d{1,3}(?:,\d{1,3}){3}")
#: An IPv6 address as reverse DNS writes it.
_V6_ARPA = re.compile(r"(?i)(?<![\w.])(?:[0-9a-f]\.){4,32}(?=ip6\b)")
#: Runs of the characters an IPv6 address is written with. Each run is
#: searched for an address by :meth:`Anonymizer._ipv6_in`, in linear time:
#: a pattern that finds the address itself backtracks without bound on
#: long runs of hex and colons (a DHCP client id, say).
_V6_RUN = re.compile(r"[0-9A-Fa-f:.]+")
_V6_ZONE = re.compile(r"%[\w.-]+")
#: The longest text form of an IPv6 address (with an IPv4 tail).
_V6_MAX = 45
#: Six or more pairs of hex digits with one separator: a MAC address, or
#: a longer run that ends in one (a DHCP client's DUID) or begins with two
#: (the kernel's ``MAC=``: to, from, type). With spaces between, as the
#: kernel dumps headers, only with a letter in it.
_MAC_RUN = re.compile(
    r"(?i)(?<![0-9a-z])[0-9a-f]{2}(?P<sep>[:_-])[0-9a-f]{2}(?:(?P=sep)[0-9a-f]{2}){4,}"
    r"(?![0-9a-z])"
    r"|(?<![0-9a-z])(?=[0-9 ]{0,24}[a-f])[0-9a-f]{2}(?: [0-9a-f]{2}){5,}(?![0-9a-z])"
)
#: Other spellings: without leading zeros, in Cisco's groups of four, in
#: two halves, and bare (with a letter in it, or it is just a number).
_MAC = re.compile(
    r"(?i)(?<![\w:.])[0-9a-f]{1,2}(?::[0-9a-f]{1,2}){5}(?![\w:])"
    r"|(?<![0-9a-z])[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}(?![0-9a-z])"
    r"|(?<![0-9a-z])(?=[0-9-]{0,12}[a-f])[0-9a-f]{6}-[0-9a-f]{6}(?![0-9a-z])"
)
_HEX_PAIR = re.compile(r"(?i)[0-9a-f]{2}")
#: Twelve hex digits without separators: a MAC as a value of a key that
#: says so, and in free text if there is a letter in it.
_BARE_MAC = re.compile(r"(?i)[0-9a-f]{12}")
_BARE_MAC_IN_TEXT = re.compile(r"(?i)(?<![0-9a-z-])(?=[0-9]{0,11}[a-f])[0-9a-f]{12}(?![0-9a-z])")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w-]|\.[\w-])")
#: A URL in free text; a full stop or bracket at its end belongs to the
#: sentence.
_URL = re.compile(r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://[^\s\"'<>]*[^\s\"'<>.,;:!?)\]]")
_KEY = r"[A-Za-z_][\w.-]*"


def _pair_pattern(bare: str) -> re.Pattern[str]:
    """key="quoted value", key='quoted value' or key=bare_value, as Sophos
    and many firewalls log. A quoted value ends at the quote that the next
    pair or the end of the line follows, so that a path ending in a
    backslash (``"C:\\Users\\x\\"``) does not swallow the next pair; failing
    that, at the first unescaped quote (``"frank \\"the boss\\" miller"``); and
    a value cut off at the end of a line (a long raw line is truncated)
    runs to the end."""
    return re.compile(
        rf"(?<![\w.-])(?P<key>{_KEY})="
        # Only a value whose first quote is escaped can end in a backslash,
        # and such a value is searched 1 KiB far at most: without both, a
        # line of many unterminated pairs is searched to its end per pair.
        rf'(?:"(?=[^"\n]*\\")(?P<q1>[^\n]{{0,1024}}?)"(?=\s+{_KEY}=|\s*$)'
        r'|"(?P<q2>(?:[^"\\]|\\.)*)"'
        r'|"(?P<q3>(?:[^"\\]|\\.)*\\?)$'
        r"|'(?P<sq>[^'\n]*)'"
        rf"|(?P<bare>{bare}))"
    )


#: A bare value may hold balanced brackets (``f(x)``, ``a[1]``), but ends
#: before a closing one it did not open: ``jdoe(uid=1000)`` keeps its ")".
_PAIR = _pair_pattern(r"(?:[^\s\"'()\[\]]|\([^\s\"'()]*\)|\[[^\s\"'\[\]]*\])+")
#: CEF extension values may hold spaces: a value runs to the next
#: ``key=`` (and ``\=`` is an escaped equals sign).
_CEF_PAIR = _pair_pattern(rf"(?:[^\s=\\\"]|\\.)+(?:\s+(?!{_KEY}=)(?:[^\s=\\]|\\.)+)*")
#: "key": number in JSON payloads (``"latitude": 52.52``).
_JSON_NUMBER = re.compile(
    r'"(?P<key>[A-Za-z_][\w.-]*)"\s*:\s*(?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)
#: Tokens that are secrets wherever they stand: JSON web tokens, bearer
#: tokens and the prefixed keys of common services.
_TOKEN = re.compile(
    r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]+"
    r"|(?i:\bbearer)\s+[\w.~+/-]{8,}=*"
    r"|(?i:\bbasic)\s+(?:[A-Za-z0-9+/]{4,}={1,2}|(?=[a-z0-9+/]*[A-Z])(?=[A-Za-z+/]*\d)"
    r"(?:[A-Za-z0-9+/]{4}){2,}\b)"
    r"|(?i:(?<=\bauthorization: ))\w+ [^\s\"',]+"
    r"|\b(?:sk|pk|rk)_(?:live|test)_\w{8,}"
    r"|\b(?:ghp|gho|ghu|ghs|ghr|github_pat|glpat|xox[abprs])[-_]\w{8,}"
)
#: A secret named in free text or in a dictionary's text form
#: (``password: hunter2``, ``'token': 'abc'``): up to what ends the value.
_NAMED_SECRET = re.compile(
    r"(?i)(?P<lead>(?<![\w.-])[\w.-]{0,40}?"
    r"(?:password|passwd|passphrase|secret|token|api_?key|credential|community|psk|pwd)"
    r"[\w-]{0,20}\\?[\"']?\s?:\s?\\?[\"']?)(?P<secret>[^\s\"'\\,;|}\]][^\"'\\,;|}\]\n]*)"
)
#: The same without a colon: a number, or a word with one in it, after
#: the name of a secret (``password is hunter2``, ``PIN 4711``), and the
#: digits of a code. Three digits or fewer are a count
#: (``password 3 attempts left``).
_SPOKEN_SECRET = re.compile(
    r"(?i)(?P<lead>\b(?:(?:password|passwd|passphrase|passcode|psk|wep|pin|otp|secret)(?: is| was)?"
    r"[ :]{1,2}(?!\d{1,3}\b)(?![\w.-]{1,64}=[^=\s])(?=[^\s\"',;]{0,64}\d)"
    r"|(?<!error )(?<!exit )(?<!status )(?<!reason )(?<!return )(?<!http )"
    r"(?<!response )(?<!result )"
    r"code[ :]{1,2}(?=\d{4,8}\b)))"
    r"(?P<secret>[^\s\"',;)]+)"
)
#: What a RADIUS server writes when it logs passwords:
#: ``Login incorrect (...): [jdoe/hunter2] (from client ...)``.
_RADIUS_LOGIN = re.compile(
    r"(?<=[:)] \[)(?P<user>[^\s/\[\]]{1,128})/(?P<secret>[^\]]{1,128})(?=\])"
)
#: A telephone number: with a country's or an area's code and what
#: separates them, long and with a "+", or after a word that says so. Other
#: digits that start with zeros are ids (Sophos' ``log_id``).
_PHONE = re.compile(
    r"(?i)(?:(?<![\w.,:/=+\"'-])(?:\+[1-9]\d{0,3}(?:[ /(-]{1,2}\d{1,9}\)?){1,6}(?<=\d{3})"
    r"|(?:\+|00)[1-9]\d{9,14}|0[1-9]\d{1,4}[/-]\d{4,10})"
    r"|(?:(?<=\bcall )|(?<=\bcalled )|(?<=\bcalling )|(?<=\bcaller )|(?<=\bfrom )|(?<=\bto )"
    r"|(?<=\bphone )|(?<=\btel )|(?<=\bsms )|(?<=\bnumber )|(?<=\bdial )|(?<=\bdialing )"
    r"|(?<=\bphone: )|(?<=\btel: )|(?<=\btel:)|(?<=\bsip:))"
    r"(?:\+|0)[\d/-]{6,15}\d)"
    r"(?![\w./-]|:\d)"
)
#: A long run of base64: a WireGuard or SSH key, a certificate.
_KEY_MATERIAL = re.compile(
    r"(?<![\w+/=])(?=[a-z0-9+/]*[A-Z])(?=[A-Z0-9+/]*[a-z])(?=[A-Za-z+/]*\d)"
    r"[A-Za-z0-9+/]{32,}={0,2}(?![\w+/=])"
)
#: Decimal degrees as a pair (``52.520008, 13.404954``): a position.
_COORDINATES = re.compile(
    r"(?<![\w.])-?\d{1,3}\.\d{4,}(?:,\s*|\s+)-?\d{1,3}\.\d{4,}(?![\w.])"
    r"|\d{1,3}\s?\u00b0\s?\d{1,2}\s?['\u2032]\s?(?:[\d.]{1,8}\s?(?:[\"\u2033]|''))?\s?[NSEWO]\b"
    r"|(?i:(?<=\blat )|(?<=\blon )|(?<=\blat: )|(?<=\blon: ))-?\d{1,3}\.\d{4,}(?![\w.])"
    r"|(?i:(?<=\bgeo )|(?<=\blat )|(?<=\bgps )|(?<=\bposition )|(?<=\bcoordinates ))"
    r"-?\d{1,3}\.\d+(?:,\s*|\s+|/)-?\d{1,3}\.\d+(?![\w.])"
)
#: A mobile or device number named in free text (``IMEI 356938035643809``).
_DEVICE_NUMBER = re.compile(
    r"(?i)(?P<lead>\b(?:imei|imsi|iccid|msisdn|meid)\b[\s:=#]*)(?P<number>\+?\d{10,22})\b"
    r"|(?P<lead_serial>\b(?:serial(?: ?number| no\.?)?|s/n|sn)\b[\s:=#]{1,3})"
    r"(?P<serial>(?=[\w-]{0,30}\d)[\w-]{4,40})"
)
#: A host name of two or more labels in free text, as resolvers log them
#: (``query[A] nas.home.example from ...``). The last label is letters
#: only, and names of files are left alone.
_FQDN = re.compile(
    r"(?<![\w.@/\\-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?P<tld>[A-Za-z]{2,24})(?![\w@=-]|\.[\w-]|\()"
)
_FILE_ENDINGS = frozenset(
    {
        "bin",
        "cfg",
        "conf",
        "crt",
        "csr",
        "csv",
        "db",
        "der",
        "exe",
        "gz",
        "html",
        "ini",
        "jpg",
        "js",
        "json",
        "key",
        "ko",
        "lua",
        "lock",
        "log",
        "md",
        "mount",
        "path",
        "pem",
        "php",
        "pid",
        "png",
        "py",
        "service",
        "sh",
        "slice",
        "so",
        "sock",
        "socket",
        "target",
        "tar",
        "timer",
        "toml",
        "txt",
        "uc",
        "xml",
        "yaml",
        "yml",
        "zip",
    }
)
#: Domains that are stand-ins or examples already.
_EXAMPLE_DOMAINS = ("example", "example.com", "example.net", "example.org", "invalid", "test")
#: "key": "value" in JSON payloads; a value cut off at the end runs to it.
_JSON_PAIR = re.compile(
    r'"(?P<key>[A-Za-z_][\w.-]*)"\s*:\s*"(?P<quoted>(?:[^"\\]|\\.)*)(?P<end>"|\\?$)'
)
#: A header with an RFC 3339 time stamp and then a host, as rsyslog
#: forwards (``<34>2026-12-10T10:00:06+01:00 host tag: msg``); the library
#: reads it as no known format, so it learns no host name from it.
_ISO_HEADER = re.compile(
    r"^(?P<lead>(?:<\d{1,3}>)?(?:\d )?\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?"
    r"(?:Z|[+-]\d\d:?\d\d)? )(?P<host>[A-Za-z0-9][\w.-]*)(?= \S)"
)
#: Sophos UTM's header after PRI: date and time joined by "-", then the
#: host, then the program. The library reads no host name from it.
_UTM_HEADER = re.compile(r"(?<=\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d )(?P<host>[\w.-]+)(?= \S)")
#: Names that firewalls write into free text in a fixed phrase: the
#: gateway of an SFOS Gateway line (as ``parsers.sfos_gateway`` reads it),
#: a VPN connection, and a user in quotes (SFOS does not escape quotes
#: inside ``message``, so ``"Administrator "jdoe" logged in"`` is no pair).
_PHRASES = (
    (re.compile(r"(?<![\w-])Gateway (?P<name>\S(?:[^\"]{0,62}\S)?) is (?:Up|Down)\b"), "host"),
    (
        re.compile(
            r"(?i)(?<![\w-])(?:IPsec|SSL VPN|L2TP|PPTP|RED|VPN) (?:connection|tunnel) "
            r"['\"]?(?P<name>[\w.@-]{1,64})"
        ),
        "value",
    ),
    (
        re.compile(r"(?i)(?<![\w-])(?:User|Administrator|Admin) ['\"](?P<name>[^'\"=]{1,64})['\"]"),
        "user",
    ),
    # SFOS names a user by display name, unquoted, before what happened.
    (
        re.compile(
            r"(?<![\w-])User (?P<name>[^'\"=@\s][^\"=@]{0,62}?) "
            r"(?=(?:failed|logged|authenticated|connected|disconnected)\b)"
        ),
        "user",
    ),
    (
        re.compile(
            r"(?<![\w-])(?:Admin|Administrator) "
            r"(?P<name>[A-Z][^'\"=@\s]*(?: [A-Z][^'\"=@\s]*){0,3}) "
            r"(?=(?:changed|added|deleted|logged|updated|created)\b)"
        ),
        "user",
    ),
    (re.compile(r"(?i)(?<![\w-])for user ['\"]?(?P<name>[\w.@\\-]{1,64})"), "user"),
    (
        re.compile(r"(?<![\w-])Client (?P<name>[\w.-]{1,64}) (?=associated|joined|connected)"),
        "host",
    ),
    (re.compile(r"(?i)(?<![\w-])assigned (?:\S+ )?to (?P<name>[\w.-]{1,64})"), "host"),
    (re.compile(r"(?i)(?<![\w-])station (?P<name>[\w.-]{1,64})"), "host"),
    (re.compile(r"(?<![\w-])SSID '(?P<name>[^']{1,64})'"), "ssid"),
    (re.compile(r'(?<![\w-])SSID "(?P<name>[^"]{1,64})"'), "ssid"),
    (re.compile(r"(?<![\w-])SSID (?P<name>[^\s'\"]{1,64})"), "ssid"),
    (re.compile(r"(?<![\w-])(?:on|to|from) AP (?P<name>[\w.-]{1,64})"), "host"),
)
#: First labels of host names that are ordinary words: scrubbing them
#: elsewhere would garble lines ("SSL VPN") and hint at the name.
_COMMON_LABELS = frozenset(
    {
        "ap",
        "fw",
        "gateway",
        "gw",
        "home",
        "imap",
        "mail",
        "office",
        "remote",
        "router",
        "smtp",
        "vpn",
        "web",
        "wlan",
        "www",
    }
)
#: Names of gateways, zones and networks that say nothing, and stand as
#: words in half of all lines.
_COMMON_NAMES = frozenset(
    "default dmz firewall gateway guest internet lan local network server vpn wan wifi wlan".split()
)
#: What :meth:`Anonymizer.words` looks at: things that stay though they
#: hold letters (times, stand-ins, hexadecimal flags, the keys of pairs),
#: and every other run of letters, digits, "_" and "-" with a letter in it.
_MONTHS = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_MARKS = r"\u0300-\u036f\u064b-\u065f\u0900-\u0dff\u0e31-\u0e4e\u200c\u200d"
_WORDS = re.compile(
    r"(?P<kept>\d{4}[-:/]\d\d[-:/]\d\d[-T ]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?"
    rf"|\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),? )?(?:{_MONTHS})\s{{1,2}}\d{{1,2}}\b"
    r"|\buser\d+@example\.com\b"
    r"|\b02:00:00:00:00:[0-9a-f]{2}\b"
    r"|\b2001:db8::[0-9a-f]{1,4}\b"
    r"|\b0200000000[0-9a-f]{2}\b"
    # Eight digits can be an address.
    r"|\b0x0*[0-9a-fA-F]{1,6}\b"
    # The kernel's packet mark, and Sophos' countries.
    r"|\bMARK=[0-9a-f]{1,8}\b"
    r"|\b(?:src|dst)_country(?:_code)?=\"?(?:[A-Z]{2,3}|R1)\b"
    # Cisco's message ids: ``%ASA-6-302013``.
    r"|%[A-Z][A-Z0-9_]{1,30}-\d-[A-Z0-9_]{3,40}\b)"
    # A rule's label, as EdgeOS, VyOS and UniFi write it: ``[WAN_IN-D-2000]``,
    # ``[WAN_LOCAL-default-D]``. The chain's name may be the user's.
    r"|(?<=\[)(?P<chain>[^\s\[\]]{1,96}?)"
    r"(?P<rule>-(?:[ABDR]|RET|DNAT)-\d{1,10}|-(?:\d{1,6}|default|DEFLT|EST|INV|REL)-[A-Z])(?=\])"
    r"|(?<![\w.-])(?P<key>[A-Za-z_][\w.-]{0,63})(?==)"
    r"|(?P<quote>\\?[\"'])(?P<name>[^\W\d][\w.-]{0,63})(?P=quote)(?=\s?:)"
    # The bound: a long run of digits and hyphens is not read again and again.
    rf"|(?P<word>[\d_-]{{0,64}}[^\W\d_][\w{_MARKS}-]*)"
)
_PIECE = re.compile(r"([a-z]{1,40})(\d{1,4})")
_QUANTITY = re.compile(
    r"\d{1,9}(?:[bkmgtsdhwvcfpnx]|[kmgt]i?bi?t?|[kmgt]?bps|[mun]s|min|sec|dbm?|[kmg]?hz"
    r"|ma|mv|kwh?|st|nd|rd|th|ax|ac|be)"
)
#: ``enp3s0``, ``eno1``, ``wlp2s0f1``, ``enp1s0f0np0``.
_INTERFACE = re.compile(r"(?:en|wl|ww)p\d{1,3}s\d{1,3}(?:f\d{1,2})?(?:np\d|d\d|u\d){0,2}")
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
#: The body of a CEF line whose ``CEF:`` was read as the program's name.
_CEF_BODY = re.compile(r"\d\|[^|\n]{0,64}\|[^|\n]{0,64}\|")
#: Names that stand-ins are given.
_STAND_IN = re.compile(r"\b(?:user|host|url|device|phone|file|place|value|word)\d+\b")
#: Marks a scrub replacement that applies only to a capitalised match.
_CAPITAL_ONLY = "\x00"
#: Values that name a product, not a device or a person.
PRODUCT_VALUES = frozenset({"SFW"})
#: Built-in account names: they name a role that every installation has,
#: not a person, and replacing them would also garble ordinary words
#: such as "Web Admin Console" in a line's free text.
GENERIC_ACCOUNTS = frozenset(
    {"admin", "administrator", "root", "guest", "system", "anonymous", "nobody"}
)
#: Short numbers and percentages (``3``, ``5.30%``): Sophos' System Health
#: lines use ``user=`` for CPU time and ``users=`` for a count of users.
#: Longer digit runs (phone numbers, IMEIs, ids) are still replaced.
_NUMBER = re.compile(r"-?\d{1,6}(?:\.\d+)?%?")
#: Kinds whose values are replaced even when they are short numbers: a
#: serial number, a phone number or a position says who or where.
_ALWAYS_REPLACED = frozenset({"device", "phone", "place"})
#: What a secret is replaced with: equal secrets need not look equal.
SECRET = "[secret]"  # noqa: S105 - the stand-in, not a password
#: A key followed by a quoted or bare value, to find the values of
#: SAFE_KEYS that scrub() must leave alone.
_SAFE_PAIR = re.compile(r'(?<![\w.-])(?P<key>[A-Za-z_][\w.-]*)=(?:"[^"]*"|\S*)')

#: Stems that mark a key's value as identifying. A key is split into
#: parts at "_", ".", "-" and camelCase; a part that starts or ends with a
#: stem counts, so CEF's ``suser``/``dvchost``/``fname``, Fortinet's
#: ``devname``/``unauthuser`` and Sophos' ``override_authorizer`` do.
SENSITIVE_STEMS = (
    "user",
    "usr",
    "login",
    "account",
    "mail",
    "sender",
    "recipient",
    "host",
    "fqdn",
    "domain",
    "url",
    "uri",
    "refer",
    "name",
    "dev",
    "serial",
    "uuid",
    "guid",
    "computer",
    "client",
    "ssid",
    "subject",
    "file",
    "path",
    "request",
    "comment",
    "descr",
    "location",
    "city",
    "latitude",
    "longitude",
    "imei",
    "imsi",
    "phone",
    "author",
    "owner",
    "mac",
    "server",
    "site",
    "query",
    "cookie",
    "sess",
    "sha",
    "md5",
    "hash",
    "uid",
    "agent",
    "issuer",
    "peer",
    "station",
    "tunnel",
    "mobile",
    "group",
    "coord",
    "position",
    "iccid",
    "msisdn",
    "meid",
    "display",
)
#: Short words that count only as a whole part (``to``, not ``total``):
#: LDAP's dn/cn/ou, serial numbers, CEF's custom strings and NT domains.
SENSITIVE_WORDS = frozenset(
    {
        "to",
        "from",
        "dst_user",
        "sni",
        "dn",
        "cn",
        "ou",
        "sn",
        "apsn",
        "fctsn",
        "fctemssn",
        "hwid",
        "sntdom",
        "dntdom",
        "sproc",
        "dproc",
        "cs1",
        "cs2",
        "cs3",
        "cs4",
        "cs5",
        "cs6",
        "lat",
        "lon",
        "lng",
        "gps",
        "geo",
        "esn",
        "apn",
    }
)
#: Parts of a key whose value is a secret: replaced as ``[secret]``
#: whatever it looks like, numbers too. A part counts if it is one of
#: SECRET_WORDS or starts or ends with one of SECRET_STEMS.
SECRET_STEMS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "apikey",
    "credential",
    "community",
    "privkey",
    "bearer",
)
SECRET_WORDS = frozenset({"pass", "pwd", "pw", "psk", "key", "pin", "otp"})
#: Whole keys that name someone or something, though no part says so.
SENSITIVE_KEYS = frozenset(
    {
        "remote_id",
        "ike_id",
        "nas_id",
        "red_id",
        "memberof",
        "flexstring1",
        "flexstring2",
        "ap",
        "ap_name",
        # UniFi: what an administrator changed, old and new, as one text.
        "unifisettingschanges",
        "unifiadmin",
    }
)
#: Parts that start or end with a stem but name nothing identifying.
_HARMLESS_PARTS = frozenset({"profile", "profiles", "domains_count"})
#: Last parts that make a key harmless whatever it is about: the port,
#: version or model of a device.
_HARMLESS_ENDINGS = frozenset(
    {"port", "version", "model", "qty", "count", "rssi", "band", "channel", "width"}
)
#: Keys that contain a stem but carry no identifying value. Only plain
#: categories belong here: nothing a person names.
SAFE_KEYS = frozenset(
    {
        "log_type",
        "log_component",
        "log_subtype",
        "status",
        "priority",
        "timezone",
        "device_model",
        "src_country",
        "dst_country",
        "protocol",
        "app_name",
        # SSL/TLS inspection: the certificate's key algorithm and size,
        # such as KEY_TYPE__UNKNOWN and Unknown on SFOS 22
        # (tests/corpus/sophos/sfos22-content-filtering-ssl-*.json), not
        # a secret key.
        "key_type",
        "key_param",
        "application",
        "app_category",
        "app_risk",
        "fw_rule_type",
        "fw_rule_section",
        "devtype",
        "dev_type",
        "osname",
        "os_name",
        "category",
        "url_category",
        "web_category",
        "file_size",
        "filesize",
    }
)
_DOC_V4 = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_KEPT_V4 = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/32"),
    ipaddress.ip_network("255.255.255.255/32"),
    *_DOC_V4,
)


#: Shorter values are not searched for in free text: "a" or "on" would
#: replace parts of ordinary words.
MIN_SCRUB = 3


def _parts(key: str) -> list[str]:
    spaced = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key)
    return [part for part in re.split(r"[_.-]", spaced.lower()) if part]


def is_secret_key(key: str) -> bool:
    if key.lower() in SAFE_KEYS:
        return False
    return any(
        part in SECRET_WORDS or part.startswith(SECRET_STEMS) or part.endswith(SECRET_STEMS)
        for part in _parts(key)
    )


def is_sensitive_key(key: str) -> bool:
    if is_secret_key(key):
        return True
    if key.lower() in SAFE_KEYS:
        return False
    if key.lower() in SENSITIVE_KEYS:
        return True
    parts = _parts(key)
    if parts and parts[-1] in _HARMLESS_ENDINGS:
        return False
    for part in parts:
        if part in SENSITIVE_WORDS:
            return True
        if part in _HARMLESS_PARTS:
            continue
        if any(part.startswith(stem) or part.endswith(stem) for stem in SENSITIVE_STEMS):
            return True
    return False


def known_word(token: str) -> bool:
    """Whether ``token`` (letters, digits, "_" and "-") is made only of
    words logs are written in, short numbers and quantities."""
    return all(_known_piece(piece) for piece in re.split(r"[-_]", token) if piece)


def known_key(key: str) -> bool:
    """Whether ``key`` is one that a program gives, not a name: made of
    words logs are written in, with dots as well."""
    return all(known_word(part) for part in key.removeprefix("UNIFI").split("."))


def _known_piece(piece: str) -> bool:
    low = piece.lower()
    if _in_vocabulary(piece) or (len(low) == 1 and low.isascii()):
        return True
    if low.isdigit():
        return len(low) <= 5  # six are half a MAC address (``ESP_1A2B3C``)
    word = _PIECE.fullmatch(low)
    if word is not None:
        # One digit after any word, more only where numbers are usual:
        # ``admin123`` and ``guest2026`` are passwords.
        if word.group(1) in NUMBERED:
            return True
        if len(word.group(2)) == 1 and _in_vocabulary(piece[: word.end(1)]):
            return True
    if _QUANTITY.fullmatch(low) or _INTERFACE.fullmatch(low):
        return True
    parts = _CAMEL.findall(piece)
    return len(parts) > 1 and "".join(parts) == piece and all(map(_in_vocabulary, parts))


def _in_vocabulary(word: str) -> bool:
    low = word.lower()
    if low in WORDS_AND_NAMES:  # ``bond0``, ``PIM``, but not ``Bond``
        return word in (low, word.upper())
    return low in VOCABULARY


class Anonymizer:
    """Replaces identifying values, the same value the same way each time."""

    def __init__(self) -> None:
        self._v4: dict[str, str] = {}
        self._v6: dict[str, str] = {}
        self._mac: dict[str, str] = {}
        self._mac_out: set[str] = set()
        self._email: dict[str, str] = {}
        #: Stand-ins by value, whatever its case and whichever key named it.
        self._values: dict[str, tuple[str, str]] = {}
        #: Names of stand-ins that mean something in what came in.
        self._taken: set[str] = set()
        self._kinds: dict[str, int] = {}
        self._value_out: set[str] = set()
        self._scrub: tuple[int, re.Pattern[str] | None, dict[str, str]] = (-1, None, {})

    # --- single values -------------------------------------------------------

    def ipv4(self, text: str) -> str:
        try:
            address = ipaddress.IPv4Address(text)
        except ValueError:
            octets = text.split(".")
            if len(octets) != 4 or not all(o.isdigit() and int(o) <= 255 for o in octets):
                return text
            # Zero-padded (010.001.002.003): the same address to a reader.
            address = ipaddress.IPv4Address(".".join(str(int(o)) for o in octets))
            text = str(address)
        if any(address in network for network in _KEPT_V4):
            return text
        if text not in self._v4:
            index = len(self._v4)
            network = _DOC_V4[index // 254] if index < 3 * 254 else None
            self._v4[text] = str(network.network_address + 1 + index % 254) if network else "[ipv4]"
        return self._v4[text]

    def ipv6(self, text: str) -> str:
        bare = text.split("%", 1)[0]
        try:
            address = ipaddress.IPv6Address(bare)
        except ValueError:
            return text
        if address.is_loopback or address.is_unspecified:
            return text
        if address.ipv4_mapped is not None:
            return f"::ffff:{self.ipv4(str(address.ipv4_mapped))}"
        if address in ipaddress.ip_network("2001:db8::/32"):
            return text
        key = str(address)  # one address, however it is spelled
        if key not in self._v6:
            self._v6[key] = f"2001:db8::{len(self._v6) + 1:x}"
        return self._v6[key]

    def mac(self, text: str) -> str:
        digits = re.sub(r"[^0-9a-f]", "", text.lower())
        key = ":".join(digits[i : i + 2] for i in range(0, 12, 2))
        if key in self._mac_out:  # already a stand-in
            return text
        if key not in self._mac:
            index = len(self._mac)
            self._mac[key] = f"02:00:00:00:00:{index:02x}" if index < 256 else "[mac]"
            self._mac_out.add(self._mac[key])
        return self._mac[key]

    def email(self, text: str) -> str:
        key = text.lower()
        if key.endswith("@example.com"):  # a stand-in, or an example already
            return text
        if key not in self._email:
            self._email[key] = f"user{len(self._email) + 1}@example.com"
        return self._email[key]

    def value(self, kind: str, text: str) -> str:
        """A stand-in for ``text`` named after ``kind``, e.g. ``host2``."""
        if not text or text in ("-", "N/A", "n/a") or text in self._value_out:
            return text
        if text in PRODUCT_VALUES or text.lower() in GENERIC_ACCOUNTS:
            return text
        if kind not in _ALWAYS_REPLACED and _NUMBER.fullmatch(text):
            return text
        key = text.lower()
        if key not in self._values:
            while True:
                self._kinds[kind] = self._kinds.get(kind, 0) + 1
                stand_in = f"{kind}{self._kinds[kind]}"
                if stand_in not in self._taken:
                    break
            self._values[key] = (kind, stand_in)
            self._value_out.add(stand_in)
        return self._values[key][1]

    def reserve(self, texts: Iterable[str]) -> None:
        """Give out no stand-in that is a name in ``texts`` already: a real
        ``user1`` would look replaced and stay."""
        for text in texts:
            self._taken.update(_STAND_IN.findall(text))
        self._taken -= self._value_out

    def words(self, text: str) -> str:
        """``text`` with every word replaced that is neither a stand-in,
        nor one that logs are written in, keys of pairs too: a device may
        write ``jdoe=home`` or ``'jdoe': wrong code``. The last
        step for a line that is to be shared, after :meth:`scrub`."""

        def shown(word: str) -> str:
            if known_word(word) or word.removesuffix("-domain") in self._value_out:
                return word
            return self.value("word", word)

        def replace(match: re.Match[str]) -> str:
            if (word := match.group("word")) is not None:
                return shown(word)
            if (chain := match.group("chain")) is not None:
                return shown(chain) + match.group("rule")
            for group in ("key", "name"):
                if (key := match.group(group)) is not None:
                    if known_key(key):
                        return match.group(0)
                    quote = match.group("quote") or ""
                    return quote + shown(key) + quote
            return match.group(0)

        return _WORDS.sub(replace, text)

    def host(self, text: str | None) -> str | None:
        """A syslog header's host name: an address stays an address."""
        if text is None:
            return None
        return self._sensitive("host", text)

    def scrub(self, text: str) -> str:
        """Replace, anywhere in ``text``, the values already replaced as
        names: a user named in one line's ``user_name`` is often named
        again in another line's free text. Call it once every line has
        gone through :meth:`text` or :meth:`host`."""
        pattern, replacements = self._scrub_pattern()
        if pattern is None:
            return text
        # Category fields keep their words: log_component="API" is not the
        # first label of api.<domain>, however that host was named.
        kept = _safe_spans(text)

        def replace(match: re.Match[str]) -> str:
            at = match.start()
            if any(start <= at < end for start, end in kept):
                return match.group(0)
            found = match.group(0)
            replacement = replacements[found.lower()]
            if replacement.startswith(_CAPITAL_ONLY):
                # A part of a display name: only where it is written as a
                # name (``Mark``), not the word (``mark``).
                return replacement[1:] if found[:1].isupper() else found
            return replacement

        return pattern.sub(replace, text)

    def _scrub_pattern(self) -> tuple[re.Pattern[str] | None, dict[str, str]]:
        """One pattern for every value to scrub, built again only when a
        value was added: case is ignored (``JDoe`` and ``JDOE``), and a
        host's first label (``nas`` of ``nas.home.example``) and its
        domain count as well. Numbers are left alone: a user id of 4711
        says nothing, but replacing every 4711 would garble byte counts."""
        size, pattern, replacements = self._scrub
        if size == len(self._values):
            return pattern, replacements
        replacements = {}
        variants = [
            variant
            for original, (kind, replacement) in self._values.items()
            for variant in _variants(kind, original, replacement)
        ]
        # Values scrubbed everywhere first: a display name's part, kept
        # only where capitalised, must not shadow a user name or a host
        # label of the same spelling, whichever was learned first.
        for capital_only in (False, True):
            for variant in variants:
                if (len(variant) != 2) is not capital_only:
                    continue
                key = variant[0].lower()
                if key in _COMMON_NAMES:
                    continue
                if len(key) >= MIN_SCRUB and not key.isdigit() and key not in replacements:
                    replacements[key] = _CAPITAL_ONLY + variant[1] if capital_only else variant[1]
        pattern = None
        if replacements:
            alternatives = "|".join(
                re.escape(key) for key in sorted(replacements, key=len, reverse=True)
            )
            pattern = re.compile(rf"(?i)(?<![\w-])(?:{alternatives})(?![\w-])")
        self._scrub = (len(self._values), pattern, replacements)
        return pattern, replacements

    # --- whole lines ---------------------------------------------------------

    def text(self, line: str) -> str:
        """``line`` with every identifying value replaced."""
        line = _UTM_HEADER.sub(lambda m: self._sensitive("host", m.group("host")), line)
        line = _ISO_HEADER.sub(
            lambda m: m.group("lead") + self._sensitive("host", m.group("host")), line
        )
        line = _JSON_PAIR.sub(self._json_pair, line)
        cef = "CEF:" in line or _CEF_BODY.match(line) is not None
        line = (_CEF_PAIR if cef else _PAIR).sub(self._pair, line)
        line = _NAMED_SECRET.sub(self._named_secret, line)
        if "Login " in line:
            line = _RADIUS_LOGIN.sub(
                lambda m: f"{self._sensitive('user', m.group('user'))}/{SECRET}", line
            )
        line = _SPOKEN_SECRET.sub(self._named_secret, line)
        line = _JSON_NUMBER.sub(self._json_number, line)
        line = _URL.sub(lambda m: self.value("url", m.group(0)), line)
        line = _TOKEN.sub(SECRET, line)
        line = _KEY_MATERIAL.sub(lambda m: self.value("value", m.group(0)), line)
        line = _DEVICE_NUMBER.sub(
            lambda m: (
                (m.group("lead") or m.group("lead_serial"))
                + self.value("device", m.group("number") or m.group("serial"))
            ),
            line,
        )
        line = _COORDINATES.sub(lambda m: self.value("place", m.group(0)), line)
        line = _PHONE.sub(lambda m: self.value("phone", m.group(0)), line)
        line = self.phrases(line)
        line = self._hosts_in(line)
        return self.addresses(line)

    def phrases(self, line: str) -> str:
        """``line`` with the names in known phrases replaced (a gateway, a
        VPN connection, a quoted user); a report's own text goes through
        this, as its key=value pairs are not a log line's."""
        for phrase, kind in _PHRASES:
            line = phrase.sub(functools.partial(self._phrase, kind=kind), line)
        return line

    def _phrase(self, match: re.Match[str], kind: str) -> str:
        name = match.group("name")
        if name in self._value_out:
            return match.group(0)  # replaced already, as a pair's value
        start = match.start("name") - match.start()
        end = match.end("name") - match.start()
        whole = match.group(0)
        return whole[:start] + self._sensitive(kind, name) + whole[end:]

    def _hosts_in(self, line: str) -> str:
        """``line`` with host names in free text replaced, but not in the
        values of SAFE_KEYS (``app_name="Microsoft.Teams"``)."""
        kept = _safe_spans(line)

        def replace(match: re.Match[str]) -> str:
            name = match.group(0)
            if match.group("tld").lower() in _FILE_ENDINGS or name in self._value_out:
                return name
            lowered = name.lower()
            if any(lowered == d or lowered.endswith("." + d) for d in _EXAMPLE_DOMAINS):
                return name
            if any(start <= match.start() < end for start, end in kept):
                return name
            return self._sensitive("host", name)

        return _FQDN.sub(replace, line)

    def _json_number(self, match: re.Match[str]) -> str:
        key, number = match.group("key"), match.group("number")
        replaced = self._key_value(key, number)
        if replaced == number:
            return match.group(0)
        return match.group(0)[: match.start("number") - match.start()] + f'"{replaced}"'

    def addresses(self, line: str) -> str:
        """``line`` with addresses (e-mail, MAC, IPv4, IPv6) replaced."""
        line = _EMAIL.sub(lambda m: self.email(m.group(0)), line)
        line = _MAC_RUN.sub(self._mac_run, line)
        line = _MAC.sub(lambda m: self.mac(m.group(0)), line)
        line = _BARE_MAC_IN_TEXT.sub(lambda m: self.mac(m.group(0)).replace(":", ""), line)
        line = _V6_ARPA.sub("[ipv6].", line)
        line = _IPV4.sub(lambda m: self.ipv4(m.group(0)), line)
        line = _IPV4_DASHED.sub(lambda m: self._ipv4_with(m.group("sep"), m.group(0)), line)
        line = _IPV4_FTP.sub(lambda m: self._ipv4_with(",", m.group(0)), line)
        return self._ipv6_in(line)

    def _ipv4_with(self, separator: str, text: str) -> str:
        """An address whose numbers are not joined by dots; anything else
        (four short numbers of another meaning) stays."""
        if sum(char.isdigit() for char in text) < 6:
            return text
        return self.ipv4(text.replace(separator, ".")).replace(".", separator)

    def _mac_run(self, match: re.Match[str]) -> str:
        """A run of six or more hex pairs: the addresses in it replaced,
        its length and separator kept."""
        run = match.group(0)
        pairs = _HEX_PAIR.findall(run)
        if len(pairs) == 6:
            return self.mac(run)
        separator = match.group("sep") or " "
        if len(pairs) == 14:  # an Ethernet header: to, from, type
            found = [self.mac(":".join(pairs[:6])), self.mac(":".join(pairs[6:12])), *pairs[12:]]
        else:
            found = ["00"] * (len(pairs) - 6) + [self.mac(":".join(pairs[-6:]))]
        return separator.join(found).replace(":", separator)

    def _named_secret(self, match: re.Match[str]) -> str:
        return match.group("lead") + SECRET

    def _ipv6_in(self, line: str) -> str:
        """``line`` with IPv6 addresses replaced. Within each run of hex
        digits, colons and dots, the address is the longest text that
        ``ipaddress`` accepts, starting as early as possible (a colon may
        lead, as in ``addr:2001:db8::5``) and ending at the run's end or
        before a full stop or colon that ends it (``... from fe80::1.``)."""
        out: list[str] = []
        done = 0
        for run in _V6_RUN.finditer(line):
            text = run.group(0)
            if text.count(":") < 2 or _MAC_RUN.fullmatch(text):
                continue
            end = run.end()
            zone = _V6_ZONE.match(line, end)
            after = line[zone.end() if zone else end : (zone.end() if zone else end) + 1]
            if after.isalnum() or after == "_":
                continue  # part of a longer word
            before = line[run.start() - 1 : run.start()]
            found = _v6_span(text, word_before=before.isalnum() or before == "_")
            if found is None:
                continue
            start, stop = found
            stop_in_line = run.start() + stop
            if zone and stop == len(text):
                stop_in_line = zone.end()
            out.append(line[done : run.start() + start])
            out.append(self.ipv6(line[run.start() + start : stop_in_line]))
            done = stop_in_line
        out.append(line[done:])
        return "".join(out)

    def _pair(self, match: re.Match[str]) -> str:
        key = match.group("key")
        for group, opening, closing in (
            ("q1", '"', '"'),
            ("q2", '"', '"'),
            ("q3", '"', ""),
            ("sq", "'", "'"),
            ("bare", "", ""),
        ):
            value = match.group(group)
            if value is not None:
                return f"{key}={opening}{self._key_value(key, value)}{closing}"
        return match.group(0)  # pragma: no cover - one group always matches

    def _json_pair(self, match: re.Match[str]) -> str:
        key = match.group("key")
        replaced = self._key_value(key, match.group("quoted"))
        end = match.group("end")
        return (
            match.group(0)[: match.start("quoted") - match.start()]
            + replaced
            + ('"' if end == '"' else "")
        )

    def _key_value(self, key: str, value: str) -> str:
        if "mac" in key.lower() and _BARE_MAC.fullmatch(value):
            return self.mac(value)
        if is_sensitive_key(key):
            return self._sensitive(key, value)
        return value  # addresses inside are handled with the whole line

    def _sensitive(self, key: str, value: str) -> str:
        """An address keeps looking like an address; anything else becomes
        a name derived from the key, such as ``user1`` or ``host3``. A
        secret becomes ``[secret]``, whatever it is."""
        if is_secret_key(key):
            return SECRET if value and value not in ("-", "N/A", "n/a") else value
        if _EMAIL.fullmatch(value):
            return self.email(value)
        if (run := _MAC_RUN.fullmatch(value)) is not None:
            return self._mac_run(run)
        if _MAC.fullmatch(value):
            return self.mac(value)
        if _IPV4.fullmatch(value):
            return self.ipv4(value)
        if ":" in value:
            try:
                ipaddress.IPv6Address(value.split("%", 1)[0])
            except ValueError:
                pass
            else:
                return self.ipv6(value)
        return self.value(_kind(key), value)


def _safe_spans(text: str) -> list[tuple[int, int]]:
    """Where in ``text`` the pairs of SAFE_KEYS stand."""
    return [
        pair.span() for pair in _SAFE_PAIR.finditer(text) if pair.group("key").lower() in SAFE_KEYS
    ]


def _v6_span(text: str, *, word_before: bool) -> tuple[int, int] | None:
    """Where in ``text`` (a run of hex digits, colons and dots) an IPv6
    address is, or None. Only candidates up to the longest address form
    are tried, so a long run costs little."""
    # An address ends in "::" at most; what more there is belongs to the text.
    body = len(text.rstrip(".:"))
    ends = range(min(len(text), body + 2), body - 1, -1)
    starts = [] if word_before else [0]
    # After a colon (``addr:2001:db8::5``) or an ellipsis.
    first = max(0, body - _V6_MAX - 1)
    starts += [i + 1 for i, char in enumerate(text[first:], first) if char in ":."]
    for start in starts:
        for stop in ends:
            if not 2 <= stop - start <= _V6_MAX:
                continue
            candidate = text[start:stop]
            if candidate.count(":") < 2:
                continue
            try:
                ipaddress.IPv6Address(candidate)
            except ValueError:
                continue
            return start, stop
    return None


def _variants(kind: str, original: str, replacement: str) -> list[tuple[str, ...]]:
    """Spellings of a replaced value to scrub elsewhere, with their stand-ins."""
    variants: list[tuple[str, ...]] = [(original, replacement)]
    if kind == "user" and " " in original:
        # A display name's parts name the person on their own too, where
        # they are written as names (marked by a third item).
        variants += [
            (part, replacement, "capital")
            for part in original.split()
            if len(part) >= 3 and part.isalpha() and part.lower() not in GENERIC_ACCOUNTS
        ]
    if kind == "host" and "." in original and not _IPV4.fullmatch(original):
        labels = original.split(".")
        if labels[0].lower() not in _COMMON_LABELS:
            variants.append((labels[0], replacement))
        # The domain of a host with three or more labels names the home or
        # the company as well (``vpn.<that domain>``).
        if len(labels) >= 3:
            domain = ".".join(labels[-3:] if len(labels[-2]) <= 3 else labels[-2:])
            if domain != original:
                variants.append((domain, f"{replacement}-domain"))
    return variants


def _kind(key: str) -> str:
    """A short, readable name for what a key holds."""
    parts = _parts(key)
    for kind, stems in (
        ("user", ("user", "usr", "login", "account", "author", "owner")),
        ("host", ("host", "fqdn", "domain", "computer", "client", "sni")),
        ("url", ("url", "uri", "refer", "request")),
        ("device", ("dev", "serial", "imei", "imsi", "uuid", "guid", "iccid", "msisdn", "meid")),
        ("phone", ("phone", "mobile")),
        ("file", ("file", "path")),
        ("place", ("location", "city", "latitude", "longitude", "coord", "position")),
    ):
        if any(part.startswith(stems) or part.endswith(stems) for part in parts):
            return kind
    if any(part in ("lat", "lon", "lng", "gps", "geo") for part in parts):
        return "place"
    if any(part in ("esn", "apn") for part in parts):
        return "device"
    return "value"
