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

Product markers such as Sophos' ``SFW`` stay, so a dump still shows
which device sent it.

This is a best effort, not a guarantee: free text can name anything.
Every command that writes a capture says so, and asks for a review
before the file is shared.
"""

from __future__ import annotations

import ipaddress
import re

# Digits and dots around it would make it part of a longer number; a
# letter or "_" before it does not (``host_192.0.2.7``).
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
# Candidates only: anything with two colons and hex digits; ipaddress
# decides. A MAC (six pairs) is matched before this runs.
# A colon right before it is allowed (``addr:2a01:4f8::5``): the earliest
# start that ipaddress accepts wins, since a failed candidate is kept.
_IPV6 = re.compile(r"(?<![\w.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:%\w+)?(?![\w:])")
_MAC = re.compile(
    r"(?i)(?<![0-9a-f:.-])(?:(?:[0-9a-f]{2}([:-]))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}"
    r"|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})(?![0-9a-f:.-])"
)
#: Twelve hex digits without separators: a MAC only as a value of a key
#: that says so, as elsewhere it may as well be a hash.
_BARE_MAC = re.compile(r"(?i)[0-9a-f]{12}")
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w.-])")
#: key="quoted value" or key=bare_value, as Sophos and many firewalls log.
#: A quoted value may hold escaped quotes (``"frank \"the boss\" miller"``).
_PAIR = re.compile(r'(?P<key>[A-Za-z_][\w.-]*)=(?:"(?P<quoted>(?:[^"\\]|\\.)*)"|(?P<bare>[^\s"]+))')
#: "key": "value" in JSON payloads.
_JSON_PAIR = re.compile(r'"(?P<key>[A-Za-z_][\w.-]*)"\s*:\s*"(?P<quoted>(?:[^"\\]|\\.)*)"')
#: Sophos UTM's header after PRI: date and time joined by "-", then the
#: host, then the program. The library reads no host name from it.
_UTM_HEADER = re.compile(r"(?<=\d{4}:\d\d:\d\d-\d\d:\d\d:\d\d )(?P<host>[\w.-]+)(?= \S)")
#: Values that name a product, not a device or a person.
PRODUCT_VALUES = frozenset({"SFW"})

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
)
#: Short words that count only as a whole part (``to``, not ``total``).
SENSITIVE_WORDS = frozenset({"to", "from", "dst_user"})
#: Parts that start or end with a stem but name nothing identifying.
_HARMLESS_PARTS = frozenset({"profile", "profiles", "domains_count"})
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
        "application",
        "app_category",
        "app_risk",
        "fw_rule_type",
        "fw_rule_section",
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


def is_sensitive_key(key: str) -> bool:
    if key.lower() in SAFE_KEYS:
        return False
    for part in _parts(key):
        if part in SENSITIVE_WORDS:
            return True
        if part in _HARMLESS_PARTS:
            continue
        if any(part.startswith(stem) or part.endswith(stem) for stem in SENSITIVE_STEMS):
            return True
    return False


class Anonymizer:
    """Replaces identifying values, the same value the same way each time."""

    def __init__(self) -> None:
        self._v4: dict[str, str] = {}
        self._v6: dict[str, str] = {}
        self._mac: dict[str, str] = {}
        self._mac_out: set[str] = set()
        self._email: dict[str, str] = {}
        self._values: dict[tuple[str, str], str] = {}
        self._kinds: dict[str, int] = {}
        self._value_out: set[str] = set()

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
        if bare not in self._v6:
            self._v6[bare] = f"2001:db8::{len(self._v6) + 1:x}"
        return self._v6[bare]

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
        if text in PRODUCT_VALUES:
            return text
        key = (kind, text)
        if key not in self._values:
            self._kinds[kind] = self._kinds.get(kind, 0) + 1
            self._values[key] = f"{kind}{self._kinds[kind]}"
            self._value_out.add(self._values[key])
        return self._values[key]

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
        originals = sorted(
            (original for (_, original) in self._values if len(original) >= MIN_SCRUB),
            key=len,
            reverse=True,
        )
        for original in originals:
            replacement = next(v for (k, o), v in self._values.items() if o == original)
            text = re.sub(rf"(?<![\w.-]){re.escape(original)}(?![\w-])", replacement, text)
        return text

    # --- whole lines ---------------------------------------------------------

    def text(self, line: str) -> str:
        """``line`` with every identifying value replaced."""
        line = _UTM_HEADER.sub(lambda m: self._sensitive("host", m.group("host")), line)
        line = _JSON_PAIR.sub(self._json_pair, line)
        line = _PAIR.sub(self._pair, line)
        return self.addresses(line)

    def addresses(self, line: str) -> str:
        """``line`` with addresses (e-mail, MAC, IPv4, IPv6) replaced."""
        line = _EMAIL.sub(lambda m: self.email(m.group(0)), line)
        line = _MAC.sub(lambda m: self.mac(m.group(0)), line)
        line = _IPV4.sub(lambda m: self.ipv4(m.group(0)), line)
        return _IPV6.sub(lambda m: self.ipv6(m.group(0)), line)

    def _pair(self, match: re.Match[str]) -> str:
        key = match.group("key")
        quoted = match.group("quoted")
        value = quoted if quoted is not None else match.group("bare")
        replaced = self._key_value(key, value)
        return f'{key}="{replaced}"' if quoted is not None else f"{key}={replaced}"

    def _json_pair(self, match: re.Match[str]) -> str:
        key = match.group("key")
        replaced = self._key_value(key, match.group("quoted"))
        return match.group(0)[: match.start("quoted") - match.start()] + replaced + '"'

    def _key_value(self, key: str, value: str) -> str:
        if "mac" in key.lower() and _BARE_MAC.fullmatch(value):
            return self.mac(value)
        if is_sensitive_key(key):
            return self._sensitive(key, value)
        return value  # addresses inside are handled with the whole line

    def _sensitive(self, key: str, value: str) -> str:
        """An address keeps looking like an address; anything else becomes
        a name derived from the key, such as ``user1`` or ``host3``."""
        if _EMAIL.fullmatch(value):
            return self.email(value)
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


def _kind(key: str) -> str:
    """A short, readable name for what a key holds."""
    parts = _parts(key)
    for kind, stems in (
        ("user", ("user", "usr", "login", "account", "author", "owner")),
        ("host", ("host", "fqdn", "domain", "computer", "client")),
        ("url", ("url", "uri", "refer", "request")),
        ("device", ("dev", "serial", "imei", "imsi", "uuid", "guid")),
        ("file", ("file", "path")),
        ("place", ("location", "city", "latitude", "longitude")),
    ):
        if any(part.startswith(stems) or part.endswith(stems) for part in parts):
            return kind
    return "value"
