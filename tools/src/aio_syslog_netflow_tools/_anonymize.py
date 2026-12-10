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
- The values of ``key=value`` pairs whose key names a person, host,
  device, place or file (see SENSITIVE_KEY), by ``<kind>N``.
- The syslog header's host name.

This is a best effort, not a guarantee: free text can name anything.
Every command that writes a capture says so, and asks for a review
before the file is shared.
"""

from __future__ import annotations

import ipaddress
import re

_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
# Candidates only: anything with two colons and hex digits; ipaddress
# decides. A MAC (six pairs) is matched before this runs.
_IPV6 = re.compile(r"(?<![\w:.])[0-9A-Fa-f:]*:[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*(?:%\w+)?(?![\w:])")
_MAC = re.compile(
    r"(?i)(?<![0-9a-f:-])(?:[0-9a-f]{2}([:-]))(?:[0-9a-f]{2}\1){4}[0-9a-f]{2}(?![0-9a-f:-])"
)
_EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![\w.-])")
#: key="quoted value" or key=bare_value, as Sophos and many firewalls log.
_PAIR = re.compile(r'(?P<key>[A-Za-z_][\w.-]*)=(?:"(?P<quoted>[^"]*)"|(?P<bare>[^\s"]+))')

#: Parts of a key name that mark its value as identifying. Matched as
#: whole parts of the key, split at "_", "-" and ".".
SENSITIVE_KEY_PARTS = frozenset(
    {
        "user",
        "username",
        "usr",
        "login",
        "account",
        "email",
        "mail",
        "sender",
        "recipient",
        "from",
        "to",
        "domain",
        "host",
        "hostname",
        "fqdn",
        "url",
        "uri",
        "referer",
        "referrer",
        "name",
        "device",
        "serial",
        "computer",
        "client",
        "ssid",
        "subject",
        "file",
        "filename",
        "path",
        "comment",
        "description",
        "location",
        "city",
        "latitude",
        "longitude",
        "imei",
        "imsi",
        "phone",
    }
)
#: Keys that contain a sensitive part but carry no identifying value.
#: Only plain categories belong here: nothing a person names.
SAFE_KEYS = frozenset(
    {
        "device",  # Sophos: device="SFW", the product, not a device
        "log_type",
        "log_component",
        "log_subtype",
        "status",
        "priority",
        "timezone",
        "device_model",
        "user_gp",
        "user_group",
        "src_country",
        "dst_country",
        "protocol",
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


def is_sensitive_key(key: str) -> bool:
    lowered = key.lower()
    if lowered in SAFE_KEYS:
        return False
    parts = re.split(r"[_.-]", lowered)
    return any(part in SENSITIVE_KEY_PARTS for part in parts)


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
            return text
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
        key = text.lower().replace("-", ":")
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
        line = _PAIR.sub(self._pair, line)
        return self._addresses(line)

    def _addresses(self, line: str) -> str:
        line = _EMAIL.sub(lambda m: self.email(m.group(0)), line)
        line = _MAC.sub(lambda m: self.mac(m.group(0)), line)
        line = _IPV4.sub(lambda m: self.ipv4(m.group(0)), line)
        return _IPV6.sub(lambda m: self.ipv6(m.group(0)), line)

    def _pair(self, match: re.Match[str]) -> str:
        key = match.group("key")
        quoted = match.group("quoted")
        value = quoted if quoted is not None else match.group("bare")
        if is_sensitive_key(key):
            replaced = self._sensitive(key, value)
        else:
            replaced = value  # addresses inside are handled with the whole line
        return f'{key}="{replaced}"' if quoted is not None else f"{key}={replaced}"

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
    parts = re.split(r"[_.-]", key.lower())
    for kind, words in (
        ("user", {"user", "username", "usr", "login", "account"}),
        ("host", {"host", "hostname", "fqdn", "domain", "computer", "client"}),
        ("url", {"url", "uri", "referer", "referrer"}),
        ("device", {"device", "serial", "imei", "imsi"}),
        ("file", {"file", "filename", "path"}),
        ("place", {"location", "city", "latitude", "longitude"}),
    ):
        if words.intersection(parts):
            return kind
    return "value"
