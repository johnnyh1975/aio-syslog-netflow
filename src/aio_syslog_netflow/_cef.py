"""The Common Event Format (CEF), as UniFi and MikroTik write it::

    CEF:0|<vendor>|<product>|<version>|<event id>|<name>|<severity>|key=value key=value ...

Values are not quoted and hold spaces, so a value runs to the next
`` key=``. The header's reader of syslog takes ``CEF`` for the program's
name, so the text can start with the ``0``.
"""

from __future__ import annotations

import re
from typing import Final

from ._parsed import MAX_PAIRS, Pairs

_PART = r"((?:[^|\\]++|\\.)*+)\|"
_KEY: Final = re.compile(r"(?:\A|[ \t])([A-Za-z][A-Za-z0-9_]{0,63}+)=", re.ASCII)
_ESCAPE: Final = re.compile(r"\\([\\=|nr])")
_ESCAPED: Final = {"n": "\n", "r": "\r"}

#: CEF's own keys, by the names the other parsers use. A vendor's own
#: keys stay as they are sent.
NAMES: Final = {
    "src": "src_ip",
    "dst": "dst_ip",
    "spt": "src_port",
    "dpt": "dst_port",
    "proto": "protocol",
    "act": "action",
    "app": "application",
    "cnt": "count",
    "msg": "message",
    "deviceInboundInterface": "in_interface",
    "deviceOutboundInterface": "out_interface",
}
#: ``msg`` aside: it is written last.
_BEFORE_CHOSEN: Final = frozenset(NAMES.values()) - {"message"}
_HEADER: Final = ("product", "product_version", "event_id", "event_name", "event_severity")


def header(vendor: str, lead: str = "", parts: str = _PART * len(_HEADER)) -> re.Pattern[str]:
    """The pattern of a header of ``vendor``; ``lead`` may stand before it."""
    return re.compile(rf"\A{lead}(?:CEF: ?)?+\d{{1,2}}\|{vendor}\|{parts}", re.ASCII)


def add_header(pairs: Pairs, head: re.Match[str], names: tuple[str, ...] = _HEADER) -> None:
    """The header's parts behind the vendor."""
    for name, part in zip(names, head.groups(), strict=True):
        pairs.add(name, unescape(part))


def add_pairs(pairs: Pairs, text: str, chosen: tuple[str, ...] = ()) -> bool:
    """The pairs behind the header. Returns whether the line is not whole.

    ``chosen`` are ends of keys whose value a stranger chooses, in a format
    that has CEF's own keys before them: one of those that comes behind may
    be part of such a value and is marked as repeated.
    """
    keys = list(_KEY.finditer(text))
    # Text before the first pair, or none at all, is not what a device writes.
    partial = bool(text[: keys[0].start()].strip() if keys else text)
    if len(keys) > MAX_PAIRS:
        partial = True
        # Left out, but still keys the line carries, perhaps the real ones. As
        # many again are named; a partial line is not trusted anyway.
        pairs.repeated.update(NAMES.get(key[1], key[1]) for key in keys[MAX_PAIRS : 2 * MAX_PAIRS])
        text = text[: keys[MAX_PAIRS].start()]
        del keys[MAX_PAIRS:]
    ends = [*(key.start() for key in keys), len(text)]
    behind = False
    for key, end in zip(keys, ends[1:], strict=True):
        name, value = NAMES.get(key[1], key[1]), unescape(text[key.end() : end].strip())
        if name in _HEADER and name not in pairs.fields:
            pairs.repeated.add(name)  # only the header has these
            continue
        if behind and value and name in _BEFORE_CHOSEN:
            pairs.repeated.add(name)
        pairs.add(name, value)
        behind = behind or key[1].endswith(chosen)
    return partial


def unescape(value: str) -> str:
    if "\\" not in value:
        return value
    return _ESCAPE.sub(lambda found: _ESCAPED.get(found[1], found[1]), value)
