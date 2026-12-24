"""What a Linux kernel says besides packets, on every system that runs one:
a program killed for want of memory, and links of network cards.

``printk`` may put its clock before the text.
"""

from __future__ import annotations

import re
from typing import Final

from ._parsed import DeviceLine, Pairs

_CLOCK = r"(?:\[ {0,12}\d{1,12}\.\d{1,9}\] ?)?"
#: mm/oom_kill.c. A program names itself, with at most 15 characters.
_MEMORY: Final = re.compile(
    _CLOCK + r"(?:Out of memory|Memory cgroup out of memory)[^:\n]{0,64}: "
    r"Kill(?:ed)? process \d{1,10} \((?P<process>.{1,15})\)(?:,? [^\n]{0,512})?",
    re.ASCII | re.DOTALL,
)
#: phy.c, phylink.c and drivers of their own (igb repeats the name):
#: driver, bus address and interface, which netdev_printk() writes; e1000 the
#: driver and the interface. A bus address ends without a colon: behind one, a
#: USB device names itself.
_LINK: Final = re.compile(
    _CLOCK + r"(?:[\w-]{1,32} \S{0,63}[^\s:] |e1000: (?=\S{1,15} NIC ))?"
    r"(?P<interface>[^\s:()]{1,15})(?: \([^()\n]{1,32}\))?"
    r"(?:: (?:[\w-]{1,16}: (?:[^\s:()]{1,15} )?)?(?:NIC )?|(?<=\w) NIC )Link is (?P<state>up|down)"
    r"(?:[ ,][^\n]{0,256})?",
    re.ASCII | re.IGNORECASE,
)


def read_memory(text: str) -> DeviceLine | None:
    """``out_of_memory`` with the ``process`` that was killed, or None."""
    found = _MEMORY.fullmatch(text)
    return None if found is None else _line("out_of_memory", process=found["process"])


def read_link(text: str) -> DeviceLine | None:
    """``link_up`` or ``link_down`` with the ``interface``, or None."""
    found = _LINK.fullmatch(text)
    if found is None:
        return None
    return _line(f"link_{found['state'].lower()}", interface=found["interface"])


def _line(event: str, **fields: str) -> DeviceLine:
    pairs = Pairs()
    pairs.add("event", event)
    for name, value in fields.items():
        pairs.add(name, value)
    return pairs.line(partial=False)
