"""What a host says about disks that fail::

    smartd[9]: Device: /dev/sdc [SAT], 560 Currently unreadable (pending) sectors
    zed[9]: eid=7 class=statechange pool='rpool' vdev=sdc1 vdev_state=FAULTED

smartd (smartd.cpp of smartmontools) watches the disks and says the same at
every check until it is gone; what it says of healthy ones is not read. zed
(all-syslog.sh of OpenZFS) logs the events of the ZFS pools.
"""

from __future__ import annotations

import re
from typing import Final

from .._parsed import DeviceLine, Pairs

_DEVICE: Final = re.compile(r"Device: (?P<disk>[^,\n]{1,256}), ", re.ASCII)
#: How smartd names a plain SATA disk behind its path.
_SAT: Final = " [SAT]"

#: The problem, and the text behind the disk. Longest first where one text
#: begins another.
_PROBLEMS: Final = tuple(
    (problem, re.compile(text, re.ASCII))
    for problem, text in (
        (
            "pending_sectors",
            r"(?P<count>\d{1,20}) (?:Currently|Total) unreadable \(pending\) sectors"
            r"(?: \(changed [+-]\d{1,20}\))?",
        ),
        (
            "uncorrectable_sectors",
            r"(?P<count>\d{1,20}) (?:Offline|Total offline) uncorrectable sectors"
            r"(?: \(changed [+-]\d{1,20}\))?",
        ),
        ("smart_failed", r"(?P<reason>FAILED SMART self-check)\. BACK UP DATA NOW!"),
        ("smart_failed", r"SMART Failure: (?P<reason>[^\n]{1,256})"),
        ("smart_failed", r"Critical Warning \(0x[0-9a-f]{2}\): (?P<reason>[^\n]{1,256})"),
        ("attribute_failed", r"Failed SMART usage Attribute: (?P<reason>\d{1,3} [^\n]{1,128})\."),
        ("self_test_failed", r"previous self-test (?P<reason>completed with error [^\n]{1,64})"),
        (
            "self_test_failed",
            r"Self-Test Log error count increased from \d{1,20} to (?P<count>\d{1,20})",
        ),
        ("self_test_failed", r"new Self-Test Log error at hour timestamp \d{1,20}"),
        ("errors_logged", r"ATA error count increased from \d{1,20} to (?P<count>\d{1,20})"),
        # Behind "0 new" there are only refused commands, not errors of the disk.
        (
            "errors_logged",
            r"NVMe error count increased from \d{1,20} to (?P<count>\d{1,20}) "
            r"\((?!0 )\d{1,20} new, [^\n]{1,64}\)",
        ),
        (
            "too_hot",
            r"(?P<reason>Temperature \d{1,3} Celsius reached critical limit of \d{1,3} Celsius)"
            r" [^\n]{1,64}",
        ),
        ("not_readable", r"open\(\) of [^\n]{1,64} device failed: (?P<reason>[^\n]{1,256})"),
        (
            "not_readable",
            r"(?P<reason>failed to read (?:SMART Attribute Data|SMART values"
            r"|NVMe SMART/Health Information))",
        ),
    )
)

#: zed runs the script with a pool's name, which has no quote, and the disk's
#: last part of the path.
_ZFS: Final = re.compile(
    r"eid=\d{1,20} class=(?P<class>[a-z_.]{1,64})(?: pool='(?P<pool>[^'\n]{1,255})')?"
    r"(?: vdev=(?P<disk>\S{1,255}))?(?: pool_state=[A-Z_]{1,32})?"
    r"(?: vdev_state=(?P<state>[A-Z_]{1,32}))?(?: \w{1,32}=[^\n]{0,1024})?",
    re.ASCII,
)
#: A block that could not be read, written or verified, a pool that hangs, and
#: disks ZFS cannot use ("vdev.open_failed"). "delay" is only a slow disk.
_ERRORS: Final = re.compile(r"checksum|io|data|deadman|io_failure|zpool|vdev\.[a-z_]{1,32}")


def read_smartd(text: str) -> DeviceLine | None:
    """``disk_problem`` with ``disk``, ``problem`` and what the line has of
    ``count`` and ``reason``, or None."""
    device = _DEVICE.match(text)
    if device is None:
        return None
    for problem, pattern in _PROBLEMS:
        found = pattern.fullmatch(text, device.end())
        if found is not None:
            pairs = Pairs()
            pairs.add("event", "disk_problem")
            pairs.add("disk", device["disk"].removesuffix(_SAT))
            pairs.add("problem", problem)
            for name, value in found.groupdict().items():
                pairs.add(name, value)
            return pairs.line(partial=False)
    return None


def read_zed(text: str) -> DeviceLine | None:
    """``zfs_disk_state`` with ``pool``, ``disk`` and ``disk_state``, or
    ``zfs_error`` with ``pool``, ``disk`` and ``problem``, or None."""
    found = _ZFS.fullmatch(text)
    if found is None:
        return None
    pairs = Pairs()
    if found["class"] == "statechange" and found["state"]:
        pairs.add("event", "zfs_disk_state")
        pairs.add("disk_state", found["state"])
    elif _ERRORS.fullmatch(found["class"]):
        pairs.add("event", "zfs_error")
        pairs.add("problem", found["class"])
    else:
        return None
    for name in ("pool", "disk"):
        pairs.add(name, found[name] or "")
    return pairs.line(partial=False)
