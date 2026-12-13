"""Memory figures for the diagnostics: Home Assistant's process and the
library's own objects. Both read in the executor (a file read, and a walk
over every object)."""

from __future__ import annotations

import collections
import gc
import resource
import sys
from pathlib import Path
from typing import Any

_STATUS = Path("/proc/self/status")


def process_memory() -> dict[str, float | None]:
    """The process's resident memory now and at its peak, in MB.

    Linux reads both from /proc/self/status (VmRSS, VmHWM); elsewhere
    only the peak is known, from getrusage (KB on Linux, bytes on macOS).
    """
    values: dict[str, float] = {}
    try:
        for row in _STATUS.read_text().splitlines():
            name, _, rest = row.partition(":")
            if name in ("VmRSS", "VmHWM"):
                values[name] = int(rest.split()[0]) / 1024
    except (OSError, ValueError, IndexError):
        values = {}
    peak = values.get("VmHWM")
    if peak is None:
        maxrss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak = maxrss / (1024 * 1024) if sys.platform == "darwin" else maxrss / 1024
    rss = values.get("VmRSS")
    return {
        "rss_mb": round(rss, 1) if rss is not None else None,
        "peak_rss_mb": round(peak, 1),
    }


#: Modules whose objects count as the library's (the vendored NetFlow
#: decoder lives under the first).
_OWN = ("aio_syslog_netflow", "custom_components.asnf_diagnose")

#: How many types the download names, largest first.
TOP_TYPES = 15


def library_objects() -> dict[str, Any]:
    """Live objects of the library's and this integration's own classes:
    how many, and their shallow size (sys.getsizeof, so the strings and
    dicts they point to are not added). Growth between two downloads of
    a long test points at the type that keeps more and more."""
    counts: collections.Counter[str] = collections.Counter()
    sizes: collections.Counter[str] = collections.Counter()
    for obj in gc.get_objects():
        kind = type(obj)
        # Not every type's __module__ is a string: Cython's internal
        # metatypes return a descriptor there (Home Assistant loads
        # several Cython modules).
        module = getattr(kind, "__module__", None)
        if isinstance(module, str) and module.startswith(_OWN):
            name = f"{module}.{kind.__qualname__}"
            counts[name] += 1
            sizes[name] += sys.getsizeof(obj)
    return {
        "objects": sum(counts.values()),
        "kib": round(sum(sizes.values()) / 1024, 1),
        "by_type": {
            name: {"count": counts[name], "kib": round(size / 1024, 1)}
            for name, size in sizes.most_common(TOP_TYPES)
        },
    }


def sample(received: int, at: str) -> dict[str, Any]:
    """One point of the memory history: process and library together."""
    own = library_objects()
    return {
        "at": at,
        "received": received,
        **process_memory(),
        "library_objects": own["objects"],
        "library_kib": own["kib"],
    }
