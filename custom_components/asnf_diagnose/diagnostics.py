"""Diagnostics download: the last result of each check for the diagnose
entry; counters and health for a listening entry. Addresses and names are
replaced as in the tools' reports, so the file can go into an issue."""

from __future__ import annotations

import collections
import gc
import resource
import sys
from pathlib import Path
from typing import Any

from aio_syslog_netflow_tools import Report
from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

import aio_syslog_netflow as asnf

from . import DiagnoseConfigEntry
from .const import DOMAIN

#: How many service ports the download names.
TOP_PORTS = 10

TO_REDACT = {"sources", "tls_cert", "tls_key", "tls_client_ca"}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: DiagnoseConfigEntry
) -> dict[str, Any]:
    data: dict[str, Any] = {"entry": async_redact_data(dict(entry.data), TO_REDACT)}
    listener = entry.runtime_data
    if listener is None:
        data["checks"] = hass.data.get(DOMAIN, {}).get("last", {})
        return data
    hide = Report("diagnostics").hide
    health = listener.handle.health()
    now = dt_util.utcnow()
    seconds = max((now - listener.started).total_seconds(), 0.0)
    data["listener"] = {
        # The counters count from "started"; two downloads give rates.
        "started": listener.started.isoformat(timespec="seconds"),
        "downloaded": now.isoformat(timespec="seconds"),
        "running_seconds": round(seconds),
        "received": listener.received,
        "received_per_second": round(listener.received / seconds, 2) if seconds >= 1 else None,
        "events_fired": listener.events,
        "health": {
            "status": health.status.value,
            "problems": {problem.value: count for problem, count in health.problems.items()},
        },
        "stats": _hidden(listener.handle.stats(), hide),
        "senders_seen": len(listener.handle.last_seen()),
        # Formats, severities and the Sophos log kind only: message text
        # can name people and places that no anonymiser knows.
        # asnf-verify-syslog --dump (or the syslog check with a capture)
        # gives reviewed sample lines.
        "recent": [_recent(m) for m in listener.recent],
    }
    # Home Assistant's own process: two downloads of a long test show
    # whether memory grows. Read in the executor (a file read).
    data["listener"]["process_memory"] = await hass.async_add_executor_job(process_memory)
    # The library's own share: its live objects by type. Walking every
    # object takes about 0.1 s per million, once per download.
    data["listener"]["library_objects"] = await hass.async_add_executor_job(library_objects)
    if listener.payload == "netflow":
        data["listener"]["exporters"] = len(listener.handle.exporters())
        # What kind of traffic, never who: protocols and the ten most
        # common service ports (the lower port of each TCP or UDP flow).
        data["listener"]["protocols"] = dict(listener.protocols.most_common())
        data["listener"]["service_ports"] = {
            str(port): count for port, count in listener.ports.most_common(TOP_PORTS)
        }
    return data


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
        if kind.__module__.startswith(_OWN):
            name = f"{kind.__module__}.{kind.__qualname__}"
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


#: Fields of a parsed line that name what kind of event it is, never who.
_KIND_FIELDS = ("log_type", "log_component", "log_subtype")


def _recent(message: asnf.SyslogMessage) -> dict[str, Any]:
    entry: dict[str, Any] = {"format": message.format.value, "severity": message.severity}
    if message.parser is not None:
        entry["parser"] = message.parser
        entry |= {name: message.fields[name] for name in _KIND_FIELDS if name in message.fields}
    return entry


def _hidden(value: Any, hide: Any) -> Any:
    """``value`` with every string passed through the report's anonymiser."""
    if isinstance(value, dict):
        return {key: _hidden(item, hide) for key, item in value.items()}
    if isinstance(value, list | tuple):
        return [_hidden(item, hide) for item in value]
    if isinstance(value, str):
        return hide(value)
    return value
