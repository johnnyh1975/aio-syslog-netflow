"""Diagnostics download: the last result of each check for the diagnose
entry; counters and health for a listening entry. Addresses and names are
replaced as in the tools' reports, so the file can go into an issue."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any, Final

from aio_syslog_netflow_tools import Report, is_label
from homeassistant.components.diagnostics import REDACTED, async_redact_data
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

import aio_syslog_netflow as asnf

from . import DiagnoseConfigEntry
from .const import DOMAIN, TLS_FILES
from .memory import library_objects, process_memory
from .monitoring import async_get_monitor, shareable

#: How many service ports the download names.
TOP_PORTS = 10

TO_REDACT = {"sources", "tls_cert", "tls_key", "tls_client_ca"}


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: DiagnoseConfigEntry
) -> dict[str, Any]:
    hide = Report("diagnostics").hide
    data: dict[str, Any] = {"entry": async_redact_data(dict(entry.data), TO_REDACT)}
    data["entries"] = [
        _entry_state(hass, other, hide) for other in hass.config_entries.async_entries(DOMAIN)
    ]
    # An entry that was never set up, for example a disabled one, has none.
    listener = getattr(entry, "runtime_data", None)
    if listener is None:
        data["checks"] = hass.data.get(DOMAIN, {}).get("last", {})
        monitor = await async_get_monitor(hass)
        if monitor.access_points:
            # Copied here, where no measurement comes in between.
            text = json.dumps(monitor.as_stored())
            data["access_points"] = await hass.async_add_executor_job(shareable, text)
        return data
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
        # Lines of which an event rule reads a field that came more than
        # once (a value may be injected); None without events. A detector
        # without groups has length 0, so it is compared with None.
        "events_ambiguous": (
            listener.detector.ambiguous if listener.detector is not None else None
        ),
        "health": {
            "status": health.status.value,
            "problems": {problem.value: count for problem, count in health.problems.items()},
        },
        "stats": _hidden(listener.handle.stats(), hide),
        "senders_seen": len(listener.handle.last_seen()),
        # Formats, severities and the kind of line only: message text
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
    # One sample an hour since "started", the curve of a long test in
    # one download.
    data["listener"]["memory_history"] = list(listener.memory_history)
    # When connections ended and opened again: how long a sender stays
    # away when it reconnects (times to 5 seconds).
    data["listener"]["connection_log"] = list(listener.connection_log)
    # When the kernel dropped datagrams and how late the event loop ran
    # then: a burst from the sender, or Home Assistant busy elsewhere.
    data["listener"]["drop_log"] = list(listener.drop_log)
    if listener.payload == "netflow":
        data["listener"]["exporters"] = len(listener.handle.exporters())
        # What kind of traffic, never who: protocols and the ten most
        # common service ports (the lower port of each TCP or UDP flow).
        data["listener"]["protocols"] = dict(listener.protocols.most_common())
        data["listener"]["service_ports"] = {
            str(port): count for port, count in listener.ports.most_common(TOP_PORTS)
        }
    return data


def _entry_state(
    hass: HomeAssistant, entry: DiagnoseConfigEntry, hide: Callable[[str], str]
) -> dict[str, Any]:
    """What an entry is and why it does not run: the file of one entry
    answers for the others too, which often have the problem."""
    shown = ("kind", "payload", "transport", "port", "device")
    reason = entry.reason
    if reason is not None:
        for name in TLS_FILES:
            if path := entry.data.get(name):
                reason = reason.replace(hass.config.path(path), REDACTED).replace(path, REDACTED)
        reason = hide(reason)
    return {
        "entry_id": entry.entry_id,
        **{name: entry.data[name] for name in shown if name in entry.data},
        "state": entry.state.value,
        "disabled": entry.disabled_by is not None,
        "reason": reason,
    }


#: Fields of a parsed line that name what kind of event it is, never who
#: (shown if they read like it: a line can be forged).
_KIND_FIELDS: Final = ("log_type", "log_component", "log_subtype")
#: The same for the other devices, whose parsers pass some of these on as
#: the device sent them: only a single word or number is shown.
_WORD_FIELDS: Final = ("event", "event_id", "action")
_WORD: Final = re.compile(r"[A-Za-z0-9_-]{1,64}")
#: An event's number; twelve digits could be a MAC address.
_NUMBER: Final = re.compile(r"[0-9]{1,6}")


def _is_word(text: str) -> bool:
    if _NUMBER.fullmatch(text) is not None:
        return True
    return _WORD.fullmatch(text) is not None and is_label(text)


def _recent(message: asnf.SyslogMessage) -> dict[str, Any]:
    entry: dict[str, Any] = {"format": message.format.value, "severity": message.severity}
    if message.parser is not None:
        entry["parser"] = message.parser
        entry |= {
            name: message.fields[name]
            for name in _KIND_FIELDS
            if is_label(message.fields.get(name, ""))
        }
        entry |= {
            name: message.fields[name]
            for name in _WORD_FIELDS
            if _is_word(message.fields.get(name, ""))
        }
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
