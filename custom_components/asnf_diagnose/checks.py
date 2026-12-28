"""Runs one check of the tools and keeps its report.

Each check writes its report as JSON, anonymised as the tools write it,
to ``<config>/asnf_diagnose/``; a device check can also write anonymised
sample lines there. Files are written in a thread, never in the loop.
"""

from __future__ import annotations

import io
import logging
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from aio_syslog_netflow_tools import FAILED, OK, SKIPPED, WARN, Report
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from .const import DOMAIN

_LOGGER = logging.getLogger(__name__)

#: Folder under Home Assistant's configuration folder.
FOLDER = DOMAIN

_MARKERS = {OK: "✅", WARN: "⚠️", FAILED: "❌", SKIPPED: "➖"}


@dataclass(slots=True)
class Outcome:
    """What a finished check left: its report and where it was written."""

    check: str
    report: Report
    path: Path | None = None
    dump: Path | None = None


def folder(hass: HomeAssistant) -> Path:
    return Path(hass.config.path(FOLDER))


def stem(check: str) -> str:
    """A file name stem that sorts by time: ``2026-12-12-180501-042-syslog``."""
    now = dt_util.now()
    # Milliseconds: two checks in the same second must not share a file.
    return f"{now:%Y-%m-%d-%H%M%S}-{now.microsecond // 1000:03d}-{check}"


async def run_check(
    hass: HomeAssistant,
    check: str,
    title: str,
    body: Callable[[Report], Awaitable[None]],
    *,
    name: str | None = None,
    dump: Path | None = None,
) -> Outcome:
    """Run ``body`` on a fresh report and write it as ``<name>.json``.

    A check that crashes is a finding, not the end: it becomes a FAILED line,
    as in ``asnf-validate``."""
    report = Report(title, out=io.StringIO())
    report.header()
    try:
        await body(report)
    except Exception as err:  # noqa: BLE001 - shown to the user, logged in full
        _LOGGER.exception("Check %s failed", check)
        report.add(check, FAILED, f"{type(err).__name__}: {err}")
    outcome = Outcome(check, report)
    target = folder(hass) / f"{name or stem(check)}.json"
    try:
        await hass.async_add_executor_job(_write, report, target)
    except OSError as err:
        _LOGGER.warning("Could not write the report %s: %s", target, err)
    else:
        outcome.path = target
    if dump is not None and "capture" in report.facts:  # the check wrote it
        outcome.dump = dump
    # Kept even when nobody waits for it: the app may have lost its
    # connection (a phone that locked), and the menu offers it again.
    store = hass.data.setdefault(DOMAIN, {})
    store["latest"] = outcome
    store.setdefault("last", {})[check] = as_dict(outcome)
    return outcome


def _write(report: Report, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    report.write_json(path)


def prepare(hass: HomeAssistant, name: str) -> Path:
    """The capture file ``<name>-capture.jsonl``, its folder made. In a thread."""
    target = folder(hass)
    target.mkdir(parents=True, exist_ok=True)
    return target / f"{name}-capture.jsonl"


def summary(outcome: Outcome) -> str:
    """The result as Markdown for the flow's result page."""
    report = outcome.report
    counts = report.counts()
    head = ", ".join(f"{counts[status]} {status}" for status in (OK, WARN, FAILED, SKIPPED))
    lines = [f"**{head}**", ""]
    for result in report.results:
        marker = _MARKERS.get(result.status, "•")
        detail = f": {_plain(report.hide(result.detail))}" if result.detail else ""
        lines.append(f"- {marker} **{result.name}**{detail}")
    if report.facts:
        lines.append("")
        lines.extend(
            f"- {name}: {_plain(report.hide(_fact(value)))}" for name, value in report.facts.items()
        )
    return _displayable("\n".join(lines))


#: The frontend shows these characters of a placeholder as entities
#: (``&#39;``, ``&gt;``); their look-alikes read the same.
_LOOK_ALIKES = str.maketrans({"'": "\u2019", "<": "\u2039", ">": "\u203a", "&": "+"})


#: What Markdown reads as formatting, links and images.
_MARKDOWN = re.compile(r"([\\\\`*_\[\]()!|#~]|:(?=//)|(?<=www)\.)")


def _plain(text: str) -> str:
    """``text`` so that Markdown shows it as it is: parts of it come from
    the device, and a link or an image in it must not work."""
    return _MARKDOWN.sub(r"\\\1", text)


def _displayable(text: str) -> str:
    return text.replace("->", "\u2192").translate(_LOOK_ALIKES)


def _fact(value: object) -> str:
    """A fact for the result page: a mapping as ``key (value)`` pairs, a
    nested mapping inside as ``key value; key value``."""
    if isinstance(value, dict):
        return ", ".join(f"{key} ({_inner(item)})" for key, item in value.items()) or "-"
    return _inner(value)


def _inner(value: object) -> str:
    if isinstance(value, dict):
        return "; ".join(f"{key} {_inner(item)}" for key, item in value.items()) or "-"
    if isinstance(value, (list, tuple)):
        return ", ".join(_inner(item) for item in value) or "-"
    if value is None:
        return "-"
    return str(value)


def relative(hass: HomeAssistant, path: Path | None) -> str:
    """``asnf_diagnose/<file>`` for the result page, or a dash."""
    if path is None:
        return "-"
    try:
        return str(path.relative_to(Path(hass.config.config_dir)))
    except ValueError:
        return path.name


def as_dict(outcome: Outcome) -> dict[str, Any]:
    """The report as the diagnostics download shows it (already anonymised)."""
    report = outcome.report
    return {
        "check": outcome.check,
        "results": [
            {"name": r.name, "status": r.status, "detail": report.hide(r.detail)}
            for r in report.results
        ],
        "facts": {name: report.hide(str(value)) for name, value in report.facts.items()},
    }
