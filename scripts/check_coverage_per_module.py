#!/usr/bin/env python3
"""Line coverage per module: 95 %, or at least what a named exception had.

WHY PER MODULE. A total hides where the gaps are: 96 % overall can be
four modules at 100 % carrying one at 50. Taken over from roombapy-prime,
where the same rule found untested paths nobody had looked for.

WHY EXCEPTIONS. A module that cannot reach 95 % yet is listed in
coverage_floors.json with the coverage it had, rounded DOWN to a tenth,
and may not fall below it. Every module not listed must reach 95 %,
which includes every module added from now on. The list starts empty.

The list is meant to shrink. This script says when an exception has
risen a full point above its floor (raise the floor) or reached 95 %
(remove the entry), and fails when an entry names a module that no
longer exists.

COUNTED EXACTLY, from coverage.xml, never from the rounded terminal
report, which prints 94.96 % as 95 %.

STRICT MODULES. The modules that turn untrusted bytes into data (the
parsers, framing, allowlist and budgets) are listed under "strict" in
coverage_floors.json as path patterns. They must reach 100 % of their
lines AND 100 % of their branches, with no exception list: a branch no
test takes is a branch nobody has seen an attacker take either.

Usage: python scripts/check_coverage_per_module.py coverage.xml
Exit 0 = every module at or above its floor. Exit 1 otherwise.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from fnmatch import fnmatchcase
from pathlib import Path

FLOORS_PATH = Path(__file__).with_name("coverage_floors.json")
DEFAULT_FLOOR = 95.0
_CONDITION = re.compile(r"\((\d+)/(\d+)\)")


def module_coverage(xml_path: Path) -> dict[str, tuple[int, int]]:
    """Covered and total statement lines per module, keyed by the path
    coverage.xml gives. With the editable install CI uses, that is the
    path from the repository root, e.g. "src/aio_syslog_netflow/_syslog/rfc5424.py";
    a strict pattern that stops matching fails the check loudly.
    Test modules are left out."""
    counts: dict[str, tuple[int, int]] = {}
    # coverage.xml is written by our own CI run, not untrusted input.
    for cls in ET.parse(xml_path).getroot().iter("class"):  # noqa: S314
        name = cls.get("filename") or ""
        if name.startswith("tests/") or "/tests/" in name:
            continue
        lines = cls.find("lines")
        entries = list(lines) if lines is not None else []
        hit = sum(1 for line in entries if int(line.get("hits", "0")) > 0)
        prior_hit, prior_total = counts.get(name, (0, 0))
        counts[name] = (prior_hit + hit, prior_total + len(entries))
    return counts


def module_branches(xml_path: Path) -> dict[str, tuple[int, int]]:
    """Taken and total branch destinations per module, from the
    condition-coverage attribute coverage.py writes as "50% (1/2)"."""
    counts: dict[str, tuple[int, int]] = {}
    for cls in ET.parse(xml_path).getroot().iter("class"):  # noqa: S314
        name = cls.get("filename") or ""
        if name.startswith("tests/") or "/tests/" in name:
            continue
        taken, total = counts.get(name, (0, 0))
        lines = cls.find("lines")
        for line in list(lines) if lines is not None else []:
            match = _CONDITION.search(line.get("condition-coverage") or "")
            if match:
                taken += int(match.group(1))
                total += int(match.group(2))
        counts[name] = (taken, total)
    return counts


def check_strict(
    lines: dict[str, tuple[int, int]],
    branches: dict[str, tuple[int, int]],
    patterns: list[str],
) -> tuple[list[str], list[str]]:
    """(report lines, failures) for the modules that must be at 100 %
    lines and branches. A pattern that matches no module fails, so a
    renamed parser cannot drop out of the rule unnoticed."""
    report: list[str] = []
    failures: list[str] = []
    for pattern in patterns:
        if not any(fnmatchcase(name, pattern) for name in lines):
            failures.append(f"strict pattern {pattern!r} matches no module -- fix or remove it")
    for name in sorted(lines):
        if not any(fnmatchcase(name, pattern) for pattern in patterns):
            continue
        line_hit, line_total = lines[name]
        taken, total = branches.get(name, (0, 0))
        report.append(f"strict  lines {line_hit}/{line_total}  branches {taken}/{total}  {name}")
        if line_hit < line_total:
            failures.append(f"{name}: strict module, {line_total - line_hit} line(s) uncovered")
        if taken < total:
            failures.append(f"{name}: strict module, {total - taken} branch(es) never taken")
    return report, failures


def check(
    counts: dict[str, tuple[int, int]], floors: dict[str, float]
) -> tuple[list[str], list[str], list[str]]:
    """(report lines, failures, hints)."""
    report: list[str] = []
    failures: list[str] = []
    hints: list[str] = []
    for name, (hit, total) in sorted(counts.items()):
        percent = 100.0 if total == 0 else 100.0 * hit / total
        floor = floors.get(name, DEFAULT_FLOOR)
        marker = "exception" if name in floors else ""
        report.append(f"{percent:7.2f} %  (floor {floor:5.1f})  {name}  {marker}".rstrip())
        if percent < floor:
            failures.append(
                f"{name}: {percent:.2f} % is below its floor of {floor:.1f} % "
                f"({total - hit} of {total} lines uncovered)"
            )
        elif name in floors and percent >= DEFAULT_FLOOR:
            hints.append(f"{name} reached {percent:.2f} % -- remove it from coverage_floors.json")
        elif name in floors and percent - floor >= 1.0:
            hints.append(f"{name} is at {percent:.2f} % -- raise its floor from {floor:.1f}")
    for name in sorted(set(floors) - set(counts)):
        failures.append(
            f"{name}: listed in coverage_floors.json but not in the report -- remove it"
        )
    return report, failures, hints


def load_floors(path: Path = FLOORS_PATH) -> dict[str, float]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return {name: float(value) for name, value in data["floors"].items()}


def load_strict(path: Path = FLOORS_PATH) -> list[str]:
    data = json.loads(path.read_text(encoding="utf-8"))
    return [str(pattern) for pattern in data.get("strict", [])]


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_coverage_per_module.py coverage.xml")
        return 2
    xml_path = Path(argv[1])
    lines = module_coverage(xml_path)
    report, failures, hints = check(lines, load_floors())
    strict_report, strict_failures = check_strict(lines, module_branches(xml_path), load_strict())
    failures += strict_failures
    print("\n".join(report + strict_report))
    for hint in hints:
        print(f"hint: {hint}")
    if failures:
        print("\nCoverage per module FAILED:")
        print("\n".join(f"  - {failure}" for failure in failures))
        return 1
    print(f"\nOK: every module at or above its floor ({len(report)} modules).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
