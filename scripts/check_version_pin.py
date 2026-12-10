#!/usr/bin/env python3
"""Check that the library and its tools are released as one pair.

WHY THIS EXISTS. Taken over from roombapy-prime. The tools check the
library's behaviour in detail, so a mismatched pair does not fail
cleanly: a field test would report a failure that is not there, or
miss one that is, on someone else's network. Bumping two files is
exactly the kind of two-step a person does right until the one release
they don't, so a machine watches it.

THE RULE. With V the library's version in pyproject.toml:

  - tools/pyproject.toml has version V,
  - the tools depend on ``aio-syslog-netflow==V``,
  - the library's ``tools`` extra asks for ``aio-syslog-netflow-tools==V``.

Exit 0: in step. Exit 1: what differs.
"""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "pyproject.toml"
TOOLS = ROOT / "tools" / "pyproject.toml"
CORE_NAME = "aio-syslog-netflow"
TOOLS_NAME = "aio-syslog-netflow-tools"


def _load(path: Path) -> dict[str, Any]:
    with path.open("rb") as file:
        project: dict[str, Any] = tomllib.load(file)["project"]
    return project


def _pins(requirements: list[str], name: str) -> list[str]:
    """The versions ``name`` is pinned to with ``==`` in ``requirements``."""
    pins = []
    for requirement in requirements:
        head, sep, version = requirement.partition("==")
        if sep and head.split("[")[0].strip() == name:
            pins.append(version.split(";")[0].strip())
    return pins


def problems(core: dict[str, Any], tools: dict[str, Any]) -> list[str]:
    """Everything that keeps the pair from being released together."""
    version = core["version"]
    found = []
    if tools["version"] != version:
        found.append(f"{TOOLS_NAME} is {tools['version']}, the library is {version}")
    core_pins = _pins(tools.get("dependencies", []), CORE_NAME)
    if core_pins != [version]:
        found.append(
            f"{TOOLS_NAME} must depend on {CORE_NAME}=={version} exactly, "
            f"found {core_pins or 'none'}"
        )
    extra = core.get("optional-dependencies", {}).get("tools", [])
    tools_pins = _pins(extra, TOOLS_NAME)
    if tools_pins != [version]:
        found.append(
            f"the library's [tools] extra must ask for {TOOLS_NAME}=={version}, "
            f"found {tools_pins or 'none'}"
        )
    return found


def main() -> int:
    found = problems(_load(CORE), _load(TOOLS))
    for problem in found:
        print(f"::error::{problem}")
    if found:
        return 1
    print(f"OK: library and tools are both {_load(CORE)['version']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
