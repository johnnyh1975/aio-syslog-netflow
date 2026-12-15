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
  - the library's ``tools`` extra asks for ``aio-syslog-netflow-tools==V``,
  - every ``aio-syslog-netflow==…`` (or ``-tools``) pin shown in README.md,
    tools/README.md and docs/ names V, so a reader copies the current one,
  - the Home Assistant diagnose integration's manifest has version V and
    requires ``aio-syslog-netflow-tools==V``: HACS installs the release
    tag, and Home Assistant installs what the manifest requires.

Exit 0: in step. Exit 1: what differs.
"""

from __future__ import annotations

import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
CORE = ROOT / "pyproject.toml"
TOOLS = ROOT / "tools" / "pyproject.toml"
MANIFEST = ROOT / "custom_components" / "asnf_diagnose" / "manifest.json"
CORE_NAME = "aio-syslog-netflow"
TOOLS_NAME = "aio-syslog-netflow-tools"
DOCS = ("README.md", "tools/README.md", "docs/*.md")
_DOC_PIN = re.compile(
    r"\baio-syslog-netflow(?:-tools)?(?:\[[a-z,]+\])?==([0-9][0-9A-Za-z.]*[0-9A-Za-z])"
)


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


def manifest_problems(version: str, manifest: dict[str, Any]) -> list[str]:
    """What keeps the diagnose integration's manifest from naming ``version``."""
    found = []
    if manifest.get("version") != version:
        found.append(
            f"the diagnose manifest is {manifest.get('version')}, the library is {version}"
        )
    if manifest.get("requirements") != [f"{TOOLS_NAME}=={version}"]:
        found.append(
            f"the diagnose manifest must require exactly {TOOLS_NAME}=={version}, "
            f"found {manifest.get('requirements')}"
        )
    return found


def doc_problems(version: str, texts: dict[str, str]) -> list[str]:
    """Pins in the documentation that name another version than ``version``.

    A development version (``1.0.0rc1.dev0`` on main between releases) is
    never on PyPI, so the documentation keeps naming the last release a
    reader can install; nothing is checked then.
    """
    found: list[str] = []
    if ".dev" in version:
        return found
    for name, text in texts.items():
        for line_number, line in enumerate(text.splitlines(), start=1):
            found.extend(
                f"{name}:{line_number} pins {match.group(0)}, the library is {version}"
                for match in _DOC_PIN.finditer(line)
                if match.group(1) != version
            )
    return found


def _doc_texts() -> dict[str, str]:
    texts = {}
    for pattern in DOCS:
        for path in sorted(ROOT.glob(pattern)):
            texts[str(path.relative_to(ROOT))] = path.read_text(encoding="utf-8")
    return texts


def main() -> int:
    core = _load(CORE)
    found = problems(core, _load(TOOLS)) + doc_problems(core["version"], _doc_texts())
    if MANIFEST.exists():  # not in an sdist of the library
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
        found += manifest_problems(core["version"], manifest)
    for problem in found:
        print(f"::error::{problem}")
    if found:
        return 1
    print(f"OK: library and tools are both {_load(CORE)['version']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
