"""Import real UniFi lines that other projects publish as a test corpus.

    python scripts/import_unifi_lines.py TAPWATCH WAZUH_UNIFI CROWDSEC_HUB

The three arguments are clones of

- https://github.com/barnabys-drew/tapwatch (tests/test_syslog.py, the
  ``REAL_`` constants),
- https://github.com/Halino/wazuh-unifi (tests/sample_logs.txt, the
  sections its author marks as real) and
- https://github.com/crowdsecurity/hub (.tests/unifi-cef, .tests/unifi-logs),

all under the MIT licence. The files are read from git as text; nothing
in them is run. This writes ``tests/corpus/unifi/<project>.json`` and
the project's licence beside it.

The projects have anonymised their lines, partly with private addresses.
Those move to a documentation range here and every MAC address to
02:00:00:00:00:NN, the same one for the same address throughout a file;
nothing else changes. What each line must decode to is written by hand
in tests/test_unifi_real_lines.py, not here.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "tests" / "corpus" / "unifi"

_OCTET = "[0-9A-Fa-f]{2}"
_MAC = re.compile(rf"(?<![\w:])(?:{_OCTET}:){{5}}{_OCTET}(?:(?::{_OCTET}){{8}})?(?![\w:])")
_PRIVATE = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"
    r"(?![\d.]*\d)"
)
_DATED = re.compile(r"[A-Z][a-z]{2} \d\d \d\d:\d\d:\d\d ")


def git(checkout: Path, *arguments: str) -> str:
    return subprocess.run(  # noqa: S603 -- git, with our own arguments
        ["git", "-C", str(checkout), *arguments],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def tapwatch(source: str) -> list[str]:
    """The string constants named ``REAL_...``, evaluated as literals."""
    return [
        ast.literal_eval(node.value)
        for node in ast.parse(source).body
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id.startswith("REAL_")
    ]


def wazuh(source: str) -> list[str]:
    """The lines of the sections marked as real. Between them the author
    put a few of their own, all dated 11:00:00 or without a header."""
    real = source.split("(real lines, sanitized)")[1].split("# Source identity")[0]
    return [
        line
        for line in real.splitlines()
        if _DATED.match(line) and not line.startswith("Dec 12 11:00:00")
    ]


def crowdsec(source: str) -> list[str]:
    return [line for line in source.splitlines() if line.strip()]


#: Project, its files, how to find the lines, and what they come from.
PROJECTS: tuple[tuple[str, tuple[str, ...], Callable[[str], list[str]], str], ...] = (
    (
        "tapwatch",
        ("tests/test_syslog.py",),
        tapwatch,
        "barnabys-drew/tapwatch, MIT, Copyright (c) 2026 the tapwatch contributors; "
        "UDM Pro, UniFi Network 10.6.106",
    ),
    (
        "wazuh-unifi",
        ("tests/sample_logs.txt",),
        wazuh,
        "Halino/wazuh-unifi, MIT, Copyright (c) 2025 Wazuh-Unifi Contributors; "
        "UniFi Network 11.0.104 and 11.1.61",
    ),
    (
        "crowdsec-hub",
        (".tests/unifi-cef/cef-logs.log", ".tests/unifi-logs/unifi-logs.log"),
        crowdsec,
        "crowdsecurity/hub, MIT, Copyright (c) 2025 CrowdSecurity; "
        "UniFi Network 9.4.19 and 10.0.140, gateway firewall lines of an unnamed version",
    ),
)


class Placeholders:
    """The same placeholder for the same address, in order of appearance."""

    def __init__(self) -> None:
        self._macs: dict[str, str] = {}
        self._addresses: dict[str, str] = {}

    def replace(self, line: str) -> str:
        return _PRIVATE.sub(self._address, _MAC.sub(self._mac, line))

    def _mac(self, found: re.Match[str]) -> str:
        octets = found[0].lower().split(":")
        # MAC= in a firewall line: two addresses and the EtherType.
        macs = [":".join(octets[at : at + 6]) for at in range(0, len(octets) - 5, 6)]
        new = [
            self._macs.setdefault(mac, f"02:00:00:00:00:{len(self._macs) + 1:02x}") for mac in macs
        ]
        return ":".join([*new, *octets[6 * len(macs) :]])

    def _address(self, found: re.Match[str]) -> str:
        if found[0].endswith(".0"):  # a network
            return "192.0.2.0"
        return self._addresses.setdefault(found[0], f"192.0.2.{len(self._addresses) + 101}")


def main() -> None:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    for name, *_ in PROJECTS:
        parser.add_argument(name, type=Path, help=f"a clone of {name}")
    checkouts = vars(parser.parse_args())
    TARGET.mkdir(parents=True, exist_ok=True)
    for name, files, find, source in PROJECTS:
        checkout = checkouts[name]
        placeholders = Placeholders()
        lines = [
            placeholders.replace(line)
            for file in files
            for line in find(git(checkout, "show", f"HEAD:{file}"))
        ]
        document = {
            "source": source,
            "files": files,
            "commit": git(checkout, "rev-parse", "HEAD").strip(),
            "changed": "private addresses and MAC addresses replaced by placeholders",
            "lines": lines,
        }
        text = json.dumps(document, indent=1, ensure_ascii=False)
        (TARGET / f"{name}.json").write_text(text + "\n", encoding="utf-8")
        licence = git(checkout, "show", "HEAD:LICENSE")
        (TARGET / f"LICENSE.{name}").write_text(licence, encoding="utf-8")
        print(f"{name}: {len(lines)} lines")


if __name__ == "__main__":
    main()
