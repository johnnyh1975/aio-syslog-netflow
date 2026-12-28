"""Import real lines that other projects publish as a test corpus.

    python scripts/import_real_lines.py tapwatch=CLONE crowdsec-hub=CLONE ...

Each argument names a project and a clone of it; the corpora of the
projects named are written, the others stay as they are:

- tapwatch: https://github.com/barnabys-drew/tapwatch
  (tests/test_syslog.py, the ``REAL_`` constants),
- wazuh-unifi: https://github.com/Halino/wazuh-unifi
  (tests/sample_logs.txt, the sections its author marks as real),
- unifi-insights-hub: https://github.com/Tjindarr/unifi-insights-hub
  (server/syslog/unifi-firewall.test.ts, the constant its author calls raw),
- ha-syslog-devtracker: https://github.com/Bun/ha-syslog-devtracker
  (syslog.py, the example lines at its top),
- wazuh-mikrotik-decoder: https://github.com/H2FSpawn/wazuh-mikrotik-decoder
  (test-logs/test-logs.txt, without the lines marked as not confirmed),
- crowdsec-hub: https://github.com/crowdsecurity/hub (files in .tests; of
  the Linux firewall's without the two its authors broke on purpose) and
- opnsense2otel: https://github.com/rknightion/opnsense2otel
  (internal/logship/syslog/filterlog_test.go, the constants ``real...Line``),

the last under the Apache License 2.0, all others under the MIT licence.
The files are read from git as text; nothing in them is run. This writes
``tests/corpus/<device>/<project>.json`` and the project's licence beside
it.

The projects have anonymised their lines, partly with private addresses.
Those move to a documentation range here and every MAC address to
02:00:00:00:00:NN, the same one for the same address throughout a file;
so do two host names, one of a person and one a hoster gave, and the
public addresses in the MikroTik and Linux lines, which are strangers'. Nothing else changes.
What each line must decode to is written by hand in the
tests/test_<device>_real_lines.py, not here.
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
CORPUS = ROOT / "tests" / "corpus"

_OCTET = "[0-9A-Fa-f]{2}"
_MAC = re.compile(rf"(?<![\w:])(?:{_OCTET}:){{5}}{_OCTET}(?:(?::{_OCTET}){{8}})?(?![\w:])")
_PRIVATE = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"
    r"(?![\d.]*\d)"
)
#: Any address but those reserved for documentation.
_ADDRESS = re.compile(
    r"(?<![\d.])(?!192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)"
    r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}(?![\d.]*\d)"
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


def insights_hub(source: str) -> list[str]:
    """The constant under the comment "Raw line from UniFi Network"."""
    return re.findall(r'^// Raw line from .*\nconst \w+ =\n  "([^"]+)";$', source, re.MULTILINE)


def devtracker(source: str) -> list[str]:
    """The example lines at the top of the module, each with its PRI."""
    return [line.strip() for line in source.splitlines() if line.startswith("    <")]


def wazuh_mikrotik(source: str) -> list[str]:
    """The lines whose comment does not say that the format is a guess."""
    found: list[str] = []
    comment = ""
    for line in source.splitlines():
        if line.startswith("#"):
            comment = line
        elif line and "not yet confirmed" not in comment:
            found.append(line)
    return found


def opnsense2otel(source: str) -> list[str]:
    """The constants whose name calls the line real, Go's raw strings."""
    return re.findall(r"^const real\w+Line = `([^`]+)`$", source, re.MULTILINE)


def crowdsec(source: str) -> list[str]:
    return [line for line in source.splitlines() if line.strip()]


def crowdsec_iptables(source: str) -> list[str]:
    """Two lines are copies of the first one with a changed ``IN=enp1s0``,
    to test what their parser refuses."""
    return [line for line in crowdsec(source) if "IN=enp.1s0" not in line and " XX=" not in line]


#: Device, project, its files, how to find the lines, and what they come from.
PROJECTS: tuple[tuple[str, str, tuple[str, ...], Callable[[str], list[str]], str], ...] = (
    (
        "unifi",
        "tapwatch",
        ("tests/test_syslog.py",),
        tapwatch,
        "barnabys-drew/tapwatch, MIT, Copyright (c) 2026 the tapwatch contributors; "
        "UDM Pro, UniFi Network 10.6.106",
    ),
    (
        "unifi",
        "wazuh-unifi",
        ("tests/sample_logs.txt",),
        wazuh,
        "Halino/wazuh-unifi, MIT, Copyright (c) 2025 Wazuh-Unifi Contributors; "
        "UniFi Network 11.0.104 and 11.1.61",
    ),
    (
        "unifi",
        "unifi-insights-hub",
        ("server/syslog/unifi-firewall.test.ts",),
        insights_hub,
        "Tjindarr/unifi-insights-hub, MIT, Copyright (c) 2026 Tjindarr; "
        "UniFi Network 10.6.106, the text without a syslog header",
    ),
    (
        "unifi",
        "crowdsec-hub",
        (".tests/unifi-cef/cef-logs.log", ".tests/unifi-logs/unifi-logs.log"),
        crowdsec,
        "crowdsecurity/hub, MIT, Copyright (c) 2025 CrowdSecurity; "
        "UniFi Network 9.4.19 and 10.0.140, gateway firewall lines of an unnamed version",
    ),
    (
        "openwrt",
        "ha-syslog-devtracker",
        ("syslog.py",),
        devtracker,
        "Bun/ha-syslog-devtracker, MIT, Copyright (c) 2017 Ben de Graaff; "
        "hostapd and dnsmasq on a router with OpenWrt or LEDE; the client's name is changed",
    ),
    (
        "openwrt",
        "crowdsec-hub",
        (".tests/dropbear-logs/dropbear-logs.log",),
        crowdsec,
        "crowdsecurity/hub, MIT, Copyright (c) 2025 CrowdSecurity; "
        "dropbear, the text without a syslog header",
    ),
    (
        "mikrotik",
        "wazuh-mikrotik-decoder",
        ("test-logs/test-logs.txt",),
        wazuh_mikrotik,
        "H2FSpawn/wazuh-mikrotik-decoder, MIT, Copyright (c) 2026 Sandro Puccio; "
        "RouterOS 7, stored with a time and host name",
    ),
    (
        "mikrotik",
        "crowdsec-hub",
        (".tests/mikrotik-logs/mikrotik-logs.log",),
        crowdsec,
        "crowdsecurity/hub, MIT, Copyright (c) 2025 CrowdSecurity; "
        "RouterOS, stored by rsyslog with a time and host name",
    ),
    (
        "pf",
        "opnsense2otel",
        ("internal/logship/syslog/filterlog_test.go",),
        opnsense2otel,
        "rknightion/opnsense2otel, Apache-2.0, Copyright 2023 the AthennaMind Authors; "
        "OPNsense 26.7 by the author's comment on the first line, the text without a "
        "syslog header",
    ),
    (
        "linux",
        "crowdsec-hub",
        (".tests/iptables-logs/iptables-logs.log",),
        crowdsec_iptables,
        "crowdsecurity/hub, MIT, Copyright (c) 2025 CrowdSecurity; iptables",
    ),
)


#: A person's computer, and a rented server.
_HOST_NAMES = {" leon-pc": " laptop", " sd-126005": " server"}


class Placeholders:
    """The same placeholder for the same address, in order of appearance."""

    def __init__(self, replaced: re.Pattern[str]) -> None:
        self._replaced = replaced
        self._macs: dict[str, str] = {}
        self._addresses: dict[str, str] = {}

    def replace(self, line: str) -> str:
        for name, other in _HOST_NAMES.items():
            line = line.replace(name, other)
        return self._replaced.sub(self._address, _MAC.sub(self._mac, line))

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
    parser.add_argument("clones", nargs="+", metavar="PROJECT=CLONE")
    clones = dict(clone.split("=", 1) for clone in parser.parse_args().clones)
    unknown = clones.keys() - {project for _, project, *_ in PROJECTS}
    if unknown:
        parser.error(f"unknown projects: {', '.join(sorted(unknown))}")
    for device, project, files, find, source in PROJECTS:
        if project not in clones:
            continue
        checkout = Path(clones[project])
        strangers = device in {"mikrotik", "linux"}
        placeholders = Placeholders(_ADDRESS if strangers else _PRIVATE)
        lines = [
            placeholders.replace(line)
            for file in files
            for line in find(git(checkout, "show", f"HEAD:{file}"))
        ]
        document = {
            "source": source,
            "files": files,
            "commit": git(checkout, "rev-parse", "HEAD").strip(),
            "changed": f"{'' if strangers else 'private '}addresses and MAC addresses "
            "replaced by placeholders",
            "lines": lines,
        }
        target = CORPUS / device
        target.mkdir(parents=True, exist_ok=True)
        text = json.dumps(document, indent=1, ensure_ascii=False)
        (target / f"{project}.json").write_text(text + "\n", encoding="utf-8")
        licence = git(checkout, "show", "HEAD:LICENSE")
        (target / f"LICENSE.{project}").write_text(licence, encoding="utf-8")
        print(f"{device}/{project}: {len(lines)} lines")


if __name__ == "__main__":
    main()
