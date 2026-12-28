"""The report every command prints: one line per check, a summary at the end.

Taken over from roombapy-prime-tools, where testers paste this output
into issues. Two lessons from there are kept:

- Printing a result must never be the thing that fails. An unknown
  status prints with a neutral marker instead of raising.
- The summary at the end repeats every check by name. A bare count under
  a long run hides which check failed.
"""

from __future__ import annotations

import ipaddress
import json
import platform
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TextIO

import aio_syslog_netflow as asnf

from ._anonymize import Anonymizer

OK = "OK"
WARN = "WARN"
FAILED = "FAILED"
SKIPPED = "SKIPPED"

_MARKERS = {OK: "✓", WARN: "!", FAILED: "✗", SKIPPED: "-"}
#: A file path with at least two parts; only its last part is shown, since
#: the folders above it often name the user (``/home/<name>/...``).
_PATH = re.compile(r"(?<![\w:/\\.])(?:[A-Za-z]:)?(?:[\\/]+[^\s\\/:;,'\"]+){2,}")
#: A home folder, whose name may hold spaces (``C:\\Users\\John Doe``):
#: cut before the path pattern ends a part at the space.
_HOME = re.compile(r"(?i)(?:[A-Za-z]:)?[\\/](?:Users|home)[\\/][^\\/\n\"']+(?=[\\/])")
#: The home folder itself, and the shell's short form of it.
_HOME_ALONE = re.compile(
    r"(?i)(?:[A-Za-z]:)?[\\/](?:Users|home)[\\/][^\\/\s\"':;,]+|(?<![\w~])~[\w.-]+(?=[\\/])"
)

#: What a device may call a program or a kind of line: words, without the
#: dots of a host name, the @ of an address or the colons of a MAC.
_LABEL = re.compile(r"[A-Za-z?][A-Za-z0-9 /&()_+?-]{0,79}")
_SEPARATORS = re.compile(r"[ _+-]")
_MAC_DIGITS = re.compile(r"[0-9A-Fa-f]{12}")
#: Stands in the report for names that are not shown.
OTHER = "(other names)"


def is_label(text: str) -> bool:
    """Whether ``text``, which a device sent, can be shown in a report as
    the name of a kind of thing: a few plain words, and no MAC address.
    The anonymiser replaces names it has met; what a device writes where a
    program's name belongs it may never have met."""
    return (
        _LABEL.fullmatch(text) is not None and _MAC_DIGITS.search(_SEPARATORS.sub("", text)) is None
    )


def labels(counted: Counter[str], most: int) -> dict[str, int]:
    """The ``most`` frequent names a device sent that can be shown, and
    under :data:`OTHER` how often one came that cannot."""
    shown: Counter[str] = Counter()
    other = 0
    for name, count in counted.items():
        if is_label(name):
            shown[name] = count
        else:
            other += count
    return dict(shown.most_common(most)) | ({OTHER: other} if other else {})


@dataclass(slots=True)
class CheckResult:
    name: str
    status: str
    detail: str = ""


@dataclass(slots=True)
class Report:
    """Results of one run, printed as they come in."""

    title: str
    out: TextIO = field(default=sys.stdout, repr=False)
    results: list[CheckResult] = field(default_factory=list)
    facts: dict[str, object] = field(default_factory=dict)
    #: Shared with the command's --dump, so that an address has the same
    #: stand-in in the report as in the capture.
    anonymizer: Anonymizer = field(default_factory=Anonymizer, repr=False)
    #: Paths given on the command line, shown by their last part only.
    paths: list[str] = field(default_factory=list, repr=False)

    def known_paths(self, *paths: object) -> None:
        """Paths from the command line: whatever they hold (spaces, a
        relative folder that names the user), only their last part shows."""
        for path in paths:
            if path is not None and str(path) and str(path) not in self.paths:
                self.paths.append(str(path))
        self.paths.sort(key=len, reverse=True)

    def known_hosts(self, *hosts: str) -> None:
        """Hosts from the command line (``--source fw.home.example``),
        which no other line may name in a way that gives them away."""
        for host in hosts:
            try:
                ipaddress.ip_network(host, strict=False)
            except ValueError:
                self.anonymizer.host(host)

    def header(self) -> None:
        self._print(f"{self.title}")
        self._print(
            f"aio-syslog-netflow {asnf.__version__}, Python {platform.python_version()}, "
            f"{platform.system()} {platform.release()}"
        )
        self._print(
            "Addresses and names are shown as stand-ins (192.0.2.x, host1, ...), "
            "also your own --source"
        )
        self._print("")

    def add(self, name: str, status: str, detail: str = "") -> None:
        self.results.append(CheckResult(name, status, detail))
        line = f"  [{_MARKERS.get(status, '?')}] {name}"
        if detail:
            line += f": {detail}"
        if status not in _MARKERS:
            line += f" ({status})"
        self._print(line)

    def fact(self, name: str, value: object) -> None:
        """A measured value that is neither good nor bad, kept for the summary."""
        self.facts[name] = value
        self._print(f"      {name}: {value}")

    def counts(self) -> dict[str, int]:
        counts = dict.fromkeys(_MARKERS, 0)
        for result in self.results:
            counts[result.status] = counts.get(result.status, 0) + 1
        return counts

    @property
    def failed(self) -> bool:
        return any(result.status == FAILED for result in self.results)

    def summary(self) -> None:
        self._print("")
        self._print("Summary")
        for result in self.results:
            self._print(f"  [{_MARKERS.get(result.status, '?')}] {result.name}")
        counts = self.counts()
        self._print(
            f"{counts[OK]} ok, {counts[WARN]} warnings, {counts[FAILED]} failed, "
            f"{counts[SKIPPED]} skipped"
        )

    def write_json(self, path: Path) -> None:
        """The report as JSON, for attaching to an issue."""
        data = {
            "title": self.title,
            "library": asnf.__version__,
            "python": platform.python_version(),
            "system": f"{platform.system()} {platform.release()}",
            "results": [asdict(result) for result in self.results],
            "facts": self.facts,
        }
        # Meant for a public issue: the addresses of the device and of this
        # machine are replaced, as in a dump.
        # Each text on its own: JSON's escapes would hide a Windows path.
        text = json.dumps(self._hidden(data), indent=2, ensure_ascii=False)
        path.write_text(text + "\n", "utf-8")

    def _hidden(self, value: object) -> object:
        if isinstance(value, dict):
            return {self.hide(str(key)): self._hidden(item) for key, item in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._hidden(item) for item in value]
        if value is None or isinstance(value, (bool, int, float)):
            return value
        return self.hide(str(value))

    def hide(self, text: str) -> str:
        """``text`` as it may be shared: addresses and names in known
        phrases replaced, names learnt from a capture replaced, and file
        paths cut to their last part."""
        for path in self.paths:
            if path in text:
                text = text.replace(path, "…/" + re.split(r"[\\/]", path.rstrip("\\/"))[-1])
        text = _HOME.sub("", text)  # what follows is cut below
        text = _HOME_ALONE.sub("~", text)
        text = _PATH.sub(lambda m: "…/" + re.split(r"[\\/]", m.group(0))[-1], text)
        return self.anonymizer.scrub(self.anonymizer.addresses(self.anonymizer.phrases(text)))

    def exit_code(self) -> int:
        return 1 if self.failed else 0

    def _print(self, text: str) -> None:
        # Testers paste this output into issues as well.
        print(self.hide(text), file=self.out, flush=True)
