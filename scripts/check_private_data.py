#!/usr/bin/env python3
"""Reject private data in newly added lines.

WHY THIS EXISTS. Test fixtures here come from real syslog lines and
flow exports, and those carry home addresses, MAC addresses, host names
and account names. Taken over from roombapy-prime. A value copied from
a log into a test is easy to miss in review: a reviewer reads for logic;
this reads for what must never be published.

WHAT IT LOOKS AT. Only lines a change adds, so data already in the
history does not fail every run, and a new leak cannot hide behind it:

  - private IPv4 addresses (10/8, 172.16/12, 192.168/16), shared
    carrier-grade NAT addresses (100.64/10) and public IPv4 addresses
    -- tests use the documentation ranges 192.0.2.0/24, 198.51.100.0/24
    and 203.0.113.0/24 instead (RFC 5737)
  - unique local (fc00 to fdff) and global unicast IPv6 addresses --
    tests use 2001:db8::/32 instead (RFC 3849)
  - MAC addresses, also in the dotted form aabb.ccdd.eeff, except
    obvious placeholders
  - e-mail addresses outside example domains and noreply addresses
  - AWS access keys, GitHub tokens, JWTs and bearer tokens

WHICH LINES. `--all` checks every tracked file (what CI and the release
run); `--base REV` compares against REV; `--staged` checks what is about
to be committed. With no option it compares against `origin/main`, which
is what a release package will add on GitHub. File names are read as
they are, also outside ASCII, and a tracked file that cannot be read is
a finding, not a skip. A revision that cannot be found is an
error, not a pass: a check that silently checks nothing is worse than
none.

Files that are not valid UTF-8 are read with replacement characters,
not skipped, so a stray Latin-1 byte cannot hide a whole file.

A line that must keep such a value -- a third-party licence, say -- is
let through by a path in ALLOWED_PATHS, not by a marker in the line:
a marker is one copy-paste away from a real leak.

Exit 0: nothing found. Exit 1: findings, printed as path:line and the
category -- never the value itself, so the CI log does not republish it.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
import subprocess
import sys
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

#: Files whose added lines are not checked: third-party text that names
#: its authors, and the embedded netflume with its tests, whose made-up
#: test addresses (from the private ranges) are upstream's. That copy cannot
#: change by hand: CI remakes it from the release (vendor_netflume.py).
ALLOWED_PATHS: tuple[str, ...] = (
    "src/aio_syslog_netflow/_vendor/netflume/",
    "tests/vendor_netflume/",
    # Versions and hashes only; actionlint-py's four-part version
    # (four numbers with dots) reads as an IPv4 address.
    "workflow-lint-requirements.txt",
)

#: Binary files are skipped; git reports them without lines anyway.
_BINARY_SUFFIXES = (".png", ".jpg", ".gif", ".ico", ".ttf", ".zip", ".woff", ".woff2")

#: A full stop that ends a sentence does not make an address part of a
#: longer number (``from 192.0.2.7.``).
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)")
#: Written in pieces so this file does not fail its own check.
_PRIVATE_NETS = tuple(
    ipaddress.ip_network(".".join(parts))
    for parts in (("10", "0", "0", "0/8"), ("172", "16", "0", "0/12"), ("192", "168", "0", "0/16"))
)
_CGNAT = ipaddress.ip_network(".".join(("100", "64", "0", "0/10")))
#: The ranges RFC 5737 and RFC 3849 set aside for documentation.
_DOC_NETS = tuple(
    ipaddress.ip_network(n)
    for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)
#: Candidates only; ipaddress decides. Needs "::" or eight groups, so
#: times such as 12:30:45 never qualify.
_IPV6 = re.compile(r"(?<![\w.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
_ULA = ipaddress.ip_network(":".join(("fc00", "", "/7")))
_GLOBAL_UNICAST = ipaddress.ip_network(":".join(("2000", "", "/3")))
_MAC = re.compile(
    r"(?i)(?<![0-9a-f])(?<![0-9a-f]:)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f]|[:-][0-9a-f])"
)
_DOTTED_MAC = re.compile(
    r"(?i)(?<![0-9a-f])(?<![0-9a-f]\.)(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}(?![0-9a-f]|\.[0-9a-f])"
)
#: An IPv6 interface identifier made from a MAC (modified EUI-64): the
#: middle bytes are ff:fe. Link-local addresses carry it most often.
_EUI64_MIDDLE = 0xFFFE
_PLACEHOLDER_MACS = (
    re.compile(r"(?i)^00([:-]00){5}$"),
    re.compile(r"(?i)^ff([:-]ff){5}$"),
    re.compile(r"(?i)^aa[:-]bb[:-]cc[:-]dd[:-]ee[:-](ff|0[0-9])$"),
    re.compile(r"(?i)^00[:-]11[:-]22[:-]33[:-]44[:-][0-9a-f]{2}$"),
    re.compile(r"(?i)^02([:-]00){4}[:-][0-9a-f]{2}$"),
    re.compile(r"(?i)^11[:-]22[:-]33[:-]44[:-]55[:-]66$"),
)
_EMAIL = re.compile(r"(?<![\w.+-])([\w.+-]+)@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})(?![\w-]|\.[\w-])")
#: `icon@2x.png` and `git@v0.1.11a6` are file names and pins, not mail:
#: a "domain" of one label before such a suffix.
_FILE_SUFFIXES = frozenset(
    {"png", "jpg", "gif", "svg", "json", "py", "md", "yaml", "yml", "txt", "zip"}
)
_EXAMPLE_DOMAINS = re.compile(
    r"(?i)(^|\.)(example\.(com|org|net)|invalid|test|localhost|users\.noreply\.github\.com)$"
)
#: Whole addresses allowed outside the example domains: the commit
#: trailer's.
_ALLOWED_MAIL = frozenset({"noreply@anthropic.com"})
_SECRETS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)(?![0-9A-Z]*EXAMPLE)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("bearer token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{24,}")),
)


@dataclass(frozen=True)
class Finding:
    """One category at one place; deliberately without the value."""

    path: str
    line: int
    category: str


#: A prefix this short names a slice of the internet, not a household:
#: "128.0.0.0/1" in an allowlist test is not a leak.
_WIDE_PREFIX = re.compile(r"/(?:[0-9]|1[0-6])(?!\d)")


def _is_wide_network(match: re.Match[str]) -> bool:
    return _WIDE_PREFIX.match(match.string, match.end()) is not None


def _ipv4_category(match: re.Match[str]) -> str | None:
    try:
        address = ipaddress.IPv4Address(match.group(0))
    except ValueError:
        return None
    if any(address in net for net in _DOC_NETS):
        return None
    if any(address in net for net in _PRIVATE_NETS):
        return "private IPv4 address"
    if address in _CGNAT:
        return "carrier-grade NAT address"
    if address.is_global and not address.is_multicast and not _is_wide_network(match):
        return "public IPv4 address"
    return None


def _ipv6_category(match: re.Match[str]) -> str | None:
    raw = match.group(0)
    if "::" not in raw and raw.count(":") != 7:
        return None
    try:
        address = ipaddress.IPv6Address(raw)
    except ValueError:
        return None
    if any(address in net for net in _DOC_NETS):
        return None
    if address.is_link_local and (int(address) >> 24) & 0xFFFF == _EUI64_MIDDLE:
        return "link-local IPv6 address with a MAC"
    if address in _ULA:
        return "unique local IPv6 address"
    if address in _GLOBAL_UNICAST and not _is_wide_network(match):
        return "public IPv6 address"
    return None


def _first(values: Iterable[str | None]) -> str | None:
    return next((v for v in values if v is not None), None)


#: Stands for a tracked file that could not be read: checked, it is a
#: finding of its own.
_UNREADABLE = "\0unreadable"


def categories(text: str) -> list[str]:
    """The kinds of private data in one line, in a stable order."""
    if text == _UNREADABLE:
        return ["file that cannot be read"]
    found: list[str] = []
    for category in (
        _first(_ipv4_category(m) for m in _IPV4.finditer(text)),
        _first(_ipv6_category(m) for m in _IPV6.finditer(text)),
    ):
        if category is not None:
            found.append(category)
    macs = [m.group(0) for m in _MAC.finditer(text)]
    macs += [_colon_form(m.group(0)) for m in _DOTTED_MAC.finditer(text)]
    if any(not any(p.match(mac) for p in _PLACEHOLDER_MACS) for mac in macs):
        found.append("MAC address")
    if any(_is_mail(local, domain) for local, domain in _EMAIL.findall(text)):
        found.append("e-mail address")
    found.extend(name for name, pattern in _SECRETS if pattern.search(text))
    return found


def _is_mail(local: str, domain: str) -> bool:
    if _EXAMPLE_DOMAINS.search(domain) or f"{local}@{domain}".lower() in _ALLOWED_MAIL:
        return False
    # ``icon@2x.png``: one label and a file suffix is a file name.
    return not (domain.count(".") == 1 and domain.rsplit(".", 1)[-1].lower() in _FILE_SUFFIXES)


def _colon_form(dotted: str) -> str:
    digits = dotted.replace(".", "")
    return ":".join(digits[i : i + 2] for i in range(0, 12, 2))


def added_lines(diff: str) -> Iterator[tuple[str, int, str]]:
    """(path, line number, text) for every line a unified diff adds.

    A "+++ " row is a file header only between "diff --git" and the
    first hunk: inside a hunk it is an added line that starts with
    "++", and taking it for a header would skip the rest of the file.
    """
    path: str | None = None
    line = 0
    in_header = False
    for row in diff.splitlines():
        if row.startswith("diff --git "):
            in_header = True
            path = None
        elif in_header and row.startswith("+++ "):
            target = _unquote(row[4:])
            path = target[2:] if target.startswith("b/") else None
        elif row.startswith("@@"):
            in_header = False
            match = re.search(r"\+(\d+)", row)
            line = int(match.group(1)) if match else 0
        elif in_header or path is None:
            continue
        elif row.startswith("+"):
            yield path, line, row[1:]
            line += 1
        elif not row.startswith("-"):
            line += 1


def _unquote(name: str) -> str:
    """A path as git writes it in a diff header: C-quoted when it holds
    characters outside ASCII (with core.quotePath, the default)."""
    if not (name.startswith('"') and name.endswith('"')):
        return name
    raw = name[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape")
    return raw.encode("latin-1").decode("utf-8", errors="replace")


def find(lines: Iterable[tuple[str, int, str]]) -> list[Finding]:
    """Findings in the given lines, allowed paths and binaries left out."""
    findings: list[Finding] = []
    for path, number, text in lines:
        if path.startswith(ALLOWED_PATHS) or path.endswith(_BINARY_SUFFIXES):
            continue
        findings.extend(Finding(path, number, c) for c in categories(text))
    return findings


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout


def _all_lines() -> Iterator[tuple[str, int, str]]:
    for path in _git("-c", "core.quotePath=false", "ls-files", "-z").split("\0"):
        if not path or path.startswith(ALLOWED_PATHS) or path.endswith(_BINARY_SUFFIXES):
            continue
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                for number, text in enumerate(handle, start=1):
                    yield path, number, text
        except FileNotFoundError:
            continue  # deleted in the work tree, not committed yet
        except OSError:
            yield path, 0, _UNREADABLE


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reject private data in newly added lines.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--base", help="compare against this revision")
    mode.add_argument("--staged", action="store_true", help="check the staged changes")
    mode.add_argument("--all", action="store_true", help="check every tracked file")
    args = parser.parse_args(argv)

    if args.all:
        lines: Iterable[tuple[str, int, str]] = _all_lines()
        what = "every tracked file"
    elif args.staged:
        lines = added_lines(_git("diff", "--cached", "--unified=0", "--no-color"))
        what = "the staged changes"
    else:
        base = args.base or "origin/main"
        try:
            diff = _git("diff", "--unified=0", "--no-color", f"{base}...HEAD")
        except subprocess.CalledProcessError:
            print(f"::error::{base} is not available; nothing could be checked")
            return 2
        lines = added_lines(diff)
        what = f"lines added since {base}"

    findings = find(lines)
    if not findings:
        print(f"OK: no private data in {what}")
        return 0
    print(f"{len(findings)} finding(s) in {what}:\n")
    for f in findings:
        print(f"::error file={f.path},line={f.line}::{f.category}")
    print(
        "\n  Use placeholders: 192.0.2.x for addresses, aa:bb:cc:dd:ee:ff for\n"
        "  MACs, user@example.com for accounts. A third-party file that\n"
        "  names its authors goes in ALLOWED_PATHS."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
