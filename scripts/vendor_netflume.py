"""Embed netflume (NetFlow v9 and IPFIX) under aio_syslog_netflow._vendor.

The library has no runtime dependencies, and Home Assistant ignores pip
extras, so netflume is copied in rather than installed. This script is the
only way the copy changes: it makes the copy from the upstream release, and
``--check`` remakes it in a temporary folder and fails if the committed copy
differs, so no hand edit can hide in it.

    python scripts/vendor_netflume.py 0.6.0 --commit <sha> --sdist-sha256 <hash>
    python scripts/vendor_netflume.py --check
    python scripts/vendor_netflume.py --watch

What it does, in order:

1. Clones the release tag from GitHub and checks that the tag points at the
   pinned commit. The tag holds the tests and their packet fixtures, which
   the PyPI sdist leaves out.
2. Downloads the sdist from PyPI, checks its SHA-256, and checks that the
   package files in it are the same as at the tag: the code embedded is the
   code released.
3. Drops what the library does not use (the collector with its socket, the
   benchmark and the README checks), applies the patches in
   scripts/netflume-patches/ in name order, and rewrites the tests' imports.
4. Writes the package to src/aio_syslog_netflow/_vendor/netflume/, the
   tests to tests/vendor_netflume/, and vendor.txt with what was used.

``--watch`` asks PyPI for the newest release and GitHub for security
advisories on netflume, and prints what is newer than vendor.txt. The
weekly workflow turns that into an issue: Dependabot and pip-audit do not
see embedded copies.
"""

from __future__ import annotations

import argparse
import filecmp
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
VENDOR = ROOT / "src" / "aio_syslog_netflow" / "_vendor"
PACKAGE = VENDOR / "netflume"
TESTS = ROOT / "tests" / "vendor_netflume"
PATCHES = ROOT / "scripts" / "netflume-patches"
PINS = VENDOR / "vendor.txt"

UPSTREAM = "https://github.com/mjaksn/netflume"
NAME = "netflume"
IMPORT = "aio_syslog_netflow._vendor.netflume"

#: Not embedded: the collector binds its own socket (the hub does that),
#: and these tests need it, the upstream benchmark harness or the README.
DROPPED_MODULES = ("collector.py",)
DROPPED_TESTS = ("test_collector.py", "test_bench.py", "test_exports.py")

#: Exit status of --watch when there is something new; a failure to ask
#: exits with 1, so the weekly workflow tells the two apart.
FOUND = 10

#: The tests name the package in imports and in logger names.
_IMPORTS = (
    (re.compile(r"^(\s*)from netflume(\.| import)", re.M), rf"\1from {IMPORT}\2"),
    (re.compile(r"^(\s*)import netflume$", re.M), rf"\1import {IMPORT} as netflume"),
    (re.compile(r"""(["'])netflume\."""), rf"\1{IMPORT}."),
)


def read_pins(path: Path = PINS) -> dict[str, str]:
    """vendor.txt: one ``key = value`` per line, ``#`` starts a comment."""
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            key, _, value = line.partition("=")
            pins[key.strip()] = value.strip()
    return pins


def write_pins(path: Path, version: str, commit: str, sdist_sha256: str) -> None:
    path.write_text(
        "# Written by scripts/vendor_netflume.py; do not edit by hand.\n"
        f"name = {NAME}\n"
        f"version = {version}\n"
        f"source = {UPSTREAM}\n"
        f"commit = {commit}\n"
        f"sdist_sha256 = {sdist_sha256}\n"
        "license = MIT\n",
        encoding="utf-8",
    )


def _run(*command: str, cwd: Path | None = None) -> str:
    done = subprocess.run(command, cwd=cwd, check=True, capture_output=True, text=True)
    return done.stdout


def _fetch(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 -- fixed https URLs
        data: bytes = response.read()
        return data


def _clone(version: str, commit: str, into: Path) -> Path:
    tree = into / "git"
    _run("git", "clone", "--quiet", "--depth", "1", "--branch", f"v{version}", UPSTREAM, str(tree))
    head = _run("git", "rev-parse", "HEAD", cwd=tree).strip()
    if head != commit:
        raise SystemExit(f"tag v{version} is {head}, not the pinned {commit}")
    return tree


def _sdist(version: str, sha256: str, into: Path) -> Path:
    url = f"https://files.pythonhosted.org/packages/source/n/{NAME}/{NAME}-{version}.tar.gz"
    data = _fetch(url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != sha256:
        raise SystemExit(f"sdist SHA-256 is {digest}, not the pinned {sha256}")
    archive = into / "sdist.tar.gz"
    archive.write_bytes(data)
    with tarfile.open(archive) as tar:
        tar.extractall(into / "sdist", filter="data")
    return into / "sdist" / f"{NAME}-{version}"


def _same_package(tag: Path, sdist: Path) -> None:
    compared = filecmp.dircmp(tag / NAME, sdist / NAME, ignore=["__pycache__"])
    if compared.left_only or compared.right_only or compared.diff_files or compared.subdirs:
        raise SystemExit(
            "the package at the tag differs from the released sdist: "
            f"{compared.left_only + compared.right_only + compared.diff_files}"
        )


def build(version: str, commit: str, sdist_sha256: str, out: Path) -> None:
    """Make the copy under ``out`` (laid out like the repository root)."""
    with tempfile.TemporaryDirectory() as work:
        work_dir = Path(work)
        tag = _clone(version, commit, work_dir)
        _same_package(tag, _sdist(version, sdist_sha256, work_dir))
        package = out / PACKAGE.relative_to(ROOT)
        tests = out / TESTS.relative_to(ROOT)
        shutil.copytree(
            tag / NAME, package, ignore=shutil.ignore_patterns("__pycache__", *DROPPED_MODULES)
        )
        shutil.copy(tag / "LICENSE", package / "LICENSE")
        shutil.copytree(
            tag / "tests", tests, ignore=shutil.ignore_patterns("__pycache__", *DROPPED_TESTS)
        )
        for patch in sorted(PATCHES.glob("*.patch")):
            _run("patch", "--quiet", "--forward", "-p1", "-d", str(out), "-i", str(patch))
        for test in sorted(tests.glob("*.py")):
            text = test.read_text(encoding="utf-8")
            for pattern, replacement in _IMPORTS:
                text = pattern.sub(replacement, text)
            test.write_text(text, encoding="utf-8")
        write_pins(out / PINS.relative_to(ROOT), version, commit, sdist_sha256)


def _files(top: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(top)): path.read_bytes()
        for path in sorted(top.rglob("*"))
        if path.is_file() and "__pycache__" not in path.parts
    }


def check() -> int:
    pins = read_pins()
    with tempfile.TemporaryDirectory() as out:
        build(pins["version"], pins["commit"], pins["sdist_sha256"], Path(out))
        differing = []
        for committed in (PACKAGE, TESTS, PINS):
            made = Path(out) / committed.relative_to(ROOT)
            if committed.is_file():
                same = made.read_bytes() == committed.read_bytes()
            else:
                same = _files(made) == _files(committed)
            if not same:
                differing.append(str(committed.relative_to(ROOT)))
    if differing:
        print("The embedded netflume differs from what the script makes:", *differing)
        print("Change scripts/netflume-patches/ and run the script; never edit the copy.")
        return 1
    print(f"netflume {pins['version']} matches the release and the patches.")
    return 0


def _release(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def _within(version: str, ranges: str) -> bool:
    """Whether ``version`` meets every constraint of a GitHub advisory's
    ``vulnerable_version_range``, such as ">= 0.5.0, < 0.6.1"."""
    have = _release(version)
    checks = {
        ">=": lambda a, b: a >= b,
        "<=": lambda a, b: a <= b,
        ">": lambda a, b: a > b,
        "<": lambda a, b: a < b,
        "=": lambda a, b: a == b,
    }
    for constraint in ranges.split(","):
        match = re.fullmatch(r"\s*(>=|<=|>|<|=)\s*(\S+)\s*", constraint)
        if match is None:
            return True  # a range not understood counts as affecting
        if not checks[match[1]](have, _release(match[2])):
            return False
    return True


def affects(advisory: dict[str, Any], version: str) -> bool:
    """Whether an advisory concerns the embedded release. One without a
    range for netflume is reported, to be safe."""
    ranges = [
        item.get("vulnerable_version_range") or ""
        for item in advisory.get("vulnerabilities") or []
        if (item.get("package") or {}).get("name") == NAME
    ]
    return not ranges or any(not text or _within(version, text) for text in ranges)


def watch() -> int:
    """Print what is newer than the embedded copy; FOUND if anything is."""
    pins = read_pins()
    info = json.loads(_fetch(f"https://pypi.org/pypi/{NAME}/json"))
    latest = info["info"]["version"]
    findings = []
    if latest != pins["version"]:
        findings.append(f"netflume {latest} is released; {pins['version']} is embedded.")
    advisories = json.loads(
        _fetch(f"https://api.github.com/advisories?ecosystem=pip&affects={NAME}")
    )
    for advisory in advisories:
        if not affects(advisory, pins["version"]):
            continue  # fixed before the embedded release
        ghsa, summary, url = advisory["ghsa_id"], advisory["summary"], advisory["html_url"]
        findings.append(f"Advisory {ghsa}: {summary} ({url})")
    for finding in findings:
        print(finding)
    return FOUND if findings else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0] if __doc__ else None)
    parser.add_argument("version", nargs="?", help="the release to embed, e.g. 0.6.0")
    parser.add_argument("--commit", help="the commit the release tag must point at")
    parser.add_argument("--sdist-sha256", help="the SHA-256 of the release's sdist on PyPI")
    parser.add_argument("--check", action="store_true", help="fail if the copy differs")
    parser.add_argument("--watch", action="store_true", help="report newer releases and advisories")
    args = parser.parse_args(argv)
    if args.check:
        return check()
    if args.watch:
        return watch()
    if not (args.version and args.commit and args.sdist_sha256):
        parser.error("give the version, --commit and --sdist-sha256, or --check or --watch")
    with tempfile.TemporaryDirectory() as out:
        build(args.version, args.commit, args.sdist_sha256, Path(out))
        for target in (PACKAGE, TESTS):
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(Path(out) / target.relative_to(ROOT), target)
        shutil.copy(Path(out) / PINS.relative_to(ROOT), PINS)
    print(f"Embedded netflume {args.version}. Run the tests, then commit.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
