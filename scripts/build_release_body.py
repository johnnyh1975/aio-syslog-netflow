"""Build the body of a GitHub release from its release-notes file.

    python scripts/build_release_body.py v0.5.0 > body.md

Ported from Roomba+ and Denon AVR Plus (johnnyh1975/ha_roomba_plus,
johnnyh1975/ha_denonavr_plus), so that all of these projects' release
pages look alike. The notes file (``release-notes/<tag>.md``) stays what
it is: written by hand, the same text in the repository and on the
release page (``release-notes/README.md`` says how it is written).
Around it this adds what a reader of the release page wants at a glance:

- the channel next to the title (stable, or pre-release for a, b and rc);
- a callout when the notes mark something as **Breaking**;
- which parts of the repository changed since the previous release, in
  files (library, tools, tests, CI, docs);
- a table of release details: version, channel, date, the comparison
  with the previous release, what it requires, how to install it, and
  the PyPI pages;
- links to the documentation, the changelog, the issue tracker and all
  releases.

Files, not commits: a squash merge is one commit however much it
changes, so the file count between the two tags is the honest number.
No risk rating either: what can go wrong is written in the notes (the
*Tested* section names what is not confirmed on a real device).

The previous release is the newest older tag of the same channel for a
stable release (0.5.1 compares with 0.5.0, not with 0.5.1rc1), and the
newest older tag of any channel for a pre-release.
"""

from __future__ import annotations

import argparse
import datetime
import re
import subprocess
import sys
import tomllib
from pathlib import Path

REPO = "johnnyh1975/aio-syslog-netflow"
LIBRARY = "aio-syslog-netflow"
TOOLS = "aio-syslog-netflow-tools"
ROOT = Path(__file__).resolve().parent.parent

_TAG = re.compile(r"^v(\d+)\.(\d+)\.(\d+)(?:(a|b|rc)(\d+))?$")
_PRE_ORDER = {"a": 0, "b": 1, "rc": 2}

#: (label, path prefixes), first match wins; the rest is "Other".
AREAS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("🧪 Tests", ("tests/", "tools/tests/")),
    ("📦 Library", ("src/", "pyproject.toml", "MANIFEST.in")),
    ("🧰 Tools", ("tools/",)),
    ("⚙️ CI", (".github/", "scripts/", "build-requirements.txt")),
    (
        "📖 Docs",
        (
            "docs/",
            "release-notes/",
            "README.md",
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
        ),
    ),
)

#: Development statuses whose API may still change.
UNSTABLE = frozenset({"Planning", "Pre-Alpha", "Alpha", "Beta"})

#: The order the areas are shown in.
DISPLAY_ORDER: tuple[str, ...] = (
    "📦 Library",
    "🧰 Tools",
    "🧪 Tests",
    "⚙️ CI",
    "📖 Docs",
    "🚀 Other",
)


def version_key(tag: str) -> tuple[int, int, int, int, int] | None:
    """Sort key for a release tag, None for anything else."""
    m = _TAG.match(tag)
    if m is None:
        return None
    major, minor, patch, pre, num = m.groups()
    # A stable release sorts after its own pre-releases.
    pre_rank = _PRE_ORDER[pre] if pre else 9
    return int(major), int(minor), int(patch), pre_rank, int(num or 0)


def is_prerelease(tag: str) -> bool:
    m = _TAG.match(tag)
    return bool(m and m.group(4))


def previous_tag(tag: str, tags: list[str]) -> str | None:
    """The release this one is compared with (see the module docstring)."""
    own = version_key(tag)
    if own is None:
        return None
    stable = not is_prerelease(tag)
    older = [
        (key, t)
        for t in tags
        if (key := version_key(t)) is not None
        and key < own
        and (not stable or not is_prerelease(t))
    ]
    return max(older)[1] if older else None


def area_counts(paths: list[str]) -> list[tuple[str, int]]:
    """Changed files per area, in display order, areas without files left out."""
    counts: dict[str, int] = {}
    for path in paths:
        label = next(
            (name for name, prefixes in AREAS if path.startswith(prefixes)),
            "🚀 Other",
        )
        counts[label] = counts.get(label, 0) + 1
    return [(name, counts[name]) for name in DISPLAY_ORDER if name in counts]


def requirements(pyproject: str) -> str:
    """What the release needs, from the library's pyproject.toml."""
    project = tomllib.loads(pyproject)["project"]
    python = project.get("requires-python", "")
    python_text = f"Python {python.removeprefix('>=')}+" if python.startswith(">=") else "Python"
    deps = project.get("dependencies", [])
    deps_text = ", ".join(deps) if deps else "no runtime dependencies"
    return f"{python_text} · {deps_text}"


def maturity(pyproject: str) -> str | None:
    """The development status the library declares, such as "Alpha"."""
    classifiers: list[str] = tomllib.loads(pyproject)["project"].get("classifiers", [])
    for classifier in classifiers:
        if classifier.startswith("Development Status :: "):
            return classifier.rsplit(" - ", 1)[-1]
    return None


def build_body(
    tag: str,
    notes: str,
    *,
    previous: str | None,
    changed: list[str],
    released: datetime.date,
    requires: str,
    status: str | None = None,
) -> str:
    """The release body. Pure: everything it reads is passed in."""
    version = tag.removeprefix("v")
    pre = is_prerelease(tag)
    channel = "Pre-release" if pre else "Stable"
    colour = "orange" if pre else "brightgreen"
    badge = f"![{channel}](https://img.shields.io/badge/channel-{channel.lower()}-{colour})"

    lines = notes.rstrip("\n").split("\n")
    if lines and lines[0].startswith("# "):
        title, rest = f"{lines[0]} {badge}", lines[1:]
    else:
        title, rest = f"# {LIBRARY} {version} {badge}", lines
    while rest and not rest[0].strip():
        rest = rest[1:]

    head = [title, ""]
    if "**Breaking**" in notes:
        head += [
            "> [!WARNING]",
            "> **Contains a breaking change.** Read the part marked *Breaking*"
            " below before updating.",
            "",
        ]
    if previous is not None:
        areas = " · ".join(f"{name} {n}" for name, n in area_counts(changed)) or "no files"
        head += [
            "> [!NOTE]",
            f"> **Changed since {previous}:** {areas}",
            "",
        ]

    if previous is not None:
        compare = (
            f"[{previous}...{tag}](https://github.com/{REPO}/compare/{previous}...{tag})"
            f" · {len(changed)} files"
        )
    else:
        compare = "first release"
    pypi = (
        f"[library](https://pypi.org/project/{LIBRARY}/{version}/) ·"
        f" [tools](https://pypi.org/project/{TOOLS}/{version}/)"
    )
    status_rows = []
    if status is not None:
        unstable = " (the API may change between releases)" if status in UNSTABLE else ""
        status_rows.append(f"| **Status** | {status}{unstable} |")
    downloads = f"![per month](https://img.shields.io/pypi/dm/{LIBRARY})"
    details = [
        "",
        "---",
        "",
        "## Release details",
        "",
        "| | |",
        "|---|---|",
        f"| **Version** | {version} |",
        f"| **Channel** | {channel} |",
        *status_rows,
        f"| **Released** | {released.isoformat()} |",
        f"| **Compared with** | {compare} |",
        f"| **Requires** | {requires} |",
        f"| **Install** | `pip install {LIBRARY}=={version}`"
        f" · tools: `pip install {TOOLS}=={version}` |",
        f"| **PyPI** | {pypi} |",
        f"| **Downloads** | {downloads} |",
        "",
        f"*[Documentation](https://github.com/{REPO}#readme) ·"
        f" [Changelog](https://github.com/{REPO}/blob/{tag}/CHANGELOG.md) ·"
        f" [Report an issue](https://github.com/{REPO}/issues/new/choose) ·"
        f" [All releases](https://github.com/{REPO}/releases)*",
    ]
    return "\n".join(head + rest + details) + "\n"


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    ).stdout


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("tag")
    parser.add_argument("--ref", default="HEAD", help="the commit the release is built from")
    parser.add_argument(
        "--date", help="release date, YYYY-MM-DD (default: today in UTC)", default=None
    )
    args = parser.parse_args(argv)

    if version_key(args.tag) is None:
        print(f"{args.tag!r} is not a version tag (v1.2.3, v1.2.3rc1)", file=sys.stderr)
        return 1
    notes_path = ROOT / "release-notes" / f"{args.tag}.md"
    if not notes_path.is_file():
        print(f"no {notes_path.relative_to(ROOT)}", file=sys.stderr)
        return 1
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    tags = _git("tag", "--list", "v*").split()
    previous = previous_tag(args.tag, tags)
    changed = _git("diff", "--name-only", previous, args.ref).split() if previous else []
    released = (
        datetime.date.fromisoformat(args.date)
        if args.date
        else datetime.datetime.now(datetime.UTC).date()
    )
    sys.stdout.write(
        build_body(
            args.tag,
            notes_path.read_text(encoding="utf-8"),
            previous=previous,
            changed=changed,
            released=released,
            requires=requirements(pyproject),
            status=maturity(pyproject),
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
