"""Whether a distribution still has to be uploaded, or is already there.

A release run can be started again after a failure, and its library may
already be on the index. Skipping such files blindly (``skip-existing``)
would let a run built from another commit, or a build that differs,
pass unnoticed: the GitHub release and its attestation would then
describe files that are not the ones on the index. So the files on the
index are compared by SHA-256 with the ones this run built:

- the version is not on the index: ``upload``;
- it is, and every file built here is there with the same digest:
  ``skip``;
- some files are there with the same digest and the others are missing
  (an upload that broke off half way): ``upload``. The publish step runs
  with ``skip-existing``, which is safe only because the files that are
  there were just compared;
- a file is there with another digest: an error, and nothing is
  uploaded.

Usage: python check_published.py {pypi,testpypi} DIR [OUTPUT_NAME]
Writes ``OUTPUT_NAME=upload`` or ``=skip`` to $GITHUB_OUTPUT when set.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, cast

INDEXES = {
    "pypi": "https://pypi.org/pypi",
    "testpypi": "https://test.pypi.org/pypi",
}
#: Returns the JSON of a release, or None if the index does not have it.
Fetch = Callable[[str], "dict[str, object] | None"]


def fetch(url: str) -> dict[str, object] | None:
    request = urllib.request.Request(url, headers={"Accept": "application/json"})  # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 -- fixed https URLs
            return json.load(response)  # type: ignore[no-any-return]
    except urllib.error.HTTPError as error:
        if error.code == 404:  # noqa: PLR2004 -- not found
            return None
        raise


def name_and_version(directory: Path) -> tuple[str, str, dict[str, str]]:
    """The project, its version and each file's SHA-256 in ``directory``."""
    files = sorted(p for p in directory.iterdir() if p.suffix in (".whl", ".gz"))
    if not files:
        raise SystemExit(f"::error::no distributions in {directory}")
    digests = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    stems = set()
    for path in files:
        stem = path.name.removesuffix(".tar.gz") if path.name.endswith(".tar.gz") else path.stem
        project, version = stem.split("-")[:2]
        stems.add((project.replace("_", "-").lower(), version))
    if len(stems) != 1:
        raise SystemExit(f"::error::{directory} holds more than one release: {sorted(stems)}")
    project, version = stems.pop()
    return project, version, digests


def decide(index: str, directory: Path, get: Fetch = fetch) -> str:
    project, version, digests = name_and_version(directory)
    release = get(f"{INDEXES[index]}/{project}/{version}/json")
    if release is None:
        print(f"{project} {version} is not on {index} yet: upload")
        return "upload"
    urls = cast("list[dict[str, Any]]", release.get("urls", []))
    remote = {entry["filename"]: entry["digests"]["sha256"] for entry in urls}
    differing = [
        name for name, digest in digests.items() if name in remote and remote[name] != digest
    ]
    if differing:
        raise SystemExit(
            f"::error::{project} {version} is on {index} already, but differs from this "
            f"build in {', '.join(differing)}. A run must publish what was built once; "
            "start a new version instead."
        )
    missing = sorted(name for name in digests if name not in remote)
    if missing:
        print(
            f"{project} {version} is on {index} in part, with the same files; "
            f"uploading what is missing: {', '.join(missing)}"
        )
        return "upload"
    print(f"{project} {version} is on {index} with the same files: skip")
    return "skip"


def main(argv: list[str]) -> int:
    if len(argv) not in (3, 4) or argv[1] not in INDEXES:  # noqa: PLR2004
        print(__doc__.strip().splitlines()[-2], file=sys.stderr)
        return 2
    result = decide(argv[1], Path(argv[2]), fetch)
    output = os.environ.get("GITHUB_OUTPUT")
    if output and len(argv) == 4:  # noqa: PLR2004
        with open(output, "a", encoding="utf-8") as file:
            file.write(f"{argv[3]}={result}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
