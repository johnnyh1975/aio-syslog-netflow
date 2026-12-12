"""Make an sdist byte-for-byte reproducible.

setuptools writes the files it generates (PKG-INFO, *.egg-info) with the
build time as their modification time, and gzip stores the build time in
its header, so two builds of one commit differ. The wheel already
honours SOURCE_DATE_EPOCH. This rewrites each sdist given with every
member's time set to SOURCE_DATE_EPOCH, owners cleared, modes set to
0o644 (0o755 for directories and executable files, so a umask of 077
gives the same bytes as 022), members in name order, and the gzip
header time set the same way. The contents stay as they were.

Usage: SOURCE_DATE_EPOCH=<commit time> python scripts/normalize_sdist.py dist/*.tar.gz
"""

from __future__ import annotations

import gzip
import io
import os
import sys
import tarfile
from pathlib import Path

FILE_MODE = 0o644
EXECUTABLE_MODE = 0o755


def _mode(member: tarfile.TarInfo) -> int:
    """The mode a member gets, whatever the umask of the build was."""
    if member.isdir() or member.mode & 0o100:
        return EXECUTABLE_MODE
    return FILE_MODE


def normalize(path: Path, epoch: int) -> None:
    with tarfile.open(path, "r:gz") as source:
        members = sorted(source.getmembers(), key=lambda member: member.name)
        payloads = {
            member.name: source.extractfile(member).read()  # type: ignore[union-attr]
            for member in members
            if member.isfile()
        }
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as target:
        for member in members:
            member.mtime = epoch
            member.uid = member.gid = 0
            member.uname = member.gname = ""
            member.mode = _mode(member)
            member.pax_headers = {}
            data = payloads.get(member.name)
            target.addfile(member, io.BytesIO(data) if data is not None else None)
    with (
        path.open("wb") as file,
        gzip.GzipFile(filename="", mode="wb", fileobj=file, mtime=epoch, compresslevel=9) as packed,
    ):
        packed.write(raw.getvalue())


def main(argv: list[str]) -> int:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if not epoch or not epoch.isdigit():
        print("SOURCE_DATE_EPOCH must be set to the commit time", file=sys.stderr)
        return 2
    if len(argv) < 2:  # noqa: PLR2004 -- the program and at least one file
        print(__doc__.strip().splitlines()[-1], file=sys.stderr)
        return 2
    for name in argv[1:]:
        normalize(Path(name), int(epoch))
        print(f"normalized {name}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
