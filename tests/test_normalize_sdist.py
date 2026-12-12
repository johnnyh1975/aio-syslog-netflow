"""scripts/normalize_sdist.py: the same sdist bytes whatever the build machine."""

from __future__ import annotations

import importlib.util
import io
import tarfile
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "normalize_sdist.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("normalize_sdist", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NORMALIZE = _script()


def _sdist(path: Path, *, file_mode: int, dir_mode: int, mtime: int, owner: str) -> None:
    with tarfile.open(path, "w:gz") as tar:
        directory = tarfile.TarInfo("pkg-1.0")
        directory.type = tarfile.DIRTYPE
        directory.mode = dir_mode
        directory.mtime = mtime
        directory.uname = owner
        tar.addfile(directory)
        for name, mode in (("pkg-1.0/b.py", file_mode), ("pkg-1.0/a.sh", file_mode | 0o100)):
            info = tarfile.TarInfo(name)
            data = name.encode()
            info.size = len(data)
            info.mode = mode
            info.mtime = mtime
            info.uname = owner
            tar.addfile(info, io.BytesIO(data))


def test_umask_owner_and_time_do_not_change_the_bytes(tmp_path: Path) -> None:
    loose = tmp_path / "loose.tar.gz"
    strict = tmp_path / "strict.tar.gz"
    _sdist(loose, file_mode=0o644, dir_mode=0o755, mtime=1, owner="alice")
    _sdist(strict, file_mode=0o600, dir_mode=0o700, mtime=2, owner="bob")
    for path in (loose, strict):
        NORMALIZE.normalize(path, 1_700_000_000)
    assert loose.read_bytes() == strict.read_bytes()
    with tarfile.open(strict, "r:gz") as tar:
        modes = {member.name: member.mode for member in tar.getmembers()}
        assert {member.uname for member in tar.getmembers()} == {""}
        assert {member.mtime for member in tar.getmembers()} == {1_700_000_000}
    assert modes == {"pkg-1.0": 0o755, "pkg-1.0/a.sh": 0o755, "pkg-1.0/b.py": 0o644}


def test_main_needs_the_epoch(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)
    assert NORMALIZE.main(["normalize_sdist.py", str(tmp_path / "x.tar.gz")]) == 2
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1700000000")
    assert NORMALIZE.main(["normalize_sdist.py"]) == 2
    path = tmp_path / "x.tar.gz"
    _sdist(path, file_mode=0o600, dir_mode=0o700, mtime=5, owner="x")
    assert NORMALIZE.main(["normalize_sdist.py", str(path)]) == 0
