"""scripts/check_published.py: upload, skip, or refuse a differing build."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).parent.parent / "scripts" / "check_published.py"
_SPEC = importlib.util.spec_from_file_location("check_published", _PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
check = importlib.util.module_from_spec(_SPEC)
sys.modules["check_published"] = check
_SPEC.loader.exec_module(check)


def built(tmp_path: Path) -> Path:
    folder = tmp_path / "dist"
    folder.mkdir()
    (folder / "aio_syslog_netflow-0.2.0-py3-none-any.whl").write_bytes(b"wheel")
    (folder / "aio_syslog_netflow-0.2.0.tar.gz").write_bytes(b"sdist")
    return folder


def release(**files: bytes) -> dict[str, object]:
    return {
        "urls": [
            {"filename": name, "digests": {"sha256": hashlib.sha256(data).hexdigest()}}
            for name, data in files.items()
        ]
    }


def test_a_new_version_is_uploaded(tmp_path: Path) -> None:
    asked = []

    def get(url: str) -> None:
        asked.append(url)

    assert check.decide("pypi", built(tmp_path), get) == "upload"
    assert asked == ["https://pypi.org/pypi/aio-syslog-netflow/0.2.0/json"]


def test_the_same_files_are_skipped(tmp_path: Path) -> None:
    same = release(
        **{
            "aio_syslog_netflow-0.2.0-py3-none-any.whl": b"wheel",
            "aio_syslog_netflow-0.2.0.tar.gz": b"sdist",
        }
    )
    assert check.decide("testpypi", built(tmp_path), lambda _url: same) == "skip"


def test_a_differing_build_is_refused(tmp_path: Path) -> None:
    other = release(
        **{
            "aio_syslog_netflow-0.2.0-py3-none-any.whl": b"other wheel",
            "aio_syslog_netflow-0.2.0.tar.gz": b"sdist",
        }
    )
    with pytest.raises(SystemExit, match="differs from this build"):
        check.decide("pypi", built(tmp_path), lambda _url: other)


def test_a_broken_off_upload_is_completed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    partial = release(**{"aio_syslog_netflow-0.2.0.tar.gz": b"sdist"})
    assert check.decide("pypi", built(tmp_path), lambda _url: partial) == "upload"
    assert "missing: aio_syslog_netflow-0.2.0-py3-none-any.whl" in capsys.readouterr().out


def test_a_differing_file_beside_a_missing_one_is_refused(tmp_path: Path) -> None:
    partial = release(**{"aio_syslog_netflow-0.2.0.tar.gz": b"other sdist"})
    with pytest.raises(SystemExit, match=r"differs from this build in .*0\.2\.0\.tar"):
        check.decide("pypi", built(tmp_path), lambda _url: partial)


def test_an_empty_or_mixed_folder_is_refused(tmp_path: Path) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(SystemExit, match="no distributions"):
        check.name_and_version(empty)
    folder = built(tmp_path)
    (folder / "aio_syslog_netflow-0.3.0.tar.gz").write_bytes(b"x")
    with pytest.raises(SystemExit, match="more than one release"):
        check.name_and_version(folder)


def test_the_decision_is_written_for_the_next_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setattr(check, "fetch", lambda _url: None)
    folder = built(tmp_path)
    assert check.main(["x", "pypi", str(folder), "library"]) == 0
    assert output.read_text() == "library=upload\n"
    assert check.main(["x", "nowhere", str(folder)]) == 2
