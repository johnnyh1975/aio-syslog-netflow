"""The public API matches its committed snapshot (scripts/api_snapshot.py).

A failure here means a signature, field, enum member, method or exported
name changed. If the change is meant, write the snapshot again with
``python scripts/api_snapshot.py --update`` and name it in CHANGELOG.md.
"""

from __future__ import annotations

import difflib
import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

import pytest

import aio_syslog_netflow
from aio_syslog_netflow import parsers, testing

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "api_snapshot.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("api_snapshot", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


SNAPSHOT = _script()


def test_public_api_matches_the_snapshot() -> None:
    expected = SNAPSHOT.SNAPSHOT.read_text(encoding="utf-8")
    actual = SNAPSHOT.render()
    diff = "".join(
        difflib.unified_diff(
            expected.splitlines(keepends=True),
            actual.splitlines(keepends=True),
            "tests/api/public_api.txt",
            "current API",
        )
    )
    assert not diff, (
        "The public API changed. If meant, run python scripts/api_snapshot.py --update "
        "and name the change in CHANGELOG.md.\n" + diff
    )


def test_every_exported_name_is_in_the_snapshot() -> None:
    text = SNAPSHOT.render()
    names = [
        *aio_syslog_netflow.__all__,
        *(f"parsers.{name}" for name in parsers.__all__),
        *(f"testing.{name}" for name in testing.__all__),
    ]
    for name in names:
        assert re.search(rf"^(?:\w+ )?{re.escape(name)}\b", text, re.MULTILINE), name


def test_the_snapshot_holds_no_memory_addresses() -> None:
    assert " at 0x" not in SNAPSHOT.render()


def test_main_reports_a_change_and_update_writes_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    snapshot = tmp_path / "api" / "public_api.txt"
    monkeypatch.setattr(SNAPSHOT, "SNAPSHOT", snapshot)
    monkeypatch.setattr(SNAPSHOT, "ROOT", tmp_path)
    assert SNAPSHOT.main(["--update"]) == 0
    assert SNAPSHOT.main([]) == 0
    snapshot.write_text(snapshot.read_text(encoding="utf-8").replace("def feed", "def eat"))
    assert SNAPSHOT.main([]) == 1
    assert "--update" in capsys.readouterr().err
