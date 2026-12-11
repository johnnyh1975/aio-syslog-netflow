"""scripts/check_history_markers.py fails on a path that is not there."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_history_markers.py"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 -- this repository's own script
        [sys.executable, str(SCRIPT), *args], capture_output=True, text=True, check=False
    )


def test_a_missing_path_is_an_error_not_a_pass() -> None:
    result = run("does/not/exist")
    assert result.returncode == 2
    assert "does not exist" in result.stdout


def test_the_library_passes() -> None:
    assert run().returncode == 0
