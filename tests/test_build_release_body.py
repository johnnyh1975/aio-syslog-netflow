"""scripts/build_release_body.py: the release page around the notes."""

from __future__ import annotations

import datetime
import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "build_release_body.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("build_release_body", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


BODY = _script()
DAY = datetime.date(2026, 12, 12)
TAGS = ["v0.1.0", "v0.2.0", "v0.3.0rc1", "v0.3.0", "v0.3.1rc1", "nightly"]


@pytest.mark.parametrize(
    ("tag", "previous"),
    [
        ("v0.3.1", "v0.3.0"),  # stable: the last stable, not v0.3.1rc1
        ("v0.3.1rc2", "v0.3.1rc1"),  # pre-release: any channel
        ("v0.3.0", "v0.2.0"),
        ("v0.3.0rc1", "v0.2.0"),
        ("v0.1.0", None),
        ("nightly", None),
    ],
)
def test_previous_tag(tag: str, previous: str | None) -> None:
    assert BODY.previous_tag(tag, TAGS) == previous


def test_version_key_orders_pre_releases_before_their_release() -> None:
    order = ["v0.3.0a1", "v0.3.0b1", "v0.3.0rc1", "v0.3.0", "v0.3.1", "v0.10.0"]
    shuffled = ["v0.10.0", "v0.3.0", "v0.3.1", "v0.3.0rc1", "v0.3.0a1", "v0.3.0b1"]
    assert sorted(shuffled, key=BODY.version_key) == order
    assert BODY.version_key("v1.2") is None


def test_area_counts_in_display_order() -> None:
    paths = [
        "README.md",
        "tools/tests/test_x.py",
        "tools/src/x.py",
        "src/aio_syslog_netflow/_hub.py",
        "pyproject.toml",
        "tests/test_hub.py",
        ".github/workflows/ci.yml",
        "LICENSE",
    ]
    assert BODY.area_counts(paths) == [
        ("📦 Library", 2),
        ("🧰 Tools", 1),
        ("🧪 Tests", 2),
        ("⚙️ CI", 1),
        ("📖 Docs", 1),
        ("🚀 Other", 1),
    ]


def test_requirements_and_maturity() -> None:
    pyproject = (
        '[project]\nrequires-python = ">=3.13"\ndependencies = []\n'
        'classifiers = ["Development Status :: 3 - Alpha", "License :: OSI Approved"]\n'
    )
    assert BODY.requirements(pyproject) == "Python 3.13+ · no runtime dependencies"
    assert BODY.maturity(pyproject) == "Alpha"
    assert BODY.requirements('[project]\ndependencies = ["x>=1"]\n') == "Python · x>=1"
    assert BODY.maturity("[project]\n") is None


def _build(tag: str, notes: str, **kwargs: object) -> str:
    args: dict[str, object] = {
        "previous": "v0.3.0",
        "changed": ["src/a.py", "docs/b.md"],
        "released": DAY,
        "requires": "Python 3.13+ · no runtime dependencies",
    }
    args.update(kwargs)
    result: str = BODY.build_body(tag, notes, **args)
    return result


def test_body_wraps_the_notes() -> None:
    body = _build("v0.4.0", "# aio-syslog-netflow 0.4.0\n\n**Summary.**\n", status="Alpha")
    lines = body.splitlines()
    assert lines[0] == (
        "# aio-syslog-netflow 0.4.0"
        " ![Stable](https://img.shields.io/badge/channel-stable-brightgreen)"
    )
    assert "> **Changed since v0.3.0:** 📦 Library 1 · 📖 Docs 1" in lines
    assert "**Summary.**" in lines
    assert "| **Status** | Alpha (the API may change between releases) |" in lines
    assert (
        "[v0.3.0...v0.4.0](https://github.com/johnnyh1975/aio-syslog-netflow"
        "/compare/v0.3.0...v0.4.0) · 2 files" in body
    )
    assert "`pip install aio-syslog-netflow==0.4.0`" in body
    assert "blob/v0.4.0/CHANGELOG.md" in body
    assert "[!WARNING]" not in body
    assert body.endswith("releases)*\n")


def test_body_without_title_pre_release_breaking_first() -> None:
    body = _build(
        "v0.5.0rc1",
        "\n**Summary.**\n\n- **Breaking:** x\n- **Breaking** y\n",
        previous=None,
        changed=[],
        status="Production/Stable",
    )
    lines = body.splitlines()
    assert lines[0].startswith("# aio-syslog-netflow 0.5.0rc1 ![Pre-release]")
    assert "channel-pre-release-orange" in lines[0]
    assert "> [!WARNING]" in lines
    assert "[!NOTE]" not in body
    assert "| **Compared with** | first release |" in lines
    assert "| **Status** | Production/Stable |" in lines
    assert lines[2] == "> [!WARNING]"  # before the notes


def test_body_without_status_or_changes() -> None:
    body = _build("v0.4.1", "x\n", changed=[])
    assert "**Status**" not in body
    assert "> **Changed since v0.3.0:** no files" in body


@pytest.mark.skipif(
    not (SCRIPT.parent.parent / ".git").exists(),
    reason="needs the git history (git tag --list); an sdist has none",
)
def test_main_builds_the_real_notes(capsys: pytest.CaptureFixture[str]) -> None:
    assert BODY.main(["v0.1.0", "--date", "2026-12-10"]) == 0
    out = capsys.readouterr().out
    assert "| **Released** | 2026-12-10 |" in out
    assert "| **Requires** | Python 3.13+ · no runtime dependencies |" in out


@pytest.mark.parametrize("tag", ["0.1.0", "v9.9.9"])
def test_main_refuses(tag: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert BODY.main([tag]) == 1
    assert capsys.readouterr().err
