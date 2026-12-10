"""scripts/vendor_netflume.py: the parts that run without the network.

CI runs ``--check`` against the real release; these pin down the pieces
it is built from.
"""

from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "vendor_netflume.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("vendor_netflume", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_pins_written_are_the_pins_read(tmp_path: Path) -> None:
    script = _script()
    pins = tmp_path / "vendor.txt"
    script.write_pins(pins, "1.2.3", "ab" * 20, "cd" * 32)
    assert script.read_pins(pins) == {
        "name": "netflume",
        "version": "1.2.3",
        "source": "https://github.com/mjaksn/netflume",
        "commit": "ab" * 20,
        "sdist_sha256": "cd" * 32,
        "license": "MIT",
    }


def test_the_committed_pins_name_the_embedded_version() -> None:
    script = _script()
    pins = script.read_pins()
    init = (script.PACKAGE / "__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{pins["version"]}"' in init
    assert len(pins["commit"]) == 40
    assert len(pins["sdist_sha256"]) == 64


def test_test_imports_and_logger_names_are_rewritten() -> None:
    script = _script()
    text = (
        "import netflume\n"
        "from netflume import Decoder\n"
        "from netflume.parse import TemplateStore\n"
        "    from netflume.flow import Flow\n"
        'self.assertLogs("netflume.sampling", "WARNING")\n'
        "# netflume's own renderer\n"
    )
    for pattern, replacement in script._IMPORTS:
        text = pattern.sub(replacement, text)
    assert text == (
        "import aio_syslog_netflow._vendor.netflume as netflume\n"
        "from aio_syslog_netflow._vendor.netflume import Decoder\n"
        "from aio_syslog_netflow._vendor.netflume.parse import TemplateStore\n"
        "    from aio_syslog_netflow._vendor.netflume.flow import Flow\n"
        'self.assertLogs("aio_syslog_netflow._vendor.netflume.sampling", "WARNING")\n'
        "# netflume's own renderer\n"
    )


def test_a_package_that_differs_from_the_release_is_refused(tmp_path: Path) -> None:
    script = _script()
    for side in ("tag", "sdist"):
        (tmp_path / side / "netflume").mkdir(parents=True)
        (tmp_path / side / "netflume" / "parse.py").write_text("x = 1\n")
    script._same_package(tmp_path / "tag", tmp_path / "sdist")
    (tmp_path / "sdist" / "netflume" / "parse.py").write_text("x = 2\n")
    with pytest.raises(SystemExit, match="differs from the released sdist"):
        script._same_package(tmp_path / "tag", tmp_path / "sdist")


def test_the_patches_apply_to_the_release(tmp_path: Path) -> None:
    # Undo the patches on a copy of the embedded package: what is left must
    # be what upstream has (no collector import missing, for one).
    script = _script()
    copy = tmp_path / "copy"
    target = copy / script.PACKAGE.relative_to(script.ROOT)
    target.parent.mkdir(parents=True)
    shutil.copytree(script.PACKAGE, target)
    for patch in sorted(script.PATCHES.glob("*.patch"), reverse=True):
        command = ["patch", "--quiet", "--reverse", "-p1", "-d", str(copy), "-i", str(patch)]
        subprocess.run(command, check=True)  # noqa: S603, S607 -- our own patch files
    assert "from .collector import" in (target / "__init__.py").read_text(encoding="utf-8")


def test_watch_reports_a_newer_release_and_advisories(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    script = _script()
    answers = {
        "https://pypi.org/pypi/netflume/json": {"info": {"version": "9.9.9"}},
        "https://api.github.com/advisories?ecosystem=pip&affects=netflume": [
            {"ghsa_id": "GHSA-xxxx-yyyy-zzzz", "summary": "a flaw", "html_url": "https://x"}
        ],
    }
    monkeypatch.setattr(script, "_fetch", lambda url: json.dumps(answers[url]).encode())
    assert script.main(["--watch"]) == script.FOUND
    out = capsys.readouterr().out
    assert "netflume 9.9.9 is released" in out
    assert "GHSA-xxxx-yyyy-zzzz: a flaw" in out
    current = script.read_pins()["version"]
    answers["https://pypi.org/pypi/netflume/json"] = {"info": {"version": current}}
    answers["https://api.github.com/advisories?ecosystem=pip&affects=netflume"] = []
    assert script.main(["--watch"]) == 0


def _advisory(*ranges: str, package: str = "netflume") -> dict[str, object]:
    return {
        "vulnerabilities": [
            {"package": {"name": package}, "vulnerable_version_range": text} for text in ranges
        ]
    }


@pytest.mark.parametrize(
    ("advisory", "expected"),
    [
        (_advisory(">= 0.5.0, < 0.6.1"), True),
        (_advisory("< 0.6.0"), False),
        (_advisory("> 0.6.0"), False),
        (_advisory("<= 0.6.0"), True),
        (_advisory("= 0.6.0"), True),
        (_advisory("< 0.5.0", ">= 0.6.0"), True),
        (_advisory("~ 0.6"), True),  # not understood: reported
        (_advisory(""), True),  # no range: reported
        (_advisory("< 0.1.0", package="other"), True),  # nothing for netflume
        ({}, True),
    ],
)
def test_advisories_are_filtered_by_the_embedded_version(
    advisory: dict[str, object], expected: bool
) -> None:
    assert _script().affects(advisory, "0.6.0") is expected


def test_watch_skips_an_advisory_fixed_before_the_embedded_release(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    script = _script()
    current = script.read_pins()["version"]
    answers = {
        "https://pypi.org/pypi/netflume/json": {"info": {"version": current}},
        "https://api.github.com/advisories?ecosystem=pip&affects=netflume": [
            {"ghsa_id": "GHSA-old", "summary": "old", "html_url": "https://x"}
            | _advisory("< 0.0.1")
        ],
    }
    monkeypatch.setattr(script, "_fetch", lambda url: json.dumps(answers[url]).encode())
    assert script.main(["--watch"]) == 0


def test_an_update_needs_its_pins(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit):
        _script().main(["0.7.0"])
    assert "--commit and --sdist-sha256" in capsys.readouterr().err
