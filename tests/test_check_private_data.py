"""scripts/check_private_data.py: what it flags and what it lets through.

Every flagged value is written in pieces, so that this file passes the
check it tests.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_private_data.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_private_data", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    # dataclasses look the module up while the class is made.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


CHECK = _script()


def v4(*parts: str) -> str:
    return ".".join(parts)


def v6(*parts: str) -> str:
    return ":".join(parts)


@pytest.mark.parametrize(
    ("text", "category"),
    [
        (f"src={v4('192', '168', '1', '20')}", "private IPv4 address"),
        (f"src={v4('100', '64', '3', '9')}", "carrier-grade NAT address"),
        (f"dst={v4('84', '153', '22', '7')}", "public IPv4 address"),
        (f"dst={v4('84', '153', '22', '0')}/24", "public IPv4 address"),
        (f"addr {v6('2a01', '4f8', '1', '2', '', '5')}", "public IPv6 address"),
        (f"addr {v6('fd12', '3456', '', '1')}", "unique local IPv6 address"),
        (f"addr:{v6('2a01', '4f8', '1', '2', '', '5')}", "public IPv6 address"),
        (f"mac={v6('a4', '83', 'e7', '12', '34', '56')}", "MAC address"),
        (f"mac={v4('a483', 'e712', '3456')}", "MAC address"),
        (f"from {v4('192', '168', '1', '10')}.", "private IPv4 address"),
        (f"to {v4('84', '153', '22', '7')}. Next", "public IPv4 address"),
        (f"dhcp: {v6('a4', '83', 'e7', '12', '34', '56')}: assigned", "MAC address"),
        (f"dev {v6('a4', '83', 'e7', '12', '34', '56')}.", "MAC address"),
        (
            f"link {v6('fe80', '', 'a683', 'e7ff', 'fe12', '3456')}",
            "link-local IPv6 address with a MAC",
        ),
        ("mail " + "anna" + "@" + "mailbox.org.", "e-mail address"),
        ("mail " + "someone" + "@" + "anthropic.com", "e-mail address"),
        ("mail " + "frank" + "@" + "miller.example.py", "e-mail address"),
    ],
)
def test_flags(text: str, category: str) -> None:
    assert CHECK.categories(text) == [category]


@pytest.mark.parametrize(
    "text",
    [
        "src=192.0.2.1 dst=198.51.100.7 nat=203.0.113.9",
        "addr 2001:db8::1 link fe80::1%eth0 loop ::1 any ::",
        "time=10:00:00 ratio=3:2 version=1.2.3 build=2026.12.10",
        "mask=255.255.255.0 any=0.0.0.0 bcast=255.255.255.255",
        "allowlist 128.0.0.0/1 and 2000::/15",
        "placeholder 02:00:00:00:00:07 and 0200.0000.0007",
        "multicast ff02::1 and 224.0.0.251",
        "Co-Authored-By: Claude <noreply@anthropic.com>",
        "icon@2x.png and pin git@v0.1.11a6",
        "oid 1.3.6.1.4.1 and from 192.0.2.7.",
    ],
)
def test_lets_through(text: str) -> None:
    assert CHECK.categories(text) == []


def test_an_added_line_starting_with_two_plus_signs_is_not_a_file_header() -> None:
    leak = v4("10", "1", "2", "3")
    diff = (
        "diff --git a/x.txt b/x.txt\n"
        "--- a/x.txt\n"
        "+++ b/x.txt\n"
        "@@ -0,0 +1,2 @@\n"
        "+++ not a header\n"
        f"+host {leak}\n"
    )
    lines = list(CHECK.added_lines(diff))
    assert lines == [("x.txt", 1, "++ not a header"), ("x.txt", 2, f"host {leak}")]
    assert [f.category for f in CHECK.find(lines)] == ["private IPv4 address"]


def test_a_missing_base_is_an_error_not_a_pass(capsys: pytest.CaptureFixture[str]) -> None:
    assert CHECK.main(["--base", "no-such-revision-anywhere"]) == 2
    assert "::error::" in capsys.readouterr().out


def test_a_file_that_is_not_utf8_is_still_read(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leak = v4("172", "16", "0", "9").encode()
    (tmp_path / "latin1.log").write_bytes(b"caf\xe9 " + leak + b"\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(CHECK, "_git", lambda *args: "latin1.log\0")
    assert [f.category for f in CHECK.find(CHECK._all_lines())] == ["private IPv4 address"]


def _repo(tmp_path: Path) -> Path:
    import subprocess  # noqa: PLC0415

    def git(*args: str) -> None:
        subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)  # noqa: S603, S607

    git("init", "-q")
    git("config", "user.email", "t@example.com")
    git("config", "user.name", "t")
    (tmp_path / "plain.txt").write_text("nothing here\n")
    git("add", ".")
    git("commit", "-qm", "base")
    name = "m\u00fcnchen.json"
    (tmp_path / name).write_text(f'{{"src": "{v4("192", "168", "1", "20")}"}}\n')
    git("add", ".")
    git("commit", "-qm", "leak")
    return tmp_path


def test_files_with_names_outside_ascii_are_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(_repo(tmp_path))
    assert CHECK.main(["--all"]) == 1
    assert "m\u00fcnchen.json" in capsys.readouterr().out
    assert CHECK.main(["--base", "HEAD~1"]) == 1
    assert "m\u00fcnchen.json" in capsys.readouterr().out


def test_a_tracked_file_that_cannot_be_read_is_a_finding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "folder.txt").mkdir()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(CHECK, "_git", lambda *args: "folder.txt\0gone.txt\0")
    assert [f.category for f in CHECK.find(CHECK._all_lines())] == ["file that cannot be read"]
