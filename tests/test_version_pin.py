"""scripts/check_version_pin.py: the library and its tools as one pair."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "check_version_pin.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("check_version_pin", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _pair(
    core: str = "1.2.0", tools: str = "1.2.0", pin: str = "1.2.0", extra: str = "1.2.0"
) -> tuple[dict[str, Any], dict[str, Any]]:
    return (
        {
            "version": core,
            "optional-dependencies": {"tools": [f"aio-syslog-netflow-tools=={extra}"]},
        },
        {"version": tools, "dependencies": [f"aio-syslog-netflow=={pin}"]},
    )


@pytest.mark.skipif(
    not (SCRIPT.parent.parent / "tools" / "pyproject.toml").exists(),
    reason="the tools are not in an sdist of the library",
)
def test_the_repository_is_in_step() -> None:
    assert _script().main() == 0


def test_a_pair_in_step_has_no_problems() -> None:
    assert _script().problems(*_pair()) == []


def test_every_mismatch_is_named() -> None:
    problems = _script().problems(*_pair(tools="1.1.0", pin="1.1.0", extra="1.1.0"))
    assert len(problems) == 3
    assert "aio-syslog-netflow-tools is 1.1.0, the library is 1.2.0" in problems[0]


def test_the_diagnose_manifest_must_name_the_version_and_pin_the_tools() -> None:
    check = _script().manifest_problems
    good = {"version": "1.2.0", "requirements": ["aio-syslog-netflow-tools==1.2.0"]}
    assert check("1.2.0", good) == []
    stale = {"version": "1.1.0", "requirements": ["aio-syslog-netflow-tools>=1.1.0"]}
    problems = check("1.2.0", stale)
    assert len(problems) == 2
    assert "manifest is 1.1.0" in problems[0]
    assert "aio-syslog-netflow-tools==1.2.0" in problems[1]


def test_a_range_or_a_missing_pin_is_not_a_pin() -> None:
    core, tools = _pair()
    tools["dependencies"] = ["aio-syslog-netflow>=1.2.0"]
    core["optional-dependencies"] = {}
    problems = _script().problems(core, tools)
    assert len(problems) == 2
    assert all("found none" in problem for problem in problems)


def test_an_extra_or_a_marker_does_not_hide_the_pin() -> None:
    core, tools = _pair()
    tools["dependencies"] = ['aio-syslog-netflow[x]==1.2.0; python_version >= "3.13"']
    assert _script().problems(core, tools) == []


def test_doc_pins_must_name_the_version() -> None:
    texts = {
        "README.md": "Pin `aio-syslog-netflow==1.2.0` and\n`aio-syslog-netflow[tools]==1.1.9`.",
        "docs/guide.md": '["aio-syslog-netflow-tools==1.2.0"]\naio-syslog-netflow>=1.0',
    }
    assert _script().doc_problems("1.2.0", texts) == [
        "README.md:2 pins aio-syslog-netflow[tools]==1.1.9, the library is 1.2.0"
    ]
    assert _script().doc_problems("1.2.0rc1", {"x.md": "aio-syslog-netflow==1.2.0rc1."}) == []


def test_a_development_version_leaves_the_doc_pins_at_the_last_release() -> None:
    texts = {"README.md": "Pin `aio-syslog-netflow==0.7.3`."}
    assert _script().doc_problems("1.0.0rc1.dev0", texts) == []
