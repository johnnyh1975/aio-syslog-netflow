"""scripts/bench.py: the workloads run and a slowdown is caught."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "bench.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bench", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_every_workload_decodes_what_it_claims() -> None:
    bench = _script()
    workloads = bench._workloads()
    assert set(workloads) == {"netflow_v5", "syslog_rfc5424", "syslog_rfc3164", "tcp_framing"}
    export = workloads["netflow_v5"][1]()
    assert len(export.records) == 30
    message, problems = workloads["syslog_rfc5424"][1]()
    assert (message.format, problems) == ("rfc5424", [])
    message, problems = workloads["syslog_rfc3164"][1]()
    assert (message.format, problems) == ("rfc3164", [])
    assert len(workloads["tcp_framing"][1]()) == workloads["tcp_framing"][0]


def test_a_measurement_gives_nanoseconds_per_unit() -> None:
    results = _script().measure(target=0.001, repeats=1)
    assert set(results) == {"netflow_v5", "syslog_rfc5424", "syslog_rfc3164", "tcp_framing"}
    assert all(0 < value < 1e7 for value in results.values())


def test_the_comparison_judges_medians_against_the_tolerance() -> None:
    bench = _script()
    base = [{"a": 100.0, "b": 100.0}, {"a": 110.0, "b": 100.0}, {"a": 90.0, "b": 100.0}]
    head = [{"a": 119.0, "b": 99.0, "c": 5.0}, {"a": 500.0, "b": 99.0, "c": 5.0}] * 2
    lines, within = bench.compare(base, head, 0.2)
    assert within is False  # a: median 309.5 against 100
    assert "slower than 1.20x allows" in lines[1]
    assert lines[3].split() == ["c", "-", "5", "new"]
    _, within = bench.compare(base, [{"a": 120.0, "b": 100.0}], 0.2)
    assert within is True


@pytest.mark.parametrize("as_json", [True, False])
def test_run_prints_one_line_per_workload(
    capsys: pytest.CaptureFixture[str], as_json: bool
) -> None:
    flags = ["--json"] if as_json else []
    assert _script().main(["run", "--target", "0.001", "--repeats", "1", *flags]) == 0
    out = capsys.readouterr().out
    assert out.count("netflow_v5") == 1
    assert out.startswith("{") is as_json


def test_ab_compares_two_trees_in_fresh_interpreters(capsys: pytest.CaptureFixture[str]) -> None:
    src = str(ROOT / "src")
    code = _script().main(
        [
            "ab",
            "--base",
            src,
            "--rounds",
            "1",
            "--target",
            "0.001",
            "--repeats",
            "1",
            "--tolerance",
            "100",
        ]
    )
    assert code == 0
    assert "head/base" in capsys.readouterr().out
