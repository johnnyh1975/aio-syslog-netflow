"""scripts/bench.py: the workloads run and a slowdown is caught."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

import pytest

import aio_syslog_netflow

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
    assert set(workloads) == set(bench.WORKLOADS)
    export = workloads["netflow_v5"][1]()
    assert len(export.records) == 30
    message, problems = workloads["syslog_rfc5424"][1]()
    assert (message.format, problems) == ("rfc5424", [])
    message, problems = workloads["syslog_rfc3164"][1]()
    assert (message.format, problems) == ("rfc3164", [])
    assert len(workloads["tcp_framing"][1]()) == workloads["tcp_framing"][0]
    assert len(workloads["sfos_tokenize"][1]().fields) == 53
    for name in (
        "unifi",
        "openwrt",
        "mikrotik",
        "pf_filterlog",
        "pf_firewall",
        "linux_firewall",
        "proxmox",
    ):
        line = workloads[f"parse_{name}"][1]()
        assert (line.fields["src_ip"], line.fields["dst_port"]) == ("192.0.2.10", "443")
        assert not line.partial


def test_a_measurement_gives_nanoseconds_per_unit() -> None:
    bench = _script()
    results = bench.measure(target=0.001, repeats=1)
    assert set(results) == set(bench.WORKLOADS)
    assert all(0 < value < 1e7 for value in results.values())


def test_the_comparison_judges_medians_against_the_tolerance() -> None:
    bench = _script()
    base = [{"a": 100.0, "b": 100.0}, {"a": 110.0, "b": 100.0}, {"a": 90.0, "b": 100.0}]
    head = [{"a": 119.0, "b": 99.0, "c": 5.0}, {"a": 500.0, "b": 99.0, "c": 5.0}] * 2
    lines, within = bench.compare(base, head, 0.2)
    assert within is False  # a: median 309.5 against 100
    assert "slower than 1.20x allows" in lines[1]
    assert lines[3].split() == ["c", "-", "5", "n/a"]
    _, within = bench.compare(base, [{"a": 120.0, "b": 100.0}], 0.2)
    assert within is True


@pytest.mark.parametrize("as_json", [True, False])
def test_run_prints_one_line_per_workload(
    capsys: pytest.CaptureFixture[str], as_json: bool
) -> None:
    flags = ["--json"] if as_json else []
    # Measure the copy the tests import: the checkout's src/ in a clone,
    # the installed package when the tests run from an sdist.
    src = str(Path(aio_syslog_netflow.__file__).resolve().parent.parent)
    argv = ["run", "--src", src, "--target", "0.001", "--repeats", "1", *flags]
    assert _script().main(argv) == 0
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
    out = capsys.readouterr().out
    assert "head/base" in out
    assert out.startswith("```")


def test_a_workload_the_base_cannot_run_is_reported_and_one_the_head_cannot_fails() -> None:
    bench = _script()
    lines, within = bench.compare([{"a": None}], [{"a": 10.0}], 0.2)
    assert (lines[1].split(), within) == (["a", "-", "10", "n/a"], True)
    lines, within = bench.compare([{"a": 10.0}], [{"a": None}], 0.2)
    assert (lines[1].split(), within) == (["a", "failed"], False)


def test_a_workload_that_raises_is_none(monkeypatch: pytest.MonkeyPatch) -> None:
    bench = _script()

    def broken() -> object:
        raise TypeError("decode() got an unexpected keyword argument")

    monkeypatch.setattr(bench, "_workloads", lambda: {"a": (1, broken)})
    assert bench.measure(target=0.001, repeats=1) == {"a": None}
    monkeypatch.setattr(bench, "_workloads", lambda: (_ for _ in ()).throw(ImportError("gone")))
    assert bench.measure(target=0.001, repeats=1) == dict.fromkeys(bench.WORKLOADS)


def test_run_refuses_a_tree_it_did_not_import(tmp_path: Path) -> None:
    assert _script().main(["run", "--src", str(tmp_path), "--target", "0.001"]) == 2


def test_a_base_without_the_sfos_tokenizer_still_measures_the_rest(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A base tree from before M2 has no _sophos package.
    monkeypatch.setitem(sys.modules, "aio_syslog_netflow._sophos.tokenize", None)
    results = _script().measure(target=0.001, repeats=1)
    assert results["sfos_tokenize"] is None
    assert results["netflow_v5"] is not None
