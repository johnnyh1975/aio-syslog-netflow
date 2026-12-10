"""scripts/bench_listener.py: one slow rate per payload delivers everything."""

from __future__ import annotations

import asyncio
import importlib.util
import shutil
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "bench_listener.py"


def _script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("bench_listener", SCRIPT)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("kind", ["rfc5424", "rfc3164", "netflow", "ipfix"])
def test_a_slow_rate_arrives_whole(kind: str) -> None:
    result = asyncio.run(_script()._one_rate(kind, 200, 0.2))
    assert result["lost_share"] == 0
    assert result["ring_overflow"] == 0
    assert result["delivered"] > 0


def test_a_slow_stream_arrives_whole() -> None:
    result = asyncio.run(_script()._one_rate("tcp", 200, 0.2))
    assert result["lost_share"] == 0
    assert result["delivered"] == 40


@pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command")
def test_a_slow_tls_stream_arrives_whole(tmp_path: Path) -> None:
    script = _script()
    result = asyncio.run(script._one_rate("tls", 200, 0.2, script._certificate(tmp_path)))
    assert result["lost_share"] == 0
    assert result["delivered"] == 40


def test_the_table_is_printed(capsys: pytest.CaptureFixture[str]) -> None:
    assert _script().main(["--payload", "rfc3164", "--rates", "200", "--seconds", "0.2"]) == 0
    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == "payload rfc3164; 0.2 s per rate"
    assert lines[2].split()[0] == "200"
