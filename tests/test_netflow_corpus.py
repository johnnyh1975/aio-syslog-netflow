"""Real exporters' datagrams (tests/corpus/netflow/telegraf) decode as
Telegraf, a second and independent decoder, decodes them."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aio_syslog_netflow._netflow.decoder import Export, NetflowDecoder, Refusal

CORPUS = Path(__file__).resolve().parent / "corpus" / "netflow" / "telegraf"
CASES = sorted(p.name for p in CORPUS.iterdir() if p.is_dir())
EXPORTER = "192.0.2.250"


def _decode(case: str) -> tuple[list[Export], list[Refusal]]:
    decoder = NetflowDecoder()
    exports: list[Export] = []
    refused: list[Refusal] = []
    for path in sorted((CORPUS / case).glob("*.bin")):
        result = decoder.decode(path.read_bytes(), exporter=EXPORTER, received_at=1.7e9)
        (exports if isinstance(result, Export) else refused).append(result)  # type: ignore[arg-type]
    return exports, refused


def _expected(case: str) -> dict[str, Any]:
    result: dict[str, Any] = json.loads((CORPUS / case / "expected.json").read_text())
    return result


def test_corpus_is_there() -> None:
    assert len(CASES) >= 9
    assert (CORPUS / "LICENSE").read_text().startswith("The MIT License")


@pytest.mark.parametrize("case", CASES)
def test_case_decodes_as_telegraf_does(case: str) -> None:
    expected = _expected(case)
    exports, refused = _decode(case)
    if "refused" in expected:
        assert [str(r) for r in refused] == [expected["refused"]]
        return
    assert refused == []
    flows = [flow for export in exports for flow in export.records]
    got = [
        {
            "src": flow.src,
            "dst": flow.dst,
            "src_port": flow.src_port,
            "dst_port": flow.dst_port,
            "protocol": flow.protocol,
            "bytes": flow.bytes,
            "packets": flow.packets,
            "src_mac": flow.extra.get("sourceMacAddress"),
        }
        for flow in flows
    ]
    assert got == expected["flows"]
    assert sum(export.options for export in exports) == expected["options"]
    assert sum(export.missing_template for export in exports) == 0


def test_versions_are_all_covered() -> None:
    versions = {export.version for case in CASES for export in _decode(case)[0] if export.records}
    assert versions == {5, 9, 10}


def test_sampling_is_read() -> None:
    v5 = [f for e in _decode("issue_20268")[0] for f in e.records]
    assert [f.sampling_rate for f in v5] == [500]
    psamp = [f for e in _decode("ipfix_reduced_size_float")[0] for f in e.records]
    assert [f.sampling_rate for f in psamp] == [4]
