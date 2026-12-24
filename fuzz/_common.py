"""What the fuzz targets share: seeds from the test corpus, and the run."""

from __future__ import annotations

import contextlib
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "tests" / "corpus"


def syslog_seeds() -> list[bytes]:
    """Every syslog line in the test corpus, as bytes."""
    seeds: list[bytes] = []
    for path in sorted((CORPUS / "syslog").glob("*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        seeds.append(
            bytes.fromhex(case["input_hex"]) if "input_hex" in case else case["input"].encode()
        )
    for folder in ("sophos", "sophos-legacy"):
        for path in sorted((CORPUS / folder).glob("*.json")):
            case = json.loads(path.read_text())
            seeds.append(case["msg"].encode())
    for folder in ("unifi", "openwrt", "mikrotik", "linux"):
        for path in sorted((CORPUS / folder).glob("*.json")):
            lines = json.loads(path.read_text(encoding="utf-8"))["lines"]
            seeds += [line.encode() for line in lines]
    go = json.loads((CORPUS / "go-syslog" / "rfc5424.json").read_text())
    seeds += [case["input"].encode("latin-1") for case in go["cases"]]
    return seeds


def netflow_seeds() -> list[bytes]:
    """Every NetFlow and IPFIX capture in the test corpus."""
    return [path.read_bytes() for path in sorted((CORPUS / "netflow").rglob("*.bin"))]


def write_seeds(folder: Path, seeds: list[bytes]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for number, seed in enumerate(seeds):
        (folder / f"seed-{number:04d}").write_bytes(seed)


@contextlib.contextmanager
def instrumented() -> Iterator[None]:
    """Imports inside are instrumented for coverage when Atheris is there."""
    try:
        import atheris  # noqa: PLC0415
    except ImportError:
        yield
        return
    with atheris.instrument_imports(include=["aio_syslog_netflow"]):
        yield


def run(test_one_input: Callable[[bytes], None], seeds: Callable[[], list[bytes]]) -> None:
    """Run under Atheris; ``--seeds DIR`` writes the seed corpus and stops."""
    if len(sys.argv) == 3 and sys.argv[1] == "--seeds":  # noqa: PLR2004
        write_seeds(Path(sys.argv[2]), seeds())
        return
    import atheris  # noqa: PLC0415 -- only needed to fuzz, not to write seeds

    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
