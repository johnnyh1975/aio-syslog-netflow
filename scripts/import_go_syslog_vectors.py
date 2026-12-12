"""Import go-syslog's RFC 5424 test vectors as a corpus of verdicts.

    python scripts/import_go_syslog_vectors.py GO_SYSLOG_CHECKOUT

go-syslog (https://github.com/influxdata/go-syslog, MIT, Copyright (c)
2018 InfluxData Inc.) keeps a table of RFC 5424 inputs, each marked
valid or not, in ``rfc5424/machine_test.go``: an independent reading of
the RFC's grammar to check ours against. This writes
``tests/corpus/go-syslog/rfc5424.json`` with each input (bytes as
Latin-1 text, so every byte survives JSON), the verdict and the comment
above it, and copies go-syslog's ``LICENSE`` beside it, as the MIT
licence asks. Inputs built with ``fmt.Sprintf`` or other code, not plain
string literals, are left out.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "tests" / "corpus" / "go-syslog" / "rfc5424.json"
CONSTANTS = {"BOM": "﻿".encode()}
_SIMPLE = {
    "n": b"\n",
    "t": b"\t",
    "r": b"\r",
    "\\": b"\\",
    '"': b'"',
    "'": b"'",
    "a": b"\a",
    "b": b"\b",
    "f": b"\f",
    "v": b"\v",
}
_TOKEN = re.compile(r'\s*(`[^`]*`|"(?:[^"\\]|\\.)*"|[A-Za-z_]\w*)\s*(\+)?', re.DOTALL)
_ENTRY = re.compile(r"\n\t((?://[^\n]*\n\t)*)\{\n\t\t\[\]byte\(")
_VERDICT = re.compile(r"\),\s*(true|false),")


def go_string(literal: str) -> bytes:
    """A Go string literal's bytes."""
    if literal.startswith("`"):
        return literal[1:-1].encode()
    out = bytearray()
    text = literal[1:-1]
    i = 0
    while i < len(text):
        char = text[i]
        if char != "\\":
            out += char.encode()
            i += 1
            continue
        escape = text[i + 1]
        if escape in _SIMPLE:
            out += _SIMPLE[escape]
            i += 2
        elif escape == "x":
            out.append(int(text[i + 2 : i + 4], 16))
            i += 4
        elif escape in "uU":
            width = 4 if escape == "u" else 8
            out += chr(int(text[i + 2 : i + 2 + width], 16)).encode()
            i += 2 + width
        else:  # octal: \NNN
            out.append(int(text[i + 1 : i + 4], 8))
            i += 4
    return bytes(out)


def vectors(source: str) -> tuple[list[dict[str, object]], int]:
    """The plain-literal vectors of the test table, and how many were left out."""
    table = source[source.index("var testCases = []testCase{") :]
    cases: list[dict[str, object]] = []
    skipped = 0
    for entry in _ENTRY.finditer(table):
        position = entry.end()
        parts: list[bytes] = []
        plain = True
        while True:
            token = _TOKEN.match(table, position)
            if token is None:
                plain = False
                break
            literal = token.group(1)
            if literal in CONSTANTS:
                parts.append(CONSTANTS[literal])
            elif literal[0] in '`"':
                parts.append(go_string(literal))
            else:
                plain = False
                break
            position = token.end()
            if not token.group(2):
                break
        verdict = _VERDICT.match(table, position)
        if not plain or verdict is None:
            skipped += 1
            continue
        comment = " ".join(re.findall(r"//\s*([^\n]*)", entry.group(1)))
        cases.append(
            {
                "input": b"".join(parts).decode("latin-1"),
                "valid": verdict.group(1) == "true",
                "comment": comment,
            }
        )
    return cases, skipped


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("checkout", type=Path, help="a clone of influxdata/go-syslog")
    args = parser.parse_args()
    source = (args.checkout / "rfc5424" / "machine_test.go").read_text(encoding="utf-8")
    cases, skipped = vectors(source)
    commit = subprocess.run(  # noqa: S603 -- git, with our own arguments
        ["git", "-C", str(args.checkout), "log", "-1", "--format=%H"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    document = {
        "source": "influxdata/go-syslog rfc5424/machine_test.go, MIT, "
        "Copyright (c) 2018 InfluxData Inc.",
        "commit": commit,
        "encoding": "each input's bytes as Latin-1 text",
        "skipped": skipped,
        "cases": cases,
    }
    TARGET.write_text(json.dumps(document, indent=1, ensure_ascii=True) + "\n")
    licence = (args.checkout / "LICENSE").read_text(encoding="utf-8")
    (TARGET.parent / "LICENSE").write_text(licence, encoding="utf-8")
    print(f"{len(cases)} vectors, {skipped} left out -> {TARGET.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
