"""go-syslog's RFC 5424 test vectors (tests/corpus/go-syslog, imported by
scripts/import_go_syslog_vectors.py): an independent reading of the
grammar. Our verdict, valid RFC 5424 or not, must match theirs, except
where we are deliberately more lenient, each for a stated reason."""

from __future__ import annotations

import json
import re
from datetime import UTC
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow._syslog.message import Problem, decode_syslog

VECTORS = json.loads((Path(__file__).parent / "corpus" / "go-syslog" / "rfc5424.json").read_text())[
    "cases"
]
_VERSION = re.compile(rb"\A(<\d{1,3}>)[1-9]\d{0,2} ")


def ours(data: bytes) -> tuple[bool, list[Problem]]:
    message, problems = decode_syslog(
        data, source="192.0.2.1", transport=asnf.Transport.UDP, received_at=1.8e9, zone=UTC
    )
    valid = message.format == asnf.Format.RFC5424 and Problem.RFC5424_INVALID not in problems
    return valid, problems


def lenient(data: bytes, problems: list[Problem]) -> str | None:
    """Why we take a line go-syslog refuses, or None."""
    if Problem.NOT_UTF8 in problems:
        return "a message with a BOM that is not UTF-8: delivered, flagged NOT_UTF8"
    if Problem.RFC5424_LONG_NAME in problems:
        return "SD names over 32 characters: real senders send them, flagged"
    if re.search(rb'="[^"]*\][^"]*"', data):
        return "an unescaped ] inside a quoted value cannot end the element"
    if re.search(rb'="[^"]*\\[^"\\\]][^"]*"', data):
        return "a backslash before another character is text (RFC 5424, 6.3.3)"
    return None


@pytest.mark.parametrize("case", VECTORS, ids=lambda case: repr(case["input"][:40]))
def test_our_verdict_matches_go_syslog(case: dict[str, object]) -> None:
    data = str(case["input"]).encode("latin-1")
    # RFC 5424 defines version 1 only; we take no other (a line with
    # another is delivered without a header). go-syslog's table varies
    # the version freely, so each line is checked as version 1.
    data = _VERSION.sub(rb"\g<1>1 ", data)
    valid, problems = ours(data)
    if valid and not case["valid"]:
        assert lenient(data, problems) is not None, data
    else:
        assert valid == case["valid"], data


def test_other_versions_are_not_rfc_5424() -> None:
    for line in (b"<1>2 - - - - - -", b"<1>100 - host - - - -", b"<1>999 - - - - - -"):
        assert ours(line)[0] is False


def test_the_lenient_cases_are_the_known_ones() -> None:
    reasons: dict[str, int] = {}
    for case in VECTORS:
        data = _VERSION.sub(rb"\g<1>1 ", str(case["input"]).encode("latin-1"))
        valid, problems = ours(data)
        if valid and not case["valid"]:
            reason = lenient(data, problems)
            assert reason is not None
            reasons[reason] = reasons.get(reason, 0) + 1
    assert sorted(reasons.values()) == [1, 2, 3, 23]
    assert len(VECTORS) == 164  # noqa: PLR2004 -- a re-import must update this test
