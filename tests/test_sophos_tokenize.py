"""The SFOS tokenizer: real lines, the shapes Sophos documents, and limits.

The golden files in tests/corpus/sophos/ are lines of a real SFOS 22
capture (one per log type, anonymised). Their expected fields were
written down with a plain key=value pattern that cannot handle bare
values with spaces (which those lines do not have) and checked by hand,
not produced by the tokenizer.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._sophos.tokenize import MAX_FIELDS, MAX_KEY, MAX_VALUE, tokenize
from aio_syslog_netflow.errors import ParseError

CORPUS = Path(__file__).parent / "corpus" / "sophos"
CASES = sorted(CORPUS.glob("*.json"))


def _case(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


def test_the_corpus_covers_every_log_type_of_the_capture() -> None:
    assert len(CASES) == 13


@pytest.mark.parametrize("path", CASES, ids=[p.stem for p in CASES])
def test_a_real_line_splits_into_its_fields(path: Path) -> None:
    case = _case(path)
    tokens = tokenize(case["msg"])
    assert dict(tokens.fields) == case["fields"]
    assert list(tokens.fields) == list(case["fields"])  # the line's order
    assert tokens.duplicates == case["duplicates"]


def test_double_spaces_and_bare_values_from_the_capture() -> None:
    fields = tokenize(
        'log_type="Firewall" packets_sent=12  packets_received=13 '
        'log_component="CPU" system=5.30% user=12.68% interface=PortA'
    ).fields
    assert fields["packets_sent"] == "12"
    assert fields["packets_received"] == "13"
    assert fields["system"] == "5.30%"
    assert fields["interface"] == "PortA"


def test_a_bare_value_with_spaces_runs_to_the_next_key() -> None:
    fields = tokenize('ether_type=Unknown (0x0000) in_interface="PortA" note=a b c').fields
    assert fields == {"ether_type": "Unknown (0x0000)", "in_interface": "PortA", "note": "a b c"}


def test_empty_values() -> None:
    assert dict(tokenize('a="" b= c="x"').fields) == {"a": "", "b": "", "c": "x"}


def test_a_quote_inside_a_value_ends_it_only_before_a_space() -> None:
    fields = tokenize('message="say "hi"there" next="1"').fields
    assert fields == {"message": 'say "hi"there', "next": "1"}


def test_escaped_quotes_and_backslashes() -> None:
    fields = tokenize(r'url="a\" b" path="C:\\dir\\" last="x"').fields
    assert fields == {"url": 'a" b', "path": "C:\\dir\\", "last": "x"}


def test_an_escaped_quote_at_the_end_does_not_close() -> None:
    with pytest.raises(ParseError, match="unterminated"):
        tokenize(r'a="x\"')


def test_repeated_keys_keep_the_first_value_and_are_counted() -> None:
    tokens = tokenize('a="1" b="2" a="3" a=4')
    assert dict(tokens.fields) == {"a": "1", "b": "2"}
    assert tokens.duplicates == 2


def test_leading_spaces_and_trailing_line_ends_are_ignored() -> None:
    assert dict(tokenize(' a="1" \r\n\0').fields) == {"a": "1"}


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("", "^no key=value pairs$"),
        ("   \n", "^no key=value pairs$"),
        ("just text", "expected key=value at offset 0"),
        ('a="1" text', "expected key=value at offset 6"),
        ('a="unterminated', "unterminated quote at offset 2"),
        ('=value a="1"', "expected key=value at offset 0"),
        ('a-b="1"', "expected key=value at offset 0"),
    ],
)
def test_what_is_not_a_line_of_pairs(text: str, error: str) -> None:
    with pytest.raises(ParseError, match=error):
        tokenize(text)


def test_limits() -> None:
    tokenize("k" * MAX_KEY + "=1")
    with pytest.raises(ParseError, match="key longer"):
        tokenize("k" * (MAX_KEY + 1) + "=1")
    tokenize('v="' + "x" * MAX_VALUE + '"')
    with pytest.raises(ParseError, match="value of v longer"):
        tokenize('v="' + "x" * (MAX_VALUE + 1) + '"')
    with pytest.raises(ParseError, match="value of v longer"):
        tokenize("v=" + "x" * (MAX_VALUE + 1))
    tokenize(" ".join(f"k{i}=1" for i in range(MAX_FIELDS)))
    with pytest.raises(ParseError, match=f"more than {MAX_FIELDS} fields"):
        tokenize(" ".join(f"k{i}=1" for i in range(MAX_FIELDS + 1)))
    # Repeats do not count against the limit: they are left out.
    many = " ".join(f"k{i}=1" for i in range(MAX_FIELDS)) + " k0=2"
    assert tokenize(many).duplicates == 1


# --- the long way: lines the fast path leaves to the scan ---------------------
#
# A line with an escape, a bare value with a space or a repeated key is
# scanned character by character. These cases pin that scan down; the
# fast path would hide its mistakes. SLOW makes any line take it.

SLOW = r' zz="\""'


def _slow(text: str) -> dict[str, str]:
    fields = dict(tokenize(text + SLOW).fields)
    assert fields.pop("zz") == '"'
    return fields


def test_the_scan_reads_single_and_double_spaces_and_short_keys() -> None:
    assert _slow("a=x b=1 c=y") == {"a": "x", "b": "1", "c": "y"}
    assert _slow("a=x  b=1   c=y") == {"a": "x", "b": "1", "c": "y"}
    assert _slow("a=p q  b=1") == {"a": "p q", "b": "1"}


def test_the_scan_reads_quotes() -> None:
    assert _slow('a=" x" b="y "') == {"a": " x", "b": "y "}
    assert _slow('a="x"" b=1') == {"a": 'x"', "b": "1"}
    assert _slow('a="" b=""') == {"a": "", "b": ""}


def test_backslashes_before_a_quote_count_in_pairs() -> None:
    # One or three backslashes escape the quote, two do not.
    b = "\\"
    assert _slow(f'a="x{b}" y" b=1') == {"a": 'x" y', "b": "1"}
    assert _slow(f'a="x{b * 3}" y" b=1') == {"a": f'x{b}" y', "b": "1"}
    assert _slow(f'a="x{b * 2}" b=1') == {"a": f"x{b}", "b": "1"}
    assert _slow(f'a="{b * 4}" b=1') == {"a": b * 2, "b": "1"}
    assert _slow(f'a="x{b}y" b=1') == {"a": f"x{b}y", "b": "1"}


def test_the_scan_keeps_the_limits() -> None:
    _slow("k" * MAX_KEY + "=1")
    with pytest.raises(ParseError, match="key longer"):
        _slow("k" * (MAX_KEY + 1) + "=1")
    _slow('v="' + "x" * MAX_VALUE + '"')
    with pytest.raises(ParseError, match="value of v longer"):
        _slow('v="' + "x" * (MAX_VALUE + 1) + '"')
    _slow("v=" + "x" * MAX_VALUE)


@pytest.mark.parametrize("ending", ["\n", "\r\n", " ", "\0", " \r\n\0"])
def test_line_ends_are_cut_off_whatever_their_length(ending: str) -> None:
    assert dict(tokenize("a=12" + ending).fields) == {"a": "12"}
    assert _slow("a=12") == {"a": "12"}
    assert dict(tokenize("   a=12 b=3" + ending).fields) == {"a": "12", "b": "3"}


def test_the_largest_log_occurrence() -> None:
    from aio_syslog_netflow import parsers

    assert parsers.sfos_occurrence({"log_occurrence": "123456789"}) == 123456789


# --- properties ---------------------------------------------------------------

_KEYS = st.from_regex(r"[A-Za-z0-9_]{1,12}", fullmatch=True)
_QUOTED = st.text(st.characters(exclude_categories=["Cs"]), max_size=40)
_BARE = st.from_regex(r"[A-Za-z0-9.%:()/-]{0,12}", fullmatch=True)


@st.composite
def _lines(draw: st.DrawFn) -> tuple[str, dict[str, str]]:
    keys = draw(st.lists(_KEYS, min_size=1, max_size=20, unique=True))
    parts = []
    expected = {}
    for key in keys:
        if draw(st.booleans()):
            value = draw(_QUOTED)
            escaped = value.replace("\\", "\\\\").replace('"', '\\"')
            parts.append(f'{key}="{escaped}"')
        else:
            value = draw(_BARE)
            parts.append(f"{key}={value}")
        expected[key] = value
    separators = draw(st.lists(st.sampled_from([" ", "  "]), min_size=len(parts)))
    line = "".join(part + sep for part, sep in zip(parts, separators, strict=False)).rstrip()
    return line, expected


@given(_lines())
def test_rendered_pairs_come_back_as_they_were(case: tuple[str, dict[str, str]]) -> None:
    line, expected = case
    assert dict(tokenize(line).fields) == expected


@given(st.text(max_size=300))
def test_any_text_either_splits_or_raises_a_parse_error(text: str) -> None:
    try:
        tokens = tokenize(text)
    except ParseError:
        return
    assert len(tokens.fields) <= MAX_FIELDS


# --- run time -----------------------------------------------------------------

_HOSTILE = [
    'a="' + '\\"' * 4000,
    'a="' + '" ' * 4000,
    "a=" + " x" * 4000,
    "a=" + " " + "x" * 8000,
    'a="' + "\\" * 8000 + '"',
    "a=" + " b" * 2000 + "=",
    " ".join(["k=v"] * 2000),
]


@pytest.mark.parametrize("text", _HOSTILE, ids=range(len(_HOSTILE)))
def test_hostile_lines_take_linear_time(text: str) -> None:
    started = time.perf_counter()
    try:
        tokenize(text)
    except ParseError:
        pass
    assert time.perf_counter() - started < 0.05
