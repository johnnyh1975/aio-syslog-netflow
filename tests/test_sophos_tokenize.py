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


def test_a_quote_inside_a_value_ends_it_only_before_the_next_key() -> None:
    fields = tokenize('message="say "hi"there" next="1"').fields
    assert fields == {"message": 'say "hi"there', "next": "1"}
    fields = tokenize('message="User "admin" failed to log in" status="Failed"').fields
    assert fields == {"message": 'User "admin" failed to log in', "status": "Failed"}
    assert tokenize('message="ends with "quotes""').fields == {"message": 'ends with "quotes"'}


def test_the_opening_quote_never_closes_the_value() -> None:
    assert dict(tokenize('a=" b=1"').fields) == {"a": " b=1"}
    assert dict(tokenize('a=" b=1" c=2').fields) == {"a": " b=1", "c": "2"}
    assert dict(tokenize('a=" b=1"' + SLOW).fields) == {"a": " b=1", "zz": 'a"b'}


def test_only_line_end_characters_are_cut_from_the_end() -> None:
    assert dict(tokenize("a=1 b=X").fields) == {"a": "1", "b": "X"}
    assert dict(tokenize('a=1 b="X"').fields) == {"a": "1", "b": "X"}


def test_backslashes_are_text() -> None:
    b = "\\"
    fields = tokenize(f'path="C:{b}dir{b}" user="bob" share="{b * 2}srv{b}x"').fields
    assert fields == {"path": f"C:{b}dir{b}", "user": "bob", "share": f"{b * 2}srv{b}x"}
    assert tokenize(f'a="x{b}" y" b=1').fields == {"a": f'x{b}" y', "b": "1"}


def test_a_tab_is_part_of_a_value() -> None:
    assert dict(tokenize('a="x"\tb="y"').fields) == {"a": 'x"\tb="y'}


def test_repeated_keys_keep_the_first_value_and_are_counted() -> None:
    tokens = tokenize('a="1" b="2" a="3" a=4')
    assert dict(tokens.fields) == {"a": "1", "b": "2"}
    assert tokens.duplicates == 2


def test_a_pair_repeated_with_the_same_value_is_no_duplicate() -> None:
    """The same pair again changes nothing, whichever came first; a repeat
    with another value still counts and is named (it can be injected)."""
    tokens = tokenize('a="1" key_type=RSA b="2" key_type=RSA')
    assert dict(tokens.fields) == {"a": "1", "key_type": "RSA", "b": "2"}
    assert tokens.duplicates == 0
    assert tokens.repeated == frozenset()
    tokens = tokenize('a="1" key_type=RSA key_type="RSA" key_type=EC')
    assert dict(tokens.fields) == {"a": "1", "key_type": "RSA"}
    assert tokens.duplicates == 1
    assert tokens.repeated == {"key_type"}


def test_leading_spaces_and_trailing_line_ends_are_ignored() -> None:
    assert dict(tokenize(' a="1" \r\n\0').fields) == {"a": "1"}


@pytest.mark.parametrize(
    ("text", "error"),
    [
        ("", "^no key=value pairs$"),
        ("   \n", "^no key=value pairs$"),
        ("just text", "expected key=value at offset 0"),
        ("k" * (MAX_KEY + 1) + "=1", f"^the first key is longer than {MAX_KEY} characters$"),
        (
            "k" * (MAX_KEY + 1) + '=1 device_name="d"',
            f"^the first key is longer than {MAX_KEY} characters$",
        ),
        ('=value a="1"', "expected key=value at offset 0"),
        ('a-b="1"', "expected key=value at offset 0"),
    ],
)
def test_what_is_not_a_line_of_pairs(text: str, error: str) -> None:
    with pytest.raises(ParseError, match=error):
        tokenize(text)


def test_limits_give_the_pairs_read_marked_partial() -> None:
    assert not tokenize("k" * MAX_KEY + "=1").partial
    long_key = tokenize("a=1 " + "k" * (MAX_KEY + 1) + "=2 b=3")
    assert (dict(long_key.fields), long_key.partial) == ({"a": "1", "b": "3"}, True)
    assert not tokenize('v="' + "x" * MAX_VALUE + '"').partial
    for line in ('v="' + "x" * (MAX_VALUE + 1) + '"', "v=" + "x" * (MAX_VALUE + 1)):
        tokens = tokenize(line)
        assert (tokens.fields["v"], tokens.partial) == ("x" * MAX_VALUE, True)
    assert not tokenize(" ".join(f"k{i}=1" for i in range(MAX_FIELDS))).partial
    over = tokenize(" ".join(f"k{i}=1" for i in range(MAX_FIELDS + 1)))
    assert (len(over.fields), over.partial) == (MAX_FIELDS, True)
    assert f"k{MAX_FIELDS}" not in over.fields
    # Repeats do not count against the limit: they are left out.
    many = " ".join(f"k{i}=1" for i in range(MAX_FIELDS)) + " k0=2"
    assert tokenize(many).duplicates == 1


# --- the long way: lines the fast path leaves to the scan ---------------------
#
# A line with an escape, a bare value with a space or a repeated key is
# scanned character by character. These cases pin that scan down; the
# fast path would hide its mistakes. SLOW makes any line take it.

SLOW = ' zz="a"b"'


def _slow(text: str) -> dict[str, str]:
    fields = dict(tokenize(text + SLOW).fields)
    assert fields.pop("zz") == 'a"b'
    return fields


def test_the_scan_reads_single_and_double_spaces_and_short_keys() -> None:
    assert _slow("a=x b=1 c=y") == {"a": "x", "b": "1", "c": "y"}
    assert _slow("a=x  b=1   c=y") == {"a": "x", "b": "1", "c": "y"}
    assert _slow("a=p q  b=1") == {"a": "p q", "b": "1"}


def test_the_scan_reads_quotes() -> None:
    assert _slow('a=" x" b="y "') == {"a": " x", "b": "y "}
    assert _slow('a="x"" b=1') == {"a": 'x"', "b": "1"}
    assert _slow('a="" b=""') == {"a": "", "b": ""}
    assert _slow('a="x"  y" b=1') == {"a": 'x"  y', "b": "1"}
    assert _slow('a="x" "y" b=1') == {"a": 'x" "y', "b": "1"}
    assert _slow('a="x"   b=1') == {"a": "x", "b": "1"}


def test_the_scan_keeps_the_limits() -> None:
    assert _slow("k" * MAX_KEY + "=1") == {"k" * MAX_KEY: "1"}
    assert _slow("a=1 " + "k" * (MAX_KEY + 1) + "=1") == {"a": "1"}
    assert _slow('v="' + "x" * (MAX_VALUE + 1) + '"') == {"v": "x" * MAX_VALUE}
    _slow("v=" + "x" * MAX_VALUE)


def test_a_line_cut_short_gives_what_it_holds() -> None:
    # A cut SFOS line: the last quoted value has lost its closing quote.
    tokens = tokenize('device_name="SFW" log_type="Event" message="User admin fa')
    assert dict(tokens.fields) == {
        "device_name": "SFW",
        "log_type": "Event",
        "message": "User admin fa",
    }
    assert tokens.partial
    tokens = tokenize('a="1" text')
    assert (dict(tokens.fields), tokens.partial) == ({"a": '1" text'}, True)
    assert tokenize('a="').fields == {"a": ""}
    assert not tokenize('a="1"').partial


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
# No quote inside: one followed by " key=" would end the value there, as
# it does in a real line; the tests above cover quotes inside values.
_QUOTED = st.text(st.characters(exclude_categories=["Cs"], exclude_characters='"'), max_size=40)
_BARE = st.from_regex(r"[A-Za-z0-9.%:()/-]{0,12}", fullmatch=True)


@st.composite
def _lines(draw: st.DrawFn) -> tuple[str, dict[str, str]]:
    keys = draw(st.lists(_KEYS, min_size=1, max_size=20, unique=True))
    parts = []
    expected = {}
    for key in keys:
        if draw(st.booleans()):
            value = draw(_QUOTED)
            parts.append(f'{key}="{value}"')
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
    'a="' + '" k' * 2700,
    'a="' + ('"  ' + "k" * 60) * 120,
    'a=""' + " " * 8000 + "k",
]


@pytest.mark.parametrize("text", _HOSTILE, ids=range(len(_HOSTILE)))
def test_hostile_lines_take_linear_time(text: str) -> None:
    started = time.perf_counter()
    try:
        tokenize(text)
    except ParseError:
        pass
    assert time.perf_counter() - started < 0.05


# --- the fast path and the scan agree -------------------------------------------

_ALPHABET = st.sampled_from(list('ab=" \\\t\n\x00é') + [" ", "\xa0", "k=", '" ', '="'])


@given(st.lists(_ALPHABET, max_size=60).map("".join))
def test_the_fast_path_and_the_scan_agree(text: str) -> None:
    import re

    from aio_syslog_netflow._sophos import tokenize as module

    def outcome() -> object:
        try:
            tokens = module.tokenize(text)
        except ParseError as error:
            return str(error)
        return (list(tokens.fields.items()), tokens.duplicates)

    fast = outcome()
    original = module._PLAIN_LINE
    module._PLAIN_LINE = re.compile(r"(?!)")
    try:
        slow = outcome()
    finally:
        module._PLAIN_LINE = original
    assert fast == slow


def test_real_lines_with_bare_values_with_spaces_take_the_fast_path() -> None:
    """Legacy lines carry ``ether_type=IPv4 (0x0800)``; they went the long
    way, about five times as slow (December 2026). Every real line of the
    corpus is plain now, and reads the same both ways."""
    import json
    import re
    from pathlib import Path

    from aio_syslog_netflow._sophos import tokenize as module

    corpus = Path(__file__).parent / "corpus"
    lines = [
        json.loads(path.read_text())["msg"]
        for path in sorted([*corpus.glob("sophos/*.json"), *corpus.glob("sophos-legacy/*.json")])
    ]
    assert any("ether_type=IPv4 (0x0800)" in line for line in lines)
    for line in lines:
        assert module._PLAIN_LINE.fullmatch(line.strip()), line[:60]
        fast = module.tokenize(line)
        original = module._PLAIN_LINE
        module._PLAIN_LINE = re.compile(r"(?!)")
        try:
            slow = module.tokenize(line)
        finally:
            module._PLAIN_LINE = original
        assert (dict(fast.fields), fast.duplicates, fast.repeated) == (
            dict(slow.fields),
            slow.duplicates,
            slow.repeated,
        )


def test_a_line_longer_than_a_value_may_be_goes_the_long_way() -> None:
    from aio_syslog_netflow._sophos.tokenize import MAX_VALUE

    tokens = tokenize("a=" + "x" * MAX_VALUE + " b=1")
    assert len(tokens.fields["a"]) == MAX_VALUE
    assert tokens.partial is False
    assert tokens.fields["b"] == "1"
