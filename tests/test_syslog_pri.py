from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.pri import split_pri


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (b"<0>x", (0, 0, 3)),
        (b"<14>1 -", (1, 6, 4)),
        (b"<134>Dec", (16, 6, 5)),
        (b"<191>", (23, 7, 5)),
    ],
)
def test_valid_pri(data: bytes, expected: tuple[int, int, int]) -> None:
    assert split_pri(data) == expected


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"14>",
        b"<>",
        b"<192>",
        b"<014>",
        b"<00>",
        b"<1234>",
        b"<1a>",
        b"<14",
        b"< 14>",
        b"<-1>",
    ],
)
def test_invalid_pri(data: bytes) -> None:
    assert split_pri(data) is None


@given(st.binary(max_size=16))
def test_any_input_gives_a_valid_result_or_none(data: bytes) -> None:
    result = split_pri(data)
    if result is not None:
        facility, severity, offset = result
        assert 0 <= facility <= 23
        assert 0 <= severity <= 7
        assert data[offset - 1 : offset] == b">"
