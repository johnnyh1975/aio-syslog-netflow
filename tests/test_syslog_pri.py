from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow._syslog.pri import has_leading_zero, split_pri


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


@pytest.mark.parametrize(
    ("data", "facility", "severity", "offset"),
    [(b"<014>x", 1, 6, 5), (b"<00>x", 0, 0, 4), (b"<001>x", 0, 1, 5), (b"<0191>", None, None, 0)],
)
def test_leading_zero_is_read(
    data: bytes, facility: int | None, severity: int | None, offset: int
) -> None:
    pri = split_pri(data)
    if facility is None:
        assert pri is None  # four characters: not a PRI
        return
    assert pri is not None
    assert (int(pri[0]), int(pri[1]), pri[2]) == (facility, severity, offset)
    assert has_leading_zero(data)


@pytest.mark.parametrize("data", [b"<0>x", b"<10>x", b"<190>x"])
def test_no_leading_zero(data: bytes) -> None:
    assert split_pri(data) is not None
    assert not has_leading_zero(data)
