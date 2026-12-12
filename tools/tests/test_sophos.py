"""_sophos: the shape of Sophos Firewall lines, measured for the SFOS parser."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from aio_syslog_netflow_tools._sophos import (
    SfosStats,
    control_characters,
    sfos_format,
    shape,
)

STANDARD = (
    'device_name="fw-example" timestamp="2026-12-10T07:58:01+0100" device_model="XGS126" '
    'log_id="010101600001" log_type="Firewall" log_component="Firewall Rule" '
    'log_subtype="Allowed" log_version=1 user_name="" src_ip="192.0.2.10" dst_port=443 '
    'log_occurrence="3"'
)
LEGACY = (
    'device="SFW" date=2026-12-10 time=07:58:01 timezone="CET" device_name="XGS126" '
    'log_type="Firewall" log_component="Firewall Rule" ether_type=Unknown (0x0000) '
    "src_ip=192.0.2.10"
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (STANDARD, "standard"),
        (LEGACY, "legacy"),
        # SFOS 22.0.3 does not send device="SFW" (real capture, 2026-12-12).
        ('device="fw-example" date=2026-12-12 time=21:11:20 timezone="CET" log_id="1"', "legacy"),
        ('device="fw-example" log_type="Firewall"', None),
        ('device_name="fw-example" status="up"', None),
        ("sshd[42]: Accepted password", None),
    ],
)
def test_both_formats_are_recognised(text: str, expected: str | None) -> None:
    assert sfos_format(text) == expected


def test_the_standard_line_reads_cleanly() -> None:
    found = shape(STANDARD)
    assert found.fields == 12
    assert (found.duplicate_keys, found.bare_with_spaces, found.escaped_quotes) == ([], [], False)
    assert found.log_kind == ("Firewall", "Firewall Rule")
    assert found.occurrence == 3
    assert found.timestamp == datetime(2026, 12, 10, 6, 58, 1, tzinfo=UTC)
    assert found.records == 1


def test_an_unquoted_value_with_a_space_is_found() -> None:
    assert shape(LEGACY).bare_with_spaces == ["ether_type"]
    assert shape("a=1 b=two words").bare_with_spaces == ["b"]


def test_one_real_legacy_line_is_one_record() -> None:
    line = 'device="fw-example" date=2026-12-12 time=21:11:20 timezone="CET" log_type="Firewall"'
    assert shape(line).records == 1
    assert shape(line + " " + line).records == 2


def test_repeated_keys_and_escapes_are_found() -> None:
    found = shape('log_id=1 log_id="1" message="say \\"hi\\"" x=1')
    assert found.duplicate_keys == ["log_id"]
    assert found.escaped_quotes
    assert found.bare_with_spaces == []


def test_two_records_in_one_message_are_counted() -> None:
    assert shape(f"{STANDARD} {STANDARD}").records == 2
    assert shape(f"{LEGACY}|{LEGACY}").records == 2


def test_a_bad_timestamp_is_none_not_an_error() -> None:
    assert shape('device_name="x" timestamp="2026-13-40T99:00:00+0100"').timestamp is None


def test_control_characters_are_named() -> None:
    assert control_characters("a\x00b\tc\rd\x1e") == ["\\x00", "\\r", "\\x1e"]


def test_stats_gather_what_the_report_shows() -> None:
    stats = SfosStats()
    received = datetime(2026, 12, 10, 6, 58, 3, tzinfo=UTC).timestamp()
    for text in (STANDARD, LEGACY, f"{STANDARD} {STANDARD}", "not sophos"):
        stats.take(text, received)
    assert stats.lines == 3
    assert dict(stats.formats) == {"standard": 2, "legacy": 1}
    assert stats.kinds["Firewall / Firewall Rule"] == 3
    assert (stats.aggregated, stats.max_occurrence, stats.several_records) == (2, 3, 1)
    assert dict(stats.bare_with_spaces) == {"ether_type": 1}
    assert stats.skews == [2.0, 2.0]
    assert stats.max_fields == 24
