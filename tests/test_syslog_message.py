from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from zoneinfo import ZoneInfo

import pytest
from hypothesis import given
from hypothesis import strategies as st

from aio_syslog_netflow import Format, SyslogMessage, Transport
from aio_syslog_netflow._syslog.message import RAW_LIMIT, Problem, decode_syslog

RECEIVED = datetime(2026, 12, 10, 7, 30, tzinfo=UTC).timestamp()
BERLIN = ZoneInfo("Europe/Berlin")


def decode(
    data: bytes, *, keep_raw: bool = False, legacy_encoding: str | None = None
) -> tuple[SyslogMessage, list[Problem]]:
    return decode_syslog(
        data,
        source="192.0.2.1",
        transport=Transport.UDP,
        received_at=RECEIVED,
        zone=BERLIN,
        keep_raw=keep_raw,
        legacy_encoding=legacy_encoding,
    )


def test_rfc5424() -> None:
    message, problems = decode(b'<165>1 2026-12-10T07:29:00Z fw.example app - ID1 [a@1 k="v"] hi')
    assert problems == []
    assert message.format is Format.RFC5424
    assert (message.facility, message.severity) == (20, 5)
    assert message.hostname == "fw.example"
    assert message.msgid == "ID1"
    assert message.structured_data == {"a@1": {"k": ("v",)}}
    assert message.msg == "hi"
    assert (message.source, message.transport, message.received_at) == (
        "192.0.2.1",
        "udp",
        RECEIVED,
    )
    assert message.raw is None
    assert message.fields == {}
    assert message.parser is None


def test_rfc3164() -> None:
    message, problems = decode(b"<38>Dec 10 08:29:00 fw.example sshd[7]: Accepted")
    assert problems == []
    assert message.format is Format.RFC3164
    assert (message.facility, message.severity) == (4, 6)
    assert message.timestamp == datetime(2026, 12, 10, 8, 29, tzinfo=BERLIN)
    assert (message.hostname, message.app_name, message.procid) == ("fw.example", "sshd", "7")
    assert message.msgid is None
    assert message.structured_data == {}
    assert message.msg == "Accepted"


def test_headerless_key_value_line_stays_whole() -> None:
    line = b'<30>device="SFW" date=2026-12-10 time=08:29:00 log_type="Firewall" src_ip=192.0.2.9'
    message, problems = decode(line)
    assert problems == []
    assert message.format is Format.NONE
    assert message.timestamp is None
    assert message.msg == line.decode()[4:]


def test_invalid_rfc5424_is_kept_as_text_and_reported() -> None:
    message, problems = decode(b"<14>1 not-a-timestamp host app - - - text")
    assert problems == [Problem.RFC5424_INVALID]
    assert message.format is Format.NONE
    assert message.msg == "1 not-a-timestamp host app - - - text"
    assert message.severity == 6


def test_missing_pri_is_reported_and_message_kept() -> None:
    message, problems = decode(b"Dec 10 08:29:00 host x: y")
    assert problems == [Problem.NO_PRI]
    assert (message.facility, message.severity) == (None, None)
    assert message.format is Format.RFC3164


def test_without_pri_a_leading_version_is_not_rfc5424() -> None:
    message, problems = decode(b"1 - - - - - - hi")
    assert problems == [Problem.NO_PRI]
    assert message.format is Format.NONE


def test_rfc5424_without_pri_is_read_when_it_has_a_timestamp() -> None:
    message, problems = decode(b"1 2026-12-10T07:29:00Z fw.example app - ID1 - hi")
    assert problems == [Problem.NO_PRI]
    assert message.format is Format.RFC5424
    assert (message.facility, message.severity) == (None, None)
    assert message.hostname == "fw.example"
    assert message.msg == "hi"


def test_invalid_rfc5424_without_pri_is_plain_text_and_not_invalid() -> None:
    message, problems = decode(b"1 apple and 2 pears")
    assert problems == [Problem.NO_PRI]
    assert message.format is Format.NONE
    assert message.msg == "1 apple and 2 pears"


def test_pri_with_leading_zero_is_read_and_reported() -> None:
    message, problems = decode(b"<013>1 2026-12-10T07:29:00Z h a - - - hi")
    assert problems == [Problem.PRI_LEADING_ZERO]
    assert (message.facility, message.severity) == (1, 5)
    assert message.format is Format.RFC5424


def test_invalid_utf8_is_replaced_and_bom_removed() -> None:
    message, _ = decode(b"<14>\xef\xbb\xbfcaf\xe9")
    assert message.msg == "caf�"


def test_raw_is_kept_on_request_and_truncated() -> None:
    message, _ = decode(b"<14>" + b"x" * (RAW_LIMIT + 10), keep_raw=True)
    assert message.raw == "x" * RAW_LIMIT


def test_message_is_frozen() -> None:
    message, _ = decode(b"<14>hi")
    with pytest.raises(dataclasses.FrozenInstanceError):
        message.msg = "changed"  # type: ignore[misc]


@given(st.binary(max_size=600))
def test_any_bytes_decode_without_raising(data: bytes) -> None:
    message, problems = decode(data)
    assert isinstance(message.msg, str)
    assert len(problems) <= 2


def test_raw_is_off_by_default_and_kept_for_rfc5424_when_asked() -> None:
    data = b"<14>1 - host app - - - hello"
    plain, _ = decode_syslog(
        data, source="192.0.2.1", transport=Transport.TCP, received_at=0.0, zone=UTC
    )
    kept, _ = decode_syslog(
        data, source="192.0.2.1", transport=Transport.TCP, received_at=0.0, zone=UTC, keep_raw=True
    )
    assert plain.raw is None
    assert kept.raw == "1 - host app - - - hello"


def test_metadata_is_kept_on_every_path() -> None:
    for data in (b"<14>1 - host app - - - x", b"<14>Dec 10 07:58:01 host app: x", b"no pri"):
        message, _ = decode_syslog(
            data, source="198.51.100.7", transport=Transport.TCP, received_at=12.5, zone=UTC
        )
        assert (message.source, message.transport, message.received_at) == (
            "198.51.100.7",
            "tcp",
            12.5,
        )


def test_bsd_year_does_not_depend_on_the_host_time_zone(monkeypatch: pytest.MonkeyPatch) -> None:
    """The arrival time is read in UTC, whatever zone the machine runs in."""
    import time

    received = datetime(2026, 12, 31, 23, 30, tzinfo=UTC).timestamp()
    results = []
    for host_zone in ("UTC", "Pacific/Kiritimati", "Etc/GMT+12"):
        monkeypatch.setenv("TZ", host_zone)
        time.tzset()
        message, _ = decode_syslog(
            b"<14>Jan  1 00:10:00 host app: x",
            source="192.0.2.1",
            transport=Transport.UDP,
            received_at=received,
            zone=ZoneInfo("UTC"),
        )
        results.append(message.timestamp)
    monkeypatch.delenv("TZ")
    time.tzset()
    assert results == [datetime(2027, 1, 1, 0, 10, tzinfo=ZoneInfo("UTC"))] * 3


def test_messages_compare_but_do_not_hash() -> None:
    first, _ = decode_syslog(
        b"<14>x", source="192.0.2.1", transport=Transport.UDP, received_at=0.0, zone=UTC
    )
    second, _ = decode_syslog(
        b"<14>x", source="192.0.2.1", transport=Transport.UDP, received_at=0.0, zone=UTC
    )
    assert first == second
    with pytest.raises(TypeError, match="unhashable"):
        hash(first)


# --- character sets ----------------------------------------------------------


def test_utf8_is_read_as_utf8_whatever_the_legacy_encoding() -> None:
    message, problems = decode(
        "<13>Dec 10 07:29:00 host app: Grüße".encode(), legacy_encoding="cp1252"
    )
    assert (message.msg, problems) == ("Grüße", [])


def test_text_that_is_not_utf8_is_read_in_the_legacy_encoding() -> None:
    data = "<13>Dec 10 07:29:00 host app: Grüße €5".encode("cp1252")
    message, problems = decode(data, legacy_encoding="cp1252")
    assert (message.msg, message.hostname, problems) == ("Grüße €5", "host", [Problem.NOT_UTF8])


def test_without_a_legacy_encoding_bad_bytes_are_replaced() -> None:
    message, problems = decode("<13>Dec 10 07:29:00 host app: Grüße".encode("cp1252"))
    assert (message.msg, problems) == ("Gr\ufffd\ufffde", [Problem.NOT_UTF8])


def test_rfc5424_text_that_is_not_utf8_is_read_in_the_legacy_encoding() -> None:
    data = b"<165>1 2026-12-10T07:29:00Z fw app - - - " + "Grüße".encode("latin-1")
    message, problems = decode(data, legacy_encoding="latin-1")
    assert (message.format, message.msg, problems) == (Format.RFC5424, "Grüße", [Problem.NOT_UTF8])


def test_a_message_marked_utf8_stays_utf8() -> None:
    # RFC 5424 reserves the byte order mark for UTF-8, so bad bytes after
    # it are damage, not another character set.
    data = b"<165>1 2026-12-10T07:29:00Z fw app - - - \xef\xbb\xbfok \xfc"
    message, problems = decode(data, legacy_encoding="latin-1")
    assert (message.msg, problems) == ("ok \ufffd", [Problem.NOT_UTF8])


@pytest.mark.parametrize("legacy_encoding", [None, "cp1252"])
def test_utf8_cut_inside_its_last_character_stays_utf8(legacy_encoding: str | None) -> None:
    data = "<13>Dec 10 07:29:00 host app: Grüße €".encode()[:-1]
    message, problems = decode(data, legacy_encoding=legacy_encoding)
    assert (message.msg, problems) == ("Grüße �", [Problem.NOT_UTF8])


def test_a_bad_byte_before_a_cut_character_still_means_the_legacy_encoding() -> None:
    data = "<13>Dec 10 07:29:00 host app: Grüße ".encode("cp1252") + "€".encode()[:2]
    message, problems = decode(data, legacy_encoding="cp1252")
    assert message.msg.startswith("Grüße ")
    assert problems == [Problem.NOT_UTF8]
