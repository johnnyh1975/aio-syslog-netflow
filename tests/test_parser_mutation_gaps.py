"""Behaviour the parser mutation run of December 2026 found untested:
each test kills mutants that survived the whole suite (see
docs/mutation-testing.md)."""

from __future__ import annotations

from datetime import UTC

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._listener import _parse
from aio_syslog_netflow._sophos.gateway import sfos_gateway
from aio_syslog_netflow._sophos.tokenize import MAX_KEY, MAX_VALUE, tokenize
from aio_syslog_netflow._syslog.message import decode_syslog

SFOS = parsers.SOPHOS_SFOS
LINE = (
    '<30>device_name="SF01V" timestamp="2026-12-18T07:00:00+0100" log_type="Event" status="Failed"'
)
LEGACY = "<13>Dec 18 07:00:00 host app: hi"
PEER = asnf.TlsPeer("sender", ("sender",), "00" * 32)


def _decode(data: bytes, **settings: object) -> asnf.SyslogMessage:
    message, _ = decode_syslog(
        data,
        source="192.0.2.1",
        transport=asnf.Transport.TLS,
        received_at=1_800_000_000.0,
        zone=UTC,
        **settings,  # type: ignore[arg-type]
    )
    return message


def test_a_line_stays_partial_after_a_long_key_or_value() -> None:
    long_key = tokenize('a="1" ' + "k" * (MAX_KEY + 1) + '="2" b="3"')
    assert (long_key.partial, dict(long_key.fields)) == (True, {"a": "1", "b": "3"})
    long_value = tokenize('a="' + "v" * (MAX_VALUE + 1) + '" b="3"')
    assert (long_value.partial, long_value.fields["b"]) == (True, "3")


def test_a_gateway_line_without_message_is_no_gateway() -> None:
    assert sfos_gateway({"log_component": "Gateway"}) is None


def test_a_parsed_line_keeps_its_pri_raw_text_and_peer() -> None:
    message = testing.message(LINE, parser=SFOS, keep_raw=True)
    assert message.parser == SFOS.name
    assert (message.facility, message.severity) == (asnf.Facility(3), asnf.Severity(6))
    assert message.raw == LINE[4:]
    assert message.fields_partial is False
    parsed, *_ = _parse(_decode(LINE.encode(), tls_peer=PEER), SFOS, UTC)
    assert (parsed.parser, parsed.tls_peer) == (SFOS.name, PEER)


def test_messages_no_parser_read_are_not_partial() -> None:
    for text in ("<13>plain", LEGACY, "<13>1 2026-12-18T07:00:00Z h a p m - hi"):
        assert testing.message(text).fields_partial is False


def test_rfc3164_keeps_its_raw_text_and_peer() -> None:
    assert testing.message(LEGACY, keep_raw=True).raw == LEGACY[4:]
    assert _decode(LEGACY.encode(), tls_peer=PEER).tls_peer == PEER


def test_a_legacy_encoding_replaces_bytes_it_does_not_define() -> None:
    # 0x81 is undefined in cp1252.
    message = _decode(b"<13>caf\xe9 \x81", legacy_encoding="cp1252")
    assert message.msg == "caf\u00e9 \ufffd"
