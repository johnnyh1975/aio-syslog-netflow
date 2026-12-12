"""Framing as the two usual Home Assistant syslog senders write it.

Remote Logger (rhizomatics/remote_logger) sends Home Assistant's own log
as RFC 5424, over TCP and TLS with octet counting, a batch per write, and
keeps stack traces as one multi-line message. The Syslog app
(mib1185/ha-addon-syslog) sends the HAOS journal through Python's
``SysLogHandler``: RFC 3164 ends each message with NUL, on UDP and on TCP;
RFC 5424 uses octet counting on TCP. The message texts are in
tests/corpus/syslog/remote-logger-*.json and ha-syslog-app-*.json.
"""

from __future__ import annotations

from aio_syslog_netflow._syslog.framing import TcpFramer, strip_datagram


def _octet_counted(*messages: bytes) -> bytes:
    return b"".join(b"%d %b" % (len(m), m) for m in messages)


def test_remote_logger_batch_with_a_multi_line_message() -> None:
    first = (
        b"<131>1 2026-12-12T08:00:00.500000Z - homeassistant - - "
        b'[opentelemetry exception.stacktrace="Traceback (most recent call last):\n'
        b'  File \\"x.py\\", line 1\nKeyError: \'a\'"] Error\n <html> returned'
    )
    second = "<132>1 2026-12-12T08:00:01.000001Z - homeassistant - - - Grüße".encode()
    framer = TcpFramer()
    stream = _octet_counted(first, second)
    # One write per batch, read in two pieces that split the second frame's length.
    split = len(stream) - len(second) - 2
    assert framer.feed(stream[:split]) == [first]
    assert framer.feed(stream[split:]) == [second]
    assert (framer.cut, framer.resyncs, framer.skipped) == (0, 0, 0)


def test_syslog_app_rfc3164_on_tcp_ends_messages_with_nul() -> None:
    first = b"<14>Dec 12 08:00:00 homeassistant systemd: Started Journal Service."
    second = b"<12>Dec 12 08:00:01 homeassistant homeassistant: 2026-12-12 08:00:01.000 WARNING x"
    framer = TcpFramer()
    assert framer.feed(first + b"\x00" + second + b"\x00") == [first, second]
    assert (framer.cut, framer.resyncs) == (0, 0)


def test_syslog_app_rfc3164_on_udp_loses_its_trailing_nul() -> None:
    message = b"<14>Dec 12 08:00:00 homeassistant systemd: Started Journal Service."
    assert strip_datagram(message + b"\x00") == message


def test_syslog_app_rfc5424_on_tcp_is_octet_counted() -> None:
    message = (
        "<14>1 2026-12-12T09:00:00.123456+01:00 homeassistant hassio_supervisor 512 - - \ufeffGrüße"
    ).encode()
    framer = TcpFramer()
    assert framer.feed(_octet_counted(message, message)) == [message, message]
