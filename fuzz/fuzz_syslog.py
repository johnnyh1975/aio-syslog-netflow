"""Fuzz the syslog input path: TCP framing, decoding and the device parsers.

The first byte picks the options; the rest is the stream, fed to the
framer in chunks of the chosen size and also decoded as one datagram.
Any exception, or a bound that does not hold, is a finding.
"""

from __future__ import annotations

from datetime import UTC
from zoneinfo import ZoneInfo

from _common import instrumented, run, syslog_seeds

with instrumented():
    from aio_syslog_netflow._openwrt.parser import parse_openwrt
    from aio_syslog_netflow._pf.parser import parse_filterlog
    from aio_syslog_netflow._sophos.parser import parse_sfos
    from aio_syslog_netflow._syslog.framing import TcpFramer, strip_datagram
    from aio_syslog_netflow._syslog.message import decode_syslog
    from aio_syslog_netflow._transport import Transport
    from aio_syslog_netflow._unifi.parser import parse_unifi
    from aio_syslog_netflow.errors import ParseError

MAX_MESSAGE = 512
ZONES = (UTC, ZoneInfo("Europe/Berlin"), ZoneInfo("Pacific/Chatham"))


def decode(data: bytes, transport: Transport, options: int) -> None:
    message, _ = decode_syslog(
        data,
        source="192.0.2.1",
        transport=transport,
        received_at=1_765_000_000.0,
        zone=ZONES[options % len(ZONES)],
        keep_raw=bool(options & 4),
        legacy_encoding="cp1252" if options & 8 else None,
        strip_control=bool(options & 16),
    )
    for parse in (parse_sfos, parse_filterlog, parse_unifi, parse_openwrt):
        try:
            parse(message.msg, ZONES[options % len(ZONES)])
        except ParseError:
            pass


def test_one_input(data: bytes) -> None:
    if not data:
        return
    options, stream = data[0], data[1:]
    decode(strip_datagram(stream), Transport.UDP, options)

    framer = TcpFramer(max_message=MAX_MESSAGE)
    step = 1 + (options >> 5) * 37
    for start in range(0, len(stream), step):
        for message in framer.feed(stream[start : start + step]):
            if len(message) > MAX_MESSAGE:
                raise AssertionError(f"message of {len(message)} bytes passed the limit")
            decode(message, Transport.TCP, options)
        # One unfinished message and its length prefix ("65535 ") at most.
        if framer.buffered > MAX_MESSAGE + 6:
            raise AssertionError(f"framer holds {framer.buffered} bytes")
    rest, _ = framer.finish()
    if rest is not None:
        decode(rest, Transport.TCP, options)


if __name__ == "__main__":
    run(test_one_input, syslog_seeds)
