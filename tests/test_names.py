"""Facility, Severity and protocol names."""

from __future__ import annotations

import pickle
from datetime import UTC

import aio_syslog_netflow as asnf
from aio_syslog_netflow._names import FACILITIES, PROTOCOL_NAMES, SEVERITIES
from aio_syslog_netflow._syslog.message import decode_syslog
from aio_syslog_netflow._syslog.pri import split_pri


def test_tables_cover_every_number() -> None:
    assert [int(f) for f in FACILITIES] == list(range(24))
    assert [int(s) for s in SEVERITIES] == list(range(8))
    assert int(asnf.Facility.AUTHPRIV) == 10
    assert int(asnf.Facility.LOCAL7) == 23
    assert int(asnf.Severity.WARNING) == 4


def test_split_pri_returns_members() -> None:
    assert split_pri(b"<165>x") == (asnf.Facility.LOCAL4, asnf.Severity.NOTICE, 5)
    pri = split_pri(b"<0>x")
    assert pri is not None
    assert pri[0] is asnf.Facility.KERN
    assert pri[1] is asnf.Severity.EMERGENCY


def test_message_carries_members_that_compare_as_int() -> None:
    message, _ = decode_syslog(
        b"<34>Oct 11 22:14:15 host su: x",
        source="192.0.2.1",
        transport=asnf.Transport.UDP,
        received_at=0.0,
        zone=UTC,
    )
    assert message.facility is asnf.Facility.AUTH
    assert message.severity is asnf.Severity.CRITICAL
    assert message.severity is not None
    assert int(message.severity) == 2
    assert message.severity + 0 == 2
    assert message.severity <= asnf.Severity.ERROR
    assert pickle.loads(pickle.dumps(message)) == message  # noqa: S301 - own data


def _ignore(batch: object) -> None:
    del batch


def test_max_severity_accepts_an_enum() -> None:
    sub = asnf.Subscription("x", ["192.0.2.1"], _ignore, max_severity=asnf.Severity.WARNING)
    assert sub._wants(asnf.Severity.ERROR)
    assert sub._wants(4)
    assert not sub._wants(asnf.Severity.NOTICE)


def test_protocol_name() -> None:
    assert asnf.protocol_name(6) == "TCP"
    assert asnf.protocol_name(17) == "UDP"
    assert asnf.protocol_name(58) == "IPv6-ICMP"
    assert asnf.protocol_name(61) is None  # any host internal protocol: no keyword
    assert asnf.protocol_name(253) is None
    assert asnf.protocol_name(None) is None
    assert len(PROTOCOL_NAMES) == 141
    assert asnf.protocol_name(135) == "Mobility Header"
    assert asnf.protocol_name(145) == "NSH"
    assert all(0 <= n <= 255 and name for n, name in PROTOCOL_NAMES.items())
