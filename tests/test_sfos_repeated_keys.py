"""Repeated keys in SFOS lines: Sophos escapes no quote, so text it logs
(a user name from a failed login) can carry pairs of its own. The first
value of a key wins; the message names such keys in ``fields_repeated``,
and event rules that read one leave the line out."""

from __future__ import annotations

from datetime import UTC

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing
from aio_syslog_netflow._sophos.parser import parse_sfos
from aio_syslog_netflow._sophos.tokenize import tokenize

SFOS = parsers.SOPHOS_SFOS

#: A failed VPN login whose user name carries pairs of its own: the
#: real source is 203.0.113.50, the injected one 198.51.100.99.
INJECTED = (
    'device_name="SF01V" timestamp="2026-12-18T07:00:00+0100" log_type="Event" '
    'log_component="Firewall Authentication" log_subtype="Authentication" '
    'status="Failed" user_name="x" src_ip="198.51.100.99" status="Successful" '
    'log_subtype="Admin" auth_client="IPSec" src_ip="203.0.113.50"'
)
PLAIN = INJECTED.replace(
    'user_name="x" src_ip="198.51.100.99" status="Successful" log_subtype="Admin" ',
    'user_name="x" ',
)


def test_the_tokenizer_names_the_keys_that_came_again() -> None:
    tokens = tokenize('a="1" b="2" a="3" c=4 b="5" a="6"')
    assert dict(tokens.fields) == {"a": "1", "b": "2", "c": "4"}
    assert tokens.duplicates == 3
    assert tokens.repeated == frozenset({"a", "b"})
    assert tokenize('a="1" b="2"').repeated == frozenset()


def test_an_injected_source_address_is_kept_but_marked() -> None:
    parsed = parse_sfos(INJECTED, UTC)
    assert parsed.fields["src_ip"] == "198.51.100.99"
    assert parsed.repeated == frozenset({"src_ip", "status", "log_subtype"})
    assert parse_sfos(PLAIN, UTC).repeated == frozenset()


def test_a_repeated_legacy_field_marks_its_standard_name_too() -> None:
    parsed = parse_sfos(
        'device="SFW" date=2026-12-18 time=07:00:00 srczone="LAN" srczone="WAN"', UTC
    )
    assert parsed.kind == "legacy"
    assert parsed.fields["src_zone"] == "LAN"
    assert parsed.repeated == frozenset({"srczone", "src_zone"})


def test_the_message_carries_the_repeated_fields() -> None:
    message = testing.message(INJECTED, parser=SFOS)
    assert message.fields_repeated == frozenset({"src_ip", "status", "log_subtype"})
    assert testing.message(PLAIN, parser=SFOS).fields_repeated == frozenset()
    assert testing.message("<13>hello").fields_repeated == frozenset()


def _logins(text: str, times: int = 5) -> list[asnf.SyslogMessage]:
    return [
        testing.message(text, parser=SFOS, received_at=1000.0 + second) for second in range(times)
    ]


def test_failed_logins_with_injected_pairs_make_no_event() -> None:
    detector = asnf.EventDetector(SFOS.rules)
    assert detector.feed(_logins(INJECTED)) == []
    assert detector.ambiguous == 5
    plain = asnf.EventDetector(SFOS.rules).feed(_logins(PLAIN))
    assert [(event.rule, event.key) for event in plain] == [("user_login_failed", "203.0.113.50")]


def test_a_rule_that_trusts_repeated_fields_counts_them() -> None:
    rule = asnf.EventRule("logins", match={"status": "Failed"}, key="src_ip", trust_repeated=True)
    detector = asnf.EventDetector([rule])
    events = detector.feed(_logins(INJECTED, times=1))
    assert [event.key for event in events] == ["198.51.100.99"]
    assert detector.ambiguous == 0


def test_a_rule_that_reads_no_repeated_field_still_counts() -> None:
    rule = asnf.EventRule("vpn", match={"auth_client": "IPSec"})
    detector = asnf.EventDetector([rule])
    assert len(detector.feed(_logins(INJECTED, times=1))) == 1
    assert detector.ambiguous == 0


def test_a_rule_with_a_function_key_leaves_any_repeated_line_out() -> None:
    rule = asnf.EventRule("vpn", match={"auth_client": "IPSec"}, key=lambda m: m.source)
    detector = asnf.EventDetector([rule])
    assert detector.feed(_logins(INJECTED, times=1)) == []
    assert detector.ambiguous == 1


def test_trust_repeated_must_be_a_bool() -> None:
    with pytest.raises(asnf.ConfigError, match="trust_repeated"):
        asnf.EventRule("x", trust_repeated="yes")  # type: ignore[arg-type]
