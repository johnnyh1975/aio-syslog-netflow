"""Repeated keys in SFOS lines: Sophos escapes no quote, so text it logs
(a user name from a failed login) can carry pairs of its own. The first
value of a key wins; the message names such keys in ``fields_repeated``,
and event rules that read one count the line apart, in events marked
``ambiguous``."""

from __future__ import annotations

import dataclasses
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


def test_failed_logins_with_injected_pairs_make_an_ambiguous_event() -> None:
    # The injected pairs cannot hide the failed logins: they count with
    # the first values, apart from clean lines, in an event marked so.
    detector = asnf.EventDetector(SFOS.rules)
    events = detector.feed(_logins(INJECTED))
    assert [(e.rule, e.key, e.count, e.ambiguous) for e in events] == [
        ("user_login_failed", "198.51.100.99", 5, True)
    ]
    assert detector.ambiguous == 5
    plain = asnf.EventDetector(SFOS.rules).feed(_logins(PLAIN))
    assert [(e.rule, e.key, e.ambiguous) for e in plain] == [
        ("user_login_failed", "203.0.113.50", False)
    ]


def test_ambiguous_lines_count_apart_from_clean_ones() -> None:
    # Four clean and four injected failures from the same address: neither
    # reaches the five that make an event, and neither hides the other.
    rule = asnf.EventRule(
        "logins", match={"status": "Failed"}, key="auth_client", count=5, within=60
    )
    detector = asnf.EventDetector([rule])
    lines = _logins(PLAIN, times=4) + _logins(INJECTED, times=4)
    assert detector.feed(lines) == []
    events = detector.feed(_logins(INJECTED, times=1)) + detector.feed(_logins(PLAIN, times=1))
    assert [(e.count, e.ambiguous) for e in events] == [(5, True), (5, False)]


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


def test_a_rule_with_a_function_key_marks_any_repeated_line() -> None:
    rule = asnf.EventRule("vpn", match={"auth_client": "IPSec"}, key=lambda m: m.source)
    detector = asnf.EventDetector([rule])
    assert [e.ambiguous for e in detector.feed(_logins(INJECTED, times=1))] == [True]
    assert detector.ambiguous == 1


def test_trust_repeated_must_be_a_bool() -> None:
    with pytest.raises(asnf.ConfigError, match="trust_repeated"):
        asnf.EventRule("x", trust_repeated="yes")  # type: ignore[arg-type]


#: The real source follows the user name; the injected text ends in an
#: open quote, so the value of zz swallows the real src_ip pair.
SWALLOWED = (
    'device_name="SFW" timestamp="2026-12-11T20:12:02+0100" log_type="Event" '
    'log_component="Firewall Authentication" log_subtype="Authentication" '
    'user_name="x" src_ip="198.51.100.99" zz=" src_ip="192.0.2.50" '
    'message="User failed to log in"'
)


@pytest.mark.parametrize(
    "line",
    [
        SWALLOWED,
        # Bare values, as older firmware sends: zz runs to the end.
        'device_name="SFW" user_name="x" src_ip="198.51.100.99" zz=" src_ip=192.0.2.50 a=1',
    ],
)
def test_a_pair_swallowed_by_a_value_marks_its_key(line: str) -> None:
    parsed = parse_sfos(line, UTC)
    assert parsed.fields["src_ip"] == "198.51.100.99"
    assert "src_ip" in parsed.repeated


def test_a_key_named_only_inside_a_value_is_marked() -> None:
    # The real line carries no severity; the swallowing value names one.
    tokens = tokenize('device_name="SFW" user_name="x" zz=" severity="Critical" a="1"')
    assert "severity" not in tokens.fields
    assert tokens.repeated == frozenset({"severity"})


@pytest.mark.parametrize(
    "value",
    ["https://example.com/?a=b&c=d", "id=5", "a=b", "User admin failed", "x=", "1+1=2"],
)
def test_an_equals_sign_without_a_key_before_it_marks_nothing(value: str) -> None:
    assert tokenize(f'device_name="SFW" url="{value}" a="1"').repeated == frozenset()


def test_a_legacy_field_beside_its_standard_name_marks_it() -> None:
    # A user name of x" severity="Critical: the line carries severity as a
    # pair of its own beside the legacy priority it stands for.
    parsed = parse_sfos(
        'device="SFW" date=2026-12-11 time=20:12:02 log_type="Event" '
        'priority=Information user_name="x" severity="Critical" src_ip=192.0.2.50',
        UTC,
    )
    assert parsed.fields["severity"] == "Critical"
    assert parsed.repeated == frozenset({"severity"})


def test_a_legacy_field_beside_its_standard_name_of_the_same_value_is_fine() -> None:
    parsed = parse_sfos(
        'device="SFW" date=2026-12-11 time=20:12:02 priority=Information severity="Information"',
        UTC,
    )
    assert parsed.repeated == frozenset()


def test_keys_past_the_field_limit_still_count_as_repeated() -> None:
    from aio_syslog_netflow._sophos.tokenize import MAX_FIELDS  # noqa: PLC0415

    # Pairs injected ahead push the real src_ip past MAX_FIELDS.
    filler = " ".join(f"p{n}=1" for n in range(MAX_FIELDS))
    tokens = tokenize(
        f'device_name="SFW" user_name="x" src_ip="198.51.100.99" {filler} '
        'src_ip="203.0.113.50" q=" a=1"'
    )
    assert tokens.partial
    assert {"src_ip", "a", "q"} <= tokens.repeated


def test_a_partial_line_makes_an_ambiguous_event() -> None:
    # Cut short (an open quote, or max_message on TCP): its rest may have
    # repeated any field the rule reads.
    rule = asnf.EventRule("logins", match={"status": "Failed"}, key="src_ip")
    detector = asnf.EventDetector([rule])
    line = PLAIN + ' message="cut short'
    events = detector.feed(_logins(line, times=1))
    assert [(e.key, e.ambiguous) for e in events] == [("203.0.113.50", True)]
    trusting = asnf.EventDetector([dataclasses.replace(rule, trust_repeated=True)])
    assert [e.ambiguous for e in trusting.feed(_logins(line, times=1))] == [False]


@pytest.mark.parametrize(
    "line",
    [
        # Under a key the line already has: the repeat is left out, but
        # the real src_ip it swallowed is named inside it.
        'user_name="x" src_ip="192.0.2.99" user_name=" src_ip="203.0.113.7" message="m"',
        # Under a key too long to keep.
        'user_name="x" src_ip="192.0.2.99" ' + "k" * 100 + '=" src_ip="203.0.113.7" a="1"',
    ],
)
def test_a_value_left_out_still_marks_the_pairs_it_swallowed(line: str) -> None:
    assert "src_ip" in tokenize(line).repeated
