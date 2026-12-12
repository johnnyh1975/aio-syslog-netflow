"""The SFOS parser's presets: fields, repeat_ignore and event rules, on
real SFOS 22.0.3 lines (tests/corpus/sophos) and variations of them."""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers

from .test_sophos_parser import _decode

CORPUS = Path(__file__).parent / "corpus" / "sophos"
SFOS = parsers.SOPHOS_SFOS


def line(name: str, at: float = 1000.0, **changed: str) -> asnf.SyslogMessage:
    case = json.loads((CORPUS / f"sfos22-{name}.json").read_text())
    message: asnf.SyslogMessage = _decode(case["msg"])[0]
    assert message.parser == SFOS.name
    fields = {**message.fields, **changed}
    return replace(message, received_at=at, fields=MappingProxyType(fields))


def fired(*messages: asnf.SyslogMessage) -> list[tuple[str, str | None]]:
    return [(event.rule, event.key) for event in asnf.EventDetector(SFOS.rules).feed(messages)]


def test_the_presets_are_valid_settings() -> None:
    asnf.SyslogAggregator(fields=SFOS.fields)
    asnf.RepeatFilter(ignore_fields=SFOS.repeat_ignore)
    asnf.EventDetector(SFOS.rules)
    names = {rule.name for rule in SFOS.rules}
    assert SFOS.rules_checked <= names
    assert {"denied_traffic", "admin_login_failed", "gateway_status"} <= names


def test_every_preset_field_is_in_real_lines() -> None:
    seen: set[str] = set()
    for path in (*CORPUS.glob("*.json"), *CORPUS.parent.glob("sophos-legacy/*.json")):
        seen |= set(json.loads(path.read_text())["fields"])
    assert set(SFOS.fields) <= seen
    assert set(SFOS.repeat_ignore) <= seen


@pytest.mark.parametrize(
    "name", ["firewall-invalid-traffic-denied", "firewall-appliance-access-denied"]
)
def test_twenty_denied_lines_from_one_source_make_one_event(name: str) -> None:
    lines = [line(name, 1000.0 + n) for n in range(25)]
    events = fired(*lines)
    assert len(events) == 1
    assert events[0][0] == "denied_traffic"
    assert events[0][1] == lines[0].fields["src_ip"]


def test_allowed_traffic_and_health_lines_fire_nothing() -> None:
    names = [path.stem.removeprefix("sfos22-") for path in CORPUS.glob("*.json")]
    quiet = [name for name in names if "denied" not in name]
    assert fired(*(line(name, 1000.0 + n) for n in range(20) for name in quiet)) == []


def test_a_successful_admin_login_is_quiet_three_failed_ones_are_not() -> None:
    ok = line("event-api-admin")
    assert fired(ok, ok, ok) == []
    failed = [line("event-api-admin", 1000.0 + n, status="Failed") for n in range(3)]
    assert fired(*failed) == [("admin_login_failed", ok.fields["src_ip"])]


def test_the_unchecked_rules_match_what_the_documentation_describes() -> None:
    base = "event-api-admin"
    auth = [line(base, 1000.0 + n, log_subtype="Authentication", status="Failed") for n in range(5)]
    assert fired(*auth) == [("user_login_failed", auth[0].fields["src_ip"])]
    ips = line(base, log_type="IDP")
    atp = line(base, log_type="ATP")
    assert [rule for rule, _ in fired(ips, atp)] == ["ips_alert", "atp_alert"]
    down = line(base, log_component="Gateway", message="Gateway WAN2 is Down")
    assert fired(down) == [("gateway_status", "Gateway WAN2 is Down")]
    vpn = line(base, log_component="IPSec", message="Connection site_b established")
    assert fired(vpn) == [("vpn_tunnel", "Connection site_b established")]
    ha = line(base, log_component="HA", message="Appliance became primary")
    assert fired(ha) == [("ha_status", "Appliance became primary")]


def test_a_critical_line_is_severe() -> None:
    critical = line("system-health-cpu-usage", severity="Critical")
    assert fired(critical) == [("severe", "CPU")]
    assert fired(line("system-health-cpu-usage", severity="Information")) == []


def test_repeats_of_a_line_differ_only_in_the_ignored_fields() -> None:
    first = line("firewall-invalid-traffic-denied", 1000.0)
    stamp = first.fields["timestamp"]
    # The same line a minute later, as SFOS would send it again.
    text = first.msg.replace(stamp, "2026-12-11T20:13:00+0100")
    again = _decode(text)[0]
    again = replace(again, received_at=1001.0)
    assert again.fields["timestamp"] != stamp
    passed, _ = asnf.RepeatFilter(ignore_fields=SFOS.repeat_ignore).filter([first, again])
    assert passed == [first]


def test_the_shared_parser_is_read_only() -> None:
    for name in ("rules", "fields", "repeat_ignore", "rules_checked", "name", "_parse"):
        with pytest.raises(AttributeError, match="read-only"):
            setattr(SFOS, name, ())
        with pytest.raises(AttributeError, match="read-only"):
            delattr(SFOS, name)
    assert SFOS.name == "sophos_sfos"


def test_every_preset_rule_is_bounded() -> None:
    for rule in SFOS.rules:
        assert rule.max_per_minute is not None, rule.name
        assert rule.count > 1 or rule.cooldown > 0, rule.name


def test_a_flapping_gateway_is_one_event_per_change() -> None:
    base = "event-api-admin"
    lines = [
        line(base, 1000.0 + n, log_component="Gateway", message=f"Gateway WAN2 is {state}")
        for n, state in enumerate(["Down"] * 10 + ["Up"] * 10)
    ]
    assert fired(*lines) == [
        ("gateway_status", "Gateway WAN2 is Down"),
        ("gateway_status", "Gateway WAN2 is Up"),
    ]


def test_twenty_real_legacy_denied_lines_make_one_event() -> None:
    """The presets use names both formats share (log_type, log_subtype,
    src_ip), so denied_traffic also fires on real legacy lines."""
    legacy = Path(__file__).parent / "corpus" / "sophos-legacy"
    case = json.loads((legacy / "sfos22-legacy-firewall-invalid-traffic-denied.json").read_text())
    message: asnf.SyslogMessage = _decode(case["msg"])[0]
    assert message.parser == SFOS.name
    lines = [replace(message, received_at=1000.0 + n) for n in range(25)]
    assert fired(*lines) == [("denied_traffic", case["fields"]["src_ip"])]


def test_presets_read_real_legacy_lines_as_standard_ones() -> None:
    legacy = Path(__file__).parent / "corpus" / "sophos-legacy"
    case = json.loads((legacy / "sfos22-legacy-firewall-firewall-rule-allowed.json").read_text())
    message: asnf.SyslogMessage = _decode(case["msg"])[0]
    for name in SFOS.fields:
        assert name in message.fields, name
    repeat = _decode(case["msg"].replace("time=21:11:22", "time=21:11:23"))[0]
    passed, _ = asnf.RepeatFilter(ignore_fields=SFOS.repeat_ignore).filter((message, repeat))
    assert passed == [message]
