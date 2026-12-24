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


def test_the_rules_are_as_quiet_as_the_docs_say() -> None:
    assert {
        rule.name: (rule.count, rule.within, rule.cooldown, rule.max_per_minute)
        for rule in SFOS.rules
    } == {
        "denied_traffic": (20, 60, 600, 10),
        "admin_login_failed": (3, 300, 900, 10),
        "admin_login": (1, 0, 300, 10),
        "config_change": (1, 0, 60, 10),
        "user_login_failed": (5, 300, 900, 10),
        "ips_alert": (1, 0, 300, 10),
        "atp_alert": (1, 0, 300, 10),
        "gateway_status": (1, 0, 30, 10),
        "sdwan_status": (1, 0, 30, 10),
        "vpn_tunnel": (1, 0, 0, 10),
        "ha_status": (1, 0, 0, 10),
        "severe": (1, 0, 300, 10),
    }


def test_the_presets_are_valid_settings() -> None:
    asnf.SyslogAggregator(fields=SFOS.summary_fields)
    asnf.RepeatFilter(ignore_fields=SFOS.repeat_ignore)
    asnf.EventDetector(SFOS.rules)
    names = {rule.name for rule in SFOS.rules}
    assert SFOS.rules_checked <= names
    assert {"denied_traffic", "admin_login_failed", "gateway_status"} <= names


def test_every_preset_field_is_in_real_lines() -> None:
    seen: set[str] = set()
    for path in (*CORPUS.glob("*.json"), *CORPUS.parent.glob("sophos-legacy/*.json")):
        seen |= set(json.loads(path.read_text())["fields"])
    assert set(SFOS.summary_fields) <= seen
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
    down = line(base, log_component="Gateway", log_subtype="System", message="Gateway WAN2 is Down")
    assert fired(down) == [("gateway_status", "WAN2")]
    vpn = line(
        base, log_component="IPSec", status="Established", message="Connection site_b established"
    )
    assert fired(vpn) == [("vpn_tunnel", "Connection site_b established")]
    ha = line(base, log_component="HA", log_subtype="System", message="Appliance became primary")
    assert fired(ha) == [("ha_status", "Appliance became primary")]


# Lines shaped like the samples of the SFOS syslog guides 19.0 to 23.0
# (docs/references.md): the same log_type, log_component, log_subtype
# and status by message ID, the rest from a real line.
GUIDE = {
    "17814 gateway down": ("Event", "Gateway", "System", "", "Gateway WAN2 is Down"),
    "18049 ipsec peer silent": (
        "Event",
        "IPSec",
        "System",
        "Deny Session",
        "site_b - Remote gateway didn't respond",
    ),
    "19021 sdwan available": (
        "SD-WAN",
        "Profile",
        "Health check",
        "Available",
        "Gateway gw1 available",
    ),
    "19022 sdwan unavailable": (
        "SD-WAN",
        "Profile",
        "Health check",
        "Unavailable",
        "Gateway gw1 unavailable",
    ),
    "19026 sdwan route": ("SD-WAN", "Route", "Route change", "", "SD-WAN route changed to gw2"),
    "19025 sdwan sla info": ("SD-WAN", "SLA", "Information", "", ""),
    "17801 ipsec up": ("Event", "IPSec", "System", "Established", "site_b established"),
    "17802 ipsec down": ("Event", "IPSec", "System", "Terminated", "site_b terminated"),
    "17824 sslvpn up": ("Event", "SSL VPN", "System", "Established", "SSL VPN User 'u1' connected"),
    "17825 sslvpn down": (
        "Event",
        "SSL VPN",
        "System",
        "Terminated",
        "SSL VPN User 'u1' disconnected",
    ),
    "17803 l2tp up": ("Event", "L2TP", "System", "Established", "User u1 established through l2tp"),
    "17806 pptp down": ("Event", "PPTP", "System", "Terminated", "User u1 terminated through pptp"),
    "18014 red up": ("Event", "RED", "System", "Connected", "RED branch is now re-connected"),
    "18015 red down": ("Event", "RED", "System", "Disconnected", "RED branch is now disconnected"),
    "18016 red interim": ("Event", "RED", "System", "Interim", "RED branch transfered bytes"),
}


def guide(name: str) -> asnf.SyslogMessage:
    log_type, component, subtype, status, message = GUIDE[name]
    return line(
        "event-api-admin",
        log_type=log_type,
        log_component=component,
        log_subtype=subtype,
        status=status,
        message=message,
    )


@pytest.mark.parametrize(
    ("name", "rule"),
    [
        ("17814 gateway down", "gateway_status"),
        ("18049 ipsec peer silent", None),
        ("19021 sdwan available", "sdwan_status"),
        ("19022 sdwan unavailable", "sdwan_status"),
        ("19026 sdwan route", "sdwan_status"),
        ("19025 sdwan sla info", None),
        ("17801 ipsec up", "vpn_tunnel"),
        ("17802 ipsec down", "vpn_tunnel"),
        ("17824 sslvpn up", "vpn_tunnel"),
        ("17825 sslvpn down", "vpn_tunnel"),
        ("17803 l2tp up", "vpn_tunnel"),
        ("17806 pptp down", "vpn_tunnel"),
        ("18014 red up", "vpn_tunnel"),
        ("18015 red down", "vpn_tunnel"),
        ("18016 red interim", None),
    ],
)
def test_the_rules_follow_the_syslog_guides(name: str, rule: str | None) -> None:
    sample = guide(name)
    key = "WAN2" if rule == "gateway_status" else sample.fields["message"]
    expected = [(rule, key)] if rule else []
    assert fired(sample) == expected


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
    # Every line of vpn_tunnel and ha_status is an event (a cooldown on
    # their text would swallow a change back), bounded by the limit alone.
    every_line = {"vpn_tunnel", "ha_status"}
    for rule in SFOS.rules:
        assert rule.max_per_minute is not None, rule.name
        assert rule.count > 1 or rule.cooldown > 0 or rule.name in every_line, rule.name


def gateway(at: float, name: str, state: str) -> asnf.SyslogMessage:
    return line(
        "event-api-admin", at, log_component="Gateway", message=f"Gateway {name} is {state}"
    )


def states(*messages: asnf.SyslogMessage) -> list[tuple[str | None, str | None]]:
    events = asnf.EventDetector(SFOS.rules).feed(messages)
    return [(event.key, event.state) for event in events if event.rule == "gateway_status"]


def test_a_flapping_gateway_is_one_event_per_change() -> None:
    lines = [
        gateway(1000.0 + n, "WAN2", state) for n, state in enumerate(["Down"] * 10 + ["Up"] * 10)
    ]
    assert states(*lines) == [("WAN2", "Down"), ("WAN2", "Up")]


def test_the_last_gateway_event_says_how_the_gateway_is() -> None:
    # Down, up, down within the cooldown: three events, the last one down
    # (found by building a prototype integration against the presets).
    lines = [gateway(1000.0 + n, "WAN2", state) for n, state in enumerate(["Down", "Up", "Down"])]
    assert states(*lines) == [("WAN2", "Down"), ("WAN2", "Up"), ("WAN2", "Down")]


def test_gateways_keep_their_own_state() -> None:
    lines = [
        gateway(1000.0, "WAN1", "Down"),
        gateway(1001.0, "WAN2", "Down"),
        gateway(1002.0, "WAN1", "Down"),
        gateway(1003.0, "WAN2", "Up"),
    ]
    assert states(*lines) == [("WAN1", "Down"), ("WAN2", "Down"), ("WAN2", "Up")]


def test_a_gateway_line_of_another_form_arrives_one_per_text() -> None:
    odd = line("event-api-admin", log_component="Gateway", message="Gateway WAN2 changed")
    assert states(odd) == [("Gateway WAN2 changed", None)]


def test_a_tunnel_going_down_and_up_again_is_reported_every_time() -> None:
    def tunnel(at: float, status: str, text: str) -> asnf.SyslogMessage:
        return line("event-api-admin", at, log_component="IPSec", status=status, message=text)

    lines = [
        tunnel(1000.0, "Established", "site_b established"),
        tunnel(1001.0, "Terminated", "site_b terminated"),
        tunnel(1002.0, "Established", "site_b established"),
    ]
    assert [event.key for event in asnf.EventDetector(SFOS.rules).feed(lines)] == [
        "site_b established",
        "site_b terminated",
        "site_b established",
    ]


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Gateway WAN2 is Down", ("WAN2", "Down")),
        ("Gateway WAN2 is Up", ("WAN2", "Up")),
        ("Gateway ISP Backup is Up", ("ISP Backup", "Up")),
        ("Gateway WAN2 is down", None),
        ("Gateway  is Up", None),
        ("Gateway WAN2 is Up now", None),
        ("gateway WAN2 is Up", None),
    ],
)
def test_sfos_gateway_reads_the_documented_text(
    text: str, expected: tuple[str, str] | None
) -> None:
    fields = {"log_component": "Gateway", "message": text}
    assert asnf.parsers.sfos_gateway(fields) == expected
    assert asnf.parsers.sfos_gateway({**fields, "log_component": "IPSec"}) is None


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
    for name in SFOS.summary_fields:
        assert name in message.fields, name
    repeat = _decode(case["msg"].replace("time=21:11:22", "time=21:11:23"))[0]
    passed, _ = asnf.RepeatFilter(ignore_fields=SFOS.repeat_ignore).filter((message, repeat))
    assert passed == [message]
