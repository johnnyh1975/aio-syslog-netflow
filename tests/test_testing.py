"""The testing helpers: a line to a message without a socket, and a
clock that moves health and silence ahead without waiting (both asked
for by a prototype integration, which otherwise reached into
internals)."""

from __future__ import annotations

import json
from datetime import UTC
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

from .conftest import send_udp
from .test_hub_udp import Collector, until

CORPUS = Path(__file__).parent / "corpus" / "sophos"


def test_a_line_becomes_the_message_a_subscription_receives() -> None:
    case = json.loads((CORPUS / "sfos22-event-api-admin.json").read_text())
    message = testing.message(
        case["msg"], source="192.0.2.7", parser=parsers.SOPHOS_SFOS, received_at=1000.0
    )
    assert (message.source, message.received_at) == ("192.0.2.7", 1000.0)
    assert message.parser == "sophos_sfos"
    assert dict(message.fields) == case["fields"]
    assert message.transport is asnf.Transport.UDP


def test_without_a_parser_the_fields_stay_empty() -> None:
    message = testing.message(b"<13>Dec 11 20:12:00 host app: hello", timezone=UTC)
    assert (message.parser, dict(message.fields), message.msg) == (None, {}, "hello")
    assert (message.hostname, message.app_name) == ("host", "app")


def test_bad_input_is_a_message_not_an_error() -> None:
    message = testing.message(b"\xff\xfe not text", parser=parsers.SOPHOS_SFOS)
    assert message.parser is None


def test_a_received_at_must_be_a_time() -> None:
    with pytest.raises(ValueError, match="finite"):
        testing.message("x", received_at=float("nan"))


def test_preset_rules_can_be_tested_on_lines() -> None:
    down = testing.message(
        'device_name="SFW" log_type="Event" log_component="Gateway" message="Gateway WAN2 is Down"',
        parser=parsers.SOPHOS_SFOS,
        received_at=1000.0,
    )
    rule = parsers.SOPHOS_SFOS.rule("gateway_status")
    assert rule.matches(down)
    assert (rule.key_of(down), rule.state_of(down)) == ("WAN2", "Down")
    with pytest.raises(KeyError):
        parsers.SOPHOS_SFOS.rule("no_such_rule")


async def test_silence_can_be_tested_without_waiting(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        asnf.Subscription("test", ("127.0.0.1",), got, silent_after=600),
    )
    try:
        send_udp(udp_port, b"<14>alive")
        await until(lambda: len(got.messages) == 1)
        assert handle.health().ok
        before = handle.last_seen()["127.0.0.1"]
        testing.advance_clock(handle, 601)
        health = handle.health()
        assert health.status is asnf.HealthStatus.FAILING
        assert asnf.HealthProblem.SILENT in health.problems
        # Heard 601 seconds ago now, by the wall clock too.
        assert handle.last_seen()["127.0.0.1"] == pytest.approx(before - 601, abs=1.0)
        send_udp(udp_port, b"<14>back")
        await until(lambda: len(got.messages) == 2)
        assert handle.health().ok
    finally:
        await handle.close()


@pytest.mark.parametrize("seconds", [-1, True, "5", float("nan")])
async def test_the_clock_only_moves_ahead(udp_port: int, seconds: object) -> None:
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        asnf.Subscription("test", ("127.0.0.1",), Collector()),
    )
    try:
        with pytest.raises(ValueError, match="seconds"):
            testing.advance_clock(handle, seconds)  # type: ignore[arg-type]
    finally:
        await handle.close()
