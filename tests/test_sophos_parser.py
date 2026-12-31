"""The SFOS parser: formats, time stamps, helpers, and its place in a subscription."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers
from aio_syslog_netflow._listener import _parse
from aio_syslog_netflow._sophos.parser import LEGACY_NAMES, parse_sfos, sfos_kind
from aio_syslog_netflow._syslog.message import decode_syslog
from aio_syslog_netflow.errors import ParseError

from .conftest import send_udp
from .test_hub_tcp import connect
from .test_hub_udp import Collector, flat, sub, udp, until

CORPUS = Path(__file__).parent / "corpus" / "sophos"
BERLIN = ZoneInfo("Europe/Berlin")
FIREWALL = json.loads((CORPUS / "sfos22-firewall-firewall-rule-allowed.json").read_text())
LEGACY = (
    'device="SFW" date=2026-12-11 time=20:12:02 timezone="CET" device_name="SFV1C4" '
    'device_id=C01001K234RXPA1 log_id=010101600001 log_type="Firewall" '
    'log_component="Firewall Rule" log_subtype="Allowed" status="Allow" priority=Information '
    "duration=11 fw_rule_id=4 src_ip=192.0.2.2 dst_ip=198.51.100.3 protocol=TCP"
)


def _decode(line: str, parser: parsers.Parser | None = parsers.SOPHOS_SFOS, pri: str = "<30>"):  # type: ignore[no-untyped-def]
    message, _ = decode_syslog(
        (pri + line).encode(),
        source="192.0.2.1",
        transport=asnf.Transport.UDP,
        received_at=1_796_000_000.0,
        zone=BERLIN,
    )
    return _parse(message, parser, BERLIN)


# --- the line --------------------------------------------------------------------


@pytest.mark.parametrize("path", sorted(CORPUS.glob("*.json")), ids=lambda p: p.stem)
def test_every_real_line_is_a_standard_sfos_line_with_its_time(path: Path) -> None:
    case = json.loads(path.read_text())
    parsed = parse_sfos(case["msg"], BERLIN)
    assert parsed.kind == "standard"
    assert dict(parsed.fields) == case["fields"]
    assert parsed.timestamp is not None
    assert parsed.timestamp.utcoffset() == timedelta(hours=1)
    assert parsed.timestamp.isoformat().startswith("2026-12-11T20:1")


def test_a_legacy_line_keeps_its_names_and_is_dated_in_the_subscription_zone() -> None:
    parsed = parse_sfos(LEGACY, BERLIN)
    assert parsed.kind == "legacy"
    assert parsed.fields["priority"] == "Information"  # not renamed to severity
    assert parsed.timestamp == datetime(2026, 12, 11, 20, 12, 2, tzinfo=BERLIN)
    assert parsed.timestamp.utcoffset() == timedelta(hours=1)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-12-11T20:12:02+0100", datetime(2026, 12, 11, 19, 12, 2, tzinfo=UTC)),
        ("2026-12-11T20:12:02+01:00", datetime(2026, 12, 11, 19, 12, 2, tzinfo=UTC)),
        ("2026-12-11T20:12:02-0530", datetime(2026, 12, 12, 1, 42, 2, tzinfo=UTC)),
        ("2026-02-30T20:12:02+0100", None),
        ("2026-12-11T25:12:02+0100", None),
        ("2026-12-11T20:12:02+2400", None),
        ("2026-12-11 20:12:02", None),
        ("", None),
    ],
)
def test_the_standard_timestamp(value: str, expected: datetime | None) -> None:
    parsed = parse_sfos(f'device_name="d" timestamp="{value}" log_type="Event"', BERLIN)
    assert parsed.timestamp == expected


def test_a_standard_line_without_a_timestamp_has_none() -> None:
    assert parse_sfos('device_name="d" log_type="Event"', BERLIN).timestamp is None


@pytest.mark.parametrize(
    ("date", "time"),
    [
        (None, "20:12:02"),
        ("2026-12-11", None),
        ("11.12.2026", "20:12:02"),
        ("2026-13-11", "20:12:02"),
        ("2026-12-11", "20:61:02"),
    ],
)
def test_a_legacy_line_without_a_readable_time_has_none(date: str | None, time: str | None) -> None:
    parts = ['device="SFW"']
    if date is not None:
        parts.append(f"date={date}")
    if time is not None:
        parts.append(f"time={time}")
    assert parse_sfos(" ".join(parts), BERLIN).timestamp is None


@pytest.mark.parametrize(
    "line",
    [
        'log_type="Firewall" device_name="d"',  # device_name not first
        'device="XG" log_type="Firewall"',
        'hostname="x" device_name="d"',
        "free text, not pairs",
    ],
)
def test_lines_that_are_not_sfos_lines(line: str) -> None:
    with pytest.raises(ParseError):
        parse_sfos(line, BERLIN)


def test_repeated_keys_are_counted() -> None:
    assert parse_sfos('device_name="d" a="1" a="2"', BERLIN).duplicates == 1


def test_sfos_kind() -> None:
    assert sfos_kind({"device_name": "d"}) == "standard"
    assert sfos_kind({"device": "SFW"}) == "legacy"
    assert sfos_kind({"device": "XG"}) is None
    assert sfos_kind({}) is None
    assert parsers.sfos_kind(FIREWALL["fields"]) == "standard"


def test_sfos_log_id() -> None:
    assert parsers.sfos_log_id({"log_id": "010101600001"}) == parsers.SfosLogId(
        "01", "01", "01", "6", "00001"
    )
    for bad in (
        {},
        {"log_id": "0101016000"},
        {"log_id": "01010160000x"},
        {"log_id": "０１０１０１６００００１"},
    ):
        assert parsers.sfos_log_id(bad) is None


def test_sfos_occurrence() -> None:
    assert parsers.sfos_occurrence({"log_occurrence": "4"}) == 4
    for value, expected in (("0", 1), ("", 1), ("x", 1), ("1234567890", 1), ("４", 1)):
        assert parsers.sfos_occurrence({"log_occurrence": value}) == expected
    assert parsers.sfos_occurrence({}) == 1


# --- the message ------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "hostname"),
    [
        ('"fw-1"', "fw-1"),
        ('"two words"', None),
        ('"bell\x07"', None),
        ('""', None),
        ('"' + "h" * 256 + '"', None),
        ('"' + "h" * 255 + '"', "h" * 255),
    ],
)
def test_device_name_becomes_the_host_name_only_if_it_can_be_one(
    name: str, hostname: str | None
) -> None:
    message, *_ = _decode(f'device_name={name} log_type="Event"')
    assert message.parser == "sophos_sfos"
    assert message.hostname == hostname


def test_a_message_carries_fields_parser_and_time() -> None:
    message, failed, duplicates, partial = _decode(FIREWALL["msg"])
    assert (failed, duplicates, partial) == (0, 0, 0)
    assert message.hostname == FIREWALL["fields"]["device_name"]
    assert not message.fields_partial
    assert message.parser == "sophos_sfos"
    assert message.fields["log_type"] == "Firewall"
    assert message.timestamp == datetime(
        2026, 12, 11, 20, 12, 2, tzinfo=timezone(timedelta(hours=1))
    )
    assert message.format == "none"
    assert message.msg == FIREWALL["msg"]  # the text stays


def test_without_a_parser_nothing_changes() -> None:
    message, failed, duplicates, partial = _decode(FIREWALL["msg"], parser=None)
    assert (message.fields, message.parser, failed, duplicates, partial) == ({}, None, 0, 0, 0)
    assert message.hostname is None


@pytest.mark.parametrize(
    "line",
    [
        "<30>1 2026-12-11T20:12:02Z fw app - - - device_name=x",
        "<30>Dec 11 20:12:02 fw app: device_name=x",
    ],
)
def test_a_line_with_a_syslog_header_is_not_parsed(line: str) -> None:
    message, failed, _, _ = _decode(line, pri="")
    assert (message.parser, dict(message.fields), failed) == (None, {}, 1)


def test_a_line_the_parser_cannot_read_is_delivered_unchanged() -> None:
    message, failed, _, _ = _decode("kernel: something happened")
    assert (message.parser, dict(message.fields), failed) == (None, {}, 1)
    assert message.msg == "kernel: something happened"


# --- the subscription -------------------------------------------------------------


def test_the_parser_must_be_one_of_ours() -> None:
    bad = asnf.Subscription("t", ["192.0.2.1"], print, parser="sophos_sfos")  # type: ignore[arg-type]
    with pytest.raises(asnf.ConfigError, match="parser"):
        bad.validate()


def test_a_parser_on_a_netflow_port_is_refused() -> None:
    subscription = asnf.Subscription("t", ["192.0.2.1"], on_flows=print, parser=parsers.SOPHOS_SFOS)
    with pytest.raises(asnf.ConfigError, match="parser: applies to syslog ports only"):
        subscription._check_payload(asnf.Payload.NETFLOW)


async def test_subscriptions_with_and_without_the_parser_on_one_port(udp_port: int) -> None:
    hub = asnf.get_hub()
    plain, parsed = Collector(), Collector()
    one = await hub.subscribe(udp(udp_port), sub(plain, owner="plain"))
    two = await hub.subscribe(udp(udp_port), sub(parsed, owner="sfos", parser=parsers.SOPHOS_SFOS))
    try:
        line = "<30>" + FIREWALL["msg"]
        repeated = '<30>device_name="d" a="1" a="2" a="3"'
        send_udp(udp_port, line.encode(), b"<30>not an sfos line", repeated.encode())
        await until(lambda: len(plain.messages) == 3 and len(parsed.messages) == 3)
        assert [m.parser for m in plain.messages] == [None, None, None]
        assert [m.parser for m in parsed.messages] == ["sophos_sfos", None, "sophos_sfos"]
        assert parsed.messages[0].fields == FIREWALL["fields"]
        assert "parse_errors" not in flat(one)
        stats = flat(two)
        assert (stats["parse_errors"], stats["duplicate_keys"]) == (1, 2)
    finally:
        await one.close()
        await two.close()


def test_a_line_cut_short_is_delivered_with_the_fields_it_holds() -> None:
    line = FIREWALL["msg"]
    cut = line[: line.index('out_display_interface="') + len('out_display_interface="Po')]
    message, failed, _, partial = _decode(cut)
    assert (failed, partial) == (0, 1)
    assert message.parser == "sophos_sfos"
    assert message.fields_partial
    assert message.fields["log_type"] == "Firewall"
    assert message.fields["out_display_interface"] == "Po"
    assert "log_occurrence" not in message.fields
    assert message.timestamp is not None


async def test_partial_lines_are_counted_per_subscription(udp_port: int) -> None:
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port)
    handle = await asnf.get_hub().subscribe(
        spec, asnf.Subscription("t", ["127.0.0.1"], got, parser=parsers.SOPHOS_SFOS)
    )
    try:
        send_udp(
            udp_port, b'<30>device_name="d" log_type="Event" message="cut', b'<30>device_name="d"'
        )
        await until(lambda: len(got.messages) == 2)
        assert [m.fields_partial for m in got.messages] == [True, False]
        stats = flat(handle)
        assert (stats["parse_partial"], stats["parse_errors"]) == (1, 0)
    finally:
        await handle.close()


async def test_a_line_the_listener_cut_has_partial_fields(tcp_port: int) -> None:
    """Most SFOS values are bare: a cut inside one leaves no unclosed
    quote, so only the framer knows the line lost its end."""
    got = Collector()
    spec = asnf.ListenerSpec(asnf.Transport.TCP, tcp_port, max_message=2048)
    handle = await asnf.get_hub().subscribe(
        spec, asnf.Subscription("t", ["127.0.0.1"], got, parser=parsers.SOPHOS_SFOS)
    )
    try:
        long = b'device_name="d" log_type="Event" src_ip=' + b"1" * 3000
        _, writer = await connect(tcp_port)
        writer.write(long + b'\ndevice_name="d" log_type="Event"\n')
        await writer.drain()
        await until(lambda: len(got.messages) == 2)
        assert [m.fields_partial for m in got.messages] == [True, False]
        assert len(got.messages[0].fields["src_ip"]) < 3000
        stats = flat(handle)
        assert (stats["parse_partial"], stats["messages_cut"]) == (1, 1)
        writer.close()
    finally:
        await handle.close()


def test_the_error_names_what_an_sfos_line_starts_with() -> None:
    with pytest.raises(ParseError) as raised:
        parse_sfos('device="XG" log_type="Firewall"', BERLIN)
    assert str(raised.value) == (
        "not an SFOS line: it starts with neither device_name= nor device= date= time="
    )


# --- review findings ---------------------------------------------------------------


def test_a_legacy_time_in_the_hosts_zone_keeps_the_offset_it_had() -> None:
    from aio_syslog_netflow._localtime import LOCAL_TIME

    parsed = parse_sfos('device="SFW" date=2026-12-11 time=20:12:02', LOCAL_TIME)
    assert parsed.timestamp is not None
    assert isinstance(parsed.timestamp.tzinfo, timezone)


def test_a_legacy_time_whose_zone_has_no_offset_for_it_is_left_out() -> None:
    from datetime import tzinfo

    class Unknowable(tzinfo):
        """Like the host's zone before the range time_t covers."""

        def utcoffset(self, dt: datetime | None) -> timedelta:
            raise OverflowError("timestamp out of range for platform time_t")

        def dst(self, dt: datetime | None) -> timedelta:
            return timedelta(0)

        def tzname(self, dt: datetime | None) -> str:
            return "?"

    line = 'device="SFW" date=0001-01-01 time=00:00:00'
    assert parse_sfos(line, Unknowable()).timestamp is None


@pytest.mark.parametrize(
    "line",
    [
        'device_name="d" timestamp="0001-01-01T00:00:00+0100"',
        'device_name="d" timestamp="9999-12-31T23:59:59-0100"',
        'device_name="d" timestamp="2026-12-11T20:12:02+0199"',
        'device="SFW" date=0001-01-01 time=00:00:00',
    ],
)
def test_times_a_consumer_could_not_convert_are_left_out(line: str) -> None:
    assert parse_sfos(line, BERLIN).timestamp is None


def test_parsers_are_ours_alone_and_equal_only_to_themselves() -> None:
    with pytest.raises(TypeError, match=r"^use a parser from aio_syslog_netflow\.parsers$"):
        parsers.Parser("sophos_sfos", parse_sfos, _key=object())
    assert parsers.SOPHOS_SFOS == parsers.SOPHOS_SFOS
    assert repr(parsers.SOPHOS_SFOS) == "<Parser sophos_sfos>"
    assert parsers._PARSERS == (
        parsers.SOPHOS_SFOS,
        parsers.PF_FILTERLOG,
        parsers.PF_FIREWALL,
        parsers.UNIFI,
        parsers.OPENWRT,
        parsers.MIKROTIK,
        parsers.LINUX_FIREWALL,
        parsers.PROXMOX,
    )


def test_a_parser_and_a_parsed_message_survive_pickling() -> None:
    import pickle

    assert pickle.loads(pickle.dumps(parsers.SOPHOS_SFOS))  # noqa: S301 -- our own bytes is parsers.SOPHOS_SFOS
    message, _, _, _ = _decode(FIREWALL["msg"])
    again = pickle.loads(pickle.dumps(message))  # noqa: S301 -- our own bytes
    assert again == message
    assert again.fields == FIREWALL["fields"]


# --- real legacy lines ---------------------------------------------------------

LEGACY_CORPUS = Path(__file__).parent / "corpus" / "sophos-legacy"
LEGACY_CASES = sorted(LEGACY_CORPUS.glob("*.json"))


def test_the_legacy_corpus_has_every_log_type_of_its_capture() -> None:
    assert len(LEGACY_CASES) == 7


@pytest.mark.parametrize("path", LEGACY_CASES, ids=lambda p: p.stem)
def test_every_real_legacy_line_is_a_legacy_line_with_its_time(path: Path) -> None:
    """SFOS 22.0.3 does not send device="SFW", as documented: the value
    is something else (here anonymised), so date= and time= decide."""
    case = json.loads(path.read_text())
    assert not case["msg"].startswith('device="SFW"')
    parsed = parse_sfos(case["msg"], BERLIN)
    assert parsed.kind == "legacy"
    # The line's own fields first, in its order; standard names after.
    assert list(parsed.fields)[: len(case["fields"])] == list(case["fields"])
    assert {name: parsed.fields[name] for name in case["fields"]} == case["fields"]
    for name, value in case["fields"].items():
        standard = LEGACY_NAMES.get(name)
        if standard is not None and value and standard not in case["fields"]:
            assert parsed.fields[standard] == value
    assert parsed.duplicates == case["duplicates"]
    assert parsed.timestamp is not None
    assert parsed.timestamp.utcoffset() == timedelta(hours=1)
    assert parsed.timestamp.isoformat().startswith("2026-12-12T21:1")
    assert sfos_kind(parsed.fields) == "legacy"


def test_legacy_needs_date_and_time_right_after_device() -> None:
    assert sfos_kind({"device": "fw", "date": "2026-12-12", "time": "21:11:20"}) == "legacy"
    assert sfos_kind({"device": "fw", "time": "21:11:20", "date": "2026-12-12"}) is None
    assert sfos_kind({"device": "fw", "date": "2026-12-12"}) is None
    with pytest.raises(ParseError, match="device= date= time="):
        parse_sfos('device="fw" log_type="Firewall"', BERLIN)


def test_real_legacy_lines_through_a_subscription() -> None:
    for path in LEGACY_CASES:
        case = json.loads(path.read_text())
        message, failed, duplicates, partial = _decode(case["msg"])
        assert (failed, duplicates, partial) == (0, case["duplicates"], 0)
        assert message.parser == parsers.SOPHOS_SFOS.name
        assert message.timestamp is not None
        assert message.timestamp.isoformat().startswith("2026-12-12T21:1")


def test_legacy_lines_also_get_the_standard_names() -> None:
    parsed = parse_sfos(
        'device="fw" date=2026-12-12 time=21:11:20 priority=Notice srczone="LAN" '
        'dstzone="" sent_bytes=0 severity="kept"',
        BERLIN,
    )
    assert parsed.fields["priority"] == "Notice"  # the line's own name stays
    assert parsed.fields["src_zone"] == "LAN"
    assert parsed.fields["bytes_sent"] == "0"
    assert "dst_zone" not in parsed.fields  # empty: the standard format leaves it out
    assert parsed.fields["severity"] == "kept"  # a name in the line wins


def test_the_standard_names_of_legacy_lines_are_the_ones_real_standard_lines_use() -> None:
    standard: set[str] = set()
    for path in CORPUS.glob("*.json"):
        standard |= set(json.loads(path.read_text())["fields"])
    legacy: set[str] = set()
    for path in LEGACY_CASES:
        legacy |= set(json.loads(path.read_text())["fields"])
    assert set(LEGACY_NAMES) <= legacy
    assert set(LEGACY_NAMES.values()) <= standard
    # Legacy SSL lines already use some standard names (severity, con_id,
    # app_name, the countries); there the line's own value wins.
    assert set(LEGACY_NAMES.values()) & legacy == {
        "app_name",
        "con_id",
        "dst_country",
        "severity",
        "src_country",
    }


def test_standard_lines_get_no_extra_names() -> None:
    parsed = parse_sfos(FIREWALL["msg"], BERLIN)
    assert dict(parsed.fields) == FIREWALL["fields"]
