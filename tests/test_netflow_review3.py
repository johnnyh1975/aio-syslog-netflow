"""NetFlow v9 and IPFIX findings of review 3: relative times out of
range, what one message may cost, which templates count as used, options
that age, sampling rates past sense, NTP's 2036 wrap and IPv6 text."""

from __future__ import annotations

import ipaddress
import os
import socket
import time
from datetime import UTC, datetime

import pytest

from aio_syslog_netflow._netflow.ipfix import (
    MAX_FIELDS_PER_MESSAGE,
    MAX_OPTIONS_AGE,
    MAX_SAMPLING_RATE,
    MAX_TEMPLATES,
    TemplateDecoder,
)
from aio_syslog_netflow._vendor.netflume.parse import decode_value

from .netflow import EXPORT_SECS, Field, a_set, ipfix, options_template, template

EXPORTER = "192.0.2.1"
RECEIVED = EXPORT_SECS + 0.25


def u(value: int, size: int) -> bytes:
    return value.to_bytes(size)


def v4(text: str) -> bytes:
    return socket.inet_aton(text)


def parse(decoder: TemplateDecoder, data: bytes, *, exporter: str = EXPORTER, at: float = RECEIVED):  # type: ignore[no-untyped-def]
    return decoder.decode(data, exporter=exporter, received_at=at)


# --- N-1: relative flow times ------------------------------------------------


@pytest.mark.parametrize("size", [4, 6, 8])
def test_a_delta_far_out_is_counted_and_left_in_extra(size: int) -> None:
    fields: list[Field] = [(8, 4), (158, size)]
    huge = (1 << (8 * size)) - 1
    result = parse(
        TemplateDecoder(),
        ipfix([template(256, fields), a_set(256, v4("192.0.2.9") + u(huge, size))]),
    )
    (record,) = result.records
    if size == 4:  # an unsigned32 delta is at most 72 minutes back: believed
        assert record.start is not None
        assert result.times_out_of_range == 0
    else:
        assert record.start is None
        assert result.times_out_of_range == 1
        assert record.extra["flowStartDeltaMicroseconds"] == huge


# --- N-3: what one message may cost ------------------------------------------


def test_fields_not_records_bound_a_message() -> None:
    fields: list[Field] = [(400 + n, 1) for n in range(64)]
    decoder = TemplateDecoder()
    parse(decoder, ipfix([template(256, fields)]))
    data = ipfix([a_set(256, bytes(range(64)) * 1_000)])
    began = time.perf_counter()
    result = parse(decoder, data)
    elapsed = time.perf_counter() - began
    assert len(result.records) == MAX_FIELDS_PER_MESSAGE // 64
    assert result.capped
    assert elapsed < 0.5


def test_template_records_past_the_bound_are_not_read() -> None:
    decoder = TemplateDecoder()
    body = b"".join(
        u(256 + n % 2, 2) + u(2, 2) + u(8, 2) + u(4, 2) + u(12 if n % 4 < 2 else 8, 2) + u(4, 2)
        for n in range(5_000)
    )
    result = parse(decoder, ipfix([a_set(2, body)]))
    assert result.capped
    assert result.templates_seen <= 256


# --- N-4: which templates count as used --------------------------------------


def test_an_empty_data_set_does_not_make_a_forged_template_used() -> None:
    decoder = TemplateDecoder()
    fields: list[Field] = [(8, 4), (12, 4)]
    real = "198.51.100.7"
    for tid in range(256, 262):
        parse(
            decoder, ipfix([template(tid, fields), a_set(tid, v4("192.0.2.1") * 2)]), exporter=real
        )
    for n in range(300):
        forger = f"10.{n // 256}.{n % 256}.1"
        parse(decoder, ipfix([template(256, fields), a_set(256, b"")]), exporter=forger)
    held = [key for key in decoder.store.templates if key[0] == real]
    assert len(held) == 6
    assert len(decoder.store.templates) <= MAX_TEMPLATES


def test_among_used_templates_the_least_recently_used_goes() -> None:
    decoder = TemplateDecoder()
    fields: list[Field] = [(8, 4), (12, 4)]
    real = "198.51.100.7"
    parse(decoder, ipfix([template(256, fields), a_set(256, v4("192.0.2.1") * 2)]), exporter=real)
    for n in range(300):
        forger = f"10.{n // 256}.{n % 256}.1"
        parse(
            decoder,
            ipfix([template(256, fields), a_set(256, v4("192.0.2.1") * 2)]),
            exporter=forger,
        )
        # The real exporter keeps sending data.
        parse(decoder, ipfix([a_set(256, v4("192.0.2.1") * 2)]), exporter=real)
    assert (real, 0, 256) in decoder.store.templates


# --- N-5 and N-6: options that age, rates past sense ---------------------------


PLAIN = ipfix([template(256, [(8, 4), (12, 4)]), a_set(256, v4("192.0.2.1") * 2)])


def rate_options(rate: int, size: int = 4) -> bytes:
    return ipfix(
        [options_template(300, [(149, 4)], [(34, size)]), a_set(300, u(0, 4) + u(rate, size))]
    )


def test_a_sampling_rate_not_said_again_is_forgotten() -> None:
    decoder = TemplateDecoder()
    parse(decoder, rate_options(100))
    assert parse(decoder, PLAIN).records[0].sampling_rate == 100
    later = RECEIVED + MAX_OPTIONS_AGE + 60
    decoder.expire(later)
    assert decoder.contexts_expired == 1
    plain = ipfix(
        [template(256, [(8, 4), (12, 4)]), a_set(256, v4("192.0.2.1") * 2)], export_time=int(later)
    )
    assert parse(decoder, plain, at=later).records[0].sampling_rate is None


def test_a_rate_said_again_stays() -> None:
    decoder = TemplateDecoder()
    parse(decoder, rate_options(100))
    half = RECEIVED + MAX_OPTIONS_AGE / 2
    parse(decoder, rate_options(100), at=half)
    decoder.expire(RECEIVED + MAX_OPTIONS_AGE + 60)
    assert decoder.contexts_expired == 0


@pytest.mark.parametrize(
    ("rate", "size", "kept"),
    [(MAX_SAMPLING_RATE, 4, True), (MAX_SAMPLING_RATE + 1, 4, False), ((1 << 64) - 1, 8, False)],
)
def test_a_rate_past_sense_is_no_rate(rate: int, size: int, kept: bool) -> None:
    decoder = TemplateDecoder()
    parse(decoder, rate_options(rate, size))
    assert parse(decoder, PLAIN).records[0].sampling_rate == (rate if kept else None)


# --- N-8 and N-9: NTP's era and IPv6 text -------------------------------------


def ntp(moment: datetime) -> bytes:
    seconds = int(moment.timestamp()) + 2_208_988_800
    return u(seconds % (1 << 32), 4) + u(0, 4)


@pytest.mark.parametrize(
    "moment",
    [
        datetime(2026, 12, 12, tzinfo=UTC),
        datetime(2036, 3, 1, tzinfo=UTC),
        datetime(2040, 1, 1, tzinfo=UTC),
    ],
)
def test_ntp_times_after_2036_are_read(moment: datetime) -> None:
    assert decode_value(ntp(moment), "ntp") == moment.timestamp()  # type: ignore[no-untyped-call]


def test_ipv6_text_is_the_same_as_ipaddress_gives() -> None:
    samples = [os.urandom(16) for _ in range(5_000)]
    samples += [
        bytes(10) + b"\xff\xff" + os.urandom(4),
        bytes(12) + os.urandom(4),
        bytes(16),
        bytes(15) + b"\x01",
    ]
    for raw in samples:
        assert decode_value(raw, "ipv6") == str(ipaddress.IPv6Address(raw))  # type: ignore[no-untyped-call]


# --- N-7: health counts a subscription's own exporters only -------------------


async def test_another_subscriptions_exporter_gaps_are_not_this_ones(udp_port: int) -> None:
    import asyncio  # noqa: PLC0415

    import aio_syslog_netflow as asnf  # noqa: PLC0415
    from aio_syslog_netflow._health import HealthProblem  # noqa: PLC0415
    from aio_syslog_netflow._listener import Listener  # noqa: PLC0415

    from .conftest import send_udp  # noqa: PLC0415
    from .netflow import teaching_exports, v5_export, v5_record  # noqa: PLC0415
    from .test_hub_udp import until  # noqa: PLC0415

    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, asnf.Payload.NETFLOW)
    listener = Listener(spec, loop=asyncio.get_running_loop())
    await listener.start()
    got: list[object] = []
    quiet = asnf.Subscription("quiet", ("127.0.0.2",), got.append)
    noisy = asnf.Subscription("noisy", ("127.0.0.1",), got.append)
    quiet_member = listener.add(quiet, quiet.validate())
    noisy_member = listener.add(noisy, noisy.validate())
    try:
        exports, sequence = teaching_exports()
        # Ten flows go missing after the exporter's numbering is learned.
        send_udp(udp_port, *exports, v5_export([v5_record()] * 2, sequence=sequence + 10))
        await until(lambda: listener.stats()["flows_missing"] == 10)
        assert HealthProblem.FLOWS_MISSING in listener.health(noisy_member, closed=False).problems
        assert (
            HealthProblem.FLOWS_MISSING not in listener.health(quiet_member, closed=False).problems
        )
    finally:
        await listener.close()


def test_a_clock_step_moves_what_options_said_too() -> None:
    decoder = TemplateDecoder()
    parse(decoder, rate_options(100))
    # The wall clock was set a day forward: nothing aged by the step.
    decoder.shift(MAX_OPTIONS_AGE)
    decoder.expire(RECEIVED + MAX_OPTIONS_AGE + 60)
    assert decoder.contexts_expired == 0
    assert parse(decoder, PLAIN).records[0].sampling_rate == 100
