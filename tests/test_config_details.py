"""Exact messages, boundaries and helpers that a config flow or a log reader
relies on. Written to close gaps the mutation test of M1 found."""

from __future__ import annotations

import asyncio
import socket
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _bind
from aio_syslog_netflow._kernel import parse_drops, read_drops
from aio_syslog_netflow._localtime import LOCAL_TIME

from .test_hub_udp import Collector, sub, udp


def _noop(batch: asnf.Batch) -> None:
    """A callback that does nothing."""


async def _async_noop(batch: asnf.Batch) -> None:
    """A coroutine function, which a subscription refuses."""


# --- ListenerSpec ------------------------------------------------------------


@pytest.mark.parametrize("port", [1, 65535])
def test_the_first_and_last_port_are_valid(port: int) -> None:
    asnf.ListenerSpec(asnf.Transport.UDP, port).validate()


@pytest.mark.parametrize("port", [0, 65536])
def test_ports_just_outside_the_range_are_refused(port: int) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.ListenerSpec(asnf.Transport.UDP, port).validate()
    assert (caught.value.field, caught.value.message) == (
        "port",
        f"{port} is not between 1 and 65535",
    )


def test_netflow_over_tcp_is_refused_with_its_own_message() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.ListenerSpec(asnf.Transport.TCP, 2055, asnf.Payload.NETFLOW).validate()
    assert (caught.value.field, caught.value.message) == (
        "transport",
        "NetFlow is received over UDP only",
    )


# --- Subscription ------------------------------------------------------------


def test_a_single_string_as_sources_names_the_field() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("test", "192.0.2.1", _noop)
    assert (caught.value.field, caught.value.message) == (
        "sources",
        "expected a list of addresses, not a single string",
    )


@pytest.mark.parametrize(
    ("subscription", "field", "message"),
    [
        (asnf.Subscription(" ", ["192.0.2.1"], _noop), "owner", "a non-empty name is required"),
        (
            asnf.Subscription("test", ["192.0.2.1"], "nope"),  # type: ignore[arg-type]
            "on_batch",
            "a callable is required",
        ),
        (
            asnf.Subscription("test", ["192.0.2.1"], _async_noop),
            "on_batch",
            "must be a plain function: it runs in the event loop and is never awaited",
        ),
    ],
)
def test_invalid_subscriptions_say_why(
    subscription: asnf.Subscription, field: str, message: str
) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        subscription.validate()
    assert (caught.value.field, caught.value.message) == (field, message)


def test_an_invalid_source_names_the_sources_field() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("test", ["not-an-address"], _noop).validate()
    assert caught.value.field == "sources"


def test_the_least_severe_level_is_valid() -> None:
    asnf.Subscription("test", ["192.0.2.1"], _noop, max_severity=7).validate()


@pytest.mark.parametrize(
    "name", ["cp1252", "latin-1", "ISO-8859-15", "utf-8", "koi8-r", "gbk", "shift_jis", "big5"]
)
def test_ascii_compatible_codecs_are_valid(name: str) -> None:
    asnf.Subscription("test", ["192.0.2.1"], _noop, legacy_encoding=name).validate()


@pytest.mark.parametrize(
    ("name", "message"),
    [
        (1252, "1252 is not the name of a codec"),
        ("klingon", "'klingon' is not a known codec"),
        ("utf-16", "'utf-16' is not an ASCII-compatible text codec"),
        ("utf-7", "'utf-7' is not an ASCII-compatible text codec"),
        ("cp037", "'cp037' is not an ASCII-compatible text codec"),
        ("hex", "'hex' is not an ASCII-compatible text codec"),
        ("rot13", "'rot13' is not an ASCII-compatible text codec"),
        # Raise with errors="replace", so a message would be lost.
        ("idna", "'idna' is not an ASCII-compatible text codec"),
        ("undefined", "'undefined' is not an ASCII-compatible text codec"),
        # Turn the sender's backslashes into control characters or surrogates.
        ("unicode_escape", "'unicode_escape' is not an ASCII-compatible text codec"),
        ("raw_unicode_escape", "'raw_unicode_escape' is not an ASCII-compatible text codec"),
        # Stateful: escape sequences switch the meaning of what follows.
        ("iso2022_jp", "'iso2022_jp' is not an ASCII-compatible text codec"),
        ("hz", "'hz' is not an ASCII-compatible text codec"),
        ("punycode", "'punycode' is not an ASCII-compatible text codec"),
        # Bytes-to-bytes codecs whose errors are not ValueError.
        ("bz2_codec", "'bz2_codec' is not an ASCII-compatible text codec"),
        ("zlib_codec", "'zlib_codec' is not an ASCII-compatible text codec"),
    ],
)
def test_other_codecs_are_refused(name: object, message: str) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("test", ["192.0.2.1"], _noop, legacy_encoding=name).validate()  # type: ignore[arg-type]
    assert (caught.value.field, caught.value.message) == ("legacy_encoding", message)


def test_raw_text_is_not_kept_by_default() -> None:
    assert asnf.Subscription("test", ["192.0.2.1"], _noop).keep_raw is False


# --- hub -----------------------------------------------------------------------


async def test_a_conflict_names_every_owner(udp_port: int) -> None:
    hub = asnf.get_hub()
    first = await hub.subscribe(udp(udp_port), sub(Collector(), owner="alpha"))
    second = await hub.subscribe(udp(udp_port), sub(Collector(), owner="beta"))
    try:
        other = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")
        with pytest.raises(asnf.ListenerConflictError) as caught:
            await hub.subscribe(other, sub(Collector(), owner="gamma"))
        assert str(caught.value) == (
            f"UDP port {udp_port} is already used with other settings by alpha, beta"
        )
        assert caught.value.owners == ("alpha", "beta")
    finally:
        await first.close()
        await second.close()


async def test_a_port_that_is_being_released_takes_new_settings(udp_port: int) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(udp(udp_port), sub(Collector()))
    other = asnf.ListenerSpec(asnf.Transport.UDP, udp_port, bind="127.0.0.1")
    # The subscription has left, the port is not released yet: the
    # listener it leaves behind is closed, not reported as a conflict.
    closing = asyncio.create_task(handle.close(flush=False))
    await asyncio.sleep(0)
    second = await hub.subscribe(other, sub(Collector(), owner="b"))
    try:
        await closing
        assert second.spec == other
        assert [entry["owners"] for entry in hub.listeners()] == [["b"]]
    finally:
        await second.close()


async def test_a_second_close_waits_for_the_first(udp_port: int) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(udp(udp_port), sub(Collector()))
    first = asyncio.create_task(handle.close())
    await asyncio.sleep(0)
    await handle.close()
    assert hub.listeners() == []
    await first


async def test_updating_a_handle_names_the_problem(udp_port: int) -> None:
    got = Collector()
    handle = await asnf.get_hub().subscribe(udp(udp_port), sub(got))
    try:
        with pytest.raises(asnf.ConfigError) as caught:
            handle.update(sub(got, owner="someone else"))
        assert (caught.value.field, caught.value.message) == (
            "owner",
            "cannot change; close and subscribe again",
        )
    finally:
        await handle.close()
    with pytest.raises(asnf.ConfigError) as caught:
        handle.update(sub(got))
    assert (caught.value.field, caught.value.message) == ("subscription", "is closed")


# --- binding -----------------------------------------------------------------


def test_a_bind_error_names_the_address(udp_port: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as taken:
        taken.bind(("127.0.0.1", udp_port))
        with pytest.raises(asnf.PortInUseError) as caught:
            _bind.bind_socket(socket.SOCK_DGRAM, udp_port, "127.0.0.1")
    assert str(caught.value) == f"port {udp_port} is already in use (127.0.0.1)"


# --- kernel drops ------------------------------------------------------------

_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode ref pointer drops\n"
)
_SOCKET = "1: 0100007F:13C4 00000000:0000 07 00000000:00000000 00:00000000 00000000 0 0 4711 2 0"


def test_a_line_without_the_drops_column_is_skipped() -> None:
    # Twelve columns: the inode is there, the drops column is not.
    assert parse_drops(_HEADER + _SOCKET + "\n", 4711) is None


def test_a_stray_byte_in_the_table_does_not_hide_the_drops(tmp_path: Path) -> None:
    table = tmp_path / "udp"
    table.write_bytes(_HEADER.encode() + b"\xff\n" + _SOCKET.encode() + b" 9\n")
    assert read_drops(4711, (table,)) == 9


# --- local time --------------------------------------------------------------


@pytest.fixture
def berlin(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    yield
    monkeypatch.delenv("TZ")
    time.tzset()


@pytest.mark.usefixtures("berlin")
def test_converting_to_local_time_keeps_the_microseconds() -> None:
    instant = datetime(2026, 7, 15, 10, 0, 0, 123456, tzinfo=UTC)
    local = instant.astimezone(LOCAL_TIME)
    assert (local.hour, local.microsecond) == (12, 123456)


@pytest.mark.usefixtures("berlin")
def test_a_wall_time_the_clocks_skip_is_read_as_summer_time() -> None:
    # 02:30 on the last Sunday of March does not exist in Berlin; the C
    # library reads it as 03:30 summer time when left to decide.
    skipped = datetime(2026, 3, 29, 2, 30, tzinfo=LOCAL_TIME)
    assert skipped.utcoffset() == timedelta(hours=2)


@pytest.mark.parametrize("name", ["include_no_pri", "keep_raw"])
@pytest.mark.parametrize("value", ["false", 0, 1, None])
def test_switches_must_be_bools(name: str, value: object) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("test", ["192.0.2.1"], _noop, **{name: value}).validate()  # type: ignore[arg-type]
    assert (caught.value.field, caught.value.message) == (name, f"{value!r} is not True or False")
