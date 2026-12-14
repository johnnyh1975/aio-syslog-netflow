"""Validation of ListenerSpec and Subscription, and of binding errors."""

from __future__ import annotations

import errno
import socket
from datetime import UTC
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _bind


def _noop(batch: asnf.Batch) -> None:
    """A callback that does nothing."""


@pytest.mark.parametrize(
    ("changes", "field", "reason"),
    [
        ({"transport": "smtp"}, "transport", "not one of udp, tcp"),
        ({"payload": "snmp"}, "payload", "not one of syslog, netflow"),
        (
            {"payload": asnf.Payload.NETFLOW, "transport": asnf.Transport.TCP},
            "transport",
            "NetFlow is received over UDP only",
        ),
        ({"port": True}, "port", "not a port number"),
        ({"port": "514"}, "port", "not a port number"),
        ({"port": 70000}, "port", "not between 1 and 65535"),
        ({"bind": "localhost"}, "bind", "not an IP address"),
        ({"max_message": 2047}, "max_message", "not between 2048 and 65536 bytes"),
        ({"max_message": 65537}, "max_message", "not between 2048 and 65536 bytes"),
        ({"max_message": True}, "max_message", "not a number of bytes"),
        ({"max_message": "8k"}, "max_message", "not a number of bytes"),
        ({"transport": "tcp", "max_connections": 0}, "max_connections", "not between 1 and 1024"),
        (
            {"transport": "tcp", "max_connections": 1025},
            "max_connections",
            "not between 1 and 1024",
        ),
        (
            {"transport": "tcp", "max_connections": True},
            "max_connections",
            "not a number of connections",
        ),
        (
            {"transport": "tcp", "max_connections": 2.0},
            "max_connections",
            "not a number of connections",
        ),
        (
            {"transport": asnf.Transport.UDP, "max_connections": 8},
            "max_connections",
            "UDP has no connections",
        ),
        (
            {"payload": asnf.Payload.NETFLOW, "max_message": 4096},
            "max_message",
            "NetFlow has its own limit",
        ),
    ],
)
def test_invalid_listener_specs_name_the_field(
    changes: dict[str, Any], field: str, reason: str
) -> None:
    values: dict[str, Any] = {"transport": asnf.Transport.UDP, "port": 5140}
    values.update(changes)
    with pytest.raises(asnf.ConfigError, match=reason) as caught:
        asnf.ListenerSpec(**values).validate()
    assert caught.value.field == field


def test_message_limit_defaults_to_8_kib_and_takes_the_bounds() -> None:
    assert asnf.ListenerSpec(asnf.Transport.TCP, 5140).message_limit == 8192
    for limit in (2048, 65536):
        spec = asnf.ListenerSpec(asnf.Transport.TCP, 5140, max_message=limit)
        spec.validate()
        assert spec.message_limit == limit
    assert asnf.ListenerSpec(asnf.Transport.TCP, 5140) != asnf.ListenerSpec(
        asnf.Transport.TCP, 5140, max_message=4096
    )


def test_connection_limit_defaults_to_32_and_takes_the_bounds() -> None:
    assert asnf.ListenerSpec(asnf.Transport.TCP, 5140).connection_limit == 32
    for limit in (1, 1024):
        spec = asnf.ListenerSpec(asnf.Transport.TCP, 5140, max_connections=limit)
        spec.validate()
        assert spec.connection_limit == limit
    written = asnf.ListenerSpec(asnf.Transport.TCP, 5140, max_connections=32)
    assert written == asnf.ListenerSpec(asnf.Transport.TCP, 5140)
    assert written.max_connections is None


def test_the_default_limit_written_out_is_the_default() -> None:
    plain = asnf.ListenerSpec(asnf.Transport.TCP, 5140)
    written = asnf.ListenerSpec(asnf.Transport.TCP, 5140, max_message=8192)
    assert written == plain
    assert written.max_message is None
    assert hash(written) == hash(plain)
    # From a config entry, with the payload as a string, too.
    assert asnf.ListenerSpec("tcp", 5140, "syslog", max_message=8192) == plain  # type: ignore[arg-type]
    # NetFlow keeps it, so validate() still refuses it.
    netflow = asnf.ListenerSpec(asnf.Transport.UDP, 2055, asnf.Payload.NETFLOW, max_message=8192)
    with pytest.raises(asnf.ConfigError):
        netflow.validate()


def test_valid_spec_and_privileged_ports() -> None:
    asnf.ListenerSpec(asnf.Transport.TCP, 514, bind="::1").validate()
    assert asnf.ListenerSpec(asnf.Transport.UDP, 514).privileged
    assert not asnf.ListenerSpec(asnf.Transport.UDP, 5140).privileged


@pytest.mark.parametrize(
    ("changes", "field"),
    [
        ({"owner": " "}, "owner"),
        ({"owner": None}, "owner"),
        ({"sources": []}, "sources"),
        ({"on_batch": "not callable"}, "on_batch"),
        ({"max_severity": 8}, "max_severity"),
        ({"max_severity": -1}, "max_severity"),
        ({"max_severity": True}, "max_severity"),
        ({"max_severity": "3"}, "max_severity"),
        ({"timezone": "Europe/Berlin"}, "timezone"),
    ],
)
def test_invalid_subscriptions_name_the_field(changes: dict[str, Any], field: str) -> None:
    values: dict[str, Any] = {"owner": "test", "sources": ["192.0.2.1"], "on_batch": _noop}
    values.update(changes)
    owner, sources, on_batch = values.pop("owner"), values.pop("sources"), values.pop("on_batch")
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription(owner, sources, on_batch, **values).validate()
    assert caught.value.field == field


def test_a_single_string_as_sources_is_refused_at_once() -> None:
    with pytest.raises(asnf.ConfigError, match="not a single string"):
        asnf.Subscription("test", "192.0.2.1", _noop)


def test_subscriptions_compare_with_their_callback() -> None:
    first = asnf.Subscription("test", ["192.0.2.1"], _noop, timezone=UTC)
    same = asnf.Subscription("test", ("192.0.2.1",), _noop, timezone=UTC)
    other = asnf.Subscription("test", ("192.0.2.1",), lambda b: None, timezone=UTC)
    assert first == same
    assert first != other
    assert first.sources == ("192.0.2.1",)


def test_strings_from_a_config_entry_are_accepted() -> None:
    spec = asnf.ListenerSpec("tcp", 5140, "syslog")  # type: ignore[arg-type]
    assert (spec.transport, spec.payload) == (asnf.Transport.TCP, asnf.Payload.SYSLOG)
    assert spec == asnf.ListenerSpec(asnf.Transport.TCP, 5140)
    spec.validate()


@pytest.mark.parametrize(
    ("severity", "max_severity", "include_no_pri", "wanted"),
    [
        (3, 3, True, True),
        (4, 3, True, False),
        (7, None, True, True),
        (None, 3, True, True),
        (None, None, False, False),
    ],
)
def test_severity_filter(
    severity: int | None, max_severity: int | None, include_no_pri: bool, wanted: bool
) -> None:
    subscription = asnf.Subscription(
        "test",
        ["192.0.2.1"],
        _noop,
        max_severity=max_severity,
        include_no_pri=include_no_pri,
    )
    assert subscription._wants(severity) is wanted


def test_a_plain_int_severity_is_stored_as_a_severity() -> None:
    subscription = asnf.Subscription("test", ["192.0.2.1"], _noop, max_severity=4)
    assert subscription.max_severity is asnf.Severity.WARNING
    assert subscription == asnf.Subscription(
        "test", ["192.0.2.1"], _noop, max_severity=asnf.Severity.WARNING
    )


@pytest.mark.parametrize(
    ("code", "error"),
    [
        (errno.EADDRINUSE, asnf.PortInUseError),
        (errno.EACCES, asnf.PermissionDeniedError),
        (errno.EPERM, asnf.PermissionDeniedError),
        (errno.EADDRNOTAVAIL, asnf.AddressNotAvailableError),
        (errno.EINVAL, asnf.BindError),
    ],
)
def test_bind_errors_are_typed(code: int, error: type[asnf.BindError]) -> None:
    result = _bind._bind_error(OSError(code, "text"), 514, "0.0.0.0")
    assert type(result) is error
    assert result.port == 514
    assert "514" in str(result)


def test_explicit_bind_addresses_choose_their_family() -> None:
    assert _bind._family_and_address("127.0.0.1") == (socket.AF_INET, "127.0.0.1", False)
    assert _bind._family_and_address("::1") == (socket.AF_INET6, "::1", False)


def test_without_ipv6_every_address_means_ipv4(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "has_ipv6", False)
    assert _bind._family_and_address(None) == (socket.AF_INET, "0.0.0.0", False)


def test_ipv6_is_unusable_when_the_socket_cannot_be_made(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def refuse(*args: object, **kwargs: object) -> socket.socket:
        raise OSError(errno.EAFNOSUPPORT, "no IPv6")

    monkeypatch.setattr(socket, "has_ipv6", True)
    monkeypatch.setattr(socket, "socket", refuse)
    assert not _bind._ipv6_usable()


def test_an_ipv6_bind_without_ipv6_is_address_not_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = socket.socket

    def no_ipv6(family: int = socket.AF_INET, *args: object, **kwargs: object) -> socket.socket:
        if family == socket.AF_INET6:
            raise OSError(errno.EAFNOSUPPORT, "Address family not supported by protocol")
        return real(family, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(socket, "socket", no_ipv6)
    with pytest.raises(asnf.AddressNotAvailableError):
        _bind.bind_socket(socket.SOCK_DGRAM, 5140, "::1")


def test_the_callback_must_fit_the_port() -> None:
    def syslog(batch: asnf.Batch) -> None:
        pass

    def flows(batch: asnf.FlowBatch) -> None:
        pass

    asnf.Subscription("t", ["192.0.2.1"], syslog)._check_payload(asnf.Payload.SYSLOG)
    asnf.Subscription("t", ["192.0.2.1"], on_flows=flows)._check_payload(asnf.Payload.NETFLOW)
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("t", ["192.0.2.1"], on_flows=flows)._check_payload(asnf.Payload.SYSLOG)
    assert caught.value.field == "on_flows"
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.Subscription("t", ["192.0.2.1"], syslog)._check_payload(asnf.Payload.NETFLOW)
    assert caught.value.field == "on_batch"
    with pytest.raises(asnf.ConfigError, match="a callback is required"):
        asnf.Subscription("t", ["192.0.2.1"]).validate()
    with pytest.raises(asnf.ConfigError, match="not both"):
        asnf.Subscription("t", ["192.0.2.1"], syslog, on_flows=flows).validate()
