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
        ({"transport": "udp"}, "transport", "not one of udp, tcp"),
        ({"payload": "syslog"}, "payload", "not one of syslog, netflow"),
        ({"payload": asnf.Payload.NETFLOW}, "payload", "not supported yet"),
        ({"port": True}, "port", "not a port number"),
        ({"port": "514"}, "port", "not a port number"),
        ({"port": 70000}, "port", "not between 1 and 65535"),
        ({"bind": "localhost"}, "bind", "not an IP address"),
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


def test_subscriptions_compare_without_their_callback() -> None:
    first = asnf.Subscription("test", ["192.0.2.1"], _noop, timezone=UTC)
    second = asnf.Subscription("test", ("192.0.2.1",), lambda b: None, timezone=UTC)
    assert first == second
    assert first.sources == ("192.0.2.1",)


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
    assert subscription.wants(severity) is wanted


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
