"""Exceptions raised by the library.

Everything raised on purpose derives from :class:`AioSyslogNetflowError`,
so a consumer can catch the library's errors without catching its own.
"""

from __future__ import annotations

from typing import Any


class AioSyslogNetflowError(Exception):
    """Base class of every error this library raises on purpose."""


class ConfigError(AioSyslogNetflowError, ValueError):
    """A setting is invalid. ``field`` names it, for a config flow to show."""

    field: str
    message: str

    def __init__(self, field: str, message: str) -> None:
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message

    def __reduce__(self) -> tuple[Any, ...]:
        # Pickle and copy rebuild from the constructor's arguments.
        return (type(self), (self.field, self.message))


class ListenerConflictError(AioSyslogNetflowError):
    """A port is already in use by this process with different settings.

    ``owners`` names the subscriptions holding the port, for a repair
    message to show.
    """

    owners: tuple[str, ...]

    def __init__(self, message: str, *, owners: tuple[str, ...] = ()) -> None:
        super().__init__(message)
        self.owners = owners

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild_conflict, (str(self), self.owners))


class BindError(AioSyslogNetflowError):
    """A port could not be bound. ``port`` is the port."""

    port: int

    def __init__(self, message: str, *, port: int) -> None:
        super().__init__(message)
        self.port = port

    def __reduce__(self) -> tuple[Any, ...]:
        return (_rebuild_bind_error, (type(self), str(self), self.port))


class PortInUseError(BindError):
    """Another process, or another socket, holds the port (EADDRINUSE)."""


class PermissionDeniedError(BindError):
    """The process may not bind the port, typically one below 1024."""


class AddressNotAvailableError(BindError):
    """The bind address does not belong to this host (EADDRNOTAVAIL)."""


class TlsError(ConfigError):
    """A certificate, key, CA or revocation file that cannot be read or
    used when the port is opened or reloads it. ``field`` names the
    setting (``tls.certfile``, ``tls.keyfile``, ``tls.client_ca``,
    ``tls.crl``, ``tls.key_password``). Unlike other :class:`ConfigError`, it depends on files
    that may be fixed or renewed, so trying again later can succeed."""


class SubscriptionClosedError(AioSyslogNetflowError, RuntimeError):
    """A change to a subscription that is closed. Reading its last
    statistics, health and senders still works."""


class PayloadError(AioSyslogNetflowError, TypeError):
    """A call that does not apply to the port's payload, such as
    :meth:`~aio_syslog_netflow.SubscriptionHandle.exporters` on a syslog
    port. A mistake in the calling code, not in the settings."""


class ParseError(AioSyslogNetflowError, ValueError):
    """Input that does not follow its format. Counted, never propagated to consumers."""


class FramingError(ParseError):
    """A TCP byte stream that cannot be split into messages."""


def _rebuild_bind_error(cls: type[BindError], message: str, port: int) -> BindError:
    return cls(message, port=port)


def _rebuild_conflict(message: str, owners: tuple[str, ...]) -> ListenerConflictError:
    return ListenerConflictError(message, owners=owners)
