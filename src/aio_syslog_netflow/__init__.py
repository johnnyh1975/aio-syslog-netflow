"""Async Syslog and NetFlow receiver, shareable by several consumers.

One listener per port serves every consumer in the process; each consumer
receives only what its senders send. Nothing here depends on Home
Assistant, and the package has no runtime dependencies.

Recommended import::

    import aio_syslog_netflow as asnf

The public API is what ``__all__`` lists. Everything else is private and
may change in any release.
"""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError as _PackageNotFoundError
from importlib.metadata import version as _version

try:
    __version__: str = _version("aio-syslog-netflow")
except _PackageNotFoundError:  # pragma: no cover - only when run from a bare source tree
    __version__ = "0.0.0"

from ._syslog.message import Format, SyslogMessage
from ._transport import Transport
from .errors import (
    AddressNotAvailableError,
    AioSyslogNetflowError,
    BindError,
    ConfigError,
    ListenerConflictError,
    ParseError,
    PermissionDeniedError,
    PortInUseError,
)

__all__ = [
    "AddressNotAvailableError",
    "AioSyslogNetflowError",
    "BindError",
    "ConfigError",
    "Format",
    "ListenerConflictError",
    "ParseError",
    "PermissionDeniedError",
    "PortInUseError",
    "SyslogMessage",
    "Transport",
    "__version__",
]
