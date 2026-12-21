"""What a consumer asks for: a listener, and its own subscription on it.

Kept apart on purpose. A :class:`ListenerSpec` says how a port is bound
and is shared by every consumer of that port; a :class:`Subscription`
says what one consumer wants from it. Two consumers that agree on the
spec share the listener; two that disagree get a
:class:`~aio_syslog_netflow.errors.ListenerConflictError` instead of
silently changing each other's port.

Both are immutable and can be validated without a running listener, so
a config flow can check user input before anything is bound.
"""

from __future__ import annotations

import codecs
import inspect
import re
from collections.abc import Callable, Iterable
from dataclasses import KW_ONLY, dataclass
from datetime import tzinfo
from enum import StrEnum
from ipaddress import ip_address

from . import parsers
from ._allowlist import Allowlist
from ._batch import Batch, FlowBatch
from ._names import Severity
from ._netflow.decoder import SUPPORTED_VERSIONS
from ._syslog.framing import MAX_MESSAGE
from ._tls import TlsSettings
from ._transport import Transport
from .errors import ConfigError
from .parsers import _PARSERS

#: The callback of a syslog subscription, and of a NetFlow one. Defined
#: at run time, so that typing.get_type_hints(Subscription) works.
type OnBatch = Callable[[Batch], object]
type OnFlows = Callable[[FlowBatch], object]

#: Ports below this need privileges on most systems.
_PRIVILEGED_BELOW = 1024
#: ListenerSpec.max_connections: the default, and the most it may be.
#: Each connection may hold about a third of a MiB (one read and a frame).
DEFAULT_CONNECTIONS = 32
MAX_CONNECTIONS_LIMIT = 1024
#: Bounds of ListenerSpec.max_message: RFC 5424's least, and 64 KiB.
MIN_MESSAGE_LIMIT = 2048
MAX_MESSAGE_LIMIT = 65536
#: Bounds of ``Subscription.silent_after``, in seconds: below a minute the
#: maintenance turn (30 s) is too coarse, above a day it says little.
MIN_SILENT_AFTER = 60.0
MAX_SILENT_AFTER = 86_400.0


class Payload(StrEnum):
    """What a listener receives. One payload per port."""

    SYSLOG = "syslog"
    NETFLOW = "netflow"


@dataclass(frozen=True, slots=True)
class ListenerSpec:
    """How a port is bound. Equal specs share one listener.

    ``bind`` is the local address; ``None`` binds every address, IPv6 and
    IPv4 alike where the host has IPv6. An explicit address binds that
    family only: ``"::"`` accepts IPv6 senders alone, ``"0.0.0.0"`` IPv4
    senders alone. ``tls`` is required for
    :attr:`Transport.TLS` and refused for the others.

    ``max_message`` is the largest syslog message in bytes, 2,048 (the
    least RFC 5424 asks receivers to take) to 65,536; longer ones are cut
    to it on TCP and TLS and dropped on UDP (``oversize``). None means
    the default, 8,192, and 8,192 is stored as None, so the two never
    conflict. NetFlow has its own limit and refuses it.

    ``max_connections`` is the most TCP or TLS connections open at once,
    1 to 1,024; None (and 32) means the default, 32. Each sender may hold
    at most 4 of them. UDP refuses it.
    """

    transport: Transport
    port: int
    payload: Payload = Payload.SYSLOG
    _: KW_ONLY
    bind: str | None = None
    tls: TlsSettings | None = None
    max_message: int | None = None
    max_connections: int | None = None

    def __post_init__(self) -> None:
        # Config entries store strings: "udp" is taken for Transport.UDP.
        for name, kind in (("transport", Transport), ("payload", Payload)):
            value = getattr(self, name)
            if isinstance(value, str) and not isinstance(value, kind):
                try:
                    object.__setattr__(self, name, kind(value))
                except ValueError:
                    pass  # validate() names the field
        if type(self.max_connections) is int and self.max_connections == DEFAULT_CONNECTIONS:
            object.__setattr__(self, "max_connections", None)
        # The default written out is the default: no conflict with None.
        if (
            self.payload is Payload.SYSLOG
            and type(self.max_message) is int
            and self.max_message == MAX_MESSAGE
        ):
            object.__setattr__(self, "max_message", None)
        # "0::1" and "::1" are one address and must share one listener.
        if isinstance(self.bind, str):
            try:
                object.__setattr__(self, "bind", str(ip_address(self.bind)))
            except ValueError:
                pass  # validate() names the field

    def validate(self) -> None:
        """Raise :class:`ConfigError` naming the first invalid field."""
        if not isinstance(self.transport, Transport):
            raise ConfigError("transport", f"{self.transport!r} is not one of udp, tcp, tls")
        if not isinstance(self.payload, Payload):
            raise ConfigError("payload", f"{self.payload!r} is not one of syslog, netflow")
        if self.payload is Payload.NETFLOW and self.transport is not Transport.UDP:
            raise ConfigError("transport", "NetFlow is received over UDP only")
        if self.transport is Transport.TLS:
            if not isinstance(self.tls, TlsSettings):
                raise ConfigError("tls", "a TLS port needs TlsSettings (certificate and key)")
            self.tls.validate()
        elif self.tls is not None:
            raise ConfigError(
                "tls", f"TLS settings are for TLS ports, not {self.transport.upper()}"
            )
        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise ConfigError("port", f"{self.port!r} is not a port number")
        if not 1 <= self.port <= 65535:
            raise ConfigError("port", f"{self.port} is not between 1 and 65535")
        if self.bind is not None:
            try:
                ip_address(self.bind)
            except ValueError:
                raise ConfigError("bind", f"{self.bind!r} is not an IP address") from None
        if self.max_message is not None:
            if self.payload is Payload.NETFLOW:
                raise ConfigError("max_message", "is for syslog; NetFlow has its own limit")
            if isinstance(self.max_message, bool) or not isinstance(self.max_message, int):
                raise ConfigError("max_message", f"{self.max_message!r} is not a number of bytes")
            if not MIN_MESSAGE_LIMIT <= self.max_message <= MAX_MESSAGE_LIMIT:
                raise ConfigError(
                    "max_message",
                    f"{self.max_message} is not between {MIN_MESSAGE_LIMIT} and "
                    f"{MAX_MESSAGE_LIMIT} bytes",
                )
        if self.max_connections is not None:
            if self.transport is Transport.UDP:
                raise ConfigError("max_connections", "is for TCP and TLS; UDP has no connections")
            if isinstance(self.max_connections, bool) or not isinstance(self.max_connections, int):
                raise ConfigError(
                    "max_connections", f"{self.max_connections!r} is not a number of connections"
                )
            if not 1 <= self.max_connections <= MAX_CONNECTIONS_LIMIT:
                raise ConfigError(
                    "max_connections",
                    f"{self.max_connections} is not between 1 and {MAX_CONNECTIONS_LIMIT}",
                )

    @property
    def connection_limit(self) -> int:
        """The most TCP or TLS connections open at once on the port."""
        return DEFAULT_CONNECTIONS if self.max_connections is None else self.max_connections

    @property
    def message_limit(self) -> int:
        """The largest syslog message taken, in bytes."""
        return MAX_MESSAGE if self.max_message is None else self.max_message

    @property
    def privileged(self) -> bool:
        """Whether binding the port usually needs root or a capability."""
        return self.port < _PRIVILEGED_BELOW


@dataclass(frozen=True, slots=True, init=False)
class NetFlowFilter:
    """Which NetFlow exports a subscription wants. ``versions`` defaults to 5."""

    versions: frozenset[int]

    def __init__(self, versions: Iterable[int] = (5,)) -> None:
        try:
            object.__setattr__(self, "versions", frozenset(versions))
        except TypeError:
            raise ConfigError("netflow", f"{versions!r} is not a list of versions") from None

    def validate(self) -> None:
        """Raise :class:`ConfigError` if a version cannot be decoded."""
        if not self.versions:
            raise ConfigError("netflow", "at least one NetFlow version is required")
        for version in sorted(self.versions, key=repr):
            if type(version) is not int or version not in SUPPORTED_VERSIONS:
                raise ConfigError("netflow", f"NetFlow version {version!r} is not supported")


#: What a legacy codec must read as itself: every ASCII byte alone, and
#: the escapes that stateful or escaping codecs (unicode_escape, ISO-2022,
#: HZ, UTF-7) would turn into something else.
_ASCII_PROBES = (
    *(bytes([byte]) for byte in range(128)),
    b"\\x41\\u0041\\N{BEL}\\n",
    b"\x1b$B\x1b(B\x1b$)C",
    b"~{~}+-+AGE-",
)
_SURROGATE = re.compile("[\ud800-\udfff]")
#: What a legacy codec must decode with U+FFFD and without raising.
_NON_ASCII_PROBE = bytes(range(128, 256)) + b"\xff\xfe\x80"


def _check_encoding(name: object) -> None:
    """Raise :class:`ConfigError` unless ``name`` is a codec that reads
    ASCII as ASCII, never raises with ``errors="replace"`` and never
    produces lone surrogates: decoding must keep decode_syslog's promise
    never to raise for bad input, and its result must be storable text."""
    if not isinstance(name, str):
        raise ConfigError("legacy_encoding", f"{name!r} is not the name of a codec")
    try:
        codec = codecs.lookup(name)
    except LookupError:
        raise ConfigError("legacy_encoding", f"{name!r} is not a known codec") from None
    try:
        compatible = (
            codec._is_text_encoding  # bytes-to-bytes codecs (hex, zlib) are not
            and all(codec.decode(probe)[0] == probe.decode("ascii") for probe in _ASCII_PROBES)
            and not _SURROGATE.search(codec.decode(_NON_ASCII_PROBE, "replace")[0])
        )
    except Exception:  # noqa: BLE001 -- any failure means unusable, whatever the codec raised
        compatible = False
    if not compatible:
        raise ConfigError("legacy_encoding", f"{name!r} is not an ASCII-compatible text codec")


#: What a NetFlow subscription gets without a filter of its own.
DEFAULT_NETFLOW = NetFlowFilter()


@dataclass(frozen=True, slots=True, init=False)
class Subscription:
    """What one consumer wants from a listener.

    ``owner`` names the consumer in conflicts and statistics, e.g. the
    integration's domain. ``sources`` are the addresses and networks it
    accepts; nothing else reaches it, and nothing at all is decoded for a
    sender no subscription accepts.

    ``max_severity`` delivers only messages at least that severe (0 is
    emergency, 7 debug), given as a :class:`Severity` or a plain int,
    which is stored as a :class:`Severity`; ``None`` delivers all. A message without PRI has
    no severity and is delivered only if ``include_no_pri`` is set.

    ``timezone`` is the zone RFC 3164 timestamps are read in, which carry
    none of their own; ``None`` means the host's local time.

    ``keep_raw`` keeps the text after PRI, cut to 1 KiB, in each message.

    ``strip_control`` cleans message text for display: terminal escape
    sequences (colours, cursor moves, window titles) are removed, and
    every other control character but tab becomes U+FFFD, in every field,
    as do invisible Unicode characters that change how text reads
    (bidirectional controls, zero-width space, line separators).
    Off by default, so that what the sender sent is delivered as sent.

    ``legacy_encoding`` is the character set of senders that do not send
    UTF-8, such as older devices writing ``cp1252`` or ``latin-1``.
    Messages that are valid UTF-8 are always read as UTF-8; only the
    others are decoded in this codec. ``None`` replaces their invalid
    bytes with U+FFFD. The codec must be ASCII-compatible, since the
    syslog header is ASCII.

    ``parser`` reads device lines into ``fields``: see
    :mod:`aio_syslog_netflow.parsers`, e.g. ``parsers.SOPHOS_SFOS`` or
    ``parsers.PF_FILTERLOG``.

    ``silent_after`` (seconds, 60 to 86,400) makes silence a health
    problem: ``silent`` (failing) when nothing came from any sender for
    that long, ``sender_silent`` (degraded) when some senders that sent
    before have been quiet for that long. For every kind of port. A sender
    that sends only now and then needs a value above its usual pause.

    The options above, but ``silent_after``, are for syslog. A subscription to a NetFlow port
    leaves them as they are and may pass ``netflow``, a
    :class:`NetFlowFilter`.

    The callback depends on the port: ``on_batch`` receives each
    :class:`~aio_syslog_netflow.Batch` of a syslog port, ``on_flows``
    each :class:`~aio_syslog_netflow.FlowBatch` of a NetFlow port. Give
    the one that fits the port; the other is refused when subscribing,
    and type checkers see which batch a function gets.
    """

    owner: str
    sources: tuple[str, ...]
    on_batch: OnBatch | None
    on_flows: OnFlows | None
    max_severity: Severity | None = None
    include_no_pri: bool = True
    timezone: tzinfo | None = None
    keep_raw: bool = False
    legacy_encoding: str | None = None
    netflow: NetFlowFilter | None = None
    strip_control: bool = False
    parser: parsers.Parser | None = None
    silent_after: float | None = None

    def __init__(
        self,
        owner: str,
        sources: Iterable[str],
        on_batch: OnBatch | None = None,
        *,
        on_flows: OnFlows | None = None,
        max_severity: Severity | int | None = None,
        include_no_pri: bool = True,
        timezone: tzinfo | None = None,
        keep_raw: bool = False,
        legacy_encoding: str | None = None,
        netflow: NetFlowFilter | None = None,
        strip_control: bool = False,
        parser: parsers.Parser | None = None,
        silent_after: float | None = None,
    ) -> None:
        if isinstance(sources, str | bytes):
            raise ConfigError("sources", "expected a list of addresses, not a single string")
        object.__setattr__(self, "owner", owner)
        object.__setattr__(self, "sources", tuple(sources))
        object.__setattr__(self, "on_batch", on_batch)
        object.__setattr__(self, "on_flows", on_flows)
        object.__setattr__(self, "max_severity", max_severity)
        # A plain 0 to 7 becomes a Severity, as in EventRule; anything
        # else stays as given and validate() names the field.
        if isinstance(max_severity, int) and not isinstance(max_severity, bool | Severity):
            try:
                object.__setattr__(self, "max_severity", Severity(max_severity))
            except ValueError:
                pass
        object.__setattr__(self, "include_no_pri", include_no_pri)
        object.__setattr__(self, "timezone", timezone)
        object.__setattr__(self, "keep_raw", keep_raw)
        object.__setattr__(self, "legacy_encoding", legacy_encoding)
        object.__setattr__(self, "netflow", netflow)
        object.__setattr__(self, "strip_control", strip_control)
        object.__setattr__(self, "parser", parser)
        object.__setattr__(self, "silent_after", silent_after)

    def validate(self) -> None:
        """Raise :class:`ConfigError` naming the first invalid field."""
        self._allowlist()

    def _allowlist(self) -> Allowlist:
        """Validate, as :meth:`validate`, and return the allowlist built
        from ``sources``.
        """
        if not isinstance(self.owner, str) or not self.owner.strip():
            raise ConfigError("owner", "a non-empty name is required")
        allowlist = Allowlist(self.sources, field="sources")
        if self.on_batch is None and self.on_flows is None:
            raise ConfigError(
                "on_batch", "a callback is required: on_batch for syslog, on_flows for NetFlow"
            )
        if self.on_batch is not None and self.on_flows is not None:
            raise ConfigError("on_flows", "give on_batch or on_flows, not both")
        name, callback = (
            ("on_batch", self.on_batch)
            if self.on_batch is not None
            else ("on_flows", self.on_flows)
        )
        if not callable(callback):
            raise ConfigError(name, "a callable is required")
        if inspect.iscoroutinefunction(callback) or inspect.iscoroutinefunction(
            getattr(callback, "__call__", None)  # noqa: B004 -- a class with async __call__
        ):
            raise ConfigError(
                name,
                "must be a plain function: it runs in the event loop and is never awaited",
            )
        # __init__ made every int from 0 to 7 a Severity; what is left is wrong.
        if self.max_severity is not None and not isinstance(self.max_severity, Severity):
            raise ConfigError("max_severity", f"{self.max_severity!r} is not between 0 and 7")
        for name in ("include_no_pri", "keep_raw", "strip_control"):
            # A truthy string such as "false" would quietly mean True.
            if not isinstance(getattr(self, name), bool):
                raise ConfigError(name, f"{getattr(self, name)!r} is not True or False")
        if self.timezone is not None and not isinstance(self.timezone, tzinfo):
            raise ConfigError("timezone", f"{self.timezone!r} is not a tzinfo")
        if self.legacy_encoding is not None:
            _check_encoding(self.legacy_encoding)
        if self.parser is not None and not any(self.parser is known for known in _PARSERS):
            raise ConfigError("parser", f"{self.parser!r} is not one of aio_syslog_netflow.parsers")
        if self.silent_after is not None and (
            isinstance(self.silent_after, bool)
            or not isinstance(self.silent_after, int | float)
            or not MIN_SILENT_AFTER <= self.silent_after <= MAX_SILENT_AFTER
        ):
            raise ConfigError(
                "silent_after",
                f"{self.silent_after!r} is not between {MIN_SILENT_AFTER:.0f} and "
                f"{MAX_SILENT_AFTER:.0f} seconds",
            )
        if self.netflow is not None:
            if not isinstance(self.netflow, NetFlowFilter):
                raise ConfigError("netflow", f"{self.netflow!r} is not a NetFlowFilter")
            self.netflow.validate()
        return allowlist

    def _check_payload(self, payload: Payload) -> None:
        """Raise :class:`ConfigError` for an option the port's payload has no use for.

        A setting that would be ignored silently is a mistake the
        consumer should hear about.
        """
        if payload is Payload.SYSLOG:
            if self.on_batch is None:
                raise ConfigError("on_flows", "is for NetFlow ports; a syslog port calls on_batch")
            if self.netflow is not None:
                raise ConfigError("netflow", "applies to NetFlow ports only")
            return
        if self.on_flows is None:
            raise ConfigError(
                "on_batch", "is for syslog ports; give a NetFlow callback as on_flows=..."
            )
        for name, default in (
            ("max_severity", None),
            ("include_no_pri", True),
            ("timezone", None),
            ("keep_raw", False),
            ("legacy_encoding", None),
            ("strip_control", False),
            ("parser", None),
        ):
            if getattr(self, name) != default:
                raise ConfigError(name, "applies to syslog ports only")

    @property
    def _versions(self) -> frozenset[int]:
        """The NetFlow versions this subscription wants."""
        return (self.netflow or DEFAULT_NETFLOW).versions

    def _wants(self, severity: int | None) -> bool:
        """Whether the severity filter lets a message of ``severity`` through."""
        if severity is None:
            return self.include_no_pri
        return self.max_severity is None or severity <= self.max_severity
