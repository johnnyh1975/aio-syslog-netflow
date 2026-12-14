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

from . import parsers
from ._aggregate import (
    Directions,
    FlowAggregator,
    FlowSummary,
    FlowTotals,
    FlowWindow,
    HasBytes,
    HostTotals,
    InterfaceTotals,
    NetworkPairTotals,
    NetworkTotals,
    PairTotals,
    PeerTotals,
    PortTotals,
    ProtocolTotals,
)
from ._batch import Batch, FlowBatch
from ._config import ListenerSpec, NetFlowFilter, OnBatch, OnFlows, Payload, Subscription
from ._events import Condition, Event, EventDetector, EventRule, ValueOf
from ._exporters import ExporterStats
from ._health import Health, HealthProblem, HealthStatus
from ._history import FlowChange, FlowHistory, HistoryKind, HistoryPoint, HistoryRank
from ._hub import Hub, ListenerInfo, SubscriptionHandle, get_hub
from ._losses import LossReason
from ._names import Facility, Severity, protocol_name
from ._netflow.record import ExtraValue, FlowRecord
from ._netflow.sequence import Numbering
from ._repeats import Repeat, RepeatFilter
from ._syslog.message import Format, SyslogMessage
from ._syslog.rfc5424 import StructuredData
from ._syslog_aggregate import (
    FieldValues,
    SenderTotals,
    SeverityCount,
    SyslogAggregator,
    SyslogSummary,
    SyslogWindow,
    ValueCount,
)
from ._tls import TlsPeer, TlsSettings, TlsVersion
from ._transport import Transport
from .errors import (
    AddressNotAvailableError,
    AioSyslogNetflowError,
    BindError,
    ConfigError,
    ListenerConflictError,
    PayloadError,
    PermissionDeniedError,
    PortInUseError,
    SubscriptionClosedError,
    TlsError,
)

__all__ = [
    "AddressNotAvailableError",
    "AioSyslogNetflowError",
    "Batch",
    "BindError",
    "Condition",
    "ConfigError",
    "Directions",
    "Event",
    "EventDetector",
    "EventRule",
    "ExporterStats",
    "ExtraValue",
    "Facility",
    "FieldValues",
    "FlowAggregator",
    "FlowBatch",
    "FlowChange",
    "FlowHistory",
    "FlowRecord",
    "FlowSummary",
    "FlowTotals",
    "FlowWindow",
    "Format",
    "HasBytes",
    "Health",
    "HealthProblem",
    "HealthStatus",
    "HistoryKind",
    "HistoryPoint",
    "HistoryRank",
    "HostTotals",
    "Hub",
    "InterfaceTotals",
    "ListenerConflictError",
    "ListenerInfo",
    "ListenerSpec",
    "LossReason",
    "NetFlowFilter",
    "NetworkPairTotals",
    "NetworkTotals",
    "Numbering",
    "OnBatch",
    "OnFlows",
    "PairTotals",
    "Payload",
    "PayloadError",
    "PeerTotals",
    "PermissionDeniedError",
    "PortInUseError",
    "PortTotals",
    "ProtocolTotals",
    "Repeat",
    "RepeatFilter",
    "SenderTotals",
    "Severity",
    "SeverityCount",
    "StructuredData",
    "Subscription",
    "SubscriptionClosedError",
    "SubscriptionHandle",
    "SyslogAggregator",
    "SyslogMessage",
    "SyslogSummary",
    "SyslogWindow",
    "TlsError",
    "TlsPeer",
    "TlsSettings",
    "TlsVersion",
    "Transport",
    "ValueCount",
    "ValueOf",
    "__version__",
    "get_hub",
    "parsers",
    "protocol_name",
]
