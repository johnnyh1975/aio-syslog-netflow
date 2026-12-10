"""One flow as an exporter reported it."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

_EMPTY: Final[Mapping[str, object]] = MappingProxyType({})


@dataclass(frozen=True, slots=True)
class FlowRecord:
    """A flow record, the same shape for every NetFlow version.

    ``received_at`` is when the export arrived (seconds since the epoch);
    ``start`` and ``end`` are when the exporter saw the first and last
    packet, converted to seconds since the epoch with the exporter's clock.
    ``exporter`` is the sender's address, ``observation_domain`` tells
    several exporting processes on one device apart (for version 5,
    ``engine_type << 8 | engine_id``).

    ``None`` means the exporter did not send the value, never zero.
    ``extra`` holds further fields under IANA IPFIX information element
    names, for example ``bgpSourceAsNumber``; its keys are part of the API.
    """

    received_at: float
    exporter: str
    observation_domain: int
    version: int
    src: str | None
    dst: str | None
    src_port: int | None
    dst_port: int | None
    protocol: int | None
    packets: int | None
    bytes: int | None
    start: float | None
    end: float | None
    input_if: int | None
    output_if: int | None
    tcp_flags: int | None
    tos: int | None
    sampling_rate: int | None
    extra: Mapping[str, object] = _EMPTY

    # Comparable, but not hashable: the mapping inside is not.
    __hash__ = None  # type: ignore[assignment]
