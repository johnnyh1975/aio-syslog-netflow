"""Small promises of the public API, found by the review of 0.1.0."""

from __future__ import annotations

import copy
import pickle
import typing
from pathlib import Path
from types import MappingProxyType

import pytest

import aio_syslog_netflow as asnf


def test_a_hub_is_made_by_get_hub_only() -> None:
    with pytest.raises(TypeError, match="use get_hub"):
        asnf.Hub()


def test_subscription_type_hints_resolve_at_run_time() -> None:
    assert "on_batch" in typing.get_type_hints(asnf.Subscription)


def test_tls_settings_take_paths_as_strings(tmp_path: Path) -> None:
    from_path = asnf.TlsSettings(tmp_path / "cert.pem", client_ca=tmp_path / "ca.pem")
    from_str = asnf.TlsSettings(str(tmp_path / "cert.pem"), client_ca=str(tmp_path / "ca.pem"))
    assert from_path == from_str
    assert isinstance(from_path.certfile, str)
    from_path.validate()


def _message() -> asnf.SyslogMessage:
    from datetime import UTC

    from aio_syslog_netflow._syslog.message import decode_syslog

    message, _ = decode_syslog(
        b'<165>1 2026-12-10T07:29:00Z fw app - - [x@1 a="b" a="c"] hi',
        source="192.0.2.1",
        transport=asnf.Transport.UDP,
        received_at=1e9,
        zone=UTC,
    )
    return message


def _flow_batch() -> asnf.FlowBatch:
    from aio_syslog_netflow._netflow.decoder import NetflowDecoder

    from .netflow import v5_export, v5_record

    export = NetflowDecoder().decode(
        v5_export([v5_record(), v5_record(dst_port=53)]), exporter="192.0.2.1", received_at=1e9
    )
    assert not isinstance(export, str)
    return asnf.FlowBatch(
        tuple(export.records),
        MappingProxyType({"oversize": 1}),
        MappingProxyType({"192.0.2.1": 3}),
        recovered=MappingProxyType({"192.0.2.1": 2}),
    )


@pytest.mark.parametrize(
    "make",
    [
        _message,
        lambda: asnf.Batch((_message(),), MappingProxyType({"oversize": 2})),
        _flow_batch,
    ],
)
def test_results_survive_pickle_and_deepcopy_and_stay_read_only(
    make: typing.Callable[[], object],
) -> None:
    original = make()
    for clone in (pickle.loads(pickle.dumps(original)), copy.deepcopy(original)):  # noqa: S301
        assert clone == original
        for value in vars_of(clone):
            if isinstance(value, typing.Mapping):
                assert isinstance(value, MappingProxyType)


def vars_of(obj: object) -> list[object]:
    import dataclasses

    values = [getattr(obj, f.name) for f in dataclasses.fields(obj)]  # type: ignore[arg-type]
    nested = [v for value in values if isinstance(value, typing.Mapping) for v in value.values()]
    return values + nested


def test_objects_the_library_makes_cannot_be_made_directly() -> None:
    with pytest.raises(TypeError, match="detach"):
        asnf.FlowWindow(asnf.FlowAggregator(), 0.0)
    with pytest.raises(TypeError, match="detach"):
        asnf.SyslogWindow(asnf.SyslogAggregator(), 0.0)
    with pytest.raises(TypeError, match="subscribe"):
        asnf.SubscriptionHandle(None, None, None)  # type: ignore[arg-type]


def test_validate_returns_nothing() -> None:
    subscription = asnf.Subscription("test", ["192.0.2.1"], lambda batch: None)
    assert subscription.validate() is None  # type: ignore[func-returns-value]


def test_every_loss_reported_is_a_loss_reason() -> None:
    from aio_syslog_netflow._listener import LOSS_COUNTERS, NETFLOW_LOSS_COUNTERS  # noqa: PLC0415

    assert {*LOSS_COUNTERS, *NETFLOW_LOSS_COUNTERS} == set(asnf.LossReason)
