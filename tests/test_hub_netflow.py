"""NetFlow through the hub, on real sockets on the loopback interface."""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import UTC
from typing import Any

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import _listener
from aio_syslog_netflow._budget import WorkBudget
from aio_syslog_netflow._listener import Listener
from aio_syslog_netflow._netflow.decoder import NetflowDecoder

from .conftest import send_udp
from .netflow import (
    FLOW_FIELDS,
    a_set,
    flow,
    ipfix,
    options_template,
    teaching_exports,
    template,
    v5_export,
    v5_record,
    v9,
)
from .test_hub_udp import Collector, until


class Flows:
    """A NetFlow callback that keeps what it gets."""

    def __init__(self) -> None:
        self.batches: list[asnf.FlowBatch] = []

    def __call__(self, batch: asnf.FlowBatch) -> None:
        self.batches.append(batch)

    @property
    def flows(self) -> list[asnf.FlowRecord]:
        return [f for b in self.batches for f in b.flows]

    def missing(self) -> dict[str, int]:
        total: dict[str, int] = {}
        for batch in self.batches:
            for exporter, count in batch.missing.items():
                total[exporter] = total.get(exporter, 0) + count
        return total

    def losses(self) -> dict[str, int]:
        total: dict[str, int] = {}
        for batch in self.batches:
            for name, count in batch.losses.items():
                total[name] = total.get(name, 0) + count
        return total


def netflow(port: int) -> asnf.ListenerSpec:
    return asnf.ListenerSpec(asnf.Transport.UDP, port, asnf.Payload.NETFLOW)


def sub(
    collector: Flows,
    sources: tuple[str, ...] = ("127.0.0.1",),
    owner: str = "test",
    **options: Any,
) -> asnf.Subscription:
    return asnf.Subscription(owner, sources, on_flows=collector, **options)


def stats(handle: asnf.SubscriptionHandle) -> dict[str, Any]:
    return handle.stats()["listener"]


async def test_an_export_arrives_as_flow_records(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        send_udp(udp_port, v5_export([v5_record(dst_port=443), v5_record(dst_port=53)]))
        await until(lambda: len(got.flows) == 2)
        assert [f.dst_port for f in got.flows] == [443, 53]
        assert {(f.exporter, f.version) for f in got.flows} == {("127.0.0.1", 5)}
        assert isinstance(got.batches[0], asnf.FlowBatch)
        assert (len(got.batches[0]), dict(got.batches[0].missing)) == (2, {})
        counters = stats(handle)
        assert (counters["flows"], counters["rx_datagrams"], counters["exporters"]) == (2, 1, 1)
        assert handle.stats()["subscription"]["delivered"] == 2
    finally:
        await handle.close()


async def test_a_datagram_over_a_jumbo_frame_is_oversize(udp_port: int) -> None:
    # Exporters stay within the path MTU; a larger datagram only costs
    # the loop time (RFC 7011, section 10.3.3).
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        assert _listener.MAX_NETFLOW_DATAGRAM == 9216
        big = v5_export([v5_record()]) + bytes(_listener.MAX_NETFLOW_DATAGRAM)
        send_udp(udp_port, big, v5_export([v5_record(dst_port=443)]))
        await until(lambda: len(got.flows) == 1)
        assert got.flows[0].dst_port == 443
        assert stats(handle)["oversize"] == 1
    finally:
        await handle.close()


async def test_missing_flows_are_reported_per_exporter(udp_port: int) -> None:
    first, second = Flows(), Flows()
    hub = asnf.get_hub()
    one = await hub.subscribe(netflow(udp_port), sub(first, ("127.0.0.1",), "one"))
    two = await hub.subscribe(netflow(udp_port), sub(second, ("127.0.0.2",), "two"))
    try:
        records = [v5_record()] * 10
        # Exports in step teach the listener that flows are numbered.
        teaching, sequence = teaching_exports()
        send_udp(udp_port, *teaching, v5_export(records, sequence=sequence + 20))
        send_udp(udp_port, v5_export(records, sequence=7), source="127.0.0.2")
        await until(lambda: len(first.flows) == 24 and len(second.flows) == 10)
        assert first.missing() == {"127.0.0.1": 20}
        assert second.missing() == {}
        assert stats(one)["flows_missing"] == 20
        assert (stats(one)["exporters"], stats(one)["exporters_learning"]) == (2, 1)
    finally:
        await one.close()
        await two.close()


async def test_exporters_numbering_datagrams_report_missing_exports(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        records = [v5_record()] * 10
        teaching, sequence = teaching_exports(5, by_exports=True)
        send_udp(udp_port, *teaching)
        for offset in (2, 1):
            send_udp(udp_port, v5_export(records, sequence=sequence + offset))
        await until(lambda: len(got.flows) == 34)
        counters = stats(handle)
        assert (counters["exports_missing"], counters["exports_recovered"]) == (2, 1)
        assert (counters["flows_missing"], counters["flows_recovered"]) == (0, 0)
        missing = [dict(batch.missing_exports) for batch in got.batches if batch.missing_exports]
        assert missing == [{"127.0.0.1": 2}]
        recovered = [dict(b.recovered_exports) for b in got.batches if b.recovered_exports]
        assert recovered == [{"127.0.0.1": 1}]
        assert all(not b.recovered for b in got.batches)
        assert all(not batch.missing for batch in got.batches)
    finally:
        await handle.close()


async def test_padding_and_an_exporter_clock_far_off_are_counted(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        now = int(time.time())
        send_udp(
            udp_port,
            v5_export(secs=now, sequence=0) + bytes(4),
            v5_export(secs=0, sequence=1),
            v5_export([], count=0, secs=now, sequence=2),
        )
        await until(lambda: len(got.flows) == 2)
        await until(lambda: stats(handle)["rx_datagrams"] == 3)
        counters = stats(handle)
        assert (counters["trailing_bytes"], counters["exporter_clock_off"]) == (1, 1)
        assert counters["malformed"] == 0
        # Dated by its arrival, not by a clock at 1970.
        assert got.flows[1].start == pytest.approx(time.time() - 3.0, abs=60)
    finally:
        await handle.close()


async def test_a_gap_revealed_by_an_empty_export_is_delivered_at_once(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        teaching, sequence = teaching_exports()
        send_udp(udp_port, *teaching)
        await until(lambda: len(got.flows) == 14)
        send_udp(udp_port, v5_export([], count=0, sequence=sequence + 7))
        await until(lambda: got.missing() == {"127.0.0.1": 7})
        last = got.batches[-1]
        assert (len(last), bool(last), dict(last.missing)) == (0, True, {"127.0.0.1": 7})
    finally:
        await handle.close()


async def test_bad_datagrams_are_losses_for_every_subscription(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        send_udp(udp_port, b"", v5_export()[:-1], b"\x00\x07" + bytes(30), v5_export())
        await until(lambda: len(got.flows) == 1)
        await until(lambda: got.losses() == {"malformed": 2, "unsupported_version": 1})
        counters = stats(handle)
        assert (counters["malformed"], counters["unsupported_version"]) == (2, 1)
    finally:
        await handle.close()


async def test_reordered_and_restarted_exporters_are_counted(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Far jumps are confirmed at once here, not CONFIRM_AFTER later.
    monkeypatch.setattr("aio_syslog_netflow._netflow.sequence.CONFIRM_AFTER", 0.0)
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        records = [v5_record()] * 10
        teaching, sequence = teaching_exports()
        send_udp(udp_port, *teaching)
        for offset in (10, 0, -5):
            send_udp(udp_port, v5_export(records, sequence=sequence + offset))
        await until(lambda: len(got.flows) == 44)
        counters = stats(handle)
        # The first exports teach the rule; the next 10 flows first count
        # as missing, then arrive late; the last export is a duplicate.
        assert (counters["flows_missing"], counters["flows_recovered"]) == (10, 10)
        assert (counters["out_of_order"], counters["exporter_restarts"]) == (2, 0)
        # The subscription hears of both: missing first, recovered later.
        assert got.missing() == {"127.0.0.1": 10}
        assert sum(b.recovered.get("127.0.0.1", 0) for b in got.batches) == 10
        # One far export that the next does not follow is an outlier.
        send_udp(udp_port, v5_export(records, sequence=2**30))
        send_udp(udp_port, v5_export(records, sequence=sequence + 20))
        await until(lambda: stats(handle)["sequence_outliers"] == 1)
        assert (stats(handle)["exporter_restarts"], stats(handle)["flows_missing"]) == (0, 10)
        # A restart counts once the next export follows on from it.
        send_udp(udp_port, v5_export(records, sequence=2**31))
        send_udp(udp_port, v5_export(records, sequence=2**31 + 10))
        await until(lambda: stats(handle)["exporter_restarts"] == 1)
    finally:
        await handle.close()


async def test_the_listener_logs_what_it_receives(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="aio_syslog_netflow")
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(Flows()))
    await handle.close()
    assert caplog.messages == [
        f"Listening for NetFlow on UDP port {udp_port}",
        f"Stopped listening for NetFlow on UDP port {udp_port}",
    ]


async def test_a_routing_bug_is_logged_as_netflow(
    udp_port: int, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:

        def broken(*args: object, **kwargs: object) -> object:
            raise RuntimeError("bug")

        monkeypatch.setattr(NetflowDecoder, "decode", broken)
        send_udp(udp_port, v5_export())
        await until(lambda: stats(handle)["internal_errors"] == 1)
        assert caplog.messages == [f"NetFlow export on port {udp_port} could not be routed"]
    finally:
        await handle.close()


async def test_a_full_ring_is_logged_as_netflow(
    udp_port: int, caplog: pytest.LogCaptureFixture
) -> None:
    listener = Listener(netflow(udp_port), loop=asyncio.get_running_loop(), ring_bytes=2400)
    await listener.start()
    try:
        subscription = sub(Flows())
        listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        for _ in range(3):
            listener.enqueue(v5_export([v5_record()] * 30), source, asnf.Transport.UDP)
        assert listener.stats()["ring_overflow"] == 2
        assert caplog.messages == [
            f"NetFlow on port {udp_port} is arriving faster than it can be processed; "
            "exports are being dropped"
        ]
    finally:
        await listener.close()


async def test_budget_units_are_flows(udp_port: int) -> None:
    got = Flows()
    listener = Listener(
        netflow(udp_port),
        loop=asyncio.get_running_loop(),
        budget=WorkBudget(max_units=30, max_seconds=1.0),
    )
    await listener.start()
    try:
        subscription = sub(got)
        listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        for sequence in range(0, 120, 30):
            listener.enqueue(
                v5_export([v5_record()] * 30, sequence=sequence), source, asnf.Transport.UDP
            )
        await until(lambda: len(got.flows) == 120)
        assert listener.stats()["portions"] >= 4
        # An empty export still costs a unit: 3 of them fill a budget of 3.
        listener._budget = WorkBudget(max_units=3, max_seconds=1.0)
        before = listener.stats()["portions"]
        for sequence in range(120, 126):
            listener.enqueue(v5_export([], count=0, sequence=sequence), source, asnf.Transport.UDP)
        await until(lambda: listener.stats()["rx_datagrams"] == 0 and not listener.ring_used)
        assert listener.stats()["portions"] - before >= 2
    finally:
        await listener.close()


async def test_a_templated_export_costs_a_unit_per_record(udp_port: int) -> None:
    # The smallest record allowed, eight bytes: 1,000 flows in one datagram.
    got = Flows()
    listener = Listener(
        netflow(udp_port),
        loop=asyncio.get_running_loop(),
        budget=WorkBudget(max_units=500, max_seconds=1.0),
    )
    await listener.start()
    try:
        subscription = sub(got, netflow=asnf.NetFlowFilter([10]))
        listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        pair = bytes([192, 0, 2, 1, 198, 51, 100, 2])
        listener.enqueue(ipfix([template(256, [(8, 4), (12, 4)])]), source, asnf.Transport.UDP)
        for _ in range(3):
            data = ipfix([a_set(256, pair * 1000)])
            listener.enqueue(data, source, asnf.Transport.UDP)
        await until(lambda: len(got.flows) == 3_000)
        assert listener.stats()["portions"] >= 3
    finally:
        await listener.close()


async def test_templates_cost_units_and_capped_messages_are_counted(udp_port: int) -> None:
    got = Flows()
    listener = Listener(
        netflow(udp_port),
        loop=asyncio.get_running_loop(),
        budget=WorkBudget(max_units=10, max_seconds=1.0),
    )
    await listener.start()
    try:
        subscription = sub(got, netflow=asnf.NetFlowFilter([10]))
        listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        for first in (256, 276, 296):
            sets = [template(first + n, [(8, 4), (12, 4)]) for n in range(20)]
            listener.enqueue(ipfix(sets), source, asnf.Transport.UDP)
        await until(lambda: listener.stats()["templates"] == 32)
        assert listener.stats()["portions"] >= 3
        options = options_template(400, [(149, 2)], [(34, 2)])
        listener.enqueue(ipfix([options]), source, asnf.Transport.UDP)
        data = ipfix([a_set(400, bytes(4) * 8200)])
        listener.enqueue(data, source, asnf.Transport.UDP)
        await until(lambda: listener.stats()["records_capped"] == 1)
    finally:
        await listener.close()


async def test_exports_from_a_sender_nobody_accepts_any_more_are_unrouted(
    udp_port: int,
) -> None:
    got = Flows()
    listener = Listener(netflow(udp_port), loop=asyncio.get_running_loop())
    await listener.start()
    try:
        subscription = sub(got)
        member = listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.remove(member)
        listener.enqueue(v5_export(), source, asnf.Transport.UDP)
        listener.flush()
        # Decoded all the same, so its sequence number is not lost.
        assert (listener.stats()["unrouted"], listener.stats()["flows"]) == (1, 1)
        assert listener.stats()["exporters"] == 1
    finally:
        await listener.close()


async def test_a_subscription_gets_only_the_versions_it_wants(udp_port: int) -> None:
    v5, templated = Flows(), Flows()
    hub = asnf.get_hub()
    one = await hub.subscribe(netflow(udp_port), sub(v5, owner="v5"))
    two = await hub.subscribe(
        netflow(udp_port), sub(templated, owner="v9", netflow=asnf.NetFlowFilter([9, 10]))
    )
    try:
        send_udp(
            udp_port,
            v5_export([v5_record()] * 3),
            ipfix([template(256, FLOW_FIELDS), a_set(256, flow() * 2)]),
            v9([template(257, FLOW_FIELDS, v9=True), a_set(257, flow(dst_port=53))]),
        )
        await until(lambda: len(v5.flows) == 3 and len(templated.flows) == 3)
        assert [f.version for f in templated.flows] == [10, 10, 9]
        assert one.stats()["subscription"]["filtered"] == 3
        assert two.stats()["subscription"]["filtered"] == 3
        counters = stats(one)
        assert (counters["templates"], counters["templates_learned"]) == (2, 2)
        assert (counters["templates_rejected"], counters["missing_template"]) == (0, 0)
        assert (counters["templates_evicted"], counters["templates_redefined"]) == (0, 0)
    finally:
        await one.close()
        await two.close()


async def test_forged_domains_of_an_address_show_in_health(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([5, 10]))
    )
    try:
        teaching, sequence = teaching_exports()
        send_udp(udp_port, *teaching)
        # 20 new observation domains in the exporter's name: the address
        # tracks 16 processes heard lately and does not push any out.
        send_udp(udp_port, *[ipfix([], domain=100 + k) for k in range(20)])
        await until(lambda: stats(handle)["exporters_crowded"] == 5)
        assert stats(handle)["exporters_evicted"] == 0
        problems = handle.health().problems
        assert problems[asnf.HealthProblem.EXPORTERS_SHARING] == 5
        # The real exporter is still followed: a loss is still reported.
        send_udp(udp_port, v5_export([v5_record()] * 2, sequence=sequence + 10))
        await until(lambda: got.missing() == {"127.0.0.1": 10})
    finally:
        await handle.close()


async def test_template_trouble_is_counted(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([10]))
    )
    try:
        tiny = template(300, [(4, 1)])
        options = options_template(301, [(149, 4)], [(34, 4)])
        send_udp(
            udp_port,
            ipfix([a_set(256, flow())]),
            ipfix([tiny, options, a_set(301, bytes(4) + (100).to_bytes(4))]),
            ipfix([template(256, FLOW_FIELDS), a_set(256, flow())]),
            # A template in use changes only when a second datagram brings
            # the new layout, CONFIRM_SPACING later: a copy right after is
            # not enough.
            ipfix([template(256, FLOW_FIELDS[:-1] + [(153, 4)])]),
            ipfix([template(256, FLOW_FIELDS[:-1] + [(153, 4)])]),
        )
        await until(lambda: stats(handle)["templates_held_back"] == 1)
        counters = stats(handle)
        assert (counters["templates_redefined"], counters["templates_refused"]) == (0, 0)
        assert (counters["missing_template"], counters["templates_rejected"]) == (1, 1)
        assert (counters["option_records"], counters["templates_learned"]) == (1, 2)
        assert [f.sampling_rate for f in got.flows] == [100]
    finally:
        await handle.close()


async def test_every_flow_is_delivered_or_counted_missing(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        exports = 2000
        for start in range(0, exports, 100):
            send_udp(
                udp_port,
                *(
                    v5_export([v5_record()] * 30, sequence=30 * i)
                    for i in range(start, start + 100)
                ),
            )
            await asyncio.sleep(0)
        # A last export after a pause: losses at the end of the burst show
        # up as a gap before it.
        await asyncio.sleep(0.2)
        send_udp(udp_port, v5_export([v5_record()] * 30, sequence=30 * exports))
        await until(
            lambda: len(got.flows) + got.missing().get("127.0.0.1", 0) == 30 * (exports + 1)
        )
        assert stats(handle)["out_of_order"] == 0
    finally:
        await handle.close()


# --- configuration -------------------------------------------------------------


async def test_netflow_and_syslog_on_one_udp_port_conflict(udp_port: int) -> None:
    hub = asnf.get_hub()
    handle = await hub.subscribe(netflow(udp_port), sub(Flows(), owner="flows"))
    try:
        syslog = asnf.ListenerSpec(asnf.Transport.UDP, udp_port)
        with pytest.raises(asnf.ListenerConflictError, match="by flows"):
            await hub.subscribe(syslog, asnf.Subscription("logs", ["127.0.0.1"], Collector()))
    finally:
        await handle.close()


@pytest.mark.parametrize(
    ("options", "field"),
    [
        ({"max_severity": 3}, "max_severity"),
        ({"include_no_pri": False}, "include_no_pri"),
        ({"timezone": UTC}, "timezone"),
        ({"keep_raw": True}, "keep_raw"),
        ({"legacy_encoding": "cp1252"}, "legacy_encoding"),
    ],
)
async def test_syslog_options_are_refused_on_a_netflow_port(
    udp_port: int, options: dict[str, Any], field: str
) -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        await asnf.get_hub().subscribe(netflow(udp_port), sub(Flows(), **options))
    assert (caught.value.field, caught.value.message) == (field, "applies to syslog ports only")


async def test_a_netflow_filter_is_refused_on_a_syslog_port(udp_port: int) -> None:
    spec = asnf.ListenerSpec(asnf.Transport.UDP, udp_port)
    subscription = asnf.Subscription(
        "test", ["127.0.0.1"], Collector(), netflow=asnf.NetFlowFilter()
    )
    with pytest.raises(asnf.ConfigError) as caught:
        await asnf.get_hub().subscribe(spec, subscription)
    assert (caught.value.field, caught.value.message) == (
        "netflow",
        "applies to NetFlow ports only",
    )


async def test_an_update_must_fit_the_payload(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got))
    try:
        with pytest.raises(asnf.ConfigError, match="syslog ports only"):
            handle.update(sub(got, max_severity=3))
        handle.update(sub(got, netflow=asnf.NetFlowFilter([5])))
        assert handle.subscription._versions == frozenset({5})
    finally:
        await handle.close()


@pytest.mark.parametrize(
    ("netflow_filter", "message"),
    [
        (asnf.NetFlowFilter([]), "at least one NetFlow version is required"),
        (asnf.NetFlowFilter([5, 7]), "NetFlow version 7 is not supported"),
        (asnf.NetFlowFilter(["5"]), "NetFlow version '5' is not supported"),  # type: ignore[list-item]
        (asnf.NetFlowFilter([5.0]), "NetFlow version 5.0 is not supported"),  # type: ignore[list-item]
        (asnf.NetFlowFilter([True]), "NetFlow version True is not supported"),
        # Mixed types cannot be sorted by value; the message still names one.
        (asnf.NetFlowFilter([5, "9"]), "NetFlow version '9' is not supported"),  # type: ignore[list-item]
        ({5}, "{5} is not a NetFlowFilter"),
    ],
)
def test_invalid_netflow_filters_name_the_field(netflow_filter: object, message: str) -> None:
    subscription = asnf.Subscription(
        "test",
        ["192.0.2.1"],
        on_flows=Flows(),
        netflow=netflow_filter,  # type: ignore[arg-type]
    )
    with pytest.raises(asnf.ConfigError) as caught:
        subscription.validate()
    assert (caught.value.field, caught.value.message) == ("netflow", message)


def test_the_default_filter_is_version_5() -> None:
    assert asnf.NetFlowFilter().versions == frozenset({5})
    assert asnf.Subscription("test", ["192.0.2.1"], on_flows=Flows())._versions == frozenset({5})


def test_a_filter_needs_a_list_of_versions() -> None:
    with pytest.raises(asnf.ConfigError) as caught:
        asnf.NetFlowFilter(5)  # type: ignore[arg-type]
    assert (caught.value.field, caught.value.message) == ("netflow", "5 is not a list of versions")


async def test_flows_waiting_for_a_leaving_subscription_are_counted_as_flows(
    udp_port: int,
) -> None:
    listener = Listener(netflow(udp_port), loop=asyncio.get_running_loop())
    await listener.start()
    try:
        subscription = sub(Flows())
        member = listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.enqueue(v5_export([v5_record()] * 3), source, asnf.Transport.UDP)
        listener._process()  # routed, delivered
        listener.enqueue(v5_export([v5_record()] * 3, sequence=3), source, asnf.Transport.UDP)
        listener._process()  # routed; the batch is not due yet
        assert member.pending_bytes == 3 * _listener.FLOW_RECORD_BYTES
        listener.remove(member)
        counters = listener.stats()
        assert (counters["flows_discarded_on_close"], counters["discarded_on_close"]) == (3, 0)
        assert listener.member_stats(member)["discarded_on_close"] == 3
    finally:
        await listener.close()


async def test_templates_are_kept_across_a_restart(udp_port: int) -> None:
    got = Flows()
    v10 = asnf.NetFlowFilter([10])
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(got, netflow=v10))
    try:
        send_udp(udp_port, ipfix([template(256, FLOW_FIELDS), a_set(256, flow())]))
        await until(lambda: len(got.flows) == 1)
        state = handle.export_templates()
    finally:
        await handle.close()
    assert [t["exporter"] for t in state["templates"]] == ["127.0.0.1"]
    again = Flows()
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(again, netflow=v10))
    try:
        assert handle.import_templates(state) == 1
        send_udp(udp_port, ipfix([a_set(256, flow(dst_port=53))]))
        await until(lambda: len(again.flows) == 1)
        assert again.flows[0].dst_port == 53
        assert stats(handle)["missing_template"] == 0
        with pytest.raises(asnf.ConfigError, match="templates: not templates saved"):
            handle.import_templates({"version": 0})
    finally:
        await handle.close()
    assert handle.export_templates()["templates"]
    with pytest.raises(asnf.SubscriptionClosedError, match="is closed"):
        handle.import_templates(state)


async def test_a_syslog_port_has_no_templates(udp_port: int) -> None:
    syslog = asnf.ListenerSpec(asnf.Transport.UDP, udp_port)
    handle = await asnf.get_hub().subscribe(
        syslog, asnf.Subscription("test", ["127.0.0.1"], Collector())
    )
    try:
        with pytest.raises(asnf.PayloadError, match="NetFlow ports only"):
            handle.export_templates()
        with pytest.raises(asnf.PayloadError, match="NetFlow ports only"):
            handle.import_templates({"version": 1, "templates": []})
    finally:
        await handle.close()


async def test_no_batch_holds_more_than_max_batch_flows(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_BATCH", 10)
    listener = Listener(netflow(udp_port), loop=asyncio.get_running_loop())
    await listener.start()
    try:
        got = Flows()
        subscription = sub(got)
        listener.add(subscription, subscription._allowlist())
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.enqueue(v5_export([v5_record()] * 3), source, asnf.Transport.UDP)
        listener._process()  # first delivery
        # One portion that routes 25 flows at once.
        listener.enqueue(v5_export([v5_record()] * 25, sequence=3), source, asnf.Transport.UDP)
        listener.flush()
        assert [len(b) for b in got.batches] == [3, 10, 10, 5]
        assert listener.member_stats(listener._members[0])["delivered"] == 28
    finally:
        await listener.close()


async def test_a_callback_that_closes_its_subscription_discards_the_rest_counted(
    udp_port: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_listener, "MAX_BATCH", 10)
    listener = Listener(netflow(udp_port), loop=asyncio.get_running_loop())
    await listener.start()
    try:
        got = Flows()
        subscription = sub(got)
        member = listener.add(subscription, subscription._allowlist())

        def leave(batch: asnf.FlowBatch) -> None:
            got(batch)
            listener.remove(member)

        member.subscription = sub(leave)  # type: ignore[arg-type]
        source = listener.admit("127.0.0.1")
        assert source is not None
        listener.enqueue(v5_export([v5_record()] * 25), source, asnf.Transport.UDP)
        listener.flush()
        assert [len(b) for b in got.batches] == [10]
        assert listener.stats()["flows_discarded_on_close"] == 15
        assert listener.member_stats(member)["discarded_on_close"] == 15
    finally:
        await listener.close()


async def test_maintenance_keeps_running_on_a_netflow_listener(udp_port: int) -> None:
    # 0.2.0 raised KeyError here (no connection counters on NetFlow), and
    # maintenance stopped for good after its first turn: health samples
    # and kernel drops were no longer taken (found on a real SFOS run).
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(Flows()))
    try:
        listener = handle._listener
        member = listener._members[0]
        before = len(member.samples)
        listener._maintain()
        listener._maintain()
        assert len(member.samples) == before + 2
        assert listener._maintenance is not None
        assert listener.stats()["internal_errors"] == 0
        assert (listener.stats()["templates_expired"], listener.stats()["records_truncated"]) == (
            0,
            0,
        )
    finally:
        await handle.close()


async def test_maintenance_expires_templates_not_sent_for_a_day(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([10]))
    )
    try:
        send_udp(udp_port, ipfix([template(256, FLOW_FIELDS)]))
        listener = handle._listener
        await until(lambda: listener.stats()["templates"] == 1)
        # A day passes on both clocks: the wall clock alone would be a step,
        # which ages nothing.
        real, clock = listener._wall, listener._clock
        listener._wall = lambda: real() + 86_400.0 + 60
        listener._clock = lambda: clock() + 86_400.0 + 60
        listener._maintain()
        assert (listener.stats()["templates"], listener.stats()["templates_expired"]) == (0, 1)
    finally:
        await handle.close()


async def test_a_wall_clock_step_does_not_age_templates(udp_port: int) -> None:
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([10]))
    )
    try:
        send_udp(udp_port, ipfix([template(256, FLOW_FIELDS)]))
        listener = handle._listener
        await until(lambda: listener.stats()["templates"] == 1)
        listener._maintain()  # notes the clocks
        wall, mono = listener._wall, listener._clock
        listener._wall = lambda: wall() + 86_400.0 + 60  # NTP's first sync
        listener._maintain()
        assert (listener.stats()["templates"], listener.stats()["templates_expired"]) == (1, 0)
        listener._clock = lambda: mono() + 86_400.0 + 60  # and then a real day
        listener._wall = lambda: wall() + 2 * (86_400.0 + 60)
        listener._maintain()
        assert (listener.stats()["templates"], listener.stats()["templates_expired"]) == (0, 1)
    finally:
        await handle.close()


async def test_a_clock_step_just_before_an_export_does_not_touch_its_template(
    udp_port: int,
) -> None:
    # The step is noted before the export is read: noted at the next
    # maintenance turn instead, it would move what the export stamped.
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([10]))
    )
    try:
        listener = handle._listener
        listener._maintain()
        decoder = listener._decoder
        assert decoder is not None
        wall = listener._wall
        listener._wall = lambda: wall() + 86_400.0 + 60
        send_udp(udp_port, ipfix([template(256, FLOW_FIELDS)]))
        await until(lambda: listener.stats()["templates"] == 1)
        (seen,) = decoder.templates.store.seen.values()
        listener._maintain()
        assert list(decoder.templates.store.seen.values()) == [seen]
        assert listener.stats()["templates"] == 1
    finally:
        await handle.close()


@pytest.mark.parametrize("later", [False, True])
async def test_data_without_a_template_shows_in_health_only_after_the_first_minutes(
    udp_port: int, later: bool
) -> None:
    # Every start sees data before the templates come again. It must not
    # show once the grace is over and all is well; a template still
    # missing then does.
    got = Flows()
    handle = await asnf.get_hub().subscribe(
        netflow(udp_port), sub(got, netflow=asnf.NetFlowFilter([10]))
    )
    try:
        listener = handle._listener
        clock, after = listener._clock, 0.0
        listener._clock = lambda: clock() + after
        send_udp(udp_port, ipfix([a_set(256, flow())]))
        await until(lambda: stats(handle)["missing_template"] == 1)
        await until(lambda: any(b.undecoded for b in got.batches))
        assert [dict(b.undecoded) for b in got.batches if b.undecoded] == [{"127.0.0.1": 1}]
        for minute in range(1, 14):
            for moment in (60.0 * minute - 30, 60.0 * minute):
                after = moment
                listener._maintain()
            if minute == 6 and later:
                send_udp(udp_port, ipfix([a_set(256, flow())], sequence=1))
                await until(lambda: stats(handle)["missing_template"] == 2)
            missing = handle.health().problems.get(asnf.HealthProblem.MISSING_TEMPLATES)
            assert missing == (1 if later and 6 <= minute <= 11 else None), minute
    finally:
        await handle.close()


async def test_exporters_are_refused_on_a_syslog_port(udp_port: int) -> None:
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, udp_port),
        asnf.Subscription("test", ["127.0.0.1"], Collector()),
    )
    try:
        with pytest.raises(asnf.PayloadError, match="exporters exist on NetFlow ports only"):
            handle.exporters()
    finally:
        await handle.close()


async def test_a_failing_maintenance_step_is_counted_and_the_next_turn_still_comes(
    udp_port: int, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    handle = await asnf.get_hub().subscribe(netflow(udp_port), sub(Flows()))
    try:
        listener = handle._listener

        def broken(member: object) -> object:
            raise RuntimeError("bug")

        monkeypatch.setattr(listener, "_sample", broken)
        previous = listener._maintenance
        with caplog.at_level(logging.ERROR, logger="aio_syslog_netflow"):
            listener._maintain()
        assert listener._maintenance is not previous
        assert listener.stats()["internal_errors"] == 1
        assert "Maintenance of the listener" in caplog.text
    finally:
        await handle.close()


async def test_bad_datagrams_are_a_loss_of_their_exporters_subscriptions_only(
    udp_port: int,
) -> None:
    # On a shared port, one integration's broken exporter must not fail
    # the other's health.
    mine, other = Flows(), Flows()
    hub = asnf.get_hub()
    first = await hub.subscribe(netflow(udp_port), sub(mine, ("127.0.0.2",), owner="mine"))
    second = await hub.subscribe(netflow(udp_port), sub(other, ("127.0.0.3",), owner="other"))
    try:
        for _ in range(3):
            send_udp(udp_port, b"\x00\x05" + bytes(10), source="127.0.0.2")  # malformed
            send_udp(udp_port, b"\x00\x07" + bytes(30), source="127.0.0.2")  # version 7
        await until(lambda: stats(first)["unsupported_version"] == 3)
        await until(lambda: sum(b.losses.get("malformed", 0) for b in mine.batches) == 3)
        assert not any(b.losses for b in other.batches)
        assert second.health().status == "ok"
    finally:
        await first.close()
        await second.close()
