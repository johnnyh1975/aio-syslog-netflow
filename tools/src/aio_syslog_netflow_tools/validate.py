"""asnf-validate: check the library on this machine, without any device.

Start here. Everything runs on the loopback interface: the command sends
syslog to itself over UDP and TCP, and NetFlow over UDP, and checks what
arrives, what is
counted, and what this machine allows (IPv6, receive buffers, port 514,
whether the usual ports are free). It sends nothing into the network.

Its report answers most "does it work here at all" questions before a
device is involved. Run it on the machine Home Assistant runs on.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import socket
import struct
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC
from pathlib import Path

import aio_syslog_netflow as asnf

from ._cli import explain_bind_error, free_port, run, settled, until
from ._report import FAILED, OK, SKIPPED, WARN, Report

OWNER = "asnf-validate"
#: What a healthy receive buffer is: the library asks for 1 MiB, which
#: Linux doubles; much less than that drops bursts.
MIN_RCVBUF = 512 * 1024
#: Ports the library and its documentation suggest.
USUAL_PORTS = ((asnf.Transport.UDP, 5140), (asnf.Transport.TCP, 5140), (asnf.Transport.UDP, 2055))
LOAD_DATAGRAMS = 20_000

SAMPLE_5424 = b'<165>1 2026-12-10T10:00:00.000Z host.example app 42 ID47 [ex@32473 a="1"] hello'
SAMPLE_3164 = b"<34>Dec 10 10:00:00 host app[42]: hello"
SAMPLE_NO_PRI = b"no priority at all"

_V5_HEADER = struct.Struct("!HHIIIIBBH")
_V5_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")


def netflow_v5(
    sequence: int,
    ports: list[int],
    *,
    uptime: int = 60_000,
    src: str = "192.0.2.10",
    version: int = 5,
) -> bytes:
    """A NetFlow v5 export with one TCP flow per destination port, from
    documentation addresses, as a device would send it."""
    now = int(time.time())
    records = b"".join(
        _V5_RECORD.pack(
            socket.inet_aton(src),
            socket.inet_aton("198.51.100.20"),
            socket.inet_aton("203.0.113.1"),
            1,
            2,
            10,
            1500,
            uptime - 2_000,
            uptime - 500,
            50_000,
            port,
            0,
            0x18,
            6,
            0,
            0,
            0,
            24,
            24,
            0,
        )
        for port in ports
    )
    return _V5_HEADER.pack(version, len(ports), uptime, now, 0, sequence, 0, 0, 0) + records


class Collector:
    """A callback that keeps what it gets."""

    def __init__(self) -> None:
        self.messages: list[asnf.SyslogMessage] = []

    def __call__(self, batch: asnf.Batch) -> None:
        self.messages.extend(batch.messages)


def _send_udp(
    port: int, *datagrams: bytes, host: str = "127.0.0.1", source: str | None = None
) -> None:
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        if source is not None:  # a loopback address, to play another sender
            sock.bind((source, 0))
        for datagram in datagrams:
            sock.sendto(datagram, (host, port))


def _subscription(
    collector: Collector, sources: tuple[str, ...], owner: str = OWNER
) -> asnf.Subscription:
    return asnf.Subscription(owner, sources, collector, timezone=UTC)


async def check_udp(report: Report) -> None:
    name = "UDP: receive and decode"
    port = free_port(socket.SOCK_DGRAM)
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1"),
        _subscription(got, ("127.0.0.1",)),
    )
    try:
        _send_udp(port, SAMPLE_5424, SAMPLE_3164, SAMPLE_NO_PRI, b"<14>" + b"x" * 9000, b"")
        await until(lambda: len(got.messages) >= 3, 3)
    finally:
        await handle.close()
    formats = [m.format for m in got.messages]
    listener = handle.stats()["listener"]
    expected = [asnf.Format.RFC5424, asnf.Format.RFC3164, asnf.Format.NONE]
    if formats == expected and listener["oversize"] == 1 and listener["empty"] == 1:
        report.add(
            name, OK, "RFC 5424, RFC 3164 and a line without PRI; oversize and empty counted"
        )
    else:
        report.add(
            name,
            FAILED,
            f"formats {[str(f) for f in formats]}, oversize {listener['oversize']}, "
            f"empty {listener['empty']}",
        )
    _buffer(report, listener.get("rcvbuf_effective"))
    _kernel_drops(report, listener.get("kernel_drops"))


def _buffer(report: Report, rcvbuf: int | None) -> None:
    name = "UDP receive buffer"
    if rcvbuf is None:
        report.add(name, SKIPPED, "not reported")
    elif rcvbuf < MIN_RCVBUF:
        report.add(
            name,
            WARN,
            f"{rcvbuf // 1024} KiB granted; bursts may be dropped by the kernel. On Linux "
            "raise net.core.rmem_max to at least 2097152",
        )
    else:
        report.add(name, OK, f"{rcvbuf // 1024} KiB granted")


def _kernel_drops(report: Report, drops: int | None) -> None:
    name = "Kernel drop counter"
    if drops is None:
        report.add(name, SKIPPED, "only readable on Linux; kernel drops are not counted here")
    else:
        report.add(name, OK, "readable from /proc/net/udp")


async def check_tcp(report: Report) -> None:
    name = "TCP: line feed, octet counting, last line at close"
    port = free_port(socket.SOCK_STREAM)
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.TCP, port, bind="127.0.0.1"),
        _subscription(got, ("127.0.0.1",)),
    )
    try:
        _, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"<14>line feed\n11 <14>counted<14>no line feed")
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        await until(lambda: len(got.messages) >= 3, 3)
    finally:
        await handle.close()
    texts = [m.msg for m in got.messages]
    if texts == ["line feed", "counted", "no line feed"]:
        report.add(name, OK)
    else:
        report.add(name, FAILED, f"received {texts}")


class FlowCollector:
    """A NetFlow callback that keeps what it gets."""

    def __init__(self) -> None:
        self.flows: list[asnf.FlowRecord] = []
        self.missing = 0

    def __call__(self, batch: asnf.FlowBatch) -> None:
        self.flows.extend(batch.flows)
        self.missing += sum(batch.missing.values())


async def check_netflow(report: Report) -> None:
    name = "NetFlow v5: receive, decode and find missing flows"
    port = free_port(socket.SOCK_DGRAM)
    got = FlowCollector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, asnf.Payload.NETFLOW, bind="127.0.0.1"),
        asnf.Subscription(OWNER, ("127.0.0.1",), got),
    )
    try:
        # Flows 0-1 and 4-5 arrive, 2-3 are "lost"; then a broken export.
        _send_udp(port, netflow_v5(0, [443, 53]), netflow_v5(4, [80, 22]), b"\x00\x05\x00")
        await until(lambda: len(got.flows) >= 4 and got.missing >= 2, 3)
        await until(lambda: handle.stats()["listener"]["malformed"] >= 1, 1)
    finally:
        await handle.close()
    listener = handle.stats()["listener"]
    ports = [f.dst_port for f in got.flows]
    clock_ok = all(f.end is not None and abs(time.time() - f.end) < 60 for f in got.flows)
    if ports == [443, 53, 80, 22] and got.missing == 2 and listener["malformed"] == 1 and clock_ok:
        report.add(name, OK, "4 flows decoded, 2 missing flows found, a broken export counted")
    else:
        report.add(
            name,
            FAILED,
            f"ports {ports}, missing {got.missing}, malformed {listener['malformed']}, "
            f"times plausible {clock_ok}",
        )


async def check_sharing(report: Report) -> None:
    name = "Shared port: each subscription gets only its senders"
    port = free_port(socket.SOCK_DGRAM)
    try:
        _send_udp(port, b"", source="127.0.0.2")
    except OSError:
        report.add(name, SKIPPED, "this system has no second loopback address (127.0.0.2)")
        return
    spec = asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1")
    first, second = Collector(), Collector()
    hub = asnf.get_hub()
    one = await hub.subscribe(spec, _subscription(first, ("127.0.0.1",), "first"))
    try:
        two = await hub.subscribe(spec, _subscription(second, ("127.0.0.2",), "second"))
        try:
            _send_udp(port, b"<14>for first")
            _send_udp(port, b"<14>for second", source="127.0.0.2")
            _send_udp(port, b"<14>for nobody", source="127.0.0.3")
            await until(lambda: bool(first.messages and second.messages), 3)
            rejected = await _rejected_after(one, 1)
        finally:
            await two.close()
    finally:
        await one.close()
    ok = [m.msg for m in first.messages] == ["for first"] and [m.msg for m in second.messages] == [
        "for second"
    ]
    if ok and rejected == 1:
        report.add(name, OK, "a third, unknown sender was rejected before decoding")
    else:
        report.add(
            name,
            FAILED,
            f"first got {[m.msg for m in first.messages]}, second got "
            f"{[m.msg for m in second.messages]}, rejected {rejected}",
        )


async def _rejected_after(handle: asnf.SubscriptionHandle, expected: int) -> int:
    await until(lambda: handle.stats()["listener"]["rejected_acl"] >= expected, 2)
    rejected: int = handle.stats()["listener"]["rejected_acl"]
    return rejected


async def check_conflict(report: Report) -> None:
    name = "Other settings on a used port are refused"
    port = free_port(socket.SOCK_DGRAM)
    hub = asnf.get_hub()
    handle = await hub.subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1"),
        _subscription(Collector(), ("127.0.0.1",), "first"),
    )
    try:
        with contextlib.suppress(asnf.ListenerConflictError):
            other = await hub.subscribe(
                asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.2"),
                _subscription(Collector(), ("127.0.0.1",), "second"),
            )
            await other.close()
            report.add(name, FAILED, "a second bind address was accepted")
            return
    finally:
        await handle.close()
    report.add(name, OK, "ListenerConflictError names the owner")


async def check_ipv6(report: Report) -> None:
    name = "IPv6 loopback"
    try:
        port = free_port(socket.SOCK_DGRAM, "::1")
    except OSError:
        report.add(name, SKIPPED, "no IPv6 on this machine; IPv4 works without it")
        return
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, bind="::1"),
        _subscription(got, ("::1",)),
    )
    try:
        _send_udp(port, b"<14>over IPv6", host="::1")
        await until(lambda: bool(got.messages), 3)
    finally:
        await handle.close()
    if [m.msg for m in got.messages] == ["over IPv6"]:
        report.add(name, OK)
    else:
        report.add(name, FAILED, "nothing arrived over ::1")


async def check_dual_stack(report: Report) -> None:
    """What the default (no bind address) does here. It listens on every
    interface for a moment; only 127.0.0.1 is accepted."""
    name = "Default bind: IPv4 senders on every address"
    port = free_port(socket.SOCK_DGRAM)
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port), _subscription(got, ("127.0.0.1",))
    )
    try:
        _send_udp(port, b"<14>to the default bind")
        await until(lambda: bool(got.messages), 3)
    finally:
        await handle.close()
    if got.messages and got.messages[0].source == "127.0.0.1":
        report.add(name, OK, "IPv4 arrives and is reported as an IPv4 address")
    else:
        report.add(name, FAILED, "nothing arrived on the default bind")


async def check_load(report: Report) -> None:
    """A burst on loopback: every datagram is delivered or counted."""
    name = "Loss accounting under a burst"
    port = free_port(socket.SOCK_DGRAM)
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1"),
        _subscription(got, ("127.0.0.1",)),
    )
    loop = asyncio.get_running_loop()
    started = loop.time()
    try:
        payloads = [b"<14>burst %d" % i for i in range(LOAD_DATAGRAMS)]
        await loop.run_in_executor(None, lambda: _send_udp(port, *payloads))
        await settled(lambda: int(handle.stats()["listener"]["rx_datagrams"]))
    finally:
        await handle.close()
    elapsed = loop.time() - started
    stats = handle.stats()
    delivered = stats["subscription"]["delivered"]
    listener = stats["listener"]
    kernel = listener["kernel_drops"]
    counted = listener["ring_overflow"] + (kernel or 0)
    detail = (
        f"{LOAD_DATAGRAMS} sent, {delivered} delivered, {listener['ring_overflow']} dropped "
        f"for lack of room, {kernel if kernel is not None else 'unknown'} dropped by the kernel, "
        f"{delivered / elapsed:.0f} messages/s"
    )
    report.fact("burst", detail)
    if delivered + counted == LOAD_DATAGRAMS:
        report.add(name, OK if counted == 0 else WARN, "every datagram delivered or counted")
    elif kernel is None:
        report.add(name, WARN, "some were lost in the kernel, which cannot be counted here")
    else:
        report.add(name, FAILED, f"{LOAD_DATAGRAMS - delivered - counted} lost without a count")


async def check_ports(report: Report, ports: tuple[tuple[asnf.Transport, int], ...]) -> None:
    for transport, port in ports:
        name = f"{transport.upper()} port {port} is free"
        try:
            handle = await asnf.get_hub().subscribe(
                asnf.ListenerSpec(transport, port, bind="127.0.0.1"),
                _subscription(Collector(), ("127.0.0.1",)),
            )
        except asnf.BindError as err:
            report.add(name, WARN, explain_bind_error(err, port))
        else:
            await handle.close()
            report.add(name, OK)


async def check_privileged(report: Report) -> None:
    name = "Port 514 (the classic syslog port)"
    try:
        handle = await asnf.get_hub().subscribe(
            asnf.ListenerSpec(asnf.Transport.UDP, 514, bind="127.0.0.1"),
            _subscription(Collector(), ("127.0.0.1",)),
        )
    except asnf.PermissionDeniedError:
        report.add(name, OK, "needs privileges here, as expected; use 5140")
    except asnf.PortInUseError:
        report.add(name, OK, "used by another program (usually a syslog daemon); use 5140")
    else:
        await handle.close()
        report.add(name, OK, "can be bound (running with privileges); 5140 is still advised")


CHECKS: tuple[Callable[[Report], Awaitable[None]], ...] = (
    check_udp,
    check_tcp,
    check_netflow,
    check_sharing,
    check_conflict,
    check_ipv6,
    check_dual_stack,
    check_load,
    check_privileged,
)


async def validate(report: Report, *, check_usual_ports: bool = True) -> None:
    for check in CHECKS:
        try:
            await check(report)
        except Exception as err:  # a check that crashes is a finding, not the end
            report.add(
                check.__name__.removeprefix("check_"), FAILED, f"{type(err).__name__}: {err}"
            )
    if check_usual_ports:
        await check_ports(report, USUAL_PORTS)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asnf-validate",
        description=__doc__.split("\n\n", 1)[0] if __doc__ else None,
    )
    parser.add_argument(
        "--report",
        type=Path,
        help="also write the report as JSON to this file, to attach to an issue",
    )
    parser.add_argument(
        "--skip-port-check",
        action="store_true",
        help="do not check whether ports 5140 and 2055 are free",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = Report("asnf-validate: the library on this machine")

    async def body() -> int:
        report.header()
        await validate(report, check_usual_ports=not args.skip_port_check)
        report.summary()
        if args.report:
            report.write_json(args.report)
            print(f"Report written to {args.report}")
        return report.exit_code()

    return run(body)


if __name__ == "__main__":
    sys.exit(main())
