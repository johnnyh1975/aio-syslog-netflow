"""asnf-validate: check the library on this machine, without any device.

Start here. Everything runs on the loopback interface: the command sends
syslog to itself over UDP and TCP, and NetFlow over UDP, and checks what
arrives, what is
counted, and what this machine allows (IPv6, receive buffers, port 514,
whether the usual ports are free, TLS). Given a certificate, it also
serves TLS with it to itself. It sends nothing into the network.

Its report answers most "does it work here at all" questions before a
device is involved. Run it on the machine Home Assistant runs on.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import socket
import ssl
import struct
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from pathlib import Path

import aio_syslog_netflow as asnf

from ._cli import check_writable, explain_bind_error, free_port, run, settled, until
from ._report import FAILED, OK, SKIPPED, WARN, Report
from ._throughput import check_throughput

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
#: A Sophos Firewall line as SFOS 22 sends it (values invented), with the
#: double space and bare values real lines have.
SAMPLE_SFOS = (
    b'<30>device_name="fw-example" timestamp="2026-12-11T20:12:02+0100" '
    b'device_model="SFVH" log_id="010101600001" log_type="Firewall" '
    b'log_component="Firewall Rule" log_subtype="Allowed" log_version=1 '
    b'severity="Information" src_ip="192.0.2.2" dst_ip="198.51.100.3" '
    b'packets_sent=12  packets_received=13 log_occurrence="1"'
)
SAMPLE_SFOS_TIME = datetime(2026, 12, 11, 19, 12, 2, tzinfo=UTC)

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


#: An IPFIX/v9 template for a flow of either address family, as dual-stack
#: exporters send it: the family not used is zeros.
FLOW_TEMPLATE = (
    (8, 4), (27, 16), (12, 4), (28, 16), (7, 2), (11, 2), (4, 1), (2, 8), (1, 8),
    (152, 8), (153, 8), (56, 6),
)  # fmt: skip
_FLOW = struct.Struct("!4s16s4s16sHHBQQQQ6s")


def flow_record(src: str, dst: str, dst_port: int) -> bytes:
    """A data record for :data:`FLOW_TEMPLATE`, ended half a second ago."""
    v6 = ":" in src
    family = socket.AF_INET6 if v6 else socket.AF_INET
    source, target = socket.inet_pton(family, src), socket.inet_pton(family, dst)
    now_ms = int(time.time() * 1000)
    return _FLOW.pack(
        bytes(4) if v6 else source,
        source if v6 else bytes(16),
        bytes(4) if v6 else target,
        target if v6 else bytes(16),
        50_000,
        dst_port,
        6,
        10,
        1500,
        now_ms - 2_000,
        now_ms - 500,
        bytes.fromhex("020000000001"),
    )


def template_set(
    template_id: int, fields: tuple[tuple[int, int], ...], *, v9: bool = False
) -> bytes:
    specs = b"".join(struct.pack("!HH", element, length) for element, length in fields)
    body = struct.pack("!HH", template_id, len(fields)) + specs
    return struct.pack("!HH", 0 if v9 else 2, 4 + len(body)) + body


def data_set(template_id: int, *records: bytes) -> bytes:
    body = b"".join(records)
    return struct.pack("!HH", template_id, 4 + len(body)) + body


def ipfix_message(*sets: bytes, sequence: int = 0) -> bytes:
    body = b"".join(sets)
    return struct.pack("!HHIII", 10, 16 + len(body), int(time.time()), sequence, 0) + body


def v9_export(*sets: bytes, sequence: int = 0) -> bytes:
    header = struct.pack("!HHIIII", 9, len(sets), 60_000, int(time.time()), sequence, 0)
    return header + b"".join(sets)


def v9_sampling(template_id: int, rate: int) -> bytes:
    """A v9 options template (scope: the system) with its sampling interval,
    and the record that gives it."""
    specs = struct.pack("!HHHH", 1, 4, 34, 4)
    options = struct.pack("!HHH", template_id, 4, 4) + specs
    return (
        struct.pack("!HH", 1, 4 + len(options))
        + options
        + data_set(template_id, bytes(4) + rate.to_bytes(4))
    )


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
        report.add(
            name,
            SKIPPED,
            "only readable on Linux; drops in the kernel's buffer are not counted here",
        )
    else:
        report.add(name, OK, "readable from /proc/net/udp")


async def check_sophos_parser(report: Report) -> None:
    name = "Sophos Firewall parser"
    port = free_port(socket.SOCK_DGRAM)
    got = Collector()
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, port, bind="127.0.0.1"),
        asnf.Subscription(
            OWNER, ("127.0.0.1",), got, timezone=UTC, parser=asnf.parsers.SOPHOS_SFOS
        ),
    )
    try:
        # One after the other, so the order of arrival is known.
        _send_udp(port, SAMPLE_SFOS)
        await until(lambda: len(got.messages) >= 1, 3)
        _send_udp(port, SAMPLE_3164)
        await until(lambda: len(got.messages) >= 2, 3)
    finally:
        await handle.close()
    parse_errors = handle.stats()["subscription"]["parse_errors"]
    sfos = got.messages[0] if got.messages else None
    if (
        sfos is not None
        and sfos.parser == "sophos_sfos"
        and len(sfos.fields) == 14
        and sfos.fields["packets_received"] == "13"
        and sfos.timestamp == SAMPLE_SFOS_TIME
        and parse_errors == 1
    ):
        report.add(
            name, OK, "a firewall line read into 14 fields with its time; other text counted"
        )
    else:
        detail = (
            "nothing received"
            if sfos is None
            else f"parser {sfos.parser}, {len(sfos.fields)} fields, time {sfos.timestamp}"
        )
        report.add(name, FAILED, f"{detail}, parse errors {parse_errors}")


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


#: (sequence number, destination ports): flows 10 and 11 never arrive.
NETFLOW_EXPORTS = (
    (0, [443, 53]),
    (2, [80, 22, 25]),
    (5, [443, 53]),
    (7, [80, 22, 25]),
    (12, [123]),
)
NETFLOW_FLOWS = sum(len(ports) for _, ports in NETFLOW_EXPORTS)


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
        asnf.Subscription(OWNER, ("127.0.0.1",), on_flows=got),
    )
    try:
        # Four exports of 2 and 3 flows teach the listener that this
        # exporter numbers flows; flows 10-11 are then "lost", and a broken
        # export follows.
        _send_udp(
            port, *(netflow_v5(seq, ports) for seq, ports in NETFLOW_EXPORTS), b"\x00\x05\x00"
        )
        await until(lambda: len(got.flows) >= NETFLOW_FLOWS and got.missing >= 2, 3)
        await until(lambda: handle.stats()["listener"]["malformed"] >= 1, 1)
    finally:
        await handle.close()
    listener = handle.stats()["listener"]
    ports = [f.dst_port for f in got.flows]
    clock_ok = all(f.end is not None and abs(time.time() - f.end) < 60 for f in got.flows)
    expected = [port for _, export in NETFLOW_EXPORTS for port in export]
    if ports == expected and got.missing == 2 and listener["malformed"] == 1 and clock_ok:
        report.add(
            name,
            OK,
            f"{NETFLOW_FLOWS} flows decoded, 2 missing flows found, a broken export counted",
        )
    else:
        report.add(
            name,
            FAILED,
            f"ports {ports}, missing {got.missing}, malformed {listener['malformed']}, "
            f"times plausible {clock_ok}",
        )


async def check_netflow_templates(report: Report) -> None:
    name = "NetFlow v9 and IPFIX: templates, both address families, restart"
    port = free_port(socket.SOCK_DGRAM)
    spec = asnf.ListenerSpec(asnf.Transport.UDP, port, asnf.Payload.NETFLOW, bind="127.0.0.1")
    every = asnf.NetFlowFilter([5, 9, 10])
    got = FlowCollector()
    handle = await asnf.get_hub().subscribe(
        spec, asnf.Subscription(OWNER, ("127.0.0.1",), on_flows=got, netflow=every)
    )
    try:
        # Data before its template is counted, not decoded; then an IPFIX
        # template with an IPv4 and an IPv6 flow, and a v9 export whose
        # options record gives the sampling rate.
        _send_udp(
            port,
            ipfix_message(data_set(256, flow_record("192.0.2.10", "198.51.100.20", 443))),
            ipfix_message(
                template_set(256, FLOW_TEMPLATE),
                data_set(
                    256,
                    flow_record("192.0.2.10", "198.51.100.20", 443),
                    flow_record("2001:db8::10", "2001:db8::20", 53),
                ),
            ),
            v9_export(
                v9_sampling(300, 10),
                template_set(257, FLOW_TEMPLATE, v9=True),
                data_set(257, flow_record("192.0.2.10", "198.51.100.20", 123)),
            ),
        )
        await until(lambda: len(got.flows) >= 3, 3)
        state = handle.export_templates()
    finally:
        await handle.close()
    listener = handle.stats()["listener"]
    seen = [(f.version, f.src, f.dst_port, f.sampling_rate) for f in got.flows]
    expected = [
        (10, "192.0.2.10", 443, None),
        (10, "2001:db8::10", 53, None),
        (9, "192.0.2.10", 123, 10),
    ]
    again = FlowCollector()
    handle = await asnf.get_hub().subscribe(
        spec, asnf.Subscription(OWNER, ("127.0.0.1",), on_flows=again, netflow=every)
    )
    try:
        loaded = handle.import_templates(state)
        _send_udp(
            port, ipfix_message(data_set(256, flow_record("192.0.2.10", "198.51.100.20", 443)))
        )
        await until(lambda: len(again.flows) >= 1, 3)
    finally:
        await handle.close()
    if seen == expected and listener["missing_template"] == 1 and loaded == 3 and again.flows:
        report.add(
            name,
            OK,
            "3 flows decoded (IPv4, IPv6, v9 with its sampling rate), data before its "
            "template counted, 3 templates kept across a restart",
        )
    else:
        report.add(
            name,
            FAILED,
            f"flows {seen}, data before template {listener['missing_template']}, "
            f"templates loaded {loaded}, flows after the restart {len(again.flows)}",
        )


async def check_sharing(report: Report) -> None:
    name = "Shared port: each subscription gets only its senders"
    port = free_port(socket.SOCK_DGRAM)
    try:
        _send_udp(port, b"", source="127.0.0.2")
    except OSError:
        hint = (
            "; on macOS add one with: sudo ifconfig lo0 alias 127.0.0.2 up"
            if sys.platform == "darwin"
            else ""
        )
        report.add(name, SKIPPED, f"this system has no second loopback address (127.0.0.2){hint}")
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
        except asnf.ListenerConflictError as err:
            # Only inside a program that already listens there through the
            # library, such as Home Assistant: the port serves that program.
            report.add(
                name,
                OK,
                f"used in this program by {_owners(err)}; checks with the same settings share it",
            )
        else:
            await handle.close()
            report.add(name, OK)


def _owners(err: asnf.ListenerConflictError) -> str:
    """Who holds a port, without the parts after the first dot (entry ids)."""
    names = sorted({owner.split(".", 1)[0] for owner in err.owners})
    return ", ".join(names) or "another subscription"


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
    except asnf.ListenerConflictError as err:
        report.add(name, OK, f"used in this program by {_owners(err)}")
    else:
        await handle.close()
        report.add(name, OK, "can be bound (running with privileges); 5140 is still advised")


def check_tls_support(report: Report) -> None:
    name = "TLS support"
    if ssl.HAS_TLSv1_3:
        report.add(name, OK, f"{ssl.OPENSSL_VERSION}, TLS 1.2 and 1.3")
    else:
        report.add(name, WARN, f"{ssl.OPENSSL_VERSION} has no TLS 1.3; senders must use TLS 1.2")


#: A certificate that runs out sooner than this is reported as a warning.
EXPIRY_WARNING_DAYS = 30


def check_certificate_dates(report: Report, certfile: str, now: float | None = None) -> None:
    """When the certificate is valid, and for which names: the TLS check
    below proves only that it can be served, not that a device trusts it."""
    name = "TLS: certificate validity"
    try:
        # The standard library reads a certificate only here; the function
        # is private but has been there since Python 3.3.
        decoded = ssl._ssl._test_decode_cert(certfile)  # type: ignore[attr-defined]  # noqa: SLF001
        not_before = ssl.cert_time_to_seconds(decoded["notBefore"])
        not_after = ssl.cert_time_to_seconds(decoded["notAfter"])
    except (AttributeError, KeyError, ValueError, ssl.SSLError, OSError) as err:
        report.add(name, SKIPPED, f"cannot read the dates: {err}")
        return
    # The names often hold the home's own domain: they get stand-ins, as
    # in a capture. That the certificate has names is what the check shows.
    names = [
        report.anonymizer.host(value) or value
        for kind, value in decoded.get("subjectAltName", ())
        if kind in ("DNS", "IP Address")
    ]
    shown = ", ".join(names) if names else "no subjectAltName (devices that check names refuse it)"
    until = time.strftime("%Y-%m-%d", time.gmtime(not_after))
    now = time.time() if now is None else now
    if now < not_before:
        report.add(
            name, FAILED, f"not valid before {time.strftime('%Y-%m-%d', time.gmtime(not_before))}"
        )
    elif now > not_after:
        report.add(name, FAILED, f"expired on {until}")
    elif not_after - now < EXPIRY_WARNING_DAYS * 86400:
        report.add(name, WARN, f"expires on {until}; names: {shown}")
    else:
        report.add(name, OK, f"valid until {until}; names: {shown}")


def _tls_client() -> ssl.SSLContext:
    # The check is about the listener's side: whether it serves the
    # certificate at all, not whether a sender would trust it.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


async def check_tls(report: Report, tls: asnf.TlsSettings | None) -> None:
    name = "TLS: your certificate"
    if tls is None:
        report.add(name, SKIPPED, "give --tls-cert (and --tls-key) to serve TLS with it here")
        return
    port = free_port(socket.SOCK_STREAM)
    got = Collector()
    try:
        handle = await asnf.get_hub().subscribe(
            asnf.ListenerSpec(asnf.Transport.TLS, port, bind="127.0.0.1", tls=tls),
            _subscription(got, ("127.0.0.1",)),
        )
    except asnf.ConfigError as err:
        report.add(name, FAILED, str(err))
        return
    check_certificate_dates(report, tls.certfile)
    try:
        with contextlib.suppress(OSError):  # a refused client certificate ends it
            _, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port, ssl=_tls_client()), 5
            )
            writer.write(b"%d %s" % (len(SAMPLE_5424), SAMPLE_5424))
            await writer.drain()
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

        def refused() -> int:
            failures: int = handle.stats()["listener"]["tls_handshake_failures"]
            return failures

        if tls.client_ca is None:
            await until(lambda: bool(got.messages), 3)
        else:
            await until(lambda: refused() >= 1, 3)
        failures = refused()
    finally:
        await handle.close()
    if tls.client_ca is None and got.messages:
        report.add(name, OK, "served, and a message over TLS arrived")
    elif tls.client_ca is None:
        report.add(name, FAILED, f"no message arrived; {failures} failed handshakes")
    elif failures and not got.messages:
        report.add(
            name, OK, "served; a sender without a client certificate is refused, as configured"
        )
    else:
        report.add(name, FAILED, "a sender without a client certificate was not refused")


CHECKS: tuple[Callable[[Report], Awaitable[None]], ...] = (
    check_udp,
    check_sophos_parser,
    check_tcp,
    check_netflow,
    check_netflow_templates,
    check_sharing,
    check_conflict,
    check_ipv6,
    check_dual_stack,
    check_load,
    check_privileged,
)


async def _guarded(report: Report, name: str, check: Callable[[Report], Awaitable[None]]) -> None:
    try:
        await check(report)
    except Exception as err:  # noqa: BLE001 -- a check that crashes is a finding, not the end
        report.add(name.removeprefix("check_"), FAILED, f"{type(err).__name__}: {err}")


async def validate(
    report: Report,
    *,
    check_usual_ports: bool = True,
    tls: asnf.TlsSettings | None = None,
    throughput: bool = False,
) -> None:
    check_tls_support(report)
    for check in CHECKS:
        await _guarded(report, check.__name__, check)
    await _guarded(report, "check_tls", lambda report: check_tls(report, tls))
    if check_usual_ports:
        await _guarded(report, "check_ports", lambda report: check_ports(report, USUAL_PORTS))
    if throughput:
        await _guarded(report, "check_throughput", check_throughput)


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
    parser.add_argument(
        "--throughput",
        action="store_true",
        help="also measure how many Sophos lines and NetFlow flows a second this machine "
        "takes without loss (about a minute; sends only to itself on 127.0.0.1)",
    )
    parser.add_argument(
        "--tls-cert",
        type=Path,
        help="serve TLS with this certificate (PEM; may hold the key as well)",
    )
    parser.add_argument("--tls-key", type=Path, help="its private key, without a password")
    parser.add_argument(
        "--tls-client-ca",
        type=Path,
        help="require client certificates signed by these CAs (mutual TLS)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.tls_cert is None and (args.tls_key or args.tls_client_ca):
        parser.error("--tls-key and --tls-client-ca need --tls-cert")
    tls = None
    if args.tls_cert is not None:
        tls = asnf.TlsSettings(
            str(args.tls_cert),
            str(args.tls_key) if args.tls_key else None,
            str(args.tls_client_ca) if args.tls_client_ca else None,
        )
    check_writable(parser, args.report)
    report = Report("asnf-validate: the library on this machine")
    report.known_paths(args.report, args.tls_cert, args.tls_key, args.tls_client_ca)

    async def body() -> int:
        report.header()
        await validate(
            report,
            check_usual_ports=not args.skip_port_check,
            tls=tls,
            throughput=args.throughput,
        )
        report.summary()
        if args.report:
            report.write_json(args.report)
            print(report.hide(f"Report written to {args.report}"))
        return report.exit_code()

    return run(body)


if __name__ == "__main__":
    sys.exit(main())
