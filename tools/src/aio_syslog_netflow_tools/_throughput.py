"""How much this machine takes without loss: asnf-validate --throughput.

Sends Sophos syslog lines and NetFlow v5 exports to itself on loopback,
at rising rates, from a second Python process (so sender and receiver
do not share one interpreter), and reports the highest rate that
arrived without loss. Nothing leaves the machine: the sender only ever
sends to 127.0.0.1, to a port this command just opened.

The numbers answer "can this Raspberry Pi keep up with my firewall?";
they are what belongs in a device report next to the device's own rate.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import UTC

import aio_syslog_netflow as asnf

from ._cli import free_port, settled
from ._report import OK, SKIPPED, WARN, Report

#: Syslog messages per second, tried in this order until one loses.
SYSLOG_RATES = (500, 1_000, 2_000, 5_000, 10_000, 20_000, 40_000)
#: NetFlow v5 exports per second (30 flows each), likewise.
NETFLOW_RATES = (20, 50, 100, 300, 1_000, 3_000, 10_000)
FLOWS_PER_EXPORT = 30
#: Below these a busy firewall can outrun the machine: a warning, not a
#: failure. A home firewall sends tens to a few hundred lines a second.
MIN_SYSLOG = 1_000
MIN_FLOWS = 3_000
#: Share of a rate that may go missing and still count as lossless
#: (one datagram in a thousand: loopback itself is not perfect).
TOLERANCE = 0.001
#: A sender that gets out less than this share of a rate is the limit,
#: not the receiver: stop there.
SENDER_SHARE = 0.9
#: A step whose event loop falls this far behind (seconds) is stopped at
#: once: the host program (Home Assistant) must not hang while the check
#: overloads it on purpose. Lossless rates stayed under 30 ms on real
#: machines; an overload step reached 616 ms.
STOP_LATENESS = 0.2

#: The sender: only to 127.0.0.1, argv port, rate, seconds, kind, payload.
_SENDER = r"""
import socket, struct, sys, time
port, rate, seconds, kind = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
payload = bytes.fromhex(sys.argv[5])
count = int(rate * seconds)
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
start = time.perf_counter()
for i in range(count):
    data = payload
    if kind == "netflow":
        data = payload[:16] + struct.pack("!I", 30 * i) + payload[20:]
    while time.perf_counter() - start < i / rate:
        pass
    sock.sendto(data, ("127.0.0.1", port))
took = time.perf_counter() - start
sock.close()
print(count, took)
"""

SFOS_LINE = (
    b'<30>device_name="fw-example" timestamp="2026-12-11T20:12:02+0100" '
    b'device_model="SFVH" device_serial_id="X0000000000000" log_id="010101600001" '
    b'log_type="Firewall" log_component="Firewall Rule" log_subtype="Allowed" '
    b'log_version=1 severity="Information" fw_rule_id="7" fw_rule_name="LAN to WAN" '
    b'src_ip="192.0.2.2" dst_ip="198.51.100.3" protocol="TCP" src_port=50123 '
    b"dst_port=443 packets_sent=12  packets_received=13 bytes_sent=1500 "
    b'bytes_received=9000 src_zone="LAN" dst_zone="WAN" log_occurrence="1"'
)


def netflow_export() -> bytes:
    """A NetFlow v5 export of 30 TCP flows between documentation addresses."""
    header = struct.Struct("!HHIIIIBBH").pack(
        5, FLOWS_PER_EXPORT, 60_000, int(time.time()), 0, 0, 0, 0, 0
    )
    record = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH").pack(
        socket.inet_aton("192.0.2.10"),
        socket.inet_aton("198.51.100.20"),
        socket.inet_aton("203.0.113.1"),
        3,
        4,
        12,
        3456,
        57_000,
        59_500,
        50_123,
        443,
        0,
        0x18,
        6,
        0,
        64_496,
        64_511,
        24,
        16,
        0,
    )
    return header + record * FLOWS_PER_EXPORT


@dataclass(frozen=True, slots=True)
class Step:
    """One rate tried."""

    rate: int
    sent_rate: float
    sent: int
    delivered: int
    worst_lateness_ms: float
    #: Stopped because the event loop fell STOP_LATENESS behind.
    stopped: bool = False

    @property
    def lost_share(self) -> float:
        if self.stopped:
            return 1.0
        return 1 - self.delivered / self.sent if self.sent else 0.0


async def _one_rate(kind: str, rate: int, seconds: float) -> Step:
    netflow = kind == "netflow"
    port = free_port(socket.SOCK_DGRAM)
    delivered = 0

    def on_batch(batch: asnf.Batch | asnf.FlowBatch) -> None:
        nonlocal delivered
        delivered += len(batch)

    spec = asnf.ListenerSpec(
        asnf.Transport.UDP,
        port,
        asnf.Payload.NETFLOW if netflow else asnf.Payload.SYSLOG,
        bind="127.0.0.1",
    )
    subscription = (
        asnf.Subscription("asnf-validate", ["127.0.0.1"], on_batch)
        if netflow
        else asnf.Subscription(
            "asnf-validate",
            ["127.0.0.1"],
            on_batch,
            timezone=UTC,
            parser=asnf.parsers.SOPHOS_SFOS,
        )
    )
    handle = await asnf.get_hub().subscribe(spec, subscription)
    loop = asyncio.get_running_loop()
    worst = 0.0
    too_late = asyncio.Event()

    async def probe() -> None:
        nonlocal worst
        while True:
            start = loop.time()
            await asyncio.sleep(0.001)
            worst = max(worst, loop.time() - start - 0.001)
            if worst > STOP_LATENESS:
                too_late.set()

    prober = loop.create_task(probe())
    payload = netflow_export() if netflow else SFOS_LINE
    sender: asyncio.subprocess.Process | None = None
    try:
        sender = await asyncio.create_subprocess_exec(
            sys.executable,
            "-I",
            "-c",
            _SENDER,
            str(port),
            str(rate),
            str(seconds),
            kind,
            payload.hex(),
            stdout=subprocess.PIPE,
        )
        talking = loop.create_task(sender.communicate())
        waiting = loop.create_task(too_late.wait())
        await asyncio.wait((talking, waiting), return_when=asyncio.FIRST_COMPLETED)
        waiting.cancel()
        if not talking.done():
            sender.kill()
            await talking
            unit = FLOWS_PER_EXPORT if netflow else 1
            return Step(rate * unit, 0.0, 0, delivered, worst * 1000, stopped=True)
        out, _ = talking.result()
        if sender.returncode != 0:
            raise RuntimeError(f"the sender failed with exit code {sender.returncode}")
        sent_text, took_text = out.split()
        await settled(lambda: delivered, quiet=0.3, seconds=10.0)
    finally:
        prober.cancel()
        if sender is not None and sender.returncode is None:  # cancelled while sending
            sender.kill()
            await asyncio.shield(sender.wait())
        await handle.close()
    unit = FLOWS_PER_EXPORT if netflow else 1
    sent = int(sent_text)
    return Step(rate * unit, sent / float(took_text) * unit, sent * unit, delivered, worst * 1000)


async def climb(kind: str, rates: tuple[int, ...], seconds: float) -> list[Step]:
    """Rates in order until one loses or the sender cannot keep up."""
    steps: list[Step] = []
    for rate in rates:
        step = await _one_rate(kind, rate, seconds)
        steps.append(step)
        if step.lost_share > TOLERANCE or step.sent_rate < step.rate * SENDER_SHARE:
            break
    return steps


def best(steps: list[Step]) -> Step | None:
    """The highest rate that arrived without loss."""
    clean = [
        step
        for step in steps
        if step.lost_share <= TOLERANCE and step.sent_rate >= step.rate * SENDER_SHARE
    ]
    return clean[-1] if clean else None


def _judge(report: Report, name: str, unit: str, steps: list[Step], minimum: int) -> None:
    top = best(steps)
    tried = ", ".join(
        f"{step.rate:,}/s stopped ({step.worst_lateness_ms:.0f} ms late)"
        if step.stopped
        else f"{step.rate:,}/s {step.lost_share:.1%} lost"
        for step in steps
    )
    report.fact(f"{name} steps", tried)
    if top is None:
        report.add(name, WARN, f"lost {unit} already at {steps[0].rate:,}/s")
        return
    last = steps[-1]
    if last is top:
        limit = "the highest rate tried"
    elif last.stopped:
        limit = (
            f"stopped at {last.rate:,}/s: the event loop was "
            f"{last.worst_lateness_ms:.0f} ms late"
        )
    elif last.lost_share <= TOLERANCE:
        limit = f"the sender got out only {last.sent_rate:,.0f} of {last.rate:,}/s"
    else:
        limit = f"lost {last.lost_share:.1%} at {last.rate:,}/s"
    # A stopped step names its own lateness above.
    late = max(step.worst_lateness_ms for step in steps if not step.stopped)
    detail = f"{top.rate:,} {unit}/s without loss ({limit}); event loop at most {late:.0f} ms late"
    report.add(name, OK if top.rate >= minimum else WARN, detail)


async def check_throughput(report: Report, seconds: float = 2.0) -> None:
    """Both payloads, one after the other."""
    if not sys.executable:
        report.add("Throughput", SKIPPED, "no Python interpreter to run the sender with")
        return
    syslog = await climb("syslog", SYSLOG_RATES, seconds)
    _judge(report, "Throughput: Sophos syslog over UDP", "lines", syslog, MIN_SYSLOG)
    netflow = await climb("netflow", NETFLOW_RATES, seconds)
    _judge(report, "Throughput: NetFlow v5", "flows", netflow, MIN_FLOWS)
