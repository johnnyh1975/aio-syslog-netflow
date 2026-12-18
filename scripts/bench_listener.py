#!/usr/bin/env python3
"""How many datagrams per second a listener takes without loss, end to end.

WHY THIS EXISTS. scripts/bench.py measures decoding alone. What a user
sees is the whole path: the kernel socket, the event loop handing over
datagrams, admission, the ring, the work budget, decoding and delivery
to a callback. This sends real datagrams over loopback from a separate
process at fixed rates and reports, for each rate, how much arrived and
how much was lost where, and how late the event loop ran a 1 ms timer
meanwhile. The highest rate without loss is the number to watch.

    python scripts/bench_listener.py                     # syslog RFC 5424
    python scripts/bench_listener.py --payload netflow   # v5, 30 flows each
    python scripts/bench_listener.py --payload ipfix     # IPFIX, template + 30 flows
    python scripts/bench_listener.py --payload tls       # RFC 5424 over TLS
    python scripts/bench_listener.py --rates 5000 20000 --seconds 3
    python scripts/bench_listener.py --payload sfos --rates 20 200 --seconds 60 --cpu

``--cpu`` answers a different question: how much processor time the
listener's process spends at a given rate, as a share of one core, for
small machines such as a Raspberry Pi. The loop-lateness probe is left
out then, since its own wake-ups would be counted.

Over TCP and TLS nothing is lost: a sender that is faster than the
listener is slowed down by the connection instead, so there "sent/s"
falling behind the rate is the ceiling. TLS needs the openssl command.

It is a measuring tool, not a CI gate: rates on a shared runner vary
too much to fail a build on.
"""

from __future__ import annotations

import argparse
import asyncio
import socket
import struct
import subprocess
import sys
import tempfile
import time
from datetime import UTC
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import aio_syslog_netflow as asnf  # noqa: E402 -- after the path above

RATES = (2_000, 5_000, 10_000, 20_000, 40_000, 80_000)

_RFC5424 = (
    b'<134>1 2026-12-10T07:29:00.123Z fw.example.org device="SFW" - - '
    b'[log@21234 log_id="010101600001" log_type="Firewall" src_ip="192.0.2.10" '
    b'dst_ip="198.51.100.20" protocol="TCP" src_port="50123" dst_port="443"] '
    b"Connection allowed by rule 7"
)
_RFC3164 = b"<134>Dec 10 08:29:00 fw.example.org sshd[4242]: Accepted publickey for admin"

#: A real SFOS 22 line (standard format, documentation addresses), as a
#: Sophos Firewall sends it over UDP: no syslog header.
_SFOS = (
    b'device_name="SFW" timestamp="2026-12-11T20:12:24+0100" device_model="SFVH" '
    b'device_serial_id="C01001234567" log_id="010101600001" log_type="Firewall" '
    b'log_component="Firewall Rule" log_subtype="Allowed" log_version=1 severity="Information" '
    b'fw_rule_id="7" fw_rule_name="LAN to WAN" fw_rule_section="Local rule" nat_rule_id="2" '
    b'nat_rule_name="Default SNAT" policy_type=1 user_name="" user_gp="" iap="0" ips_policy_id=0 '
    b'appfilter_policy_id=0 application="" application_risk=0 application_technology="" '
    b'application_category="" vlan_id="" ether_type="IPv4 (0x0800)" bridge_name="" '
    b'bridge_display_name="" in_interface="Port1" in_display_interface="Port1" '
    b'out_interface="Port2" out_display_interface="Port2" src_mac="02:00:00:00:00:01" '
    b'dst_mac="02:00:00:00:00:02" src_ip="192.0.2.10" src_country_code="" '
    b'dst_ip="198.51.100.20" dst_country_code="" protocol="TCP" src_port=50123 dst_port=443 '
    b'sent_pkts=0 recv_pkts=0 sent_bytes=0 recv_bytes=0 tran_src_ip="203.0.113.5" '
    b'tran_src_port=0 tran_dst_ip="" tran_dst_port=0 srczonetype="LAN" srczone="LAN" '
    b'dstzonetype="WAN" dstzone="WAN" dir_disp="" connevent="Start" connid="1234567890" '
    b'vconnid="" hb_health="No Heartbeat" message="" appresolvedby="Signature" app_is_cloud=0'
)

#: Payload kinds: what is sent, and how.
KINDS = ("rfc5424", "rfc3164", "sfos", "netflow", "ipfix", "tcp", "tls")

#: The sender, run in its own interpreter so it does not share the GIL:
#: argv is port, rate, seconds, payload kind; NetFlow exports are numbered.
#: TCP and TLS send octet-counted RFC 5424 frames on one connection.
_SENDER = r"""
import socket, ssl, struct, sys, time
port, rate, seconds, kind = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
payload = bytes.fromhex(sys.argv[5])
count = int(rate * seconds)
target = ("127.0.0.1", port)
if kind in ("tcp", "tls"):
    sock = socket.create_connection(target)
    if kind == "tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE  # our own throwaway certificate
        sock = context.wrap_socket(sock)
    send = lambda data: sock.sendall(b"%d " % len(data) + data)
else:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    send = lambda data: sock.sendto(data, target)
start = time.perf_counter()
for i in range(count):
    data = payload
    if kind == "netflow":
        data = payload[:16] + struct.pack("!I", 30 * i) + payload[20:]
    elif kind == "ipfix":
        data = payload[:8] + struct.pack("!I", 30 * i) + payload[12:]
    while time.perf_counter() - start < i / rate:
        pass
    send(data)
took = time.perf_counter() - start
if kind == "tls":
    sock = sock.unwrap()  # close_notify: the listener reads every record first
sock.close()
print(count, took)
"""


def _certificate(directory: Path) -> asnf.TlsSettings:
    """A throwaway self-signed certificate for the TLS runs."""
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-nodes", "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=bench.example.org"],
        check=True, capture_output=True,
    )  # fmt: skip
    return asnf.TlsSettings(certfile=str(cert), keyfile=str(key))


def _netflow_export() -> bytes:
    header = struct.Struct("!HHIIIIBBH").pack(5, 30, 10_000, int(time.time()), 0, 0, 0, 0, 0)
    record = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH").pack(
        socket.inet_aton("192.0.2.10"),
        socket.inet_aton("198.51.100.20"),
        socket.inet_aton("203.0.113.1"),
        3,
        4,
        12,
        3456,
        7_000,
        9_500,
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
    return header + record * 30


def _ipfix_export() -> bytes:
    """An IPFIX message with its template and 30 flows of the v5 export's
    fields, start and end in milliseconds since the epoch."""
    fields = [
        (8, 4), (12, 4), (15, 4), (10, 4), (14, 4), (2, 8), (1, 8), (152, 8), (153, 8),
        (7, 2), (11, 2), (6, 1), (4, 1), (5, 1), (16, 4), (17, 4), (9, 1), (13, 1),
    ]  # fmt: skip
    specs = b"".join(struct.pack("!HH", element, length) for element, length in fields)
    template = struct.pack("!HHHH", 2, 8 + len(specs), 256, len(fields)) + specs
    now_ms = int(time.time() * 1000)
    record = struct.pack(
        "!4s4s4sIIQQQQHHBBBIIBB",
        socket.inet_aton("192.0.2.10"),
        socket.inet_aton("198.51.100.20"),
        socket.inet_aton("203.0.113.1"),
        3,
        4,
        12,
        3456,
        now_ms - 3000,
        now_ms - 500,
        50_123,
        443,
        0x18,
        6,
        0,
        64_496,
        64_511,
        24,
        16,
    )
    data = struct.pack("!HH", 256, 4 + 30 * len(record)) + record * 30
    body = template + data
    return struct.pack("!HHIII", 10, 16 + len(body), int(time.time()), 0, 0) + body


def _free_port(kind: socket.SocketKind = socket.SOCK_DGRAM) -> int:
    with socket.socket(socket.AF_INET, kind) as probe:
        probe.bind(("127.0.0.1", 0))
        port: int = probe.getsockname()[1]
    return port


async def _one_rate(
    kind: str, rate: int, seconds: float, tls: asnf.TlsSettings | None = None, *, cpu: bool = False
) -> dict[str, Any]:
    netflow = kind in ("netflow", "ipfix")
    payload = {"netflow": _netflow_export, "ipfix": _ipfix_export}.get(kind, lambda: b"")()
    payload = payload or {"rfc3164": _RFC3164, "sfos": _SFOS}.get(kind, _RFC5424)
    stream = kind in ("tcp", "tls")
    port = _free_port(socket.SOCK_STREAM if stream else socket.SOCK_DGRAM)
    delivered = 0

    def on_batch(batch: Any) -> None:
        nonlocal delivered
        delivered += len(batch)

    transport = {"tcp": asnf.Transport.TCP, "tls": asnf.Transport.TLS}.get(kind, asnf.Transport.UDP)
    spec = asnf.ListenerSpec(
        transport,
        port,
        asnf.Payload.NETFLOW if netflow else asnf.Payload.SYSLOG,
        bind="127.0.0.1",
        tls=tls if kind == "tls" else None,
    )
    options: dict[str, Any] = (
        {"netflow": asnf.NetFlowFilter([5, 10]), "on_flows": on_batch}
        if netflow
        else {"timezone": UTC, "on_batch": on_batch}
        | ({"parser": asnf.parsers.SOPHOS_SFOS} if kind == "sfos" else {})
    )
    handle = await asnf.get_hub().subscribe(
        spec, asnf.Subscription("bench", ["127.0.0.1"], **options)
    )
    loop = asyncio.get_running_loop()
    worst = 0.0

    async def probe() -> None:
        nonlocal worst
        while True:
            start = loop.time()
            await asyncio.sleep(0.001)
            worst = max(worst, loop.time() - start - 0.001)

    prober = None if cpu else loop.create_task(probe())
    cpu_start, wall_start = time.process_time(), time.perf_counter()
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
        out, _ = await sender.communicate()
        if sender.returncode != 0:
            raise RuntimeError(f"the sender failed with exit code {sender.returncode}")
        sent, took = out.split()
        unit = 30 if netflow else 1
        listener = handle._listener
        for _ in range(500):
            await listener.update_kernel_drops()
            done = not listener._ring and not any(m.pending for m in listener._members)
            # A stream may still be in the socket buffers when the sender ends.
            if done and (not stream or delivered >= int(sent) * unit):
                break
            await asyncio.sleep(0.01)
        cpu_share = (time.process_time() - cpu_start) / (time.perf_counter() - wall_start)
        await asyncio.sleep(0.2)
        stats = handle.stats()["listener"]
    finally:
        if prober is not None:
            prober.cancel()
        await handle.close()
    sent_units = int(sent) * unit
    return {
        "rate": rate,
        "sent_rate": int(sent) / float(took),
        "delivered": delivered,
        "lost_share": 1 - delivered / sent_units,
        "kernel_drops": stats.get("kernel_drops"),
        "ring_overflow": stats["ring_overflow"],
        "worst_lateness_ms": worst * 1000,
        "cpu_share": cpu_share,
    }


async def _main(kind: str, rates: list[int], seconds: float, *, cpu: bool = False) -> int:
    print(f"payload {kind}; {seconds:g} s per rate")
    last = "cpu" if cpu else "late ms"
    print(f"{'rate/s':>8} {'sent/s':>8} {'lost':>7} {'kernel':>7} {'ring':>7} {last:>8}")
    with tempfile.TemporaryDirectory() as directory:
        tls = _certificate(Path(directory)) if kind == "tls" else None
        for rate in rates:
            result = await _one_rate(kind, rate, seconds, tls, cpu=cpu)
            measure = (
                f"{result['cpu_share']:>8.2%}" if cpu else f"{result['worst_lateness_ms']:>8.1f}"
            )
            print(
                f"{result['rate']:>8} {result['sent_rate']:>8.0f} {result['lost_share']:>7.1%} "
                f"{result['kernel_drops']!s:>7} {result['ring_overflow']:>7} {measure}"
            )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--payload", choices=KINDS, default="rfc5424")
    parser.add_argument("--rates", type=int, nargs="+", default=list(RATES))
    parser.add_argument("--seconds", type=float, default=2.0)
    parser.add_argument(
        "--cpu", action="store_true", help="report the listener's processor time, not lateness"
    )
    args = parser.parse_args(argv)
    return asyncio.run(_main(args.payload, args.rates, args.seconds, cpu=args.cpu))


if __name__ == "__main__":
    sys.exit(main())
