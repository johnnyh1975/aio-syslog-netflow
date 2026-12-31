#!/usr/bin/env python3
"""A long run of every kind of port at once, without real hardware.

WHY THIS EXISTS. The unit tests prove behaviour in seconds; the bench
proves throughput in seconds. Neither shows what hours do: a counter or
a table that grows with every message, a connection slot that is not
given back after the thousandth reconnect, a TLS context that leaks on
each handshake. A real firewall shows that too, but only for the ports
it uses (SFOS 22 sends syslog over UDP reliably, over TCP and TLS
hardly). This runs all of them side by side on loopback:

- syslog over UDP: real SFOS 22 lines (standard and legacy), read by
  the Sophos parser with its event presets and its repeats held back; on
  another port RFC 5424 and RFC 3164 lines;
- the same for each other device parser, with the corpus lines it reads;
- syslog over TCP from two senders at once, one LF-framed like SFOS,
  one octet-counted;
- syslog over TLS (LF) and mutual TLS (octet-counted), every
  connection closed with close_notify but every fifth without;
- NetFlow v5 and IPFIX (template in every message).

Every port has three subscriptions at once: the main one, a second one
that must receive exactly the same, and a third whose source never
sends, which must receive nothing.

Senders run in their own processes and work in cycles: connect, send
for ``--cycle`` seconds at ``--rate``, close, rest for ``--gap``
seconds. So stream senders reconnect once a cycle. Every
``--restart-every`` cycles the collector closes all its listeners in a
rest and opens them again, as a Home Assistant restart does.

Every minute it samples the process's memory (RSS), the library's own
live objects, the event loop's worst lateness and every port's health.
At the end it compares, per stream, what was sent with what arrived,
and fails (exit code 1) on:

- any message lost or any error counter above zero;
- a parser's port without a single repeat, or whose repeats and passed
  messages are not all that arrived, and a device parser's without an event;
- a health other than "ok" at a sample;
- the library's own objects growing between the first and last quarter;
- over the second half (only for runs of 20 minutes or more), growth per
  hour of the memory in use: more than ``--max-growth`` MB that the C
  library's malloc has handed out, or more than ``--max-block-growth``
  blocks of Python's own allocator;
- in runs of an hour or more, RSS growing faster than ``--max-rss-growth``
  MB per hour over the second half. RSS also holds what malloc has got
  back and keeps for later. That part differs by several MB an hour from
  run to run, so this limit is wide: it is for memory neither allocator
  knows of.

    python scripts/soak.py --minutes 60 --report soak.json
    python scripts/soak.py --minutes 2 --cycle 10 --gap 2     # quick look

Needs the openssl command for the TLS certificates.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import ctypes
import gc
import json
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

import aio_syslog_netflow as asnf  # noqa: E402 -- after the path above
from aio_syslog_netflow import testing  # noqa: E402

#: Counters that must stay at zero for a run to pass.
BAD_COUNTERS = (
    "oversize", "malformed", "unsupported_version", "ring_overflow", "kernel_drops",
    "framing_errors", "messages_cut", "bytes_skipped", "truncated", "tls_on_plain_port",
    "connections_rejected", "connections_rate_limited", "connections_evicted",
    "connections_broken", "flows_missing", "exports_missing", "missing_template",
    "records_capped", "records_truncated", "socket_errors", "internal_errors",
    "tls_handshake_failures", "callback_errors", "parse_errors", "rejected_acl",
    "not_utf8", "rfc5424_invalid",
)  # fmt: skip

#: Counters that are levels, not sums: kept from the last listener only.
LEVELS = frozenset(
    {"rcvbuf_effective", "ring_bytes", "ring_senders", "connections_open", "pending",
     "exporters", "exporters_learning", "templates", "senders_tracked",
     "senders_not_tracked", "callback_ms_max"}
)  # fmt: skip

#: The source of each port's third subscription: no sender uses it, so
#: that subscription must receive nothing.
STRANGER = "192.0.2.99"

_RFC5424 = (
    '<134>1 2026-12-10T07:29:00.123Z fw.example.org app 42 ID47 [ex@32473 k="v"] an RFC 5424 line'
)
_RFC3164 = "<134>Dec 10 08:29:00 fw.example.org sshd[4242]: Accepted publickey for admin"


# --------------------------------------------------------------------------
# The sender, run as "soak.py --sender <json>" in its own interpreter.


def _sender(spec: dict[str, Any]) -> None:
    """Send ``spec["lines"]`` in cycles; print how many units went out."""
    lines = [bytes.fromhex(line) for line in spec["lines"]]
    kind, port, rate = spec["kind"], spec["port"], spec["rate"]
    t0, cycles, cycle, gap = spec["t0"], spec["cycles"], spec["cycle"], spec["gap"]
    target = ("127.0.0.1", port)
    sent = 0
    sequence = 0
    tick = 0.01
    for number in range(cycles):
        start = t0 + number * (cycle + gap)
        end = start + cycle
        while time.time() < start:
            time.sleep(0.005)
        send, finish = _open(spec, target, abrupt=bool(spec.get("abrupt")) and number % 5 == 4)
        index = 0
        due = 0.0
        began = time.time()
        while (now := time.time()) < end:
            due = (now - began) * rate
            while index < due:
                data = lines[index % len(lines)]
                if kind == "netflow":
                    data = data[:8] + struct.pack("!I", int(now)) + data[12:16]
                    data += struct.pack("!I", sequence) + lines[0][20:]
                    sequence += 30
                elif kind == "ipfix":
                    data = data[:4] + struct.pack("!II", int(now), sequence) + data[12:]
                    sequence += 30
                send(data)
                index += 1
                sent += 30 if kind in ("netflow", "ipfix") else 1
            time.sleep(tick)
        finish()
    print(sent)


def _open(spec: dict[str, Any], target: tuple[str, int], *, abrupt: bool) -> tuple[Any, Any]:
    kind = spec["kind"]
    if kind in ("udp", "netflow", "ipfix"):
        datagrams = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        datagrams.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
        return (lambda data: datagrams.sendto(data, target)), datagrams.close
    for _ in range(100):  # the listener may still be opening after a restart
        try:
            raw = socket.create_connection(target, timeout=5)
            break
        except OSError:
            time.sleep(0.05)
    else:
        raise SystemExit(f"cannot connect to {target}")
    sock: Any = raw
    if kind == "tls":
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2  # RFC 9325: no TLS 1.0 or 1.1
        context.load_verify_locations(spec["server_ca"])
        if spec.get("client_cert"):
            context.load_cert_chain(spec["client_cert"], spec["client_key"])
        sock = context.wrap_socket(raw, server_hostname="syslog.example.org")
    octets = spec["framing"] == "octet"

    def send(data: bytes) -> None:
        sock.sendall(b"%d " % len(data) + data if octets else data + b"\n")

    def finish() -> None:
        if kind == "tls" and not abrupt:
            sock.unwrap().close()  # close_notify: the listener reads every record first
            return
        if kind == "tcp":
            sock.shutdown(socket.SHUT_WR)
        sock.close()

    return send, finish


# --------------------------------------------------------------------------
# Payloads.


def _sophos_lines() -> list[str]:
    lines = []
    for folder in ("sophos", "sophos-legacy"):
        for path in sorted((ROOT / "tests" / "corpus" / folder).glob("*.json")):
            line = json.loads(path.read_text())
            pri = line["facility"] * 8 + line["severity"]
            lines.append(f"<{pri}>{line['msg']}")
    return lines


def _device_lines(parser: asnf.parsers.Parser) -> list[str]:
    """The corpus lines ``parser`` reads whole, behind a syslog header or not."""
    corpus = ROOT / "tests" / "corpus"
    lines: list[str] = []
    for path in corpus.glob("*/*.json"):
        found = json.loads(path.read_text())
        if isinstance(found, dict):
            texts = [found.get("input"), *found.get("lines", ())]
            lines += [text for text in texts if isinstance(text, str)]
    messages = {line: testing.message(line, parser=parser) for line in sorted(set(lines))}
    return [
        line
        for line, message in messages.items()
        if message.parser is not None and not message.fields_partial
    ]


def _netflow_export() -> bytes:
    header = struct.pack("!HHIIIIBBH", 5, 30, 10_000, int(time.time()), 0, 0, 0, 0, 0)
    record = struct.pack(
        "!4s4s4sHHIIIIHHBBBBHHBBH",
        socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20"),
        socket.inet_aton("203.0.113.1"), 3, 4, 12, 3456, 7_000, 9_500, 50_123, 443,
        0, 0x18, 6, 0, 64_496, 64_511, 24, 16, 0,
    )  # fmt: skip
    return header + record * 30


def _ipfix_export() -> bytes:
    fields = [
        (8, 4), (12, 4), (15, 4), (10, 4), (14, 4), (2, 8), (1, 8), (152, 8), (153, 8),
        (7, 2), (11, 2), (6, 1), (4, 1), (5, 1), (16, 4), (17, 4), (9, 1), (13, 1),
    ]  # fmt: skip
    specs = b"".join(struct.pack("!HH", element, length) for element, length in fields)
    template = struct.pack("!HHHH", 2, 8 + len(specs), 256, len(fields)) + specs
    now_ms = int(time.time() * 1000)
    record = struct.pack(
        "!4s4s4sIIQQQQHHBBBIIBB",
        socket.inet_aton("192.0.2.10"), socket.inet_aton("198.51.100.20"),
        socket.inet_aton("203.0.113.1"), 3, 4, 12, 3456, now_ms - 3000, now_ms - 500,
        50_123, 443, 0x18, 6, 0, 64_496, 64_511, 24, 16,
    )  # fmt: skip
    data = struct.pack("!HH", 256, 4 + 30 * len(record)) + record * 30
    body = template + data
    return struct.pack("!HHIII", 10, 16 + len(body), int(time.time()), 0, 0) + body


def _openssl(*args: str | Path) -> None:
    subprocess.run(["openssl", *map(str, args)], check=True, capture_output=True)  # noqa: S603, S607


def _pki(directory: Path) -> dict[str, str]:
    """A server CA and certificate, and a client CA and certificate."""

    def key(path: Path) -> None:
        _openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)

    def ca(name: str) -> tuple[Path, Path]:
        cert, private = directory / f"{name}.pem", directory / f"{name}.key"
        key(private)
        _openssl(
            "req", "-x509", "-new", "-key", private, "-out", cert, "-days", "30",
            "-subj", f"/CN={name}", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        )  # fmt: skip
        return cert, private

    def issue(name: str, authority: tuple[Path, Path], extra: str) -> tuple[Path, Path]:
        cert, private = directory / f"{name}.pem", directory / f"{name}.key"
        csr, ext = directory / f"{name}.csr", directory / f"{name}.ext"
        ext.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "authorityKeyIdentifier=keyid,issuer\nsubjectKeyIdentifier=hash\n" + extra
        )
        key(private)
        _openssl("req", "-new", "-key", private, "-out", csr, "-subj", f"/CN={name}")
        _openssl(
            "x509", "-req", "-in", csr, "-CA", authority[0], "-CAkey", authority[1],
            "-CAcreateserial", "-out", cert, "-days", "30", "-extfile", ext,
        )  # fmt: skip
        return cert, private

    server_ca, client_ca = ca("server-ca"), ca("client-ca")
    server = issue("server", server_ca, "subjectAltName=DNS:syslog.example.org\n")
    client = issue("client", client_ca, "extendedKeyUsage=clientAuth\n")
    return {
        "server_ca": str(server_ca[0]), "server_cert": str(server[0]),
        "server_key": str(server[1]), "client_ca": str(client_ca[0]),
        "client_cert": str(client[0]), "client_key": str(client[1]),
    }  # fmt: skip


# --------------------------------------------------------------------------
# The collector.


@dataclass
class Port:
    """One listener and the subscriptions on it, reopened on restarts."""

    name: str
    spec: asnf.ListenerSpec
    owners: list[str]
    options: dict[str, Any] = field(default_factory=dict)
    #: Options of the other subscriptions on the port.
    shared: dict[str, Any] = field(default_factory=lambda: {"timezone": UTC})
    handles: list[asnf.SubscriptionHandle] = field(default_factory=list)
    #: Units delivered per owner.
    delivered: collections.Counter[str] = field(default_factory=collections.Counter)
    #: Counters summed over every opening of the listener.
    totals: dict[str, float] = field(default_factory=dict)
    levels: dict[str, Any] = field(default_factory=dict)
    events: int = 0
    #: Messages the repeat filter let through and held back.
    passed: int = 0
    repeats: int = 0
    #: How many different lines its senders have.
    lines: int = 0
    #: Whether every pass of these lines has some an event rule reports.
    eventful: bool = False
    _filter: asnf.RepeatFilter | None = None

    @property
    def _callback(self) -> str:
        return "on_flows" if self.spec.payload is asnf.Payload.NETFLOW else "on_batch"

    async def open(self) -> None:
        detector = None
        parser = self.options.get("parser")
        if parser is not None:
            detector = asnf.EventDetector(parser.rules)
            self._filter = asnf.RepeatFilter(ignore_fields=parser.repeat_ignore)
        for owner in self.owners:
            options = self.options if owner == self.owners[0] else self.shared
            sources = [STRANGER] if owner.endswith("-stranger") else ["127.0.0.1"]
            self.handles.append(
                await asnf.get_hub().subscribe(
                    self.spec,
                    asnf.Subscription(
                        owner,
                        sources,
                        **{self._callback: self._counter(owner, detector)},
                        **options,
                    ),
                )
            )

    def _counter(self, owner: str, detector: asnf.EventDetector | None) -> Any:
        repeats = self._filter

        def on_batch(batch: Any) -> None:
            if isinstance(batch, asnf.FlowBatch):
                self.delivered[owner] += len(batch.flows)
                return
            self.delivered[owner] += len(batch.messages)
            if detector is not None and owner == self.owners[0]:
                self.events += len(detector.feed(batch))
            if repeats is not None and owner == self.owners[0]:
                passed, ended = repeats.filter(batch)
                self.passed += len(passed)
                self.repeats += sum(repeat.repeats for repeat in ended)

        return on_batch

    def add_stats(self) -> None:
        """Fold the open listener's counters into the totals."""
        for handle in self.handles:
            stats = handle.stats()
            parts = [("listener", stats["listener"])] if handle is self.handles[0] else []
            parts.append(("subscription", stats["subscription"]))
            for _, values in parts:
                for name, value in values.items():
                    if not isinstance(value, int | float) or isinstance(value, bool):
                        continue
                    if name in LEVELS:
                        self.levels[name] = value
                    else:
                        self.totals[name] = self.totals.get(name, 0) + value

    async def close(self) -> None:
        self.add_stats()
        # Taken off first: a sample while they close must not count a
        # subscription the run itself has closed as unhealthy.
        handles, self.handles = self.handles, []
        for handle in handles:
            await handle.close()
        if self._filter is not None:
            self.repeats += sum(repeat.repeats for repeat in self._filter.flush(float("inf")))
            self._filter = None

    def watched(self) -> int:
        """Objects the repeat filter may keep: a run and its message for
        each line of the corpus. What it keeps beyond that counts as growth."""
        return 0 if self._filter is None else 2 * min(len(self._filter), self.lines)

    def health(self) -> list[str]:
        return [handle.health().status.value for handle in self.handles]


def _library_objects() -> int:
    count = 0
    for obj in gc.get_objects():
        module = getattr(type(obj), "__module__", None)
        if isinstance(module, str) and module.startswith("aio_syslog_netflow"):
            count += 1
    return count


def _rss_mb() -> float | None:
    try:
        for row in Path("/proc/self/status").read_text().splitlines():
            if row.startswith("VmRSS:"):
                return int(row.split()[1]) / 1024
    except OSError:
        pass
    return None


class _MallocInfo(ctypes.Structure):
    """glibc's ``struct mallinfo2``."""

    _fields_ = tuple(
        (name, ctypes.c_size_t)
        for name in ("arena", "ordblks", "smblks", "hblks", "hblkhd",
                     "usmblks", "fsmblks", "uordblks", "fordblks", "keepcost")
    )  # fmt: skip


def _malloc_used_mb() -> float | None:
    """What malloc has handed out and not got back; None without glibc
    2.33 or later. Python's small objects are not in it."""
    try:
        mallinfo2 = ctypes.CDLL(None).mallinfo2
    except (AttributeError, OSError, TypeError):
        return None
    mallinfo2.restype = _MallocInfo
    info = mallinfo2()
    return float(info.uordblks + info.hblkhd) / 1024 / 1024


def _memory() -> dict[str, float | None]:
    return {
        "rss_mb": _rss_mb(),
        "malloc_used_mb": _malloc_used_mb(),
        "python_blocks": sys.getallocatedblocks(),
    }


def _slope_per_hour(points: list[tuple[float, float]]) -> float:
    """Least-squares slope of (seconds, value) points, per hour."""
    n = len(points)
    if n < 3:
        return 0.0
    mean_x = sum(x for x, _ in points) / n
    mean_y = sum(y for _, y in points) / n
    var = sum((x - mean_x) ** 2 for x, _ in points)
    if var == 0:
        return 0.0
    cov = sum((x - mean_x) * (y - mean_y) for x, y in points)
    return cov / var * 3600


def _free_port(kind: socket.SocketKind, taken: set[int]) -> int:
    """A free port that is not in ``taken``, and is from now on.

    The probe lets go of the port at once, and the listener binds it only
    later: until then the system may name the same port again.
    """
    while True:
        with socket.socket(socket.AF_INET, kind) as probe:
            probe.bind(("127.0.0.1", 0))
            port: int = probe.getsockname()[1]
        if port not in taken:
            taken.add(port)
            return port


async def _run(args: argparse.Namespace) -> dict[str, Any]:
    loop = asyncio.get_running_loop()
    directory = Path(tempfile.mkdtemp(prefix="asnf-soak-"))
    pki = _pki(directory)
    server = asnf.TlsSettings(certfile=pki["server_cert"], keyfile=pki["server_key"])
    mutual = asnf.TlsSettings(
        certfile=pki["server_cert"], keyfile=pki["server_key"], client_ca=pki["client_ca"]
    )
    syslog = asnf.Payload.SYSLOG
    flows = asnf.Payload.NETFLOW
    sfos = {"parser": asnf.parsers.SOPHOS_SFOS, "timezone": UTC}
    plain = {"timezone": UTC}
    taken: set[int] = set()

    def make(
        name: str,
        transport: asnf.Transport,
        payload: asnf.Payload,
        options: dict[str, Any],
        tls: asnf.TlsSettings | None = None,
    ) -> Port:
        kind = socket.SOCK_DGRAM if transport is asnf.Transport.UDP else socket.SOCK_STREAM
        port = _free_port(kind, taken)
        spec = asnf.ListenerSpec(transport, port, payload, bind="127.0.0.1", tls=tls)
        shared = plain if payload is syslog else options
        # Every port: the main subscription, a second one that must see
        # the same, and a third whose source never sends.
        owners = [name, f"{name}-shared", f"{name}-stranger"]
        return Port(name, spec, owners, options, shared)

    devices = {
        f"udp-{parser.name}": parser
        for parser in (
            asnf.parsers.LINUX_FIREWALL,
            asnf.parsers.MIKROTIK,
            asnf.parsers.OPENWRT,
            asnf.parsers.PF_FILTERLOG,
            asnf.parsers.PF_FIREWALL,
            asnf.parsers.PROXMOX,
            asnf.parsers.UNIFI,
        )
    }
    v5, v10 = {"netflow": asnf.NetFlowFilter([5])}, {"netflow": asnf.NetFlowFilter([10])}
    ports = {
        "udp": make("udp", asnf.Transport.UDP, syslog, sfos),
        "udp-rfc": make("udp-rfc", asnf.Transport.UDP, syslog, plain),
        "tcp": make("tcp", asnf.Transport.TCP, syslog, sfos),
        "tls": make("tls", asnf.Transport.TLS, syslog, sfos, server),
        "mtls": make("mtls", asnf.Transport.TLS, syslog, sfos, mutual),
        "netflow": make("netflow", asnf.Transport.UDP, flows, v5),
        "ipfix": make("ipfix", asnf.Transport.UDP, flows, v10),
    }  # fmt: skip
    for name, parser in devices.items():
        options = {"parser": parser, "timezone": UTC}
        ports[name] = make(name, asnf.Transport.UDP, syslog, options)
        ports[name].eventful = True
    for port in ports.values():
        await port.open()

    sophos = _sophos_lines()
    hexed = [line.encode().hex() for line in sophos]
    rate, flow_rate = args.rate, args.flow_rate
    senders = [
        # (port, the owner whose count it feeds, spec)
        ("udp", {"kind": "udp", "rate": rate, "lines": hexed}),
        ("udp-rfc", {"kind": "udp", "rate": rate / 4,
                     "lines": [_RFC5424.encode().hex(), _RFC3164.encode().hex()]}),
        ("tcp", {"kind": "tcp", "rate": rate / 2, "lines": hexed, "framing": "lf"}),
        ("tcp", {"kind": "tcp", "rate": rate / 2, "lines": hexed, "framing": "octet"}),
        ("tls", {"kind": "tls", "rate": rate, "lines": hexed, "framing": "lf", "abrupt": True}),
        ("mtls", {"kind": "tls", "rate": rate, "lines": hexed, "framing": "octet",
                  "abrupt": True, "client_cert": pki["client_cert"],
                  "client_key": pki["client_key"]}),
        ("netflow", {"kind": "netflow", "rate": flow_rate, "lines": [_netflow_export().hex()]}),
        ("ipfix", {"kind": "ipfix", "rate": flow_rate / 5, "lines": [_ipfix_export().hex()]}),
    ]  # fmt: skip
    for name, parser in devices.items():
        hexes = [line.encode().hex() for line in _device_lines(parser)]
        senders.append((name, {"kind": "udp", "rate": rate / 4, "lines": hexes}))
    for name, spec in senders:
        ports[name].lines = len(set(spec["lines"]))
    cycles = max(1, round(args.minutes * 60 / (args.cycle + args.gap)))
    t0 = time.time() + 2
    processes = []
    for name, spec in senders:
        spec |= {
            "port": ports[name].spec.port, "t0": t0, "cycles": cycles, "cycle": args.cycle,
            "gap": args.gap, "server_ca": pki["server_ca"],
        }  # fmt: skip
        spec.setdefault("framing", "lf")
        processes.append(
            (name, await asyncio.create_subprocess_exec(
                sys.executable, "-I", __file__, "--sender", json.dumps(spec),
                stdout=subprocess.PIPE,
            ))
        )  # fmt: skip

    worst = 0.0

    async def probe() -> None:
        nonlocal worst
        while True:
            start = loop.time()
            await asyncio.sleep(0.001)
            worst = max(worst, loop.time() - start - 0.001)

    samples: list[dict[str, Any]] = []
    unhealthy: list[dict[str, Any]] = []

    async def sample() -> None:
        nonlocal worst
        began = time.time()
        while True:
            objects = await loop.run_in_executor(None, _library_objects)
            objects -= sum(port.watched() for port in ports.values())
            health = {name: port.health() for name, port in ports.items()}
            point = {
                "minute": round((time.time() - began) / 60, 1),
                **_memory(),
                "library_objects": objects,
                "worst_lateness_ms": round(worst * 1000, 1),
                "received": sum(sum(p.delivered.values()) for p in ports.values()),
            }
            samples.append(point)
            bad = {n: h for n, h in health.items() if any(s != "ok" for s in h)}
            if bad:
                unhealthy.append({"minute": point["minute"], "health": bad})
            if args.verbose:
                print(json.dumps(point), flush=True)
            worst = 0.0
            await asyncio.sleep(args.sample)

    async def restarts() -> None:
        for number in range(cycles - 1):
            if (number + 1) % args.restart_every:
                continue
            # The middle of the rest after cycle "number".
            at = t0 + number * (args.cycle + args.gap) + args.cycle + args.gap / 2
            await asyncio.sleep(max(0.0, at - time.time()))
            for port in ports.values():
                await port.close()
            for port in ports.values():
                await port.open()

    tasks = [loop.create_task(probe()), loop.create_task(sample()), loop.create_task(restarts())]
    sent: dict[str, int] = collections.Counter()
    try:
        for name, process in processes:
            out, _ = await process.communicate()
            if process.returncode != 0:
                raise RuntimeError(f"the {name} sender failed with exit code {process.returncode}")
            sent[name] += int(out.split()[-1])
        # Let the last lines through the socket buffers and the ring.
        for _ in range(300):
            if all(
                port.delivered[owner] >= sent[name]
                for name, port in ports.items()
                for owner in port.owners
                if not owner.endswith("-stranger")
            ):
                break
            await asyncio.sleep(0.1)
        await asyncio.sleep(0.5)
        tasks[1].cancel()
        samples.append(
            {
                "minute": round((time.time() - t0) / 60, 1),
                **_memory(),
                "library_objects": await loop.run_in_executor(None, _library_objects)
                - sum(port.watched() for port in ports.values()),
                "worst_lateness_ms": round(worst * 1000, 1),
                "received": sum(sum(p.delivered.values()) for p in ports.values()),
            }
        )
    finally:
        for task in tasks:
            task.cancel()
        for port in ports.values():
            await port.close()
    return _verdict(args, ports, sent, samples, unhealthy, cycles)


def _verdict(
    args: argparse.Namespace,
    ports: dict[str, Port],
    sent: dict[str, int],
    samples: list[dict[str, Any]],
    unhealthy: list[dict[str, Any]],
    cycles: int,
) -> dict[str, Any]:
    failures: list[str] = []
    streams: dict[str, dict[str, Any]] = {}
    for name, port in ports.items():
        for owner in port.owners:
            got = port.delivered[owner]
            expected = 0 if owner.endswith("-stranger") else sent[name]
            streams[owner] = {"sent": sent[name], "delivered": got}
            if got != expected:
                failures.append(f"{owner}: expected {expected}, delivered {got}")
        bad = {c: port.totals[c] for c in BAD_COUNTERS if port.totals.get(c)}
        if bad:
            failures.append(f"{name}: {bad}")
        if port.options.get("parser") is not None:
            streams[port.owners[0]] |= {"events": port.events, "repeats": port.repeats}
            if not port.repeats or (port.eventful and not port.events):
                failures.append(f"{name}: {port.events} events, {port.repeats} repeats")
            if port.passed + port.repeats != port.delivered[port.owners[0]]:
                failures.append(f"{name}: {port.passed} passed and {port.repeats} held back")
        streams[port.owners[0]]["counters"] = {k: v for k, v in sorted(port.totals.items()) if v}
    if unhealthy:
        failures.append(f"health not ok at {len(unhealthy)} samples: {unhealthy[:3]}")
    quarter = max(1, len(samples) // 4)
    first = max(s["library_objects"] for s in samples[1 : 1 + quarter] or samples[:1])
    last = max(s["library_objects"] for s in samples[-quarter:])
    # Batches in flight and messages kept for display come and go: a
    # little headroom, no growth.
    if last > first * 1.2 + 50:
        failures.append(f"library objects grew from {first} to {last}")
    minutes = args.minutes
    growth = {}
    for name, limit, needed in (
        ("malloc_used_mb", args.max_growth, 20),
        ("python_blocks", args.max_block_growth, 20),
        ("rss_mb", args.max_rss_growth, 60),
    ):
        half = [
            (s["minute"] * 60, s[name])
            for s in samples
            if s[name] is not None and s["minute"] >= minutes / 2
        ]
        growth[name] = round(_slope_per_hour(half), 2)
        if minutes >= needed and growth[name] > limit:
            failures.append(f"{name} grew {growth[name]:.1f} per hour over the second half")
    return {
        "minutes": minutes,
        "cycles": cycles,
        "restarts": (cycles - 1) // args.restart_every,
        "rate": args.rate,
        "flow_rate": args.flow_rate,
        "python": sys.version.split()[0],
        "streams": streams,
        "growth_per_hour_second_half": growth,
        "library_objects_first_quarter_max": first,
        "library_objects_last_quarter_max": last,
        "worst_lateness_ms": max(s["worst_lateness_ms"] for s in samples),
        "samples": samples,
        "failures": failures,
        "passed": not failures,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--minutes", type=float, default=60.0)
    parser.add_argument(
        "--rate", type=float, default=200.0, help="syslog lines per second per port"
    )
    parser.add_argument(
        "--flow-rate",
        type=float,
        default=100.0,
        help="NetFlow v5 exports per second (30 flows each)",
    )
    parser.add_argument(
        "--cycle", type=float, default=55.0, help="seconds a sender sends per connection"
    )
    parser.add_argument("--gap", type=float, default=5.0, help="seconds of rest between cycles")
    parser.add_argument(
        "--restart-every", type=int, default=10, help="cycles between collector restarts"
    )
    parser.add_argument("--sample", type=float, default=60.0, help="seconds between samples")
    parser.add_argument("--max-growth", type=float, default=5.0, help="MB per hour in malloc")
    parser.add_argument(
        "--max-block-growth", type=float, default=20_000, help="blocks per hour in Python"
    )
    parser.add_argument("--max-rss-growth", type=float, default=20.0, help="MB per hour")
    parser.add_argument("--report", type=Path, help="write the JSON report here")
    parser.add_argument("--verbose", action="store_true", help="print every sample")
    parser.add_argument("--sender", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.sender:
        _sender(json.loads(args.sender))
        return 0
    report = asyncio.run(_run(args))
    if args.report:
        args.report.write_text(json.dumps(report, indent=1) + "\n")
    summary = {k: v for k, v in report.items() if k != "samples"}
    print(json.dumps(summary, indent=1))
    print("PASSED" if report["passed"] else "FAILED")
    sys.stdout.flush()
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
