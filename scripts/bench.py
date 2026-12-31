#!/usr/bin/env python3
"""Throughput of the decoding paths, and whether a change made them slower.

WHY THIS EXISTS. Idea from netflume, which tracks its parse speed in CI.
Everything a listener receives goes through these functions inside the
Home Assistant event loop, so a change that makes them twice as slow
halves the rate at which a busy firewall can be followed, and no test
would notice. The work budget keeps the loop responsive either way; this
keeps the budget from being spent on nothing.

WHAT IS MEASURED. Pure decoding, no sockets: a NetFlow v5 export of 30
flows through ``NetflowDecoder`` (sequence tracking included), an RFC
5424 and an RFC 3164 line through ``decode_syslog``, octet-counted TCP
framing, a real SFOS firewall line through the SFOS tokenizer, and a
firewall line of each other device through its parser. Each workload
reports nanoseconds per unit (flow, message).

    python scripts/bench.py run                     # this checkout
    python scripts/bench.py ab --base ../main/src   # base against this one

``ab`` runs the two source trees alternately in fresh interpreters on the
same machine, several rounds, and compares medians: absolute numbers
from a shared CI runner mean little, a ratio measured back to back does.
Exit 1 if any workload got slower than ``--tolerance`` allows.
"""

from __future__ import annotations

import argparse
import json
import socket
import statistics
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any, cast
from zoneinfo import ZoneInfo

ROOT = Path(__file__).resolve().parent.parent
#: Slower than this, relative to the base, fails ``ab``.
TOLERANCE = 0.20
#: Rounds of ``ab``; each round runs base and head once, in turn.
ROUNDS = 5
#: Repeats within one run; the fastest counts, the others are noise.
REPEATS = 5
#: Seconds one repeat of one workload should take, roughly.
TARGET = 0.2
WORKLOADS = (
    "netflow_v5",
    "ipfix_decode",
    "syslog_rfc5424",
    "syslog_rfc3164",
    "tcp_framing",
    "sfos_tokenize",
    "parse_unifi",
    "parse_openwrt",
    "parse_mikrotik",
    "parse_pf_filterlog",
    "parse_pf_firewall",
    "parse_linux_firewall",
    "parse_proxmox",
    "flow_aggregate",
    "flow_aggregate_churn",
    "flow_aggregate_fan_out",
    "syslog_aggregate",
)

_RECEIVED = 1_796_889_601.5
_HEADER = struct.Struct("!HHIIIIBBH")
_RECORD = struct.Struct("!4s4s4sHHIIIIHHBBBBHHBBH")
_RFC5424 = (
    b'<134>1 2026-12-10T07:29:00.123Z fw.example.org device="SFW" - - '
    b'[log@21234 log_id="010101600001" log_type="Firewall" src_ip="192.0.2.10" '
    b'dst_ip="198.51.100.20" protocol="TCP" src_port="50123" dst_port="443"] '
    b"Connection allowed by rule 7"
)
_RFC3164 = b"<134>Dec 10 08:29:00 fw.example.org sshd[4242]: Accepted publickey for admin"
#: A firewall line of a real SFOS 22 capture (anonymised): 53 fields,
#: the most frequent and longest kind a Sophos firewall sends.
_SFOS = ROOT / "tests" / "corpus" / "sophos" / "sfos22-firewall-firewall-rule-allowed.json"
_PACKET = (
    "IN=eth8 OUT= MAC=02:00:00:00:00:01:02:00:00:00:00:0a:08:00 SRC=192.0.2.10 "
    "DST=198.51.100.5 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=4711 DF PROTO=TCP SPT=50123 DPT=443 "
    "SEQ=1891286705 ACK=0 WINDOW=64240 RES=0x00 SYN URGP=0 "
)
#: A dropped TCP packet as each device logs it, by the parser's name.
_FIREWALL_LINES = {
    "UNIFI": f'[WAN_LOCAL-D-2147483647] DESCR="[WAN_LOCAL]Block All Traffic" {_PACKET}MARK=1a0000',
    "OPENWRT": f"kernel: [ 1234.567890] drop wan in: {_PACKET}",
    "MIKROTIK": (
        "firewall,info drop input: in:ether1 out:(unknown 0), connection-state:new "
        "src-mac 02:00:00:00:00:0a, proto TCP (SYN), 192.0.2.10:50123->198.51.100.5:443, len 60"
    ),
    "PF_FILTERLOG": (
        "5,,,1000000103,igb1,match,block,in,4,0x0,,64,4711,0,DF,6,tcp,60,192.0.2.10,"
        "198.51.100.5,50123,443,0,S,1891286705,,64240,,mss;sackOK;TS;nop;wscale"
    ),
    "PF_FIREWALL": (
        "suricata[1]: [Drop] [1:2001219:20] ET SCAN Potential SSH Scan [Classification: "
        "Attempted Information Leak] [Priority: 2] {TCP} 192.0.2.10:50123 -> 198.51.100.5:443"
    ),
    "LINUX_FIREWALL": f"kernel: [ipv4-INP-filter-default-D]{_PACKET}",
    "PROXMOX": (
        f"pve-firewall: 101 6 tap101i0-IN 30/Dec/2026:09:00:00 +0100 policy DROP: {_PACKET}"
    ),
}


def _v5_exports(count: int) -> list[bytes]:
    """``count`` consecutive exports of 30 flows each."""
    address = socket.inet_aton
    record = b"".join(
        _RECORD.pack(
            address("192.0.2.10"),
            address("198.51.100.20"),
            address("203.0.113.1"),
            3,
            4,
            12,
            3456,
            7_000,
            9_500,
            50_123 + i,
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
        for i in range(30)
    )
    return [
        _HEADER.pack(5, 30, 10_000, int(_RECEIVED), 0, 30 * n, 0, 0, 0) + record
        for n in range(count)
    ]


def _ipfix_exports(count: int) -> tuple[bytes, list[bytes]]:
    """An IPFIX template message, then ``count`` consecutive messages of
    30 flows each with the v5 export's fields, times in milliseconds."""
    fields = [
        (8, 4), (12, 4), (15, 4), (10, 4), (14, 4), (2, 8), (1, 8), (152, 8), (153, 8),
        (7, 2), (11, 2), (6, 1), (4, 1), (5, 1), (16, 4), (17, 4), (9, 1), (13, 1),
    ]  # fmt: skip
    specs = b"".join(struct.pack("!HH", element, length) for element, length in fields)
    template = struct.pack("!HHHH", 2, 8 + len(specs), 256, len(fields)) + specs
    now_ms = int(_RECEIVED * 1000)
    address = socket.inet_aton
    record = b"".join(
        struct.pack(
            "!4s4s4sIIQQQQHHBBBIIBB",
            address("192.0.2.10"),
            address("198.51.100.20"),
            address("203.0.113.1"),
            3,
            4,
            12,
            3456,
            now_ms - 3000,
            now_ms - 500,
            50_123 + i,
            443,
            0x18,
            6,
            0,
            64_496,
            64_511,
            24,
            16,
        )
        for i in range(30)
    )
    data = struct.pack("!HH", 256, 4 + len(record)) + record

    def message(body: bytes, sequence: int) -> bytes:
        return struct.pack("!HHIII", 10, 16 + len(body), int(_RECEIVED), sequence, 0) + body

    return message(template, 0), [message(data, 30 * n) for n in range(count)]


def _workloads() -> dict[str, tuple[int, Callable[[], object]]]:
    """Name: (units per call, call). Imported here, from whatever is on
    ``sys.path`` first, so that ``--src`` decides which tree is measured."""
    from aio_syslog_netflow import Transport
    from aio_syslog_netflow._netflow.decoder import NetflowDecoder
    from aio_syslog_netflow._syslog.framing import TcpFramer
    from aio_syslog_netflow._syslog.message import decode_syslog

    zone = ZoneInfo("Europe/Berlin")
    exports = _v5_exports(256)
    decoder = NetflowDecoder()
    position = [0]

    def netflow_v5() -> object:
        data = exports[position[0] % len(exports)]
        position[0] += 1
        return decoder.decode(data, exporter="192.0.2.1", received_at=_RECEIVED)

    # The template once, then data messages only: what a steady exporter
    # sends between its template refreshes.
    ipfix_template, ipfix_messages = _ipfix_exports(256)
    ipfix_decoder = NetflowDecoder()
    ipfix_decoder.decode(ipfix_template, exporter="192.0.2.1", received_at=_RECEIVED)
    ipfix_position = [0]

    def ipfix_decode() -> object:
        data = ipfix_messages[ipfix_position[0] % len(ipfix_messages)]
        ipfix_position[0] += 1
        return ipfix_decoder.decode(data, exporter="192.0.2.1", received_at=_RECEIVED)

    def syslog(line: bytes) -> Callable[[], object]:
        def decode() -> object:
            return decode_syslog(
                line,
                source="192.0.2.1",
                transport=Transport.UDP,
                received_at=_RECEIVED,
                zone=zone,
            )

        return decode

    stream = b"".join(b"%d %s" % (len(_RFC5424), _RFC5424) for _ in range(100))

    def tcp_framing() -> object:
        return TcpFramer().feed(stream)

    sfos_line = json.loads(_SFOS.read_text(encoding="utf-8"))["msg"]

    def sfos_tokenize() -> object:
        # Imported on the first call: a base tree from before M2 has no
        # tokenizer, and that must not stop its other workloads.
        from aio_syslog_netflow._sophos.tokenize import tokenize

        return tokenize(sfos_line)

    def device(name: str) -> Callable[[], object]:
        line = _FIREWALL_LINES[name]

        def parse() -> object:
            # An attribute error if the tree is older than the parser.
            from aio_syslog_netflow import parsers

            return getattr(parsers, name)._parse(line, zone)

        return parse

    # 256 exports of 30 flows, decoded once: what an aggregator is fed.
    flows = [
        flow
        for data in exports
        for flow in cast(
            Any, NetflowDecoder().decode(data, exporter="192.0.2.1", received_at=_RECEIVED)
        ).records
    ]

    def flow_aggregate() -> object:
        # Imported on the first call, as above: older trees have none.
        from aio_syslog_netflow import FlowAggregator

        aggregator = FlowAggregator()
        aggregator.add(flows)
        return aggregator

    # Every flow a new pair and two new hosts, as in a scan: the tables
    # fold all the time and each new address is checked against the
    # local networks once.
    churn = [
        replace(
            flow,
            src=f"2001:db8:1::{i:x}",
            dst=f"2001:db8:2::{i:x}",
        )
        for i, flow in enumerate(flows)
    ]

    def flow_aggregate_churn() -> object:
        from aio_syslog_netflow import FlowAggregator

        aggregator = FlowAggregator(local_networks=["2001:db8:1::/48"])
        aggregator.add(churn)
        return aggregator

    def flow_aggregate_fan_out() -> object:
        from aio_syslog_netflow import FlowAggregator

        # Every source local: each flow also counts a peer and a port.
        aggregator = FlowAggregator(local_networks=["0.0.0.0/0", "::/0"], fan_out=True)
        aggregator.add(flows)
        return aggregator

    # 200 RFC 5424 messages of 20 senders, decoded once, with two fields.
    messages = [
        decode_syslog(
            _RFC5424,
            source=f"192.0.2.{i % 20}",
            transport=Transport.UDP,
            received_at=_RECEIVED,
            zone=zone,
        )[0]
        for i in range(200)
    ]

    def syslog_aggregate() -> object:
        from aio_syslog_netflow import SyslogAggregator

        aggregator = SyslogAggregator(fields=("@app_name", "@hostname"))
        aggregator.add(messages)
        return aggregator

    return {
        "netflow_v5": (30, netflow_v5),
        "ipfix_decode": (30, ipfix_decode),
        "syslog_rfc5424": (1, syslog(_RFC5424)),
        "syslog_rfc3164": (1, syslog(_RFC3164)),
        "tcp_framing": (100, tcp_framing),
        "sfos_tokenize": (1, sfos_tokenize),
        "parse_unifi": (1, device("UNIFI")),
        "parse_openwrt": (1, device("OPENWRT")),
        "parse_mikrotik": (1, device("MIKROTIK")),
        "parse_pf_filterlog": (1, device("PF_FILTERLOG")),
        "parse_pf_firewall": (1, device("PF_FIREWALL")),
        "parse_linux_firewall": (1, device("LINUX_FIREWALL")),
        "parse_proxmox": (1, device("PROXMOX")),
        "flow_aggregate": (len(flows), flow_aggregate),
        "flow_aggregate_churn": (len(churn), flow_aggregate_churn),
        "flow_aggregate_fan_out": (len(flows), flow_aggregate_fan_out),
        "syslog_aggregate": (len(messages), syslog_aggregate),
    }


def _time(call: Callable[[], object], loops: int) -> float:
    start = time.perf_counter()
    for _ in range(loops):
        call()
    return time.perf_counter() - start


def measure(target: float = TARGET, repeats: int = REPEATS) -> dict[str, float | None]:
    """Nanoseconds per unit for each workload, the fastest of ``repeats``;
    None for a workload this tree cannot run (an older base whose
    internals differ), which is reported rather than judged."""
    results: dict[str, float | None] = {}
    try:
        workloads = _workloads()
    except (ImportError, TypeError, AttributeError) as error:
        print(f"cannot set up the workloads: {error!r}", file=sys.stderr)
        return dict.fromkeys(WORKLOADS)
    for name, (units, call) in workloads.items():
        try:
            call()
        except (ImportError, TypeError, AttributeError) as error:
            print(f"{name}: {error!r}", file=sys.stderr)
            results[name] = None
            continue
        loops = 1
        while (elapsed := _time(call, loops)) < target / 10:
            loops *= 10
        loops = max(1, int(loops * target / elapsed))
        best = min(_time(call, loops) for _ in range(repeats))
        results[name] = best / (loops * units) * 1e9
    return results


def _run_tree(src: Path, target: float, repeats: int) -> dict[str, float | None]:
    """One measurement of the tree under ``src``, in a fresh interpreter."""
    process = subprocess.run(  # noqa: S603 -- our own script, our own interpreter
        [
            sys.executable,
            "-I",
            str(Path(__file__).resolve()),
            "run",
            "--src",
            str(src),
            "--json",
            "--target",
            str(target),
            "--repeats",
            str(repeats),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    sys.stderr.write(process.stderr)
    process.check_returncode()
    result: dict[str, float | None] = json.loads(process.stdout)
    return result


def _median(runs: list[dict[str, float | None]], name: str) -> float | None:
    values = [value for run in runs if (value := run.get(name)) is not None]
    return statistics.median(values) if values else None


def compare(
    base: list[dict[str, float | None]], head: list[dict[str, float | None]], tolerance: float
) -> tuple[list[str], bool]:
    """A table of medians and ratios, and whether every workload is within
    ``tolerance`` of the base. A workload the base lacks or cannot run is
    reported, not judged; one the head cannot run is a failure."""
    lines = [f"{'workload':<16} {'base ns':>10} {'head ns':>10} {'head/base':>10}"]
    within = True
    for name in head[0]:
        now = _median(head, name)
        if now is None:
            within = False
            lines.append(f"{name:<16} {'':>10} {'failed':>10}")
            continue
        before = _median(base, name)
        if before is None:
            lines.append(f"{name:<16} {'-':>10} {now:>10.0f} {'n/a':>10}")
            continue
        ratio = now / before
        mark = ""
        if ratio > 1 + tolerance:
            within, mark = False, f"  slower than {1 + tolerance:.2f}x allows"
        lines.append(f"{name:<16} {before:>10.0f} {now:>10.0f} {ratio:>10.2f}{mark}")
    return lines, within


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="measure one source tree")
    run.add_argument("--src", type=Path, default=ROOT / "src")
    run.add_argument("--json", action="store_true", help="print JSON only")
    run.add_argument("--target", type=float, default=TARGET)
    run.add_argument("--repeats", type=int, default=REPEATS)
    ab = commands.add_parser("ab", help="compare a base tree with this one")
    ab.add_argument("--base", type=Path, required=True, help="the base checkout's src")
    ab.add_argument("--head", type=Path, default=ROOT / "src")
    ab.add_argument("--rounds", type=int, default=ROUNDS)
    ab.add_argument("--tolerance", type=float, default=TOLERANCE)
    ab.add_argument("--target", type=float, default=TARGET)
    ab.add_argument("--repeats", type=int, default=REPEATS)
    args = parser.parse_args(argv)

    if args.command == "run":
        src = args.src.resolve()
        sys.path.insert(0, str(src))
        import aio_syslog_netflow  # noqa: PLC0415 -- from --src, which is only now on the path

        if not Path(aio_syslog_netflow.__file__).resolve().is_relative_to(src):
            print(f"imported {aio_syslog_netflow.__file__}, not from {src}", file=sys.stderr)
            return 2
        results = measure(args.target, args.repeats)
        if args.json:
            print(json.dumps(results))
        else:
            for name, nanoseconds in results.items():
                shown = "cannot run" if nanoseconds is None else f"{nanoseconds:>8.0f} ns per unit"
                print(f"{name:<16} {shown}")
        return 0

    base: list[dict[str, float | None]] = []
    head: list[dict[str, float | None]] = []
    for _ in range(args.rounds):
        base.append(_run_tree(args.base, args.target, args.repeats))
        head.append(_run_tree(args.head, args.target, args.repeats))
    lines, within = compare(base, head, args.tolerance)
    # A code fence, so that the job summary keeps the columns.
    print("\n".join(["```", *lines, "```"]))
    return 0 if within else 1


if __name__ == "__main__":
    sys.exit(main())
