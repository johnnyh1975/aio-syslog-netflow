"""asnf-verify-netflow: receive NetFlow from your own device and report on it.

Point a device's NetFlow export (a firewall, a router) at this machine,
run this for a few minutes, and it tells you what arrives: how many
exports and flows, from which exporters, whether any are refused, whether
flows go missing on the way, how the exporter numbers its exports,
whether it samples, and whether its clock agrees with this one.

It only receives. It accepts nothing from senders other than --source,
and decodes nothing from them either.

With --dump it writes anonymised exports to a file: every address is
replaced by one from the documentation ranges, the same address the same
way each time; ports, protocols, counters and times stay. Those captures
are what the library's NetFlow tests are checked against.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import aio_syslog_netflow as asnf

from ._anonymize import Anonymizer
from ._cli import explain_bind_error, listen, run
from ._report import FAILED, OK, SKIPPED, WARN, Report

OWNER = "asnf-verify-netflow"
DEFAULT_PORT = 2055
DEFAULT_DURATION = 300.0
#: A device clock further off than this is reported.
MAX_SKEW = 120.0
#: Flows are exported at the latest after the active timeout, which is
#: 30 minutes on most devices; older stamps point at a clock behind.
MAX_FLOW_AGE = 1800.0
#: An exporter that seems to number datagrams instead of flows is only
#: named after this many exports.
MIN_EXPORTS_FOR_NUMBERING = 6

PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6"}

_Export = tuple[str, int, float]  # exporter, observation domain, arrival


class Capture:
    """The callback: counts everything, keeps the first exports whole."""

    def __init__(self, exports: int) -> None:
        self.max_exports = exports
        self.flows = 0
        self.exports: Counter[_Export] = Counter()
        self.exporters: Counter[tuple[str, int]] = Counter()
        self.protocols: Counter[str] = Counter()
        self.ports: Counter[int] = Counter()
        self.sampling: Counter[str] = Counter()
        self.per_second: Counter[int] = Counter()
        self.lags: dict[_Export, float] = {}
        self.backwards = 0
        self.missing = 0
        self.kept: dict[_Export, list[asnf.FlowRecord]] = {}

    def __call__(self, batch: asnf.FlowBatch) -> None:
        self.missing += sum(batch.missing.values())
        for flow in batch.flows:
            self._take(flow)

    def _take(self, flow: asnf.FlowRecord) -> None:
        self.flows += 1
        export = (flow.exporter, flow.observation_domain, flow.received_at)
        if export not in self.exports:
            self.exporters[export[:2]] += 1
        self.exports[export] += 1
        self.protocols[PROTOCOLS.get(flow.protocol or 0, str(flow.protocol))] += 1
        if flow.dst_port:
            self.ports[flow.dst_port] += 1
        rate = flow.sampling_rate
        self.sampling["none" if rate is None else f"1 in {rate}"] += 1
        self.per_second[int(flow.received_at)] += 1
        if flow.start is not None and flow.end is not None and flow.end < flow.start:
            self.backwards += 1
        if flow.end is not None:
            lag = flow.received_at - flow.end
            self.lags[export] = min(self.lags.get(export, lag), lag)
        if export in self.kept or len(self.kept) < self.max_exports:
            self.kept.setdefault(export, []).append(flow)


def write_dump(path: Path, kept: dict[_Export, list[asnf.FlowRecord]]) -> int:
    """Anonymised exports as JSON lines; returns how many."""
    anonymizer = Anonymizer()
    first = min((received for _, _, received in kept), default=0.0)
    with path.open("w", encoding="utf-8") as file:
        file.write(
            json.dumps(
                {
                    "_note": "Anonymised by asnf-verify-netflow: addresses replaced, the "
                    "same address the same way. Times are seconds relative to the "
                    "export's arrival; 'arrival' is relative to the first export.",
                    "library": asnf.__version__,
                }
            )
            + "\n"
        )
        for (exporter, domain, received), flows in kept.items():
            record = {
                "exporter": anonymizer.ipv4(exporter),
                "observation_domain": domain,
                "version": flows[0].version,
                "arrival": round(received - first, 3),
                "flows": [_flow(anonymizer, flow) for flow in flows],
            }
            file.write(json.dumps(record) + "\n")
    return len(kept)


def _flow(anonymizer: Anonymizer, flow: asnf.FlowRecord) -> dict[str, Any]:
    def relative(stamp: float | None) -> float | None:
        return None if stamp is None else round(stamp - flow.received_at, 3)

    extra = dict(flow.extra)
    next_hop = extra.get("ipNextHopIPv4Address")
    if isinstance(next_hop, str):
        extra["ipNextHopIPv4Address"] = anonymizer.ipv4(next_hop)
    return {
        "src": anonymizer.ipv4(flow.src) if flow.src else None,
        "dst": anonymizer.ipv4(flow.dst) if flow.dst else None,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "packets": flow.packets,
        "bytes": flow.bytes,
        "start": relative(flow.start),
        "end": relative(flow.end),
        "input_if": flow.input_if,
        "output_if": flow.output_if,
        "tcp_flags": flow.tcp_flags,
        "tos": flow.tos,
        "sampling_rate": flow.sampling_rate,
        "extra": extra,
    }


def assess(report: Report, capture: Capture, stats: dict[str, Any], seconds: float) -> None:
    """Turn what was received into the report's checks."""
    listener = stats["listener"]
    refused = {
        name: listener[name] for name in ("malformed", "unsupported_version") if listener[name]
    }
    if capture.flows == 0:
        if refused.get("unsupported_version"):
            hint = (
                "the device sends a NetFlow version this library does not decode yet "
                "(only version 5 so far); switch the device to version 5 if it can"
            )
        elif listener["rejected_acl"]:
            hint = (
                f"{listener['rejected_acl']} datagrams came from other senders: check "
                "--source (the device may export from another interface's address)"
            )
        else:
            hint = "check the device's NetFlow collector (this machine's address and port)"
        report.add("Flows from the device", FAILED, f"none in {seconds:.0f} s; {hint}")
        return
    exports = len(capture.exports)
    report.add(
        "Flows from the device",
        OK,
        f"{capture.flows} flows in {exports} exports in {seconds:.0f} s, "
        f"{capture.flows / seconds:.1f} flows/s on average, "
        f"{max(capture.per_second.values())}/s at most",
    )
    report.fact(
        "exporters",
        {f"{exporter} domain {domain}": n for (exporter, domain), n in capture.exporters.items()},
    )
    report.fact("protocols", dict(capture.protocols.most_common()))
    report.fact("most frequent destination ports", dict(capture.ports.most_common(10)))
    report.fact("sampling", dict(capture.sampling))

    if refused:
        report.add("Exports", WARN, f"refused: {refused}")
    else:
        report.add("Exports", OK, "every export decoded")

    _numbering(report, listener, exports)

    lost = {
        name: listener[name]
        for name in ("ring_overflow", "kernel_drops", "internal_errors")
        if listener.get(name)
    }
    if lost:
        report.add("Losses on this machine", WARN, f"{lost}")
    elif listener.get("kernel_drops") is None:
        report.add(
            "Losses on this machine",
            OK,
            "none counted (kernel drops cannot be read on this system)",
        )
    else:
        report.add("Losses on this machine", OK, "none")

    _clock(report, capture)
    report.fact("slowest batch handling (ms)", stats["subscription"]["callback_ms_max"])


def _numbering(report: Report, listener: dict[str, Any], exports: int) -> None:
    """What the sequence numbers say: lost flows, and whether the exporter
    numbers flows as the format says or datagrams, as some do."""
    behind = listener["out_of_order"] + listener["exporter_restarts"]
    flows_per_export = listener["flows"] / max(exports, 1)
    if (
        exports >= MIN_EXPORTS_FOR_NUMBERING
        and flows_per_export > 1
        and behind >= exports / 2
        and not listener["flows_missing"]
    ):
        report.add(
            "Sequence numbers",
            WARN,
            f"{behind} of {exports} exports look late or restarted: the exporter seems to "
            "number its datagrams, not its flows, so missing flows cannot be counted. "
            "Please report this with a --dump capture",
        )
        return
    net = listener["flows_missing"] - listener["flows_recovered"]
    detail = (
        f"missing {listener['flows_missing']}, arrived late {listener['flows_recovered']}, "
        f"out of order {listener['out_of_order']}, restarts {listener['exporter_restarts']}"
    )
    if net > 0:
        share = net / (net + listener["flows"])
        report.add(
            "Sequence numbers",
            WARN,
            f"{net} flows ({share:.1%}) went missing between the device and this machine; {detail}",
        )
    else:
        report.add("Sequence numbers", OK, f"no flow went missing; {detail}")


def _clock(report: Report, capture: Capture) -> None:
    if not capture.lags:
        report.add("Exporter clock", SKIPPED, "the flows carry no end time")
        return
    # The newest flow of an export ended shortly before it was sent.
    lag = statistics.median(capture.lags.values())
    if capture.backwards:
        report.add(
            "Exporter clock",
            WARN,
            f"{capture.backwards} flows end before they start; the exporter's uptime "
            "stamps are inconsistent",
        )
    elif lag < -MAX_SKEW:
        report.add(
            "Exporter clock",
            WARN,
            f"flows end {-lag:.0f} s after they arrived: the device's clock is ahead",
        )
    elif lag > MAX_FLOW_AGE + MAX_SKEW:
        report.add(
            "Exporter clock",
            WARN,
            f"the newest flow of an export ended {lag:.0f} s before it arrived: the "
            "device's clock is behind, or its active timeout is longer than 30 minutes",
        )
    else:
        report.add("Exporter clock", OK, f"newest flows end {lag:.1f} s before they arrive")


async def receive(
    report: Report,
    spec: asnf.ListenerSpec,
    sources: list[str],
    *,
    duration: float,
    exports: int,
    dump: Path | None,
) -> None:
    capture = Capture(exports if dump else 0)
    subscription = asnf.Subscription(OWNER, sources, capture)
    try:
        handle = await asnf.get_hub().subscribe(spec, subscription)
    except asnf.BindError as err:
        report.add("Listening", FAILED, explain_bind_error(err, spec.port))
        return
    except asnf.ConfigError as err:
        report.add("Listening", FAILED, str(err))
        return
    report.add(
        "Listening",
        OK,
        f"UDP port {spec.port}, accepting {', '.join(sources)}"
        + (f" for {duration:.0f} s; Ctrl-C ends early" if duration else "; Ctrl-C ends"),
    )
    started = time.monotonic()
    try:
        await listen(duration, lambda: capture.flows, "flows", started, report)
    finally:
        await handle.close()
    seconds = max(time.monotonic() - started, 1e-3)
    assess(report, capture, handle.stats(), seconds)
    if dump is not None and capture.kept:
        written = write_dump(dump, capture.kept)
        report.fact("capture", f"{written} anonymised exports in {dump}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asnf-verify-netflow",
        description=__doc__.split("\n\n", 1)[0] if __doc__ else None,
    )
    parser.add_argument(
        "--source",
        action="append",
        required=True,
        help="the device's address (or a network such as 192.0.2.0/24); repeat for several",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"default {DEFAULT_PORT}")
    parser.add_argument("--bind", help="this machine's address to listen on; default: all of them")
    parser.add_argument(
        "--duration",
        type=float,
        default=DEFAULT_DURATION,
        help=f"seconds to listen, default {DEFAULT_DURATION:.0f}; 0 listens until Ctrl-C",
    )
    parser.add_argument(
        "--dump", type=Path, help="write anonymised exports (JSON lines) to this file"
    )
    parser.add_argument(
        "--exports", type=int, default=100, help="at most this many exports in --dump, default 100"
    )
    parser.add_argument("--report", type=Path, help="also write the report as JSON to this file")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.duration < 0 or args.exports < 0:
        parser.error("--duration and --exports cannot be negative")
    spec = asnf.ListenerSpec(asnf.Transport.UDP, args.port, asnf.Payload.NETFLOW, bind=args.bind)
    try:
        spec.validate()
    except asnf.ConfigError as err:
        parser.error(str(err))
    report = Report("asnf-verify-netflow: what your device exports")

    async def body() -> int:
        report.header()
        await receive(
            report, spec, args.source, duration=args.duration, exports=args.exports, dump=args.dump
        )
        report.summary()
        if args.report:
            report.write_json(args.report)
            print(f"Report written to {args.report}")
        return report.exit_code()

    return run(body)


if __name__ == "__main__":
    sys.exit(main())
