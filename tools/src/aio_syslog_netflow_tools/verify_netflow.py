"""asnf-verify-netflow: receive NetFlow from your own device and report on it.

Point a device's NetFlow export (a firewall, a router) at this machine,
run this for a few minutes, and it tells you what arrives: how many
exports and flows, from which exporters in which NetFlow versions,
whether any are refused, whether templates (v9, IPFIX) arrive and fit,
whether flows go missing on the way, how the exporter numbers its exports,
whether it samples, and whether its clock agrees with this one.

It only receives. It accepts nothing from senders other than --source,
and decodes nothing from them either.

With --dump it writes anonymised exports to a file: every address is
replaced by one from the documentation ranges, the same address the same
way each time, MAC addresses and names likewise, and octet arrays (packet
sections, certificates) by their length; ports, protocols, counters and
times stay. Those captures
are what the library's NetFlow tests are checked against.
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
import math
import statistics
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

import aio_syslog_netflow as asnf
from aio_syslog_netflow._netflow.elements import ELEMENTS

from ._anonymize import Anonymizer
from ._cli import ProgressCallback, check_writable, explain_bind_error, listen, listening_for, run
from ._report import FAILED, OK, SKIPPED, WARN, Report

OWNER = "asnf-verify-netflow"
DEFAULT_PORT = 2055
DEFAULT_DURATION = 300.0
#: A device clock further off than this is reported.
MAX_SKEW = 120.0
#: Flows are exported at the latest after the active timeout, which is
#: 30 minutes on most devices; older stamps point at a clock behind.
MAX_FLOW_AGE = 1800.0
#: Flow durations kept for the median; the rest only counts.
MAX_DURATIONS = 100_000

NOT_LEARNED = "not learned yet"

VERSIONS = {5: "v5", 9: "v9", 10: "IPFIX"}
#: The kind of value of each IPFIX element, by its name in ``extra``.
KINDS = dict(ELEMENTS.values())

_Export = tuple[str, int, float]  # exporter, observation domain, arrival


#: Pairs and hosts the report lists, largest first.
TOP_TALKERS = 5


class Capture:
    """The callback: counts everything, keeps the first exports whole."""

    def __init__(self, exports: int) -> None:
        self.max_exports = exports
        self.flows = 0
        self.exports: Counter[_Export] = Counter()
        self.exporters: Counter[tuple[str, int]] = Counter()
        self.protocols: Counter[str] = Counter()
        self.versions: Counter[str] = Counter()
        self.ports: Counter[int] = Counter()
        self.sampling: Counter[str] = Counter()
        self.per_second: Counter[int] = Counter()
        self.lags: dict[_Export, float] = {}
        self.durations: list[float] = []
        self.ipv6 = 0
        self.backwards = 0
        self.missing = 0
        self.kept: dict[_Export, list[asnf.FlowRecord]] = {}
        #: Who talked to whom, as the library's aggregator sums it.
        self.talkers = asnf.FlowAggregator()

    def __call__(self, batch: asnf.FlowBatch) -> None:
        self.missing += sum(batch.missing.values())
        self.talkers.add(batch)
        for flow in batch.flows:
            self._take(flow)

    def _take(self, flow: asnf.FlowRecord) -> None:
        self.flows += 1
        export = (flow.exporter, flow.observation_domain, flow.received_at)
        if export not in self.exports:
            self.exporters[export[:2]] += 1
        self.exports[export] += 1
        self.protocols[asnf.protocol_name(flow.protocol) or str(flow.protocol)] += 1
        self.versions[VERSIONS.get(flow.version, str(flow.version))] += 1
        if flow.dst_port:
            self.ports[flow.dst_port] += 1
        rate = flow.sampling_rate
        self.sampling["none" if rate is None else f"1 in {rate}"] += 1
        self.per_second[int(flow.received_at)] += 1
        if flow.start is not None and flow.end is not None:
            if flow.end < flow.start:
                self.backwards += 1
            elif len(self.durations) < MAX_DURATIONS:
                self.durations.append(flow.end - flow.start)
        if ":" in (flow.src or ""):
            self.ipv6 += 1
        if flow.end is not None:
            lag = flow.received_at - flow.end
            self.lags[export] = min(self.lags.get(export, lag), lag)
        if export in self.kept or len(self.kept) < self.max_exports:
            self.kept.setdefault(export, []).append(flow)


def write_dump(
    path: Path, kept: dict[_Export, list[asnf.FlowRecord]], anonymizer: Anonymizer | None = None
) -> int:
    """Anonymised exports as JSON lines; returns how many."""
    anonymizer = anonymizer or Anonymizer()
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
                "exporter": _address(anonymizer, exporter),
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

    extra = {name: _extra(anonymizer, name, value) for name, value in flow.extra.items()}
    return {
        "src": _address(anonymizer, flow.src) if flow.src else None,
        "dst": _address(anonymizer, flow.dst) if flow.dst else None,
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
        "totals": flow.totals,
        "extra": extra,
    }


def _protocol(number: int | None) -> str:
    if number is None:
        return "-"
    return asnf.protocol_name(number) or str(number)


def _address(anonymizer: Anonymizer, text: str) -> str:
    """A stand-in for an address; anything that is not one (an address
    element of an unusual length arrives as hex) keeps only its length."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return f"[{len(text) // 2} bytes]"
    return anonymizer.ipv6(text) if ":" in text else anonymizer.ipv4(text)


def _extra(anonymizer: Anonymizer, name: str, value: object) -> object:
    """An element of ``extra`` without what identifies a network or a person.

    Numbers of known elements stay. Addresses and MAC addresses get
    stand-ins, names (an interface, an SSID, a user) a stand-in named after
    the element. Every other text, octet arrays above all (packet sections,
    certificates), keeps only its length, and so does any value of an
    element the library has no name for (an enterprise's, which may be an
    address or a name in a number) or of an address or name element that
    came in an unusual length.
    """
    kind = KINDS.get(name)
    if not isinstance(value, str):
        hidden = kind is None or kind in ("ipv4", "ipv6", "mac", "string")
        return "[number]" if hidden else value
    if kind in ("ipv4", "ipv6"):
        return _address(anonymizer, value)
    if kind == "mac":
        return anonymizer.mac(value)
    if kind == "string":
        return anonymizer.value(name, value)
    return f"[{len(value) // 2} bytes]"


def assess(report: Report, capture: Capture, stats: dict[str, Any], seconds: float) -> None:
    """Turn what was received into the report's checks."""
    listener = stats["listener"]
    refused = {
        name: listener[name] for name in ("malformed", "unsupported_version") if listener[name]
    }
    if capture.flows == 0:
        if refused.get("unsupported_version"):
            hint = (
                "the device sends a NetFlow version this library does not decode "
                "(only 5, 9 and IPFIX); switch the device to one of them if it can"
            )
        elif listener.get("missing_template"):
            hint = (
                f"{listener['missing_template']} data sets arrived before their template "
                "(NetFlow v9 or IPFIX); devices send templates every few minutes, so "
                "listen longer"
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
    report.fact("versions", dict(capture.versions))
    report.fact("protocols", dict(capture.protocols.most_common()))
    report.fact("most frequent destination ports", dict(capture.ports.most_common(10)))
    report.fact("sampling", dict(capture.sampling))
    per_export = list(capture.exports.values())
    report.fact(
        "flows per export (median / most)",
        f"{statistics.median(per_export):g} / {max(per_export)}",
    )
    if capture.durations:
        # The longest flows end at the device's active timeout: the
        # most a flow can last before it is exported.
        report.fact(
            "flow duration in s (median / most, near the active timeout)",
            f"{statistics.median(capture.durations):.1f} / {max(capture.durations):.1f}",
        )
    report.fact("IPv6 flows", capture.ipv6)
    talkers = capture.talkers.summary()
    report.fact(
        "largest pairs (bytes, flows)",
        {
            f"{pair.src} -> {pair.dst} {_protocol(pair.protocol)}": (f"{pair.bytes} / {pair.flows}")
            for pair in talkers.top_pairs(TOP_TALKERS)
        },
    )
    report.fact(
        "largest hosts (bytes out / in)",
        {
            host.address: f"{host.bytes_out} / {host.bytes_in}"
            for host in talkers.top_hosts(TOP_TALKERS)
        },
    )
    folded = " and more, summed as other" if talkers.other_pairs.flows else ""
    report.fact("pairs", f"{len(talkers.pairs)}{folded}")

    if refused:
        report.add("Exports", WARN, f"refused: {refused}")
    else:
        report.add("Exports", OK, "every export decoded")

    _templates(report, listener, capture)
    _numbering(report, stats)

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


def _templates(report: Report, listener: dict[str, Any], capture: Capture) -> None:
    """NetFlow v9 and IPFIX: whether the templates arrived and fit the bounds."""
    if not (capture.versions.keys() - {"v5"} or listener.get("templates_learned")):
        return
    detail = (
        f"{listener['templates']} known, {listener['templates_learned']} learned or changed, "
        f"{listener['missing_template']} data sets before their template, "
        f"{listener['option_records']} options records"
    )
    trouble = {
        name: listener[name]
        for name in ("templates_rejected", "templates_evicted", "templates_redefined")
        if listener[name]
    }
    if trouble.get("templates_rejected") or trouble.get("templates_evicted"):
        report.add(
            "Templates",
            WARN,
            f"{detail}; {trouble}: rejected templates have more than 64 fields or records "
            "under 8 bytes, evicted ones exceed 32 per address or 4 observation domains",
        )
    elif trouble:
        report.add(
            "Templates",
            WARN,
            f"{detail}; {trouble}: the device changes the layout behind a template ID, "
            "which is unusual",
        )
    else:
        # Data before its template is normal in the first minutes.
        report.add("Templates", OK, detail)


def _numbering(report: Report, stats: dict[str, Any]) -> None:
    """What the sequence numbers say: lost flows or exports, and whether the
    exporter numbers flows, as the format says, or its exports, as some do."""
    listener = stats["listener"]
    numbering: dict[str, str] = stats.get("numbering", {})
    report.fact("numbering", numbering)
    learned = {name: rule for name, rule in numbering.items() if rule != NOT_LEARNED}
    detail = (
        f"missing {listener['flows_missing']} flows and {listener['exports_missing']} exports, "
        f"arrived late {listener['flows_recovered']} flows and "
        f"{listener['exports_recovered']} exports, out of order {listener['out_of_order']}, "
        f"restarts {listener['exporter_restarts']}"
    )
    if not learned:
        report.add(
            "Sequence numbers",
            SKIPPED,
            "the library has not yet learned whether the exporter numbers its flows or its "
            "exports, so no gap is counted; listen longer (about 10 exports are needed)",
        )
        return
    rules = ", ".join(f"{name}: {rule}" for name, rule in sorted(learned.items()))
    flows = listener["flows_missing"] - listener["flows_recovered"]
    exports = listener["exports_missing"] - listener["exports_recovered"]
    lost = []
    if flows > 0:
        lost.append(f"{flows} flows ({flows / (flows + listener['flows']):.1%})")
    if exports > 0:
        lost.append(f"{exports} exports (their flows cannot be counted)")
    if lost:
        report.add(
            "Sequence numbers",
            WARN,
            f"{' and '.join(lost)} went missing between the device and this machine; "
            f"numbered by {rules}; {detail}",
        )
    else:
        report.add("Sequence numbers", OK, f"nothing went missing; numbered by {rules}; {detail}")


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


def exporter_facts(exporters: dict[str, asnf.ExporterStats]) -> dict[str, dict[str, object]]:
    """What the library knows about each exporter, for the report; the
    report replaces the addresses when it prints or writes them."""
    return {
        address: {
            "versions": sorted(stats.versions),
            "exports": stats.exports,
            "refused": stats.refused,
            "flows": stats.flows,
            "options": stats.options,
            "templates": stats.templates,
            "sampling_rate": stats.sampling_rate,
            "delay_s": stats.delay,
            "decode_us": stats.decode_us,
        }
        for address, stats in exporters.items()
    }


def learned_numbering(handle: asnf.SubscriptionHandle, capture: Capture) -> dict[str, str]:
    """What each exporter's sequence numbers count, as the listener learned it.

    The library keeps this inside its decoder; the tools are released in
    step with the library and pinned to its exact version, so they may
    read it there.
    """
    tracker = handle._listener._decoder.tracker  # type: ignore[union-attr]  # noqa: SLF001
    return {
        f"{exporter} domain {domain}": str(tracker.numbering(exporter, domain) or NOT_LEARNED)
        for exporter, domain in capture.exporters
    }


async def receive(
    report: Report,
    spec: asnf.ListenerSpec,
    sources: list[str],
    *,
    duration: float,
    exports: int,
    dump: Path | None,
    progress: ProgressCallback | None = None,
) -> None:
    capture = Capture(exports if dump else 0)
    # Every version the library decodes: the device's choice is not known.
    subscription = asnf.Subscription(
        OWNER, sources, on_flows=capture, netflow=asnf.NetFlowFilter([5, 9, 10])
    )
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
        f"UDP port {spec.port}, accepting {', '.join(sources)}" + listening_for(duration, progress),
    )
    started = time.monotonic()
    try:
        await listen(duration, lambda: capture.flows, "flows", started, report, progress=progress)
        numbering = learned_numbering(handle, capture)
        exporters = handle.exporters()
    finally:
        await handle.close()
    seconds = max(time.monotonic() - started, 1e-3)
    assess(report, capture, {**handle.stats(), "numbering": numbering}, seconds)
    if exporters:
        report.fact("exporters", exporter_facts(exporters))
    if dump is not None and capture.kept:
        # In a thread: a caller's event loop (Home Assistant) must not block.
        written = await asyncio.to_thread(write_dump, dump, capture.kept, report.anonymizer)
        report.fact("capture", f"{written} anonymised exports in {dump.name}")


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
    check_writable(parser, args.dump, args.report)
    if not math.isfinite(args.duration) or args.duration < 0 or args.exports < 0:
        parser.error(
            "--duration must be a finite number; --duration and --exports cannot be negative"
        )
    if args.dump is not None and args.exports == 0:
        parser.error("--dump with --exports 0 would write nothing")
    spec = asnf.ListenerSpec(asnf.Transport.UDP, args.port, asnf.Payload.NETFLOW, bind=args.bind)
    try:
        spec.validate()
    except asnf.ConfigError as err:
        parser.error(str(err))
    report = Report("asnf-verify-netflow: what your device exports")
    report.known_paths(args.dump, args.report)
    report.known_hosts(*args.source)

    async def body() -> int:
        report.header()
        await receive(
            report, spec, args.source, duration=args.duration, exports=args.exports, dump=args.dump
        )
        report.summary()
        if args.report:
            report.write_json(args.report)
            print(report.hide(f"Report written to {args.report}"))
        return report.exit_code()

    return run(body)


if __name__ == "__main__":
    sys.exit(main())
