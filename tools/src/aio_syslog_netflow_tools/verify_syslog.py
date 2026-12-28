"""asnf-verify-syslog: receive syslog from your own device and report on it.

Point a device (a firewall, a router, a NAS) at this machine, run this
for a minute or two, and it tells you what arrives: how many messages,
in which format, how fast, whether headers parse, whether anything is
lost and whether the device's clock agrees with this one.

It only receives. It accepts nothing from senders other than --source,
and decodes nothing from them either.

With --dump it writes anonymised sample lines to a file. Addresses,
MAC addresses, e-mail addresses, user, host and device names are
replaced; free text can still name something, so read the file before
you share it. Those samples are what the library's device parsers are
tested against.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import re
import statistics
import sys
import time
from collections import Counter, deque
from collections.abc import Callable
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import aio_syslog_netflow as asnf

from ._anonymize import Anonymizer
from ._cli import ProgressCallback, check_writable, explain_bind_error, listen, listening_for, run
from ._report import FAILED, OK, OTHER, SKIPPED, WARN, Report, labels
from ._sophos import SfosStats, control_characters

OWNER = "asnf-verify-syslog"
DEFAULT_PORT = 5140
DEFAULT_DURATION = 120.0
#: A device clock further off than this is reported.
MAX_SKEW = 120.0
#: At most this many samples share one kind: format, app and, for a Sophos
#: line, the log type, for any other line its wording.
SAMPLES_PER_KIND = 5
#: At most this many samples come from one app of a device other than a
#: Sophos firewall, so that a program with free text leaves room for others.
SAMPLES_PER_APP = 40

SEVERITIES = ("emerg", "alert", "crit", "err", "warning", "notice", "info", "debug")
_SOPHOS_KIND = re.compile(r'\blog_(?:type|component|subtype)="([^"]*)"')
_DIGIT = re.compile(r"\d")


#: Messages looked at in one go between yields to the event loop.
DIGEST_SLICE = 50
#: Messages held for analysis at most; more are counted but not analysed.
MAX_PENDING = 100_000


#: Programs whose name a report shows, in lower case. Any other word there
#: may be the device's own name: some devices leave their host name out
#: ("Janes-Phone: ..." then reads as a program), and a relay puts another
#: one in front. The samples of a dump show a stand-in for it.
_PROGRAMS = frozenset(
    "audit authpriv avahi-daemon banip cef charon charon-systemd chronyd commit configd cron "
    "crond dhclient dhcp dhcpcd dhcpd dispatcher.uc dnsmasq dnsmasq-dhcp dockerd dpinger "
    "dropbear filterlog firewall halt homeassistant hostapd httpd init ipsec keepalived "
    "keepalived_vrrp kernel klogd lighttpd logger logread mdnsd miniupnpd mosquitto mwan3track "
    "named netfilter netifd networkmanager nginx ntpd odhcp6c odhcpd openvpn php-fpm postfix ppp "
    "pppd procd racoon radvd reboot root rsyslogd shutdown smbd snmpd snort softflowd sshd "
    "sshd-auth sshd-session stahtd strongswan sudo suricata syslog syslog-ng syslogd system "
    "systemd systemd-logind systemd-networkd systemd-resolved ubus udhcpc uhttpd unbound user "
    "vnstatd wevent wireguard wpa_supplicant zabbix_agentd".split()
)


def _program(message: asnf.SyslogMessage) -> str:
    """The message's program for the report, or :data:`OTHER`."""
    name = message.app_name or ""
    return name if name.lower() in _PROGRAMS else OTHER


class Capture:
    """The callback: counts and buffers, as callbacks should. The analysis
    (formats, Sophos line shapes, samples) runs in slices between batches,
    see :meth:`digest_while`, and in :meth:`finish`."""

    def __init__(self, samples: int) -> None:
        self.max_samples = samples
        self.count = 0
        self.formats: Counter[str] = Counter()
        self.severities: Counter[str] = Counter()
        self.apps: Counter[str] = Counter()
        self.per_second: Counter[int] = Counter()
        self.skews: list[float] = []
        self.sophos = SfosStats()
        #: Messages the library's SFOS parser read into fields.
        self.parsed = 0
        #: Messages that look like Sophos lines but that the parser left
        #: without fields, counted per message.
        self.unread = 0
        self.control: Counter[str] = Counter()
        self.max_bytes = 0
        self.samples: list[asnf.SyslogMessage] = []
        self._kinds: Counter[tuple[str, ...]] = Counter()
        self._apps_sampled: Counter[tuple[str, str]] = Counter()
        self._seen: set[str] = set()
        self._pending: deque[asnf.SyslogMessage] = deque()
        #: Messages counted but not analysed (more than MAX_PENDING waiting).
        self.not_analysed = 0
        #: The SFOS parser's presets, run over the parsed lines: which of
        #: its event rules fire, and how many lines are repeats.
        sfos = asnf.parsers.SOPHOS_SFOS
        self.detector = asnf.EventDetector(sfos.rules)
        self.repeats = asnf.RepeatFilter(ignore_fields=sfos.repeat_ignore)
        self.events: Counter[str] = Counter()

    def __call__(self, batch: asnf.Batch) -> None:
        self.count += len(batch.messages)
        room = MAX_PENDING - len(self._pending)
        if room < len(batch.messages):
            self.not_analysed += len(batch.messages) - max(room, 0)
        self._pending.extend(batch.messages[: max(room, 0)])

    def digest(self, limit: int | None = None) -> int:
        """Analyse up to ``limit`` waiting messages (all without one)."""
        done = 0
        while self._pending and (limit is None or done < limit):
            self._take(self._pending.popleft())
            done += 1
        return done

    async def digest_while(self, running: Callable[[], bool]) -> None:
        """Analyse in slices, yielding to the event loop after each."""
        while running():
            done = self.digest(DIGEST_SLICE)
            # Nothing waiting: look again shortly (a new batch has no signal).
            await asyncio.sleep(0 if done else 0.05)

    def finish(self) -> None:
        """Analyse what is still waiting."""
        self.digest()

    def _take(self, message: asnf.SyslogMessage) -> None:
        self.formats[str(message.format)] += 1
        self.severities[
            SEVERITIES[message.severity] if message.severity is not None else "none"
        ] += 1
        if message.app_name:
            self.apps[_program(message)] += 1
        self.per_second[int(message.received_at)] += 1
        if message.timestamp is not None:
            self.skews.append(message.received_at - message.timestamp.timestamp())
        self.max_bytes = max(self.max_bytes, len(message.msg.encode()))
        self.control.update(control_characters(message.msg))
        looks_sophos = self.sophos.take(message.msg, message.received_at)
        if message.parser is not None:
            self.parsed += 1
            for event in self.detector.feed((message,)):
                self.events[event.rule] += 1
            self.repeats.filter((message,))
        elif looks_sophos:
            self.unread += 1
        if len(self.samples) < self.max_samples and message.msg not in self._seen:
            app = (str(message.format), message.app_name or "")
            sophos = _SOPHOS_KIND.findall(message.msg)
            if not sophos and self._apps_sampled[app] >= SAMPLES_PER_APP:
                return
            kind = (*app, *(sophos or [_wording(message.msg)]))
            if self._kinds[kind] < SAMPLES_PER_KIND:
                self._kinds[kind] += 1
                self._apps_sampled[app] += 1
                self._seen.add(message.msg)
                self.samples.append(message)


def _wording(text: str) -> str:
    """``text`` without its values: two lines a program writes with the same
    format string are alike here. A word with a digit is mostly a value: an
    address, a port, an interface."""
    return " ".join("#" if _DIGIT.search(word) else word for word in text.split())


def write_dump(
    path: Path, samples: list[asnf.SyslogMessage], anonymizer: Anonymizer | None = None
) -> int:
    """Anonymised samples as JSON lines; returns how many."""
    anonymizer = anonymizer or Anonymizer()
    anonymizer.reserve(message.raw or message.msg for message in samples)
    records = [_record(anonymizer, message) for message in samples]
    # Second pass: names learnt from any line, replaced in every line.
    for record in records:
        for key in ("app_name", "procid", "msgid", "msg", "raw"):
            if record[key] is not None:
                record[key] = anonymizer.words(anonymizer.scrub(record[key]))
    with path.open("w", encoding="utf-8") as file:
        file.write(
            json.dumps(
                {
                    "_note": "Anonymised by asnf-verify-syslog. Review every line before "
                    "sharing: a name that is an ordinary word stays, and so do times, ports "
                    "and byte counts.",
                    "library": asnf.__version__,
                }
            )
            + "\n"
        )
        for record in records:
            file.write(json.dumps(record, ensure_ascii=False) + "\n")
    return len(records)


def _record(anonymizer: Anonymizer, message: asnf.SyslogMessage) -> dict[str, Any]:
    return {
        "format": str(message.format),
        "transport": str(message.transport),
        "facility": message.facility,
        "severity": message.severity,
        "timestamp": message.timestamp.isoformat() if message.timestamp else None,
        # The header's host name is learnt here, so that scrub() also
        # replaces it inside raw, where it appears again.
        "hostname": anonymizer.host(message.hostname),
        # A sender may put a name in any header field, so they go
        # through the same replacements as the text.
        "app_name": _app_name(anonymizer, message.app_name),
        "procid": _text(anonymizer, message.procid),
        "msgid": _text(anonymizer, message.msgid),
        "msg": anonymizer.text(message.msg),
        "raw": _text(anonymizer, _whole(message.raw)),
    }


#: What the library keeps of a message's raw text, in characters.
RAW_LIMIT = 1024


def _whole(raw: str | None) -> str | None:
    """``raw`` without the word it may have been cut in: half an address
    or name looks like none, and stays."""
    if raw is None or len(raw) < RAW_LIMIT:
        return raw
    return raw[: max(raw.rfind(" "), 0)]


def _app_name(anonymizer: Anonymizer, name: str | None) -> str | None:
    """A name :data:`_PROGRAMS` lacks may be the device's: it is replaced
    as one, in the text too."""
    if name is None or name.lower() in _PROGRAMS:
        return name
    return anonymizer.host(name)


def _text(anonymizer: Anonymizer, value: str | None) -> str | None:
    return anonymizer.text(value) if value is not None else None


def connection_progress(listener: dict[str, Any]) -> str:
    """Connections and TLS handshakes so far, for the progress lines."""
    text = f"connections {listener.get('connections_accepted', 0)}"
    if "tls_handshakes" in listener and (
        listener["tls_handshakes"] or listener.get("tls_handshake_failures")
    ):
        text += (
            f", TLS handshakes {listener['tls_handshakes']} ok"
            f" / {listener.get('tls_handshake_failures', 0)} failed"
        )
    return text


_TLS_ON_PLAIN_PORT = (
    "{} connection(s) spoke TLS to this plain TCP port: turn TLS off on the device "
    '(on a Sophos: "Secure log transmission") or run with --transport tls'
)


def assess(
    report: Report, capture: Capture, stats: dict[str, Any], seconds: float, *, udp: bool = False
) -> None:
    """Turn what was received into the report's checks."""
    capture.finish()
    listener = stats["listener"]
    if capture.count == 0:
        hint = "check the device's syslog target (this machine's address, port, protocol)"
        if udp and not listener.get("rejected_acl"):
            hint = (
                "no datagram arrived: check the device's syslog target (this machine's "
                "address, UDP and this port) and this machine's firewall"
            )
        elif listener.get("tls_on_plain_port"):
            hint = _TLS_ON_PLAIN_PORT.format(listener["tls_on_plain_port"])
        elif listener.get("tls_handshake_failures"):
            hint = (
                f"{listener['tls_handshake_failures']} TLS handshakes failed: the device "
                "does not trust this certificate (CA not imported, or its name is not the "
                "one entered on the device), or it sent a certificate --tls-client-ca refuses"
            )
        elif listener["rejected_acl"]:
            hint = (
                f"{listener['rejected_acl']} packets came from other senders: check --source "
                "(the device may send from another interface's address)"
            )
        elif listener.get("tls_handshakes"):
            hint = (
                f"{listener['tls_handshakes']} TLS connections were set up but sent nothing: "
                "check which logs are ticked for this server on the device"
            )
        elif listener.get("connections_accepted"):
            hint = (
                f"{listener['connections_accepted']} connections opened but sent nothing: "
                "check which logs are ticked for this server on the device"
            )
        elif "connections_accepted" in listener:
            hint = (
                "no connection reached this port: check the device's syslog target "
                "(this machine's address, port, TLS on or off) and this machine's firewall; "
                "a Sophos Firewall connects over TCP/TLS only after its syslog server "
                "setting is saved again"
            )
        report.add("Messages from the device", FAILED, f"none in {seconds:.0f} s; {hint}")
        return
    peak = max(capture.per_second.values())
    report.add(
        "Messages from the device",
        OK,
        f"{capture.count} in {seconds:.0f} s, {capture.count / seconds:.1f}/s on average, "
        f"{peak}/s at most",
    )
    report.fact("formats", dict(capture.formats))
    report.fact("severities", dict(capture.severities))
    report.fact("most frequent app names", labels(capture.apps, 10))
    report.fact("longest message (bytes)", capture.max_bytes)
    if capture.not_analysed:
        report.fact("messages counted but not analysed (too many at once)", capture.not_analysed)
    if capture.control:
        report.add(
            "Control characters",
            WARN,
            f"{dict(capture.control)} inside messages: the device may end its "
            "messages with a delimiter this receiver does not split on",
        )
    if capture.sophos.lines:
        sophos_report(report, capture.sophos)
        parser_report(report, capture, stats["subscription"])
        presets_report(report, capture)

    if listener.get("tls_handshake_failures"):
        report.add(
            "TLS handshakes",
            WARN,
            f"{listener['tls_handshake_failures']} failed besides the connections that worked",
        )
    problems = {
        name: listener[name]
        for name in ("no_pri", "pri_leading_zero", "rfc5424_invalid", "rfc5424_long_name")
        if listener.get(name)
    }
    if problems:
        report.add("Headers", WARN, f"{problems}; those messages arrived with what could be read")
    else:
        report.add("Headers", OK, "every header parsed")
    if listener.get("messages_cut"):
        report.add(
            "Long messages",
            WARN,
            f"{listener['messages_cut']} longer than the limit arrived cut to it",
        )
    if listener.get("tls_on_plain_port"):
        report.add(
            "TLS on a plain port",
            FAILED,
            _TLS_ON_PLAIN_PORT.format(listener["tls_on_plain_port"]),
        )

    lost = {
        name: listener[name]
        for name in (
            "oversize",
            "framing_errors",
            "truncated",
            "tls_on_plain_port",
            "ring_overflow",
            "kernel_drops",
            "internal_errors",
        )
        if listener.get(name)
    }
    if lost:
        report.add("Losses", WARN, f"{lost}")
    elif listener.get("kernel_drops") is None:
        report.add("Losses", OK, "none counted (kernel drops cannot be read on this system)")
    else:
        report.add("Losses", OK, "none")

    if not capture.skews:
        report.add("Device clock", SKIPPED, "the messages carry no time stamp")
    else:
        skew = statistics.median(capture.skews)
        if abs(skew) > MAX_SKEW:
            report.add(
                "Device clock",
                WARN,
                f"time stamps are {skew:+.0f} s off. Either the device's clock is wrong, or, "
                "for RFC 3164 messages, which carry no time zone, --timezone is not the "
                "device's zone",
            )
        else:
            report.add("Device clock", OK, f"{skew:+.1f} s from this machine")
    report.fact("slowest batch handling (ms)", stats["subscription"]["callback_ms_max"])


def parser_report(report: Report, capture: Capture, subscription: dict[str, Any]) -> None:
    """Whether the library's SFOS parser read every Sophos line."""
    unread = capture.unread
    duplicates = subscription.get("duplicate_keys", 0)
    partial = subscription.get("parse_partial", 0)
    if partial:
        report.add(
            "Sophos lines cut short",
            WARN,
            f"{partial} Sophos lines were read only in part (cut short or over a limit); "
            "their fields up to that point arrived",
        )
    if unread > 0:
        report.add(
            "Sophos parser",
            WARN,
            f"{unread} of {capture.sophos.lines} Sophos lines could not be read into fields; "
            "please send the --dump file with a bug report",
        )
    else:
        report.add(
            "Sophos parser",
            OK,
            f"all {capture.sophos.lines} Sophos lines read into fields"
            + (f"; {duplicates} repeated keys left out" if duplicates else ""),
        )


def presets_report(report: Report, capture: Capture) -> None:
    """What the SFOS parser's presets made of the parsed lines: which event
    rules fired (the keys, addresses mostly, stay out of the report), and
    how many lines repeated an earlier one."""
    if not capture.parsed:
        return
    checked = asnf.parsers.SOPHOS_SFOS.rules_checked
    report.fact(
        "SFOS event rules that fired",
        {
            f"{rule}{'' if rule in checked else ' (not yet checked on a device)'}": count
            for rule, count in sorted(capture.events.items())
        }
        or "none",
    )
    report.fact("SFOS lines repeating an earlier one (RepeatFilter)", capture.repeats.held)


def sophos_report(report: Report, sophos: SfosStats) -> None:
    """What the Sophos Firewall lines showed, for the SFOS parser."""
    report.fact("Sophos Firewall lines", sophos.lines)
    report.fact("Sophos formats", dict(sophos.formats))
    report.fact("Sophos log types / components", labels(sophos.kinds, 15))
    report.fact("Sophos fields per line (most)", sophos.max_fields)
    report.fact("Sophos line length (bytes, most)", sophos.max_bytes)
    if sophos.aggregated:
        report.fact(
            "Sophos aggregated lines",
            f"{sophos.aggregated} with log_occurrence > 1, up to {sophos.max_occurrence}",
        )
    shapes: dict[str, object] = {}
    if sophos.duplicate_keys:
        shapes["repeated keys"] = labels(sophos.duplicate_keys, 10)
    if sophos.escaped_quotes:
        shapes["values with backslash escapes"] = sophos.escaped_quotes
    if sophos.bare_with_spaces:
        shapes["unquoted values with spaces"] = labels(sophos.bare_with_spaces, 10)
    if shapes:
        report.add("Sophos line shape", WARN, f"{shapes}; the SFOS parser has to handle these")
    else:
        report.add(
            "Sophos line shape", OK, "no repeated keys, escapes or unquoted values with spaces"
        )
    if sophos.several_records:
        report.add(
            "Sophos records per message",
            WARN,
            f"{sophos.several_records} messages hold more than one record: check the "
            "firewall's syslog delimiter (19.5 MR4 and 20.0 MR1 made it configurable)",
        )


async def receive(
    report: Report,
    spec: asnf.ListenerSpec,
    sources: list[str],
    *,
    duration: float,
    zone: ZoneInfo | None,
    samples: int,
    dump: Path | None,
    progress: ProgressCallback | None = None,
) -> None:
    capture = Capture(samples if dump else 0)
    subscription = asnf.Subscription(
        OWNER,
        sources,
        capture,
        timezone=zone,
        keep_raw=dump is not None,
        parser=asnf.parsers.SOPHOS_SFOS,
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
        f"{spec.transport.upper()} port {spec.port}"
        + (
            ", mutual TLS (client CA)"
            if spec.tls is not None and spec.tls.client_ca is not None
            else ""
        )
        + f", accepting {', '.join(sources)}"
        + listening_for(duration, progress),
    )
    started = time.monotonic()
    listening = True
    digesting = asyncio.create_task(capture.digest_while(lambda: listening))
    try:

        def connections() -> str:
            return connection_progress(handle.stats()["listener"])

        extra = None if spec.transport is asnf.Transport.UDP else connections
        await listen(
            duration, lambda: capture.count, "messages", started, report, extra, progress=progress
        )
    finally:
        listening = False
        await handle.close()
        await digesting
    seconds = max(time.monotonic() - started, 1e-3)
    written = None
    if dump is not None and capture.samples:
        # First, so that the names it learns are hidden in the report too.
        # In a thread: a caller's event loop (Home Assistant) must not block.
        written = await asyncio.to_thread(write_dump, dump, capture.samples, report.anonymizer)
    assess(report, capture, handle.stats(), seconds, udp=spec.transport is asnf.Transport.UDP)
    if dump is not None and written is not None:
        report.fact("capture", f"{written} anonymised lines in {dump.name}; review before sharing")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asnf-verify-syslog",
        description=__doc__.split("\n\n", 1)[0] if __doc__ else None,
    )
    parser.add_argument(
        "--source",
        action="append",
        required=True,
        help="the device's address (or a network such as 192.0.2.0/24); repeat for several",
    )
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"default {DEFAULT_PORT}")
    parser.add_argument(
        "--transport",
        choices=("udp", "tcp", "tls"),
        default="udp",
        help="what the device sends over; tls needs --tls-cert",
    )
    parser.add_argument("--bind", help="this machine's address to listen on; default: all of them")
    parser.add_argument(
        "--duration",
        type=float,
        default=DEFAULT_DURATION,
        help=f"seconds to listen, default {DEFAULT_DURATION:.0f}; 0 listens until Ctrl-C",
    )
    parser.add_argument(
        "--timezone",
        help="the device's time zone (e.g. Europe/Berlin), for RFC 3164 time stamps; "
        "default: this machine's",
    )
    parser.add_argument(
        "--dump", type=Path, help="write anonymised sample lines (JSON lines) to this file"
    )
    parser.add_argument(
        "--samples", type=int, default=200, help="at most this many sample lines, default 200"
    )
    parser.add_argument("--report", type=Path, help="also write the report as JSON to this file")
    parser.add_argument(
        "--tls-cert",
        type=Path,
        help="for --transport tls: this machine's certificate and chain (PEM; may hold the key)",
    )
    parser.add_argument("--tls-key", type=Path, help="its private key, without a password")
    parser.add_argument(
        "--tls-client-ca",
        type=Path,
        help="require client certificates signed by these CAs (mutual TLS), e.g. the "
        "Sophos Firewall's Default CA",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    check_writable(parser, args.dump, args.report)
    zone = None
    if args.timezone:
        try:
            zone = ZoneInfo(args.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            parser.error(f"unknown time zone {args.timezone!r}")
    if not math.isfinite(args.duration) or args.duration < 0 or args.samples < 0:
        parser.error(
            "--duration must be a finite number; --duration and --samples cannot be negative"
        )
    if args.dump is not None and args.samples == 0:
        parser.error("--dump with --samples 0 would write nothing")
    tls = None
    if args.transport == "tls":
        if args.tls_cert is None:
            parser.error("--transport tls needs --tls-cert")
        tls = asnf.TlsSettings(args.tls_cert, args.tls_key, args.tls_client_ca)
    elif args.tls_cert or args.tls_key or args.tls_client_ca:
        parser.error("--tls-cert, --tls-key and --tls-client-ca need --transport tls")
    spec = asnf.ListenerSpec(asnf.Transport(args.transport), args.port, bind=args.bind, tls=tls)
    try:
        spec.validate()
    except asnf.ConfigError as err:
        parser.error(str(err))
    report = Report("asnf-verify-syslog: what your device sends")
    report.known_paths(args.dump, args.report, args.tls_cert, args.tls_key, args.tls_client_ca)
    report.known_hosts(*args.source)

    async def body() -> int:
        report.header()
        await receive(
            report,
            spec,
            args.source,
            duration=args.duration,
            zone=zone,
            samples=args.samples,
            dump=args.dump,
        )
        report.summary()
        if args.report:
            report.write_json(args.report)
            print(report.hide(f"Report written to {args.report}"))
        return report.exit_code()

    return run(body)


if __name__ == "__main__":
    sys.exit(main())
