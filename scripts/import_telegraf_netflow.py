"""Import Telegraf's NetFlow test captures as an anonymised corpus.

    python scripts/import_telegraf_netflow.py TELEGRAF_CHECKOUT

Telegraf (https://github.com/influxdata/telegraf, MIT) keeps NetFlow v5,
v9 and IPFIX datagrams from real exporters, each with the measurements
Telegraf decodes from them, in ``plugins/inputs/netflow/testcases``.
They are the only exports of v9 and IPFIX exporters we have, and
Telegraf's results are an independent second decoder to check ours
against.

This writes ``tests/corpus/netflow/telegraf/<case>/`` with the datagrams
and an ``expected.json`` taken from Telegraf's ``expected.out``. Every
address is rewritten, in the datagrams and in the expectations alike:
IPv4 addresses to the documentation ranges, MAC addresses to
02:00:00:00:00:NN, and the opaque subTemplateMultiList payloads are
zeroed. sFlow cases are left out (not supported), and so is
``issue_13305``, a byte-for-byte copy of ``ipfix_pen_35632``.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import shutil
import struct
import sys
from collections.abc import Iterator
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = ROOT / "tests" / "corpus" / "netflow" / "telegraf"
SKIP = ("sflow", "issue_13305")

IPV4 = {8, 12, 15, 18, 130, 225, 226}
MAC = {56, 57, 80, 81}
SUB_TEMPLATE = {292, 293}

#: Cases Telegraf reads that this library refuses, and why. The
#: datagram of issue_14370 says it is 290 bytes long while its sets run to
#: 292, and its templates hold fields of length 0; Telegraf decodes it
#: into addresses that are not in it (``::6568:c711:0:0:6568:c711``).
REFUSED = {"issue_14370": "malformed"}

#: Telegraf's protocol names back to numbers.
PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "ipv6-icmp": 58}

Location = tuple[str, int, int, int, int]  # file, element, enterprise, offset, length


def _fields(
    data: bytes, p: int, count: int, *, enterprise: bool
) -> tuple[list[tuple[int, int, int]], int]:
    fields = []
    for _ in range(count):
        element, length = struct.unpack_from("!HH", data, p)
        p += 4
        pen = 0
        if enterprise and element & 0x8000:
            (pen,) = struct.unpack_from("!I", data, p)
            p += 4
            element &= 0x7FFF
        fields.append((element, length, pen))
    return fields, p


def locations(datagrams: list[tuple[str, bytes]]) -> Iterator[Location]:
    """Where each field of each data record is, one exporter in order."""
    templates: dict[int, list[tuple[int, int, int]]] = {}
    for name, data in datagrams:
        (version,) = struct.unpack_from("!H", data)
        if version == 5:
            (count,) = struct.unpack_from("!H", data, 2)
            for i in range(count):
                for element, offset in ((8, 0), (12, 4), (15, 8)):
                    yield name, element, 0, 24 + 48 * i + offset, 4
            continue
        header, template_set, options_set = (20, 0, 1) if version == 9 else (16, 2, 3)
        offset = header
        while offset + 4 <= len(data):
            set_id, set_length = struct.unpack_from("!HH", data, offset)
            if set_length < 4:
                break
            p, end = offset + 4, min(offset + set_length, len(data))
            if set_id == template_set:
                while p + 4 <= end:
                    template, count = struct.unpack_from("!HH", data, p)
                    if count == 0:
                        break
                    templates[template], p = _fields(data, p + 4, count, enterprise=version == 10)
            elif set_id == options_set:
                while p + 6 <= end:
                    template, a, b = struct.unpack_from("!HHH", data, p)
                    count = (a + b) // 4 if version == 9 else a
                    if count == 0:
                        break
                    templates[template], p = _fields(data, p + 6, count, enterprise=version == 10)
                    if version == 9:
                        p = end
            elif set_id >= 256 and set_id in templates:
                while True:
                    q, found = p, []
                    for element, length, pen in templates[set_id]:
                        if length == 0xFFFF:
                            if q >= end:
                                break
                            length, q = data[q], q + 1
                            if length == 255:
                                (length,) = struct.unpack_from("!H", data, q)
                                q += 2
                        found.append((name, element, pen, q, length))
                        q += length
                    else:
                        if q <= end and q > p:
                            yield from found
                            p = q
                            continue
                    break
            offset += set_length


def _parse_line(line: str) -> dict[str, str]:
    """The fields of one line of InfluxDB line protocol, values as text."""
    head, _, rest = line.partition(" ")
    fields, key, value, quoted, i = {}, "", "", False, 0
    rest = re.sub(r" \d{10,}$", "", rest.rstrip())  # the timestamp
    state = "key"
    while i < len(rest):
        c = rest[i]
        if state == "key":
            if c == "=":
                state = "value"
            else:
                key += c
        elif c == '"':
            quoted = not quoted
        elif c == "\\" and quoted:
            i += 1
            value += rest[i]
        elif c == "," and not quoted:
            fields[key], key, value, state = value, "", "", "key"
        else:
            value += c
        i += 1
    if key:
        fields[key] = value
    fields["_measurement"] = head.split(",", 1)[0]
    return fields


def _number(value: str | None) -> int | None:
    return None if value is None else int(value.rstrip("u"))


def expectation(
    fields: dict[str, str], addresses: dict[str, str], macs: dict[str, str]
) -> dict[str, object]:
    def address(key: str) -> str | None:
        value = fields.get(key)
        return None if value is None else addresses.get(value, value)

    protocol = fields.get("protocol")
    return {
        "src": address("src"),
        "dst": address("dst"),
        "src_port": _number(fields.get("src_port")),
        "dst_port": _number(fields.get("dst_port")),
        "protocol": None if protocol is None else PROTOCOLS.get(protocol, protocol),
        "bytes": _number(fields.get("in_bytes", fields.get("in_total_bytes"))),
        "packets": _number(fields.get("in_packets", fields.get("in_total_packets"))),
        "src_mac": macs.get(fields.get("in_src_mac", ""), None),
    }


def _document_v4(original: ipaddress.IPv4Address, counters: dict[str, int]) -> str:
    if original.is_unspecified:
        return str(original)
    network = (
        "192.0.2"
        if original.is_private
        else "198.51.100"
        if counters["198.51.100"] < 250
        else "203.0.113"
    )
    counters[network] += 1
    return f"{network}.{counters[network]}"


def import_case(case: Path) -> None:
    files = sorted(case.glob("*.bin"))
    datagrams = [(f.name, bytearray(f.read_bytes())) for f in files]
    found = list(locations([(n, bytes(d)) for n, d in datagrams]))
    v4 = sorted(
        {
            ipaddress.IPv4Address(bytes(dict(datagrams)[n][o : o + ln]))
            for n, e, pen, o, ln in found
            if pen == 0 and e in IPV4 and ln == 4
        }
    )
    counters = {"192.0.2": 0, "198.51.100": 0, "203.0.113": 0}
    addresses = {str(a): _document_v4(a, counters) for a in v4}
    macs: dict[str, str] = {}
    by_name = dict(datagrams)
    for n, e, pen, o, ln in found:
        data = by_name[n]
        if pen == 0 and e in MAC and ln == 6:
            original = bytes(data[o : o + ln]).hex(":")
            macs.setdefault(original, f"02:00:00:00:00:{len(macs) + 1:02x}")
        if pen == 0 and e in SUB_TEMPLATE and ln > 5:
            data[o + 5 : o + ln] = bytes(ln - 5)
    # Whole datagrams, so that an address inside any other field goes too.
    for data in by_name.values():
        for original, document in addresses.items():
            old, new = (
                ipaddress.IPv4Address(original).packed,
                ipaddress.IPv4Address(document).packed,
            )
            if old != new:
                data[:] = data.replace(old, new)
        for original, document in macs.items():
            data[:] = data.replace(
                bytes.fromhex(original.replace(":", "")), bytes.fromhex(document.replace(":", ""))
            )
        # IPv6 addresses outside the documentation prefix.
        for n2, e, pen, o, ln in found:
            if by_name[n2] is data and pen == 0 and e in {27, 28, 62, 63} and ln == 16:
                if ipaddress.IPv6Address(bytes(data[o : o + 16])) not in ipaddress.IPv6Network(
                    "2001:db8::/32"
                ):
                    data[o : o + 16] = ipaddress.IPv6Address("2001:db8::99").packed

    out = TARGET / case.name
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    for name, data in datagrams:
        (out / name).write_bytes(bytes(data))
    lines = [
        _parse_line(line)
        for line in (case / "expected.out").read_text().splitlines()
        if line.strip()
    ]
    if case.name in REFUSED:
        (out / "expected.json").write_text(json.dumps({"refused": REFUSED[case.name]}) + "\n")
        return
    expected = {
        "flows": [expectation(f, addresses, macs) for f in lines if f["_measurement"] == "netflow"],
        "options": sum(f["_measurement"] == "netflow_options" for f in lines),
    }
    (out / "expected.json").write_text(json.dumps(expected, indent=1) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("telegraf", type=Path, help="a Telegraf checkout")
    args = parser.parse_args(argv)
    cases = args.telegraf / "plugins" / "inputs" / "netflow" / "testcases"
    if not cases.is_dir():
        print(f"no {cases}", file=sys.stderr)
        return 1
    for case in sorted(p for p in cases.iterdir() if p.is_dir()):
        if not case.name.startswith(SKIP):
            import_case(case)
            print(case.name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
