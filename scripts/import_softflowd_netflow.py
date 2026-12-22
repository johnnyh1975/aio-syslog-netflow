"""Import a packet capture of softflowd's exports as an anonymised corpus.

    python scripts/import_softflowd_netflow.py CAPTURE.pcap

The capture comes from the device that runs softflowd, made with
``tcpdump -i any -s 0 -w CAPTURE.pcap udp port 2055`` while softflowd
exports NetFlow v9 and then, with ``export_version 10``, IPFIX.

This writes ``tests/corpus/netflow/softflowd/<version>/`` with the first
DATAGRAMS exports of each version and an ``expected.json``. The expectations
do not come from this library: ``locations`` of the Telegraf import reads
the templates and fields on its own, and the values are taken from the
bytes there. Every address is rewritten in the datagrams before that, IPv4
to the documentation ranges and IPv6 to 2001:db8::/32, the same address the
same way throughout.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import shutil
import struct
import sys
from pathlib import Path

from import_telegraf_netflow import ROOT, Location, locations

TARGET = ROOT / "tests" / "corpus" / "netflow" / "softflowd"
NAMES = {9: "v9", 10: "ipfix"}
#: Exports kept of each version: enough for every template to carry data.
DATAGRAMS = 11

#: Link types of a pcap file: Ethernet, Linux cooked v1 and v2, and the
#: length of the header each puts in front of the IP packet.
LINK_HEADERS = {1: 14, 113: 16, 276: 20}

V4 = {8, 12}
V6 = {27, 28}
MAC = {56, 57, 80, 81}
#: The elements softflowd's records of flows begin with.
FIRST = V4 | V6
#: The fields compared, by element.
VALUES = {
    1: "bytes",
    2: "packets",
    4: "protocol",
    5: "tos",
    6: "tcp_flags",
    7: "src_port",
    11: "dst_port",
    32: "icmp",
    61: "direction",
    136: "end_reason",
    139: "icmp",
}


def datagrams(capture: bytes) -> list[bytes]:
    """The payload of each UDP datagram, once: a capture on every
    interface sees it on each one it passes."""
    order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[capture[:4]]
    (link,) = struct.unpack_from(order + "I", capture, 20)
    found: dict[bytes, None] = {}
    offset = 24
    while offset + 16 <= len(capture):
        _, _, kept, length = struct.unpack_from(order + "IIII", capture, offset)
        packet = capture[offset + 16 : offset + 16 + kept]
        offset += 16 + kept
        if kept != length:
            raise ValueError("the capture cut packets short; use tcpdump -s 0")
        ip = packet[LINK_HEADERS[link] :]
        found[ip[(ip[0] & 15) * 4 + 8 :]] = None
    return list(found)


def anonymise(data: dict[str, bytearray], found: list[Location]) -> None:
    """Rewrite every address, numbered in the order it appears."""
    v4: dict[bytes, bytes] = {}
    v6: dict[bytes, bytes] = {}
    for name, element, pen, offset, length in found:
        if pen or element in MAC:
            raise ValueError(f"element {element} of {pen}: decide how to anonymise it")
        where = slice(offset, offset + length)
        original = bytes(data[name][where])
        if element in V4:
            network = ("192.0.2", "198.51.100", "203.0.113")[len(v4) // 250]
            new = ipaddress.IPv4Address(f"{network}.{len(v4) % 250 + 1}").packed
            data[name][where] = v4.setdefault(original, new)
        elif element in V6:
            new = (int(ipaddress.IPv6Address("2001:db8::")) + len(v6) + 1).to_bytes(16)
            data[name][where] = v6.setdefault(original, new)


def expectation(data: dict[str, bytearray], found: list[Location]) -> dict[str, object]:
    flows: list[dict[str, object]] = []
    options = 0
    record: dict[int, bytes] = {}

    def close() -> None:
        nonlocal options
        if not record:
            return
        if FIRST.isdisjoint(record):
            options += 1
            return
        flow: dict[str, object] = {}
        for element, value in record.items():
            if element in V4 | V6:
                key = "src" if element in {8, 27} else "dst"
                flow[key] = str(ipaddress.ip_address(value))
            elif element in VALUES:
                flow[VALUES[element]] = int.from_bytes(value)
        started, ended = (22, 21) if 22 in record else (152, 153)
        flow["milliseconds"] = int.from_bytes(record[ended]) - int.from_bytes(record[started])
        flows.append(flow)

    for name, element, _, offset, length in found:
        if element in {8, 27} or element in record:
            close()
            record = {}
        record[element] = bytes(data[name][offset : offset + length])
    close()
    return {"options": options, "flows": flows}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("capture", type=Path, help="a pcap file with the exports")
    args = parser.parse_args(argv)
    exports = datagrams(args.capture.read_bytes())
    for version, folder in NAMES.items():
        kept = [e for e in exports if struct.unpack_from("!H", e)[0] == version][:DATAGRAMS]
        if not kept:
            print(f"no exports of version {version}", file=sys.stderr)
            continue
        data = {f"{i:02}.bin": bytearray(export) for i, export in enumerate(kept)}
        found = list(locations([(name, bytes(d)) for name, d in data.items()]))
        anonymise(data, found)
        out = TARGET / folder
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        for name, content in data.items():
            (out / name).write_bytes(content)
        expected = expectation(data, found)
        (out / "expected.json").write_text(json.dumps(expected, indent=1) + "\n")
        print(folder, len(kept), "exports")
    return 0


if __name__ == "__main__":
    sys.exit(main())
