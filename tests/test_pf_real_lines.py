"""Lines of OPNsense's filterlog that another project publishes as real
(tests/corpus/pf, imported by scripts/import_real_lines.py), and what
they must decode to, written by hand from the lines."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aio_syslog_netflow import parsers, testing

CORPUS = Path(__file__).parent / "corpus" / "pf"

EXPECTED: list[dict[str, str]] = [
    {
        "rule_number": "117",
        "rule_id": "60533d555322b9f6a009f71c1c471480",
        "interface": "vtnet0",
        "in_interface": "vtnet0",
        "reason": "match",
        "action": "pass",
        "direction": "in",
        "ip_version": "4",
        "tos": "0x0",
        "ttl": "64",
        "ip_id": "42046",
        "ip_offset": "0",
        "ip_flags": "DF",
        "protocol_id": "6",
        "protocol": "tcp",
        "length": "60",
        "src_ip": "192.0.2.101",
        "dst_ip": "192.0.2.102",
        "src_port": "57920",
        "dst_port": "22",
        "data_length": "0",
        "tcp_flags": "S",
        "tcp_seq": "1621336252",
        "tcp_window": "64240",
        "tcp_options": "mss;sackOK;TS;nop;wscale",
    },
    {
        "rule_number": "10",
        "interface": "vtnet1",
        "in_interface": "vtnet1",
        "reason": "match",
        "action": "block",
        "direction": "in",
        "ip_version": "6",
        "traffic_class": "0x00",
        "flow_label": "0x00000",
        "hop_limit": "255",
        "protocol": "ipv6-icmp",
        "protocol_id": "58",
        "length": "32",
        "src_ip": "fe80::1",
        "dst_ip": "ff02::1",
        "data_length": "72",
    },
    {
        "rule_number": "16",
        "sub_rule_number": "115",
        "interface": "vtnet2",
        "out_interface": "vtnet2",
        "reason": "match",
        "action": "pass",
        "direction": "out",
        "ip_version": "4",
        "tos": "0x0",
        "ttl": "64",
        "ip_id": "0",
        "ip_offset": "0",
        "ip_flags": "DF",
        "protocol_id": "17",
        "protocol": "udp",
        "length": "48",
        "src_ip": "192.0.2.103",
        "dst_ip": "192.0.2.101",
        "src_port": "55124",
        "dst_port": "65001",
        "data_length": "28",
    },
]


@pytest.mark.parametrize(
    "header",
    [
        '<134>1 2026-07-14T19:50:01+01:00 fw.example.com filterlog 19325 - [meta sequenceId="1"] ',
        "<134>Jul 14 19:50:01 fw filterlog[19325]: ",
        "<134>Jul 14 19:50:01 filterlog[19325]: ",  # pfSense, without a host name
    ],
)
def test_the_lines(header: str) -> None:
    document = json.loads((CORPUS / "opnsense2otel.json").read_text(encoding="utf-8"))
    messages = [
        testing.message(header + line, parser=parsers.PF_FILTERLOG) for line in document["lines"]
    ]
    assert [dict(message.fields) for message in messages] == EXPECTED
    assert not any(message.fields_partial for message in messages)
