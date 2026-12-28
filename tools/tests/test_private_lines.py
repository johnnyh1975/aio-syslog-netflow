"""Lines of many programs and what of them must not reach a dump.

Every name, address and password in ``private_lines.jsonl`` is made up.
Addresses are placeholders there and are put together here, because the
check for private data refuses them as text, and stand-ins could not be
told from the documentation addresses that tests use otherwise.
"""

from __future__ import annotations

import ast
import inspect
import io
import json
import re
from pathlib import Path

import pytest
from aio_syslog_netflow_tools import verify_netflow, verify_syslog
from aio_syslog_netflow_tools._anonymize import Anonymizer, is_sensitive_key, known_word
from aio_syslog_netflow_tools._report import OK, Report
from aio_syslog_netflow_tools._vocabulary import VOCABULARY

from aio_syslog_netflow import SyslogMessage, parsers, testing

_PAIRS = ("0a", "5c", "e7", "12", "34", "56")
_DUID = ("00", "01", "00", "01", "2b", "9c", "aa", "11")
_V6 = ("2a02", "810d", "8a40", "1c2e")
_IP = ("192", "168", "7", "42")

VALUES = {
    "AT": "@",
    "MAC": ":".join(_PAIRS),
    "MAC2": ":".join(("0e", *_PAIRS[1:])),
    "MAC_BARE": "".join(_PAIRS),
    "MAC_SPACED": " ".join(_PAIRS),
    "MAC_UNDERSCORED": "_".join(_PAIRS),
    "MAC_HALVES": "".join(_PAIRS[:3]).upper() + "-" + "".join(_PAIRS[3:]),
    "MAC_SHORT": ":".join(("0", "1b", "21", "3", "4", "5")),
    "DUID": ":".join(_DUID) + ":",
    "DUID_BARE": "".join(_DUID),
    "IP": ".".join(_IP),
    "IP_REVERSED": ".".join(reversed(_IP)),
    "IP_HEX": "c0a8:72a",
    "NET": ".".join(("10", "99", "0", "0")),
    "POOL": ".".join(("10", "8", "0", "6")),
    "WAN": ".".join(("84", "153", "22", "7")),
    "WAN1": ".".join(("84", "153", "22", "1")),
    "WAN2": ".".join(("84", "153", "22", "9")),
    "V6": ":".join(_V6) + "::17",
    "V6_EUI": ":".join((*_V6, "a683", "e7ff", "fe12", "3456")),
    "V6_REVERSED": ".".join(reversed("".join(part.zfill(4) for part in _V6) + "0" * 14 + "17")),
}


def _filled(text: str) -> str:
    text = text.replace("\u00a6", "")  # keeps an address from reading as one
    return re.sub(r"\{([A-Z][A-Z0-9_]*)\}", lambda match: VALUES[match[1]], text)


CASES = [
    (_filled(case["line"]), tuple(_filled(value) for value in case["gone"]))
    for case in map(
        json.loads,
        Path(__file__).with_name("private_lines.jsonl").read_text("utf-8").splitlines(),
    )
]


def _dump(path: Path, *lines: str) -> list[dict[str, str | None]]:
    messages = [testing.message(line, keep_raw=True) for line in lines]
    return _records(path, messages)


def _records(path: Path, messages: list[SyslogMessage]) -> list[dict[str, str | None]]:
    verify_syslog.write_dump(path, messages)
    return [json.loads(line) for line in path.read_text("utf-8").splitlines()[1:]]


@pytest.mark.parametrize(("line", "gone"), CASES, ids=range(len(CASES)))
def test_no_part_of_a_dump_shows_what_is_private(
    tmp_path: Path, line: str, gone: tuple[str, ...]
) -> None:
    """The line alone in its capture: nothing else gives a value away."""
    assert gone
    assert all(value.lower() in line.lower() for value in gone)
    (record,) = _dump(tmp_path / "dump", line)
    for name, value in record.items():
        for secret in gone:
            assert secret.lower() not in str(value).lower(), name


def test_words_no_log_uses_become_stand_ins() -> None:
    anonymizer = Anonymizer()
    text = "Kinderzimmer: connection from Kinderzimmer closed by kinderzimmer-2"
    assert anonymizer.words(text) == "word1: connection from word1 closed by word2"


@pytest.mark.parametrize(
    "text",
    [
        "link up (speed 1G, full duplex)",
        "IN=eth0 OUT= SRC=192.0.2.1 DST=192.0.2.2 LEN=40 TOS=0x00 PROTO=TCP SPT=1 WINDOW=1024 SYN",
        "2026-12-12T08:00:00.123456+01:00 state=ESTABLISHED id=0x1f rtt=12ms",
        "wlan0: STA 02:00:00:00:00:01 IEEE 802.11: associated (aid 2)",
        "enp3s0 eno1 wlp2s0 em0 vmx0 br-lan.30 bond0 tailscale0 sfp-sfpplus1 PIM sent on igb1",
        "UNIFIconnectedToDevicePort=3 fw_rule_id=5 src_country=DEU MARK=1a0000",
        "phy2-ap0: EAPOL-4WAY-HS-COMPLETED 02:00:00:00:00:01",
        "[WAN_LOCAL-D-2147483647] [LAN_IN-default-A]",
        "%ASA-6-302013: Built inbound TCP connection 123456",
    ],
)
def test_the_usual_words_of_logs_stay(text: str) -> None:
    assert Anonymizer().words(text) == text


def _corpus() -> list[tuple[str, parsers.Parser]]:
    """The device lines the library is tested with; the tools' own source
    package comes without them."""
    named = {
        "linux": parsers.LINUX_FIREWALL,
        "mikrotik": parsers.MIKROTIK,
        "openwrt": parsers.OPENWRT,
        "openwrt-device": parsers.OPENWRT,
        "pf": parsers.PF_FILTERLOG,
        "sophos": parsers.SOPHOS_SFOS,
        "sophos-legacy": parsers.SOPHOS_SFOS,
        "unifi": parsers.UNIFI,
    }
    found = []
    for path in sorted((Path(__file__).parents[2] / "tests" / "corpus").glob("*/*.json")):
        if (parser := named.get(path.parent.name)) is None:
            continue
        case = json.loads(path.read_text("utf-8"))
        for line in case.get("lines", [case.get("msg")]):
            text = line if isinstance(line, str) else line.get("line") or line.get("input")
            found.append((text, parser))
    return found


def test_the_lines_of_known_devices_keep_what_the_parsers_read(tmp_path: Path) -> None:
    corpus = _corpus()
    if not corpus:
        pytest.skip("no corpus beside the tools")
    kept = ("action", "event", "event_name", "event_id", "protocol", "direction", "log_component")
    for text, parser in corpus:
        original = testing.message(text, parser=parser)
        (record,) = _records(tmp_path / "dump", [original])
        name = f"{record['app_name']}: " if record["app_name"] else ""
        shown = testing.message(f"<14>Dec 12 10:57:33 gw {name}{record['msg']}", parser=parser)
        name = f"{original.app_name}: " if original.app_name else ""
        before = testing.message(f"<14>Dec 12 10:57:33 gw {name}{original.msg}", parser=parser)
        assert set(shown.fields) == set(before.fields), text
        for key in kept:
            assert shown.fields.get(key) == before.fields.get(key), text
        for key, value in before.fields.items():
            # Ports, counters and ids; a user, a host or a device may be a number.
            if re.fullmatch(r"-?[0-9]+", str(value)) and not is_sensitive_key(key):
                assert shown.fields[key] == value, (key, text)


@pytest.mark.parametrize(
    "text",
    [
        'log_id="010101600001" con_id="0123456789" fw_rule_id="0123456"',
        'logid="0000000013" session 00012345 closed, 0000001 packets',
        "012801000123,2026/12/28 10:57:33,TRAFFIC,end,2049",
        "error code 1064 near line 3, exit code 4711, reason code 1234",
        "offset +1234567 us, count +12345678",
        "time 10-57-33-123, kernel 6-12-34-100, version 1-2-3-4",
        "password 3 attempts left, pin 12 high",
        "firmware 10.12.1.4.2 installed",
        "basic ratelimit2",
        'key_type="KEY_TYPE__RSA" key_param="RSA 2048"',
        "mode (1,2,3,4) port 80,443,8080,22",
    ],
)
def test_numbers_that_name_nobody_stay(text: str) -> None:
    anonymizer = Anonymizer()
    assert anonymizer.scrub(anonymizer.text(text)) == text


def test_an_anonymised_text_does_not_change_again() -> None:
    anonymizer = Anonymizer()
    for line, _gone in CASES:
        once = anonymizer.words(anonymizer.scrub(anonymizer.text(line)))
        assert anonymizer.words(once) == once


def test_stand_ins_a_line_already_has_are_not_given_to_another_value() -> None:
    anonymizer = Anonymizer()
    anonymizer.reserve(["user1 and host1 are real names here"])
    assert anonymizer.text("user=jmuster") == "user=user2"


@pytest.mark.parametrize(
    "name", ["jane", "anna", "peter", "kinderzimmer", "keller", "fritz", "miller", "berlin"]
)
def test_the_word_list_holds_no_names(name: str) -> None:
    assert name not in VOCABULARY
    assert not known_word(name)


def test_the_word_list_is_lower_case() -> None:
    assert {word for word in VOCABULARY if word != word.lower()} == set()


@pytest.mark.parametrize(
    ("line", "parser"),
    [
        (
            "<4>Dec 12 10:57:33 router kernel: [ 1234.567890] reject wan in: IN=eth0 OUT= "
            "MAC={MAC2}:{MAC}:08:00 SRC={WAN} DST={IP} LEN=40 TOS=0x00 PREC=0x00 TTL=245 "
            "ID=54321 PROTO=TCP SPT=43210 DPT=22 WINDOW=1024 RES=0x00 SYN URGP=0",
            parsers.OPENWRT,
        ),
        (
            "<30>Dec 12 10:57:33 gateway CEF:0|Ubiquiti|UniFi Network|11.1.61|100|Internet Down"
            "|10|UNIFIcategory=Internet and WAN UNIFIwanName=Internet UNIFIwanId=WAN1 "
            "msg=Internet connection WAN1 is down.",
            parsers.UNIFI,
        ),
        ("dhcp,info defconf assigned {IP} for {MAC} phone", parsers.MIKROTIK),
        (
            "<30>Dec 12 10:57:33 router dnsmasq-dhcp[1]: DHCPACK(br-lan) {IP} {MAC} phone",
            parsers.OPENWRT,
        ),
        (
            "<86>Dec 22 12:48:57 ap-1 dispatcher.uc: luci: accepted login on / for root from {IP}",
            parsers.OPENWRT,
        ),
    ],
)
def test_a_dumped_line_still_reads_like_the_original(
    tmp_path: Path, line: str, parser: parsers.Parser
) -> None:
    original = testing.message(_filled(line), keep_raw=True, parser=parser)
    (record,) = _records(tmp_path / "dump", [original])
    shown = testing.message(str(record["raw"]), parser=parser)
    assert original.fields
    assert set(shown.fields) == set(original.fields)
    for key in ("action", "event_name", "event_id", "event", "protocol"):
        assert shown.fields.get(key) == original.fields.get(key)


def test_a_raw_line_cut_in_the_middle_of_a_value_loses_the_rest_of_it(tmp_path: Path) -> None:
    address = VALUES["V6_EUI"]
    start = 'device_name="fw" status="'
    for kept in range(4, len(address)):
        fill = "0" * (verify_syslog.RAW_LIMIT - len(start) - len('" src_ip="') - kept)
        message = testing.message(f'<30>{start}{fill}" src_ip="{address}" id=1', keep_raw=True)
        assert message.raw is not None
        assert message.raw.endswith(address[:kept])
        (record,) = _records(tmp_path / "dump", [message])
        assert "810d" not in str(record)


def test_the_length_of_a_raw_line_is_the_one_of_the_library() -> None:
    line = "<30>Dec 12 10:57:33 gate app: " + "0 " * 2000
    raw = testing.message(line, keep_raw=True).raw
    assert raw is not None
    assert len(raw) == verify_syslog.RAW_LIMIT


def test_a_report_shows_no_host_and_no_home_folder(tmp_path: Path) -> None:
    out = io.StringIO()
    report = Report("t", out=out)
    report.known_hosts("nas-keller", "192.0.2.7", "192.0.2.0/24")
    report.add("a", OK, "sources: 'nas-keller' is not an IP address; 192.0.2.7 is")
    report.add("b", OK, r"cannot read C:\Users\Jane Muster\certs\server.pem")
    report.add("c", OK, "cannot read /home/jmuster or ~jmuster/x")
    path = tmp_path / "report.json"
    report.write_json(path)
    for text in (out.getvalue(), path.read_text("utf-8")):
        for secret in ("nas-keller", "Jane", "Muster", "jmuster"):
            assert secret not in text
        assert "server.pem" in text


@pytest.mark.parametrize("command", [verify_syslog, verify_netflow])
def test_the_commands_tell_the_report_which_hosts_to_hide(command: object) -> None:
    tree = ast.parse(inspect.getsource(command))  # type: ignore[arg-type]
    calls = [node.func for node in ast.walk(tree) if isinstance(node, ast.Call)]
    assert "known_hosts" in {call.attr for call in calls if isinstance(call, ast.Attribute)}


@pytest.mark.parametrize(
    "unit",
    [
        ".:",
        "password 1",
        "1-",
        "192.0.2.1.",
        "[a-",
        "+49 ",
        "authorization: ",
        "password: ",
        "a_",
        "a:",
        "0a 5c ",
        "0a-",
        "Key-",
        "word ",
        "1.",
        "::",
        "{'a': '",
        "a=b,",
    ],
)
def test_long_hostile_lines_cost_little(unit: str) -> None:
    import time

    text = (unit * 70_000)[:65_000]
    anonymizer = Anonymizer()
    start = time.process_time()
    anonymizer.words(anonymizer.scrub(anonymizer.text(text)))
    assert time.process_time() - start < 2
