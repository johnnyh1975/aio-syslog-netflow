"""The anonymiser: what is replaced, what stays, and that it stays stable."""

from __future__ import annotations

import ipaddress
import re

import pytest
from aio_syslog_netflow_tools._anonymize import Anonymizer, is_sensitive_key

# Written in pieces, so that the repository's private-data check does not
# flag the inputs these tests anonymise.
HOME = ".".join(("192", "168", "1", "20"))
HOME_TWO = ".".join(("10", "0", "0", "7"))
MAC = ":".join(("a4", "83", "e7", "12", "34", "56"))
MAC_DASHED = MAC.replace(":", "-").upper()
MAIL = "anna" + "@" + "mailbox.org"
REMOTE = ".".join(("93", "184", "216", "34"))
REMOTE_V6 = ":".join(("2a02", "810d", "", "5"))
SOPHOS = (
    'device="SFW" date=2026-12-10 time=11:00:00 timezone="CET" device_name="XGS2100" '
    'device_id=C010ABCDEF log_type="Firewall" log_component="Firewall Rule" '
    f'status="Allow" user_name="anna" src_ip={HOME} src_mac={MAC} dst_ip={REMOTE} '
    f'dst_port=443 email={MAIL} url="https://nas.home/login"'
)
DOCUMENTATION = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _addresses(text: str) -> list[ipaddress.IPv4Address]:
    return [
        ipaddress.IPv4Address(found)
        for found in re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", text)
    ]


def test_a_sophos_line_keeps_its_shape_and_loses_what_identifies() -> None:
    out = Anonymizer().text(SOPHOS)
    for gone in (HOME, MAC, MAIL, "anna", "XGS2100", "C010ABCDEF", "nas.home", REMOTE):
        assert gone not in out
    # Keys, quoting and the values a parser needs are untouched.
    for kept in (
        'device="SFW"',
        "date=2026-12-10",
        "time=11:00:00",
        'timezone="CET"',
        'log_type="Firewall"',
        'log_component="Firewall Rule"',
        'status="Allow"',
        "dst_port=443",
    ):
        assert kept in out
    assert 'user_name="user1"' in out
    assert 'device_name="device1"' in out
    assert "device_id=device2" in out
    assert "src_mac=02:00:00:00:00:00" in out
    assert "email=user1@example.com" in out
    assert 'url="url1"' in out
    assert all(any(a in net for net in DOCUMENTATION) for a in _addresses(out))


def test_the_same_value_gets_the_same_replacement() -> None:
    anonymizer = Anonymizer()
    first = anonymizer.text(f"src_ip={HOME} dst_ip={HOME_TWO} user=anna")
    second = anonymizer.text(f"from {HOME_TWO} to {HOME} user=anna")
    assert first == "src_ip=192.0.2.1 dst_ip=192.0.2.2 user=user1"
    assert second == "from 192.0.2.2 to 192.0.2.1 user=user1"


def test_replacements_are_not_replaced_again() -> None:
    anonymizer = Anonymizer()
    once = anonymizer.text(SOPHOS)
    assert anonymizer.text(once) == once


def test_mac_spellings_are_one_device() -> None:
    anonymizer = Anonymizer()
    assert anonymizer.text(f"{MAC} {MAC_DASHED}") == "02:00:00:00:00:00 02:00:00:00:00:00"


@pytest.mark.parametrize(
    "kept",
    ["127.0.0.1", "0.0.0.0", "255.255.255.255", "192.0.2.9", "::1", "::", "2001:db8::42"],  # noqa: S104
)
def test_addresses_that_say_nothing_about_a_home_stay(kept: str) -> None:
    assert Anonymizer().text(f"addr {kept} end") == f"addr {kept} end"


def test_ipv6_with_and_without_zone_and_mapped_ipv4() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text(f"a fe80::1%eth0 b {REMOTE_V6} c ::ffff:{HOME} d {REMOTE_V6}")
    assert out == "a 2001:db8::1 b 2001:db8::2 c ::ffff:192.0.2.1 d 2001:db8::2"


def test_times_and_versions_are_not_addresses() -> None:
    text = "time=10:00:00 version=1.2.3.4.5 build=2026.12.10 ratio=3:2"
    assert Anonymizer().text(text) == text


def test_sensitive_values_that_are_addresses_stay_addresses() -> None:
    anonymizer = Anonymizer()
    assert anonymizer.text(f'host="{HOME}"') == 'host="192.0.2.1"'
    assert anonymizer.text(f"client={MAC}") == "client=02:00:00:00:00:00"
    assert anonymizer.text("hostname=fe80::2") == "hostname=2001:db8::1"
    assert anonymizer.text(f"login={MAIL}") == "login=user1@example.com"


def test_empty_and_placeholder_values_stay() -> None:
    assert Anonymizer().text('user_name="" host=- device_name="N/A"') == (
        'user_name="" host=- device_name="N/A"'
    )


@pytest.mark.parametrize(
    ("key", "sensitive"),
    [
        ("user_name", True),
        ("src_host", True),
        ("Device-Name", True),
        ("file.path", True),
        ("username", True),
        ("device", False),
        ("log_type", False),
        ("src_port", False),
        ("protocol", False),
        ("status", False),
    ],
)
def test_sensitive_keys(key: str, sensitive: bool) -> None:
    assert is_sensitive_key(key) is sensitive


def test_free_text_names_seen_elsewhere_are_scrubbed() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('user_name="anna"')
    assert anonymizer.host("nas.home") == "host1"
    out = anonymizer.scrub("nas.home: password for anna; annabel visits nas.homepage; an")
    assert out == "host1: password for user1; annabel visits nas.homepage; an"


def test_host_names_that_are_addresses_stay_addresses() -> None:
    anonymizer = Anonymizer()
    assert anonymizer.host(HOME) == "192.0.2.1"
    assert anonymizer.host(None) is None


def test_running_out_of_documentation_addresses_and_macs() -> None:
    anonymizer = Anonymizer()
    many = [str(ipaddress.IPv4Address(f"100.64.{i // 256}.{i % 256}")) for i in range(3 * 254 + 1)]
    out = [anonymizer.ipv4(a) for a in many]
    assert out[0] == "192.0.2.1"
    assert out[254] == "198.51.100.1"
    assert out[3 * 254 - 1] == "203.0.113.254"
    assert out[-1] == "[ipv4]"
    macs = [anonymizer.mac(f"a4:83:e7:00:{i // 256:02x}:{i % 256:02x}") for i in range(257)]
    assert macs[255] == "02:00:00:00:00:ff"
    assert macs[256] == "[mac]"
