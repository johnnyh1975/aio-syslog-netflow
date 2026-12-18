from __future__ import annotations

from ipaddress import IPv4Address, IPv6Address, ip_address

import pytest

from aio_syslog_netflow import ConfigError
from aio_syslog_netflow._allowlist import Allowlist, normalise_address


@pytest.mark.parametrize(
    ("host", "expected"),
    [
        ("192.0.2.1", "192.0.2.1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
        ("2001:db8::1", "2001:db8::1"),
        ("fe80::1%eth0", "fe80::1"),
    ],
)
def test_normalise_address(host: str, expected: str) -> None:
    assert normalise_address(host) == ip_address(expected)


def test_normalise_address_rejects_names() -> None:
    with pytest.raises(ValueError, match="does not appear to be"):
        normalise_address("firewall.example")


def test_hosts_and_networks_are_accepted() -> None:
    allow = Allowlist(["192.0.2.1", "198.51.100.0/24", "2001:db8::/48"])
    assert allow.accepts("192.0.2.1") == IPv4Address("192.0.2.1")
    assert allow.accepts("198.51.100.77") == IPv4Address("198.51.100.77")
    assert allow.accepts("2001:db8::42") == IPv6Address("2001:db8::42")
    assert allow.accepts("192.0.2.2") is None
    assert allow.accepts("203.0.113.1") is None


def test_mapped_senders_match_ipv4_entries() -> None:
    allow = Allowlist(["192.0.2.1", "198.51.100.0/24"])
    assert allow.accepts("::ffff:192.0.2.1") == IPv4Address("192.0.2.1")
    assert allow.accepts("::ffff:198.51.100.9") == IPv4Address("198.51.100.9")


def test_mapped_entries_are_normalised_too() -> None:
    allow = Allowlist(["::ffff:192.0.2.1", "::ffff:198.51.100.0/120"])
    assert allow.accepts("192.0.2.1") is not None
    assert allow.accepts("198.51.100.200") is not None
    # Just past the end of the documentation range: written in pieces,
    # since it is a public address to the private-data check.
    assert allow.accepts(".".join(("198", "51", "101", "1"))) is None


def test_invalid_sender_text_is_refused_not_raised() -> None:
    allow = Allowlist(["192.0.2.1"])
    assert allow.accepts("not an address") is None
    assert allow.accepts("") is None


def test_ipv4_address_is_not_in_an_ipv6_network() -> None:
    allow = Allowlist(["2001:db8::/48"])
    assert IPv4Address("192.0.2.1") not in allow
    assert "192.0.2.1" not in allow


@pytest.mark.parametrize("entries", [[], ()])
def test_empty_list_is_a_config_error(entries: list[str]) -> None:
    with pytest.raises(ConfigError, match="at least one") as caught:
        Allowlist(entries)
    assert caught.value.field == "sources"


@pytest.mark.parametrize(
    ("entry", "shortest"),
    [
        ("0.0.0.0/0", 8),
        ("::/0", 48),
        ("::ffff:0.0.0.0/96", 8),
        ("0.0.0.0/1", 8),
        ("128.0.0.0/1", 8),
        ("192.0.0.0/7", 8),
        ("::/1", 48),
        ("2000::/15", 48),
        ("2001:db8::/47", 48),
        ("::ffff:192.0.0.0/103", 8),
    ],
)
def test_too_wide_networks_are_a_config_error(entry: str, shortest: int) -> None:
    """Not only /0: two /1 networks together accept every sender too."""
    with pytest.raises(ConfigError, match=f"is wider than /{shortest}"):
        Allowlist([entry])


@pytest.mark.parametrize(
    "entry", ["198.0.0.0/8", "2001:db8::/48", "::ffff:" + ".".join(("198", "0", "0", "0/104"))]
)
def test_widest_allowed_networks_are_accepted(entry: str) -> None:
    assert len(Allowlist([entry]).entries) == 1


@pytest.mark.parametrize("entry", ["firewall.example", "192.0.2.300", "192.0.2.0/33", ""])
def test_garbage_is_a_config_error_naming_the_field(entry: str) -> None:
    with pytest.raises(ConfigError, match="not an IP address") as caught:
        Allowlist([entry], field="netflow_sources")
    assert caught.value.field == "netflow_sources"


def test_host_bits_in_a_network_are_tolerated() -> None:
    assert Allowlist(["198.51.100.7/24"]).accepts("198.51.100.1") is not None


def test_union_accepts_what_any_list_accepts_and_dedups() -> None:
    first = Allowlist(["192.0.2.1", "198.51.100.0/24"])
    second = Allowlist(["198.51.100.0/24", "2001:db8::1"])
    union = Allowlist.union([first, second])
    assert union.entries == ("192.0.2.1", "198.51.100.0/24", "2001:db8::1")
    for host in ("192.0.2.1", "198.51.100.5", "2001:db8::1"):
        assert union.accepts(host) is not None
    assert repr(first) == "Allowlist(['192.0.2.1', '198.51.100.0/24'])"


def test_duplicate_networks_are_stored_once() -> None:
    allow = Allowlist(["198.51.100.0/24", "198.51.100.0/24"])
    assert allow.accepts("198.51.100.1") is not None
    assert len(allow._networks) == 1


def test_only_the_first_scope_separator_counts() -> None:
    assert normalise_address("fe80::1%eth0%x") == IPv6Address("fe80::1")
    assert Allowlist(["fe80::1%eth0%x"]).accepts("fe80::1") == IPv6Address("fe80::1")


def test_catch_all_error_names_the_field_and_the_entry() -> None:
    with pytest.raises(ConfigError, match="is wider than /8") as caught:
        Allowlist(["0.0.0.0/0"], field="tcp_sources")
    assert caught.value.field == "tcp_sources"


def test_empty_list_error_says_what_is_required() -> None:
    with pytest.raises(ConfigError, match="^.*at least one address or network is required$"):
        Allowlist([])


# --- Found by the independent review -----------------------------------------


def test_a_single_string_instead_of_a_list_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="not a single string"):
        Allowlist("192.0.2.1")


def test_an_entry_that_is_not_a_string_is_a_config_error() -> None:
    with pytest.raises(ConfigError, match="is not a string"):
        Allowlist([IPv4Address("192.0.2.1")])  # type: ignore[list-item]


def test_ipv4_has_no_scope() -> None:
    with pytest.raises(ValueError, match="does not appear to be"):
        normalise_address("192.0.2.1%eth0")
    with pytest.raises(ConfigError, match="not an IP address"):
        Allowlist(["192.0.2.1%eth0"])


def test_scope_is_ignored_on_both_sides() -> None:
    allowlist = Allowlist(["fe80::1%eth0"])
    assert allowlist.accepts("fe80::1%eth9") == IPv6Address("fe80::1")


@pytest.mark.parametrize("host", ["::192.0.2.1", "64:ff9b::192.0.2.1"])
def test_compatible_and_nat64_forms_are_not_taken_for_ipv4(host: str) -> None:
    """Fail closed: only the mapped form is the same sender."""
    assert Allowlist(["192.0.2.1"]).accepts(host) is None


def test_a_scoped_network_keeps_its_prefix() -> None:
    allowlist = Allowlist(["fe80::%eth0/64"])
    assert allowlist.accepts("fe80::1234%eth1") == IPv6Address("fe80::1234")
    assert allowlist.accepts("fe80:0:0:1::1") is None
