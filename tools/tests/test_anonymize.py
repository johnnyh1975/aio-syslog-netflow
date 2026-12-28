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
        ("device", True),
        ("suser", True),
        ("dvchost", True),
        ("devname", True),
        ("filePath", True),
        ("unauthuser", True),
        ("override_authorizer", True),
        ("ep_uuid", True),
        ("user_gp", True),
        ("sha1sum", True),
        ("web_policy_profile", False),
        ("app_name", False),
        ("total_bytes", False),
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
    # The host's first label names it too, also where another name follows.
    assert out == "host1: password for user1; annabel visits host1.homepage; an"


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


# --- found by the review of 0.1.0 --------------------------------------------

PUBLIC = ".".join(("84", "153", "22", "7"))
PUBLIC_V6 = ":".join(("2a01", "4f8", "1", "2", "", "5"))


@pytest.mark.parametrize(
    ("line", "gone"),
    [
        # Fortinet
        (
            'devname="FGT-Hamburg" devid="FG100FTK19000123" '
            'srcname="LAPTOP-DAVE" unauthuser="dave"',
            ("FGT-Hamburg", "FG100FTK19000123", "LAPTOP-DAVE", "dave"),
        ),
        # CEF
        (
            "suser=erin shost=ERIN-PC dhost=srv.corp.local request=https://corp.local/x "
            "fname=salary.xlsx dvchost=gw01.corp.local",
            ("erin", "ERIN-PC", "corp.local", "salary.xlsx", "gw01"),
        ),
        # Sophos SFOS, standard format
        (
            'device_name="fw-berlin" device_serial_id="X21012ABCDEF99" '
            'override_authorizer="bob.admin" '
            'ep_uuid="3f2504e0-4f89-11d3-9a0c-0305e82c3301" user_gp="Finance"',
            ("fw-berlin", "X21012ABCDEF99", "bob.admin", "3f2504e0", "Finance"),
        ),
        # An escaped quote inside a quoted value
        ('user_name="frank \\"the boss\\" miller" status="ok"', ("frank", "boss", "miller")),
        # JSON
        ('payload={"user":"gina","hostname":"GINA-PC"}', ("gina", "GINA-PC")),
        # Addresses in spellings the patterns missed
        (f"addr:{PUBLIC_V6} ip 0{PUBLIC} host_{PUBLIC}", (PUBLIC_V6[:8], "153.22.7")),
        ("mac 0011.2233.4455 src_mac=001122334455", ("0011.2233", "001122334455")),
        # Sophos UTM header: the host follows date and time
        ('2026:12:10-10:00:00 utm-hq-muenchen httpproxy[1234]: id="0001"', ("utm-hq",)),
    ],
)
def test_common_log_formats_lose_what_identifies(line: str, gone: tuple[str, ...]) -> None:
    out = Anonymizer().text(line)
    for text in gone:
        assert text not in out, out


def test_the_sophos_product_marker_stays() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text('device="SFW" device_name="SFW" device_name="fw-home"')
    assert out == 'device="SFW" device_name="SFW" device_name="device1"'
    assert anonymizer.scrub("SFW fw-home") == "SFW device1"


def test_an_escaped_quote_keeps_the_pair_whole() -> None:
    out = Anonymizer().text('user_name="a \\"b\\" c" status="ok"')
    assert out == 'user_name="user1" status="ok"'


# --- sentence ends, long runs, cut-off values, free text -------------------

PUBLIC = ".".join(("93", "184", "216", "34"))
GLOBAL_V6 = ":".join(("2a01", "4f8", "1", "2", "", "99"))
LINK_LOCAL = ":".join(("fe80", "", "1234", "5678", "9abc", "def0"))
FAMILY = "jdoe" + "-family.de"


@pytest.mark.parametrize(
    ("line", "gone"),
    [
        (f"User jdoe logged in from {HOME}.", HOME),
        (f"job done for {PUBLIC}. Next", PUBLIC),
        (f"Device MAC {MAC}. ok", MAC),
        (f"dhcp: {MAC}: assigned", MAC),
        (f"Contact {MAIL}. Thanks", MAIL),
        (f"From {LINK_LOCAL}. Bye", LINK_LOCAL),
        (f"Peer {GLOBAL_V6}: refused", GLOBAL_V6),
        (f"Peer [{GLOBAL_V6}]:443 refused", GLOBAL_V6),
        (f"addr:{GLOBAL_V6}", GLOBAL_V6),
        (f"iface {LINK_LOCAL}%eth0 up", LINK_LOCAL),
    ],
)
def test_addresses_at_the_end_of_a_sentence_are_replaced(line: str, gone: str) -> None:
    out = Anonymizer().text(line)
    assert gone not in out
    assert gone.lower() not in out.lower()


def test_ipv6_spellings_are_one_address() -> None:
    anonymizer = Anonymizer()
    upper = ":".join(("2A01", "04F8", "0001", "0002", "0", "0", "0", "0099"))
    assert anonymizer.ipv6(GLOBAL_V6) == anonymizer.ipv6(upper)


def test_long_runs_of_hex_and_colons_cost_little() -> None:
    import time

    anonymizer = Anonymizer()
    line = "option 61 client-id " + "ab:" * 2700 + "cd_end"
    started = time.perf_counter()
    out = anonymizer.text(line)
    assert time.perf_counter() - started < 1.0
    assert "ab:ab" not in out
    quoted = 'k="' + 'x" y' * 1500
    started = time.perf_counter()
    anonymizer.text(quoted)
    assert time.perf_counter() - started < 1.0


def test_values_cut_off_at_the_end_are_replaced() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text(f'user_name="anna" url="https://nas.{FAMILY}/private/frank-miller-ta')
    assert FAMILY not in out
    assert out.endswith('url="url1')
    out = anonymizer.text('{"user": "anna", "url": "https://nas.' + FAMILY + "/x")
    assert FAMILY not in out


def test_a_path_ending_in_a_backslash_does_not_swallow_the_next_pair() -> None:
    out = Anonymizer().text('file_path="C:\\Users\\jdoe\\" user_name="Frank Miller" url=x')
    assert "jdoe" not in out
    assert "Frank" not in out
    assert 'user_name="user1"' in out


def test_cef_values_with_spaces_and_single_quotes() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text(
        "CEF:0|Vendor|Product|1|100|Login|5|suser=John Smith duser=Jane Doe "
        "filePath=C:\\Users\\jdoe\\Salary 2026.xlsx act=blocked"
    )
    for gone in ("Smith", "Jane", "Doe", "jdoe", "Salary"):
        assert gone not in out
    assert "act=blocked" in out
    out = anonymizer.text("user='Frank Miller' ok")
    assert "Miller" not in out


@pytest.mark.parametrize(
    "key",
    [
        "dntdom",
        "suid",
        "duid",
        "cs1",
        "fctuid",
        "sn",
        "agent",
        "vpntunnel",
        "xauthgroup",
        "remote_id",
        "peer_id",
        "calling_station_id",
        "dn",
        "cn",
        "ou",
        "memberOf",
        "issuer",
        "cert_issuer",
        "mobile_number",
        "hwid",
        "workstation",
    ],
)
def test_more_identifying_keys(key: str) -> None:
    assert is_sensitive_key(key)


@pytest.mark.parametrize("key", ["log_id", "devtype", "osname", "url_category", "filesize"])
def test_categories_stay(key: str) -> None:
    assert not is_sensitive_key(key)


def test_urls_domains_and_case_variants_in_free_text() -> None:
    anonymizer = Anonymizer()
    anonymizer.text(f'host="nas.{FAMILY}" user="JDoe"')
    out = anonymizer.scrub(
        anonymizer.text(
            f"tunnel to vpn.{FAMILY} up; see https://intranet.corp.example/wiki/Frank_Miller. "
            "JDOE and jdoe logged in"
        )
    )
    for gone in (FAMILY, "Frank_Miller", "JDOE", "jdoe"):
        assert gone not in out
    assert "logged in" in out


def test_numbers_are_not_scrubbed() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('sessionid="4711"')
    assert anonymizer.scrub("sentbyte=48213 rcvdbyte=4711") == "sentbyte=48213 rcvdbyte=4711"


def test_scrub_stays_fast_with_many_values() -> None:
    import time

    anonymizer = Anonymizer()
    for i in range(3000):
        anonymizer.text(f'user="person{i}"')
    started = time.perf_counter()
    for _ in range(200):
        anonymizer.scrub("person17 met person2999 and someone else " * 10)
    assert time.perf_counter() - started < 2.0


def test_rsyslog_forward_format_host_is_replaced() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text("<34>2026-12-10T10:00:06+01:00 jdoe-pi.home sshd[42]: Accepted")
    assert "jdoe-pi" not in out
    assert out.startswith("<34>2026-12-10T10:00:06+01:00 host1 sshd[42]:")


@pytest.mark.parametrize(
    "unit",
    ["a", "ab:", "1.", "a.", ":", 'a="', 'a="\\"', "\\", " ", "a@b.", "a=b ", "x://a."],
)
def test_a_whole_line_of_hostile_text_is_anonymised_quickly(unit: str) -> None:
    import time

    anonymizer = Anonymizer()
    anonymizer.text('user="someone" host="nas.home.example"')
    for line in (unit * (8192 // len(unit)), "CEF:0|a|b|1|2|n|5|" + unit * (8000 // len(unit))):
        started = time.perf_counter()
        anonymizer.scrub(anonymizer.text(line))
        assert time.perf_counter() - started < 0.5, (unit, line[:20])


# --- what a real SFOS capture showed (December 2026) -------------------------


def test_the_server_name_of_a_tls_connection_is_replaced() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text('log_component="SSL" sni="' + "shop" + ".example-store.de" + '"')
    assert "example-store" not in out
    assert 'sni="host1"' in out


def test_built_in_account_names_stay_and_so_do_the_words_around_them() -> None:
    anonymizer = Anonymizer()
    line = anonymizer.text(
        'log_subtype="Admin" user_name="admin" '
        "message=\"Administrator 'admin' logged in successfully to Web Admin Console.\""
    )
    assert anonymizer.scrub(line) == line
    assert 'user_name="admin"' in line


def test_short_numbers_and_percentages_under_a_user_key_stay() -> None:
    anonymizer = Anonymizer()
    line = 'log_component="CPU" system=5.30% user=12.68% idle=82.02%'
    assert anonymizer.text(line) == line
    assert anonymizer.text('log_component="Live User" users=3') == (
        'log_component="Live User" users=3'
    )
    # A long digit run under such a key can still name someone.
    assert "4915112345678" not in anonymizer.text("user_phone=" + "49151" + "12345678")


def test_scrub_leaves_category_fields_alone() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('domain="' + "api" + ".example-home.net" + '"')
    line = 'log_type="Event" log_component="API" message="API call from api"'
    scrubbed = anonymizer.scrub(line)
    assert 'log_component="API"' in scrubbed
    assert 'message="host1 call from host1"' in scrubbed


# --- review 3: secrets, positions, device numbers, host names --------------

# In pieces, as above: these look like real secrets to the private-data check.
STRIPE = "sk" + "_live_" + "abcdef123456"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "c2lnbmF0dXJl"


@pytest.mark.parametrize(
    "line",
    [
        "wpa_passphrase=Sm1thHome! ok",
        'psk="MyWifiPass" ok',
        f"api_key={STRIPE} ok",
        "password=4711 ok",
        "snmp_community=private ok",
        "pin=1234 ok",
        '{"token": "abcdefgh12345"} ok',
    ],
)
def test_secrets_become_one_stand_in_numbers_too(line: str) -> None:
    out = Anonymizer().text(line)
    assert "[secret]" in out
    for word in ("Sm1thHome", "MyWifiPass", STRIPE, "4711", "private", "1234", "abcdefgh12345"):
        assert word not in out
    assert out.endswith("ok")


def test_tokens_in_free_text_are_secrets() -> None:
    out = Anonymizer().text(f"Authorization: Bearer abcdefghijklmnop sent {JWT} and {STRIPE}")
    assert out == "Authorization: [secret] sent [secret] and [secret]"


def test_secret_keys() -> None:
    from aio_syslog_netflow_tools._anonymize import is_secret_key

    for key in ("password", "passwd", "user_pass", "PSK", "apiKey", "auth_token", "key"):
        assert is_secret_key(key), key
        assert is_sensitive_key(key), key
    for key in ("passed", "keys_total", "log_type", "monkey", "key_type", "key_param"):
        assert not is_secret_key(key), key


def test_positions_are_replaced_in_pairs_json_and_free_text() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text(
        "fix latitude=52.520008 longitude=13.404954 lat=-33.8 lon=151.2 "
        '{"lat": 52.52, "lng": 13.4, "count": 5} at 52.520008, 13.404954'
    )
    for number in ("52.52", "13.40", "33.8", "151.2", "13.4,"):
        assert number not in out
    assert '"count": 5' in out
    assert '"lat": "place' in out


def test_device_and_phone_numbers_are_replaced_even_when_short() -> None:
    out = Anonymizer().text(
        "iccid=8949022212345678901 msisdn=491701234567 serial=123456 phone=030123 "
        "IMEI 356938035643809 esn=12345"
    )
    for number in ("8949022212345678901", "491701234567", "123456", "030123", "35693803", "12345"):
        assert number not in out
    assert "IMEI device" in out


def test_host_names_in_free_text_are_replaced_but_not_files_or_categories() -> None:
    anonymizer = Anonymizer()
    out = anonymizer.text(
        "query[A] nas.smith-family.de from x reply api.smithcorp.com SAN=DNS:ha.smith.de "
        'config /etc/dnsmasq.conf sshd.service nf_conntrack.ko app_name="Microsoft.Teams" '
        "mail user1@example.com at www.example.org"
    )
    for name in ("smith-family", "smithcorp", "smith.de"):
        assert name not in out
    for kept in ("dnsmasq.conf", "sshd.service", "nf_conntrack.ko", "Microsoft.Teams"):
        assert kept in out
    assert "user1@example.com" in out
    assert out.endswith(" at www.example.org")
    # Learnt: the same name in a later line's free text is replaced the same way.
    assert anonymizer.scrub("nas again") != "nas again"


def test_a_bare_value_keeps_the_brackets_it_did_not_open() -> None:
    out = Anonymizer().text("session opened for user jdoe(uid=1000) by (uid=0) f(x)=a[1]")
    assert out.count("(") == out.count(")")
    assert out.count("[") == out.count("]")


@pytest.mark.parametrize(
    ("line", "gone"),
    [
        ('message="Gateway Vodafone_Mueller is Down"', ("Vodafone_Mueller",)),
        ('message="IPSec connection Mueller-Home-VPN established"', ("Mueller",)),
        ('message="Administrator "mmuster" logged in"', ("mmuster",)),
        ("message=\"User 'mmuster' logged out\"", ("mmuster",)),
        ('in_display_interface="Port2 - Wohnzimmer Mueller"', ("Mueller",)),
        ('ap="AP-Garten" clients=3', ("Garten",)),
        ('message="User Jane Doe failed to login to Client Authentication Agent"', ("Jane", "Doe")),
        ("message=\"SSL VPN User 'Jane Doe' connected\"", ("Jane", "Doe")),
        ('message="DHCP lease assigned to JANES-IPHONE (x)"', ("JANES",)),
        ('message="Client x station JanesLaptop joined SSID MuellerHome"', ("Janes", "Mueller")),
        ("message=\"joined SSID 'Mueller Family 5G' on AP Livingroom\"", ("Mueller", "Living")),
        ('message="User O\'Brien failed to login"', ("Brien",)),
        ('message="Admin Jane Doe changed rule x"', ("Jane", "Doe")),
        ('message="Login failed for user jdoe from x"', ("jdoe",)),
        ('message="DHCP server assigned 192.0.2.2 to Janes-iPhone (x)"', ("Janes",)),
        ('message="Client JANES-IPHONE associated to SSID x"', ("JANES",)),
        ("dst_ip=00" + HOME_TWO, ("00" + HOME_TWO,)),
    ],
)
def test_names_in_known_phrases_and_padded_octets_are_replaced(
    line: str, gone: tuple[str, ...]
) -> None:
    out = Anonymizer().text(line)
    assert not any(word in out for word in gone), out


def test_a_padded_octet_is_the_same_address() -> None:
    anonymizer = Anonymizer()
    padded = "00" + HOME_TWO
    assert anonymizer.text(f"a={padded}") == anonymizer.text(f"a={HOME_TWO}")


def test_generic_accounts_in_phrases_stay() -> None:
    line = "message=\"Administrator 'admin' logged in successfully to Web Admin Console\""
    assert Anonymizer().text(line) == line


def test_a_common_first_label_is_not_scrubbed_elsewhere() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('url="https://vpn.mueller.example.net/x" host="vpn.mueller.example.net"')
    assert anonymizer.scrub('log_component="SSL VPN" message="SSL VPN up"') == (
        'log_component="SSL VPN" message="SSL VPN up"'
    )


def test_the_parts_of_a_display_name_are_scrubbed_elsewhere() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('message="User Jane Doe failed to login"')
    out = anonymizer.scrub('message="Jane logged in, Doe too"')
    assert "Jane" not in out
    assert "Doe" not in out


def test_a_display_name_part_is_scrubbed_only_as_a_name() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('message="User Mark Allen logged in"')
    out = anonymizer.scrub('message="mark this; Mark was here"')
    assert out.startswith('message="mark this; ')
    assert "Mark" not in out


@pytest.mark.parametrize("display_first", [True, False])
def test_a_display_name_part_does_not_shadow_a_user_name(display_first: bool) -> None:
    anonymizer = Anonymizer()
    lines = ['user_name="Mark Smith" message="x"', 'user_name="mark" message="y"']
    for line in lines if display_first else reversed(lines):
        anonymizer.text(line)
    out = anonymizer.scrub('message="Session of mark closed"')
    assert "mark" not in out.lower()


def test_a_display_name_part_does_not_shadow_a_host_label() -> None:
    anonymizer = Anonymizer()
    anonymizer.text('user_name="Paul Webb"')
    anonymizer.text('message="ok" src_host="paul.corp.example.net"')
    out = anonymizer.scrub('message="backup from paul finished"')
    assert "paul" not in out
