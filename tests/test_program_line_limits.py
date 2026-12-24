"""How long each part may be in the lines of programs beyond the firewall's:
OpenVPN, strongSwan, sshd, the kernel, keepalived and those of pfSense and
OPNsense.

The bounds stand in patterns, which coverage does not look into
(docs/mutation-testing.md). Each part is tried at its shortest and its
longest, and one beyond, where the line is no longer read.
"""

from __future__ import annotations

from datetime import UTC
from typing import Final, NamedTuple

import pytest

from aio_syslog_netflow import _linux_kernel, _sshd, _vpn
from aio_syslog_netflow._linux.parser import parse_linux_firewall
from aio_syslog_netflow._pf.system import parse_pf_system
from aio_syslog_netflow.errors import ParseError

PARSERS: Final = {"pf": parse_pf_system, "linux": parse_linux_firewall}


class Part(NamedTuple):
    char: str
    shortest: int
    longest: int


class Line(NamedTuple):
    program: str
    text: str  # with {} for each part
    parts: tuple[Part, ...]
    field: str = "event"  # that shows the line was read as this one


def d(shortest: int, longest: int) -> Part:
    return Part("1", shortest, longest)


def a(shortest: int, longest: int) -> Part:
    return Part("a", shortest, longest)


def up(shortest: int, longest: int) -> Part:
    return Part("A", shortest, longest)


IP = Part("1", 2, 45)  # digits alone: only the length is bounded
CLIENT = "u/192.0.2.1:1"
IKE = "between 192.0.2.1[x]...192.0.2.2[y]"
LINES: Final = {
    "client": Line(
        "openvpn",
        "{}/{}:{} SIGTERM[soft,{}] received, client-instance exiting",
        (a(1, 256), Part("1", 2, 45), d(1, 5), a(0, 64)),
    ),
    "client over IPv6": Line(
        "openvpn",
        "u/[{}]:1 SIGTERM[soft,] received, client-instance exiting",
        (IP,),
    ),
    "tunnel address": Line(
        "openvpn", f"{CLIENT} MULTI: primary virtual IP for {CLIENT}: {{}}%{{}}", (IP, a(1, 15))
    ),
    "refused": Line(
        "openvpn",
        "192.0.2.1:1 SENT CONTROL [{}]: 'AUTH_FAILED{}' (status={})",
        (a(0, 256), a(0, 256), d(1, 5)),
    ),
    "certificate": Line(
        "openvpn",
        "192.0.2.1:1 VERIFY ERROR: depth={}, error={}: {}",
        (d(1, 3), a(1, 128), a(0, 1024)),
    ),
    "user": Line(
        "openvpn", "{} [{}] user '{}' could not authenticate.", (up(4, 9), a(1, 64), a(0, 500))
    ),
    "session": Line(
        "openvpn",
        "openvpn server '{}' user 'u' address '{}:{}' - connected",
        (a(1, 15), IP, d(1, 5)),
    ),
    "charon": Line(
        "charon",
        "{}[IKE] <{}|{}> giving up after {} retransmits",
        (d(2, 5), a(1, 128), d(1, 10), d(1, 5)),
    ),
    "client over IPv4": Line(
        "openvpn",
        "u/{}:1 SIGTERM[soft,] received, client-instance exiting",
        (Part(".", 7, 15),),
    ),
    "charon without a name": Line(
        "charon", f"IKE_SA {{}}[{{}}] established {IKE}", (a(1, 128), d(1, 10))
    ),
    "charon up": Line(
        "charon",
        "IKE_SA a[1] established between 192.0.2.1[{}]...{}[{}]",
        (a(0, 512), IP, a(0, 512)),
    ),
    "charon closed": Line(
        "charon",
        "deleting IKE_SA a[1] between {}[{}]...192.0.2.2[{}]",
        (IP, a(0, 512), a(0, 512)),
    ),
    "charon refused": Line(
        "charon",
        "generating IKE_AUTH response {} [ {} N(AUTH_FAILED) {} ]",
        (d(1, 10), a(1, 512), a(1, 512)),
    ),
    "charon refused EAP": Line(
        "charon", "EAP method {} failed for peer {}", (a(1, 128), a(1, 512))
    ),
    "charon refused XAuth": Line("charon", "XAuth authentication of '{}' failed", (a(1, 512),)),
    "sshd": Line(
        "sshd",
        "Accepted {}/{} for u from {}%{} port {} ssh2: {}",
        (a(1, 32), a(1, 64), IP, a(1, 15), d(1, 5), a(0, 1024)),
    ),
    "sshd key": Line(
        "sshd",
        "Failed publickey for invalid user u from 192.0.2.1 port 1 ssh2: {} {}:{}",
        (up(1, 32), up(1, 16), a(1, 128)),
        "key_fingerprint",
    ),
    "sshd certificate": Line(
        "sshd",
        "Failed publickey for invalid user u from 192.0.2.1 port 1 ssh2: {}",
        (a(0, 1024),),
    ),
    "sshd unknown user": Line("sshd", "Invalid user u from {}%{} port {}", (IP, a(1, 15), d(1, 5))),
    "sshd not allowed": Line("sshd", "User u from {} not allowed because {}", (IP, a(1, 256))),
    "sshd aborted": Line(
        "sshd",
        "Connection closed by invalid user u {}%{} port {}",
        (IP, a(1, 15), d(1, 5)),
    ),
    "link": Line(
        "kernel",
        "[{}{}.{}] {} {}b {} ({}): {}: {} NIC Link is Up {}",
        (
            Part(" ", 0, 12),
            d(1, 12),
            d(1, 9),
            a(1, 32),
            a(0, 63),
            a(1, 15),
            a(1, 32),
            a(1, 16),
            a(1, 15),
            a(0, 256),
        ),
    ),
    "link of e1000": Line("kernel", "e1000: {} NIC Link is Up{}", (a(1, 15), Part(" ", 0, 257))),
    "memory": Line(
        "kernel",
        "Out of memory{}: Killed process {} ({}), {}",
        (a(0, 64), d(1, 10), a(1, 15), a(0, 512)),
    ),
    # Those below are read with the program's name in front.
    "openvpn of OPNsense": Line(
        "pf", "openvpn_{}[{}]: user 'u' could not authenticate.", (a(1, 32), d(1, 10))
    ),
    "gateway of OPNsense": Line(
        "pf",
        "dpinger: ALERT: {} (Addr: {} Alarm: {} -> {} RTT: {} RTTd: {} Loss: {})",
        (a(1, 64), a(1, 64), a(1, 16), a(1, 16), d(1, 16), d(1, 16), d(1, 16)),
    ),
    "gateway of pfSense": Line(
        "pf",
        "dpinger: {} {}%{}: Alarm latency {}us stddev {}us loss {}%",
        (a(1, 64), IP, a(1, 15), d(1, 12), d(1, 12), d(1, 3)),
    ),
    "web login": Line(
        "pf",
        "php-fpm: /{}: Successful login for user 'u' from: 192.0.2.1[{}] ({})",
        (a(1, 256), a(0, 64), a(1, 128)),
    ),
    "web login refused": Line(
        "pf",
        "php-fpm: /x: webConfigurator authentication error for user 'u' from: 192.0.2.1[{}] - {}",
        (a(0, 64), a(1, 256)),
    ),
    "change on OPNsense": Line(
        "pf",
        "audit: user {} ({}) changed configuration to {} in {}",
        (a(1, 320), a(1, 255), a(1, 256), a(1, 1024)),
    ),
    "change on pfSense": Line(
        "pf", "php-fpm: Configuration Change: {} ({}): x", (a(1, 320), a(1, 128))
    ),
    "alert": Line(
        "pf",
        "suricata: [{}:{}:{}] {} [Priority: {}] {{{}}} {} -> {}",
        (
            d(1, 10),
            d(1, 10),
            d(1, 10),
            a(1, 1024),
            d(1, 3),
            a(1, 32),
            a(2, 64),
            a(2, 64),
        ),
        "priority",
    ),
    "alert's category": Line(
        "pf",
        "suricata: [1:2:3] x [Classification: {}] {{TCP}} 192.0.2.1:1 -> 192.0.2.2:2",
        (a(1, 256),),
        "category",
    ),
    "CARP": Line(
        "pf",
        "kernel: <{}>[{}{}] carp: {}@{}: INIT -> BACKUP ({})",
        (d(1, 3), Part(" ", 0, 10), d(1, 20), d(1, 3), a(1, 15), a(1, 128)),
    ),
    "link on FreeBSD": Line("pf", "kernel: a{}: link state changed to UP", (a(0, 14),)),
    "ppp": Line("pf", "ppp: [{}] IFACE: Down event", (a(1, 64),)),
    "shutdown": Line("pf", "shutdown: power-down by {}: x", (a(1, 64),)),
    "reboot": Line("pf", "reboot: rebooted by {}", (a(1, 64),)),
    "openvpn of VyOS": Line("linux", "openvpn-{}: user 'u' could not authenticate.", (a(1, 64),)),
    "keepalived": Line(
        "linux", "Keepalived_vrrp: ({}): entering FAULT state ({})", (a(1, 128), a(1, 64))
    ),
    "commit": Line(
        "linux",
        "commit: Successful change to active configuration by user {} on {}",
        (a(1, 256), a(1, 64)),
    ),
    "policy route": Line(
        "linux",
        "kernel: [ipv4-{}-default]IN=a OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=2",
        (a(1, 64),),
        "chain",
    ),
}
READERS: Final = {
    "openvpn": _vpn.read_openvpn,
    "charon": _vpn.read_ipsec,
    "sshd": _sshd.read_login,
}


def read(line: Line, *lengths: int) -> bool:
    values = [part.char * length for part, length in zip(line.parts, lengths, strict=True)]
    text = line.text.format(*values)
    if line.program in PARSERS:
        try:
            return line.field in PARSERS[line.program](text, UTC).fields
        except ParseError:
            return False
    if line.program == "kernel":
        found = _linux_kernel.read_link(text) or _linux_kernel.read_memory(text)
    else:
        found = READERS[line.program](text)
    return found is not None and line.field in found.fields


#: An OpenVPN user's name has no bound of its own, and an alert without a text
#: has the next part for one.
UNBOUNDED: Final = {("user", 2, 501), ("alert", 3, 0)}


@pytest.mark.parametrize("name", LINES)
def test_each_part_at_its_bounds(name: str) -> None:
    line = LINES[name]
    usual = [max(part.shortest, min(part.longest, 2)) for part in line.parts]
    assert read(line, *(part.shortest for part in line.parts))
    assert read(line, *(part.longest for part in line.parts))
    for place, part in enumerate(line.parts):
        for length in (part.shortest, part.longest):
            assert read(line, *usual[:place], length, *usual[place + 1 :]), part
        for length in (part.shortest - 1, part.longest + 1):
            if length >= 0 and (name, place, length) not in UNBOUNDED:
                assert not read(line, *usual[:place], length, *usual[place + 1 :]), part


LOGIN = (
    "Failed publickey for invalid user u from 192.0.2.1 port 1 ssh2: x ID a from {} port 1 ssh2 y"
)


@pytest.mark.parametrize("address", ["1" * 2, "1" * 45, "::1%a", f"::1%{'a' * 15}"])
def test_any_second_address_makes_an_ssh_login_unsure(address: str) -> None:
    line = _sshd.read_login(LOGIN.format(address))
    assert line is not None
    assert line.fields == {"event": "login_failed", "method": "publickey"}


@pytest.mark.parametrize(
    "text",
    [
        "error: maximum authentication attempts exceeded for u {}",
        "maximum authentication attempts exceeded for invalid user u {}",
        "maximum authentication attempts exceeded for invalid user u {} [preauth]",
    ],
)
def test_too_many_attempts_in_each_form(text: str) -> None:
    line = _sshd.read_login(text.format("from 192.0.2.1 port 1 ssh2"))
    assert line is not None
    assert (line.fields["user"], line.fields["src_ip"]) == ("u", "192.0.2.1")


@pytest.mark.parametrize("deleting", ["", "deleting "])
def test_the_other_sides_name_does_not_move_its_address(deleting: str) -> None:
    after = "" if deleting else " established"
    text = f"{deleting}IKE_SA a[1]{after} between 192.0.2.1[x]...192.0.2.2[y]...192.0.2.99[z]"
    line = _vpn.read_ipsec(text)
    assert line is not None
    assert (line.fields["src_ip"], line.fields["remote_id"]) == (
        "192.0.2.2",
        "y]...192.0.2.99[z",
    )


def test_a_name_that_repeats_the_programs_words_is_kept_whole() -> None:
    line = _vpn.read_ipsec("EAP method X failed for peer a failed for peer b")
    assert line is not None
    assert line.fields["remote_id"] == "a failed for peer b"


def test_these_lines_are_whole_however_they_end() -> None:
    for text in (
        "commit: Successful change to active configuration by user u on x",
        "kernel: eth0: Link is Down",
        "Keepalived_vrrp: (a) Entering MASTER STATE",
    ):
        line = parse_linux_firewall(text, UTC)
        assert not line.partial
        assert parse_linux_firewall(f"{text} \t\r\n\0 \0", UTC) == line
    text = "reboot: rebooted by X"
    assert parse_pf_system(f"{text} \t\r\n\0 \0", UTC) == parse_pf_system(text, UTC)


@pytest.mark.parametrize(
    ("who", "user", "address"),
    [
        ("u@192.0.2.1", "u", "192.0.2.1"),
        ("u@example.com@192.0.2.1", "u@example.com", "192.0.2.1"),
        ("u@192.0.2.1[198.51.100.7]", "u", "192.0.2.1"),
        ("u@example.com", "u@example.com", None),
    ],
)
def test_who_changed_a_setting(who: str, user: str, address: str | None) -> None:
    fields = parse_pf_system(f"audit: user {who} changed configuration to x in y", UTC).fields
    assert (fields["user"], fields.get("src_ip")) == (user, address)


def test_a_number_behind_an_address_of_an_alert() -> None:
    # Suricata puts one behind every address, Snort only for TCP and UDP.
    text = "[1:2:3] x {SCTP} 192.0.2.1:5 -> 192.0.2.2:6"
    fields = parse_pf_system(f"suricata: {text}", UTC).fields
    assert (fields["src_ip"], fields["src_port"]) == ("192.0.2.1", "5")
    fields = parse_pf_system("snort: [1:2:3] x {UDP} 192.0.2.1 -> 192.0.2.2", UTC).fields
    assert (fields["src_ip"], "src_port" in fields) == ("192.0.2.1", False)


def test_an_alert_of_eve_with_an_action_of_its_own() -> None:
    text = '{"event_type": "alert", "alert": {"action": "x", "gid": 1}}'
    assert parse_pf_system(f"suricata: {text}", UTC).fields == {"event": "ips_alert", "gid": "1"}


def test_a_line_without_a_text_says_nothing() -> None:
    for text in ("", "09[IKE] <a|1> "):
        assert _vpn.read_ipsec(text) is None


def test_what_may_be_missing() -> None:
    line = _vpn.read_openvpn("WARNING user 'u' could not authenticate.")
    assert line is not None
    assert line.fields["user"] == "u"
    memory = _linux_kernel.read_memory("[1.1]Out of memory: Killed process 1 (a)")
    assert memory is not None
    assert memory.fields["process"] == "a"
    link = _linux_kernel.read_link("eth0: igb: Link is Down")
    assert link is not None
    assert link.fields == {"event": "link_down", "interface": "eth0"}


@pytest.mark.parametrize(
    ("text", "action"),
    [
        ("shutdown: halt by u: ", "halt"),
        ("shutdown: power-cycle by u: ", "power-cycle"),
        ("shutdown: shutdown by u: ", "shutdown"),
        ("halt: halted by u", "halt"),
        ("reboot: power cycled by u", "power-cycle"),
    ],
)
def test_every_way_to_stop_a_firewall(text: str, action: str) -> None:
    fields = parse_pf_system(text, UTC).fields
    assert fields == {"event": "shutdown", "action": action, "user": "u"}


@pytest.mark.parametrize(
    ("status", "state"),
    [
        ("none", "up"),
        ("delay", "degraded"),
        ("loss", "degraded"),
        ("delay+loss", "degraded"),
        ("down", "down"),
        ("force_down", "down"),
    ],
)
def test_every_status_of_a_gateway(status: str, state: str) -> None:
    text = f"dpinger: ALERT: G (Addr: x Alarm: none -> {status} RTT: ~ RTTd: ~ Loss: ~)"
    assert parse_pf_system(text, UTC).fields["gateway_state"] == state


def test_every_state_of_carp() -> None:
    states = ("INIT", "BACKUP", "MASTER")
    for before in states:
        for now in states:
            fields = parse_pf_system(f"kernel: carp: 1@a: {before} -> {now}", UTC).fields
            assert (fields["previous_state"], fields["ha_state"]) == (before, now)


@pytest.mark.parametrize("protocol", ["TCP", "UDP"])
def test_snort_writes_a_port_for_these(protocol: str) -> None:
    text = f"snort: [1:2:3] x {{{protocol}}} 192.0.2.1:5 -> 192.0.2.2:6"
    fields = parse_pf_system(text, UTC).fields
    assert (fields["src_ip"], fields["src_port"]) == ("192.0.2.1", "5")
    assert (fields["dst_ip"], fields["dst_port"]) == ("192.0.2.2", "6")
    assert "priority" not in fields
    assert "category" not in fields


def test_an_alert_with_an_empty_category() -> None:
    text = "suricata: [1:2:3] x [Classification: ] {TCP} 192.0.2.1:5 -> 192.0.2.2:6"
    assert parse_pf_system(text, UTC).fields["signature"] == "x"


def test_an_allowed_alert_of_eve() -> None:
    text = '{"event_type": "alert", "app_proto": "tls", "alert": {"action": "allowed"}}'
    fields = parse_pf_system(f"suricata: {text}", UTC).fields
    assert (fields["action"], fields["application"]) == ("allow", "tls")


@pytest.mark.parametrize(
    ("word", "action"),
    [
        *((word, "allow") for word in ("ACCEPT", "ACCEPTED", "ALLOW", "ALLOWED", "PASS", "PASSED")),
        *((word, "block") for word in ("BLOCK", "BLOCKED", "DENY", "DENIED", "DROP", "DROPPED")),
        *((word, "reject") for word in ("REJECT", "REJECTED")),
    ],
)
def test_every_word_of_a_verdict(word: str, action: str) -> None:
    text = f"kernel: {word}: IN=a OUT= SRC=192.0.2.1 DST=192.0.2.2 PROTO=2"
    assert parse_linux_firewall(text, UTC).fields["action"] == action


def test_strongswan_under_each_of_its_names() -> None:
    text = f"IKE_SA a[1] established {IKE}"
    for program in ("charon", "charon-systemd", "ipsec"):
        fields = parse_linux_firewall(f"{program}: {text}", UTC).fields
        assert fields["event"] == "vpn_connected"
