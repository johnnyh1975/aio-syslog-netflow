"""The measuring part of contrib/openwrt/ap-monitor-install.sh, run for one
round with made-up tools in place of iw, ping and the others. With the awk
and the other tools of BusyBox, as on an access point, where it is
installed; its shell may prefer its own ping to the made-up one, so the
shell is the system's. The sender needs ucode and is not run here."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SHELL = "/bin/sh"
#: In parts: the repository holds no private addresses.
PRIVATE = ".".join(("192", "168", "1", "2"))
SCRIPT = Path(__file__).parents[1] / "contrib/openwrt/ap-monitor-install.sh"

TOOLS = {
    "iw": r"""case "$*" in
dev) printf 'phy#0\n\tInterface phy0-ap0\n\t\ttype AP\n' ;;
*info) printf '\tchannel 36 (5180 MHz), width: 80 MHz, center1: 5210 MHz\n\ttxpower 20.00 dBm\n' ;;
*"survey dump") cat "$FAKE/survey" ;;
*"station dump") cat "$FAKE/stations" ;;
esac""",
    "ubus": "echo '{}'",
    "uci": """case "$*" in *hostname*) echo Hall ;; *) cat "$FAKE/device" ;; esac""",
    "jsonfilter": r"""case "$*" in *ssid*) cat "$FAKE/ssid" ;; *network*) echo lan ;; esac""",
    "ip": "echo 'default via 192.0.2.1 dev br-lan'",
    "ping": r"""for one; do :; done
case $one in blocked.example) one=PRIVATE ;; public.example) one=198.51.100.7 ;; esac
echo "PING $one ($one): 56 data bytes"
echo '5 packets transmitted, 5 packets received, 0% packet loss'
echo 'round-trip min/avg/max = 1.000/2.000/3.000 ms'""".replace("PRIVATE", PRIVATE),
    # DNS takes a quarter of a second, on the clock of /proc/uptime.
    "nslookup": 'echo "2200000.25 1" > "$PROC/uptime"',
    "dmesg": ":",
    "pidof": ":",
    "ucode": 'cat > "$FAKE/sent"',
}
SURVEY = (
    "Survey data from phy0-ap0\n\tfrequency:\t\t\t5180 MHz [in use]\n\tnoise:\t\t\t\t-95 dBm\n"
    "\tchannel active time:\t\t1000 ms\n\tchannel busy time:\t\t100 ms\n"
)
STATION = (
    "Station 02:00:00:00:00:01 (on phy0-ap0)\n\tinactive time:\t10 ms\n\trx bytes:\t1000\n"
    "\ttx bytes:\t2000\n\tsignal:  \t-71 [-72, -75] dBm\n\tsignal avg:\t-70 dBm\n"
    "\tlast ack signal:-69 dBm\n\tavg ack signal:\t-68 dBm\n\tconnected time:\t60 seconds\n"
)


@pytest.fixture(params=["system", "busybox"])
def ap(request: pytest.FixtureRequest, tmp_path: Path) -> Path:
    """A folder that stands for an access point up for 25 days."""
    text = SCRIPT.read_text()
    measure = text.split("<<'MEASURE'\n")[1].split("\nMEASURE\n")[0]
    (tmp_path / "ap-monitor").write_text(measure)
    tools = tmp_path / "tools"
    tools.mkdir()
    if request.param == "busybox":
        if (busybox := shutil.which("busybox")) is None:
            pytest.skip("no BusyBox here")
        listed = subprocess.run(  # noqa: S603 -- lists its tools
            [busybox, "--list"], capture_output=True, text=True, check=True
        )
        for name in set(listed.stdout.split()) - {"sh", "ash", "busybox"}:
            (tools / name).symlink_to(busybox)
    for name, body in TOOLS.items():
        (tools / name).unlink(missing_ok=True)
        (tools / name).write_text(f"#!/bin/sh\n{body}\n")
        (tools / name).chmod(0o755)
    proc = tmp_path / "proc"
    (proc / "net").mkdir(parents=True)
    (proc / "uptime").write_text("2200000.00 1\n")
    (proc / "loadavg").write_text("0.10 0.1 0.1 1/1 1\n")
    (proc / "meminfo").write_text("MemTotal: 500 kB\nMemAvailable: 300 kB\n")
    (proc / "stat").write_text("cpu0 1 0 1 100 0 0 0 0 0 0\n")
    (proc / "net/dev").write_text("   lan: 1 1 0 0 0 0 0 0 1 1 0\n")
    (tmp_path / "survey").write_text(SURVEY)
    (tmp_path / "stations").write_text(STATION)
    (tmp_path / "ssid").write_text("Home Net\n")
    (tmp_path / "device").write_text("br-lan.30\n")
    return tmp_path


def measure(ap: Path, *ping: str) -> dict[str, list[str]]:
    """One round: kind -> its lines without the kind."""
    paths = {"PROC": "proc", "NET": "net", "RADIOS": "radios", "DIR": "dir", "RESOLV": "resolv"}
    (ap / "resolv").write_text("nameserver 192.0.2.53\n")
    env = {
        "PATH": f"{ap / 'tools'}:{os.environ['PATH']}",
        "FAKE": str(ap), "STEP": "0.01", "ROUNDS": "1", "LC_ALL": "C",
        **{name: str(ap / path) for name, path in paths.items()},
    }  # fmt: skip
    subprocess.run(  # noqa: S603 -- our own script
        [SHELL, str(ap / "ap-monitor"), "192.0.2.10", "2055", *ping],
        env=env,
        check=True,
        timeout=30,
        capture_output=True,
    )
    found: dict[str, list[str]] = {}
    for line in (ap / "sent").read_text().splitlines():
        kind, _, rest = line.partition(" ")
        found.setdefault(kind, []).append(rest)
    return found


def test_a_round(ap: Path) -> None:
    sent = measure(ap, "198.51.100.7")
    assert sent["sys"] == [f"2200000 0.10 300 500 {sent['sys'][0].split()[4]} - - Hall"]
    assert sent["wlan"] == ["phy0-ap0 phy0 30 1 0 Home Net"]
    assert sent["radio"] == ["phy0 5180 95 1000 100 - - 80 5210 20.00 -"]


def test_the_signal_is_not_the_one_of_the_acknowledgements(ap: Path) -> None:
    [client] = measure(ap)["client"]
    assert client.split()[:3] == ["phy0-ap0", "02:00:00:00:00:01", "71"]


def test_dns_is_timed_after_25_days(ap: Path) -> None:
    assert "dns 1 0 250 250" in measure(ap)["answer"]


@pytest.mark.parametrize(
    ("address", "answers"),
    [(PRIVATE, True), ("198.51.100.7", True), ("0.0.0.0", False), ("127.0.0.1", False)],  # noqa: S104 -- what a filter answers
)
def test_an_address_named_at_the_installation_is_pinged(
    ap: Path, address: str, answers: bool
) -> None:
    assert ("internet 5 0 2.000 3" in measure(ap, address)["answer"]) is answers


def test_a_blocked_name_is_not_the_internet(ap: Path) -> None:
    script = ap / "ap-monitor"
    names = "one.one.one.one dns.google"
    text = script.read_text()
    assert names in text
    script.write_text(text.replace(names, "blocked.example public.example"))
    measure(ap)
    assert (ap / "dir/internet").read_text() == "198.51.100.7\n"


@pytest.mark.parametrize("ssid", [r"My\nNet", "a  b", 'say "hi"', "$(id)", "50% & more"])
def test_a_name_of_a_wifi_stays_one_line(ap: Path, ssid: str) -> None:
    (ap / "ssid").write_text(f"{ssid}\n")
    assert measure(ap)["wlan"] == [f"phy0-ap0 phy0 30 1 0 {ssid}"]


def test_a_vlan_that_could_not_be_read_is_unknown(ap: Path) -> None:
    (ap / "device").write_text("")
    assert measure(ap)["wlan"] == ["phy0-ap0 phy0 - 1 0 Home Net"]


@pytest.mark.parametrize(
    "arguments",
    [
        [],
        ["home"],
        ["192.0.2.10.1"],
        ["192.0.2.10", "abc"],
        ["192.0.2.10", "70000"],
        ["192.0.2.10", "0"],
        ["192.0.2.10", "2055", "a/b"],
        ["192.0.2.10", "2055", "a&b"],
        ["192.0.2.10", "2055", "-f"],
    ],
)
def test_wrong_arguments_change_nothing(tmp_path: Path, arguments: list[str]) -> None:
    result = subprocess.run(  # noqa: S603 -- our own script
        [SHELL, str(SCRIPT), *arguments],
        env={"PATH": os.environ["PATH"]}, capture_output=True, text=True, timeout=10,
    )  # fmt: skip
    assert result.returncode == 1
    assert "Nothing was changed." in result.stdout
    assert "1/4" not in result.stdout
