"""The access point measurements: the records ap-monitor-send writes, what
is derived from a day of them, the repair issues, the page in the options,
and the store that survives a restart."""

from __future__ import annotations

import json
import re
import socket
import struct
import threading
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from string import Formatter
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed
from test_listener import add_entry, until

import aio_syslog_netflow as asnf
from custom_components.asnf_diagnose import access_points, diagnostics, monitoring
from custom_components.asnf_diagnose.access_points import (
    DOMAIN_ID,
    ENTERPRISE,
    FIELDS,
    KEEP_HOURS,
    KEEP_USERS,
    MANY_HOPS,
    MAX_ACCESS_POINTS,
    SCAN_DOMAIN_ID,
    Finding,
    Monitor,
    acute,
    band,
    changes,
    channel,
    decode,
    recommendations,
)
from custom_components.asnf_diagnose.texts import TEXTS

ROOT = Path(__file__).resolve().parents[1]
INSTALL = ROOT / "contrib/openwrt/ap-monitor-install.sh"
NOW = 1_800_000_000.0
ONE, TWO = "192.0.2.4", "192.0.2.5"
MAC = "02:00:00:00:00:0"


def record(kind: str, exporter: str, at: float, **values: Any) -> asnf.FlowRecord:
    """A record as the library decodes it from ap-monitor-send."""
    extra: dict[str, int | float | str] = {}
    for element, name, how in FIELDS[kind]:
        value = values.get(name)
        if how == "text":
            size = 32 if name == "ssid" else 24 if name == "name" else 16
            extra[f"e{ENTERPRISE}.{element}"] = str(value or "").encode().ljust(size, b"\0").hex()
        elif how == "mac":
            extra[f"e{ENTERPRISE}.{element}"] = int(str(value).replace(":", ""), 16)
        else:
            size = 4 if isinstance(how, float) else int(how)
            factor = how if isinstance(how, float) else 1
            extra[f"e{ENTERPRISE}.{element}"] = (
                (1 << (8 * size)) - 1 if value is None else round(value * factor)
            )
    absent: dict[str, Any] = dict.fromkeys(
        ("src", "dst", "src_port", "dst_port", "protocol", "packets", "bytes", "start", "end")
        + ("input_if", "output_if", "tcp_flags", "tos", "sampling_rate")
    )
    return asnf.FlowRecord(at, exporter, DOMAIN_ID, 10, extra=extra, **absent)


class Ap:
    """An access point that sends one minute after the other."""

    def __init__(self, monitor: Monitor, address: str, name: str, mhz: int = 2437) -> None:
        self.power, self.rx = 20, 0
        self.monitor, self.address, self.name, self.mhz = monitor, address, name, mhz
        self.up, self.active, self.busy, self.tx = 1000, 0, 0, 0
        self.air: dict[str, int] = {}

    def minute(
        self,
        at: float,
        *,
        busy: float = 5,
        tx: float = 2,
        rx: float = 0,
        memory: int = 30,
        cores: tuple[int, ...] = (5, 5, 5, 5),
        flowd: int = 1,
        clients: dict[str, int] | None = None,
        answers: dict[str, tuple[int, float | None]] | None = None,
        link: tuple[int, int, int] = (1000, 5, 0),
        faults: tuple[int, int] = (0, 0),
    ) -> None:
        def send(kind: str, **values: Any) -> None:
            self.monitor.feed(record(kind, self.address, at, **values))

        self.up += 60
        self.active += 60_000
        self.busy += int(600 * busy)
        self.tx += int(600 * tx)
        self.rx += int(600 * rx)
        send(
            "sys", uptime=self.up, load=0.1, available=1000 - 10 * memory, total=1000,
            tmp_free=9, flowd=flowd, flowd_peak=flowd, name=self.name,
        )  # fmt: skip
        for core, value in enumerate(cores):
            send("cpu", core=core, busy=value, peak=value, network=0)
        send("port", port="lan", rx=1000, rx_peak=80_000, tx=1000, tx_peak=2000)
        send(
            "radio", phy="phy1", mhz=self.mhz, noise=95, active=self.active, busy=self.busy,
            rx=self.rx, tx=self.tx, width=20 if self.mhz < 3000 else 80, center=self.mhz,
            power=self.power, temperature=57,
        )  # fmt: skip
        speed, ups_and_downs, errors = link
        send(
            "link", port="lan", speed=speed, up=1, changes=ups_and_downs, rx_errors=errors,
            tx_errors=0, rx_dropped=1, tx_dropped=3,
        )  # fmt: skip
        send("faults", crashes=faults[0], timeouts=faults[1], warnings=1, radar=0, memory=0)
        send(
            "top", version=2, busy=20, busiest="softflowd", megabytes=10, largest="rpcd",
            firmware="25.12.7",
        )  # fmt: skip
        quick: dict[str, tuple[int, float | None]] = {"gateway": (0, 0.6), "internet": (0, 10)}
        for target, (lost, mean) in (quick | (answers or {})).items():
            send("answer", target=target, sent=5, lost=lost, mean=mean, worst=mean)
        clients = clients or {}
        send("wlan", wlan="phy1-ap0", phy="phy1", vlan=30, clients=len(clients), ssid="Home Net")
        for mac, signal in clients.items():
            self.air[mac] = self.air.get(mac, 0) + 1_000_000
            send(
                "client", wlan="phy1-ap0", mac=mac, signal=-signal, rx=self.air[mac],
                tx=self.air[mac], packets=1, retries=0, failed=0, airtime=self.air[mac],
                tx_rate=72.2, rx_rate=26, connected=self.up,
            )  # fmt: skip


def keys(findings: list[Finding]) -> list[str]:
    return [finding.key for finding in findings]


@pytest.fixture
def monitor() -> Monitor:
    return Monitor()


def day(minutes: int = 400) -> Iterator[tuple[int, float]]:
    """Minutes that end at NOW, numbered from the end."""
    for left in range(minutes, 0, -1):
        yield left, NOW - left * 60


def test_the_table_is_the_one_of_the_sender() -> None:
    """KINDS in ap-monitor-send and FIELDS name the same elements, in the
    order of the lines ap-monitor writes, with sizes that match."""
    text = INSTALL.read_text()
    assert f"const DOMAIN = {DOMAIN_ID} + int(ARGV[3] || 0);" in text
    assert SCAN_DOMAIN_ID == DOMAIN_ID + 1  # it is called with a 1 for a scan
    assert f"const ENTERPRISE = {ENTERPRISE};" in text
    rows = re.findall(r"^\t(\w+): \[ \d+, \[ (.*) \] \],$", text, re.M)
    sent = {
        kind: [(int(e), t.strip("'")) for e, t in re.findall(r"\[ (\d+), ('?\w+'?) \]", fields)]
        for kind, fields in rows
    }
    assert sent.keys() == FIELDS.keys()
    for kind, fields in FIELDS.items():
        expected = []
        for element, _, how in fields:
            if isinstance(how, float):
                expected.append((element, f"x{how:.0f}"))
            else:
                expected.append((element, str(how)))
        found = [(e, "text" if re.fullmatch(r"s\d+", t) else t) for e, t in sent[kind]]
        assert found == expected
        for _, t in sent[kind]:  # shorter texts would arrive as numbers
            assert not re.fullmatch(r"s[1-8]", t)


def test_values_are_read_and_unknown_ones_are_none() -> None:
    found = decode(
        record("client", ONE, NOW, wlan="phy1-ap0", mac=f"{MAC}1", signal=66, tx_rate=72.2)
    )
    assert found is not None
    kind, values = found
    assert kind == "client"
    assert (values["wlan"], values["mac"], values["signal"]) == ("phy1-ap0", f"{MAC}1", 66)
    assert values["tx_rate"] == 72.2
    assert values["airtime"] is None


def test_names_from_the_network_are_cleaned() -> None:
    found = decode(record("wlan", ONE, NOW, wlan="a", phy="b", ssid="x](http://e)`*|"))
    assert found is not None
    assert found[1]["ssid"] == "x??http:??e????"


def test_channels() -> None:
    assert [channel(f) for f in (2412, 2437, 2462, 2484, 5260, 5500)] == [1, 6, 11, 14, 52, 100]
    assert [band(f) for f in (2412, 5500, 5975)] == ["2.4 GHz", "5 GHz", "6 GHz"]


def test_a_quiet_day_suggests_nothing(monitor: Monitor) -> None:
    points = [Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 2462)]
    for _, at in day():
        for point in points:
            point.minute(at, clients={f"{MAC}{point.address[-1]}": -55})
    assert recommendations(monitor, NOW) == []
    assert acute(monitor, NOW) == []
    minute = monitor.access_points[ONE].minutes[-1]
    assert minute["radio"]["phy1"]["busy"] == 5
    assert minute["memory"] == 30


@pytest.mark.parametrize(
    ("cores", "flowd", "key"),
    [
        ((95, 10, 10, 10), 2, "core_one"),
        ((95, 10, 10, 10), 45, "core_flowd"),
        ((95, 90, 85, 85), 2, "core_all"),
    ],
)
def test_a_full_core_and_what_filled_it(
    monitor: Monitor, cores: tuple[int, ...], flowd: int, key: str
) -> None:
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(60):
        point.minute(at, cores=cores if left > 54 else (5, 5, 5, 5), flowd=flowd)
    [found] = recommendations(monitor, NOW)
    assert (found.key, found.values["core"], found.values["minutes"]) == (key, "0", 6)


def test_a_channel_filled_by_others_or_by_itself(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 2462)
    for left, at in day():
        full = left <= 20
        one.minute(at, busy=80 if full else 5, tx=10 if full else 2)
        two.minute(at, busy=3, tx=1)
    [found] = recommendations(monitor, NOW)
    assert found.key == "air_others"
    values = found.values
    assert (values["busy"], values["own"], values["other"], values["minutes"]) == (80, 10, 70, 20)

    other = Monitor()
    one, two = Ap(other, ONE, "Hall"), Ap(other, TWO, "Attic", 2462)
    for left, at in day():
        one.minute(at, busy=80 if left <= 20 else 5, tx=70 if left <= 20 else 2)
        two.minute(at + 20, busy=3, tx=1)  # not measured in step
    [found] = recommendations(other, NOW)
    assert (found.key, found.values["quiet"], found.values["quiet_busy"]) == (
        "air_own_move", "Attic", 3,
    )  # fmt: skip


def test_no_word_on_channels_before_six_hours(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(100):
        point.minute(at, busy=90, tx=5)
    assert recommendations(monitor, NOW) == []


@pytest.mark.parametrize(
    ("mhz", "other", "expected"),
    [(2437, 2437, ["same_channel_24"]), (2437, 2462, []), (5210, 5250, ["same_channel"])],
)
def test_two_access_points_that_hear_each_other(
    monitor: Monitor, mhz: int, other: int, expected: list[str]
) -> None:
    one, two = Ap(monitor, ONE, "Hall", mhz), Ap(monitor, TWO, "Attic", other)
    for left, at in day():
        full = left <= 30
        # Two sends a third of the time, One hears it.
        one.minute(at, busy=45 if full else 4, tx=5 if full else 1)
        two.minute(at + 15, busy=45 if full else 4, tx=35 if full else 1)
    assert keys(recommendations(monitor, NOW)) == expected


def test_devices_in_the_wrong_place(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 5260)
    still = {f"{MAC}{n}": -76 for n in range(1, 4)}
    for left, at in day(200):
        moving = -50 if left % 2 else -80
        one.minute(at, clients=still | {f"{MAC}8": moving, f"{MAC}9": -78, f"{MAC}7": -58})
        # Seen there for a few minutes: 1 to 3 and the one that moves
        # stronger, 7 well on 5 GHz.
        there = dict.fromkeys((*still, f"{MAC}8", f"{MAC}7"), -55)
        two.minute(at, clients=there if left <= 10 else None)
    found = recommendations(monitor, NOW)
    assert keys(found) == ["client_place"] * 3 + ["client_band", "client_weak", "power"]
    assert found[0].values["better"] == "Attic"
    assert (found[0].values["signal"], found[0].values["better_signal"]) == (-76, -55)
    assert found[3].values["client"] == f"{MAC}7"
    assert found[4].values["client"] == f"{MAC}9"
    # 199 steps of 1 s of airtime, and of 1 MB each way.
    assert (found[4].values["airtime"], found[4].values["megabytes"]) == (3.3, 398)


@pytest.mark.parametrize(
    ("slow", "expected"),
    [
        ({"gateway": (3, 50.0), "internet": (3, 90.0)}, "gateway_slow"),
        ({"internet": (5, None)}, "internet_slow"),
        ({"dns": (0, 900.0)}, "dns_slow"),
    ],
)
def test_slow_answers_that_no_wifi_setting_changes(
    monitor: Monitor, slow: dict[str, tuple[int, float | None]], expected: str
) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 2462)
    for left, at in day(60):
        one.minute(at, answers=slow if left <= 12 else None)
        two.minute(at, answers=slow if left <= 20 else None)
    [found] = recommendations(monitor, NOW)
    assert (found.key, found.values["names"]) == (expected, "Attic, Hall")
    assert (found.values["name"], found.values["minutes"]) == ("Attic", 20)


def test_a_bad_cable_and_faults_of_the_driver(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(60):
        later = left <= 20
        point.minute(at, link=(100, 9, 500) if later else (1000, 5, 0), faults=(2, 1))
    found = {f.key: f.values for f in recommendations(monitor, NOW)}
    assert found.keys() == {"link_slow", "link_errors"}
    assert found["link_slow"]["speed"] == 100
    assert (found["link_errors"]["errors"], found["link_errors"]["changes"]) == (500, 4)
    # What the log held at the first look, or lost since, is not new.
    point.minute(NOW, faults=(1, 1))
    assert acute(monitor, NOW) == []
    point.minute(NOW + 60, faults=(3, 1))
    point.up = 0
    point.minute(NOW + 300, faults=(1, 0))
    [driver, restart] = sorted(acute(monitor, NOW + 300), key=lambda f: f.key)
    assert (driver.key, restart.key) == ("driver", "restart")
    assert (driver.values["crashes"], driver.values["timeouts"]) == (3, 0)


def test_a_device_that_hops(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 5260)
    for left, at in day(200):
        here, there = (one, two) if left // 4 % 2 else (two, one)
        here.minute(
            at, clients={f"{MAC}1": -55, f"{MAC}2": -55} if here is one else {f"{MAC}1": -55}
        )
        there.minute(at)
    [found] = recommendations(monitor, NOW)
    assert (found.key, found.values["client"]) == ("client_hops", f"{MAC}1")
    assert (found.values["count"], found.values["hours"]) == (50, 3)
    assert found.values["names"] == (
        "Attic 5 GHz (100 min, -55 dBm), Hall 2.4 GHz (100 min, -55 dBm)"
    )
    # A phone that sleeps hops as well, and nobody notices.
    for uses in monitor.hours.values():
        for use in uses.values():
            use.airtime = 0
    assert recommendations(monitor, NOW) == []


def test_a_phone_carried_through_the_house_does_not_hop(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 5260)
    for left, at in day(1440):
        here, there = (one, two) if left // 20 % 2 else (two, one)
        here.minute(at, clients={f"{MAC}1": -55})
        there.minute(at)
    assert sum(use.hops for uses in monitor.hours.values() for use in uses.values()) > MANY_HOPS
    assert recommendations(monitor, NOW) == []


def test_airtime_ends_where_the_radio_does_and_quiet_devices_are_left_out(
    monitor: Monitor,
) -> None:
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(100):
        point.minute(at, tx=0.5, clients={f"{MAC}1": -80})  # 0.3 s sent, 1 s claimed
    minute = monitor.access_points[ONE].minutes[-1]
    assert minute["use"] == [[f"{MAC}1", "phy1-ap0", 2000, 300]]
    assert recommendations(monitor, NOW) == []


def test_what_a_device_sends_takes_airtime_too(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(3):
        point.minute(at, busy=20, tx=2, rx=10, clients={f"{MAC}1": -50})
    # 1 s sent to it, and 1 MB from it at 26 Mbit/s.
    assert monitor.access_points[ONE].minutes[-1]["use"][0][3] == 1308


def test_the_first_minute_after_connecting_counts(monitor: Monitor) -> None:
    Ap(monitor, ONE, "Hall").minute(NOW)
    here = {"wlan": "phy1-ap0", "mac": f"{MAC}1", "signal": 50, "rx_rate": 26}

    def client(at: float, traffic: int, connected: int) -> None:
        monitor.feed(record("sys", ONE, at, uptime=1))
        monitor.feed(
            record("client", ONE, at, rx=0, tx=traffic, airtime=0, connected=connected, **here)
        )

    # Home Assistant started later than the device connected; then another
    # minute; then it connected again, and had more traffic than before.
    client(NOW + 60, 5_000_000, 4000)
    client(NOW + 120, 6_000_000, 4060)
    client(NOW + 180, 9_000_000, 30)
    client(NOW + 240, 9_500_000, 90)
    used = [m["use"][0][2] if m["use"] else 0 for m in monitor.access_points[ONE].minutes]
    assert used == [0, 0, 1000, 9000, 500]


def test_a_radio_that_counts_all_it_hears_as_received(monitor: Monitor) -> None:
    """ath10k does so for hours at a time: busy is then sent plus received."""
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(3):
        point.minute(at, busy=20, tx=2, rx=18, clients={f"{MAC}1": -50})
    minute = monitor.access_points[ONE].minutes[-1]
    # 2 % sent, and 1 MB at 26 Mbit/s from the device.
    assert minute["radio"]["phy1"]["own"] == 2.5
    assert minute["use"][0][3] == 1308


async def test_a_device_and_how_well_it_was_received(hass: HomeAssistant) -> None:
    monitor = Monitor()
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(40):
        point.minute(at, clients={f"{MAC}1": -55 if left % 4 else -72})
    stored = monitor.as_stored()
    text = "| Hall | 2.4 GHz | 40 | -59 dBm | 75 % | 0 % | 25 % | 0 % |"
    assert text in monitoring.client(monitoring.view(hass, monitor), f"{MAC}1")
    assert text in monitoring.client(
        monitoring.view(hass, monitor), f"{MAC}1"
    )  # looking changes nothing
    # A store of an earlier version has no levels, but the signal.
    for _, uses in stored["hours"]:
        for use in uses:
            del use[-1]
    again = Monitor()
    again.restore(stored)
    text = "| Hall | 2.4 GHz | 40 | -59 dBm | - | - | - | - |"
    assert text in monitoring.client(monitoring.view(hass, again), f"{MAC}1")
    assert "No measurements" in monitoring.client(monitoring.view(hass, again), f"{MAC}2")


async def test_a_name_from_a_device_tracker(hass: HomeAssistant) -> None:
    mac = "aa:bb:cc:dd:ee:01"
    entry = MockConfigEntry(domain="other")
    entry.add_to_hass(hass)
    dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, mac)},
        name=mac.upper(),
    )
    monitor = Monitor()
    for at in (NOW, NOW + 60):
        Ap(monitor, ONE, "Hall").minute(at, clients={mac: -50})
    assert monitoring.client_names(monitoring.view(hass, monitor)) == {mac: mac}
    hass.states.async_set("device_tracker.tv", "home", {"mac": mac.upper(), "host_name": "tv"})
    assert monitoring.client_names(monitoring.view(hass, monitor)) == {mac: "tv (dd:ee:01)"}


def test_who_filled_the_channel_is_named(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 2462)
    for left, at in day():
        one.minute(at, busy=80 if left <= 20 else 5, tx=70 if left <= 20 else 2,
                   clients={f"{MAC}1": -50} if left <= 20 else None)  # fmt: skip
        two.minute(at)
    [found] = recommendations(monitor, NOW)
    assert found.values["users"] == [(f"{MAC}1", 38)]


def test_only_the_largest_users_of_a_minute_are_kept(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    clients = {f"02:00:00:00:01:{n:02x}": -50 for n in range(20)}
    for _, at in day(3):
        point.minute(at, clients=clients)
    assert len(monitor.access_points[ONE].minutes[-1]["use"]) == KEEP_USERS


def test_a_changed_setting_and_what_it_did(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    # Every tenth minute of four days; at half time the channel changes.
    start = NOW - 4 * 86400
    for n in range(4 * 144):
        if n == 2 * 144:
            point.mhz, point.power = 2412, 17
        point.active += 540_000
        point.busy += 5400 * (40 if n < 2 * 144 else 10)
        point.minute(start + 600 * n, busy=40 if n < 2 * 144 else 10)
    kept = monitor.access_points[ONE]
    assert len(kept.trend) == 96
    found = {change.what: change for change in changes(kept)}
    assert found.keys() == {"mhz", "power"}
    assert (found["mhz"].old, found["mhz"].new) == (2437, 2412)
    assert (found["mhz"].before, found["mhz"].after) == (40, 10)


def test_a_scan_replaces_the_one_before(monitor: Monitor) -> None:
    Ap(monitor, ONE, "Hall").minute(NOW)
    for at, count in ((NOW, 5), (NOW + 900, 2)):
        for n in range(count):
            monitor.feed(
                record(
                    "seen", ONE, at, phy="phy1", bssid=f"{MAC}{n}", mhz=2412, signal=60, ssid="x"
                )
            )
    assert len(monitor.access_points[ONE].seen) == 2


def test_records_of_the_first_script_are_read(monitor: Monitor) -> None:
    """It knew neither the later kinds nor the later elements."""
    later = {"temperature", "fast", "rx_packets", "rx_dropped", "inactive", "streams", "abilities"}
    feed = monitor.feed

    def first(flow: asnf.FlowRecord) -> None:
        kind, _ = decode(flow) or ("", {})
        if kind in ("sys", "cpu", "port", "radio", "wlan", "client"):
            gone = {f"e{ENTERPRISE}.{e}" for e, name, _ in FIELDS[kind] if name in later}
            extra = {key: value for key, value in flow.extra.items() if key not in gone}
            feed(replace(flow, _extra=extra))

    monitor.feed = first  # type: ignore[method-assign]
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(100):
        point.minute(at, clients={f"{MAC}9": -78})
    assert keys(recommendations(monitor, NOW)) == ["client_weak"]


def test_what_is_wrong_now(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(60):
        if left == 40:
            point.up = 0
        point.minute(at, memory=90, cores=(99, 1, 1, 1))
    found = {f.key: f.values for f in acute(monitor, NOW)}
    assert found.keys() == {"memory", "core_now", "restart"}
    assert found["restart"]["count"] == 1
    assert found["restart"]["at"] == NOW - 41 * 60
    assert keys(acute(monitor, NOW + 3600)) == ["silent"]
    # Off for a day: no fault any more, but what is known of it stays as
    # long as its trend.
    later = NOW + 2 * 86400
    monitor.forget(later)
    assert acute(monitor, later) == []
    kept = monitor.access_points[ONE]
    assert (len(kept.minutes), len(kept.trend), monitor.hours) == (1, 1, {})
    monitor.forget(NOW + 29 * 86400)
    assert monitor.access_points == {}


def test_counters_that_start_again_are_no_step(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    point.minute(NOW)
    point.active = point.busy = 0
    point.minute(NOW + 60)
    point.minute(NOW + 60 + 700)  # too long a step to say anything
    assert [m["radio"] for m in monitor.access_points[ONE].minutes] == [{}, {}, {}]


def test_forged_records_stay_bounded(monitor: Monitor) -> None:
    for n in range(100):
        monitor.feed(record("sys", f"198.51.100.{n}", NOW, uptime=1))
    assert len(monitor.access_points) == MAX_ACCESS_POINTS
    for n in range(100):
        monitor.feed(record("cpu", "198.51.100.1", NOW, core=n, busy=1, peak=1))
        monitor.feed(record("wlan", "198.51.100.1", NOW, wlan=f"w{n}", phy="p"))
    point = monitor.access_points["198.51.100.1"]
    assert (len(point.minutes[-1]["cpu"]), len(point.wlans)) == (32, 32)
    ap = Ap(monitor, "198.51.100.1", "x")
    for hour in range(40):
        ap.minute(NOW + 3600 * hour, clients={f"{MAC}1": -50})
    assert len(monitor.hours) == KEEP_HOURS


def test_stored_and_restored_it_says_the_same(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic", 5260)
    for _, at in day(100):
        one.minute(at, clients={f"{MAC}9": -78}, cores=(95, 1, 1, 1))
        two.minute(at)
    again = Monitor()
    again.restore(monitor.as_stored())
    assert recommendations(again, NOW) == recommendations(monitor, NOW) != []


def test_both_languages_have_the_same_texts_with_the_same_figures() -> None:
    def figures(text: str) -> set[str]:
        return {name for _, name, _, _ in Formatter().parse(text) if name}

    english, german = TEXTS["en"], TEXTS["de"]
    assert english.keys() == german.keys()
    for key in english:
        assert figures(english[key]) == figures(german[key]), key


def ipfix(kind: str, values: list[bytes]) -> bytes:
    """One export with the template of ``kind`` and a record of it."""
    fields = b"".join(
        struct.pack("!HHI", element | 0x8000, len(value), ENTERPRISE)
        for (element, _, _), value in zip(FIELDS[kind], values, strict=True)
    )
    template = struct.pack("!HH", 300, len(values)) + fields
    record_ = b"".join(values)
    body = struct.pack("!HH", 2, len(template) + 4) + template
    body += struct.pack("!HH", 300, len(record_) + 4) + record_
    return struct.pack("!HHIII", 10, len(body) + 16, int(NOW), 0, DOMAIN_ID) + body


async def test_from_the_port_to_the_page(hass: HomeAssistant, udp_port: int) -> None:
    await hass.config.async_update(language="de")
    await add_entry(
        hass, udp_port, ["127.0.0.1"], payload="netflow", transport="udp", device="other"
    )
    export = ipfix(
        "sys",
        [struct.pack("!I", n) for n in (500, 10, 700, 1000, 9)]
        + [b"\x02", b"\x03", b"Flur".ljust(24, b"\0")],
    )
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(export, ("127.0.0.1", udp_port))
    monitor = await monitoring.async_get_monitor(hass)
    await until(lambda: bool(monitor.access_points))
    point = monitor.access_points["127.0.0.1"]
    assert (point.name, point.minutes[-1]["memory"]) == ("Flur", 30)

    entry = MockConfigEntry(
        domain="asnf_diagnose", data={"kind": "diagnose"}, version=1, minor_version=2
    )
    entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(entry.entry_id)
    # A full day for the page, from the records on.
    now = dt_util.utcnow().timestamp()
    hall = Ap(monitor, ONE, "Hall")
    for left in range(400, 0, -1):
        hall.minute(now - 60 * left, busy=80, tx=70, cores=(95, 5, 5, 5), clients={f"{MAC}1": -80})
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert "access_points" in result["menu_options"]
    for step in ("access_points", "access_points_now"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    assert result["type"] is FlowResultType.FORM
    placeholders = result["description_placeholders"]
    assert placeholders is not None
    page = placeholders["summary"]
    print(page)  # shown by pytest when an assertion below fails
    assert "irqbalance testen" in page
    assert "Home Net (VLAN 30): 1 Geräte" in page
    assert "2.4 GHz, Kanal 6: 80 % belegt, davon 70 % durch das eigene WLAN" in page
    assert "Die kürzeste Aufzeichnung umfasst" in page
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY

    # A time looked up, and another one from the same form.
    monitor.feed(
        record("seen", ONE, now, phy="phy1", bssid=MAC + "5", mhz=2412, signal=60, ssid="N")
    )
    dr.async_get(hass).async_get_or_create(
        config_entry_id=entry.entry_id,
        connections={(dr.CONNECTION_NETWORK_MAC, f"{MAC}1")},
        name="Fern|seher",
    )
    result = await hass.config_entries.options.async_init(entry.entry_id)
    for step in ("access_points", "access_points_moment"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    for ago, expected in ((3600, "| 95 % | 80 % (70) |"), (3 * 86400, "Keine Messwerte")):
        at = dt_util.as_local(dt_util.utc_from_timestamp(now - ago))
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"at": at.strftime("%Y-%m-%d %H:%M:%S")}
        )
        placeholders = result["description_placeholders"]
        assert placeholders is not None
        print(placeholders["summary"])
        assert expected in placeholders["summary"]
        if ago == 3600:
            assert "Fern?seher (00:00:01) 2 MB (2.4 GHz)" in placeholders["summary"]
    result = await hass.config_entries.options.async_init(entry.entry_id)
    for step in ("access_points", "access_points_trend"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    placeholders = result["description_placeholders"]
    assert placeholders is not None
    print(placeholders["summary"])
    assert "| 80 / 80 % | 95 % | 30 % | 10 ms | 1 |" in placeholders["summary"]

    # One device, hour by hour.
    result = await hass.config_entries.options.async_init(entry.entry_id)
    for step in ("access_points", "access_points_client"):
        result = await hass.config_entries.options.async_configure(
            result["flow_id"], {"next_step_id": step}
        )
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"client": f"{MAC}1"}
    )
    placeholders = result["description_placeholders"]
    assert placeholders is not None
    print(placeholders["summary"])
    assert "| Hall | 2.4 GHz | 400 | -80 dBm | 0 % | 0 % | 0 % | 100 % |" in placeholders["summary"]
    assert "| Hall | 2.4 GHz | 60 | -80 dBm | -80 / -80 | 120 |" in placeholders["summary"]

    # The download holds the figures, and nobody's name or address.
    found = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    measured = found["access_points"]
    assert [point["name"] for point in measured["access_points"]] == [
        "access point 1", "access point 2",
    ]  # fmt: skip
    text = json.dumps(measured)
    for name in (MAC, ONE, "127.0.0.1", "Hall", "Flur", "Home Net", '"N"'):
        assert name not in text
    assert "device 1" in text
    assert "Wi-Fi 1" in text

    # Home Assistant stops: the day is written, and read by the next start.
    hass.bus.async_fire("homeassistant_stop")
    await hass.async_block_till_done()
    del hass.data["asnf_diagnose"]["monitor"]
    again = await monitoring.async_get_monitor(hass)
    assert len(again.access_points[ONE].minutes) == 400


async def test_issues_come_and_go(hass: HomeAssistant) -> None:
    registry = ir.async_get(hass)
    reported: set[str] = set()
    finding = Finding("memory", {"name": "Hall", "used": 91}, True, ONE)
    monitoring.report(hass, [finding], reported)
    issue = registry.async_get_issue("asnf_diagnose", f"access_point_memory_{ONE}")
    assert issue is not None
    assert issue.translation_placeholders == {"name": "Hall", "used": "91"}
    monitoring.report(hass, [], reported)
    assert registry.async_get_issue("asnf_diagnose", f"access_point_memory_{ONE}") is None


async def test_a_store_that_cannot_be_read_starts_empty(
    hass: HomeAssistant, hass_storage: dict[str, Any]
) -> None:
    hass_storage[monitoring.STORE_KEY] = {"version": 1, "data": {"access_points": [{}]}}
    monitor = await monitoring.async_get_monitor(hass)
    assert monitor.access_points == {}


@pytest.mark.parametrize(
    "name", ["www.evil.invalid", "WWW.evil.invalid", "[x](http://evil.invalid)"]
)
def test_a_name_from_the_network_makes_no_link(name: str) -> None:
    text = access_points.clean(name).lower()
    for active in ("www.", "](", "://"):
        assert active not in text


KEYS: dict[str, dict[str, Any]] = {
    "sys": {"uptime": 5000, "name": "Hall"},
    "cpu": {"core": 0},
    "port": {"port": "lan"},
    "link": {"port": "lan"},
    "wlan": {"wlan": "phy1-ap0", "phy": "phy1", "ssid": "Home Net"},
    "answer": {"target": "internet"},
    "faults": {},
}


async def test_what_is_not_known_is_not_shown_as_zero(hass: HomeAssistant) -> None:
    """A driver without counters of its own traffic, and values that the
    access point could not read."""
    monitor = Monitor()
    now = dt_util.utcnow().timestamp()
    for left in range(3, 0, -1):
        at = now - 60 * left
        for kind, values in KEYS.items():
            monitor.feed(record(kind, ONE, at, **values))
        count = 60_000 * (10 - left)
        monitor.feed(record("radio", ONE, at, phy="phy1", mhz=2437, active=count, busy=count // 2))
    [point] = monitor.access_points.values()
    minute = point.minutes[-1]
    assert (minute["radio"]["phy1"]["own"], minute["radio"]["phy1"]["tx"]) == (None, None)
    assert minute["wlan"] == {"phy1-ap0": None}
    assert minute["link"]["lan"] == [None] * 4
    assert minute["answer"] == {}
    assert recommendations(monitor, now) == []
    page = monitoring.overview(monitoring.view(hass, monitor))
    assert "50 % busy, ? % by its own Wi-Fi" in page
    assert "? devices" in page
    assert "LAN port" not in page
    assert "? %" in monitoring.moment(monitoring.view(hass, monitor), now)
    assert "| ? % | ? % |" in monitoring.trend(monitoring.view(hass, monitor))


def test_a_fault_count_that_was_not_read_is_no_new_fault(monitor: Monitor) -> None:
    hall = Ap(monitor, ONE, "Hall")
    hall.minute(NOW - 180, faults=(4, 0))
    monitor.feed(record("faults", ONE, NOW - 120))
    hall.minute(NOW - 60, faults=(4, 0))
    assert [m["faults"] for m in monitor.access_points[ONE].minutes] == [{}, {}]
    hall.minute(NOW, faults=(5, 0))
    assert monitor.access_points[ONE].minutes[-1]["faults"] == {"crashes": 1}


# --- what an independent review found -------------------------------------


async def test_what_is_gone_has_no_name_in_the_download(monitor: Monitor) -> None:
    """The hours still hold a Wi-Fi's old name and access points that are
    forgotten."""
    one, two = Ap(monitor, ONE, "Hall"), Ap(monitor, TWO, "Attic")
    for at in (NOW - 120, NOW - 60):
        one.minute(at, clients={f"{MAC}1": -50})
        two.minute(at, clients={f"{MAC}2": -50})
    monitor.feed(record("sys", ONE, NOW, uptime=9000))
    monitor.feed(record("wlan", ONE, NOW, wlan="phy1-ap0", phy="phy1", ssid="New Net"))
    del monitor.access_points[TWO]
    text = json.dumps(monitoring.shareable(monitor))
    for private in ("Home Net", "New Net", ONE, TWO, MAC, "Hall", "Attic"):
        assert private not in text
    assert "former Wi-Fi 1" in text
    assert "former access point 1" in text


def test_records_that_come_twice_count_once(monitor: Monitor) -> None:
    """Two NetFlow entries that list the same access point."""
    feed = monitor.feed

    def twice(flow: asnf.FlowRecord) -> None:
        feed(flow)
        feed(flow)

    once = Monitor()
    monitor.feed = twice  # type: ignore[method-assign]
    for to in (monitor, once):
        point = Ap(to, ONE, "Hall")
        for left, at in day(10):
            point.minute(at, clients={f"{MAC}1": -50}, link=(1000, left, 100 - left))
    assert monitor.as_stored() == once.as_stored()
    assert len(monitor.access_points[ONE].minutes) == 10


def test_a_flood_of_minutes_does_not_push_out_the_day(monitor: Monitor) -> None:
    Ap(monitor, ONE, "Hall").minute(NOW)
    for n in range(100):
        monitor.feed(record("sys", ONE, NOW + n / 10, uptime=9000))
    assert len(monitor.access_points[ONE].minutes) == 1


def test_broken_records_are_left_out(monitor: Monitor) -> None:
    Ap(monitor, ONE, "Hall").minute(NOW)
    assert decode(record("radio", ONE, NOW, phy="phy1", active=5, busy=1)) is None
    assert decode(record("answer", ONE, NOW, target="gateway", sent=0, lost=0)) is None
    assert decode(record("cpu", ONE, NOW, busy=1)) is None
    # Longer than the element is: such numbers cannot be stored.
    flow = record("sys", ONE, NOW, uptime=1)
    extra = dict(flow.extra)
    extra[f"e{ENTERPRISE}.10"] = 1 << 200
    extra[f"e{ENTERPRISE}.17"] = (b"x" * 5000).hex()
    found = decode(replace(flow, _extra=extra))
    assert found is not None
    assert (found[1]["uptime"], found[1]["name"]) == (None, "x" * 32)


def test_faulty_packets_are_not_counted_twice(monitor: Monitor) -> None:
    """The kernel counts a wrong checksum in rx_errors as well."""
    for n in (0, 1):
        at = NOW + 60 * n
        monitor.feed(record("sys", ONE, at, uptime=9000 + 60 * n))
        monitor.feed(
            record("link", ONE, at, port="lan", rx_errors=60 * n, tx_errors=0, crc_errors=60 * n)
        )
    assert monitor.access_points[ONE].minutes[-1]["link"]["lan"][3] == 60


def test_one_move_is_one_hop(monitor: Monitor) -> None:
    """The access point a device left still lists it for minutes, and
    reports before or after the new one."""
    for name in (ONE, TWO):
        Ap(monitor, name, name).minute(NOW - 600)

    def look(address: str, at: float, heard: float) -> None:
        monitor.feed(record("sys", address, at, uptime=9000))
        monitor.feed(
            record(
                "client", address, at, wlan="phy1-ap0", mac=f"{MAC}1", signal=50,
                inactive=round(1000 * (at - heard)), connected=600,
            )
        )  # fmt: skip

    look(ONE, NOW, NOW - 1)
    # It moves right after that.
    for n in range(1, 6):
        look(TWO, NOW + 60 * n - 20, NOW + 60 * n - 21)
        look(ONE, NOW + 60 * n, NOW + 5)
    uses = {key[1]: use for hour in monitor.hours.values() for key, use in hour.items()}
    assert (uses[ONE].hops, uses[TWO].hops) == (0, 1)
    assert (uses[ONE].minutes, uses[TWO].minutes) == (2, 5)


def test_pings_that_were_all_lost_have_no_time(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(100):
        point.minute(at, answers={"internet": (5, None)} if left <= 20 else None)
    [found] = recommendations(monitor, NOW)
    assert (found.key, found.values["mean"], found.values["lost"]) == ("internet_slow", "?", 100)


def test_a_gateway_that_answers_no_pings_hides_nothing(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for left, at in day(100):
        internet = 500.0 if left <= 20 else 10.0
        point.minute(at, answers={"gateway": (5, None), "internet": (0, internet)})
    assert keys(recommendations(monitor, NOW)) == ["internet_slow"]


def test_a_single_core_cannot_share_its_work(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    for _, at in day(10):
        point.minute(at, cores=(95,))
    assert keys(recommendations(monitor, NOW)) == ["core_alone"]


def test_a_clock_that_is_set_is_no_restart(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    point.up = 90_000
    point.minute(NOW, faults=(5, 0))
    point.minute(NOW + 7200, faults=(5, 0))
    assert acute(monitor, NOW + 7200) == []
    # Off and on again while Home Assistant did not listen.
    point.up = 100_000
    point.minute(NOW + 200_000)
    assert list(monitor.access_points[ONE].starts) == [NOW + 200_000 - point.up]


def test_two_access_points_with_the_same_name(monitor: Monitor) -> None:
    one, two = Ap(monitor, ONE, "OpenWrt"), Ap(monitor, TWO, "OpenWrt", 2462)
    for left, at in day(60):
        one.minute(at, answers={"internet": (5, None)} if left <= 20 else None)
        two.minute(at, answers={"internet": (5, None)} if left <= 12 else None)
    [found] = recommendations(monitor, NOW)
    assert (found.values["names"], found.values["minutes"]) == ("OpenWrt, OpenWrt", 20)


def test_a_copy_is_left_alone(monitor: Monitor) -> None:
    point = Ap(monitor, ONE, "Hall")
    point.minute(NOW, clients={f"{MAC}1": -50})
    monitor.feed(record("sys", ONE, NOW + 60, uptime=9000))
    twin = monitor.copy()
    before = json.dumps(twin.as_stored())
    assert before == json.dumps(monitor.as_stored())
    for n in range(2, 5):
        point.minute(NOW + 60 * n, busy=50, clients={f"{MAC}1": -70, f"{MAC}2": -50})
    monitor.feed(record("cpu", ONE, NOW + 240, core=9, busy=9))
    assert json.dumps(twin.as_stored()) == before


NETFLOW = {"payload": "netflow", "transport": "udp", "device": "other"}


@pytest.mark.parametrize(
    "stored",
    [
        {"version": 1, "data": {"access_points": 5}},
        {"version": 1, "data": {"access_points": [{"address": ONE, "name": "x"}], "hours": []}},
        {"version": 99, "data": {}},
        {
            "version": 1,
            "data": {
                "access_points": [
                    {"address": ONE, "name": "", "minutes": [{"at": 1}], "wlans": {}, "starts": []}
                    | {"firmware": "", "trend": [], "changes": [], "seen": {}}
                ],
                "hours": [],
            },
        },
    ],
)
async def test_an_entry_starts_whatever_the_store_holds(
    hass: HomeAssistant,
    hass_storage: dict[str, Any],
    udp_port: int,
    stored: dict[str, Any],
    caplog: pytest.LogCaptureFixture,
) -> None:
    hass_storage[monitoring.STORE_KEY] = {"minor_version": 1, "key": monitoring.STORE_KEY} | stored
    await add_entry(hass, udp_port, ["127.0.0.1"], **NETFLOW)
    assert (await monitoring.async_get_monitor(hass)).access_points == {}
    assert "cannot be used" in caplog.text


async def test_the_measurements_go_with_the_last_netflow_entry(
    hass: HomeAssistant, hass_storage: dict[str, Any], udp_port: int, freezer: Any
) -> None:
    entries = [
        await add_entry(hass, udp_port, [address], **NETFLOW) for address in ("127.0.0.1", ONE)
    ]
    monitor = await monitoring.async_get_monitor(hass)
    Ap(monitor, ONE, "Hall").minute(dt_util.utcnow().timestamp())
    issue = f"access_point_silent_{ONE}"

    def reported() -> bool:
        return ir.async_get(hass).async_get_issue("asnf_diagnose", issue) is not None

    async def later(minutes: int) -> None:
        for _ in range(minutes // 10):
            freezer.tick(600)
            async_fire_time_changed(hass)
        await hass.async_block_till_done()

    await later(60)
    assert reported()
    # One entry left: it goes on.
    assert await hass.config_entries.async_remove(entries[0].entry_id)
    assert reported()
    assert hass_storage.get(monitoring.STORE_KEY) is None
    # None runs: nothing is silent, and what was measured is kept.
    assert await hass.config_entries.async_unload(entries[1].entry_id)
    await hass.async_block_till_done()
    assert not reported()
    await later(60)
    assert not reported()
    assert hass_storage[monitoring.STORE_KEY]["data"]["access_points"][0]["name"] == "Hall"
    assert await hass.config_entries.async_setup(entries[1].entry_id)
    # Not before the access points had time to be heard.
    freezer.tick(60)
    async_fire_time_changed(hass)
    await hass.async_block_till_done()
    assert not reported()
    await later(10)
    assert reported()
    # None is left.
    assert await hass.config_entries.async_remove(entries[1].entry_id)
    await hass.async_block_till_done()
    assert not reported()
    assert monitoring.STORE_KEY not in hass_storage
    assert (await monitoring.async_get_monitor(hass)).access_points == {}


async def test_a_device_is_named_once_for_all_pages(hass: HomeAssistant) -> None:
    """The names are asked for in the event loop, the page is made outside
    it; both from what was there at one moment."""
    monitor = await monitoring.async_get_monitor(hass)
    now = dt_util.utcnow().timestamp()
    point = Ap(monitor, ONE, "Hall")
    for at in (now - 120, now - 60):
        point.minute(at, clients={f"{MAC}1": -50})
    seen = threading.get_ident()

    def page(view: monitoring.View, name: str) -> str:
        assert threading.get_ident() != seen
        return monitoring.client(view, name)

    assert "| Hall | 2.4 GHz | 2 |" in await monitoring.async_page(hass, page, f"{MAC}1")


async def test_an_unknown_vlan_is_shown_as_such(hass: HomeAssistant, monitor: Monitor) -> None:
    now = dt_util.utcnow().timestamp()
    point = Ap(monitor, ONE, "Hall")
    for at in (now - 120, now - 60):
        point.minute(at)
    monitor.feed(record("sys", ONE, now, uptime=9000))
    monitor.feed(record("wlan", ONE, now, wlan="phy1-ap0", phy="phy1", ssid="Home Net"))
    assert "Home Net (VLAN ?)" in monitoring.overview(monitoring.view(hass, monitor))


async def test_the_hour_of_a_zone_with_half_hours(hass: HomeAssistant, monitor: Monitor) -> None:
    await hass.config.async_set_time_zone("Asia/Kolkata")
    Ap(monitor, ONE, "Hall").minute(NOW, clients={f"{MAC}1": -50})
    page = monitoring.client(monitoring.view(hass, monitor), f"{MAC}1")
    assert "| 15.01. 13:30 |" in page
