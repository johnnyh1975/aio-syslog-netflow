"""The access point measurements: the records ap-monitor-send writes, what
is derived from a day of them, the repair issues, the page in the options,
and the store that survives a restart."""

from __future__ import annotations

import re
import socket
import struct
from collections.abc import Iterator
from pathlib import Path
from string import Formatter
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry
from test_listener import add_entry, until

import aio_syslog_netflow as asnf
from custom_components.asnf_diagnose import monitoring
from custom_components.asnf_diagnose.access_points import (
    DOMAIN_ID,
    ENTERPRISE,
    FIELDS,
    KEEP_HOURS,
    MAX_ACCESS_POINTS,
    Finding,
    Monitor,
    acute,
    band,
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
        self.monitor, self.address, self.name, self.mhz = monitor, address, name, mhz
        self.up, self.active, self.busy, self.tx = 1000, 0, 0, 0
        self.air: dict[str, int] = {}

    def minute(
        self,
        at: float,
        *,
        busy: float = 5,
        tx: float = 2,
        memory: int = 30,
        cores: tuple[int, ...] = (5, 5, 5, 5),
        flowd: int = 1,
        clients: dict[str, int] | None = None,
    ) -> None:
        def send(kind: str, **values: Any) -> None:
            self.monitor.feed(record(kind, self.address, at, **values))

        self.up += 60
        self.active += 60_000
        self.busy += int(600 * busy)
        self.tx += int(600 * tx)
        send(
            "sys", uptime=self.up, load=0.1, available=1000 - 10 * memory, total=1000,
            tmp_free=9, flowd=flowd, flowd_peak=flowd, name=self.name,
        )  # fmt: skip
        for core, value in enumerate(cores):
            send("cpu", core=core, busy=value, peak=value, network=0)
        send("port", port="lan", rx=1000, rx_peak=80_000, tx=1000, tx_peak=2000)
        send(
            "radio", phy="phy1", mhz=self.mhz, noise=95, active=self.active, busy=self.busy,
            rx=0, tx=self.tx, width=20 if self.mhz < 3000 else 80, center=self.mhz, power=20,
        )  # fmt: skip
        clients = clients or {}
        send("wlan", wlan="phy1-ap0", phy="phy1", vlan=30, clients=len(clients), ssid="Home Net")
        for mac, signal in clients.items():
            self.air[mac] = self.air.get(mac, 0) + 6_000_000
            send(
                "client", wlan="phy1-ap0", mac=mac, signal=-signal, rx=self.air[mac],
                tx=self.air[mac], packets=1, retries=0, failed=0, airtime=self.air[mac],
                tx_rate=72.2, rx_rate=26, connected=60,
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
    assert f"const DOMAIN = {DOMAIN_ID};" in text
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
    assert found[3].values["client"] == "00:00:07"
    assert found[4].values["client"] == "00:00:09"
    # 199 steps of 6 s of airtime, and of 6 MB each way.
    assert (found[4].values["airtime"], found[4].values["megabytes"]) == (19.9, 2388)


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
    monitor.forget(NOW + 2 * 86400)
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
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"next_step_id": "access_points"}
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
