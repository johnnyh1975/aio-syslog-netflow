"""What a Proxmox VE host says about disks that fail. The lines follow
smartd.cpp of smartmontools and all-syslog.sh of OpenZFS; the first two of
smartd are those of a real host (tests/corpus/proxmox/host-2.json)."""

from __future__ import annotations

import pytest

import aio_syslog_netflow as asnf
from aio_syslog_netflow import parsers, testing

HEAD = "<26>Dec 31 07:59:03 node1 "


def read(text: str) -> asnf.SyslogMessage:
    return testing.message(HEAD + text, parser=parsers.PROXMOX)


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        (
            "/dev/sdc [SAT], 560 Currently unreadable (pending) sectors",
            {"disk": "/dev/sdc", "problem": "pending_sectors", "count": "560"},
        ),
        (
            "/dev/sdc [SAT], 560 Offline uncorrectable sectors",
            {"disk": "/dev/sdc", "problem": "uncorrectable_sectors", "count": "560"},
        ),
        (
            "/dev/sdc [SAT], 568 Total unreadable (pending) sectors (changed +8)",
            {"disk": "/dev/sdc", "problem": "pending_sectors", "count": "568"},
        ),
        (
            "/dev/sdc [SAT], 8 Total offline uncorrectable sectors (changed -8)",
            {"disk": "/dev/sdc", "problem": "uncorrectable_sectors", "count": "8"},
        ),
        (
            "/dev/bus/0 [megaraid_disk_01] [SAT], FAILED SMART self-check. BACK UP DATA NOW!",
            {
                "disk": "/dev/bus/0 [megaraid_disk_01]",
                "problem": "smart_failed",
                "reason": "FAILED SMART self-check",
            },
        ),
        (
            "/dev/sdd, SMART Failure: FAILURE PREDICTION THRESHOLD EXCEEDED",
            {
                "disk": "/dev/sdd",
                "problem": "smart_failed",
                "reason": "FAILURE PREDICTION THRESHOLD EXCEEDED",
            },
        ),
        (
            "/dev/nvme0, Critical Warning (0x05): LowSpare, Reliability",
            {
                "disk": "/dev/nvme0",
                "problem": "smart_failed",
                "reason": "LowSpare, Reliability",
            },
        ),
        (
            "/dev/sda [SAT], Failed SMART usage Attribute: 184 End-to-End_Error.",
            {
                "disk": "/dev/sda",
                "problem": "attribute_failed",
                "reason": "184 End-to-End_Error",
            },
        ),
        (
            "/dev/sda [SAT], previous self-test completed with error (read test element)",
            {
                "disk": "/dev/sda",
                "problem": "self_test_failed",
                "reason": "completed with error (read test element)",
            },
        ),
        (
            "/dev/sda [SAT], Self-Test Log error count increased from 0 to 1",
            {"disk": "/dev/sda", "problem": "self_test_failed", "count": "1"},
        ),
        (
            "/dev/sda [SAT], new Self-Test Log error at hour timestamp 39261",
            {"disk": "/dev/sda", "problem": "self_test_failed"},
        ),
        (
            "/dev/sda [SAT], ATA error count increased from 2 to 5",
            {"disk": "/dev/sda", "problem": "errors_logged", "count": "5"},
        ),
        (
            "/dev/nvme0, NVMe error count increased from 62 to 64 (1 new, 1 ignored, 0 unknown)",
            {"disk": "/dev/nvme0", "problem": "errors_logged", "count": "64"},
        ),
        (
            "/dev/sda [SAT], Temperature 61 Celsius reached critical limit of 60 Celsius "
            "(Min/Max 24/61!)",
            {
                "disk": "/dev/sda",
                "problem": "too_hot",
                "reason": "Temperature 61 Celsius reached critical limit of 60 Celsius",
            },
        ),
        (
            "/dev/sda [SAT], open() of ATA device failed: No such device",
            {"disk": "/dev/sda", "problem": "not_readable", "reason": "No such device"},
        ),
        (
            "/dev/sda [SAT], failed to read SMART Attribute Data",
            {
                "disk": "/dev/sda",
                "problem": "not_readable",
                "reason": "failed to read SMART Attribute Data",
            },
        ),
    ],
)
def test_a_problem_smartd_reports(text: str, fields: dict[str, str]) -> None:
    message = read(f"smartd[9]: Device: {text}")
    assert dict(message.fields) == {"event": "disk_problem"} | fields


@pytest.mark.parametrize(
    ("text", "fields"),
    [
        (
            "eid=7 class=statechange pool='rpool' vdev=sdc1 vdev_state=FAULTED",
            {
                "event": "zfs_disk_state",
                "pool": "rpool",
                "disk": "sdc1",
                "disk_state": "FAULTED",
            },
        ),
        (
            "eid=8 class=checksum pool='my pool' vdev=ata-X-part1 algorithm=fletcher4 size=4096 "
            "offset=8192 priority=0 err=52 flags=0x3808 bookmark=1:2:0:3",
            {
                "event": "zfs_error",
                "pool": "my pool",
                "disk": "ata-X-part1",
                "problem": "checksum",
            },
        ),
        (
            "eid=9 class=data pool='rpool' priority=0 err=52 flags=0x808881 bookmark=1:2:0:3",
            {"event": "zfs_error", "pool": "rpool", "problem": "data"},
        ),
        (
            "eid=10 class=vdev.open_failed pool='rpool' vdev=sdc1 pool_state=UNAVAIL",
            {
                "event": "zfs_error",
                "pool": "rpool",
                "disk": "sdc1",
                "problem": "vdev.open_failed",
            },
        ),
    ],
)
def test_an_event_of_a_pool(text: str, fields: dict[str, str]) -> None:
    assert dict(read(f"zed[9]: {text}").fields) == fields


@pytest.mark.parametrize(
    "text",
    [
        "smartd[9]: Device: /dev/sda [SAT], SMART Usage Attribute: 194 Temperature_Celsius "
        "changed from 42 to 41",
        # Only commands the disk refused.
        "smartd[9]: Device: /dev/nvme0, NVMe error count increased from 62 to 63 "
        "(0 new, 1 ignored, 0 unknown)",
        "smartd[9]: Device: /dev/sda [SAT], previous self-test completed without error",
        "smartd[9]: Device: /dev/sda [SAT], opened",
        "smartd[9]: smartd received signal 15: Terminated",
        "zed[9]: eid=5 class=config_sync pool='pool1'",
        "zed[9]: eid=6 class=scrub_finish pool='pool1'",
        "zed[9]: eid=6 class=delay pool='pool1' vdev=sdc1 delay=30000ms",
        "zed[9]: eid=6 class=statechange pool='pool1'",
        "zed[9]: Exiting",
        # The words of one program in the mouth of another.
        "zed[9]: Device: /dev/sdc [SAT], 560 Offline uncorrectable sectors",
        "pvedaemon[9]: Device: /dev/sdc [SAT], 560 Offline uncorrectable sectors",
    ],
)
def test_other_lines_have_no_fields(text: str) -> None:
    assert dict(read(text).fields) == {}


def test_a_disk_is_reported_once_and_again_when_its_number_changes() -> None:
    line = "smartd[9]: Device: /dev/sdc [SAT], {} Currently unreadable (pending) sectors"
    texts = [line.format(count) for count in (560, 560, 560, 568, 568)]
    found = asnf.EventDetector(parsers.PROXMOX.rules).feed([read(text) for text in texts])
    assert [(event.rule, event.key, event.state) for event in found] == [
        ("disk_problem", "192.0.2.1/node1//dev/sdc/pending_sectors", "560"),
        ("disk_problem", "192.0.2.1/node1//dev/sdc/pending_sectors", "568"),
    ]


def test_a_disk_without_a_number_is_reported_once() -> None:
    line = "smartd[9]: Device: /dev/sdc [SAT], FAILED SMART self-check. BACK UP DATA NOW!"
    found = asnf.EventDetector(parsers.PROXMOX.rules).feed([read(line)] * 3)
    assert [event.rule for event in found] == ["disk_problem"]


def test_a_pool_that_loses_a_disk_and_gets_it_back() -> None:
    line = "zed[9]: eid=7 class={} pool='rpool' vdev=sdc1 vdev_state={}"
    found = asnf.EventDetector(parsers.PROXMOX.rules).feed(
        [
            read(line.format("io", "ONLINE")),
            read(line.format("checksum", "ONLINE")),
            read(line.format("statechange", "FAULTED")),
            read(line.format("statechange", "FAULTED")),
            read(line.format("statechange", "ONLINE")),
        ]
    )
    assert [(event.rule, event.key, event.state) for event in found] == [
        ("zfs_status", "192.0.2.1/node1/rpool/sdc1", None),
        ("zfs_status", "192.0.2.1/node1/rpool/sdc1", "FAULTED"),
        ("zfs_status", "192.0.2.1/node1/rpool/sdc1", "ONLINE"),
    ]
