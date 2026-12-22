"""NetFlow v9 and IPFIX of a real exporter: softflowd 1.1.0 on an access
point with OpenWrt 25.12 (tests/corpus/netflow/softflowd). The expected
flows come from the import script's own reading of the bytes, not from
this library."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aio_syslog_netflow._netflow.decoder import Export, NetflowDecoder
from aio_syslog_netflow._netflow.sequence import Gap, Numbering, SequenceTracker

CORPUS = Path(__file__).resolve().parent / "corpus" / "netflow" / "softflowd"
VERSIONS = {"v9": 9, "ipfix": 10}


def _exports(case: str) -> list[Export]:
    decoder = NetflowDecoder()
    exports = []
    for path in sorted((CORPUS / case).glob("*.bin")):
        result = decoder.decode(path.read_bytes(), exporter="192.0.2.250", received_at=1.7e9)
        assert isinstance(result, Export), (path.name, result)
        exports.append(result)
    return exports


@pytest.mark.parametrize("case", VERSIONS)
def test_every_flow_is_read(case: str) -> None:
    expected: dict[str, Any] = json.loads((CORPUS / case / "expected.json").read_text())
    exports = _exports(case)
    assert {export.version for export in exports} == {VERSIONS[case]}
    assert sum(export.missing_template for export in exports) == 0
    assert sum(export.options for export in exports) == expected["options"] > 0
    got = []
    for flow in [flow for export in exports for flow in export.records]:
        assert flow.start is not None
        assert flow.end is not None
        values = {
            "src": flow.src,
            "dst": flow.dst,
            "bytes": flow.bytes,
            "packets": flow.packets,
            "direction": flow.extra["flowDirection"],
            "end_reason": flow.extra["flowEndReason"],
            "protocol": flow.protocol,
            "tos": flow.tos,
            "milliseconds": round((flow.end - flow.start) * 1000),
        }
        if flow.src_port is None:  # ICMP: the type and code instead
            v6 = ":" in flow.src if flow.src else False
            values["icmp"] = flow.extra["icmpTypeCodeIPv6" if v6 else "icmpTypeCodeIPv4"]
        else:
            values |= {
                "src_port": flow.src_port,
                "dst_port": flow.dst_port,
                "tcp_flags": flow.tcp_flags,
            }
        got.append(values)
    assert got == expected["flows"]


@pytest.mark.parametrize("case", VERSIONS)
def test_the_capture_covers_both_families_and_icmp(case: str) -> None:
    flows = [flow for export in _exports(case) for flow in export.records]
    assert {":" in str(flow.src) for flow in flows} == {True, False}
    assert {1, 6, 17, 58} <= {flow.protocol for flow in flows}
    assert {flow.sampling_rate for flow in flows} == {1}


def _observe(
    tracker: SequenceTracker, sequence: int, flows: int, *, options: int = 0, **more: Any
) -> Gap:
    return tracker.observe("192.0.2.1", 0, sequence, flows + options, options=options, **more)


def _softflowd(sizes: list[int], first: int = 0) -> list[tuple[int, int]]:
    """(sequence, flows) of IPFIX exports with these numbers of flows, as
    softflowd numbers them: the flows sent, this export's included."""
    exports = []
    for size in sizes:
        first += size
        exports.append((first % 2**32, size))
    return exports


#: More exports than UNLEARNED_AFTER, of changing size.
SIZES = [20, 27, 28, 26, 29, 27, 23, 28, 21, 28, 27, 31, 29, 29, 32, 28] * 3


def test_the_real_numbering_is_learned() -> None:
    ipfix, v9 = _exports("ipfix"), _exports("v9")
    assert ipfix[-1].numbering is Numbering.FLOWS
    assert v9[-1].numbering is Numbering.EXPORTS
    for export in ipfix + v9:
        assert (export.missing, export.recovered, export.out_of_order) == (0, 0, False)


def test_a_missing_real_export_is_counted() -> None:
    paths = sorted((CORPUS / "ipfix").glob("*.bin"))
    lost = len(_exports("ipfix")[8].records)
    decoder = NetflowDecoder()
    missing = []
    for path in paths[:8] + paths[9:]:
        result = decoder.decode(path.read_bytes(), exporter="192.0.2.250", received_at=1.7e9)
        assert isinstance(result, Export)
        missing.append(result.missing)
    assert missing == [0] * 8 + [lost] + [0] * (len(paths) - 10)


def test_a_long_run_is_not_taken_for_two_exporters() -> None:
    tracker = SequenceTracker()
    gaps = [_observe(tracker, sequence, size) for sequence, size in _softflowd(SIZES)]
    assert not any(gap.unlearned or gap.missing or gap.out_of_order for gap in gaps)
    assert tracker.learning == 0


def test_options_records_are_not_in_the_number() -> None:
    """Every 16th export carries the options record with the templates."""
    tracker = SequenceTracker()
    for index, (sequence, size) in enumerate(_softflowd(SIZES)):
        gap = _observe(tracker, sequence, size, options=int(index % 16 == 0))
        assert (gap.missing, gap.out_of_order, gap.unlearned) == (0, False, False)
    assert tracker.numbering("192.0.2.1", 0) is Numbering.FLOWS


def test_a_loss_and_a_late_export() -> None:
    tracker = SequenceTracker()
    exports = _softflowd(SIZES, first=2**32 - 200)  # the number wraps on the way
    late = exports.pop(20)
    gaps = [_observe(tracker, *export) for export in exports]
    assert [gap.missing for gap in gaps if gap.missing] == [late[1]]
    assert gaps[20].missing == late[1]
    tracker = SequenceTracker()
    for export in exports[:21]:
        _observe(tracker, *export)
    gap = _observe(tracker, *late)
    assert (gap.recovered, gap.out_of_order) == (late[1], True)
    assert _observe(tracker, *exports[21]).missing == 0


def test_an_export_not_counted_in_full_is_no_loss() -> None:
    """Of an export with an unknown template fewer flows are counted than
    its number says; the next one starts where the number says."""
    tracker = SequenceTracker()
    exports = _softflowd(SIZES)
    for index, (sequence, size) in enumerate(exports):
        whole = index != 20
        gap = _observe(tracker, sequence, size if whole else size - 9, complete=whole)
        assert (gap.missing, gap.out_of_order) == (0, False), index
    # A real loss right behind such an export still shows.
    tracker = SequenceTracker()
    missing = []
    for index, (sequence, size) in enumerate(exports):
        if index != 21:
            whole = index != 20
            gap = _observe(tracker, sequence, size if whole else 0, complete=whole)
            missing.append(gap.missing)
    assert [m for m in missing if m] == [exports[21][1]]


def test_exports_of_one_size_are_taken_for_the_standard_until_they_differ() -> None:
    tracker = SequenceTracker()
    exports = _softflowd([25] * 12 + SIZES)
    gaps = [_observe(tracker, *export) for export in exports]
    # Learned as the standard's rule, then replaced within RELEARN_AFTER.
    assert not any(gap.missing or gap.out_of_order for gap in gaps[:12] + gaps[12 + 3 :])


def test_an_exporter_that_keeps_to_the_standard_is_learned_as_before() -> None:
    tracker = SequenceTracker()
    sequence = 0
    for size in SIZES:
        gap = _observe(tracker, sequence, size)
        assert (gap.missing, gap.out_of_order, gap.unlearned) == (0, False, False)
        sequence += size
    assert _observe(tracker, sequence + 40, 25).missing == 40


def test_a_restarted_exporter_is_learned_again() -> None:
    tracker = SequenceTracker()
    for export in _softflowd(SIZES, first=5000):
        _observe(tracker, *export)
    gaps = [_observe(tracker, *export) for export in _softflowd(SIZES)]
    assert sum(gap.restarted for gap in gaps) == 1
    assert sum(gap.missing for gap in gaps) == 0
    assert not any(gap.unlearned for gap in gaps)
    assert tracker.numbering("192.0.2.1", 0) is Numbering.FLOWS


def test_a_late_export_not_counted_in_full_does_not_move_the_numbering() -> None:
    tracker = SequenceTracker()
    exports = _softflowd(SIZES)
    late, size = exports.pop(20)
    for export in exports[:25]:
        _observe(tracker, *export)
    gap = _observe(tracker, late, size - 9, complete=False)
    assert (gap.missing, gap.out_of_order) == (0, True)
    # What was counted of it lies in the gap its own absence left.
    assert gap.recovered == size - 9
    assert _observe(tracker, *exports[25]).missing == 0


def test_an_exporter_that_turns_to_the_standard_is_learned_again() -> None:
    """An update of softflowd that numbers as the standard says, without a
    break in the numbers."""
    tracker = SequenceTracker()
    exports = _softflowd(SIZES)
    for export in exports:
        _observe(tracker, *export)
    sequence = exports[-1][0]
    gaps = []
    for size in SIZES:
        gaps.append(_observe(tracker, sequence, size))
        sequence += size
    assert not any(gap.missing or gap.out_of_order for gap in gaps[4:])
    assert _observe(tracker, sequence + 40, 25).missing == 40
