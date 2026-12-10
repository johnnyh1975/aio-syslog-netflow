# mypy: disable-error-code="no-untyped-call, no-any-return"
"""Our patches to the embedded netflume: bounds on the template store.

netflume's own tests run unchanged (tests/vendor_netflume); these cover
what scripts/netflume-patches/0002 adds, with every limit switched on as
the library will use it. Addresses are from the documentation ranges.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

from aio_syslog_netflow._vendor.netflume.parse import TemplateStore, parse_v9_or_ipfix

from .vendor_netflume import packets as p

EXPORTER = "192.0.2.1"
OTHER = "192.0.2.2"
SRC, DST = bytes([198, 51, 100, 7]), bytes([203, 0, 113, 9])


def _store(**limits: Any) -> TemplateStore:
    bounds = {
        "max_templates": 256,
        "max_per_exporter": 32,
        "max_domains": 4,
        "max_fields": 64,
        "min_data_record": 8,
    }
    bounds.update(limits)
    return TemplateStore(**bounds)


def _parse(store: TemplateStore, data: bytes, exporter: str = EXPORTER) -> tuple[Any, ...]:
    stats: Counter[str] = Counter()
    header, records, options = parse_v9_or_ipfix(data, exporter, store, stats)
    return header, records, options, stats


def _template(tid: int, domain: int = 0) -> bytes:
    return p.ipfix([p.data_template(tid, p.FLOW_FIELDS)], domain=domain)


def _flows(tid: int, count: int, domain: int = 0) -> bytes:
    payload = p.flow_payload(src=SRC, dst=DST) * count
    return p.ipfix([p.data_set(tid, payload)], domain=domain)


def test_a_template_of_tiny_records_is_refused() -> None:
    # One one-byte field: a 64 KiB datagram would be 65,000 "flows".
    store = _store()
    tiny = p.ipfix([p.data_template(300, [(4, 1)])])
    _, _, _, stats = _parse(store, tiny)
    assert store.rejected == 1
    assert len(store) == 0
    assert stats["templates_new"] == 0
    _, records, _, stats = _parse(store, p.ipfix([p.data_set(300, b"\x06" * 60000)]))
    assert records == []
    assert stats["deferred"] == 1


def test_a_template_of_too_many_fields_is_refused() -> None:
    store = _store()
    wide = [(1, 4)] * 65
    _parse(store, p.ipfix([p.data_template(300, wide)]))
    assert store.rejected == 1
    _parse(store, p.ipfix([p.data_template(301, wide[:64])]))
    assert store.rejected == 1
    assert len(store) == 1


def test_options_templates_may_be_short() -> None:
    # A sampling options record (scope and interval) is legitimately small.
    store = _store()
    options = p.ipfix([p.ipfix_options_template(400, [(149, 4)], [(34, 4)])])
    _parse(store, options)
    assert store.rejected == 0
    assert store.get(EXPORTER, 0, 400)[1] is True


def test_the_flows_of_an_accepted_template_arrive() -> None:
    store = _store()
    _parse(store, _template(256))
    _, records, _, _ = _parse(store, _flows(256, 3))
    assert [r["src_addr"] for r in records] == ["198.51.100.7"] * 3


def test_an_exporter_over_its_quota_loses_only_its_own_oldest_template() -> None:
    store = _store()
    _parse(store, _template(256), exporter=OTHER)
    for tid in range(300, 300 + 33):
        _parse(store, _template(tid))
    mine = [key for key in store.templates if key[0] == EXPORTER]
    assert len(mine) == 32
    assert (EXPORTER, 0, 300) not in store.templates  # the oldest went
    assert store.get(OTHER, 0, 256)[0] is not None  # the neighbour's stays


def test_a_flood_of_new_templates_does_not_evict_one_in_use() -> None:
    # The exporter keeps sending data for template 256 without resending it,
    # while another address floods new templates.
    store = _store(max_templates=8)
    _parse(store, _template(256))
    for tid in range(300, 340):
        _parse(store, _template(tid), exporter=OTHER)
        _, records, _, _ = _parse(store, _flows(256, 1))
        assert len(records) == 1, tid


def test_an_exporter_is_limited_to_its_observation_domains() -> None:
    store = _store()
    for domain in range(5):
        _parse(store, _template(256, domain=domain))
    domains = {key[1] for key in store.templates if key[0] == EXPORTER}
    assert domains == {1, 2, 3, 4}


def test_the_store_never_holds_more_than_its_total() -> None:
    store = _store(max_templates=10)
    for exporter in range(12):
        _parse(store, _template(256), exporter=f"198.51.100.{exporter}")
    assert len(store) == 10
    assert store.evicted == 2


def test_a_redefinition_is_counted() -> None:
    store = _store()
    _parse(store, _template(256))
    _parse(store, _template(256))  # resent unchanged: not a redefinition
    assert store.redefined == 0
    changed = p.ipfix([p.data_template(256, p.TIMED_FLOW_FIELDS)])
    _parse(store, changed)
    assert store.redefined == 1


def test_without_limits_the_store_behaves_as_upstream() -> None:
    store = TemplateStore(max_templates=4)
    for tid in range(256, 262):
        store.put(EXPORTER, 0, tid, [("ie4", "uint", 1)])
    assert len(store) == 4
    assert store.evicted == 2
    assert store.rejected == 0
