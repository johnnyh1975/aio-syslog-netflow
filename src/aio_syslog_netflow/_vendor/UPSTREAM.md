# Embedded netflume

What is here, and why it differs from the release. The version, tag commit
and sdist hash are in `vendor.txt`.

- **Source:** https://github.com/mjaksn/netflume, MIT, by mjaksn.
- **Made by:** `scripts/vendor_netflume.py`. Never edit `netflume/` or
  `tests/vendor_netflume/` by hand; CI remakes both and fails on a
  difference.
- **Left out:** `collector.py` (it binds its own socket; the hub does that
  here), and the tests that need it, the upstream benchmark harness or
  the README (`test_collector.py`, `test_bench.py`, `test_exports.py`).
- **Changed:** the patches in `scripts/netflume-patches/`, applied in name
  order:
  - `0001-drop-the-collector.patch`: the package no longer imports or
    exports `Collector`.
  - `0002-bound-the-template-store.patch`: `TemplateStore` takes
    optional bounds, all off by default so upstream's tests still hold:
    templates per exporter address (its own least recently used one
    goes), observation domains per exporter, fields per template, and the
    shortest data record (options templates may be shorter). Refused
    templates are counted in `rejected`, changed ones in `redefined`.
    The log line per learned template is gone: the library counts.
  - `0003-bring-your-own-element-table.patch`: `parse_v9_or_ipfix` and
    `read_template_fields` take the table that names the elements
    (`ie=`, netflume's own by default); the library passes IANA's names.
    `decode_value` knows three more kinds for such a table: signed
    integers, floats, and octet arrays as hexadecimal text.
  - `0004-harden-after-review.patch`: with bounds set, fields of no
    bytes and options records shorter than `min_options_record` are
    refused; `max_records` caps the records read from one datagram
    (`capped`); past the domain bound the least recently used domain
    goes whole, and a full store evicts from the exporter holding the
    most templates; a refused redefinition drops the old template; the
    parser counts templates it read (`templates_seen`); unsigned values
    longer than 8 bytes become hexadecimal text instead of failing.
  - `0005-cap-templates-per-message.patch`: template IDs below 256 are
    refused, and `max_new_per_message` bounds the new template IDs one
    message may add; both count in `rejected`.
  - `0006` to `0012`: layouts are kept per version where a hook asks for
    it, templates in use are spared from eviction, records cut short are
    counted, templates of fixed length are read faster, and text and
    floats come out clean.
  - `0013-ask-the-store-before-reading-a-set.patch`: a store with a
    `readable()` method is asked before a data set is read; a set it
    refuses is reported like one whose template is missing.
- **Tests:** netflume's tests run with ours, imports pointed at this copy.
  Their made-up addresses are upstream's; the private-data check skips
  these paths for that reason.

Patches are offered upstream only after the project owner agrees.
