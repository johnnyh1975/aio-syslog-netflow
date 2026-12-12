# NetFlow captures from Telegraf

Datagrams of real NetFlow v5, v9 and IPFIX exporters, taken from
[Telegraf](https://github.com/influxdata/telegraf)'s
`plugins/inputs/netflow/testcases` (commit 28a3eb2f, 2026-12-11), MIT
licensed: see [LICENSE](LICENSE). Copyright InfluxData Inc.

`scripts/import_telegraf_netflow.py` made this folder: every IPv4
address is rewritten to the documentation ranges and every MAC address
to 02:00:00:00:00:NN, in the datagrams and in the expectations alike,
and subTemplateMultiList payloads are zeroed. Run it again with a
Telegraf checkout to update the corpus; do not edit the files by hand.

Each folder holds the datagrams of one exporter, sent in name order, and
`expected.json`: the flows Telegraf decodes from them (addresses, ports,
protocol, bytes, packets, source MAC) and how many options records it
reads. `tests/test_netflow_corpus.py` checks that this library decodes
the same, so these expectations come from a second, independent decoder.

| Folder | What it is |
|---|---|
| `netflow_v5_example` | NetFlow v5 |
| `issue_20268` | NetFlow v5 with a sampling interval |
| `netflow_v9_example` | NetFlow v9 |
| `netflow_v9_options` | NetFlow v9 options: interface names (Cisco) |
| `ipfix_example` | IPFIX with enterprise fields and subTemplateMultiList |
| `ipfix_options` | IPFIX options: application names |
| `ipfix_pen_35632` | IPFIX from ntopng/nProbe (enterprise 35632), MAC addresses |
| `ipfix_reduced_size_float` | IPFIX with a 4-byte samplingProbability |
| `issue_14370` | A broken IPFIX datagram this library refuses (`malformed`): its header says it is 2 bytes shorter than its sets, and its templates hold fields of length 0 |
