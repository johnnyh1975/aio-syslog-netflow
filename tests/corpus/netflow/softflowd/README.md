# NetFlow v9 and IPFIX from softflowd

The first 11 exports of each version that softflowd 1.1.0 sent on an
access point with OpenWrt 25.12, captured there on 22 December 2026.

`scripts/import_softflowd_netflow.py` made this folder from the capture:
every address is rewritten, IPv4 to the documentation ranges and IPv6 to
2001:db8::/32, the same address the same way within a version. Do not
edit the files by hand.

`expected.json` holds the flows and the number of options records. The
script reads them from the bytes by the exports' own templates, without
this library. `tests/test_netflow_softflowd.py` checks that the library
decodes the same.
