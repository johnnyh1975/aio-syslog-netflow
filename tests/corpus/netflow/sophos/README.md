# NetFlow v5 from a Sophos Firewall

The first 40 of 100 exports that a Sophos Firewall (SFOS 22) sent, recorded
on 11 December 2026 with `asnf-verify-netflow --dump`, which replaces every
address, the same address the same way.

`v5-flows.json` holds the flows of each export: decoded values, not the
datagrams, because the tool writes no datagrams. `start` and `end` are
seconds relative to the export's arrival. What SFOS sends as 0 in every
flow is left out: TCP flags, ToS, next hop, AS numbers, prefix lengths and
the sampling interval.

`tests/test_netflow_recording_sums.py` builds datagrams from it again. So
it checks the way from Sophos's values to the sums, not how SFOS fills the
version 5 header (sequence number, uptime).
