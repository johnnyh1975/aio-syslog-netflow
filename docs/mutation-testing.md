# Mutation testing

Line and branch coverage say which code the tests run, not whether they
would notice it being wrong. Mutation testing changes the code in small
ways (`<` to `<=`, `+ 1` to `+ 2`, a string to another string) and runs the
tests against each change. A change no test notices, a *surviving mutant*,
marks either a missing test or a change that cannot alter behaviour (an
*equivalent mutant*).

It runs by hand, not in CI: its result needs reading, not a pass/fail
gate. How much to run:

- **Before a release:** every module that changed since the last
  release, whole.
- **For a fix or a small change in between:** only the functions the
  change touched. List every other module in `do_not_mutate` and leave
  error texts, type casts and log messages out of the reading: they make
  up about a third of the survivors and are nearly always equivalent.
  That is a few dozen mutants and minutes, instead of thousands and an
  hour.
- **Per mutant, run the tests of its module first** (the files that use
  it, not only the one named after it), and the full suite only for what
  survives those. The full suite costs about a minute per mutant.

## Running it

```sh
pip install mutmut
mutmut run --max-children 4
mutmut results | grep -v killed
```

Settings are under `[tool.mutmut]` in `pyproject.toml`. mutmut 3 picks the
tests to run per mutant from its own statistics and has reported mutants
as surviving that the full suite kills. Recheck every survivor against the
full suite before acting on it:

```sh
cd mutants && PYTHONPATH=src MUTANT_UNDER_TEST='<name>' \
  python -m pytest -q -x --ignore=tests/test_socket_assumptions.py --ignore=tests/test_package.py
```

Exit code 1 (or a timeout) means the mutant is killed after all.

## Results

### M1 part 1, syslog core (December 2026)

748 mutants. The first run left 96 survivors (87 %), of which 8 the
full suite killed on recheck. Tests were added for the real gaps: field
length limits at and over their bound, error reasons, the 128-parameter
bound, a space in a PARAM-NAME, a backslash before other characters,
several frames in one TCP chunk, a six-digit length with a large limit,
`keep_raw`, metadata on every decoding path, the host time zone, the
smallest allowed bounds, and a budget used before `start()`.

After that, 718 killed (96 %). The 30 that survive are equivalent:

| Where | Why no test can tell |
|---|---|
| `split("%", 1)` → `split("%")`, `split("%", 2)` | Only element 0 is used. |
| `strict=False` → `None`/`True`/default on networks | The network is already masked when it is converted. |
| `isinstance(..., IPv6Network) and` → `or` on `prefixlen >= 96` | An IPv4 prefix is never 96 or more. |
| `find` bounds in PRI, framing and `_line` (start 0 → 1, end ± 1) | Byte 0 is `<`, a digit or a non-separator; later checks reject what a wider search would find. |
| `decode("utf-8")` → `decode()` / `"UTF-8"` | UTF-8 is the default and the name is case-insensitive. |
| `fromtimestamp(t, UTC)` → local, `astimezone(zone)` → local | Aware arithmetic gives the same instant; the year window still contains the right year. |
| `_Scanner.pos = 0` → `1`/`None`, `peek()` end value | `parse_rfc5424` sets the position, and only `[` is ever compared. |
| Escape check `pos + 1` → `pos + 2` | Well-formed structured data always has `"]` after an escape. |
| TIMESTAMP limit 32 → 33 | A 33-character value fails the timestamp pattern anyway. |
| `WorkBudget._deadline` initial `0.0` → `1.0` | Either way the budget is exhausted until `start()`. |

### M1 part 2, hub and listeners (December 2026)

1,245 mutants in the hub, the listeners, the configuration, binding,
kernel drops and local time (the modules of part 1 left out via
`do_not_mutate`). The first run left 251 survivors (80 %); the full suite
killed 38 of them on recheck. Tests were added for the real gaps
(`tests/test_listener_details.py`, `tests/test_config_details.py`): the
exact text of every log message and configuration error, counters that
must keep adding up (empty, unrouted, problems, pause, evictions,
internal errors, discarded on close), losses as differences and only
from when a subscription joined, the delivery timer (earliest due batch,
moved forward, never in the past, a due batch behind one that waits),
batches due exactly on time or exactly at the byte limit, callback time
and the slow-callback threshold on a clock of the test's own, `drain()`
delivering only what was queued, kernel drops counted from the start and
refreshed by maintenance, keepalive on accepted connections, the bind
address of a TCP listener, the high-water mark exactly, pause after
resume, the largest datagram, port 1 and 65535, and a /proc line without
the drops column.

After that, 1,207 killed or timed out (97 %). The 38 that survive:

| Where | Why no test can tell |
|---|---|
| IPv6 binding: `has_ipv6` check, dual-stack flag, `IPV6_V6ONLY` value (6) | Only a host with IPv6 can tell; the IPv6 tests run in CI, not on the machine this run used. Not rechecked there. |
| `_locked(key)` → `_locked(None)` in `subscribe` and `_close_if_unused` | One lock for every port is slower, not wrong. |
| Throttle keys spelled differently or `None` (5) | A key only has to differ from the other kinds' keys. |
| Initial values `False` → `None`, `0` → `1`, `None` → `""` (6) | `None` is as false as `False`; the kernel base is set by `start()`; the timer's time is read only once a timer exists; a rejected connection's source is never used. |
| Low-water mark `// 4` → `// 5` | Reading resumes a little later; nothing is lost either way. |
| `_losses_since` defaults for `get(name, 0)` (4) | `add()` fills in every loss counter, so the default is never used. |
| `_process` resume condition `and` → `or` (2) | The extra resumes happen only when reading is not paused or the ring is full, where resuming does nothing or `_drain_backlogs` just failed. |
| `remove()` sets `active = True` | `remove()` also empties the pending list and takes the member off the list; a member left active has nothing to deliver. |
| `pause`/`resume` guards `and` → `or` (3) | A transport that is closing or already in the requested state ignores the call. |
| `SO_KEEPALIVE` 1 → 2 | Any non-zero value turns keepalive on. |
| `start_serving=False` dropped | Serving starts one call earlier; `start_serving()` then does nothing. |
| `getattr(on_batch, "__call__", None)` default dropped | `callable()` was checked first, so `__call__` exists. |
| `Allowlist(..., field="sources")` default | The default is `"sources"`. |
| `read_text(encoding="ascii")` → locale default or `"ASCII"` | /proc tables are ASCII; codec names ignore case. |
| `mktime` `tm_yday` 0 → 1, `tm_isdst` -1 → -2 | `mktime` ignores the day of the year, and every negative `tm_isdst` means "find out". |

### M3a, NetFlow v5 (December 2026)

585 mutants in `_netflow/` (parser, uptime clock, sequence tracking,
decoder) and `_config.py` (NetFlow filter and payload checks); the other
modules left out via `do_not_mutate`. 539 killed in the first run, 40 of
the 46 survivors on recheck against the full suite. Of the 6 left:

| Where | Outcome |
|---|---|
| `NetFlowFilter.validate` sorts with `key=None` | Killed by a new test: versions of mixed types. |
| Port bounds 1 and 65535, field of the single-string `sources` error (4) | Killed by `tests/test_config_details.py` from the M1 part 2 run. |
| `ListenerSpec.__post_init__` `and` → `or` | Equivalent: a value that is not a string is either refused by the enum or is already the enum member. |

The NetFlow modules themselves have no surviving mutant.

### M3b, NetFlow v9 and IPFIX (December 2026)

919 mutants in `_netflow/ipfix.py` and `_netflow/decoder.py`, after the
review fixes; the other modules left out via `do_not_mutate` (and
`also_copy = ["scripts/", "tools/"]`, which the benchmark test needs).
The embedded netflume and the element table were not mutated. 867 killed
in the first run; all 52 survivors also survived the full suite. Tests
were added for the real gaps (`tests/test_netflow_ipfix_details.py`):
an IPFIX message of only its header, an empty set at the end, padding in
the export, two-byte datagrams, the clock tolerance exactly, v9 numbering
by exports, a sequence per observation domain and per v5 engine, options
records counted in IPFIX sequence numbers, uptime times moved for a
clock that is off, sampling rates as whole numbers and an interval of an
unusual length, `selectorId` as the sampler, and the template import:
an entry left out does not stop the rest, a template exactly a day old,
the time a template was sent kept, a full store, a known domain when all
domains are used, element 0 and 0x7FFF, and 64 fields.

After that, 898 killed (98 %). The 21 that survive are equivalent:

| Where | Why no test can tell |
|---|---|
| `cast(...)` with another type (11) | `cast` does nothing at run time. |
| `_Store.now` initial `0.0` → `None`/`1.0` | Every path that stores a template sets it first. |
| `seen.pop(key, None)` → `seen.pop(key)`; `seen.get(key, now)` → no or `None` default | Every stored template has an entry in `seen`. |
| `popitem(last=False)` → `last=None` | `None` is false as well. |
| Import refuses no fields with `0 <=`; a field of length 0 with bound 1 | The store refuses both anyway. |
| Version read from one byte (`or True`), version `0` → `1` for short data | Both versions are unsupported, and short data is refused as malformed either way. |

### M2, SFOS parser (December 2026)

Mutants in `_sophos/tokenize.py`, `_sophos/parser.py` and `parsers.py`;
everything else left out via `do_not_mutate` (with
`also_copy = ["scripts/", "tools/"]`). The first run (410 mutants) left
42 survivors (87 %). Most were in the character-by-character scan, which
the real lines never reach: they all take the regex fast path. Tests were
added that force the scan (a quote inside a value makes any line take
it): single and double spaces after bare values, one-letter keys, quotes
at the edge of a value, the limits on that path, line ends of every
length, three leading spaces, the exact error messages, and the largest
`log_occurrence`. The explicit 24-hour offset check went, since
`timezone()` refuses such an offset anyway.

The review then changed the quote rule (no escaping; a quote ends a
value only at the line end or before spaces and the next `key=`) and
added the `Parser` class. The second run had 394 mutants: 370 killed or
timed out (94 %) after tests for an opening quote followed by
` key=`, a line ending in `X`, and the exact `Parser` error. The 24 that
survive are equivalent:

| Where | Why no test can tell |
|---|---|
| Fast path off (`plain = None`), `fullmatch` from another position or to the end of the text, `_plain` handing exactly 256 fields to the scan | The scan gives the same result; only the speed differs, which `scripts/bench.py` guards (`sfos_tokenize`). |
| `find` and `match` without the `end` bound (7) | Only spaces, tabs, CR, LF and NUL lie beyond `end`; none is a quote, a key character, or a space after which a key could start. |
| `close < 0` → `<= 0`/`< 1`, `space < 0` → `<= 0`/`< 1` | A value starts at offset 2 or later, so neither is ever found at 0. |
| `close + 1` → `+ 2` | The closing quote is followed by a space or the end; skipping one space changes nothing. |
| `after < end` → `<=` (2) | Spaces right before `end` are cut off with the line end, so the loop stops before `end`. |
| `log_id[7:12]` → `[7:13]`, `log_occurrence` default `""` → `"XXXX"`, `0 < len` → `0 <=` | The length is checked first; neither default is a number. |
| `Parser.__init__` storing `None` as name or function (2) | The built-in parsers are made at import, before mutmut switches the mutant on. |
| `astimezone(UTC)` → `astimezone(None)` in `_usable` | It only probes for `OverflowError`; the local zone of the test machine (UTC) overflows at the same dates. |

## Silence detection and FlowAggregator (December 2026)

502 mutants in `_aggregate.py` and `_health.py`, after the review fixes
of the silence and aggregator round; everything else left out via
`do_not_mutate` (with `also_copy = ["scripts/", "tools/"]`). 453 killed
or timed out in the first run (91 %). Tests were added for the real gaps
(`tests/test_aggregate.py`, `tests/test_health.py`): health counters
taken as differences when the earlier sample is not zero (all lost, all
batches raising, every problem amount), the defaults, the largest
allowed table and the exact configuration errors, `top_*(0)`, local
networks at their exact prefix (IPv4 and IPv6), a sampling rate of 2,
every host value summed exactly, ties ranked by flows, and folding by
bytes in both directions (hosts) and by bytes rather than packets
(pairs), twice in a row. The 4 that survive are equivalent:

| Where | Why no test can tell |
|---|---|
| `_LocalNetworks` mask `(1 << bits) - 1` → `(1 >> bits) - 1` or `(2 << bits) - 1` | Both only change bits above the address width; an address has none. |
| `limit_width=False` → `None` | Both are false. |
| `rate > 1` → `rate >= 1` | Multiplying by a rate of 1 changes nothing. |

## 0.5.0 (December 2026)

1,210 mutants in `_aggregate.py`, `_exporters.py`, `_names.py` and
`_syslog/pri.py`, the modules the 0.5.0 round changed most; everything
else left out via `do_not_mutate` (with `also_copy = ["scripts/",
"tools/"]`). Under mutmut, `tests/test_build_release_body.py` (it reads
the release notes and git) has to be ignored, and
`test_an_ipv6_network_narrower_than_the_prefix_is_refused` deselected:
mutmut's wrapper consumes its one-shot iterator before the aggregator
reads it. The mutants that only that test can kill were checked by
applying each to a copy of the source and running it.

The first run killed 1,131 (93 %). Of the 79 survivors, 6 died on a
recheck against the full test files. Tests were added for the real gaps
(`tests/test_aggregate.py`, `tests/test_exporters.py`): every exporter
counter adding up over several exports and refusals, decode time and
delay averaged and rounded, a refused exporter's first and last sighting,
folded pairs and ports summed exactly (bytes, packets, flows, also of
pairs with several flows), `other_ports` empty without `by_port`,
interface sums with one index missing, ties in bytes broken by flows for
protocols, pairs, networks and network pairs, the protocol of unaddressed
flows, a window shorter than a second, the exact `ipv6_prefix` refusal
text, and wide networks with `ipv6_prefix`. The 19 that survive are
equivalent:

| Where | Why no test can tell |
|---|---|
| `_mask`: `1 << bits` → `1 >> bits` or `2 << bits` | Only bits below `bits` are ever compared; the high part of the mask never meets an address bit. |
| `limit_width=False` → `None` (3), `field` → `None` in `_refuse_narrower` | `None` is false as well; an invalid network is refused by `_NamedNetworks` or the allowlist before, with the right field. |
| `_Ipv6Prefix` memo lookups and stores (3) | The memo only saves work; a miss computes the same prefix. |
| `zip(..., strict=True)` → `False`, `None` or left out (3) | Both sides are the same five tuples. |
| `rate > 1` → `rate >= 1` | Multiplying by a rate of 1 changes nothing. |
| `_fold_pairs` with `by_port or True` | Without `by_port`, the key's port is always `None`, so nothing reaches `other_ports`. |
| `popitem(last=False)` → `last=None` | `None` is false as well. |
| `seconds * 1e6` → `* 1000001.0` | The difference vanishes in the rounding to one decimal. |
| `find(b">", 1, 5)` start `1` → `None` or `2` | Byte 0 is `<`, and a PRI has at least one digit. |

## Review 3 (December 2026)

The modules review 3 changed: `_aggregate.py`, `_health.py`,
`_netflow/ipfix.py`, `_netflow/sequence.py` and `_syslog/framing.py`,
2,734 mutants. `test_an_ipv6_network_narrower_than_the_prefix_is_refused`
no longer passes a one-shot iterator as a parameter (it now builds it per
run), so mutmut's clean run passes without deselecting it.

The first four modules: 2,409 mutants, 89 survived the tests of their
module. Tests were added for the real gaps
(`tests/test_aggregate.py`, `tests/test_health.py`,
`tests/test_netflow_sequence.py`, `tests/test_netflow_ipfix_details.py`):
`exporters_sharing` counting only what changed in the window and firing
at one, the single-string refusal text and the field of an invalid
local network under `ipv6_prefix` (the M-0.5.0 table above called that
field mutant equivalent: it is not, for `local_networks`), unaddressed
flows adding up, an address forgetting its oldest domain first, switching
the numbering rule taking `RELEARN_AFTER` exports each time and starting
its counts afresh, `_fill` at a gap's end and past it, v9 and IPFIX
options from one address kept apart, flows without counts not being
totals, each out-of-range time counted (absolute and delta), times
exactly at `MAX_FLOW_TIME_OFFSET` kept, `templates_seen` for a template
sent again, expiry and eviction counters adding up, options exactly
`MAX_OPTIONS_AGE` old kept, and saved templates at the upper edges of
their bounds. One finding in the code: `FlowAggregator._clock` was set
and never read; it is gone.

The 46 that survive are equivalent (and the `_clock` mutant went with the line):

| Where | Why no test can tell |
|---|---|
| `_aggregate`: `_mask`, `limit_width`, the `_Ipv6Prefix` memo, `zip(strict=)`, `rate >= 1`, `_fold_pairs` | As in the 0.5.0 table above (13). |
| `_netflow/ipfix.py`: `cast(...)` targets and the type string of `decode`'s cast (11) | A cast does nothing at run time. |
| `_Store.now` initial value (2) | Set before every read, by `decode` and `import_state`. |
| `_Store._drop` and `export_state`: `seen.pop(key, None)`, `seen.get(key, now)` default (3) | Every stored template has a `seen` entry. |
| `_learn`: `popitem(last=False)` → `None` | `None` is false as well. |
| `_take_time` uptime paths: `out_of_range` → `None` (2) | An uptime time is at most 2^32 ms (49.7 days) from the export, never past `MAX_FLOW_TIME_OFFSET`. |
| `_any_rate`: `1e-9 <= p` → `<` | A probability of 1e-9 is a rate of 10^9, above `MAX_SAMPLING_RATE`: no rate either way. |
| `_template`: `0 < len(specs)` → `0 <=`; `_is_spec`: length `0` → `1` | The template store refuses a template without fields or with a zero-length field anyway. |
| `sequence.stream`: v9 and IPFIX keys swapped (2) | The keys stay distinct; nothing outside the tracker builds them. |
| `observe`: count `0` → `1` after an incomplete export | Both are below 2, which `_rule` and `_learn` treat alike. |
| `_judge`: `unsure = None`; `_remember`: `popitem(last=None)` | `None` is false as well. |
| `_judge`: `+ _HALF` → `- _HALF` | The same modulo 2^32. |
| `_judge`: `0 < ahead` → `0 <=`, `ahead < 0` → `<= 0` or `< 1` (3) | `ahead` is never 0 there: a sequence equal to the expected one returned before. |
| `_learn`: `agreed = 0` → `1` when no rule fits | The next fitting rule differs from the cleared candidate and resets it to 0. |
| `_learn`: `counts[-2:]` → `[-3:]` | Only whether more than one count was seen matters. |

`_syslog/framing.py`: 325 mutants, 75 survived the 11 test files that
use the framer. Tests were added in `tests/test_syslog_framing.py`:
`more` before and after a feed, the message and step limits exactly
(a bad frame is two steps, a separator run one), `skipped` and `cut`
adding up, `finish` after a feed stopped by its limit (a separator or
NUL left at either end, an unfinished frame from `0` to `9`, `:` not a
digit), `finish` while skipping and the state it resets, a last line
exactly at the limit and cut ones counted, a line skip keeping no frame
start without octet counting, octet-counted frames exactly at the limit
and cut ones that arrived whole, a cut frame making the connection
octet-counted, lines exactly at and one past the window, the cut text
keeping its spaces, the first byte (not the second) of a line checked
on an octet-counted connection, resyncs adding up, nothing kept at the
end of a skip without a frame start, and `_could_begin` at each of its
edges. The 24 that survive are equivalent:

| Where | Why no test can tell |
|---|---|
| `_scanned` → `None` or `1` at its resets, and a `None` start for its two `find` calls (9) | `None` searches from 0; a line never ends at its first byte, which a separator run took before. Only the time to rescan changes. |
| `_skip`, `_skip_line`, `_octets` → `None`, also at the reset in `finish` (6) | `None` is false as well, and only ever tested for truth. |
| `find(b" ", 0, ...)` start → `None` or `1`; `head` one byte longer (3) | The first byte is a digit, never the space; six or seven bytes without a space are refused alike. |
| `FramingError` texts (6) | `feed` catches the error and counts a resync; the text is never read. |

## 0.6.0 (December 2026)

The modules 0.6.0 added or changed, whole: `_events.py`, `_repeats.py`,
`_distinct.py`, `_history.py`, `_syslog_aggregate.py`, `_aggregate.py`,
`_sophos/presets.py`, `parsers.py`, `_syslog/rfc3164.py` and
`_netflow/ipfix.py`; 3,769 mutants. `_listener.py` changed in one
function (`_cut_off`), which `tests/test_hub_tcp.py` covers; it was left
out, as its socket tests are slow under mutation.
`tests/test_build_release_body.py` is ignored as for 0.5.0.

The first run killed 3,411; 157 of the rest were "suspicious" (slow
Hypothesis tests of `parse_rfc3164`), not survivors. Against the test
files of their module, 171 more died, 187 survived. Tests were added
for the real gaps (`tests/test_events.py`, `tests/test_repeat_filter.py`,
`tests/test_fan_out.py`, `tests/test_aggregate.py`,
`tests/test_flow_history.py`, `tests/test_syslog_aggregate.py`,
`tests/test_syslog_rfc3164.py`, `tests/test_netflow_template_state.py`):
the default `max_keys`, `window` and history sizes, a group evicted just
as its cooldown ends not counted as cooling, a clock step of exactly
`CLOCK_STEP` being none (rules and repeat filter), the rate limit's
minute and future edges, `prune` at exactly the window and summed over
rules, `_without` cutting the first stand-alone pair of several, the
HyperLogLog estimates pinned for fixed inputs (small and large ints, the
floor above the exact set, both sides of linear counting), one estimated
count marking a host estimated, ports apart per protocol, `top_peers`
ties by flows, folded pairs keeping their flows in the protocol totals,
history flows of both directions and a name ignored for the total, a
window of exactly `max_hosts`, `top` over windows without length and
ties by name, syslog folding by count rather than name or order,
senders ranked by messages, a rate for a window under a second, RFC 3339
offsets in a legacy header, 29 February a year back past a year without
it, exactly 366 days back and 31 days ahead, a year two off read as a
host name, an impossible date with a fraction, the machine's own time
zone playing no part, and a saved zero-length field refused by the
store as on the wire. One finding in the code: `EventDetector._limit`
took a rule it never read; it is gone.

`SyslogAggregator.add` changed after the run (a regression found by the
head-against-base benchmark): its module was mutated again, 330 mutants,
10 survive, all `strict=` and the `time.monotonic` choice below.

The 116 that survive are equivalent, or error texts that are left out
of the reading (35):

| Where | Why no test can tell |
|---|---|
| `zip(..., strict=True)` → `False`, `None` or left out (19) | Both sides always have the same length. |
| `cast(...)` targets and the type string of `decode`'s cast (12) | A cast does nothing at run time. |
| `_aggregate`: `_mask`, `limit_width`, the `_Ipv6Prefix` memo, `rate >= 1`, `_fold_pairs` (11) | As in the 0.5.0 table. |
| `_aggregate.add`: `fan_out or out[6]` | Without `fan_out` the counters are filled but never read: memory, not results. |
| `_distinct`: `_registers = None` at the start; `rank >=`; final `h >> 34`; `estimate <` 2.5 x 256 | Set before use; an equal rank stores the same; the shift only moves bits below the 31st, which a rank of 56 bits rarely reaches; a float estimate is never exactly 640. |
| `_events`: `popitem(last=None)`, `_Group(None)`, `float("-INF")` (3), `count >= 1`, `key_of` with `None`, an unbounded `deque` for an unlimited rule | `None` is false as well; times are cleared on every event, so a deque never holds more than `count`; `-INF` is the same float; a count of 1 keeps one time; `_value(message, None)` is `None`; the deque is never read without a limit. |
| `_history.top`: `rate >=`, `-2.0` | Equal rates store the same; rates are never negative. |
| `_netflow/ipfix.py`: `_Store.now`, `seen` defaults, `popitem(last=None)`, uptime `out_of_range`, `1e-9 <`, saved zero-length fields and empty templates (10) | As in the review 3 table. |
| `_repeats`: `find(..., start + 2)`, `popitem(last=None)`, `_Run.last = None` | A pair contains `=`, so it never recurs one character on; the last time is set by every repeat before a run can end with one. |
| `_syslog/rfc3164.py`: the fast path's year, its sign and upper edge, `classic = None`, `astimezone(None)` (2), a seventh fraction digit (7) | The loop after the fast path finds the same year; the general header pattern reads a classic line too; `astimezone(None)` fails where `UTC` does (year 1 and 9999) and differences of aware times do not depend on it; `fromisoformat` drops digits past six. |
| `_syslog_aggregate`: `time.monotonic` for the default clock | Only the source of the elapsed time changes. |
| `parsers`: `log_id[7:13]`, `0 <= len`, default `"XXXX"` | A log id has exactly 12 digits; neither an empty nor a non-digit string is a count. |

## 0.7.0 (December 2026): the tools

0.7.0 leaves the library unchanged; it adds `asnf-validate --throughput`
(`_throughput.py`, new) and the progress callback in `_cli.listen`. Both
were mutated with mutmut 3.10 in a copy of `tools/`, every other module
in `do_not_mutate`, against the tools' own tests without
`test_commands.py` (it prints to a closed stream under mutmut) and the
other command tests: 514 mutants. The functions of `_cli.py` that 0.7.0
did not change (`check_writable`, `explain_bind_error`, `free_port`,
`settled`, `until`, `run`) are left out of the reading; the command
tests cover them.

The first run left 15 survivors in `listen` and 128 in `_throughput.py`.
New tests in `tools/tests/test_progress.py` and `test_throughput.py`
close the gaps: the console line's exact text with and without the
extra, the elapsed time a callback sees, the last wait being only what
is left, a command cancelled twice stopping at once, listening without
an end until cancelled, the climb going on at exactly nine tenths of the
rate and stopping at the first loss or slow sender, the names and facts
of both verdicts from `check_throughput`, the loop lateness in
milliseconds, and the reason given without an interpreter.

What survives is equivalent:

| Where | Why no test can tell |
|---|---|
| `listen`: `<=` for `<` on the elapsed time | Equal floats from two `monotonic()` calls do not occur. |
| `climb`, `best`, `_judge`: `>=` / `<` for `>` / `<=` on `TOLERANCE` | `1 - delivered / sent` is never exactly 0.001 in floating point. |
| `check_throughput`: another kind name for `"syslog"` | Every kind other than `"netflow"` is syslog. |
| `netflow_export`: every field value and signed struct codes (24) | Any valid v5 export serves; the values fit both signed and unsigned codes. |
| `_one_rate`: `bind=None`, `timezone`, `parser`, the subscription owner, `-i` for `-I`, the prober's sleep, `settled`'s quiet time and limit, the payload for syslog (23) | Receiving on all addresses or without parsing delivers the same count on loopback; the rest changes only timing or names nobody reads. |

### Input path before 1.1 (December 2026)

The network parsers again, whole, after the faster scanners and records
of 0.x: `_syslog/` (framing, PRI, RFC 3164, RFC 5424, message),
`_sophos/` (tokenizer, parser, gateway) and `_netflow/` (v5, decoder,
IPFIX, sequence), with mutmut 3.10 and every other module in
`do_not_mutate`: 3,419 mutants. 831 were not killed by mutmut's own
choice of tests; rechecked against the parser tests, 170 survived, and
against the whole suite 149.

`tests/test_parser_mutation_gaps.py` closes the real gaps (16 mutants):
a line stays partial after a long key or value even when a later value
is whole; a gateway line without `message` is no gateway; a parsed line
keeps its PRI, raw text and TLS peer; messages no parser read are never
partial; RFC 3164 keeps raw text and peer; a legacy encoding replaces
bytes it does not define instead of raising.

What survives is equivalent or not worth a test:

| Where | Why |
|---|---|
| SFOS tokenizer: searches bounded by `end` or by nothing, `< 0` for `< 1`, `close + 2` | The line's end is only stripped whitespace, so nothing past it matches; a found index is never 0; the character after a closing quote is a space or the end. |
| `_plain`, `_PLAIN_LINE`: the fast path refused | The long way gives the same tokens. |
| `TcpFramer`: scan positions and flags reset to `None` or 1 | Each mode resets them before use. |
| Error and log texts, `cast()` types (about 50) | Not behaviour. |
| v5 flow times: `+ _HALF` for `- _HALF` | Modulo twice the half, both are the same. |
| IPFIX state: `seen_at` default, store's initial `now` | Overwritten before it is read. |

### The other device parsers before 1.4 (December 2026)

`_unifi/`, `_openwrt/`, `_mikrotik/`, `_pf/`, `_cef.py`, `_netfilter.py`
and `_parsed.py`, whole, with mutmut 3.10, every other module in
`do_not_mutate` and only the parsers' own test files: 1,432 mutants, of
which 1,296 were killed in the first run.

mutmut changes functions only. Much of these parsers stands outside of
them, in patterns and tables, so a script of its own changed those: each
entry of a dictionary, set or tuple left out, each alternative and each
optional part of a pattern taken away, each bound of a repetition moved
by one, each `\A` and `\Z` dropped, each number of a rule raised by one.
924 mutants, of which 428 survived: bounds no test came near,
words of a program no test used, and the presets' numbers.

`tests/test_device_parser_limits.py` closes the real gaps: every name at
its longest and one character beyond, every word the programs write,
packets with 256 words and one more, the presets as the docs have them,
and rules that match whole words. Two findings in the MikroTik parser: a
CEF event without a message had an empty `message` field, and a MAC
address was mended anywhere in a text instead of at its start alone. One
alternative of the address pattern repeated another and is gone.

After that 1,340 of 1,420 function mutants and all but 24 of the others
are killed. The functions a last review changed, and those of
`_repeats.py` that make a run's key, were run again: 484 mutants, 445
killed at first. Tests were added for the two real gaps, a verdict that the
event's name contradicts and an ESP packet cut within its options. What
survives is equivalent or not worth a test:

| Where | Why |
|---|---|
| Defaults of `fields.get(name, "")` and `pop(name, "")` | Only compared with values that neither default is, or present in every line that gets there. |
| `zip(strict=)`, `groupdict(default=None)`, error texts | Both sides have the same length; an empty value gives no field; not behaviour. |
| `_cef.header` ("no tests") | Runs at import, before mutmut switches the mutant on; its pattern was changed by the script above. |
| `find` results compared with `<= 0` or `< 1`, `end - 2` for `end + 2`, `rpartition` of an address | Something always stands before the bracket or the quote; the words there are none of the kernel's; the pattern allows one separator. |
| `\A` of a pattern that only `match` or `fullmatch` runs | Both begin at the start anyway. |
| Bounds of 40 characters in dnsmasq's address, one character of a source address, a user of 255 characters behind a service | No address is that long or that short; the whole is bounded by 255 already. |
| Splitting a filterlog line without a limit or at 65 commas, `chain` in MikroTik's `denied_traffic` | The rest is joined again; only a packet has a `rule_description`. |
| `OWN_NAMES`, `dst`, `cnt` | Killed by `tests/test_testing.py` and the real lines, which that run left out. |
