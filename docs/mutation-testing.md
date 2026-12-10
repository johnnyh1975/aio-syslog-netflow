# Mutation testing

Line and branch coverage say which code the tests run, not whether they
would notice it being wrong. Mutation testing changes the code in small
ways (`<` to `<=`, `+ 1` to `+ 2`, a string to another string) and runs the
tests against each change. A change no test notices, a *surviving mutant*,
marks either a missing test or a change that cannot alter behaviour (an
*equivalent mutant*).

It runs by hand, once per milestone, not in CI: a full run takes minutes
and its result needs reading, not a pass/fail gate.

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

### M3a, NetFlow v5 (December 2026)

585 mutants in `_netflow/` (parser, uptime clock, sequence tracking,
decoder) and `_config.py` (NetFlow filter and payload checks); the other
modules left out via `do_not_mutate`. 539 killed in the first run, 40 of
the 46 survivors on recheck against the full suite. Of the 6 left:

| Where | Outcome |
|---|---|
| `NetFlowFilter.validate` sorts with `key=None` | Killed by a new test: versions of mixed types. |
| Port bounds 1 and 65535, field of the single-string `sources` error (4) | Killed by `tests/test_config_details.py` from the M1 part 2 mutation PR, not yet on this branch. |
| `ListenerSpec.__post_init__` `and` → `or` | Equivalent: a value that is not a string is either refused by the enum or is already the enum member. |

The NetFlow modules themselves have no surviving mutant.
