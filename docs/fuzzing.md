# Fuzzing

The library reads untrusted network input inside the process that uses
it, such as Home Assistant. Besides the example tests, the corpus and the
property tests ([testing.md](testing.md)), every parser that reads such
input is fuzzed: [Atheris](https://github.com/google/atheris) (libFuzzer
for Python) runs the code with coverage instrumentation and keeps
changing the inputs that reach new branches. It looks for exceptions
other than the documented ones, inputs that take too long (5 seconds),
memory beyond 2 GB, and broken bounds.

## Targets

| target | what goes in | what counts as a finding |
| --- | --- | --- |
| `fuzz/fuzz_syslog.py` | one byte of options, then a stream: decoded as one UDP datagram, and fed in chunks to the TCP framer, each message decoded (RFC 5424, RFC 3164, legacy encodings, control characters) and given to every device parser | any exception but `ParseError` from a device parser; a message over the framer's limit; the framer holding more than one message and its length prefix |
| `fuzz/fuzz_netflow.py` | up to 16 datagrams, each with a two-byte length in front, from two exporters, decoded in order by one decoder, so templates of one datagram apply to the next; then the learned templates exported and imported again | any exception |
| `fuzz/fuzz_template_state.py` | JSON, imported as saved templates, then the corpus datagrams decoded with them | any exception but the documented `ValueError` for data that is not template state at all |

Seeds come from `tests/corpus/`: every syslog line and every line of a
device, and every NetFlow and IPFIX capture.

## Running it

```
pip install -e . "atheris==3.1.0"
python fuzz/fuzz_syslog.py --seeds corpus/syslog
python fuzz/fuzz_syslog.py corpus/syslog -max_total_time=300 -timeout=5
```

`fuzz.yml` runs each target for 60 seconds on every change to `src/` or
`fuzz/`, and for 20 minutes every night, on Python 3.13 and 3.14. A
finding fails the job and uploads the input. Reproduce it with
`python fuzz/fuzz_<target>.py <file>`, add it to the corpus or an example
test, then fix.

## Found so far

Before the first CI run, three minutes per target locally (about
1.3 million inputs) found nothing in the library. The one stop was in the
harness itself: `import_templates` raises `ValueError` for data that is
not template state, as documented, which the template target now allows.
