# API stability

From version 1.0 the library follows [Semantic Versioning](https://semver.org/):
an update within 1.x does not break code that uses the public API as
described here. Minor versions only add; anything that removes, renames
or changes the meaning of a stable part waits for 2.0 and is named in
the [changelog](../CHANGELOG.md).

Before 1.0 (versions 0.x) any release may still change the API, and the
changelog says so.

## What is public

The public API is every name in `__all__` of `aio_syslog_netflow` and of
`aio_syslog_netflow.parsers`. Both are recorded in
[tests/api/public_api.txt](../tests/api/public_api.txt), and a test fails
when either changes, so no change to them goes unnoticed.

Everything else is internal: modules whose name starts with an
underscore, names that start with one, and names those modules define
but the package does not export. Internal parts may change in any
release.

## What stays stable in 1.x

| Area | Stable (a minor version may add, never remove or rename) |
| --- | --- |
| Names | Every name in `__all__` of the package and of `parsers` |
| Classes | Field names and field types of the data classes; enum members and their values; public methods, properties and their parameters |
| Counters | The keys of `stats()` (hub, listener and subscription), the codes of `HealthProblem` and the fields of `ExporterStats`. New keys and codes may be added, so read them with `.get()` and ignore codes you do not know |
| Stored data | The format `export_templates()` writes. It carries a version number; `import_templates()` keeps reading the versions written by earlier 1.x releases, or rejects them with `ConfigError`, never misreads them |
| Sophos | The attributes of `parsers.SOPHOS_SFOS` (`fields`, `repeat_ignore`, `rules`, `rules_checked`), the names of its event rules (see [Sophos](sophos.md#presets-summaries-repeats-and-events)) and the fields of `SfosLogId` |
| Behaviour | Limits (see [limits](limits.md)) are only raised, never lowered. Defaults (of `Subscription`, `ListenerSpec`, `TlsSettings` and the rest) change only with a major version |

A value that is documented as one of a fixed set stays within that set:
`ExporterStats.numbering` is `"flows"`, `"exports"` or `None`, the
health status is one of `HealthStatus`.

## What is not promised

| Area | Not promised |
| --- | --- |
| Internal modules | Anything under an underscore, see above |
| Construction | Objects the library makes for you: `Hub` (use `get_hub()`), `SubscriptionHandle` (from `subscribe()`), `FlowWindow` and `SyslogWindow` (from the summaries), `Parser` (use the instances in `parsers`) and the `_extra` argument of `FlowRecord`. Their types are public for annotations; how they are constructed is not |
| Diagnostics | The shape of `Hub.listeners()`, which exists for diagnostics |
| Sophos matching | Which lines a preset matches. Presets follow the Sophos syslog guides, and a new firmware may move a message to another log type or component; the preset follows it |
| Texts | Error messages and log messages, including the `message` of `ConfigError` (its `field` stays stable) |
| Helpers for the library | `Subscription.check_payload()`, `Subscription.wants()`, `TlsSettings.files()` and `TlsSettings.trust_files()` are public because other parts of the library call them. They are not meant for consumers and may change. `validate()` is meant for consumers, for checking settings before opening a port, and stays stable |

## Types

Arguments accept what the signatures say. `max_severity` takes a
`Severity` or a plain int from 0 to 7, in `Subscription` and in
`EventRule`; both store it as a `Severity`, which compares like an int.

## Python versions

1.x supports the Python versions in `requires-python` of
`pyproject.toml`. Dropping a Python version that has reached its end of
life is not a breaking change; it is named in the changelog.
