# API stability

From version 1.0 the library follows [Semantic Versioning](https://semver.org/):
an update within 1.x does not break code that uses the public API as
described here. Minor versions add; anything that removes, renames or
changes the meaning of a stable part waits for 2.0 and is named in the
[changelog](../CHANGELOG.md).

Before 1.0.0 (versions 0.x, betas and release candidates) any release
may still change the API, and the changelog says so.

## Depending on it

From 1.0, ask for a range, not an exact version:

```json
"requirements": ["aio-syslog-netflow>=1.2,<2"]
```

with the lower bound at the first release that has everything you use.
Several Home Assistant integrations share one process, and they share
the library's listeners through one hub. Exact pins in two integrations
that name different versions cannot both be installed; a range lets the
newest 1.x serve all of them, which this page promises is safe.

Pre-releases of a later version (a beta or a release candidate) may
still change what they add; pin one exactly if you try it.

## What is public

The public API is every name in `__all__` of `aio_syslog_netflow`, of
`aio_syslog_netflow.parsers` and of `aio_syslog_netflow.testing`, with their documented fields, methods,
properties and parameters. Most of it is recorded in
[tests/api/public_api.txt](../tests/api/public_api.txt): names,
signatures, data class fields with types and defaults, enum members,
error attributes and special methods (`len()`, iteration, `match`,
whether a class is hashable). A test fails when any of that changes, so
no change goes unnoticed in review. The snapshot does not see behaviour,
docstrings or the keys inside returned dicts; for those this page and
the documentation are the promise.

Everything else is internal: modules whose name starts with an
underscore, names that start with one (also methods and attributes of
public classes), and names those modules define but the package does
not export. Internal parts may change in any release. The errors live
in `aio_syslog_netflow.errors`, which is public; `ParseError` is only
there, not in the package's `__all__`.

## What stays stable in 1.x

| Area | Stable |
| --- | --- |
| Names | Every name in `__all__` of the package, of `parsers` and of `testing` |
| Signatures | Parameters keep their names, kinds and defaults. Optional settings are keyword-only (`ListenerSpec` from `bind`, `EventRule` from `match`, `TlsSettings` from `min_version`, `Subscription` from `on_flows`), so new ones can be added anywhere |
| Data classes | Field names and types. A minor version may add fields, always last and with a default, so positional construction of the result types (`SyslogMessage`, `FlowRecord`, `Batch`, ...) keeps working; build them with keywords to be safe |
| Types | A parameter type may only widen (accept more), a return or field type may only narrow (give less). Making a field `None`-able, or a return a union, is breaking |
| Enums | Members and their values stay. Enums may gain members, so a `match` over one needs a default case: `Facility`, `Severity`, `Transport`, `Payload`, `Protocol`, `HealthStatus`, `HealthProblem`, `LossReason`, `Numbering`, `TlsVersion`. `parsers.SfosFormat` is a closed set (`standard`, `legacy`): a third format would be a major version |
| Errors | Each call raises the error classes the documentation names for it, or subclasses of them. New subclasses may appear (as `TlsError` is a `ConfigError`), so catch the documented class. `field` of `ConfigError`, `owners` of `ListenerConflictError` and `port` of the bind errors stay |
| Counters | These keys of `handle.stats()`: in `"subscription"` `delivered`, `filtered`, `pending`, `batches`, `callback_errors`, `discarded_on_close`, `senders_not_tracked`; in `"listener"` `rx_datagrams`, `rx_bytes`, `rejected_acl` and the `LossReason` values that apply to the port (syslog: `oversize`, `framing_errors`, `truncated`, `tls_on_plain_port`, `ring_overflow`, `kernel_drops`, `internal_errors`; NetFlow: `oversize`, `malformed`, `unsupported_version`, `ring_overflow`, `kernel_drops`, `internal_errors`), for NetFlow also `flows`, `flows_missing` and `exports_missing`. Values are int, except `kernel_drops`, which is `None` where the kernel's count cannot be read (TCP and TLS ports, systems other than Linux). Other keys exist for diagnostics and may change or go. Read every key with `.get()` |
| Losses | `Batch.losses` and `FlowBatch.losses` use only `LossReason` values as keys. New reasons may be added |
| Health | The meaning of the statuses: `ok` (nothing wrong in about the last five minutes), `degraded` (something was lost or refused, but data gets through), `failing` (nothing gets through, the callback fails every time, the handle is closed, or `silent_after` passed). Problem codes stay; new ones may be added, so ignore codes you do not know. The window length and the thresholds behind each problem may be tuned |
| Flow records | The fields of `FlowRecord`. `extra` holds what a NetFlow v9 or IPFIX template carried beyond them, keyed by IANA element name (`ie<id>` for an element the library has no name for, `e<enterprise number>.<id>` for an enterprise element); its values are `ExtraValue` (int, float or str). The IANA names stay. Not promised: an element that later becomes a `FlowRecord` field leaves `extra` (it is then in the field), and an `ie<id>` key turns into the IANA name once the library knows it; both are named in the changelog. Read `extra` with `.get()` |
| Field names | In `EventRule` and `SyslogAggregator`, a plain name means a parsed field (`message.fields`), a name with `@` the message's own attribute (`@source`, `@hostname`, `@app_name`, `@procid`, `@msgid`, `@msg`). Both rules stay |
| Stored data | The format `export_templates()` writes carries a version. `import_templates()` reads every format an earlier 1.x wrote; a format from a newer version than its own is skipped (it returns 0), never misread. Malformed data raises `ValueError` |
| Sophos | The attributes of `parsers.SOPHOS_SFOS` (`summary_fields`, `repeat_ignore`, `rules`, `rules_checked`, `rule()`), the names of its event rules, which of them follow a state (`gateway_status`) (see [Sophos](sophos.md#presets-summaries-repeats-and-events)) and the fields of `SfosLogId`. Legacy lines keep being renamed to the standard field names |
| pfSense and OPNsense | The attributes of `parsers.PF_FILTERLOG` and `parsers.PF_FIREWALL`, the names of their event rules, which of them follow a state (`gateway_status`, `vpn_tunnel`, `ha_status`, `interface_status`) and the field names and `event` values in [pf.md](pf.md). `PF_FIREWALL` may read further lines later, with `event` values of their own. Not checked on a device yet: if real lines show that a value was read wrongly, correcting it is a bug fix |
| UniFi | The attributes of `parsers.UNIFI`, the names of its event rules, which of them follow a state (`internet_status`, `device_status`, `vpn_client`, `wifi_client`, `wired_client`) and the field names the library gives, listed in [unifi.md](unifi.md). UniFi's own keys (`UNIFI...`) are passed on as sent and change with its versions. Not checked on a device yet: correcting a value read wrongly is a bug fix |
| OpenWrt | The attributes of `parsers.OPENWRT`, the names of its event rules, which of them follow a state (`wifi_client`, `interface_status`, `wan_status`, `vpn_tunnel`) and the field names and `event` values in [openwrt.md](openwrt.md). `event` as a program writes it (`AP-STA-CONNECTED`, `DHCPACK`), the pairs behind it and `message` are passed on as sent. Lines the parser does not read today may be read later. Only Wi-Fi, web logins and SSH logins are checked on a device yet: correcting a value read wrongly is a bug fix |
| MikroTik | The attributes of `parsers.MIKROTIK`, the names of its event rules, which of them follow a state (`interface_status`, `wifi_client`, `vpn_client`) and the field names and `event` values in [mikrotik.md](mikrotik.md). `topics`, `message` and keys of its CEF format not named there are passed on as sent. An entry that has only `topics` and `message` today may be read further later. Not checked on a device yet: correcting a value read wrongly is a bug fix |
| Linux firewalls | The attributes of `parsers.LINUX_FIREWALL`, the names of its event rules, which of them follow a state (`vpn_tunnel`, `interface_status`, `ha_status`) and the field names and `event` values in [linux-firewall.md](linux-firewall.md). Further prefixes may give an `action` later, and further lines may be read. Not checked on a device yet: correcting a value read wrongly is a bug fix |
| Proxmox VE | The attributes of `parsers.PROXMOX`, the names of its event rules, which of them follow a state (`disk_problem`, `interface_status`, `zfs_status`) and the field names and `event` values in [proxmox.md](proxmox.md). Further lines may be read later. Checked on a host in part: correcting a value read wrongly is a bug fix |
| Event rules of the parsers | A rule's name, its key and whether it follows a state stay, in a minor version too. **A parser may gain rules in a minor version**, so an `EventDetector` with all of its `rules` may give events with names you do not know: ignore them, or pass the rules you want. Two rules of one name are refused: if you add your own, take the parser's without those names ([usage.md](usage.md#rules-of-a-parser-and-your-own)) |
| Limits | Limits (see [limits](limits.md)) are only raised, never lowered. Defaults of `Subscription`, `ListenerSpec`, `TlsSettings` and the rest change only with a major version |

## What is not promised

| Area | Not promised |
| --- | --- |
| Internal parts | Anything under an underscore, see above |
| Construction | Objects the library makes for you: `Hub` (use `get_hub()`), `SubscriptionHandle` (from `subscribe()`), `FlowWindow` and `SyslogWindow` (from `detach()` of the aggregators), `Parser` (use the instances in `parsers`). All of them refuse direct construction. Their types are public for annotations; how they are constructed is not |
| Sophos matching | Which lines a preset matches and which fields its summary shows. Presets follow the Sophos syslog guides; a new firmware may move a message to another log type or component, and the preset follows it. Presets may gain rules and summary fields |
| Timing | When a batch is delivered, how many messages it holds and how batches split, or the order of messages from different senders. Promised is only that nothing is dropped without being counted in `losses` or `stats()` |
| Pickling | Records and batches can be pickled, for passing them to another process of the same version. The pickled form is not a storage format and may change in any release |
| Texts | Error messages and log messages, including the `message` of `ConfigError` (its `field` stays) |
| Diagnostics | `Hub.listeners()` and `ListenerInfo` exist for diagnostics. Their fields are typed and kept, but a minor version may add fields |
| Development tools | The tools distribution (`aio-syslog-netflow-tools`), the commands, the scripts and the Home Assistant diagnose integration follow their own needs. Their output is for people, not for parsing |

## Deprecation

A part that is going away first warns: for at least one minor release it
keeps working and raises a `DeprecationWarning` that names the
replacement, and the changelog lists it under "Deprecated". It is
removed only in the next major version. Behaviour that is plainly wrong
(a bug, a security problem) may be fixed in a minor or patch release
without that period; the changelog says so.

## Python versions

1.x supports the Python versions in `requires-python` of
`pyproject.toml`, at release time 3.13 and 3.14, and is tested on each.
A new Python version is added in a minor release. Dropping a Python
version that has reached its end of life, or that Home Assistant no
longer supports, is not a breaking change; it is named in the
changelog.
