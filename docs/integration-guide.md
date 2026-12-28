# Integration guide

How to build syslog or NetFlow reception into an integration, written for
Home Assistant and true for any long-running asyncio application. Each
section names the API it uses; [usage.md](usage.md) has the details.

- [1. Depend on it](#1-depend-on-it)
- [2. Subscribe on setup, close on unload](#2-subscribe-on-setup-close-on-unload)
- [3. The configuration flow](#3-the-configuration-flow)
- [4. Sharing a port with other integrations](#4-sharing-a-port-with-other-integrations)
- [5. The callback](#5-the-callback)
- [6. Changing options](#6-changing-options)
- [7. Health and repair issues](#7-health-and-repair-issues)
- [8. Diagnostics](#8-diagnostics)
- [9. NetFlow templates across restarts](#9-netflow-templates-across-restarts)
- [10. Security checklist](#10-security-checklist)
- [11. Testing your integration](#11-testing-your-integration)

## 1. Depend on it

Ask for a range, with the lower bound at the first release that has
what you use:

```json
"requirements": ["aio-syslog-netflow>=1.0,<2"]
```

Within 1.x the API stays compatible. Several
integrations in one Home Assistant share the library and its ports, and
exact pins that differ cannot be installed together; see
[API stability](api-stability.md#depending-on-it).

Do not list `aio-syslog-netflow-tools`: the commands are for people
testing their device, not for Home Assistant. The library has no runtime
dependencies, so it cannot clash with another integration's.

## 2. Subscribe on setup, close on unload

```python
import aio_syslog_netflow as asnf


async def async_setup_entry(hass, entry):
    receiver = Receiver()  # your own object: buffers, counters, listeners
    handle = await asnf.get_hub().subscribe(
        asnf.ListenerSpec(
            asnf.Transport.UDP,
            entry.data["port"],
            bind=entry.data.get("bind"),  # None: every address
        ),
        asnf.Subscription(
            f"{DOMAIN}.{entry.entry_id}",
            [entry.data["device_address"]],
            receiver.on_batch,
            silent_after=600,
        ),
    )
    entry.runtime_data = Data(handle=handle, receiver=receiver)

    async def on_stop(event):
        await handle.close()

    # Home Assistant does not unload entries when it stops.
    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop))
    return True


async def async_unload_entry(hass, entry):
    await entry.runtime_data.handle.close()
    return True
```

- Call `get_hub()` inside the event loop. There is one hub per loop, so
  every integration in the process shares it.
- `owner` names the subscription in statistics and in conflicts. Make it
  the domain plus the entry, so the user can tell which entry it is.
- Close every handle on unload, and await it, so the port is free
  before a reload binds it again. An open handle keeps its port bound until
  the process ends, and the last handle on a port releases it.
  `close()` delivers what is still queued first.
- Close on `EVENT_HOMEASSISTANT_STOP` as well: Home Assistant does not
  unload config entries when it stops, so without it the last batch is
  never delivered and TCP or TLS senders see no orderly close. A second
  `close()` after an unload does nothing.

## 3. The configuration flow

Ask for the port, the sender addresses and, where the host has several
networks, the bind address (advice 1 of the
[threat model](threat-model.md#advice-for-consumers)). Ask for the
senders on their own: `sources` takes addresses and networks, not host
names, and a device may send syslog from another interface than the one
its web interface or API answers on, so do not reuse the host name the
user gave for the API. Usual ports: 5140
for syslog over UDP or TCP (514 needs root), 6514 for syslog over TLS,
2055 for NetFlow. `ListenerSpec(...).privileged` tells you before binding
whether a port usually needs root.

`validate()` of `ListenerSpec` and `Subscription` checks every value
without touching a port or a file; `subscribe()` checks them again,
reads the certificate files and binds the port. Building them alone
checks nothing. The errors map to the form:

| Error | Meaning | Show it as |
|---|---|---|
| `ConfigError` | A value is invalid; `field` names it | An error on that field |
| `TlsError` (a `ConfigError`) | A certificate, key, CA or CRL file cannot be read or used; `field` names the setting | An error on that field; at startup retry later (`ConfigEntryNotReady`), the file may still be on its way |
| `PortInUseError` | Another program holds the port, for example rsyslog or another syslog integration that does not use this library | "Port in use", with the port |
| `PermissionDeniedError` | The port needs root | Suggest a port above 1023 |
| `AddressNotAvailableError` | The bind address is not one of this host's | An error on the bind address |
| `ListenerConflictError` | An integration in this process uses the port with other settings; `owners` names it | "Used by …", with the owners |

Two more say the calling code is wrong, not the settings:
`PayloadError` (a `TypeError`) for a call that does not fit the port,
such as `exporters()` on a syslog port, and `SubscriptionClosedError`
(a `RuntimeError`) for `update()` or `import_templates()` on a closed
handle. Reading `stats()`, `health()`, `last_seen()`, `clock_offsets()`,
`exporters()` and `export_templates()` still works after closing and
gives the last state.

All derive from `AioSyslogNetflowError`, so one `except` catches the rest.

Call `validate()` on both to check the values. Whether the certificate
files can be used (`TlsError`) and whether the port can be bound shows
only by subscribing. If you test that from the configuration
flow, subscribe and close at once, and keep in mind that it binds the
real port: while your own entry is running on it (reconfiguring), the
test shares that listener, or raises `ListenerConflictError` naming your
own integration when the settings differ. Skip the bind test in that
case, or treat your own name in `owners` as "in use by this entry".

## 4. Sharing a port with other integrations

Two integrations that subscribe with an equal `ListenerSpec` (transport,
port, payload, bind, TLS settings, limits) share one socket. Each
receives only the senders its own `sources` accept, so the user
configures the device and its firewall once. A different `ListenerSpec`
for a port in use raises `ListenerConflictError`. So keep your defaults
at the library's defaults (no `max_message`, no `max_connections`)
unless the user changes them, and let the user change the bind address,
not a fixed one in your code.

## 5. The callback

The callback is a plain function, never awaited, run in the event loop.
`on_batch` gets a `Batch` (syslog), `on_flows` a `FlowBatch` (NetFlow),
at most ten times a second. Count, buffer and return: no I/O, no waiting, no entity update
per message.

```python
class Receiver:
    def __init__(self) -> None:
        self.recent: collections.deque[asnf.SyslogMessage] = collections.deque(maxlen=500)

    def on_batch(self, batch: asnf.Batch) -> None:
        self.recent.extend(batch.messages)
```

Let a `DataUpdateCoordinator` (or a timer) read the buffer on its own
schedule. An exception in the callback is counted
(`callback_errors`) and does not stop delivery, but it shows in
`health()`.

## 6. Changing options

`handle.update(subscription)` replaces sources, filters and parser
without binding again. The owner cannot change. A change to the
`ListenerSpec` (port, transport, bind, TLS) needs `close()` and a new
`subscribe()`; reloading the config entry does exactly that.

## 7. Health and repair issues

`handle.health()` sums up about the last five minutes: `status` is `ok`,
`degraded` or `failing`, and `problems` maps each `HealthProblem` to a
count. The problem names are stable: use them as translation keys.

- Read it in your coordinator update, not in the callback.
- Raise a repair issue only when a problem lasts over a few updates, and
  delete it when the status is `ok` again. A problem that stops drops out
  of the window by itself.
- A device that stops sending loses nothing, so only `silent_after`
  catches it (`silent`, `sender_silent`). Choose a value above the
  device's usual pause. With a single sender both mean the same
  silence: `silent` when nothing came at all, `sender_silent` when some
  of several senders went quiet; check both. For "last line X minutes
  ago" in the issue text, read `handle.last_seen()`.
- Sophos Firewall over TLS reconnects after Home Assistant restarted
  only at its next 45-minute mark, and the lines in between are lost
  ([sophos-tls.md](sophos-tls.md)). `silent` is the signal to tell the
  user that saving the syslog server on the firewall connects at once.
- `exporters_sharing` means two NetFlow exporting processes send from one
  address with the same observation domain (for example one per
  interface). Tell the user to give each its own observation domain or
  source ID on the device; until then their flows can be decoded wrong.

### Flow views

Use `FlowAggregator` in the event loop (it is not thread-safe): `add()`
in the callback, and close a window in the coordinator update. With
the default table sizes `rotate()` is quick; with large ones, call
`detach()` in the loop and build the summary off it:

```python
window = self._aggregator.detach()
summary = await hass.async_add_executor_job(window.summary)
```

When the user changes the options, build a new aggregator; its settings
are read-only.

### Syslog views and events

The syslog helpers follow the same pattern. They are plain objects, not
thread-safe, fed in the callback:

```python
sfos = asnf.parsers.SOPHOS_SFOS
self._summary = asnf.SyslogAggregator(fields=sfos.summary_fields)
self._repeats = asnf.RepeatFilter(ignore_fields=sfos.repeat_ignore)
self._events = asnf.EventDetector(sfos.rules)

def on_batch(self, batch: asnf.Batch) -> None:
    self._summary.add(batch)  # with the batch's losses
    passed, ended = self._repeats.filter(batch)
    self.recent.extend(passed)
    for event in self._events.feed(batch):
        self.hass.bus.async_fire(
            f"{DOMAIN}_event", {"rule": event.rule, "key": event.key, "count": event.count}
        )
```

- Close a `SyslogAggregator` window in the coordinator update, with
  `detach()` and an executor job when it counts many fields or values
  (a summary of 16 full fields takes a few tenths of a second).
- Call `self._events.due()` in the coordinator update and handle what it
  returns like the events of `feed()`: a change of state that a rule's
  `max_per_minute` held back (a gateway flapping fast) comes from there
  once the rule has room, even if the gateway then stays quiet.
- Call `self._repeats.flush()` and `self._events.prune()` from the
  coordinator update too, not per batch: both walk all their state.
- Fire an event on the bus or update an event entity for each `Event`;
  `max_per_minute` already bounds how many a rule raises. An event is a
  claim about lines a sender could forge (I7 in the threat model): let
  the user decide what it triggers, and prefer rules that need several
  lines before anything acts on its own.
- For Sophos, `sfos.rules_checked` names the rules checked against real
  firewall lines. Offer the others as opt-in until a device report
  confirms them.
- The counters `ambiguous`, `evicted`, `evicted_cooling`, `limited` and `suppressed`
  belong in diagnostics: a rising `evicted_cooling` or `limited` means
  someone sends more matching lines than the rule can follow.

## 8. Diagnostics

`handle.stats()` and `handle.health()` carry no addresses and can go
into diagnostics as they are. `handle.last_seen()` maps sender addresses
to times, and `handle.exporters()` is keyed by exporter address: redact
the addresses, or leave them out. A `FlowSummary` holds addresses too
(pairs, hosts): redact them as well. For a NetFlow device, `exporters()`
gives what a diagnostics page wants per device: versions, flows, losses,
templates, sampling rate, delay and decode time. Message text is the
device's data and never belongs in diagnostics.

## 9. NetFlow templates across restarts

NetFlow v9 and IPFIX need the exporter's templates, which it sends only
every few minutes. Keep them in a `Store` so flows can be read right
after a restart:

```python
handle = await hub.subscribe(spec, subscription)
if saved := await store.async_load():
    handle.import_templates(saved)
...
await store.async_save(handle.export_templates())  # e.g. on unload
```

Save on unload, when Home Assistant stops (it does not unload entries
then), and every few hours in case it ends without stopping. Data that
does not fit a kept template is counted, not read, and the exporter's
next copy then replaces it, so one that became stale while nobody
listened does little harm (the exception is in the
[usage guide](usage.md): a new layout of exactly the same length).
[`custom_components/asnf_diagnose/templates.py`](../custom_components/asnf_diagnose/templates.py)
is a working example.

Keep that file where only Home Assistant can write it (advice 8 of the
threat model). NetFlow v5, which Sophos Firewall exports, has no
templates.

## 10. Security checklist

From the [threat model](threat-model.md#advice-for-consumers):

- List single device addresses, not networks, in `sources`.
- Prefer syslog over TLS with a client CA where the device supports it.
- Treat received data as claims: UDP senders can forge their address.
  Confirm before acting on it, such as blocking a device.
- Set `strip_control=True` for text shown to people, and escape it
  before it goes into HTML or templates.
- Act on events with the same care as on single lines; build large
  summaries with `detach()` off the loop.
- Every limit and what happens when it is reached is in
  [limits.md](limits.md).

## 11. Testing your integration

- The diagnose integration in this repository
  ([custom_components/asnf_diagnose](../custom_components/asnf_diagnose))
  is a working example: its listening entries are built as this guide
  says, and [tests_ha](../tests_ha) tests them with
  `pytest-homeassistant-custom-component` against a real Home Assistant
  core. The tests cover setup and unload, a reload, two entries sharing a
  port, events on the bus, a port taken by another program
  (`ConfigEntryNotReady`), stopping Home Assistant, health as a repair
  issue and the diagnostics download. Sockets are off
  by default in that harness: the `socket_enabled` fixture turns them on.

- Test with real sockets on the loopback interface (`127.0.0.1` as
  sender and `bind`), as the library's own tests do. Port 0 is not
  accepted; pick a free high port.
- `aio_syslog_netflow.testing.message(line, parser=...)` turns a line
  into the message a subscription would receive, parsed the same way,
  for testing rules and callbacks without a socket.
- To test silence and health over time, call
  `testing.advance_clock(handle, seconds)`. Do not freeze time with
  Home Assistant's `freezer` fixture or freezegun: the library measures
  with the monotonic clock, which they do not move, and `freezer` also
  stops the event loop's clock, so nothing arrives any more.
- Use addresses from the documentation ranges (192.0.2.0/24,
  198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) in fixtures.
- Ask users who report a problem to run `asnf-validate` and
  `asnf-verify-syslog` or `asnf-verify-netflow` from
  [aio-syslog-netflow-tools](../tools/README.md): they show whether the
  library works on their machine and what their device really sends.
