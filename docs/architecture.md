# Architecture

How the parts fit together: devices, this library, and the integrations that
use it. How to call it is in [usage.md](usage.md), how to build it into an
integration in the [integration guide](integration-guide.md).

- [The picture](#the-picture)
- [Who does what](#who-does-what)
- [The way of a message](#the-way-of-a-message)
- [The modules](#the-modules)
- [Rules and their reasons](#rules-and-their-reasons)
- [Adding a network switch or an access point](#adding-a-network-switch-or-an-access-point)

## The picture

Everything on the right runs in one Home Assistant process. The library is
the box in the middle: it opens each port once and hands every integration
what the devices it lists have sent. Several integrations can list the same
device, and each gets all of its data.

```mermaid
flowchart LR
    subgraph devices["Devices on the network"]
        FW["Sophos Firewall"]
        AP["Access points<br/>(OpenWrt)"]
        SW["Network switches, routers,<br/>other firewalls"]
    end

    subgraph ha["Home Assistant process"]
        subgraph lib["aio-syslog-netflow"]
            SYS["Syslog port<br/>UDP, TCP or TLS"]
            NF["NetFlow port<br/>UDP"]
            HUB["Hub: one listener per port,<br/>one subscription per consumer"]
            SYS --> HUB
            NF --> HUB
        end
        SOPHOS["Sophos integration<br/>sophos_firewall"]
        DIAG["Diagnose integration<br/>asnf_diagnose"]
        OTHER["Integrations of access points,<br/>switches and others"]
    end

    FW -- "syslog" --> SYS
    AP -- "syslog" --> SYS
    SW -- "syslog" --> SYS
    FW -- "NetFlow v5" --> NF
    AP -- "NetFlow v9, IPFIX" --> NF
    SW -- "NetFlow v5, v9, IPFIX" --> NF

    HUB -. "the firewall's lines and flows<br/>(in development)" .-> SOPHOS
    HUB -- "batches of its devices" --> DIAG
    HUB -- "batches of its devices" --> OTHER
    SOPHOS <-- "XML API and SNMP,<br/>without the library" --> FW
```

The [Sophos integration](https://github.com/johnnyh1975/ha_sophos_fw) asks
the firewall for its state and changes it over the XML API and SNMP. The
library has no part in that. What the library adds is what the firewall
reports by itself: log lines and flows. That connection (dotted) is in
development and in no release of the integration yet.

## Who does what

| Part | Does | Does not |
|---|---|---|
| Device | Sends syslog or NetFlow to Home Assistant's address | |
| Library | Opens the port, refuses unknown senders, decodes, reads device lines into fields, counts every loss. Offers sums, repeat filter and event rules | Know Home Assistant, store anything, talk to a device, decide what an event means |
| Integration | Says which port and which senders, turns batches into entities, events and repair issues, asks the user | Open sockets of its own or decode datagrams |

The dependency goes one way: an integration imports the library, never the
other way round. So the library also works in any other asyncio program.

## The way of a message

```mermaid
flowchart TD
    A["Datagram or TCP data"] --> B{"Sender listed by<br/>a subscription?"}
    B -- "no" --> X["Dropped and counted,<br/>never decoded"]
    B -- "yes" --> C["Framing<br/>(TCP, TLS: into lines)"]
    C --> D{"Room in the ring?"}
    D -- "UDP: no" --> Y["Dropped and counted"]
    D -- "TCP: no" --> Z["Stops reading until<br/>there is room"]
    D -- "yes" --> E["Decoding in small portions,<br/>so the event loop stays free"]
    E --> F["Syslog: header, then the<br/>subscription's device parser"]
    E --> G["NetFlow: flows, templates,<br/>gaps in the numbering"]
    F --> H["Routing by sender, severity<br/>and NetFlow version"]
    G --> H
    H --> I["Batch to the callback,<br/>at most ten times a second,<br/>earlier when it is full"]
    I --> J["In the integration, if wanted:<br/>EventDetector, RepeatFilter,<br/>SyslogAggregator, FlowAggregator"]
```

The helpers in the last step are plain objects the integration owns and
feeds. The library runs none of them by itself.

## The modules

All under `src/aio_syslog_netflow/`. Names with an underscore are internal
([API stability](api-stability.md)).

| Module | Holds |
|---|---|
| `_hub.py` | The registry: one hub per event loop, one listener per port, the subscription handles |
| `_config.py` | `ListenerSpec` (how a port is opened, shared) and `Subscription` (what one consumer wants) |
| `_listener.py` | One open port, from the socket to the callback. Its docstring has the steps above in detail |
| `_allowlist.py`, `_budget.py`, `_bind.py`, `_kernel.py` | Known senders, bounds on memory and work, opening sockets, datagrams the kernel dropped |
| `_tls.py` | TLS settings and certificates |
| `_syslog/` | Framing, RFC 5424 and RFC 3164 |
| `_netflow/` | NetFlow v5, templates of v9 and IPFIX, sequence numbers |
| `_vendor/netflume/` | The embedded decoder for v9 and IPFIX, changed only through patches |
| `parsers.py` | The device parsers a subscription can name |
| `_sophos/`, `_openwrt/`, `_unifi/`, `_mikrotik/`, `_pf/`, `_linux/`, `_proxmox/` | One device family each: `parser.py` reads lines, the presets hold its summary fields and event rules |
| `_events.py`, `_repeats.py`, `_syslog_aggregate.py`, `_aggregate.py`, `_history.py` | The helpers for the integration |
| `_health.py`, `_exporters.py` | Health of a subscription, what is known of each NetFlow exporter |

Next to the library, in the same repository: the test commands (`tools/`, a
package of their own) and the Diagnose integration
(`custom_components/asnf_diagnose`), which is also a working example.

## Rules and their reasons

| Rule | Reason |
|---|---|
| One listener per port, shared | Two sockets on one port would take each other's datagrams, or the second could not open it at all |
| Equal `ListenerSpec` or a conflict | A second integration must not silently change the port of the first |
| Senders are checked before anything is decoded | A stranger costs one lookup, and faulty input from strangers never reaches a parser |
| Every buffer and table has a bound | The library runs inside somebody's home automation for months ([limits](limits.md)) |
| Every loss is counted | "Nothing happened" and "it got lost" must not look the same |
| Callbacks are plain functions and only buffer | They run in Home Assistant's event loop |
| The parser belongs to the subscription, not to the port | A firewall, an access point and a switch can use one port |
| No runtime dependencies | Nothing that could clash with another integration |
| Received data is a claim | Over UDP anyone on the network can forge a sender ([threat model](threat-model.md)) |

## Adding a network switch or an access point

An integration adds a device with one more subscription. The device sends to
the same port as the others, and nothing changes for them.

### What works

| Device sends | Today |
|---|---|
| Syslog, and there is a parser: OpenWrt, MikroTik, Linux firewalls, UniFi gateways, pfSense, OPNsense, Proxmox VE, Sophos Firewall | Read into fields, with ready-made event rules. Checked on real devices: Sophos Firewall, OpenWrt and Proxmox VE in part. The others follow documentation and published lines |
| Syslog without a parser: most switches, UniFi access points and switches | Arrives with time, host name, program, severity and text. Rules of your own can look into the text |
| NetFlow v5, v9 or IPFIX, from any device | Read into flows. Checked with Sophos Firewall (v5) and softflowd on OpenWrt (v9, IPFIX) |
| sFlow, which many switches send instead of NetFlow | **Not read** |
| SNMP | Not the library's task |

To see what a device really sends, use `asnf-verify-syslog` and
`asnf-verify-netflow` ([tools](../tools/README.md)) or the
[Diagnose integration](diagnose-integration.md). Neither needs any code.

### Syslog

One subscription for each kind of device, because each has one parser. Here
an access point and a switch share port 5140:

```python
import re

import aio_syslog_netflow as asnf

port = asnf.ListenerSpec(asnf.Transport.UDP, 5140)
hub = asnf.get_hub()

# Access points: there is a parser, and it brings its rules.
ap_events = asnf.EventDetector(asnf.parsers.OPENWRT.rules)

def on_ap(batch: asnf.Batch) -> None:
    for event in ap_events.feed(batch):
        print(event.rule, event.key, event.state)

access_points = await hub.subscribe(
    port,
    asnf.Subscription(
        "my_integration.access_points",
        ["192.0.2.2", "192.0.2.3"],
        on_ap,
        parser=asnf.parsers.OPENWRT,
    ),
)

# A switch without a parser: a rule on the text of the line.
link_down = asnf.EventRule(
    "link_down", match={"@msg": re.compile(r"changed state to down")}, cooldown=60
)
switch_events = asnf.EventDetector([link_down])

def on_switch(batch: asnf.Batch) -> None:
    for event in switch_events.feed(batch):
        print(event.rule, event.key)

switch = await hub.subscribe(
    port,
    asnf.Subscription("my_integration.switch", ["192.0.2.4"], on_switch),
)
```

The words in `link_down` are an example. Take them from a line of your
switch.

If the devices send through a syslog relay, `sources` names the relay, and
the devices are told apart by `message.hostname`.

### NetFlow

```python
import aio_syslog_netflow as asnf

totals = {
    exporter: asnf.FlowAggregator(local_networks=["192.0.2.0/24"])
    for exporter in ("192.0.2.1", "192.0.2.2")
}

async def add(exporter: str, version: int) -> asnf.SubscriptionHandle:
    return await asnf.get_hub().subscribe(
        asnf.ListenerSpec(asnf.Transport.UDP, 2055, asnf.Payload.NETFLOW),
        asnf.Subscription(
            f"my_integration.{exporter}",
            [exporter],
            on_flows=totals[exporter].add,
            netflow=asnf.NetFlowFilter([version]),
        ),
    )

firewall = await add("192.0.2.1", 5)
access_point = await add("192.0.2.2", 9)
```

- **Name the version.** Without `netflow=` a subscription gets version 5
  only.
- **Keep one sum per exporter, and never add them.** A connection from a
  phone to the Internet passes the access point and the firewall, and both
  report it. The aggregator sums whatever it is given and does not notice.
- **The devices see different things.** A firewall reports what crosses it.
  Only an access point or a switch can report traffic that stays within one
  network.
- **Keep the templates** of v9 and IPFIX across restarts
  ([integration guide](integration-guide.md#9-netflow-templates-across-restarts)).

### A new parser

Worth it when a device's lines are to become fields and events for everybody.
Parsers are part of the library: a subscription refuses one made elsewhere.

1. Collect real lines, anonymised with `asnf-verify-syslog --dump`, and the
   maker's documentation. Add the source to [references.md](references.md).
2. Write `_<device>/parser.py` and `_<device>/presets.py`. Use the field names
   of the other parsers where they mean the same (`src_ip`, `action`, `event`).
3. Add the object to `parsers.py` (`__all__`, `_NAMES`, `_PARSERS`), and its
   name to `OWN_NAMES` in `_parsed.py` if the parser names fields itself.
4. Add it to `scripts/coverage_floors.json`, to the property tests and to the
   Diagnose integration's `PARSERS`, and write tests from the documentation,
   not from the parser's output ([CONTRIBUTING.md](../CONTRIBUTING.md)).
5. Update the API snapshot, write `docs/<device>.md`, and list the parser in
   the README, in [API stability](api-stability.md) and in the changelog.
   `rules_checked` names only rules that real lines have confirmed.

### In the Sophos integration

Planned, not built yet: for its network picture, the Sophos integration will
also take syslog and NetFlow of network switches and access points through this
library, with one subscription per device as above. The firewall stays the main
source. The others add what it cannot see, such as traffic within one network
and which device is on which access point. The library decodes and sums, the
integration matches addresses to devices, zones and rules. In development so far
is only the firewall's own syslog and NetFlow.

### Several integrations, one device

The integration of an access point or a switch can use the library too and
see the same data at the same time: the Sophos integration for its network
picture, the device's own integration for its entities. The device sends once,
to one address and port.

- Each subscribes for itself, with its own parser, filters and callback. None
  sees or disturbs the other, and one that is removed takes nothing away.
- Both need the same `ListenerSpec`: port, transport, bind address and limits.
  With the defaults only the port has to match. Otherwise the second gets a
  `ListenerConflictError` that names the first.
- Over TLS the certificate files belong to the `ListenerSpec`, so only
  integrations that use the same files can share the port.
- Both run with the one version of the library that Home Assistant has
  installed. So ask for a range, not an exact version
  ([API stability](api-stability.md#depending-on-it)).
- An integration that opens the port by other means cannot share it.
