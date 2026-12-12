"""A minimal integration that uses the library as the integration guide
says: subscribe in async_setup_entry, buffer in the callback, close in
async_unload_entry. The tests in tests_ha drive it with a real Home
Assistant core."""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
from datetime import UTC

from homeassistant.config_entries import ConfigEntry
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import Event, HomeAssistant
from homeassistant.exceptions import ConfigEntryNotReady

import aio_syslog_netflow as asnf

DOMAIN = "asnf_probe"


@dataclass
class Probe:
    """What one config entry holds."""

    handle: asnf.SubscriptionHandle
    messages: collections.deque[asnf.SyslogMessage] = field(
        default_factory=lambda: collections.deque(maxlen=500)
    )
    events: list[asnf.Event] = field(default_factory=list)


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    detector = asnf.EventDetector(
        [asnf.EventRule("three", match={"msg": "fail"}, count=3, within=60)]
    )
    probe: Probe | None = None

    def on_batch(batch: asnf.Batch) -> None:
        # Runs in the event loop: buffer, never block.
        if probe is None:  # a batch before setup finished: none can come
            return
        probe.messages.extend(batch.messages)
        for event in detector.feed(batch):
            probe.events.append(event)
            hass.bus.async_fire(f"{DOMAIN}_event", {"rule": event.rule, "count": event.count})

    try:
        handle = await asnf.get_hub().subscribe(
            asnf.ListenerSpec(asnf.Transport.UDP, entry.data["port"], bind="127.0.0.1"),
            asnf.Subscription(
                f"{DOMAIN}.{entry.entry_id}",
                entry.data["sources"],
                on_batch,
                timezone=UTC,
            ),
        )
    except asnf.PortInUseError as err:
        raise ConfigEntryNotReady(str(err)) from err
    probe = Probe(handle)
    entry.runtime_data = probe

    async def on_stop(event: Event) -> None:
        # Home Assistant does not unload entries when it stops: close
        # here too, so queued messages are delivered and the port freed.
        await handle.close()

    entry.async_on_unload(hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, on_stop))
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    probe: Probe = entry.runtime_data
    await probe.handle.close()
    return True
