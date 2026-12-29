"""Removes what the site location lookup of versions before 1.10.4 left behind (TEZ-1069).

The lookup is gone. An upgraded hub can still hold the old switch, two entities and retained messages with the
site's public IP and location. The clean-up runs at every start: it does nothing when there is nothing left, and
it also covers a hub that went back to an older version in between. cloud_client.py clears the cloud broker.
"""
from __future__ import annotations

import logging

from homeassistant.components import mqtt
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er

from .const import DOMAIN, OLD_LOCATION_LOCAL_TOPICS, OLD_LOCATION_OPTION, OLD_LOCATION_SENSORS

_LOGGER = logging.getLogger(__name__)


@callback
def async_remove_leftovers(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Drop the old switch and the two entities. Runs before the update listener is registered (no reload)."""
    if OLD_LOCATION_OPTION in entry.data or OLD_LOCATION_OPTION in entry.options:
        hass.config_entries.async_update_entry(
            entry,
            data={k: v for k, v in entry.data.items() if k != OLD_LOCATION_OPTION},
            options={k: v for k, v in entry.options.items() if k != OLD_LOCATION_OPTION},
        )
    registry = er.async_get(hass)
    for key in OLD_LOCATION_SENSORS:
        entity_id = registry.async_get_entity_id("sensor", DOMAIN, f"{DOMAIN}_{entry.entry_id}_{key}")
        if entity_id:
            registry.async_remove(entity_id)


async def async_clear_local_topics(hass: HomeAssistant, node_id: str) -> None:
    """Clear the retained messages on the local broker. QoS 1: queued if the hub is not connected to it yet."""
    try:
        if not await mqtt.async_wait_for_mqtt_client(hass):
            _LOGGER.debug("Sentinel Link: no local broker, old location topics not cleared")
            return
    except Exception as exc:  # noqa: BLE001
        _LOGGER.debug("Sentinel Link: local broker not ready: %s", exc)
        return
    for topic in OLD_LOCATION_LOCAL_TOPICS:
        try:
            await mqtt.async_publish(hass, topic.format(node_id=node_id), "", qos=1, retain=True)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Sentinel Link: old location topic not cleared: %s", exc)
