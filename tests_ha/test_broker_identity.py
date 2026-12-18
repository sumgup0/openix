"""New purifiers join only through a pairing window; a removed purifier cannot re-add itself."""

from __future__ import annotations

import asyncio

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from custom_components.openix import async_remove_config_entry_device
from custom_components.openix.hub import OpenixHub

from openix_harness import DEVICE_ID, FakePurifier, wait_for


async def test_unknown_purifier_cannot_join_while_the_pairing_window_is_closed(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier
) -> None:
    assert not hub.pairing_active
    await purifier.connect(announce=False)
    await wait_for(lambda: not purifier.connected, message="broker closed the session")
    await hass.async_block_till_done()
    assert DEVICE_ID not in hub.devices
    assert dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id) == []


async def test_unknown_purifier_joins_while_the_pairing_window_is_open(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.connect()
        await purifier.report()
        await wait_for(lambda: DEVICE_ID in hub.devices and hub.devices[DEVICE_ID].has_status)
        await hass.async_block_till_done()
    finally:
        await hub.async_stop_pairing()
    assert len(dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id)) == 1
    assert purifier.connected


async def test_removed_purifier_needs_a_pairing_window_to_come_back(
    hass: HomeAssistant, config_entry, hub: OpenixHub, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    registry = dr.async_get(hass)
    (device,) = dr.async_entries_for_config_entry(registry, config_entry.entry_id)
    connected_id = entities.id("binary_sensor", "connected")
    await purifier.drop()
    await wait_for(lambda: hass.states.get(connected_id).state == "off")
    assert await async_remove_config_entry_device(hass, config_entry, device) is True
    registry.async_remove_device(device.id)
    await hass.async_block_till_done()

    # Its old certificate alone no longer brings it back
    await purifier.connect(announce=False)
    await wait_for(lambda: not purifier.connected, message="broker closed the session")
    await asyncio.sleep(0.05)
    await hass.async_block_till_done()
    assert DEVICE_ID not in hub.devices
    assert dr.async_entries_for_config_entry(registry, config_entry.entry_id) == []

    await hub.async_start_pairing()
    try:
        await purifier.connect()
        await purifier.report()
        await wait_for(lambda: DEVICE_ID in hub.devices and hub.devices[DEVICE_ID].has_status)
        await hass.async_block_till_done()
    finally:
        await hub.async_stop_pairing()
    assert len(dr.async_entries_for_config_entry(registry, config_entry.entry_id)) == 1
