"""New purifiers join only with a certificate issued in the current pairing window."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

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


async def test_open_window_alone_does_not_admit_a_certificate_issued_earlier(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.connect(announce=False)  # an older certificate, not issued in this window
        await wait_for(lambda: not purifier.connected, message="broker closed the session")
        await hass.async_block_till_done()
    finally:
        await hub.async_stop_pairing()
    assert DEVICE_ID not in hub.devices
    assert dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id) == []


async def test_purifier_paired_in_the_open_window_joins(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        await purifier.report()
        await wait_for(lambda: DEVICE_ID in hub.devices and hub.devices[DEVICE_ID].has_status)
        await hass.async_block_till_done()
    finally:
        await hub.async_stop_pairing()
    assert len(dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id)) == 1
    assert purifier.connected


async def test_a_pairing_log_entry_does_not_authorize_a_purifier(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        hub._record_pairing_event("info", "text", {"stage": "cert_issued", "mac": purifier.mac})
        await purifier.connect(announce=False)
        await wait_for(lambda: not purifier.connected, message="broker closed the session")
    finally:
        await hub.async_stop_pairing()
    assert DEVICE_ID not in hub.devices
