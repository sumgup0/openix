"""Reconnects, restarts, power outages, device removal and unloading."""

from __future__ import annotations

import asyncio
import time

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from custom_components.openix import async_remove_config_entry_device
from custom_components.openix.const import STATE_STORAGE_KEY
from custom_components.openix.mqtt_server import OpenixCommandError
from custom_components.openix.runtime import get_loaded_hub

from conftest import async_setup_openix
from openix_harness import DEVICE_ID, FakePurifier, wait_for

GRACE_S = 1.0


def _state(hass: HomeAssistant, entity_id: str) -> str:
    return hass.states.get(entity_id).state


async def test_link_loss_shows_disconnected_at_once_and_unavailable_only_after_the_grace_period(
    hass: HomeAssistant, short_grace, online, entities
) -> None:
    short_grace(GRACE_S)
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    fan_id = entities.id("fan", "fan")
    plasma_id = entities.id("switch", "plasmawave")
    connected_id = entities.id("binary_sensor", "connected")

    await purifier.drop()
    dropped_at = time.monotonic()
    await wait_for(lambda: _state(hass, connected_id) == "off", message="connected sensor off")

    # The connection sensor reacts immediately; everything else keeps its last state
    assert time.monotonic() - dropped_at < GRACE_S / 2
    fan = hass.states.get(fan_id)
    assert (fan.state, fan.attributes["percentage"]) == ("on", 75)
    assert _state(hass, plasma_id) == "on"

    await wait_for(lambda: _state(hass, fan_id) == "unavailable", message="fan unavailable")
    assert time.monotonic() - dropped_at >= GRACE_S * 0.8
    assert _state(hass, plasma_id) == "unavailable"
    # The connection sensor is how users see this, so it never goes unavailable itself
    assert _state(hass, connected_id) == "off"


async def test_reconnect_inside_the_grace_period_never_shows_unavailable(
    hass: HomeAssistant, short_grace, online, entities, record_states
) -> None:
    short_grace(GRACE_S)
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    fan_id = entities.id("fan", "fan")
    connected_id = entities.id("binary_sensor", "connected")
    fan_states = record_states(fan_id)

    await purifier.drop()
    dropped_at = time.monotonic()
    await wait_for(lambda: _state(hass, connected_id) == "off")
    # A restart-style reconnect: the unit only says A100 and keeps its settings
    await purifier.connect()
    await wait_for(lambda: _state(hass, connected_id) == "on", message="reconnected")

    # Stay past the moment the original grace period would have expired
    await asyncio.sleep(max(0.0, dropped_at + GRACE_S + 0.4 - time.monotonic()))
    await hass.async_block_till_done()
    fan = hass.states.get(fan_id)
    assert (fan.state, fan.attributes["percentage"]) == ("on", 75)
    assert "unavailable" not in [s.state for s in fan_states]


async def test_saved_state_and_restore_setting_survive_a_restart(
    hass: HomeAssistant, config_entry, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="02", A07="1")
    restore_id = entities.id("switch", "restore_after_power_loss")
    await hass.services.async_call(
        "switch", "turn_off", {"entity_id": restore_id}, blocking=True
    )

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.NOT_LOADED
    assert not purifier.connected

    hub = await async_setup_openix(hass, config_entry)
    await hass.async_block_till_done()

    # The purifier has not reconnected yet: the saved state shows during the startup grace
    fan = hass.states.get(entities.id("fan", "fan"))
    assert (fan.state, fan.attributes["percentage"]) == ("on", 50)
    assert _state(hass, entities.id("switch", "plasmawave")) == "on"
    assert _state(hass, entities.id("sensor", "filter_hours")) == "100"
    assert _state(hass, entities.id("binary_sensor", "connected")) == "off"
    assert _state(hass, restore_id) == "off"
    assert hub.devices[DEVICE_ID].restore_after_power_loss is False

    await purifier.connect()
    await wait_for(lambda: _state(hass, entities.id("binary_sensor", "connected")) == "on")
    assert _state(hass, entities.id("fan", "fan")) == "on"


async def _power_cut_and_reconnect(purifier: FakePurifier) -> None:
    """The unit loses power, comes back Off with default settings and says A240 then A210."""
    await purifier.drop()
    purifier.cold_boot()
    await purifier.connect()
    await purifier.send("A240", {"V01": "5595", "V02": "1.3.0", "P01": "6480"})
    await purifier.send("A210", dict(purifier.attrs))


async def test_power_outage_restore_turns_the_purifier_back_on_as_it_was(
    hass: HomeAssistant, online, entities
) -> None:
    # Manual / High with PlasmaWave off (a cold boot defaults PlasmaWave to on)
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03", A07="0")
    fan_id = entities.id("fan", "fan")

    await _power_cut_and_reconnect(purifier)

    await wait_for(
        lambda: purifier.received
        == [("A02", "1"), ("A03", "02"), ("A04", "03"), ("A07", "0")],
        timeout_s=6.0,
        message="restore commands",
    )
    await wait_for(lambda: _state(hass, fan_id) == "on", timeout_s=3.0, message="fan on")
    await hass.async_block_till_done()
    fan = hass.states.get(fan_id)
    assert (fan.attributes["percentage"], fan.attributes["preset_mode"]) == (75, None)
    assert _state(hass, entities.id("switch", "plasmawave")) == "off"


async def test_power_outage_restore_does_nothing_when_switched_off(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    fan_id = entities.id("fan", "fan")
    await hass.services.async_call(
        "switch",
        "turn_off",
        {"entity_id": entities.id("switch", "restore_after_power_loss")},
        blocking=True,
    )

    await _power_cut_and_reconnect(purifier)
    await wait_for(lambda: _state(hass, fan_id) == "off", message="boot report")

    # The restore would start 1.2 s after the boot report
    await asyncio.sleep(1.8)
    assert purifier.received == []
    assert _state(hass, fan_id) == "off"


async def test_a_restore_that_the_purifier_does_not_confirm_is_logged_and_leaves_it_connected(
    hass: HomeAssistant, hub, online, entities, monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")

    async def _not_confirmed(_device_id: str, _snapshot) -> None:
        raise OpenixCommandError("not_confirmed", "no answer to A02")

    monkeypatch.setattr(hub.mqtt_server, "async_restore_snapshot", _not_confirmed)
    await _power_cut_and_reconnect(purifier)
    await wait_for(lambda: "Could not restore" in caplog.text, timeout_s=4.0, message="warning")
    assert "no answer to A02" in caplog.text
    assert _state(hass, entities.id("binary_sensor", "connected")) == "on"
    assert _state(hass, entities.id("fan", "fan")) == "off"


async def test_unloading_cancels_a_restore_that_has_not_started_yet(
    hass: HomeAssistant, config_entry, hub, online
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    await _power_cut_and_reconnect(purifier)
    await wait_for(lambda: hub._recovery_tasks, message="restore scheduled")
    (restore,) = hub._recovery_tasks

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    assert restore.cancelled()
    assert purifier.received == []


async def test_a_damaged_saved_entry_does_not_cost_the_other_purifiers_theirs(
    hass: HomeAssistant, hass_storage: dict, config_entry
) -> None:
    hass_storage[STATE_STORAGE_KEY] = {
        "version": 1,
        "minor_version": 1,
        "key": STATE_STORAGE_KEY,
        "data": {"devices": {"damaged": "not a record", DEVICE_ID: {"state": {}, "mac_hint": "847207AABBCC"}}},
    }
    hub = await async_setup_openix(hass, config_entry)
    assert set(hub.devices) == {DEVICE_ID}


async def test_a_setting_still_works_when_it_cannot_be_saved(
    hass: HomeAssistant, hub, online, entities, monkeypatch, caplog: pytest.LogCaptureFixture
) -> None:
    await online(A02="1", A03="02", A04="03")
    restore_id = entities.id("switch", "restore_after_power_loss")

    async def _disk_full(_data: dict) -> None:
        raise OSError("No space left on device")

    monkeypatch.setattr(hub._state_store, "async_save", _disk_full)
    await hass.services.async_call("switch", "turn_off", {"entity_id": restore_id}, blocking=True)
    assert _state(hass, restore_id) == "off"
    assert "No space left on device" in caplog.text


async def test_a_deleted_purifier_returns_only_when_paired_again(
    hass: HomeAssistant, config_entry, hub, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    registry = dr.async_get(hass)
    (device,) = dr.async_entries_for_config_entry(registry, config_entry.entry_id)
    fan_id = entities.id("fan", "fan")
    connected_id = entities.id("binary_sensor", "connected")

    await purifier.drop()
    await wait_for(lambda: _state(hass, connected_id) == "off")
    assert await async_remove_config_entry_device(hass, config_entry, device) is True
    assert DEVICE_ID not in hub.devices
    # Home Assistant then deletes the device and its entities
    registry.async_remove_device(device.id)
    await hass.async_block_till_done()
    assert hass.states.get(fan_id) is None
    assert hass.states.get(connected_id) is None

    # Its old certificate no longer brings it back, not even while a pairing window is open
    for window_open in (False, True):
        if window_open:
            await hub.async_start_pairing()
        await purifier.connect(announce=False)
        await wait_for(lambda: not purifier.connected, message="broker refused the old certificate")
        await hass.async_block_till_done()
        assert DEVICE_ID not in hub.devices
        assert dr.async_entries_for_config_entry(registry, config_entry.entry_id) == []

    # Paired again (a fresh certificate issued in this window), it returns
    await purifier.provision(hub.auth_port)
    await purifier.connect()
    await purifier.report()
    await hub.async_stop_pairing()
    await wait_for(
        lambda: (state := hass.states.get(fan_id)) is not None and state.state == "on",
        message="fan back after the purifier reconnected",
    )
    await hass.async_block_till_done()
    assert hass.states.get(fan_id).attributes["percentage"] == 75
    assert _state(hass, connected_id) == "on"
    assert len(dr.async_entries_for_config_entry(registry, config_entry.entry_id)) == 1


async def test_removing_a_connected_purifier_closes_its_session_and_it_cannot_return(
    hass: HomeAssistant, hass_storage, config_entry, hub, online
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    registry = dr.async_get(hass)
    (device,) = dr.async_entries_for_config_entry(registry, config_entry.entry_id)

    assert await async_remove_config_entry_device(hass, config_entry, device) is True
    registry.async_remove_device(device.id)
    await wait_for(lambda: not purifier.connected, message="session closed")

    # The real unit keeps retrying with its certificate
    await purifier.connect(announce=False)
    await wait_for(lambda: not purifier.connected, message="old certificate refused")
    await hass.async_block_till_done()
    assert DEVICE_ID not in hub.devices
    assert dr.async_entries_for_config_entry(registry, config_entry.entry_id) == []
    assert hass_storage[STATE_STORAGE_KEY]["data"]["devices"] == {}
    # Nothing keeps working for a purifier that is gone
    assert DEVICE_ID not in hub._grace_timers and DEVICE_ID not in hub._saved_sigs


async def test_unloading_with_a_connected_purifier_is_quick_and_leaves_nothing_behind(
    hass: HomeAssistant, config_entry, hub, online, ports
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    assert purifier.connected

    started = time.monotonic()
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    assert time.monotonic() - started < 5.0
    assert config_entry.state is ConfigEntryState.NOT_LOADED

    await wait_for(lambda: not purifier.connected, message="purifier socket closed")
    assert not hub.mqtt_server.is_running
    assert hub._renewal_task is None
    assert not hub._grace_timers and not hub._recovery_tasks
    leftovers = [
        task
        for task in asyncio.all_tasks()
        if getattr(task.get_coro(), "__qualname__", "").startswith("Openix")
        or "openix" in getattr(task.get_coro(), "__module__", "")
    ]
    assert leftovers == []
    with pytest.raises(OSError):
        await asyncio.open_connection("127.0.0.1", ports[0])
    # (The Home Assistant test plugin fails the test on any lingering task or timer.)
    assert get_loaded_hub(hass) is None
