"""Fan commands: one clean state change, correct presets, honest errors."""

from __future__ import annotations

import asyncio
import time

import pytest

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError

from openix_harness import FakePurifier, wait_for


async def _call(hass: HomeAssistant, service: str, entity_id: str, **data) -> None:
    await hass.services.async_call(
        "fan", service, {"entity_id": entity_id, **data}, blocking=True
    )


async def test_set_percentage_from_off_publishes_one_final_state(
    hass: HomeAssistant, online, entities, record_states
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")
    assert hass.states.get(fan_id).state == "off"
    seen = record_states(fan_id)

    # Off + Auto needs three confirmed steps: power, Manual, then the speed
    await _call(hass, "set_percentage", fan_id, percentage=75)
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "1"), ("A03", "02"), ("A04", "03")]
    assert len(seen) == 1, [(s.state, s.attributes["percentage"]) for s in seen]
    assert seen[0].state == "on"
    assert seen[0].attributes["percentage"] == 75
    assert seen[0].attributes["preset_mode"] is None


async def test_overlapping_set_percentage_calls_publish_once_and_last_request_wins(
    hass: HomeAssistant, online, entities, record_states
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")
    seen = record_states(fan_id)

    await asyncio.gather(
        _call(hass, "set_percentage", fan_id, percentage=50),
        _call(hass, "set_percentage", fan_id, percentage=100),
    )
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "1"), ("A03", "02"), ("A04", "02"), ("A04", "05")]
    assert len(seen) == 1, [(s.state, s.attributes["percentage"]) for s in seen]
    assert seen[0].state == "on"
    assert seen[0].attributes["percentage"] == 100
    assert seen[0].attributes["preset_mode"] is None


async def test_auto_is_the_only_preset_and_sleep_is_not_one(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    fan_id = entities.id("fan", "fan")
    state = hass.states.get(fan_id)
    assert state.attributes["preset_modes"] == ["auto"]
    assert state.attributes["percentage_step"] == 25
    assert state.attributes["percentage"] == 75
    assert state.attributes["preset_mode"] is None

    await _call(hass, "set_preset_mode", fan_id, preset_mode="auto")
    await hass.async_block_till_done()
    state = hass.states.get(fan_id)
    assert state.state == "on"
    assert state.attributes["preset_mode"] == "auto"

    purifier.received.clear()
    with pytest.raises(ServiceValidationError):
        await _call(hass, "set_preset_mode", fan_id, preset_mode="sleep")
    assert purifier.received == []

    # In Sleep the fan shows no preset and no percentage, but still reports the speed
    await purifier.report(A03="02", A04="06", A07="0")
    await wait_for(lambda: hass.states.get(fan_id).attributes.get("fan_speed") == "sleep")
    await hass.async_block_till_done()
    state = hass.states.get(fan_id)
    assert state.state == "on"
    assert state.attributes["preset_mode"] is None
    assert state.attributes["percentage"] is None
    assert state.attributes["fan_speed"] == "sleep"


async def test_command_the_purifier_ignores_raises_and_the_next_one_still_works(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")
    purifier.ignore.add("A02")

    started = time.monotonic()
    with pytest.raises(HomeAssistantError):
        await _call(hass, "turn_on", fan_id)
    # command_timeout_s is 0.3 s in these tests
    assert time.monotonic() - started < 2.0
    assert hass.states.get(fan_id).state == "off"

    purifier.ignore.clear()
    await _call(hass, "turn_on", fan_id)
    await hass.async_block_till_done()
    assert hass.states.get(fan_id).state == "on"


async def test_command_while_disconnected_fails_at_once_and_so_does_one_in_flight(
    hass: HomeAssistant, hub, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")

    # A command waiting for confirmation fails as soon as the link drops, not at the timeout
    hub.mqtt_server.command_timeout_s = 30.0
    purifier.ignore.add("A02")
    pending = asyncio.create_task(_call(hass, "turn_on", fan_id))
    await wait_for(lambda: purifier.received, message="command reaching the purifier")
    await purifier.drop()
    started = time.monotonic()
    with pytest.raises(HomeAssistantError):
        await pending
    assert time.monotonic() - started < 2.0

    # And a new command while the purifier is away
    await wait_for(
        lambda: hass.states.get(entities.id("binary_sensor", "connected")).state == "off"
    )
    started = time.monotonic()
    with pytest.raises(HomeAssistantError) as offline:
        await _call(hass, "turn_on", fan_id)
    assert offline.value.translation_key == "device_offline"
    assert time.monotonic() - started < 1.0


async def test_turn_on_with_a_percentage_powers_on_and_sets_that_speed(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")

    await _call(hass, "turn_on", fan_id, percentage=50)
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "1"), ("A03", "02"), ("A04", "02")]
    fan = hass.states.get(fan_id)
    assert (fan.state, fan.attributes["percentage"], fan.attributes["preset_mode"]) == ("on", 50, None)


async def test_turn_on_with_the_auto_preset_powers_on_into_auto(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="02", A04="02")
    fan_id = entities.id("fan", "fan")

    await _call(hass, "turn_on", fan_id, preset_mode="auto")
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "1"), ("A03", "01")]
    fan = hass.states.get(fan_id)
    assert (fan.state, fan.attributes["preset_mode"]) == ("on", "auto")


@pytest.mark.parametrize("how", ["turn_off", "zero_percent"])
async def test_turn_off_and_zero_percent_both_send_only_power_off(
    hass: HomeAssistant, online, entities, how: str
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    fan_id = entities.id("fan", "fan")

    if how == "turn_off":
        await _call(hass, "turn_off", fan_id)
    else:
        await _call(hass, "set_percentage", fan_id, percentage=0)
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "0")]
    assert hass.states.get(fan_id).state == "off"
