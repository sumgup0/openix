"""Sleep is its own switch (not a fan preset, so Apple Home does not grow a Sleep switch)."""

from __future__ import annotations

import pytest
from homeassistant.core import HomeAssistant
from openix_harness import FakePurifier


async def _switch(hass: HomeAssistant, service: str, entity_id: str) -> None:
    await hass.services.async_call("switch", service, {"entity_id": entity_id}, blocking=True)


async def _fan(hass: HomeAssistant, service: str, entity_id: str, **data) -> None:
    await hass.services.async_call(
        "fan", service, {"entity_id": entity_id, **data}, blocking=True
    )


async def test_sleep_switch_turns_the_purifier_on_into_sleep_with_one_fan_state_change(
    hass: HomeAssistant, online, entities, record_states
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")
    sleep_id = entities.id("switch", "sleep_mode")
    assert hass.states.get(sleep_id).state == "off"
    seen = record_states(fan_id)

    await _switch(hass, "turn_on", sleep_id)
    await hass.async_block_till_done()

    assert purifier.received == [("A02", "1"), ("A04", "06")]
    assert len(seen) == 1, [(s.state, s.attributes["percentage"]) for s in seen]
    fan = seen[0]
    assert fan.state == "on"
    assert fan.attributes["preset_mode"] is None
    assert fan.attributes["percentage"] is None
    assert fan.attributes["fan_speed"] == "sleep"
    assert hass.states.get(sleep_id).state == "on"


async def test_choosing_a_speed_or_auto_while_sleeping_turns_the_switch_off(
    hass: HomeAssistant, online, entities
) -> None:
    await online(A02="1", A03="02", A04="06", A07="0")
    fan_id = entities.id("fan", "fan")
    sleep_id = entities.id("switch", "sleep_mode")
    assert hass.states.get(sleep_id).state == "on"

    await _fan(hass, "set_percentage", fan_id, percentage=50)
    await hass.async_block_till_done()
    assert hass.states.get(sleep_id).state == "off"
    assert hass.states.get(fan_id).attributes["percentage"] == 50

    await _switch(hass, "turn_on", sleep_id)
    await hass.async_block_till_done()
    assert hass.states.get(sleep_id).state == "on"

    await _fan(hass, "set_preset_mode", fan_id, preset_mode="auto")
    await hass.async_block_till_done()
    assert hass.states.get(sleep_id).state == "off"
    assert hass.states.get(fan_id).attributes["preset_mode"] == "auto"


async def test_turning_sleep_off_returns_to_auto(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="02", A04="06", A07="0")
    fan_id = entities.id("fan", "fan")
    sleep_id = entities.id("switch", "sleep_mode")

    await _switch(hass, "turn_off", sleep_id)
    await hass.async_block_till_done()

    assert purifier.received == [("A03", "01")]
    assert hass.states.get(sleep_id).state == "off"
    fan = hass.states.get(fan_id)
    assert fan.state == "on"
    assert fan.attributes["preset_mode"] == "auto"


@pytest.mark.parametrize(
    "attrs", [{"A02": "0", "A03": "01"}, {"A02": "1", "A03": "02", "A04": "03"}], ids=["off", "manual"]
)
async def test_turning_sleep_off_when_not_sleeping_sends_nothing(
    hass: HomeAssistant, online, entities, attrs
) -> None:
    purifier: FakePurifier = await online(**attrs)
    sleep_id = entities.id("switch", "sleep_mode")
    before = hass.states.get(entities.id("fan", "fan")).as_dict()["attributes"]

    await _switch(hass, "turn_off", sleep_id)
    await hass.async_block_till_done()

    assert purifier.received == []
    assert hass.states.get(sleep_id).state == "off"
    assert hass.states.get(entities.id("fan", "fan")).as_dict()["attributes"] == before


async def test_sleep_switch_is_not_a_configuration_entity(
    hass: HomeAssistant, online, entities
) -> None:
    from homeassistant.helpers import entity_registry as er

    await online(A02="1", A03="01")
    entry = er.async_get(hass).async_get(entities.id("switch", "sleep_mode"))
    assert entry.entity_category is None
    assert entry.unique_id.endswith("_sleep_mode")


async def test_auto_running_at_sleep_speed_in_a_dark_room_is_auto_not_sleep_mode(
    hass: HomeAssistant, online, entities
) -> None:
    # In Auto the purifier picks its sleep speed by itself when the room is dark
    await online(A02="1", A03="01", A04="06", A07="0")
    fan = hass.states.get(entities.id("fan", "fan"))
    assert fan.attributes["preset_mode"] == "auto"
    assert fan.attributes["fan_speed"] == "sleep"
    assert hass.states.get(entities.id("switch", "sleep_mode")).state == "off"
