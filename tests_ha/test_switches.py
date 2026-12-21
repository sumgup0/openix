"""PlasmaWave and the restore-after-power-outage setting."""

from __future__ import annotations

from homeassistant.core import HomeAssistant

from openix_harness import FakePurifier, wait_for


async def _switch(hass: HomeAssistant, service: str, entity_id: str) -> None:
    await hass.services.async_call("switch", service, {"entity_id": entity_id}, blocking=True)


async def test_plasmawave_switch_sends_one_command_each_way_and_follows_the_report(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="01", A07="0")
    plasma_id = entities.id("switch", "plasmawave")
    assert hass.states.get(plasma_id).state == "off"

    await _switch(hass, "turn_on", plasma_id)
    await hass.async_block_till_done()
    assert purifier.received == [("A07", "1")]
    assert hass.states.get(plasma_id).state == "on"

    await _switch(hass, "turn_off", plasma_id)
    await hass.async_block_till_done()
    assert purifier.received == [("A07", "1"), ("A07", "0")]
    assert hass.states.get(plasma_id).state == "off"

    # Someone presses the button on the purifier itself
    await purifier.report(A07="1")
    await wait_for(lambda: hass.states.get(plasma_id).state == "on")


async def test_restore_after_power_outage_is_a_home_assistant_setting_and_sends_nothing(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="1", A03="01")
    restore_id = entities.id("switch", "restore_after_power_loss")
    assert hass.states.get(restore_id).state == "on"

    await _switch(hass, "turn_off", restore_id)
    await hass.async_block_till_done()
    assert hass.states.get(restore_id).state == "off"

    await _switch(hass, "turn_on", restore_id)
    await hass.async_block_till_done()
    assert hass.states.get(restore_id).state == "on"
    assert purifier.received == []
