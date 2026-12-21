"""Entities that depend on the model or on what a purifier reports (C710: child lock,
display brightness, PM2.5, air purification index; other models: PM1, PM10, CO2, fan RPM)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable

import pytest

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er

from custom_components.openix.const import DOMAIN
from custom_components.openix.hub import OpenixHub

from conftest import async_setup_openix
from openix_harness import DEVICE_ID, FakePurifier, Pki, wait_for

C710_ONLY = [
    ("switch", "child_lock"),
    ("select", "display_brightness"),
    ("sensor", "pm25"),
    ("sensor", "air_purification_index"),
]
REPORT_ONLY = [("sensor", "pm1"), ("sensor", "pm10"), ("sensor", "co2"), ("sensor", "fan_rpm")]


def _entity_id(hass: HomeAssistant, domain: str, key: str) -> str | None:
    return er.async_get(hass).async_get_entity_id(domain, DOMAIN, f"{DEVICE_ID}_{key}")


def _state(hass: HomeAssistant, domain: str, key: str) -> str:
    entity_id = _entity_id(hass, domain, key)
    assert entity_id is not None, f"no {domain} entity for {key}"
    state = hass.states.get(entity_id)
    assert state is not None, f"{entity_id} has no state"
    return state.state


@pytest.fixture
async def c710(
    hass: HomeAssistant, hub: OpenixHub, pki: Pki, ports: tuple[int, int]
) -> AsyncIterator[Callable[..., Awaitable[FakePurifier]]]:
    """Pair and connect a fake purifier that names itself `C710_US`, reporting the given attributes."""
    fake = FakePurifier(pki, ports[0], model="C710_US")
    # The fake's boot report is a C545's; a C710 has no gas sensor reading (S08)
    del fake.attrs["S08"]

    async def _join(**attrs: str) -> FakePurifier:
        await hub.async_start_pairing()
        try:
            await fake.provision(hub.auth_port)
            await fake.connect()
            await fake.report(**attrs)
            await wait_for(lambda: hub.devices[DEVICE_ID].has_status, message="first A210")
        finally:
            await hub.async_stop_pairing()
        await hass.async_block_till_done()
        return fake

    yield _join
    await fake.close()


async def test_a_c545_gets_the_gas_sensor_and_none_of_the_c710_entities(
    hass: HomeAssistant, online
) -> None:
    await online(A02="1", A03="01")
    assert _state(hass, "sensor", "air_quality_raw") == "20"
    for domain, key in C710_ONLY + REPORT_ONLY:
        assert _entity_id(hass, domain, key) is None, f"unexpected {domain} {key}"


async def test_a_c710_gets_its_entities_from_the_model_name_before_it_reports_them(
    hass: HomeAssistant, config_entry, c710
) -> None:
    await c710(A02="1", A03="01")

    for domain, key in C710_ONLY:
        assert _entity_id(hass, domain, key) is not None, f"missing {domain} {key}"
    # It has a laser particle sensor, not the C545's gas sensor
    assert _entity_id(hass, "sensor", "air_quality_raw") is None
    for domain, key in REPORT_ONLY:
        assert _entity_id(hass, domain, key) is None, f"unexpected {domain} {key}"

    # Nothing reported yet: the readings are unknown, not invented
    assert _state(hass, "sensor", "pm25") == "unknown"
    assert _state(hass, "switch", "child_lock") == "unknown"
    assert _state(hass, "select", "display_brightness") == "unknown"

    (device,) = dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id)
    assert device.model == "C710_US"
    assert device.name is not None and "C710_US" in device.name


async def test_c710_readings_show_on_their_sensors_and_on_the_fan(
    hass: HomeAssistant, c710, entities
) -> None:
    purifier: FakePurifier = await c710(
        A02="1", A03="01", A08="1", A16="70", S04="12", S18="88", S07="04"
    )

    assert _state(hass, "sensor", "pm25") == "12"
    assert _state(hass, "sensor", "air_purification_index") == "88"
    assert _state(hass, "sensor", "air_quality") == "very_poor"
    assert _state(hass, "switch", "child_lock") == "on"
    assert _state(hass, "select", "display_brightness") == "medium"

    fan = hass.states.get(entities.id("fan", "fan"))
    assert fan.attributes["pm25"] == 12
    assert fan.attributes["air_purification_index"] == 88
    assert fan.attributes["child_lock"] is True
    assert fan.attributes["display_brightness"] == "medium"

    # A220 carries live readings only
    await purifier.send("A220", {"S04": "31", "S18": "64"})
    await wait_for(lambda: _state(hass, "sensor", "pm25") == "31")
    assert _state(hass, "sensor", "air_purification_index") == "64"


async def test_child_lock_switch_sends_one_command_each_way_and_follows_the_report(
    hass: HomeAssistant, c710
) -> None:
    purifier: FakePurifier = await c710(A02="1", A03="01", A08="0")
    lock_id = _entity_id(hass, "switch", "child_lock")
    assert _state(hass, "switch", "child_lock") == "off"

    await hass.services.async_call("switch", "turn_on", {"entity_id": lock_id}, blocking=True)
    await hass.async_block_till_done()
    assert purifier.received == [("A08", "1")]
    assert _state(hass, "switch", "child_lock") == "on"

    await hass.services.async_call("switch", "turn_off", {"entity_id": lock_id}, blocking=True)
    await hass.async_block_till_done()
    assert purifier.received == [("A08", "1"), ("A08", "0")]
    assert _state(hass, "switch", "child_lock") == "off"

    # Someone presses the button on the purifier itself
    await purifier.report(A08="1")
    await wait_for(lambda: _state(hass, "switch", "child_lock") == "on")


@pytest.mark.parametrize(
    ("option", "code"), [("off", "0"), ("low", "30"), ("medium", "70"), ("high", "100")]
)
async def test_display_brightness_select_sends_the_code_for_each_level(
    hass: HomeAssistant, c710, option: str, code: str
) -> None:
    start = "100" if option != "high" else "0"
    purifier: FakePurifier = await c710(A02="1", A03="01", A16=start)
    select_id = _entity_id(hass, "select", "display_brightness")
    assert hass.states.get(select_id).attributes["options"] == ["off", "low", "medium", "high"]

    await hass.services.async_call(
        "select", "select_option", {"entity_id": select_id, "option": option}, blocking=True
    )
    await hass.async_block_till_done()

    assert purifier.received == [("A16", code)]
    assert _state(hass, "select", "display_brightness") == option


async def test_entities_appear_when_a_purifier_first_reports_an_attribute_its_model_does_not_imply(
    hass: HomeAssistant, online
) -> None:
    # A C545-named unit that turns out to report more: nothing is assumed from the name,
    # and each entity is added once, when its attribute is first seen.
    purifier: FakePurifier = await online(A02="1", A03="01")
    for domain, key in C710_ONLY + REPORT_ONLY:
        assert _entity_id(hass, domain, key) is None

    await purifier.report(A08="0", A16="30", S02="3", S04="9", S06="15", S17="640")
    await wait_for(lambda: _entity_id(hass, "sensor", "co2") is not None, message="new entities")
    await hass.async_block_till_done()

    assert _state(hass, "sensor", "pm1") == "3"
    assert _state(hass, "sensor", "pm25") == "9"
    assert _state(hass, "sensor", "pm10") == "15"
    assert _state(hass, "sensor", "co2") == "640"
    assert _state(hass, "switch", "child_lock") == "off"
    assert _state(hass, "select", "display_brightness") == "low"
    assert _entity_id(hass, "sensor", "fan_rpm") is None  # still not reported

    # Live readings can introduce an entity too, and a repeat adds nothing twice
    registry = er.async_get(hass)
    await purifier.send("A220", {"S15": "910", "S04": "10"})
    await wait_for(lambda: _entity_id(hass, "sensor", "fan_rpm") is not None, message="fan rpm")
    await hass.async_block_till_done()
    assert _state(hass, "sensor", "fan_rpm") == "910"
    before = len(er.async_entries_for_config_entry(registry, registry.async_get(
        _entity_id(hass, "sensor", "fan_rpm")).config_entry_id))
    await purifier.send("A220", {"S15": "915", "S04": "11"})
    await wait_for(lambda: _state(hass, "sensor", "fan_rpm") == "915")
    after = len(er.async_entries_for_config_entry(registry, registry.async_get(
        _entity_id(hass, "sensor", "fan_rpm")).config_entry_id))
    assert after == before


async def test_a_c710_keeps_its_model_and_entities_across_a_restart(
    hass: HomeAssistant, config_entry, c710
) -> None:
    purifier: FakePurifier = await c710(A02="1", A03="01", A08="1", A16="30", S04="12")

    assert await hass.config_entries.async_unload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert not purifier.connected

    hub = await async_setup_openix(hass, config_entry)
    await hass.async_block_till_done()

    # Not reconnected yet: model, features and last readings come from what was saved
    assert hub.devices[DEVICE_ID].model_id == "C710_US"
    assert _state(hass, "switch", "child_lock") == "on"
    assert _state(hass, "select", "display_brightness") == "low"
    assert _state(hass, "sensor", "pm25") == "12"
    assert _entity_id(hass, "sensor", "air_quality_raw") is None
