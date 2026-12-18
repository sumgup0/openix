"""A connected purifier shows up in Home Assistant with the right entities and states."""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr

from custom_components.openix.const import DOMAIN

from openix_harness import DEVICE_ID, FakePurifier, wait_for


async def test_connected_purifier_creates_entities_with_its_reported_state(
    hass: HomeAssistant, config_entry, hub, purifier: FakePurifier, entities
) -> None:
    await hub.async_start_pairing()  # a new purifier only joins when paired in the window
    await purifier.provision(hub.auth_port)
    await purifier.connect()
    await purifier.report(
        A02="1", A03="02", A04="03", A07="1", S07="02", S08="42", S14="7", A21="1620"
    )
    await wait_for(lambda: hub.devices[DEVICE_ID].has_status, message="first report")
    await hub.async_stop_pairing()
    await hass.async_block_till_done()

    fan = entities.state("fan", "fan")
    assert fan.state == "on"
    assert fan.attributes["percentage"] == 75
    assert fan.attributes["preset_mode"] is None

    assert entities.state("switch", "plasmawave").state == "on"
    assert entities.state("switch", "restore_after_power_loss").state == "on"
    assert entities.state("binary_sensor", "connected").state == "on"
    assert entities.state("binary_sensor", "filter_replacement").state == "off"

    assert entities.state("sensor", "air_quality").state == "fair"
    assert entities.state("sensor", "air_quality_raw").state == "42"
    assert entities.state("sensor", "ambient_light").state == "7"
    assert entities.state("sensor", "filter_hours").state == "1620"
    # 1620 of 6480 rated hours used
    assert entities.state("sensor", "filter_life").state == "75"

    # A220 carries live sensor readings only; the displayed state follows
    await purifier.send("A220", {"S08": "55", "S14": "9"})
    await wait_for(lambda: entities.state("sensor", "air_quality_raw").state == "55")
    assert entities.state("sensor", "ambient_light").state == "9"

    # The firmware strings arrive in A240, after the entities already exist
    registry = dr.async_get(hass)

    def firmware() -> str | None:
        (device,) = dr.async_entries_for_config_entry(registry, config_entry.entry_id)
        assert (DOMAIN, DEVICE_ID) in device.identifiers
        return device.sw_version

    assert firmware() is None
    await purifier.send("A240", {"V01": "5595", "V02": "1.3.0", "P01": "6480"})
    await wait_for(
        lambda: firmware() == "WiFi 5595 / MCU 1.3.0",
        message="firmware string in the device registry",
    )
