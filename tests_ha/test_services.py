"""The four Openix actions: always registered, translated errors, and honest results."""

from __future__ import annotations

import pytest

from homeassistant.core import Context, HomeAssistant
from homeassistant.exceptions import HomeAssistantError, ServiceValidationError, Unauthorized
from homeassistant.helpers.translation import async_get_translations
from homeassistant.setup import async_setup_component

from custom_components.openix.acme import CertProvisionError
from custom_components.openix.certs import OpenixCertStore
from custom_components.openix.const import BRIGHTNESS_OPTIONS, DOMAIN, FAN_SPEED_TO_CODE

from openix_harness import DEVICE_ID, FakePurifier, wait_for

ACTIONS = {
    "start_pairing": {},
    "stop_pairing": {},
    "renew_certificate": {},
    "send_attribute": {"entity_id": "fan.some_purifier", "attribute": "A02", "value": "1"},
}


async def _call(
    hass: HomeAssistant, action: str, data: dict | None = None, context: Context | None = None
) -> None:
    await hass.services.async_call(DOMAIN, action, data or {}, blocking=True, context=context)


async def test_actions_exist_without_a_config_entry_and_say_why_they_cannot_run(
    hass: HomeAssistant,
) -> None:
    assert await async_setup_component(hass, DOMAIN, {})
    for action, data in ACTIONS.items():
        assert hass.services.has_service(DOMAIN, action), action
        with pytest.raises(ServiceValidationError) as err:
            await _call(hass, action, data)
        assert err.value.translation_key == "entry_not_loaded", action


async def test_actions_stay_registered_but_stop_working_when_the_entry_unloads(
    hass: HomeAssistant, hub, config_entry
) -> None:
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    await hass.async_block_till_done()
    for action, data in ACTIONS.items():
        assert hass.services.has_service(DOMAIN, action), action
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "start_pairing")
    assert err.value.translation_key == "entry_not_loaded"


async def test_a_non_admin_user_cannot_run_any_action(
    hass: HomeAssistant, hub, hass_read_only_user
) -> None:
    # The pairing window hands device certificates to any LAN host, renewals spend ACME and
    # relay rate limits, and send_attribute writes raw settings: none of it is for non-admins.
    context = Context(user_id=hass_read_only_user.id)
    for action, data in ACTIONS.items():
        with pytest.raises(Unauthorized):
            await _call(hass, action, data, context=context)
    assert not hub.pairing_active


async def test_an_admin_user_can_open_and_close_the_pairing_window(
    hass: HomeAssistant, hub, hass_admin_user
) -> None:
    context = Context(user_id=hass_admin_user.id)
    await _call(hass, "start_pairing", {"duration": 60}, context=context)
    assert hub.pairing_active
    await _call(hass, "stop_pairing", context=context)
    assert not hub.pairing_active


async def test_pairing_window_opens_and_closes(hass: HomeAssistant, hub) -> None:
    await _call(hass, "start_pairing", {"duration": 60})
    assert hub.pairing_active
    await _call(hass, "stop_pairing")
    assert not hub.pairing_active


async def test_pairing_that_cannot_start_reports_a_translated_error(
    hass: HomeAssistant, hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _boom(*_a, **_kw):
        raise OSError("address already in use")

    monkeypatch.setattr(hub, "async_start_pairing", _boom)
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "start_pairing")
    assert err.value.translation_key == "pairing_failed"
    assert err.value.translation_placeholders == {"error": "address already in use"}


async def test_certificate_renewal_failure_is_translated_and_success_clears_the_count(
    hass: HomeAssistant, hub, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _down(*_a, **_kw):
        raise CertProvisionError("relay unreachable")

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _down)
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "renew_certificate")
    assert err.value.translation_key == "certificate_renewal_failed"
    assert hub.renewal_failures == 1

    async def _fine(*_a, **_kw):
        return False

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _fine)
    await _call(hass, "renew_certificate")
    assert hub.renewal_failures == 0
    assert hub.last_renewal_error is None


async def test_send_attribute_reaches_the_purifier(
    hass: HomeAssistant, online, entities, hub
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    await _call(
        hass,
        "send_attribute",
        {"entity_id": entities.id("fan", "fan"), "attribute": " A02 ", "value": "1"},
    )
    assert ("A02", "1") in purifier.received


@pytest.fixture
def quick_confirm(hub, monkeypatch: pytest.MonkeyPatch) -> None:
    """The action uses the default 4.5 s confirmation wait; shorten it for the test."""
    original = hub.mqtt_server.async_send_command

    async def _quick(device_id, key, value, timeout_s=0.3):
        return await original(device_id, key, value, timeout_s=0.3)

    monkeypatch.setattr(hub.mqtt_server, "async_send_command", _quick)


async def test_send_attribute_without_confirmation_is_an_error_not_a_silent_success(
    hass: HomeAssistant, online, entities, quick_confirm
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    purifier.ignore.add("A02")
    with pytest.raises(HomeAssistantError) as err:
        await _call(
            hass,
            "send_attribute",
            {"entity_id": entities.id("fan", "fan"), "attribute": "A02", "value": "1"},
        )
    assert err.value.translation_key == "command_not_confirmed"


async def test_send_attribute_to_an_offline_purifier_says_it_is_offline(
    hass: HomeAssistant, online, entities
) -> None:
    purifier: FakePurifier = await online(A02="0", A03="01")
    connected_id = entities.id("binary_sensor", "connected")
    await purifier.drop()
    await wait_for(lambda: hass.states.get(connected_id).state == "off")
    with pytest.raises(HomeAssistantError) as err:
        await _call(
            hass,
            "send_attribute",
            {"entity_id": entities.id("fan", "fan"), "attribute": "A02", "value": "1"},
        )
    assert err.value.translation_key == "device_offline"


async def test_send_attribute_rejects_bad_input_with_translated_errors(
    hass: HomeAssistant, online, entities
) -> None:
    await online(A02="0", A03="01")
    fan_id = entities.id("fan", "fan")
    with pytest.raises(ServiceValidationError) as blank:
        await _call(
            hass,
            "send_attribute",
            {"entity_id": fan_id, "attribute": "  ", "value": "1"},
        )
    assert blank.value.translation_key == "attribute_required"

    with pytest.raises(ServiceValidationError) as other:
        await _call(
            hass,
            "send_attribute",
            {"entity_id": "fan.not_ours", "attribute": "A02", "value": "1"},
        )
    assert other.value.translation_key == "not_an_openix_purifier"
    assert other.value.translation_placeholders == {"entity_id": "fan.not_ours"}


async def test_an_unknown_display_brightness_is_a_translated_error(hass: HomeAssistant, hub) -> None:
    # The select entity only offers known levels; this is the hub call any other caller makes
    with pytest.raises(HomeAssistantError) as err:
        await hub.async_set_display_brightness(DEVICE_ID, "blinding")
    assert err.value.translation_domain == DOMAIN
    assert err.value.translation_key == "unsupported_brightness"
    texts = await async_get_translations(hass, "en", "exceptions", {DOMAIN})
    message = texts[f"component.{DOMAIN}.exceptions.unsupported_brightness.message"]
    assert all(level in message for level in BRIGHTNESS_OPTIONS)


async def test_an_unknown_fan_speed_is_a_translated_error(hass: HomeAssistant, hub) -> None:
    # The fan entity only sends known speeds; this is the hub call any other caller makes
    with pytest.raises(HomeAssistantError) as err:
        await hub.async_set_fan_speed(DEVICE_ID, "warp")
    assert err.value.translation_domain == DOMAIN
    assert err.value.translation_key == "unsupported_speed"
    texts = await async_get_translations(hass, "en", "exceptions", {DOMAIN})
    message = texts[f"component.{DOMAIN}.exceptions.unsupported_speed.message"]
    assert all(speed in message for speed in FAN_SPEED_TO_CODE)


async def test_start_pairing_with_a_purifier_pairs_only_that_one_again(
    hass: HomeAssistant, hub, online, entities
) -> None:
    await online(A02="1")
    await _call(hass, "start_pairing", {"entity_id": entities.id("fan", "fan")})
    assert hub.pairing_active and hub._pair_again_id == DEVICE_ID
    await _call(hass, "start_pairing", {})
    assert hub.pairing_active and hub._pair_again_id is None
    await _call(hass, "stop_pairing")


async def test_start_pairing_refuses_an_entity_that_cannot_be_paired_again(
    hass: HomeAssistant, hub, online, entities
) -> None:
    with pytest.raises(ServiceValidationError) as err:
        await _call(hass, "start_pairing", {"entity_id": "fan.somebody_else"})
    assert err.value.translation_key == "not_an_openix_purifier"

    await online(A02="1")
    hub.devices[DEVICE_ID].mac_hint = ""
    with pytest.raises(HomeAssistantError) as err:
        await _call(hass, "start_pairing", {"entity_id": entities.id("fan", "fan")})
    assert err.value.translation_key == "cannot_pair_again"
    assert not hub.pairing_active
