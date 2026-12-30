"""The options flow's menu and "pairing port & certificate status" screen (pairing itself: test_pairing_flow)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import socket
from unittest.mock import AsyncMock, patch

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from pytest_homeassistant.common import MockConfigEntry

from custom_components.openix.acme import CertProvisionError
from custom_components.openix.certs import CertStatus, OpenixCertStore
from custom_components.openix.config_flow import OpenixOptionsFlow
from custom_components.openix.const import (
    CONF_AUTH_PORT,
    CONF_BROKER_HOST,
    CONF_MQTT_PORT,
    DOMAIN,
)
from custom_components.openix.hub import OpenixHub

from conftest import async_setup_openix


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


async def _hub_settings(hass: HomeAssistant, entry: MockConfigEntry) -> dict:
    menu = await hass.config_entries.options.async_init(entry.entry_id)
    return await hass.config_entries.options.async_configure(
        menu["flow_id"], {"next_step_id": "hub_settings"}
    )


async def _submit(hass: HomeAssistant, result: dict, **values) -> dict:
    return await hass.config_entries.options.async_configure(result["flow_id"], values)


async def test_the_menu_offers_pairing_and_the_pairing_port_but_not_the_reconfigure_items(
    hass: HomeAssistant, installation
) -> None:
    entry, _hub = installation
    menu = await hass.config_entries.options.async_init(entry.entry_id)
    assert menu["type"] is FlowResultType.MENU and menu["step_id"] == "init"
    assert menu["menu_options"] == ["pair_purifier", "hub_settings"]
    hass.config_entries.options.async_abort(menu["flow_id"])


async def test_the_form_has_only_the_pairing_port_and_the_renew_switch(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    result = await _hub_settings(hass, entry)
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "hub_settings"
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults == {CONF_AUTH_PORT: hub.auth_port, "renew_now": False}
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_the_certificate_summary_says_how_long_it_is_valid(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    not_after = datetime.now(timezone.utc) + timedelta(days=40)
    status = CertStatus(
        mode="relay",
        hostname="openix.example.com",
        valid=True,
        not_after=not_after,
        days_remaining=40,
        needs_renewal=False,
    )
    with patch.object(hub, "get_cert_status", return_value=status):
        result = await _hub_settings(hass, entry)
    summary = result["description_placeholders"]["cert_summary"]
    assert summary == (
        f"openix.example.com (relay) — valid, 40 days remaining (expires {not_after.date()})"
    )
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_the_certificate_summary_names_the_problem_when_it_is_not_valid(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    status = CertStatus(
        mode="relay",
        hostname="",
        valid=False,
        not_after=None,
        days_remaining=None,
        needs_renewal=True,
        error="Certificate is expired",
    )
    with patch.object(hub, "get_cert_status", return_value=status):
        result = await _hub_settings(hass, entry)
    assert result["description_placeholders"]["cert_summary"] == "(none) — Certificate is expired"
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_changing_the_pairing_port_keeps_the_mqtt_port_stored_in_options(
    hass: HomeAssistant, installation, ports
) -> None:
    """Saving replaces all options: the MQTT port an installation keeps there must survive."""
    entry, old_hub = installation
    new_auth = _free_port()
    result = await _hub_settings(hass, entry)
    result = await _submit(hass, result, **{CONF_AUTH_PORT: new_auth, "renew_now": False})

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options == {CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: new_auth}
    assert CONF_MQTT_PORT not in entry.data
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data is not old_hub  # the changed option restarted the integration
    assert entry.runtime_data.auth_port == new_auth
    assert entry.runtime_data.mqtt_port == ports[0]
    await hass.config_entries.async_unload(entry.entry_id)


async def test_changing_the_pairing_port_leaves_ports_stored_in_data_where_they_are(
    hass: HomeAssistant, config_entry, ports
) -> None:
    hub = await async_setup_openix(hass, config_entry)
    new_auth = _free_port()
    result = await _hub_settings(hass, config_entry)
    result = await _submit(hass, result, **{CONF_AUTH_PORT: new_auth, "renew_now": False})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert config_entry.options == {CONF_AUTH_PORT: new_auth}
    assert config_entry.data[CONF_MQTT_PORT] == ports[0]
    await hass.async_block_till_done()
    assert config_entry.runtime_data is not hub
    assert config_entry.runtime_data.mqtt_port == ports[0]
    assert config_entry.runtime_data.auth_port == new_auth
    await hass.config_entries.async_unload(config_entry.entry_id)


async def test_saving_without_changes_ends_with_a_confirmation_and_no_restart(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    result = await _hub_settings(hass, entry)
    result = await _submit(hass, result, **{CONF_AUTH_PORT: hub.auth_port, "renew_now": False})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "settings_saved"
    await hass.async_block_till_done()
    assert entry.runtime_data is hub


async def test_a_pairing_port_equal_to_the_mqtt_port_is_refused_until_it_differs(
    hass: HomeAssistant, installation, ports
) -> None:
    entry, hub = installation
    result = await _hub_settings(hass, entry)
    result = await _submit(hass, result, **{CONF_AUTH_PORT: ports[0], "renew_now": False})
    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "ports_identical"}
    assert "must be different" in result["description_placeholders"]["error_detail"]

    result = await _submit(hass, result, **{CONF_AUTH_PORT: hub.auth_port, "renew_now": False})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "settings_saved"


async def test_a_busy_new_pairing_port_is_refused_until_it_is_free(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    blocker = socket.socket()
    blocker.bind(("0.0.0.0", 0))
    blocker.listen(1)
    busy = blocker.getsockname()[1]
    try:
        result = await _hub_settings(hass, entry)
        result = await _submit(hass, result, **{CONF_AUTH_PORT: busy, "renew_now": False})
        assert result["errors"] == {"base": "auth_port_busy"}
    finally:
        blocker.close()
    result = await _submit(hass, result, **{CONF_AUTH_PORT: busy, "renew_now": False})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options[CONF_AUTH_PORT] == busy
    await hass.async_block_till_done()
    await hass.config_entries.async_unload(entry.entry_id)


async def test_renew_now_orders_a_certificate_and_loads_it(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    renew = AsyncMock(return_value=True)
    with patch.object(OpenixCertStore, "async_renew_if_needed", renew):
        result = await _hub_settings(hass, entry)
        result = await _submit(hass, result, **{CONF_AUTH_PORT: hub.auth_port, "renew_now": True})
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "settings_saved"
    assert renew.await_count == 1 and renew.await_args.kwargs == {"force": True}
    assert hub.mqtt_server.is_running  # the new certificate went into the live broker


@pytest.mark.parametrize(
    ("failure", "shown"),
    [
        (CertProvisionError("relay down", error_code="relay_unreachable"), "relay_unreachable"),
        (CertProvisionError("EAB", error_code="acme_auth_failed"), "acme_auth_failed"),
        (RuntimeError("boom"), "cert_error"),
    ],
)
async def test_a_failed_forced_renewal_is_shown_and_saving_works_once_it_succeeds(
    hass: HomeAssistant, installation, failure: Exception, shown: str
) -> None:
    entry, hub = installation
    values = {CONF_AUTH_PORT: hub.auth_port, "renew_now": True}
    with patch.object(OpenixCertStore, "async_renew_if_needed", AsyncMock(side_effect=failure)):
        result = await _hub_settings(hass, entry)
        result = await _submit(hass, result, **values)
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": shown}
    assert result["description_placeholders"]["error_detail"] == str(failure)
    assert entry.options[CONF_AUTH_PORT] == hub.auth_port  # nothing was saved

    with patch.object(OpenixCertStore, "async_renew_if_needed", AsyncMock(return_value=True)):
        result = await _submit(hass, result, **values)
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "settings_saved"


async def test_the_pairing_port_can_be_saved_while_the_integration_is_not_running(
    hass: HomeAssistant, ports
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        unique_id=DOMAIN,
        data={CONF_BROKER_HOST: "localhost"},
        options={CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: ports[1]},
    )
    entry.add_to_hass(hass)
    assert entry.state is ConfigEntryState.NOT_LOADED

    result = await _hub_settings(hass, entry)
    assert result["description_placeholders"]["cert_summary"] == "Unavailable"
    new_auth = _free_port()
    result = await _submit(hass, result, **{CONF_AUTH_PORT: new_auth, "renew_now": False})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert entry.options == {CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: new_auth}


async def test_pairing_is_refused_with_an_explanation_while_the_integration_is_not_running(
    hass: HomeAssistant, ports
) -> None:
    entry = MockConfigEntry(domain=DOMAIN, unique_id=DOMAIN, data={CONF_MQTT_PORT: ports[0]})
    entry.add_to_hass(hass)
    menu = await hass.config_entries.options.async_init(entry.entry_id)
    result = await hass.config_entries.options.async_configure(
        menu["flow_id"], {"next_step_id": "pair_purifier"}
    )
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "hub_not_running"


# -- Edges of the pairing wizard that test_pairing_flow does not reach ----------------------


def _bare_flow(hass: HomeAssistant, entry: MockConfigEntry) -> OpenixOptionsFlow:
    flow = OpenixOptionsFlow()
    flow.hass = hass
    flow.handler = entry.entry_id
    return flow


async def test_an_unexpected_failure_to_open_the_pairing_window_is_shown_and_retrying_works(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    options = hass.config_entries.options
    menu = await options.async_init(entry.entry_id)
    with patch.object(OpenixHub, "async_start_pairing", AsyncMock(side_effect=RuntimeError("no listener"))):
        result = await options.async_configure(menu["flow_id"], {"next_step_id": "pair_purifier"})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "pair_purifier"
    assert result["errors"] == {"base": "pairing_failed"}
    assert result["description_placeholders"]["error_detail"] == "no listener"
    assert not hub.pairing_active

    result = await options.async_configure(menu["flow_id"], {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS and hub.pairing_active
    options.async_abort(menu["flow_id"])
    await hass.async_block_till_done()


async def test_a_wait_for_a_purifier_that_fails_ends_in_the_try_again_menu(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    options = hass.config_entries.options
    menu = await options.async_init(entry.entry_id)
    with patch.object(OpenixHub, "async_wait_for_pairing", AsyncMock(side_effect=RuntimeError("lost"))):
        result = await options.async_configure(menu["flow_id"], {"next_step_id": "pair_purifier"})
        await hass.async_block_till_done()
        if result["type"] is FlowResultType.SHOW_PROGRESS:  # (a task that fails at once is done already)
            result = await options.async_configure(menu["flow_id"])
    assert result["type"] is FlowResultType.MENU and result["step_id"] == "pairing_timed_out"
    options.async_abort(menu["flow_id"])
    await hass.async_block_till_done()


async def test_naming_a_purifier_that_is_not_in_the_registry_yet_gets_one_more_try(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    flow = _bare_flow(hass, entry)
    flow._device_id = "aabbccddeeff_new"
    with patch.object(OpenixOptionsFlow, "_async_name_device", AsyncMock(return_value=False)):
        result = await flow.async_step_name_purifier()
        assert result["type"] is FlowResultType.FORM and not result["errors"]
        result = await flow.async_step_name_purifier({"name": "Bedroom"})
        assert result["errors"] == {"base": "device_not_ready"}
        assert next(k.default() for k in result["data_schema"].schema if str(k) == "name") == "Bedroom"
        result = await flow.async_step_name_purifier({"name": "Bedroom"})
    assert result["type"] is FlowResultType.MENU and result["step_id"] == "pair_next"
    assert flow._handled == ["aabbccddeeff_new"] and flow._last_name == "Bedroom"


async def test_naming_waits_about_three_seconds_for_the_device_then_gives_up(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    flow = _bare_flow(hass, entry)
    sleep = AsyncMock()
    with patch("custom_components.openix.config_flow.asyncio.sleep", sleep):
        assert await flow._async_name_device("not-registered", "Name", None) is False
    assert [call.args for call in sleep.await_args_list] == [(0.5,)] * 6


async def test_naming_without_a_running_integration_or_a_purifier_stops_the_wizard(
    hass: HomeAssistant, ports
) -> None:
    entry = MockConfigEntry(domain=DOMAIN, unique_id=DOMAIN, data={CONF_MQTT_PORT: ports[0]})
    entry.add_to_hass(hass)
    flow = _bare_flow(hass, entry)
    flow._device_id = "aabbccddeeff_new"
    result = await flow.async_step_name_purifier()
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "hub_not_running"


@pytest.mark.parametrize("step", ["pair_again", "pair_again_done"])
async def test_pairing_again_without_a_running_integration_stops_the_wizard(
    hass: HomeAssistant, ports, step: str
) -> None:
    entry = MockConfigEntry(domain=DOMAIN, unique_id=DOMAIN, data={CONF_MQTT_PORT: ports[0]})
    entry.add_to_hass(hass)
    flow = _bare_flow(hass, entry)
    flow._device_id = "aabbccddeeff_old"
    result = await getattr(flow, f"async_step_{step}")()
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "hub_not_running"
