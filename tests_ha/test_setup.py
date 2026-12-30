"""Starting and stopping the config entry, and registering the dashboard card."""

from __future__ import annotations

import asyncio
import logging
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from homeassistant.config_entries import ConfigEntries, ConfigEntryState
from homeassistant.const import EVENT_HOMEASSISTANT_STARTED, EVENT_HOMEASSISTANT_STOP
from homeassistant.core import CoreState, HomeAssistant
from homeassistant.setup import async_setup_component
from pytest_homeassistant.common import MockConfigEntry

from custom_components.openix.acme import CertProvisionError
from custom_components.openix.certs import CertStatus, OpenixCertStore
from custom_components.openix.const import CARD_URL
from custom_components.openix.hub import OpenixHub

from conftest import async_setup_openix
from openix_harness import wait_for


async def _broker_answers(port: int) -> bool:
    try:
        _reader, writer = await asyncio.open_connection("127.0.0.1", port)
    except OSError:
        return False
    writer.close()
    return True


# -- Setup and shutdown --------------------------------------------------------------------


@pytest.fixture
def no_valid_certificate(monkeypatch: pytest.MonkeyPatch) -> SimpleNamespace:
    """A hub whose stored certificate is unusable until a renewal succeeds."""
    state = SimpleNamespace(valid=False)

    def _status(self: OpenixCertStore) -> CertStatus:
        return CertStatus(
            mode=self.mode,
            hostname=self.broker_host,
            valid=state.valid,
            not_after=None,
            days_remaining=30 if state.valid else None,
            needs_renewal=not state.valid,
        )

    monkeypatch.setattr(OpenixCertStore, "get_status", _status)
    return state


async def test_without_a_valid_certificate_one_is_ordered_before_the_broker_listens(
    hass: HomeAssistant, config_entry, ports, no_valid_certificate, monkeypatch: pytest.MonkeyPatch
) -> None:
    answered_during_order: list[bool] = []

    async def _renew(self: OpenixCertStore, *_args, **_kwargs) -> bool:
        answered_during_order.append(await _broker_answers(ports[0]))
        no_valid_certificate.valid = True
        return True

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _renew)
    await async_setup_openix(hass, config_entry)
    assert answered_during_order == [False]
    assert await _broker_answers(ports[0])


async def test_a_certificate_that_cannot_be_ordered_makes_setup_retry_and_says_why(
    hass: HomeAssistant, config_entry, ports, no_valid_certificate, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def _renew(self: OpenixCertStore, *_args, **_kwargs) -> bool:
        raise CertProvisionError("relay unreachable")

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _renew)
    await hass.config_entries.async_setup(config_entry.entry_id)
    await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_RETRY
    assert config_entry.error_reason_translation_key == "certificate_unavailable"
    assert "relay unreachable" in str(config_entry.reason)
    assert not await _broker_answers(ports[0])


async def test_an_unexpected_start_failure_is_retried_too(hass: HomeAssistant, config_entry) -> None:
    with patch.object(OpenixHub, "async_start", side_effect=RuntimeError("surprise")):
        await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_RETRY
    assert config_entry.error_reason_translation_key == "setup_failed"
    assert "surprise" in str(config_entry.reason)


async def test_a_failure_after_the_broker_started_does_not_leave_it_running(
    hass: HomeAssistant, config_entry, ports
) -> None:
    # The next attempt would find its own port taken
    with patch.object(ConfigEntries, "async_forward_entry_setups", side_effect=RuntimeError("no platforms")):
        assert not await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
    assert config_entry.state is ConfigEntryState.SETUP_ERROR
    assert not await _broker_answers(ports[0])


async def test_the_broker_closes_when_home_assistant_stops(hass: HomeAssistant, hub: OpenixHub, ports) -> None:
    assert await _broker_answers(ports[0])
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STOP)
    await wait_for(lambda: not hub.mqtt_server.is_running, message="broker stopped")
    assert not await _broker_answers(ports[0])


# -- The dashboard card --------------------------------------------------------------------


def _card_urls(hass: HomeAssistant) -> list[str]:
    items = hass.data["lovelace"].resources.async_items()
    return [item["url"] for item in items if item["url"].split("?")[0] == CARD_URL]


async def test_an_update_changes_the_card_address_in_place(
    hass: HomeAssistant, config_entry: MockConfigEntry, hub: OpenixHub
) -> None:
    # Browsers keep the card they have until its address changes; a second entry would load it twice
    (current,) = _card_urls(hass)
    assert current.startswith(f"{CARD_URL}?v=")
    resources = hass.data["lovelace"].resources
    (item,) = [one for one in resources.async_items() if one["url"] == current]
    await resources.async_update_item(item["id"], {"url": f"{CARD_URL}?v=0.0.1"})

    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert _card_urls(hass) == [current]


async def test_the_card_is_added_once_home_assistant_has_started(hass: HomeAssistant, config_entry) -> None:
    hass.set_state(CoreState.starting)
    await async_setup_openix(hass, config_entry)
    assert _card_urls(hass) == []

    hass.set_state(CoreState.running)
    hass.bus.async_fire(EVENT_HOMEASSISTANT_STARTED)
    await hass.async_block_till_done()
    assert len(_card_urls(hass)) == 1


async def test_with_yaml_resources_the_log_names_the_address_to_add(
    hass: HomeAssistant, config_entry, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger="custom_components.openix")
    assert await async_setup_component(hass, "lovelace", {})
    monkeypatch.setattr(hass.data["lovelace"], "resource_mode", "yaml")
    await async_setup_openix(hass, config_entry)
    assert f"add {CARD_URL} manually" in caplog.text
    assert _card_urls(hass) == []


async def test_a_card_that_cannot_be_registered_does_not_stop_the_purifiers(
    hass: HomeAssistant, config_entry, ports, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    assert await async_setup_component(hass, "lovelace", {})

    async def _refuse(_data: dict) -> None:
        raise ValueError("storage is read-only")

    monkeypatch.setattr(hass.data["lovelace"].resources, "async_create_item", _refuse)
    await async_setup_openix(hass, config_entry)
    assert config_entry.state is ConfigEntryState.LOADED
    assert await _broker_answers(ports[0])
    assert "Could not register Openix card resource" in caplog.text
