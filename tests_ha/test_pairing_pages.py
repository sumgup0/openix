"""The pages served without login say nothing useful while no pairing window is open."""

from __future__ import annotations

import pytest

from homeassistant.core import HomeAssistant

from custom_components.openix.hub import OpenixHub

PAGES = ("/openix/pair", "/openix/pair.py", "/openix/pair.ps1")


@pytest.mark.parametrize("path", PAGES)
async def test_a_page_is_refused_while_no_pairing_window_is_open(
    hass: HomeAssistant, hub: OpenixHub, hass_client_no_auth, path: str
) -> None:
    client = await hass_client_no_auth()
    response = await client.get(path)
    text = await response.text()
    assert response.status == 403
    assert "pairing window is closed" in text
    # Nobody has logged in: the refusal must not say where the purifiers connect
    assert hub.cert_store.broker_host and hub.cert_store.broker_host not in text


async def test_the_status_of_a_closed_window_has_no_events(
    hass: HomeAssistant, hub: OpenixHub, hass_client_no_auth
) -> None:
    hub._record_pairing_event("info", "left over from the last window")
    client = await hass_client_no_auth()
    response = await client.get("/openix/pair/status")
    assert response.status == 200
    assert await response.json() == {"active": False, "remaining_s": 0, "events": [], "connected_count": 0}


@pytest.mark.parametrize("path", [*PAGES, "/openix/pair/status"])
async def test_the_pages_answer_unavailable_while_the_integration_is_not_running(
    hass: HomeAssistant, config_entry, hub: OpenixHub, hass_client_no_auth, path: str
) -> None:
    # Home Assistant cannot unregister a page, so they outlive the config entry
    client = await hass_client_no_auth()
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    response = await client.get(path)
    assert response.status == 503
