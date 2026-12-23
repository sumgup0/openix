"""The one-time key of a pairing window, from the wizard to the purifier."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from openix_harness import DEVICE_ID, MAC, FakePurifier, wait_for
from pytest_homeassistant.components.diagnostics import get_diagnostics_for_config_entry

from custom_components.openix.const import DOMAIN
from custom_components.openix.hub import OpenixHub

LONG_HOST = "a-rather-long-name.for-a-purifier-hub.example.com"


async def _status(hub: OpenixHub, prefix: str, rest: str) -> int:
    """What /auth answers to a device that asks under this prefix."""
    reply = await hub.auth_server._route_request(f"{prefix}/register/{rest}", "10.0.0.66")
    return int(reply.split()[1])


async def _start(hass: HomeAssistant, *, response: bool, **data) -> dict | None:
    return await hass.services.async_call(DOMAIN, "start_pairing", data, blocking=True, return_response=response)


async def _open_wizard(hass: HomeAssistant, config_entry, choice: str = "pair_purifier") -> dict:
    options = hass.config_entries.options
    menu = await options.async_init(config_entry.entry_id)
    return await options.async_configure(menu["flow_id"], {"next_step_id": choice})


async def test_every_window_requires_a_new_key(hass: HomeAssistant, hub: OpenixHub) -> None:
    assert hub.window_key is None
    seen = set()
    for _ in range(2):
        await hub.async_start_pairing()
        key = hub.window_key
        assert key and await _status(hub, f"/auth/{key}", f"token/{MAC}") == 200
        for prefix in ("/auth", *(f"/auth/{old}" for old in seen)):
            assert await _status(hub, prefix, f"token/{MAC}") == 404
        await hub.async_start_pairing()  # extended: the command the user copied still works
        assert hub.window_key == key
        seen.add(key)
        await hub.async_stop_pairing()
        assert hub.window_key is None
    assert len(seen) == 2


async def test_the_wizard_hands_out_the_key_and_the_purifier_pairs_with_it(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier
) -> None:
    result = await _open_wizard(hass, config_entry)
    shown = result["description_placeholders"]
    key = hub.window_key
    assert key
    assert f"--window-key {key}" in shown["mac_cmd"]
    assert f"-WindowKey {key}" in shown["win_cmd"]
    assert shown["pair_url"].endswith(f"/openix/pair#{key}")
    await purifier.provision(hub.auth_port)
    await purifier.connect()
    await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_the_wizard_commands_pin_the_helpers_exactly_as_home_assistant_serves_them(
    hass: HomeAssistant, config_entry, hub: OpenixHub, hass_client_no_auth
) -> None:
    # If the wizard stopped passing the digests, its commands would fall back to downloading
    # the helper without a hash; nothing else would notice.
    result = await _open_wizard(hass, config_entry)
    shown = result["description_placeholders"]
    client = await hass_client_no_auth()
    try:
        for path, command, fold in (
            ("/openix/pair.py", shown["mac_cmd"], False),
            ("/openix/pair.ps1", shown["win_cmd"], True),
        ):
            response = await client.get(f"{path}?pinned")
            assert response.status == 200, path
            digest = hashlib.sha384(await response.read()).hexdigest()
            assert (digest in command.lower()) if fold else (digest in command), path
            assert f"{path}?pinned'" in command, path
    finally:
        hass.config_entries.options.async_abort(result["flow_id"])


async def test_re_pairing_hands_out_a_key_too(hass: HomeAssistant, config_entry, hub: OpenixHub, online) -> None:
    await online(A02="1")
    result = await _open_wizard(hass, config_entry, "pair_again")
    assert hub.window_key and hub.window_key in result["description_placeholders"]["mac_cmd"]
    assert await _status(hub, "/auth", f"token/{MAC}") == 404
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_nothing_that_needs_no_login_and_no_log_contains_the_key(
    hass: HomeAssistant, config_entry, hub: OpenixHub, purifier: FakePurifier, hass_client, hass_client_no_auth, caplog
) -> None:
    caplog.set_level(logging.DEBUG)
    result = await _open_wizard(hass, config_entry)
    key = hub.window_key
    assert key
    for path in (f"/auth/{key}/other", f"/{key}", f"/auth/{key}/register/token/nonsense"):
        await hub.auth_server._route_request(path, "10.0.0.5")
    await purifier.provision(hub.auth_port)

    client = await hass_client_no_auth()
    for path in ("/openix/pair", "/openix/pair.py", "/openix/pair.ps1", "/openix/pair/status"):
        response = await client.get(path)
        assert response.status == 200, path
        text = await response.text()
        assert key not in text, path
        if path == "/openix/pair/status":
            assert "[key]" in text and "cert_issued" in text
    assert "KEY_REQUIRED = True" in await (await client.get("/openix/pair.py")).text()
    assert "$KeyRequired = $true" in await (await client.get("/openix/pair.ps1")).text()

    assert key not in hub.auth_url
    assert key not in json.dumps(hub.get_pairing_snapshot())
    assert key not in json.dumps(await get_diagnostics_for_config_entry(hass, hass_client, config_entry))
    ours = [record.getMessage() for record in caplog.records if "openix" in record.name]
    assert ours and not [line for line in ours if key in line]
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_the_open_listener_gives_nothing_to_a_device_without_the_key_or_with_a_wrong_one(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier, hass_client_no_auth
) -> None:
    await hub.async_start_pairing()
    key = hub.window_key
    assert key
    wrong = "W" * len(key)
    token_path = f"/auth/register/token/{MAC}"
    for asked_with in (None, wrong):
        assert await purifier.auth_request(hub.auth_port, token_path, key=asked_with) == (404, {"error": "not found"})
    # Not even with the token of a request that had the key
    status, body = await purifier.auth_request(hub.auth_port, token_path, key=key)
    assert status == 200
    cert_path = f"/auth/register/auth/{MAC}/{body['body']['token']}"
    for asked_with in (None, wrong):
        status, body = await purifier.auth_request(hub.auth_port, cert_path, key=asked_with)
        assert (status, body) == (404, {"error": "not found"})
    assert not hub._ledger.was_issued(MAC)

    # Anything on the network can send such a request with any MAC it likes: the page that
    # needs no login must not show part of it as if it were a purifier's
    response = await (await hass_client_no_auth()).get("/openix/pair/status")
    refusals = [event for event in (await response.json())["events"] if event["stage"] == "window_key"]
    assert len(refusals) == 4
    assert all(event["mac_tail"] == "" for event in refusals)
    await hub.async_stop_pairing()


# ------------------------------------------------------------------ the action


async def test_the_action_returns_the_key_when_the_caller_asks_for_it(hass: HomeAssistant, hub: OpenixHub) -> None:
    response = await _start(hass, response=True)
    assert response == {"window_key": hub.window_key} and hub.window_key
    assert await _status(hub, "/auth", f"token/{MAC}") == 404
    assert await _start(hass, response=True) == response  # extended, same key
    await hub.async_stop_pairing()


async def test_the_action_without_a_response_opens_a_window_without_a_key_and_says_so(
    hass: HomeAssistant, hub: OpenixHub, caplog
) -> None:
    assert await _start(hass, response=False) is None
    assert hub.pairing_active and hub.window_key is None
    assert await _status(hub, "/auth", f"token/{MAC}") == 200
    assert "without a pairing key" in caplog.text
    assert any("without a pairing key" in event["message"] for event in hub.get_pairing_snapshot()["events"])
    await hub.async_stop_pairing()


async def test_the_action_without_a_response_leaves_the_key_of_an_open_window_in_place(
    hass: HomeAssistant, hub: OpenixHub
) -> None:
    await hub.async_start_pairing()
    key = hub.window_key
    await _start(hass, response=False)
    assert key and hub.window_key == key
    await hub.async_stop_pairing()


async def test_an_action_without_a_response_arriving_while_the_wizard_opens_its_window_leaves_the_key_in_place(
    hass: HomeAssistant, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Starting the listener yields to a thread; slowed down here so that the second call is
    # certain to arrive while the first one is still in it
    real_start = hub.auth_server.async_start
    entered = asyncio.Event()

    async def slow_start() -> None:
        entered.set()
        await asyncio.sleep(0.2)
        await real_start()

    monkeypatch.setattr(hub.auth_server, "async_start", slow_start)
    wizard = hass.async_create_task(hub.async_start_pairing())
    await entered.wait()
    key = hub.auth_server.window_key
    automation = hass.async_create_task(hub.async_start_pairing(with_key=False))
    first, second = await asyncio.gather(wizard, automation)
    assert key and hub.window_key == key
    assert second is first  # extended, not replaced
    assert not any("without a pairing key" in event["message"] for event in hub.get_pairing_snapshot()["events"])
    await hub.async_stop_pairing()


async def test_a_window_without_a_key_is_replaced_by_one_that_needs_it(hass: HomeAssistant, hub: OpenixHub) -> None:
    window = await hub.async_start_pairing(with_key=False)
    assert await _status(hub, "/auth", f"token/{MAC}") == 200
    token = hub.auth_server._tokens[MAC][0]
    assert await hub.async_start_pairing() is not window
    assert hub.window_key
    assert await _status(hub, f"/auth/{hub.window_key}", f"auth/{MAC}/{token}") == 200  # answered F100:
    assert MAC not in hub.auth_server._tokens  # what was asked for before the key counts no more
    assert not hub._ledger.was_issued(MAC)
    await hub.async_stop_pairing()


# ------------------------------------------------------------------ a hostname that leaves no room


async def test_the_whole_address_stays_within_what_a_c545_was_seen_to_accept(
    hass: HomeAssistant, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(hub, "auth_port", 443)
    room = 63 - len("https:///auth/") - 16
    for length, fits in ((room, True), (room + 1, False)):
        monkeypatch.setattr(type(hub.cert_store), "broker_host", "h" * length)
        assert hub.window_key_fits is fits


async def test_a_hostname_too_long_for_a_key_still_pairs_after_the_wizard_said_so(
    hass: HomeAssistant, config_entry, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch, caplog
) -> None:
    monkeypatch.setattr(type(hub.cert_store), "broker_host", LONG_HOST)
    options = hass.config_entries.options
    result = await _open_wizard(hass, config_entry)
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"base": "no_window_key"}
    assert not hub.pairing_active

    result = await options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active and hub.window_key is None
    shown = result["description_placeholders"]
    assert not re.search("window-?key|#", "".join(shown.values()), re.IGNORECASE)
    assert "without a pairing key" in caplog.text
    window = hub._pairing_window
    assert await _start(hass, response=True) == {"window_key": None}
    assert hub._pairing_window is window  # nothing better to replace it with
    options.async_abort(result["flow_id"])
