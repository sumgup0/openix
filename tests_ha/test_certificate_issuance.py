"""Every purifier's certificate is recorded, so a later version can refuse any other one."""

from __future__ import annotations

import asyncio
import json
import ssl
from typing import Any

import pytest
from conftest import async_setup_openix
from homeassistant.core import HomeAssistant
from homeassistant.setup import async_setup_component
from openix_harness import DEVICE_ID, MAC, FakePurifier, Pki, wait_for
from pytest_homeassistant.components.diagnostics import get_diagnostics_for_config_entry

from custom_components.openix.certs import certificate_fingerprint
from custom_components.openix.const import STATE_STORAGE_KEY, STATE_STORAGE_VERSION
from custom_components.openix.hub import OpenixHub


def _fingerprint(purifier: FakePurifier) -> str:
    assert purifier._credentials is not None
    return certificate_fingerprint(ssl.PEM_cert_to_DER_cert(purifier._credentials[0]))


def _record(hass_storage: dict[str, Any]) -> dict[str, Any]:
    """What is on disk for the purifier right now ({} when nothing is)."""
    stored = hass_storage.get(STATE_STORAGE_KEY, {"data": {"devices": {}}})
    return stored["data"]["devices"].get(DEVICE_ID, {})


def _seed(hass_storage: dict[str, Any], **extra: Any) -> None:
    """A purifier saved by an earlier run; without extras, by a version before pinning."""
    hass_storage[STATE_STORAGE_KEY] = {
        "version": STATE_STORAGE_VERSION,
        "minor_version": 1,
        "key": STATE_STORAGE_KEY,
        "data": {
            "devices": {
                DEVICE_ID: {
                    "mac_hint": ":".join(MAC[i : i + 2] for i in range(0, 12, 2)),
                    "model_id": "C545",
                    "restore_after_power_loss": True,
                    "state": {},
                    **extra,
                }
            }
        },
    }


async def test_pairing_saves_the_certificate_at_once_even_if_the_purifier_stays_silent(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect(announce=False)
        await wait_for(lambda: _record(hass_storage), message="record saved")
    finally:
        await hub.async_stop_pairing()

    record = _record(hass_storage)
    assert record["v"] == 2
    assert (record["cert"]["alg"], record["cert"]["fp"]) == ("sha384", _fingerprint(purifier))
    assert record["cert"]["origin"] == "paired"
    assert hass_storage[STATE_STORAGE_KEY]["version"] == 1  # an older release can still load it


async def test_the_pin_survives_a_restart(
    hass: HomeAssistant, hass_storage, config_entry, online
) -> None:
    await online(A02="1")
    before = _record(hass_storage)["cert"]
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert await hass.config_entries.async_unload(config_entry.entry_id)  # saves again
    assert _record(hass_storage)["cert"] == before


async def test_a_purifier_saved_before_pinning_adopts_the_certificate_it_connects_with(
    hass: HomeAssistant, hass_storage, config_entry, pki: Pki, ports
) -> None:
    _seed(hass_storage)
    await async_setup_openix(hass, config_entry)
    purifier = FakePurifier(pki, ports[0])
    try:
        await purifier.connect()
        await wait_for(lambda: "cert" in _record(hass_storage), message="pin saved")
        assert purifier.connected
    finally:
        await purifier.close()
    assert _record(hass_storage)["cert"]["fp"] == _fingerprint(purifier)
    assert _record(hass_storage)["cert"]["origin"] == "adopted"


@pytest.mark.parametrize("window_open_on_connect", [True, False])
async def test_a_re_paired_purifier_is_pinned_to_the_new_certificate_once_it_connects(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, online, window_open_on_connect: bool
) -> None:
    purifier: FakePurifier = await online(A02="1")
    old = _record(hass_storage)["cert"]
    await purifier.drop()

    await hub.async_start_pairing()
    await purifier.provision(hub.auth_port)
    assert hub._ledger.saved_pin(DEVICE_ID) == old  # issued, not yet used
    if not window_open_on_connect:
        await hub.async_stop_pairing()
    await purifier.connect()
    await wait_for(lambda: _record(hass_storage)["cert"] != old, message="new pin saved")
    await hub.async_stop_pairing()
    assert _record(hass_storage)["cert"]["fp"] == _fingerprint(purifier)


async def test_an_unreadable_pin_is_reported_and_kept_as_it_is(
    hass: HomeAssistant, hass_storage, config_entry, pki: Pki, ports, caplog
) -> None:
    damaged = {"alg": "sha999", "fp": "00", "origin": "paired", "at": "2026-12-21T10:00:00+00:00"}
    _seed(hass_storage, v=2, cert=damaged)
    await async_setup_openix(hass, config_entry)
    purifier = FakePurifier(pki, ports[0])
    try:
        await purifier.connect()
    finally:
        await purifier.close()
    assert await hass.config_entries.async_unload(config_entry.entry_id)
    assert _record(hass_storage)["cert"] == damaged
    assert "certificate record" in caplog.text


async def test_diagnostics_tell_whether_a_purifier_is_pinned_without_the_fingerprint(
    hass: HomeAssistant, hass_client, config_entry, hub: OpenixHub, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    assert await async_setup_component(hass, "diagnostics", {})
    diag = await get_diagnostics_for_config_entry(hass, hass_client, config_entry)
    assert diag["purifiers"][0]["certificate"] == {"pinned": True, "origin": "paired"}
    assert _fingerprint(purifier) not in json.dumps(diag)


async def test_a_removed_purifier_cannot_rejoin_in_the_window_that_issued_its_certificate(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        await wait_for(lambda: DEVICE_ID in hub.devices, message="paired")
        await hub.async_forget_device(DEVICE_ID)
        await wait_for(lambda: not purifier.connected, message="session closed")

        await purifier.connect(announce=False)
        await wait_for(lambda: not purifier.connected, message="old certificate refused")
        assert DEVICE_ID not in hub.devices

        # Paired again in the same window it returns, and the wizard hears about it
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        async with asyncio.timeout(5):
            assert await hub.async_wait_for_pairing() == DEVICE_ID
        assert DEVICE_ID in hub.devices
    finally:
        await hub.async_stop_pairing()


async def test_the_pairing_list_forgets_a_purifier_removed_during_the_window(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
        await hub.async_forget_device(DEVICE_ID)
        assert hub.get_pairing_snapshot()["newly_paired"] == []
    finally:
        await hub.async_stop_pairing()


async def test_removing_a_purifier_cancels_the_pairing_it_had_started(
    hass: HomeAssistant, hub: OpenixHub, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await hub.async_start_pairing()
    try:
        path = f"/auth/register/token/{MAC}"
        token = (await purifier._auth_get(hub.auth_port, path))["body"]["token"]
        await hub.async_forget_device(DEVICE_ID)
        reply = await purifier._auth_get(hub.auth_port, f"/auth/register/auth/{MAC}/{token}")
        assert reply["headers"]["resultCode"] == "F100"
    finally:
        await hub.async_stop_pairing()
