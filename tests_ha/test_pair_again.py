"""Pairing a purifier again: one chosen purifier, and its old certificate works until the new one does."""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from openix_harness import DEVICE_ID, MAC, FakePurifier, Pki, wait_for

from custom_components.openix import hub as hub_module
from custom_components.openix.const import STATE_STORAGE_KEY
from custom_components.openix.hub import OpenixHub

OTHER_MAC = "112233445566"


def _record(hass_storage: dict[str, Any]) -> dict[str, Any]:
    return hass_storage[STATE_STORAGE_KEY]["data"]["devices"][DEVICE_ID]


async def _token_code(unit: FakePurifier, hub: OpenixHub) -> str:
    reply = await unit._auth_get(hub.auth_port, f"/auth/register/token/{unit.mac}")
    return str(reply["headers"]["resultCode"])


@pytest.fixture
async def paired(online) -> FakePurifier:
    """A purifier that is paired and connected."""
    return await online(A02="1")


@pytest.fixture
async def stranger(pki: Pki, ports: tuple[int, int]):
    unit = FakePurifier(pki, ports[0], mac=OTHER_MAC, device_id=f"{OTHER_MAC}_x")
    yield unit
    await unit.close()


async def test_a_re_pair_window_issues_only_for_the_chosen_purifier(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier, stranger: FakePurifier
) -> None:
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    assert await _token_code(stranger, hub) == "F100"
    assert await _token_code(paired, hub) == "S100"
    # An ordinary window opened after it starts over and serves new purifiers again
    await hub.async_start_pairing()
    assert await _token_code(stranger, hub) == "S100"
    await hub.async_stop_pairing()


async def test_a_re_pair_is_not_finished_by_the_old_certificate_reconnecting(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, paired: FakePurifier
) -> None:
    old = paired._credentials
    before = _record(hass_storage)["cert"]
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    waiting = asyncio.create_task(hub.async_wait_for_pairing())
    await paired.provision(hub.auth_port)
    new, paired._credentials = paired._credentials, old
    await paired.drop()
    await paired.connect()
    await wait_for(lambda: hub.devices[DEVICE_ID].connected)
    await asyncio.sleep(0.2)
    assert not waiting.done()
    assert hub.get_pairing_snapshot()["newly_paired"] == []

    paired._credentials = new
    await paired.drop()
    await paired.connect()
    async with asyncio.timeout(5):
        assert await waiting == DEVICE_ID
    await hub.async_stop_pairing()
    await wait_for(lambda: _record(hass_storage)["cert"] != before, message="new pin saved")
    assert "next_certs" not in _record(hass_storage)


async def test_the_new_certificate_is_saved_before_the_purifier_gets_it(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, paired: FakePurifier
) -> None:
    before = _record(hass_storage)["cert"]
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    record = _record(hass_storage)
    assert record["cert"] == before
    assert len(record["next_certs"]) == 1 and record["next_certs"][0]["fp"] != before["fp"]
    await hub.async_stop_pairing()


async def test_a_restart_between_issue_and_connection_of_a_re_pair_accepts_the_new_certificate(
    hass: HomeAssistant, hass_storage, config_entry, hub: OpenixHub, paired: FakePurifier
) -> None:
    before = _record(hass_storage)["cert"]
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    offered = _record(hass_storage)["next_certs"][0]["fp"]
    await paired.drop()
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()

    await paired.connect()
    await wait_for(lambda: _record(hass_storage)["cert"] != before, message="new pin saved")
    assert _record(hass_storage)["cert"]["fp"] == offered


@pytest.mark.parametrize("closed", ["by the user", "by itself"])
async def test_a_copy_of_the_old_certificate_cannot_undo_a_re_pair_just_after_the_window_closed(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, paired: FakePurifier, closed: str
) -> None:
    hub._pairing_closed_at = float("-inf")  # Home Assistant has been running for a long time
    before = _record(hass_storage)["cert"]
    old = paired._credentials
    await hub.async_start_pairing(1, pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    new = paired._credentials
    if closed == "by the user":
        await hub.async_stop_pairing()
    await wait_for(lambda: not hub.pairing_active)

    # Whoever holds a copy connects and reports first; the purifier needs about 15 s
    paired._credentials = old
    await paired.drop()
    await paired.connect()
    await paired.report(A02="0")
    await asyncio.sleep(0.2)
    assert "next_certs" in _record(hass_storage)

    paired._credentials = new
    await paired.drop()
    await paired.connect()
    await wait_for(lambda: _record(hass_storage)["cert"] != before, message="new pin saved")


async def test_a_restart_gives_the_purifier_the_same_time_to_use_its_new_certificate(
    hass: HomeAssistant, hass_storage, config_entry, hub: OpenixHub, paired: FakePurifier
) -> None:
    old = paired._credentials
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    paired._credentials = old
    await paired.drop()
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    await paired.connect()
    await paired.report(A02="0")
    await asyncio.sleep(0.2)
    assert "next_certs" in _record(hass_storage)


async def test_an_abandoned_re_pair_leaves_the_old_certificate_and_drops_the_unused_one(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, paired: FakePurifier, monkeypatch
) -> None:
    before = _record(hass_storage)["cert"]
    old = paired._credentials
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)  # whoever asked, the purifier itself never switched
    paired._credentials = old
    await paired.report(A02="1")
    await asyncio.sleep(0.2)
    assert "next_certs" in _record(hass_storage)  # still open: the purifier may yet switch
    await hub.async_stop_pairing()
    assert "next_certs" in _record(hass_storage)  # closing alone proves nothing

    monkeypatch.setattr(hub_module, "NEW_CERTIFICATE_GRACE_S", 0.0)
    await paired.report(A02="0")
    await wait_for(lambda: "next_certs" not in _record(hass_storage), message="unused one dropped")
    assert paired.connected and _record(hass_storage)["cert"] == before


async def test_a_purifier_that_switches_after_the_window_closed_can_still_use_its_new_certificate(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, paired: FakePurifier
) -> None:
    before = _record(hass_storage)["cert"]
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    offered = _record(hass_storage)["next_certs"][0]["fp"]
    await hub.async_stop_pairing()
    await paired.drop()  # losing the old connection is part of switching, not a sign of using it
    await wait_for(lambda: not hub.devices[DEVICE_ID].connected)
    await hass.async_block_till_done()
    assert "next_certs" in _record(hass_storage)

    await paired.connect()
    await wait_for(lambda: _record(hass_storage)["cert"] != before, message="new pin saved")
    assert _record(hass_storage)["cert"]["fp"] == offered


async def test_a_re_pair_window_does_not_add_a_second_purifier_with_the_same_mac(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier, pki: Pki, ports
) -> None:
    twin = FakePurifier(pki, ports[0], mac=MAC, device_id=f"{MAC}_twin")
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    try:
        await twin.provision(hub.auth_port)
        await twin.connect(announce=False)
        await wait_for(lambda: not twin.connected, message="twin refused")
    finally:
        await twin.close()
        await hub.async_stop_pairing()
    assert list(hub.devices) == [DEVICE_ID]


async def test_removing_the_chosen_purifier_closes_its_re_pair_window(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier
) -> None:
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    waiting = asyncio.create_task(hub.async_wait_for_pairing())
    await hub.async_forget_device(DEVICE_ID)
    async with asyncio.timeout(5):
        assert await waiting is None
    assert not hub.pairing_active


async def test_only_a_known_purifier_with_a_recorded_mac_can_be_paired_again(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier
) -> None:
    hub.seed_device("no_mac")
    assert hub.pair_again_ids() == [DEVICE_ID]
    for device_id in ("no_mac", "nobody"):
        with pytest.raises(HomeAssistantError) as err:
            await hub.async_start_pairing(pair_again_id=device_id)
        assert err.value.translation_key == "cannot_pair_again"
        assert not hub.pairing_active
