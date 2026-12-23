"""Pairing a purifier again: one chosen purifier, and its old certificate works until the new one does."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from openix_harness import DEVICE_ID, MAC, FakePurifier, Pki, wait_for

from custom_components.openix import async_remove_config_entry_device, issuance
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


async def test_a_new_certificate_left_unused_past_its_lifetime_is_refused(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier, monkeypatch
) -> None:
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await paired.provision(hub.auth_port)
    await hub.async_stop_pairing()
    later = datetime.now(UTC) + timedelta(minutes=11)  # the lifetime is ten minutes
    monkeypatch.setattr(issuance, "_utc_now", lambda: later)
    await paired.drop()
    await paired.connect(announce=False)
    await wait_for(lambda: not paired.connected, message="refused")
    assert not hub.devices[DEVICE_ID].connected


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
    # It could not be given back this id, and Openix would refuse it under another one
    hub.seed_device("other_shape", mac_hint=OTHER_MAC)
    assert hub.pair_again_ids() == [DEVICE_ID]
    for device_id in ("no_mac", "other_shape", "nobody"):
        with pytest.raises(HomeAssistantError) as err:
            await hub.async_start_pairing(pair_again_id=device_id)
        assert err.value.translation_key == "cannot_pair_again"
        assert not hub.pairing_active


async def test_every_certificate_of_a_re_pair_leads_back_to_the_same_device_id(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier
) -> None:
    entities = {state.entity_id for state in hass.states.async_all()}
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    for _attempt in range(2):  # the first reply may get lost
        await paired.provision(hub.auth_port)
        assert paired.device_id == DEVICE_ID
    await paired.drop()
    await paired.connect()
    await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    await hub.async_stop_pairing()
    await hass.async_block_till_done()
    assert list(hub.devices) == [DEVICE_ID]
    assert {state.entity_id for state in hass.states.async_all()} == entities


async def test_only_the_purifier_being_re_paired_gets_a_token_that_can_be_known_beforehand(
    hass: HomeAssistant, hub: OpenixHub, paired: FakePurifier, stranger: FakePurifier
) -> None:
    async def token(unit: FakePurifier) -> str:
        reply = await unit._auth_get(hub.auth_port, f"/auth/register/token/{unit.mac}")
        return str(reply["body"]["token"])

    old = DEVICE_ID.partition("_")[2]
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    assert await token(paired) == old
    await hub.async_forget_device(DEVICE_ID)
    await hub.async_start_pairing()
    assert await token(paired) != old  # deleted, so it starts over as a new one
    assert len(await token(stranger)) == 10
    await hub.async_stop_pairing()


# --- paired twice with a version that did not give the id back --------------------------------

LATER_ID = f"{MAC}_LATER00001"


@pytest.fixture
async def with_two_ids(hub: OpenixHub, paired: FakePurifier) -> FakePurifier:
    """The unit now connects under a second id; the first one stays behind, unused."""
    await paired.drop()
    await wait_for(lambda: not hub.devices[DEVICE_ID].connected)
    hub._ledger.forget(DEVICE_ID, MAC)  # that version recorded no certificates
    hub._on_device_new(hub.seed_device(LATER_ID, mac_hint=MAC))
    paired.device_id = LATER_ID
    await paired.connect()
    await wait_for(lambda: hub.devices[LATER_ID].connected)
    return paired


@pytest.mark.parametrize("chosen", [DEVICE_ID, LATER_ID])
async def test_a_purifier_with_two_ids_is_re_paired_under_the_one_it_uses(
    hass: HomeAssistant, hub: OpenixHub, with_two_ids: FakePurifier, chosen: str
) -> None:
    assert hub.pair_again_ids() == [LATER_ID]
    await hub.async_start_pairing(pair_again_id=chosen)
    await with_two_ids.provision(hub.auth_port)
    assert with_two_ids.device_id == LATER_ID
    await with_two_ids.drop()
    await with_two_ids.connect()
    await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [LATER_ID])
    await hub.async_stop_pairing()


async def test_the_id_in_use_is_still_known_after_a_restart_while_the_purifier_is_off(
    hass: HomeAssistant, config_entry, hub: OpenixHub, with_two_ids: FakePurifier
) -> None:
    await with_two_ids.report(A02="1")
    await with_two_ids.drop()
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    assert config_entry.runtime_data.pair_again_ids() == [LATER_ID]


async def test_deleting_a_purifier_forgets_every_id_it_has(
    hass: HomeAssistant, hass_storage, config_entry, hub: OpenixHub, with_two_ids: FakePurifier
) -> None:
    await hass.async_block_till_done()
    registry = dr.async_get(hass)
    (device,) = dr.async_entries_for_config_entry(registry, config_entry.entry_id)
    assert {ident for _domain, ident in device.identifiers} == {DEVICE_ID, LATER_ID}
    assert await async_remove_config_entry_device(hass, config_entry, device)
    assert not hub.devices
    assert hass_storage[STATE_STORAGE_KEY]["data"]["devices"] == {}


async def test_the_unused_id_of_a_purifier_with_two_ids_accepts_no_certificate(
    hass: HomeAssistant, hub: OpenixHub, with_two_ids: FakePurifier, pki: Pki, ports
) -> None:
    # Only the id in use has a certificate on record; the other one has none to compare with
    assert hub.certificate_pin(LATER_ID) is not None and hub.certificate_pin(DEVICE_ID) is None
    copy = FakePurifier(pki, ports[0], device_id=DEVICE_ID)  # an old certificate for this MAC
    try:
        await copy.connect(announce=False)
        await wait_for(lambda: not copy.connected, message="refused")
    finally:
        await copy.close()
    assert not hub.devices[DEVICE_ID].connected and hub.certificate_pin(DEVICE_ID) is None
    assert with_two_ids.connected


async def test_of_two_ids_the_connected_one_counts_then_the_recorded_one_then_the_later_one(
    hass: HomeAssistant, hub: OpenixHub
) -> None:
    first, later = f"{OTHER_MAC}_FIRST00001", f"{OTHER_MAC}_LATER00001"
    for device_id in (first, later):
        hub.seed_device(device_id, mac_hint=OTHER_MAC)
    assert hub.pair_again_ids() == [later]
    hub._ledger.bind(first, OTHER_MAC, "a" * 96, "2026-12-21T00:00:00+00:00")
    assert hub.pair_again_ids() == [first]
    hub.devices[later].connected = True
    assert hub.pair_again_ids() == [later]
    hub.devices[later].connected = False
