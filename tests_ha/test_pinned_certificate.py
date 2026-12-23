"""Only the certificate recorded for a purifier is accepted, and the user hears about others."""

from __future__ import annotations

import pytest
from conftest import async_setup_openix
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import issue_registry as ir
from openix_harness import DEVICE_ID, MAC, FakePurifier, Pki, wait_for

from custom_components.openix import hub as hub_module
from custom_components.openix.const import DOMAIN, STATE_STORAGE_KEY, STATE_STORAGE_VERSION
from custom_components.openix.hub import OpenixHub, purifier_device_entry


@pytest.fixture
async def intruder(pki: Pki, ports: tuple[int, int]):
    """Holds a valid certificate for the same purifier that was issued some other time."""
    unit = FakePurifier(pki, ports[0])
    yield unit
    await unit.close()


async def _refused(unit: FakePurifier) -> None:
    await unit.connect(announce=False)
    await wait_for(lambda: not unit.connected, message="refused")


def _issue(hass: HomeAssistant) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, f"purifier_refused_{DEVICE_ID}")


def _issue_key(hass: HomeAssistant) -> str | None:
    issue = _issue(hass)
    return issue.translation_key if issue else None


async def _pair_again(hub: OpenixHub, purifier: FakePurifier) -> None:
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    try:
        await purifier.provision(hub.auth_port)
        await purifier.drop()
        await purifier.connect()
        await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    finally:
        await hub.async_stop_pairing()


async def test_a_certificate_fetched_by_another_host_cannot_take_over_a_paired_purifier(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    purifier: FakePurifier = await online(A02="1")
    device = purifier_device_entry(hass, DEVICE_ID)
    assert device is not None
    dr.async_get(hass).async_update_device(device.id, name_by_user="Bedroom purifier")
    await _refused(intruder)
    assert purifier.connected and hub.devices[DEVICE_ID].connected
    issue = _issue(hass)
    assert issue is not None and issue.translation_key == "purifier_identity_used"
    assert issue.translation_placeholders == {"name": "Bedroom purifier"}

    # Reconnecting does not settle it: after a wrong first contact the connected one is the intruder
    await purifier.drop()
    await purifier.connect()
    await wait_for(lambda: hub.devices[DEVICE_ID].connected)
    assert _issue_key(hass) == "purifier_identity_used"


async def test_the_old_certificate_is_refused_once_the_purifier_is_re_paired(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    purifier: FakePurifier = await online(A02="1")
    intruder._credentials = purifier._credentials  # somebody copied it
    await _pair_again(hub, purifier)
    await _refused(intruder)
    assert purifier.connected


async def test_an_offline_purifier_with_the_wrong_certificate_is_reported_until_it_gets_in(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await purifier.drop()
    await wait_for(lambda: not hub.devices[DEVICE_ID].connected)
    await _refused(intruder)
    assert _issue_key(hass) == "purifier_certificate_refused"
    assert not hub.devices[DEVICE_ID].connected
    await purifier.connect()
    await wait_for(lambda: _issue(hass) is None, message="issue cleared")


async def test_a_refusal_while_offline_does_not_soften_the_warning_about_another_device(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await _refused(intruder)
    await purifier.drop()
    await wait_for(lambda: not hub.devices[DEVICE_ID].connected)
    await _refused(intruder)
    assert _issue_key(hass) == "purifier_identity_used"
    await purifier.connect()
    await wait_for(lambda: hub.devices[DEVICE_ID].connected)
    assert _issue_key(hass) == "purifier_identity_used"


async def test_re_pairing_settles_the_warning_about_another_device(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await _refused(intruder)
    assert _issue(hass) is not None
    await _pair_again(hub, purifier)
    assert _issue(hass) is None


@pytest.mark.parametrize("how", ["remove", "reload"])
async def test_the_warning_goes_with_the_purifier_and_on_a_restart(
    hass: HomeAssistant, config_entry, hub: OpenixHub, online, intruder: FakePurifier, how: str
) -> None:
    await online(A02="1")
    await _refused(intruder)
    assert _issue(hass) is not None
    if how == "remove":
        await hub.async_forget_device(DEVICE_ID)
    else:
        assert await hass.config_entries.async_reload(config_entry.entry_id)
    assert _issue(hass) is None


async def test_removing_the_integration_removes_the_warning(
    hass: HomeAssistant, config_entry, hub: OpenixHub, online, intruder: FakePurifier
) -> None:
    await online(A02="1")
    await _refused(intruder)
    await hass.config_entries.async_remove(config_entry.entry_id)
    assert _issue(hass) is None


async def test_after_a_restart_only_the_recorded_certificate_gets_in(
    hass: HomeAssistant, config_entry, online, intruder: FakePurifier
) -> None:
    # Paired without the wizard (as openix.start_pairing does): it has to stay paired
    purifier: FakePurifier = await online(A02="1")
    await purifier.drop()
    assert await hass.config_entries.async_reload(config_entry.entry_id)
    await hass.async_block_till_done()
    await _refused(intruder)
    await purifier.connect()
    await wait_for(lambda: config_entry.runtime_data.devices[DEVICE_ID].connected)


def _seed(hass_storage, **extra) -> None:
    hass_storage[STATE_STORAGE_KEY] = {
        "version": STATE_STORAGE_VERSION,
        "key": STATE_STORAGE_KEY,
        "data": {"devices": {DEVICE_ID: {"mac_hint": MAC, "state": {}, **extra}}},
    }


def _mint(hub: OpenixHub, unit: FakePurifier) -> None:
    unit._credentials = hub.cert_store.mint_device_credentials(MAC)


async def test_a_record_from_before_pinning_adopts_the_next_certificate_and_then_refuses_others(
    hass: HomeAssistant, hass_storage, config_entry, pki: Pki, ports, intruder: FakePurifier, caplog
) -> None:
    _seed(hass_storage)
    hub = await async_setup_openix(hass, config_entry)
    purifier = FakePurifier(pki, ports[0])
    try:
        await purifier.connect()
        await wait_for(lambda: hub.devices[DEVICE_ID].connected)
        assert "first certificate" in caplog.text
        _mint(hub, intruder)
        await _refused(intruder)
        assert purifier.connected
    finally:
        await purifier.close()


async def test_an_unreadable_pin_is_refused_and_raises_an_issue(
    hass: HomeAssistant, hass_storage, config_entry, intruder: FakePurifier
) -> None:
    _seed(hass_storage, v=2, cert={"alg": "sha999", "fp": "00"})
    hub = await async_setup_openix(hass, config_entry)
    await _refused(intruder)
    assert _issue_key(hass) == "purifier_certificate_refused"
    await _pair_again(hub, intruder)  # the way out
    assert intruder.connected and _issue(hass) is None


async def test_an_open_window_does_not_admit_an_older_certificate_for_the_same_mac(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier, intruder: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await _refused(intruder)
        assert DEVICE_ID not in hub.devices
        await purifier.connect()
        await wait_for(lambda: DEVICE_ID in hub.devices)
    finally:
        await hub.async_stop_pairing()


async def test_one_certificate_cannot_create_two_purifiers(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier, pki: Pki, ports
) -> None:
    twin = FakePurifier(pki, ports[0], device_id=f"{MAC}_twin")
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        await purifier.connect()
        await wait_for(lambda: DEVICE_ID in hub.devices)
        twin._credentials = purifier._credentials
        await _refused(twin)
    finally:
        await twin.close()
        await hub.async_stop_pairing()
    assert list(hub.devices) == [DEVICE_ID]


@pytest.mark.parametrize(
    ("device_id", "accepted"),
    [
        (f"{MAC}_FORGED0001", False),  # names another MAC than the certificate does
        ("a1b2c3d4e5f6_LOWER00001", True),  # the certificate's MAC, in lower case
        ("plainname", True),  # not MAC-shaped: nothing to compare
    ],
)
async def test_a_new_purifier_id_that_starts_with_a_mac_must_name_the_certificates_mac(
    hass: HomeAssistant, hub: OpenixHub, pki: Pki, ports, device_id: str, accepted: bool
) -> None:
    unit = FakePurifier(pki, ports[0], mac="A1B2C3D4E5F6", device_id=device_id)
    await hub.async_start_pairing()
    try:
        await unit.provision(hub.auth_port)
        await unit.connect(announce=False)
        if accepted:
            await wait_for(lambda: device_id in hub.devices)
        else:
            await wait_for(lambda: not unit.connected, message="refused")
    finally:
        await unit.close()
        await hub.async_stop_pairing()
    assert (device_id in hub.devices) is accepted


async def test_an_unused_certificate_stops_working_once_the_purifier_is_seen_on_its_old_one(
    hass: HomeAssistant, hub: OpenixHub, online, intruder: FakePurifier, monkeypatch
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    await intruder.provision(hub.auth_port)
    await hub.async_stop_pairing()
    monkeypatch.setattr(hub_module, "NEW_CERTIFICATE_GRACE_S", 0.0)  # that time has passed
    await purifier.report(A02="0")
    await wait_for(lambda: not hub.devices[DEVICE_ID].state.power)
    await _refused(intruder)
    assert purifier.connected
