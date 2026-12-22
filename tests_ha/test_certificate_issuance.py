"""Every purifier's certificate is recorded, so a later version can refuse any other one."""

from __future__ import annotations

import asyncio
import json
import ssl
from typing import Any

import pytest
from conftest import async_setup_openix
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.setup import async_setup_component
from openix_harness import DEVICE_ID, MAC, FakePurifier, Pki, wait_for
from pytest_homeassistant.components.diagnostics import get_diagnostics_for_config_entry

from custom_components.openix.certs import certificate_fingerprint
from custom_components.openix.const import DOMAIN, STATE_STORAGE_KEY, STATE_STORAGE_VERSION
from custom_components.openix import hub as hub_module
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

    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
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
            assert await hub.async_wait_for_pairing() == purifier.device_id
        assert list(hub.devices) == [purifier.device_id]  # a new purifier, so a new id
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
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    try:
        await purifier.provision(hub.auth_port)
        path = f"/auth/register/token/{MAC}"
        token = (await purifier._auth_get(hub.auth_port, path))["body"]["token"]
        await purifier.connect()
        await wait_for(lambda: DEVICE_ID in hub.devices, message="paired")
        await hub.async_forget_device(DEVICE_ID)
        reply = await purifier._auth_get(hub.auth_port, f"/auth/register/auth/{MAC}/{token}")
        assert reply["headers"]["resultCode"] == "F100"
    finally:
        await hub.async_stop_pairing()


# ------------------------------------------------------------------ who may have a certificate

FIRST, SECOND = "10.0.0.5", "10.0.0.6"


async def _ask(hub: OpenixHub, address: str, mac: str = MAC) -> dict | None:
    """Both /auth requests as a device at `address` would make them; None when refused."""

    async def get(path: str) -> dict:
        keyed = path.replace("/auth/", f"/auth/{hub.window_key}/", 1)
        reply = await hub.auth_server._route_request(keyed, address)
        return json.loads(reply.split(b"\r\n\r\n", 1)[1])

    token = (await get(f"/auth/register/token/{mac}"))["body"].get("token")
    if token is None:
        return None
    return (await get(f"/auth/register/auth/{mac}/{token}"))["body"] or None


def _use(purifier: FakePurifier, body: dict) -> None:
    purifier._credentials = (body["deviceCert"], body["privateKey"])


def _second_address_issue(hass: HomeAssistant) -> ir.IssueEntry | None:
    return ir.async_get(hass).async_get_issue(DOMAIN, "pairing_second_address")


async def test_a_window_for_a_new_purifier_issues_nothing_for_a_paired_one(
    hass: HomeAssistant, hass_storage, hub: OpenixHub, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    before = _record(hass_storage)["cert"]
    await hub.async_start_pairing()
    assert await _ask(hub, SECOND) is None
    assert await _ask(hub, SECOND, "112233445566") is not None  # new ones are still served
    assert hub.get_pairing_snapshot()["events"][-3]["meta"]["stage"] == "already_paired"
    assert hub.refused_known == {DEVICE_ID: SECOND}
    assert _second_address_issue(hass) is None  # nobody was given anything to compete for
    await hub.async_stop_pairing()
    assert purifier.connected
    assert _record(hass_storage)["cert"] == before and "next_certs" not in _record(hass_storage)

    await hub.async_start_pairing()
    assert hub.refused_known == {}
    await hub.async_stop_pairing()


async def test_the_same_address_may_ask_again_until_it_has_connected(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    lost = await _ask(hub, FIRST)
    again = await _ask(hub, FIRST)
    assert lost and again and lost["deviceCert"] != again["deviceCert"]
    _use(purifier, lost)  # whichever reply arrived is good
    await purifier.connect()
    await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    assert await _ask(hub, FIRST) is None
    assert hub.refused_known == {}  # it was just paired: nothing for the user to do
    assert _second_address_issue(hass) is None
    await hub.async_stop_pairing()


@pytest.mark.parametrize("connected_first", [True, False])
async def test_a_second_address_asking_for_the_same_mac_is_refused_and_reported(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier, connected_first: bool
) -> None:
    await hub.async_start_pairing()
    body = await _ask(hub, FIRST)
    assert body
    _use(purifier, body)
    if connected_first:
        await purifier.connect()
        await wait_for(lambda: DEVICE_ID in hub.devices)
    assert await _ask(hub, SECOND) is None
    issue = _second_address_issue(hass)
    assert issue is not None and issue.translation_placeholders == {"purifiers": MAC[-4:]}
    if not connected_first:
        await purifier.connect()
        await wait_for(lambda: hub.get_pairing_snapshot()["newly_paired"] == [DEVICE_ID])
    await hub.async_stop_pairing()
    assert _second_address_issue(hass) is not None  # the one that connected may be the wrong one


async def test_the_second_address_warning_goes_once_the_purifier_is_paired_without_a_rival(
    hass: HomeAssistant, hub: OpenixHub, online
) -> None:
    purifier: FakePurifier = await online(A02="1")
    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    assert await _ask(hub, SECOND)
    assert await _ask(hub, FIRST) is None
    await hub.async_stop_pairing()
    assert _second_address_issue(hass) is not None

    await hub.async_start_pairing(pair_again_id=DEVICE_ID)
    body = await _ask(hub, FIRST)
    assert body and _second_address_issue(hass) is not None
    _use(purifier, body)
    await purifier.drop()
    await purifier.connect()
    await wait_for(lambda: _second_address_issue(hass) is None, message="warning cleared")
    await hub.async_stop_pairing()


def _contest(hub: OpenixHub, mac: str) -> None:
    """A second address asks for a MAC the first one already reserved."""
    hub._ledger.claim(mac, FIRST)
    assert hub._issue_refusal(mac, SECOND) is not None


async def test_a_new_window_drops_the_warning_for_a_mac_that_never_became_a_purifier(
    hass: HomeAssistant, hub: OpenixHub
) -> None:
    await hub.async_start_pairing()
    _contest(hub, "112233445566")  # anybody can name any MAC
    await hub.async_stop_pairing()
    assert _second_address_issue(hass) is not None
    await hub.async_start_pairing()
    assert _second_address_issue(hass) is None
    await hub.async_stop_pairing()


async def test_only_the_newest_sixteen_contested_macs_are_kept(
    hass: HomeAssistant, hub: OpenixHub
) -> None:
    await hub.async_start_pairing()
    macs = [f"{n:012X}" for n in range(17)]
    for mac in macs:
        _contest(hub, mac)
    await hub.async_stop_pairing()
    assert list(hub._contested) == macs[1:]


async def test_one_window_gives_certificates_for_a_limited_number_of_macs(
    hass: HomeAssistant, hub: OpenixHub, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Any device can ask for any MAC, and every one served costs a key generation and a record
    monkeypatch.setattr(hub_module, "MAX_MACS_PER_WINDOW", 2, raising=False)
    await hub.async_start_pairing()
    macs = [f"0A00000000{n:02X}" for n in range(3)]
    assert await _ask(hub, FIRST, macs[0]) is not None
    assert await _ask(hub, FIRST, macs[1]) is not None
    assert await _ask(hub, FIRST, macs[2]) is None
    assert await _ask(hub, FIRST, macs[0]) is not None  # one already served may ask again
    assert len(hub._ledger._claims) == 2 and len(hub._ledger._issued) == 2
    assert any(event["meta"].get("stage") == "window_full" for event in hub._pairing_events)
    await hub.async_stop_pairing()
    await hub.async_start_pairing()  # a fresh window starts counting again
    assert await _ask(hub, FIRST, macs[2]) is not None
    await hub.async_stop_pairing()


async def test_removing_the_purifier_clears_the_second_address_warning_and_the_reservation(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> None:
    await hub.async_start_pairing()
    body = await _ask(hub, FIRST)
    assert body
    _use(purifier, body)
    await purifier.connect()
    await wait_for(lambda: DEVICE_ID in hub.devices)
    assert await _ask(hub, SECOND) is None
    await hub.async_forget_device(DEVICE_ID)
    assert _second_address_issue(hass) is None
    assert await _ask(hub, SECOND) is not None
    await hub.async_stop_pairing()
