"""The options-flow pairing wizard, driven through Home Assistant with a brand-new fake purifier."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
import socket

import pytest

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import area_registry as ar, device_registry as dr
from homeassistant.helpers.translation import async_get_translations

from custom_components.openix import async_remove_config_entry_device
from custom_components.openix.const import DOMAIN
from custom_components.openix.hub import OpenixHub

from openix_harness import FakePurifier, Pki, wait_for

NEW_MAC, NEW_ID = "112233445566", "112233445566_NEW0000001"
NEXT_MAC, NEXT_ID = "665544332211", "665544332211_NEXT000001"


@pytest.fixture
def new_unit(pki: Pki, ports: tuple[int, int]) -> FakePurifier:
    return FakePurifier(pki, ports[0], mac=NEW_MAC, device_id=NEW_ID)


@pytest.fixture
def next_unit(pki: Pki, ports: tuple[int, int]) -> FakePurifier:
    return FakePurifier(pki, ports[0], mac=NEXT_MAC, device_id=NEXT_ID)


@pytest.fixture(autouse=True)
async def _close_units(new_unit: FakePurifier, next_unit: FakePurifier):
    yield
    await new_unit.close()
    await next_unit.close()


@pytest.fixture
def options(hass: HomeAssistant):
    return hass.config_entries.options


async def _select(options, flow_id: str, option: str) -> dict:
    return await options.async_configure(flow_id, {"next_step_id": option})


async def _advance(hass: HomeAssistant, flow_id: str) -> dict:
    """Let a finished progress task move the flow on, and return where it is now."""
    await hass.async_block_till_done()
    return await hass.config_entries.options.async_configure(flow_id)


async def _pair(unit: FakePurifier, hub: OpenixHub) -> None:
    """The unit fetches its certificate from /auth, then connects to the broker and reports."""
    await unit.provision(hub.auth_port)
    await unit.connect()
    await unit.report(A02="0")


@pytest.fixture
async def wizard(hass: HomeAssistant, config_entry: ConfigEntry, hub: OpenixHub, options):
    """Open the options menu and choose 'pair a new purifier'."""

    async def _start() -> tuple[str, dict]:
        menu = await options.async_init(config_entry.entry_id)
        assert menu["type"] is FlowResultType.MENU
        assert menu["step_id"] == "init"
        return menu["flow_id"], await _select(options, menu["flow_id"], "pair_purifier")

    return _start


def _devices(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, dr.DeviceEntry]:
    return {
        ident: device
        for device in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        for domain, ident in device.identifiers
        if domain == DOMAIN
    }


async def test_pair_menu_choice_shows_progress_with_the_window_open_and_how_to_pair(
    hass: HomeAssistant, hub: OpenixHub, wizard, options
) -> None:
    flow_id, result = await wizard()
    # A dialog left open must not hold up Home Assistant (e.g. its shutdown waits for tasks)
    await asyncio.wait_for(hass.async_block_till_done(), timeout=3)

    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert result["progress_action"] == "wait_for_purifier"
    assert hub.pairing_active
    placeholders = result["description_placeholders"]
    assert hub.window_key and placeholders["pair_url"].endswith(f"/openix/pair#{hub.window_key}")
    assert "/openix/pair.py" in placeholders["mac_cmd"]
    assert "/openix/pair.ps1" in placeholders["win_cmd"]
    options.async_abort(flow_id)


async def test_new_purifier_moves_the_wizard_to_naming_then_pair_another_then_finish(
    hass: HomeAssistant, config_entry, hub, wizard, options, new_unit, next_unit
) -> None:
    area = ar.async_get(hass).async_create("Bedroom")
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "name_purifier"

    result = await options.async_configure(
        flow_id, {"name": "Bedroom purifier", "area": area.id}
    )
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pair_next"
    device = _devices(hass, config_entry)[NEW_ID]
    assert device.name_by_user == "Bedroom purifier"
    assert device.area_id == area.id

    # Pair another: the first purifier must not be reported again
    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    await asyncio.sleep(0.3)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _pair(next_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    assert result["description_placeholders"]["short_id"] == "2211"
    result = await options.async_configure(flow_id, {"name": "Study purifier"})
    assert result["step_id"] == "pair_next"
    devices = _devices(hass, config_entry)
    assert devices[NEXT_ID].name_by_user == "Study purifier"
    assert devices[NEW_ID].name_by_user == "Bedroom purifier"

    result = await _select(options, flow_id, "pair_finish")
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "pairing_complete"
    await hass.async_block_till_done()
    assert not hub.pairing_active


async def test_already_paired_purifier_reconnecting_does_not_advance_the_wizard(
    hass: HomeAssistant, hub, online, wizard, options, new_unit
) -> None:
    paired: FakePurifier = await online(A02="0")
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await paired.drop()
    await wait_for(lambda: not hub.devices[paired.device_id].connected)
    await paired.connect()
    await wait_for(lambda: hub.devices[paired.device_id].connected)
    await asyncio.sleep(0.3)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active

    # ...but a genuinely new purifier still does
    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    options.async_abort(flow_id)


async def test_expired_window_shows_timed_out_menu_and_try_again_reopens_it(
    hass: HomeAssistant, monkeypatch, hub, wizard, options
) -> None:
    original = OpenixHub.async_start_pairing

    async def _short_window(self: OpenixHub, timeout_s: int = 0) -> object:
        return await original(self, 0.5)

    monkeypatch.setattr(OpenixHub, "async_start_pairing", _short_window)

    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.is_open_window(options._progress[flow_id]._window)
    await wait_for(lambda: not hub.pairing_active, message="window to expire")

    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pairing_timed_out"
    assert set(result["menu_options"]) == {"pair_purifier", "pair_finish"}

    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    options.async_abort(flow_id)


async def test_dismissing_the_wizard_while_waiting_closes_the_window_and_stops_the_wait(
    hass: HomeAssistant, hub, wizard, options
) -> None:
    flow_id, result = await wizard()
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    flow = options._progress[flow_id]
    wait_task = flow._wait_task
    assert wait_task is not None and not wait_task.done()

    options.async_abort(flow_id)
    await hass.async_block_till_done()

    assert wait_task.cancelled()
    assert not hub.pairing_active
    assert hub._pairing_timeout_task is None


async def test_busy_pairing_port_shows_an_error_and_works_once_it_is_free(
    hass: HomeAssistant, hub, wizard, options, ports
) -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", ports[1]))
    blocker.listen()
    try:
        flow_id, result = await wizard()
        assert result["type"] is FlowResultType.FORM
        assert result["step_id"] == "pair_purifier"
        assert result["errors"] == {"base": "auth_port_busy"}
        assert not hub.pairing_active
    finally:
        blocker.close()

    result = await options.async_configure(flow_id, {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub.pairing_active
    options.async_abort(flow_id)


# ------------------------------------------------------------------ pairing a purifier again


async def _menu(options, config_entry) -> dict:
    return await options.async_init(config_entry.entry_id)


async def _pair_new(hub: OpenixHub, hass: HomeAssistant, *units: FakePurifier) -> None:
    await hub.async_start_pairing()
    for unit in units:
        await _pair(unit, hub)
        await wait_for(lambda unit=unit: hub.devices[unit.device_id].has_status)
    await hub.async_stop_pairing()
    await hass.async_block_till_done()


async def test_re_pair_wizard_picks_a_purifier_and_keeps_its_name(
    hass: HomeAssistant, config_entry, hub, options, new_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    device = _devices(hass, config_entry)[NEW_ID]
    dr.async_get(hass).async_update_device(device.id, name_by_user="Bedroom purifier")

    menu = await _menu(options, config_entry)
    assert menu["menu_options"] == ["pair_purifier", "pair_again", "hub_settings"]
    # With a single purifier there is nothing to choose
    result = await _select(options, menu["flow_id"], "pair_again")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert result["progress_action"] == "wait_for_purifier_again"
    assert "/openix/pair.py" in result["description_placeholders"]["mac_cmd"]
    assert result["description_placeholders"]["name"] == "Bedroom purifier (5566)"
    texts = await async_get_translations(hass, "en", "options", {DOMAIN})
    assert "**{name}**" in texts[f"component.{DOMAIN}.options.progress.wait_for_purifier_again"]

    await new_unit.drop()
    await _pair(new_unit, hub)
    result = await _advance(hass, menu["flow_id"])
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pair_again_done"
    assert result["description_placeholders"] == {"name": "Bedroom purifier"}
    assert result["menu_options"] == ["pair_finish"]
    assert _devices(hass, config_entry)[NEW_ID].name_by_user == "Bedroom purifier"

    result = await _select(options, menu["flow_id"], "pair_finish")
    assert result["reason"] == "pairing_complete"
    assert not hub.pairing_active


async def test_with_several_purifiers_the_user_chooses_and_can_continue_with_the_next(
    hass: HomeAssistant, config_entry, hub, options, new_unit, next_unit
) -> None:
    await _pair_new(hub, hass, new_unit, next_unit)
    device = _devices(hass, config_entry)[NEXT_ID]
    dr.async_get(hass).async_update_device(device.id, name_by_user="A study purifier")

    menu = await _menu(options, config_entry)
    flow_id = menu["flow_id"]
    for unit, name in ((new_unit, "Winix C545 5566"), (next_unit, "A study purifier")):
        result = await _select(options, flow_id, "pair_again")
        assert result["type"] is FlowResultType.FORM and result["step_id"] == "pair_again"
        (key,) = result["data_schema"].schema
        choices = result["data_schema"].schema[key].config["options"]
        assert choices == [
            {"value": NEXT_ID, "label": "A study purifier (2211)"},
            {"value": NEW_ID, "label": "Winix C545 5566 (5566)"},
        ]
        result = await options.async_configure(flow_id, {"purifier": unit.device_id})
        assert result["type"] is FlowResultType.SHOW_PROGRESS
        assert hub._pair_again_id == unit.device_id

        await unit.drop()
        await _pair(unit, hub)
        result = await _advance(hass, flow_id)
        assert result["step_id"] == "pair_again_done"
        assert result["description_placeholders"] == {"name": name}
        assert result["menu_options"] == ["pair_again", "pair_finish"]
    options.async_abort(flow_id)


async def test_a_re_pair_that_times_out_can_be_tried_again_for_the_same_purifier(
    hass: HomeAssistant, config_entry, hub, options, new_unit, monkeypatch
) -> None:
    await _pair_new(hub, hass, new_unit)
    original = OpenixHub.async_start_pairing

    async def _short_window(self: OpenixHub, *, pair_again_id: str | None = None) -> object:
        return await original(self, 0.3, pair_again_id=pair_again_id)

    monkeypatch.setattr(OpenixHub, "async_start_pairing", _short_window)
    menu = await _menu(options, config_entry)
    await _select(options, menu["flow_id"], "pair_again")
    assert hub.is_open_window(options._progress[menu["flow_id"]]._window)
    await wait_for(lambda: not hub.pairing_active, message="window to expire")
    result = await _advance(hass, menu["flow_id"])
    assert result["step_id"] == "pairing_timed_out"
    assert result["menu_options"] == ["pair_again", "pair_finish"]

    result = await _select(options, menu["flow_id"], "pair_again")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert hub._pair_again_id == NEW_ID
    options.async_abort(menu["flow_id"])


async def test_a_re_pair_window_that_cannot_open_says_why_and_can_be_retried(
    hass: HomeAssistant, config_entry, hub, options, new_unit, ports
) -> None:
    await _pair_new(hub, hass, new_unit)
    menu = await _menu(options, config_entry)
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", ports[1]))
    blocker.listen()
    try:
        result = await _select(options, menu["flow_id"], "pair_again")
        assert result["step_id"] == "wait_pair_again"
        assert result["errors"] == {"base": "auth_port_busy"}
    finally:
        blocker.close()
    result = await options.async_configure(menu["flow_id"], {})
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    options.async_abort(menu["flow_id"])


async def test_re_pairing_stops_when_there_is_nothing_left_to_pair_again(
    hass: HomeAssistant, config_entry, hub, options, new_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    menu = await _menu(options, config_entry)
    await hub.async_forget_device(NEW_ID)  # deleted while the menu was open
    result = await _select(options, menu["flow_id"], "pair_again")
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "nothing_to_pair_again"


async def test_the_added_screen_lists_everything_that_joined_while_the_window_was_open(
    hass: HomeAssistant, hub, wizard, options, new_unit, next_unit
) -> None:
    flow_id, _result = await wizard()
    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    await _pair(next_unit, hub)  # nobody asked for this one
    await wait_for(lambda: NEXT_ID in hub.devices)
    await hass.async_block_till_done()
    result = await options.async_configure(flow_id, {"name": "Bedroom purifier"})
    assert result["step_id"] == "pair_next"
    assert result["description_placeholders"]["joined"] == "Bedroom purifier (5566), Winix C545 2211 (2211)"
    options.async_abort(flow_id)


async def test_pair_new_names_the_paired_purifier_that_asked_and_leads_to_re_pairing_it(
    hass: HomeAssistant, config_entry, hub, wizard, options, new_unit
) -> None:
    # Paired and named in this very wizard run, then the helper is run for it once more
    flow_id, _result = await wizard()
    await _pair(new_unit, hub)
    await _advance(hass, flow_id)
    await options.async_configure(flow_id, {"name": "Bedroom purifier"})
    await hub.async_stop_pairing()
    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    reply = await new_unit._auth_get(hub.auth_port, f"/auth/register/token/{new_unit.mac}")
    assert reply["headers"]["resultCode"] == "F100"
    await hub.async_stop_pairing()

    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "paired_purifier_asked"
    assert result["menu_options"] == ["pair_again", "pair_purifier", "pair_finish"]
    assert result["description_placeholders"] == {
        "purifiers": "Bedroom purifier (5566) at 127.0.0.1"
    }

    result = await _select(options, flow_id, "pair_again")
    assert result["progress_action"] == "wait_for_purifier_again"
    await new_unit.drop()
    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "pair_again_done"
    options.async_abort(flow_id)


async def _ask_and_be_refused(unit: FakePurifier, hub: OpenixHub) -> None:
    reply = await unit._auth_get(hub.auth_port, f"/auth/register/token/{unit.mac}")
    assert reply["headers"]["resultCode"] == "F100"


async def test_the_wizard_says_at_once_that_a_paired_purifier_asked_and_keeps_the_window_open(
    hass: HomeAssistant, hub, wizard, options, new_unit
) -> None:
    # Seen on a C545: it stops asking after two minutes, long before the window ends
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"
    assert "(5566)" in result["description_placeholders"]["purifiers"]
    assert hub.pairing_active

    result = await _select(options, flow_id, "pair_finish")
    assert result["reason"] == "pairing_complete"
    await hass.async_block_till_done()
    assert not hub.pairing_active


async def test_a_paired_purifier_that_keeps_asking_interrupts_the_wait_for_a_new_one_only_once(
    hass: HomeAssistant, hub, wizard, options, new_unit, next_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    await _advance(hass, flow_id)

    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await _ask_and_be_refused(new_unit, hub)
    await asyncio.sleep(0.1)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.SHOW_PROGRESS

    await _pair(next_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    assert result["description_placeholders"]["short_id"] == "2211"
    options.async_abort(flow_id)


async def test_a_new_purifier_that_pairs_while_the_already_paired_screen_is_shown_is_not_lost(
    hass: HomeAssistant, hub, wizard, options, new_unit, next_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"
    await _pair(next_unit, hub)

    await _select(options, flow_id, "pair_purifier")
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    assert result["description_placeholders"]["short_id"] == "2211"
    options.async_abort(flow_id)


async def test_a_purifier_that_pairs_before_pair_another_is_chosen_still_gets_the_naming_screen(
    hass: HomeAssistant, hub, wizard, options, new_unit, next_unit
) -> None:
    flow_id, _result = await wizard()
    await _pair(new_unit, hub)
    await _advance(hass, flow_id)
    result = await options.async_configure(flow_id, {"name": "Bedroom purifier"})
    assert result["step_id"] == "pair_next"
    await _pair(next_unit, hub)

    await _select(options, flow_id, "pair_purifier")
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    assert result["description_placeholders"]["short_id"] == "2211"
    options.async_abort(flow_id)


async def test_a_paired_purifier_that_asks_in_a_later_window_is_reported_again(
    hass: HomeAssistant, hub, wizard, options, new_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    await _advance(hass, flow_id)
    await hub.async_stop_pairing()

    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await _ask_and_be_refused(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"
    options.async_abort(flow_id)


async def test_re_pairing_from_the_already_paired_screen_replaces_the_window_that_is_still_open(
    hass: HomeAssistant, hub, wizard, options, new_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    await _advance(hass, flow_id)

    result = await _select(options, flow_id, "pair_again")
    assert result["progress_action"] == "wait_for_purifier_again"
    await new_unit.drop()
    await _pair(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "pair_again_done"
    options.async_abort(flow_id)


async def test_a_window_that_closes_after_the_refusal_was_shown_says_that_it_closed(
    hass: HomeAssistant, hub, wizard, options, new_unit, monkeypatch
) -> None:
    await _pair_new(hub, hass, new_unit)
    original = OpenixHub.async_start_pairing

    async def _short_window(self: OpenixHub, timeout_s: int = 0) -> object:
        return await original(self, 1.0)

    monkeypatch.setattr(OpenixHub, "async_start_pairing", _short_window)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"

    # The user keeps waiting for a new purifier, and none comes
    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    await wait_for(lambda: not hub.pairing_active, message="window to expire")
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "pairing_timed_out"
    assert set(result["menu_options"]) == {"pair_purifier", "pair_finish"}
    options.async_abort(flow_id)


THIRD_MAC = "AABBCCDDEEFF"
THIRD_ID = f"{THIRD_MAC}_THIRD00001"  # re-pairable, but it never asks in these tests


async def test_re_pair_from_the_already_paired_screen_takes_the_purifier_that_asked(
    hass: HomeAssistant, hub, wizard, options, new_unit
) -> None:
    await _pair_new(hub, hass, new_unit)
    hub.seed_device(THIRD_ID, mac_hint=THIRD_MAC)
    assert sorted(hub.pair_again_ids()) == sorted([NEW_ID, THIRD_ID])
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"
    assert "pair_again" in result["menu_options"]

    result = await _select(options, flow_id, "pair_again")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    assert result["progress_action"] == "wait_for_purifier_again"
    assert hub._pair_again_id == NEW_ID
    options.async_abort(flow_id)


async def test_re_pair_from_the_already_paired_screen_offers_only_the_purifiers_that_asked(
    hass: HomeAssistant, hub, wizard, options, new_unit, next_unit
) -> None:
    await _pair_new(hub, hass, new_unit, next_unit)
    hub.seed_device(THIRD_ID, mac_hint=THIRD_MAC)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(new_unit, hub)
    await _advance(hass, flow_id)
    await _select(options, flow_id, "pair_purifier")
    await _ask_and_be_refused(next_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["step_id"] == "paired_purifier_asked"

    result = await _select(options, flow_id, "pair_again")
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "pair_again"
    (key,) = result["data_schema"].schema
    choices = result["data_schema"].schema[key].config["options"]
    assert [choice["value"] for choice in choices] == [NEXT_ID, NEW_ID]
    options.async_abort(flow_id)


async def test_a_refused_purifier_that_cannot_be_re_paired_is_not_offered_re_pairing(
    hass: HomeAssistant, hub, wizard, options, next_unit
) -> None:
    old_shape = f"{NEXT_MAC}_old"  # no setup token in it, so it cannot get the same id again
    hub.seed_device(old_shape, mac_hint=NEXT_MAC)
    assert hub.pair_again_ids() == []
    flow_id, _result = await wizard()
    await _ask_and_be_refused(next_unit, hub)
    result = await _advance(hass, flow_id)
    assert result["type"] is FlowResultType.MENU
    assert result["step_id"] == "paired_purifier_cannot_pair_again"
    assert result["menu_options"] == ["pair_purifier", "pair_finish"]
    assert "(2211)" in result["description_placeholders"]["purifiers"]
    texts = await async_get_translations(hass, "en", "options", {DOMAIN})
    step = f"component.{DOMAIN}.options.step.paired_purifier_cannot_pair_again"
    assert "Delete it and pair it as a new purifier." in texts[f"{step}.description"]
    assert texts[f"{step}.menu_options.pair_purifier"]
    assert texts[f"{step}.menu_options.pair_finish"]
    options.async_abort(flow_id)


async def test_the_cannot_be_re_paired_screen_is_shown_again_when_the_dialog_is_reopened(
    hass: HomeAssistant, hub, wizard, options, next_unit
) -> None:
    hub.seed_device(f"{NEXT_MAC}_old", mac_hint=NEXT_MAC)
    flow_id, _result = await wizard()
    await _ask_and_be_refused(next_unit, hub)
    shown = await _advance(hass, flow_id)
    assert shown["step_id"] == "paired_purifier_cannot_pair_again"

    again = await options.async_configure(flow_id)
    assert again["type"] is FlowResultType.MENU
    for part in ("step_id", "menu_options", "description_placeholders"):
        assert again[part] == shown[part]
    options.async_abort(flow_id)


# --- what one pairing window leaves behind for the next --------------------------------------


@pytest.mark.parametrize("while_waiting", [False, True])
async def test_a_purifier_deleted_and_paired_again_in_one_wizard_run_is_announced_again(
    hass: HomeAssistant, config_entry, hub, wizard, options, new_unit, while_waiting: bool
) -> None:
    async def delete() -> None:
        device = _devices(hass, config_entry)[NEW_ID]
        assert await async_remove_config_entry_device(hass, config_entry, device)
        dr.async_get(hass).async_remove_device(device.id)
        await asyncio.sleep(0.05)

    flow_id, _result = await wizard()
    await _pair(new_unit, hub)
    await _advance(hass, flow_id)
    await options.async_configure(flow_id, {"name": "Bedroom purifier"})
    if not while_waiting:
        await delete()
    result = await _select(options, flow_id, "pair_purifier")
    assert result["type"] is FlowResultType.SHOW_PROGRESS
    if while_waiting:
        await asyncio.sleep(0.05)  # the wizard is waiting for the next one by now
        await delete()
    await new_unit.drop()
    await _pair(new_unit, hub)
    async with asyncio.timeout(5):
        result = await _advance(hass, flow_id)
    assert result["step_id"] == "name_purifier"
    options.async_abort(flow_id)


@pytest.mark.parametrize("ending", ["dismissed", "finished"])
async def test_a_wizard_leaves_a_window_alone_that_replaced_its_own(
    hass: HomeAssistant, hub, wizard, options, new_unit, ending: str
) -> None:
    await _pair_new(hub, hass, new_unit)
    flow_id, _result = await wizard()
    fan = next(state.entity_id for state in hass.states.async_all("fan"))
    await hass.services.async_call(DOMAIN, "start_pairing", {"entity_id": fan}, blocking=True)
    if ending == "finished":
        result = await _advance(hass, flow_id)
        assert result["step_id"] == "pairing_timed_out"
        await _select(options, flow_id, "pair_finish")
    else:
        options.async_abort(flow_id)
    await hass.async_block_till_done()
    assert hub.pairing_active
    await hub.async_stop_pairing()


async def test_the_pairing_page_shows_only_what_happened_in_the_window_that_is_open(
    hass: HomeAssistant, hub, new_unit
) -> None:
    def stages() -> set[str | None]:
        return {event["meta"].get("stage") for event in hub.get_pairing_snapshot()["events"]}

    await _pair_new(hub, hass, new_unit)
    await hub.async_start_pairing()
    await new_unit._auth_get(hub.auth_port, f"/auth/register/token/{new_unit.mac}")
    assert stages() == {None, "already_paired"}
    await hub.async_start_pairing()  # extended: still the same window
    assert "already_paired" in stages()
    await hub.async_start_pairing(pair_again_id=NEW_ID)
    assert stages() == {None}
    await hub.async_stop_pairing()


async def test_a_re_pair_window_tells_a_helper_about_another_purifier_only_if_it_is_known(
    hass: HomeAssistant, hass_client_no_auth, hub, new_unit, next_unit, pki: Pki, ports
) -> None:
    # Any device can ask for any MAC. One that makes up a MAC with the tail of the purifier being
    # set up must not make that purifier's helper stop with "open for a different purifier".
    await _pair_new(hub, hass, new_unit)
    hub.seed_device(THIRD_ID, mac_hint=THIRD_MAC)
    third = FakePurifier(pki, ports[0], mac=THIRD_MAC, device_id=THIRD_ID)
    await hub.async_start_pairing(pair_again_id=NEW_ID)
    try:
        await _ask_and_be_refused(next_unit, hub)  # a MAC no purifier here has
        await _ask_and_be_refused(third, hub)  # a purifier that is known, but not chosen
        client = await hass_client_no_auth()
        status = await (await client.get("/openix/pair/status")).json()
    finally:
        await third.close()
        await hub.async_stop_pairing()
    refused = [(e["stage"], e["mac_tail"]) for e in status["events"] if e["stage"] == "other_purifier"]
    assert refused == [("other_purifier", ""), ("other_purifier", "EEFF")]
