"""Changing an entity_id in Home Assistant keeps the entity working, without re-adding it."""

from __future__ import annotations

from collections import Counter
import logging

import pytest

from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import entity_registry as er

from custom_components.openix.entity import OpenixEntity

from openix_harness import wait_for


async def test_renamed_entity_moves_to_the_new_id_and_follows_reports_once(
    hass: HomeAssistant,
    online,
    entities,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    updates: Counter[str] = Counter()
    handle_update = OpenixEntity._handle_update

    @callback
    def _counting_update(self: OpenixEntity) -> None:
        updates[self.entity_id] += 1
        handle_update(self)

    # Before the purifier connects: entities subscribe this method when they are added
    monkeypatch.setattr(OpenixEntity, "_handle_update", _counting_update)
    purifier = await online(S08="42", S14="7")
    old_id = entities.id("sensor", "air_quality_raw")
    sibling_id = entities.id("sensor", "ambient_light")
    new_id = "sensor.bedroom_air"
    assert hass.states.get(old_id).state == "42"

    logged_before = len(caplog.records)
    er.async_get(hass).async_update_entity(old_id, new_entity_id=new_id)
    await hass.async_block_till_done()

    assert hass.states.get(old_id) is None
    assert hass.states.get(new_id).state == "42"

    updates.clear()
    await purifier.report(S08="55", S14="9")
    await wait_for(lambda: hass.states.get(new_id).state == "55", message="state under the new id")
    await hass.async_block_till_done()

    assert hass.states.get(old_id) is None
    # The sibling listens to the same signal and was never renamed: an equal count means the
    # renamed entity is subscribed exactly once (0 = lost, double = subscribed twice).
    assert updates[sibling_id] > 0
    assert updates[new_id] == updates[sibling_id]
    assert updates[old_id] == 0

    # Home Assistant logs through its own loggers, so match on what the message is about
    complaints = [
        record.getMessage()
        for record in caplog.records[logged_before:]
        if record.levelno >= logging.WARNING
        and any(text in record.getMessage() for text in ("openix", old_id, new_id))
    ]
    assert not complaints, complaints


@pytest.mark.parametrize(
    ("model", "model_only"),
    [
        ("C545", []),
        ("C710_US", [("select", "display_brightness"), ("switch", "child_lock")]),
    ],
)
async def test_renaming_any_entity_does_not_remove_and_re_add_it(
    hass: HomeAssistant,
    config_entry,
    purifier,
    online,
    entities,
    monkeypatch: pytest.MonkeyPatch,
    model: str,
    model_only: list[tuple[str, str]],
) -> None:
    """Every entity is renamed, so a subclass that adds its own add/remove hooks is caught too.

    The two models together create every entity class: some exist only on a C710.
    """
    purifier.model = model
    await online()
    registry = er.async_get(hass)
    old_ids = [
        entry.entity_id
        for entry in er.async_entries_for_config_entry(registry, config_entry.entry_id)
        if hass.states.get(entry.entity_id) is not None
    ]
    assert {old_id.split(".")[0] for old_id in old_ids} == {
        "binary_sensor",
        "fan",
        "sensor",
        "switch",
        *(domain for domain, _key in model_only),
    }
    assert {entities.id(domain, key) for domain, key in model_only} <= set(old_ids)

    added_again: list[str] = []
    added_to_hass = OpenixEntity.async_added_to_hass

    async def _recording_added(self: OpenixEntity) -> None:
        added_again.append(self.entity_id)
        await added_to_hass(self)

    monkeypatch.setattr(OpenixEntity, "async_added_to_hass", _recording_added)
    for old_id in old_ids:
        registry.async_update_entity(old_id, new_entity_id=f"{old_id}_renamed")
    await hass.async_block_till_done()

    assert all(hass.states.get(f"{old_id}_renamed") is not None for old_id in old_ids)
    assert added_again == []
