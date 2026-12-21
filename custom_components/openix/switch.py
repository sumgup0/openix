"""Switch platform for Openix local Winix C545 purifiers."""

from __future__ import annotations

from typing import Any

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import FAN_SLEEP, MODE_AUTO
from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .runtime import OpenixConfigEntry

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix switch entities."""

    def _build(hub: OpenixHub, device_id: str) -> list[SwitchEntity]:
        entities: list[SwitchEntity] = [
            OpenixPlasmaWaveSwitch(hub, device_id),
            OpenixSleepSwitch(hub, device_id),
            OpenixRestorePowerSwitch(hub, device_id),
        ]
        dev = hub.devices.get(device_id)
        if dev is not None and dev.supports_child_lock:
            entities.append(OpenixChildLockSwitch(hub, device_id))
        return entities

    register_platform_devices(hass, entry, async_add_entities, _build)


class OpenixPlasmaWaveSwitch(OpenixEntity, SwitchEntity):
    """Toggle for Winix PlasmaWave ionization."""

    _attr_translation_key = "plasmawave"

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "plasmawave")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.plasmawave

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.hub.async_set_plasmawave(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_plasmawave(self.device_id, False)


class OpenixSleepSwitch(OpenixEntity, SwitchEntity):
    """Sleep mode: the quietest fan setting, below the Low-to-Turbo speed scale."""

    _attr_translation_key = "sleep_mode"

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "sleep_mode")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        # Auto running at sleep speed in a dark room is Auto, not Sleep mode
        return bool(
            dev.state.power
            and dev.state.fan_speed == FAN_SLEEP
            and dev.state.mode != MODE_AUTO
        )

    async def async_turn_on(self, **kwargs: Any) -> None:
        # Powers the purifier on first when needed
        await self.hub.async_set_fan_speed(self.device_id, FAN_SLEEP)

    async def async_turn_off(self, **kwargs: Any) -> None:
        # Leaving Sleep means Auto; outside Sleep there is nothing to turn off
        if self.is_on:
            await self.hub.async_set_auto(self.device_id)


class OpenixRestorePowerSwitch(OpenixEntity, SwitchEntity):
    """Configuration toggle to automatically resume a purifier after a power outage."""

    _attr_translation_key = "restore_after_power_loss"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "restore_after_power_loss")

    @property
    def available(self) -> bool:
        return self.device_id in self.hub.devices

    @property
    def is_on(self) -> bool:
        dev = self.hub.devices.get(self.device_id)
        return bool(dev and dev.restore_after_power_loss)

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.hub.async_set_restore_after_power_loss(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_restore_after_power_loss(self.device_id, False)


class OpenixChildLockSwitch(OpenixEntity, SwitchEntity):
    """Toggle physical control-panel child lock (A08) on supported models (e.g. C710)."""

    _attr_translation_key = "child_lock"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "child_lock")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.child_lock

    async def async_turn_on(self, **kwargs: Any) -> None:
        await self.hub.async_set_child_lock(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_child_lock(self.device_id, False)
