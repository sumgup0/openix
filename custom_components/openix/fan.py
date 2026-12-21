"""Fan platform for Openix local Winix C545 air purifiers."""

from __future__ import annotations

from typing import Any

from homeassistant.components.fan import FanEntity, FanEntityFeature
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util.percentage import (
    ordered_list_item_to_percentage,
    percentage_to_ordered_list_item,
)

from .const import (
    FAN_SLEEP,
    MODE_AUTO,
    ORDERED_NAMED_FAN_SPEEDS,
    PRESET_AUTO,
    PRESET_MODES,
)
from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .runtime import OpenixConfigEntry

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix fan entities."""
    register_platform_devices(
        hass,
        entry,
        async_add_entities,
        lambda hub, device_id: [OpenixPurifierFan(hub, device_id)],
    )


class OpenixPurifierFan(OpenixEntity, FanEntity):
    """Primary fan entity for a Winix C545 air purifier."""

    _attr_name = None
    _attr_translation_key = "purifier"
    _attr_supported_features = (
        FanEntityFeature.TURN_ON
        | FanEntityFeature.TURN_OFF
        | FanEntityFeature.SET_SPEED
        | FanEntityFeature.PRESET_MODE
    )
    _attr_speed_count = len(ORDERED_NAMED_FAN_SPEEDS)
    _attr_preset_modes = PRESET_MODES
    _unrecorded_attributes = frozenset({"last_command_latency_ms"})

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "fan")

    @property
    def is_on(self) -> bool | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.power

    @property
    def percentage(self) -> int | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        if not dev.state.power:
            return 0
        speed = dev.state.fan_speed
        if speed in ORDERED_NAMED_FAN_SPEEDS:
            return ordered_list_item_to_percentage(ORDERED_NAMED_FAN_SPEEDS, speed)
        # Sleep is a mode below the speed scale, not a point on it
        return None

    @property
    def preset_mode(self) -> str | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status or not dev.state.power:
            return None
        # In Auto the purifier drops to its sleep speed by itself while the room is dark.
        # That is still Auto: only Sleep chosen by hand (Manual mode) is the Sleep switch.
        if dev.state.mode == MODE_AUTO:
            return PRESET_AUTO
        return None

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return {}
        attrs: dict[str, Any] = {
            "fan_speed": dev.state.fan_speed,
            "operating_mode": dev.state.mode,
            "air_quality": dev.state.air_quality,
            "plasmawave": dev.state.plasmawave,
            "filter_life_percent": dev.state.filter_life_percent,
            "last_command_latency_ms": dev.state.last_command_latency_ms,
        }
        if dev.state.pm25 is not None:
            attrs["pm25"] = dev.state.pm25
        if dev.state.air_purification_index is not None:
            attrs["air_purification_index"] = dev.state.air_purification_index
        if dev.state.child_lock is not None:
            attrs["child_lock"] = dev.state.child_lock
        if dev.state.display_brightness is not None:
            attrs["display_brightness"] = dev.state.display_brightness
        return attrs

    async def async_turn_on(
        self,
        percentage: int | None = None,
        preset_mode: str | None = None,
        **kwargs: Any,
    ) -> None:
        if preset_mode is not None:
            await self.async_set_preset_mode(preset_mode)
            return
        if percentage is not None:
            await self.async_set_percentage(percentage)
            return
        await self.hub.async_set_power(self.device_id, True)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.hub.async_set_power(self.device_id, False)

    async def async_set_percentage(self, percentage: int) -> None:
        if percentage <= 0:
            await self.hub.async_set_power(self.device_id, False)
            return
        named_speed = percentage_to_ordered_list_item(ORDERED_NAMED_FAN_SPEEDS, percentage)
        await self.hub.async_set_fan_speed(self.device_id, named_speed)

    async def async_set_preset_mode(self, preset_mode: str) -> None:
        # Auto is the only preset (Home Assistant rejects any other)
        await self.hub.async_set_auto(self.device_id)
