"""Select platform for Openix local Winix air purifiers."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .const import BRIGHTNESS_OPTIONS
from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .runtime import OpenixConfigEntry

PARALLEL_UPDATES = 0


async def async_setup_entry(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix select entities for models that support them (e.g. C710)."""

    def _build(hub: OpenixHub, device_id: str) -> list[SelectEntity]:
        dev = hub.devices.get(device_id)
        if dev is None or not dev.supports_display_brightness:
            return []
        return [OpenixDisplayBrightnessSelect(hub, device_id)]

    register_platform_devices(hass, entry, async_add_entities, _build)


class OpenixDisplayBrightnessSelect(OpenixEntity, SelectEntity):
    """Display panel brightness level for models with A16 support (e.g. Winix C710)."""

    _attr_translation_key = "display_brightness"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_options = BRIGHTNESS_OPTIONS

    def __init__(self, hub: OpenixHub, device_id: str) -> None:
        super().__init__(hub, device_id, "display_brightness")

    @property
    def current_option(self) -> str | None:
        dev = self.hub.devices.get(self.device_id)
        if not dev or not dev.has_status:
            return None
        return dev.state.display_brightness

    async def async_select_option(self, option: str) -> None:
        await self.hub.async_set_display_brightness(self.device_id, option)
