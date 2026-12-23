"""Sensor platform for Openix local Winix C545 air purifiers."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import (
    CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
    CONCENTRATION_PARTS_PER_MILLION,
    PERCENTAGE,
    REVOLUTIONS_PER_MINUTE,
    EntityCategory,
    UnitOfTime,
)
from homeassistant.core import HomeAssistant
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .entity import OpenixEntity, register_platform_devices
from .hub import OpenixHub
from .mqtt_server import OpenixDevice
from .runtime import OpenixConfigEntry

PARALLEL_UPDATES = 0


@dataclass(frozen=True, kw_only=True)
class OpenixSensorDescription(SensorEntityDescription):
    """Describe an Openix purifier sensor entity."""

    value_fn: Callable[[OpenixDevice], Any]
    supported_fn: Callable[[OpenixDevice], bool] | None = None


SENSOR_DESCRIPTIONS: tuple[OpenixSensorDescription, ...] = (
    OpenixSensorDescription(
        key="air_quality",
        translation_key="air_quality",
        device_class=SensorDeviceClass.ENUM,
        options=["good", "fair", "poor", "very_poor"],
        value_fn=lambda d: d.state.air_quality,
    ),
    OpenixSensorDescription(
        key="pm1",
        translation_key="pm1",
        device_class=SensorDeviceClass.PM1,
        native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.pm1,
        supported_fn=lambda d: d.supports_pm1,
    ),
    OpenixSensorDescription(
        key="pm25",
        translation_key="pm25",
        device_class=SensorDeviceClass.PM25,
        native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.pm25,
        supported_fn=lambda d: d.supports_pm25,
    ),
    OpenixSensorDescription(
        key="pm10",
        translation_key="pm10",
        device_class=SensorDeviceClass.PM10,
        native_unit_of_measurement=CONCENTRATION_MICROGRAMS_PER_CUBIC_METER,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.pm10,
        supported_fn=lambda d: d.supports_pm10,
    ),
    OpenixSensorDescription(
        key="co2",
        translation_key="co2",
        device_class=SensorDeviceClass.CO2,
        native_unit_of_measurement=CONCENTRATION_PARTS_PER_MILLION,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.co2,
        supported_fn=lambda d: d.supports_co2,
    ),
    OpenixSensorDescription(
        key="fan_rpm",
        translation_key="fan_rpm",
        native_unit_of_measurement=REVOLUTIONS_PER_MINUTE,
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda d: d.state.fan_rpm,
        supported_fn=lambda d: d.supports_fan_rpm,
    ),
    OpenixSensorDescription(
        key="air_purification_index",
        translation_key="air_purification_index",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.air_purification_index,
        supported_fn=lambda d: d.supports_air_purification_index,
    ),
    OpenixSensorDescription(
        key="filter_life",
        translation_key="filter_life",
        native_unit_of_measurement=PERCENTAGE,
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.filter_life_percent,
    ),
    OpenixSensorDescription(
        key="air_quality_raw",
        translation_key="air_quality_raw",
        state_class=SensorStateClass.MEASUREMENT,
        value_fn=lambda d: d.state.air_quality_raw,
        supported_fn=lambda d: d.supports_gas_sensor,
    ),
    OpenixSensorDescription(
        key="ambient_light",
        translation_key="ambient_light",
        state_class=SensorStateClass.MEASUREMENT,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda d: d.state.ambient_light,
    ),
    OpenixSensorDescription(
        key="filter_hours",
        translation_key="filter_hours",
        native_unit_of_measurement=UnitOfTime.HOURS,
        device_class=SensorDeviceClass.DURATION,
        state_class=SensorStateClass.TOTAL_INCREASING,
        entity_category=EntityCategory.DIAGNOSTIC,
        value_fn=lambda d: d.state.filter_hours,
    ),
    OpenixSensorDescription(
        key="wifi_firmware",
        translation_key="wifi_firmware",
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        value_fn=lambda d: d.state.wifi_version,
    ),
    OpenixSensorDescription(
        key="mcu_firmware",
        translation_key="mcu_firmware",
        entity_category=EntityCategory.DIAGNOSTIC,
        entity_registry_enabled_default=False,
        value_fn=lambda d: d.state.mcu_version,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: OpenixConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up Openix sensor entities."""

    def _build(hub: OpenixHub, device_id: str) -> list[SensorEntity]:
        dev = hub.devices.get(device_id)
        return [
            OpenixSensorEntity(hub, device_id, desc)
            for desc in SENSOR_DESCRIPTIONS
            if desc.supported_fn is None or (dev is not None and desc.supported_fn(dev))
        ]

    register_platform_devices(hass, entry, async_add_entities, _build)


class OpenixSensorEntity(OpenixEntity, SensorEntity):
    """Sensor entity backed by live local C545 telemetry."""

    entity_description: OpenixSensorDescription

    def __init__(
        self,
        hub: OpenixHub,
        device_id: str,
        description: OpenixSensorDescription,
    ) -> None:
        super().__init__(hub, device_id, description.key)
        self.entity_description = description

    @property
    def native_value(self) -> Any:
        dev = self.hub.devices.get(self.device_id)
        if not dev:
            return None
        return self.entity_description.value_fn(dev)
