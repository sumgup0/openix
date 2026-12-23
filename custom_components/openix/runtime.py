"""Typed access to the running Openix hub.

Kept free of Home Assistant imports at run time so the light test suite (which stubs Home
Assistant) can import `provisioning.py`, which looks the hub up for its HTTP views.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from .const import DOMAIN

if TYPE_CHECKING:
    from homeassistant.config_entries import ConfigEntry
    from homeassistant.core import HomeAssistant

    from .hub import OpenixHub

# Evaluated lazily: the names above only need to exist for type checkers, not at run time.
type OpenixConfigEntry = ConfigEntry[OpenixHub]


def get_loaded_hub(hass: HomeAssistant) -> OpenixHub | None:
    """The hub of the loaded Openix config entry, or None when none is loaded.

    An entry that is still starting or already unloading has no usable hub: callers treat
    that the same as "not running".
    """
    for entry in hass.config_entries.async_loaded_entries(DOMAIN):
        hub: OpenixHub = entry.runtime_data
        return hub
    return None
