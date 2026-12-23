"""The Openix local Winix C545 air purifier integration."""

from __future__ import annotations

import logging
import ssl
from pathlib import Path
from typing import TYPE_CHECKING

import aiohttp

if TYPE_CHECKING:
    # Home Assistant installs probatio in place of voluptuous: same objects at run time
    import probatio as vol
else:
    import voluptuous as vol

from homeassistant.components.http import StaticPathConfig
from homeassistant.const import (
    EVENT_HOMEASSISTANT_STARTED,
    EVENT_HOMEASSISTANT_STOP,
    Platform,
)
from homeassistant.core import (
    CoreState,
    Event,
    HomeAssistant,
    ServiceCall,
    ServiceResponse,
    SupportsResponse,
)
from homeassistant.exceptions import (
    ConfigEntryNotReady,
    HomeAssistantError,
    ServiceValidationError,
)
from homeassistant.helpers import config_validation as cv
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.service import async_register_admin_service
from homeassistant.helpers.typing import ConfigType
from homeassistant.loader import async_get_integration

from .acme import CertProvisionError
from .const import (
    CARD_ASSET_BASE,
    CARD_URL,
    CONF_AUTH_PORT,
    CONF_MQTT_PORT,
    DEFAULT_AUTH_PORT,
    DEFAULT_MQTT_HOST,
    DEFAULT_MQTT_PORT,
    DEFAULT_PAIRING_TIMEOUT_S,
    DOMAIN,
)
from .hub import OpenixHub
from .issues import async_clear_all, async_clear_start_failure, async_note_start_failure
from .provisioning import (
    OpenixPairPageView,
    OpenixPairPs1View,
    OpenixPairScriptView,
    OpenixPairStatusView,
)
from .runtime import OpenixConfigEntry, get_loaded_hub

_LOGGER = logging.getLogger(__name__)
_STATIC_PATH_KEY = f"{DOMAIN}_static_path_registered"
_VIEWS_KEY = f"{DOMAIN}_views_registered"

PLATFORMS: list[Platform] = [
    Platform.FAN,
    Platform.SWITCH,
    Platform.SELECT,
    Platform.SENSOR,
    Platform.BINARY_SENSOR,
]

CONFIG_SCHEMA = cv.config_entry_only_config_schema(DOMAIN)


async def async_setup(hass: HomeAssistant, config: ConfigType) -> bool:
    """Set up Openix HTTP views and the service actions (they exist without any config entry)."""
    if not hass.data.get(_VIEWS_KEY):
        hass.data[_VIEWS_KEY] = True
        hass.http.register_view(OpenixPairPageView())
        hass.http.register_view(OpenixPairStatusView())
        hass.http.register_view(OpenixPairScriptView())
        hass.http.register_view(OpenixPairPs1View())
    _register_services(hass)
    return True


def _setup_error(
    hass: HomeAssistant, hub: OpenixHub, err: Exception
) -> ConfigEntryNotReady:
    """Translate a failed hub start into a retryable, readable setup error."""
    if isinstance(
        err, (CertProvisionError, aiohttp.ClientError, TimeoutError, ssl.SSLError)
    ):
        key = "certificate_unavailable"
    elif isinstance(err, OSError):
        # Typically the MQTT port is taken; a repair issue appears if that persists
        key = "broker_start_failed"
        async_note_start_failure(hass, port=hub.mqtt_port, error=str(err))
    else:
        key = "setup_failed"
    return ConfigEntryNotReady(
        translation_domain=DOMAIN,
        translation_key=key,
        translation_placeholders={"port": str(hub.mqtt_port), "error": str(err)},
    )


async def async_setup_entry(hass: HomeAssistant, entry: OpenixConfigEntry) -> bool:
    """Set up Openix hub from a config entry."""
    cfg = {**entry.data, **entry.options}
    hub = OpenixHub(
        hass,
        mqtt_host=DEFAULT_MQTT_HOST,
        mqtt_port=int(cfg.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT)),
        auth_port=int(cfg.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT)),
    )
    try:
        await hub.async_start()
    except Exception as err:
        await hub.async_stop()
        raise _setup_error(hass, hub, err) from err
    async_clear_start_failure(hass)

    try:
        entry.runtime_data = hub

        # Seed previously paired purifiers so entities exist immediately on HA restart
        dev_reg = dr.async_get(hass)
        for dev_entry in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
            mac = ""
            for conn_type, conn_val in dev_entry.connections:
                if conn_type == dr.CONNECTION_NETWORK_MAC:
                    mac = str(conn_val).upper()
                    break
            for domain, ident in dev_entry.identifiers:
                if domain == DOMAIN:
                    hub.seed_device(ident, mac_hint=mac, model_id=dev_entry.model or None)

        async def _on_stop(_event: Event) -> None:
            await hub.async_stop()

        entry.async_on_unload(
            hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _on_stop)
        )
        entry.async_on_unload(entry.add_update_listener(_async_reload_entry))

        await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
        await _async_register_card(hass)
    except Exception:
        await hub.async_stop()
        raise
    return True


async def async_unload_entry(hass: HomeAssistant, entry: OpenixConfigEntry) -> bool:
    """Unload an Openix config entry."""
    unload_ok = await hass.config_entries.async_unload_platforms(entry, PLATFORMS)
    if unload_ok:
        await entry.runtime_data.async_stop()
    return unload_ok


async def async_remove_entry(hass: HomeAssistant, entry: OpenixConfigEntry) -> None:
    """The integration was removed: no repair issue may outlive it."""
    async_clear_all(hass)


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: OpenixConfigEntry, device_entry: dr.DeviceEntry
) -> bool:
    """Allow deleting a purifier from the UI, connected or not.

    Its certificate stops working here, so a unit that is still plugged in keeps retrying but
    stays out until it is paired again. Refusing while it is connected would mean that a device
    that should not be there could not be removed for as long as it stays connected.
    """
    hub = entry.runtime_data
    # All of them: one paired twice with an older version has two, and whichever stayed behind
    # would bring the device back
    for domain, device_id in device_entry.identifiers:
        if domain == DOMAIN:
            await hub.async_forget_device(device_id)
    return True


async def _async_reload_entry(hass: HomeAssistant, entry: OpenixConfigEntry) -> None:
    await hass.config_entries.async_reload(entry.entry_id)


def _register_services(hass: HomeAssistant) -> None:
    """Register the service actions once, in `async_setup`; the hub is looked up per call.

    All four are admin-only: `start_pairing` opens the unauthenticated local /auth window
    that hands device certificates to LAN hosts, `renew_certificate` spends ACME and relay
    rate limits, and `send_attribute` writes raw settings to a purifier. The admin helper
    rejects a non-admin user with `Unauthorized` and lets calls without a user (automations,
    scripts) through.
    """

    def _loaded_hub() -> OpenixHub:
        hub = get_loaded_hub(hass)
        if hub is None:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="entry_not_loaded"
            )
        return hub

    def _purifier_of(entity_id: str) -> str:
        """The device id of the purifier one of our entities belongs to."""
        ent = er.async_get(hass).async_get(entity_id)
        dev_entry = dr.async_get(hass).async_get(ent.device_id) if ent and ent.device_id else None
        device_id = next(
            (ident for dom, ident in dev_entry.identifiers if dom == DOMAIN), None
        ) if dev_entry else None
        if not device_id:
            raise ServiceValidationError(
                translation_domain=DOMAIN,
                translation_key="not_an_openix_purifier",
                translation_placeholders={"entity_id": entity_id},
            )
        return device_id

    async def _svc_start_pairing(call: ServiceCall) -> ServiceResponse:
        hub = _loaded_hub()
        timeout_s = int(call.data.get("duration", DEFAULT_PAIRING_TIMEOUT_S))
        entity_id = call.data.get("entity_id")
        pair_again_id = _purifier_of(str(entity_id)) if entity_id else None
        try:
            # A caller that does not take the response could not give the key to the purifier
            await hub.async_start_pairing(
                timeout_s=timeout_s, pair_again_id=pair_again_id, with_key=call.return_response
            )
        except (OSError, CertProvisionError) as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="pairing_failed",
                translation_placeholders={"error": str(err)},
            ) from err
        return {"window_key": hub.window_key} if call.return_response else None

    async def _svc_stop_pairing(_call: ServiceCall) -> None:
        await _loaded_hub().async_stop_pairing()

    async def _svc_renew_certificate(call: ServiceCall) -> None:
        hub = _loaded_hub()
        try:
            await hub.async_renew_certificate(force=bool(call.data.get("force", True)))
        except (CertProvisionError, aiohttp.ClientError, OSError) as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key="certificate_renewal_failed",
                translation_placeholders={"error": str(err)},
            ) from err

    async def _svc_send_attribute(call: ServiceCall) -> None:
        hub = _loaded_hub()
        entity_id = str(call.data["entity_id"])
        attr = str(call.data["attribute"]).strip()
        val = str(call.data["value"]).strip()
        if not attr or not val:
            raise ServiceValidationError(
                translation_domain=DOMAIN, translation_key="attribute_required"
            )

        device_id = _purifier_of(entity_id)
        try:
            confirmed = await hub.mqtt_server.async_send_command(device_id, attr, val)
        except ConnectionError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="device_offline"
            ) from err
        if not confirmed:
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="command_not_confirmed"
            )
        _LOGGER.info(
            "Openix send_attribute %s -> %s=%s (confirmed)", device_id, attr, val
        )

    async_register_admin_service(
        hass,
        DOMAIN,
        "start_pairing",
        _svc_start_pairing,
        schema=vol.Schema(
            {
                vol.Optional("duration", default=DEFAULT_PAIRING_TIMEOUT_S): vol.All(
                    vol.Coerce(int), vol.Range(min=60, max=1800)
                ),
                vol.Optional("entity_id"): cv.entity_id,
            }
        ),
        supports_response=SupportsResponse.OPTIONAL,
    )
    # The admin helper defaults to an empty schema that rejects extra keys; stop_pairing was
    # registered without a schema and so accepted (and ignored) any data, so keep that.
    async_register_admin_service(
        hass,
        DOMAIN,
        "stop_pairing",
        _svc_stop_pairing,
        schema=vol.Schema({}, extra=vol.ALLOW_EXTRA),
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        "renew_certificate",
        _svc_renew_certificate,
        schema=vol.Schema({vol.Optional("force", default=True): bool}),
    )
    async_register_admin_service(
        hass,
        DOMAIN,
        "send_attribute",
        _svc_send_attribute,
        schema=vol.Schema(
            {
                vol.Required("entity_id"): cv.entity_id,
                vol.Required("attribute"): str,
                vol.Required("value"): str,
            }
        ),
    )


async def _async_register_card(hass: HomeAssistant) -> None:
    """Serve the bundled Openix Lovelace card and register it as a storage resource."""
    if not hass.data.get(_STATIC_PATH_KEY):
        hass.data[_STATIC_PATH_KEY] = True
        await hass.http.async_register_static_paths(
            [
                StaticPathConfig(
                    CARD_ASSET_BASE,
                    str(Path(__file__).parent / "www"),
                    cache_headers=False,
                )
            ]
        )

    if hass.state is CoreState.running:
        await _async_add_resource(hass)
    else:

        async def _on_started(_event: Event) -> None:
            await _async_add_resource(hass)

        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STARTED, _on_started)


async def _async_add_resource(hass: HomeAssistant) -> None:
    """Create or update the Lovelace resource entry for openix-card.js."""
    lovelace = hass.data.get("lovelace")
    resources = getattr(lovelace, "resources", None)
    mode = getattr(lovelace, "resource_mode", None) or getattr(lovelace, "mode", None)
    if resources is None or mode != "storage":
        _LOGGER.info(
            "Lovelace not in storage mode (mode=%s); add %s manually",
            mode,
            CARD_URL,
        )
        return

    try:
        # Home Assistant only loads the storage collection when a dashboard first asks for
        # it; asking here loads it on demand instead of waiting for a browser to connect.
        await resources.async_get_info()
        integration = await async_get_integration(hass, DOMAIN)
        url = f"{CARD_URL}?v={integration.version}"
        existing = next(
            (
                item
                for item in resources.async_items()
                if item.get("url", "").split("?")[0] == CARD_URL
            ),
            None,
        )
        if existing is None:
            await resources.async_create_item({"res_type": "module", "url": url})
            _LOGGER.info("Registered Openix card resource %s", url)
        elif existing["url"] != url:
            await resources.async_update_item(existing["id"], {"url": url})
            _LOGGER.info("Updated Openix card resource to %s", url)
    except Exception:
        _LOGGER.exception("Could not register Openix card resource")
