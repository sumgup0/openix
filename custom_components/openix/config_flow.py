"""Guided Config Flow & Pairing Wizard for Openix."""

from __future__ import annotations

import asyncio
import logging
import re
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    # Home Assistant installs probatio in place of voluptuous: same objects at run time
    import probatio as vol
else:
    import voluptuous as vol

from homeassistant.config_entries import (
    ConfigEntry,
    ConfigEntryState,
    ConfigFlow,
    ConfigFlowResult,
    OptionsFlow,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.network import NoURLAvailableError, get_url
from homeassistant.helpers.selector import (
    AreaSelector,
    SelectOptionDict,
    SelectSelector,
    SelectSelectorConfig,
    SelectSelectorMode,
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)
from homeassistant.helpers.storage import Store

from .acme import CertProvisionError
from .certs import OpenixCertStore, STORAGE_KEY, STORAGE_VERSION
from .const import (
    CERT_MODE_AWS_ACME,
    CERT_MODE_MANUAL,
    CERT_MODE_RELAY,
    CONF_ACME_DIRECTORY,
    CONF_ACME_EAB_HMAC,
    CONF_ACME_EAB_KID,
    CONF_AUTH_PORT,
    CONF_BROKER_HOST,
    CONF_CERT_MODE,
    CONF_MANUAL_CERT_PEM,
    CONF_MANUAL_KEY_PEM,
    CONF_MQTT_PORT,
    CONF_RELAY_ACCESS_KEY,
    CONF_RELAY_URL,
    DEFAULT_AUTH_PORT,
    DEFAULT_MQTT_PORT,
    DEFAULT_RELAY_URL,
    DOMAIN,
    PAIR_PAGE_PATH,
)
from .hub import (
    DnsCheckResult,
    OpenixHub,
    async_check_dns,
    check_port_available,
    detect_local_ipv4,
    pick_free_port,
)
from .provisioning import pair_commands

_LOGGER = logging.getLogger(__name__)

_HOSTNAME_RE = re.compile(
    r"^(?=.{4,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
)


def _clean_host(raw: Any) -> str:
    """Normalize a pasted hostname: drop scheme, path, credentials, port and trailing dot."""
    host = str(raw).strip().lower()
    host = re.sub(r"^[a-z][a-z0-9+.-]*://", "", host)
    host = re.split(r"[/?#]", host, maxsplit=1)[0]
    host = host.rsplit("@", 1)[-1]
    host = re.sub(r":\d+$", "", host)
    return host.rstrip(".")


def _host_error(host: str) -> tuple[str, str] | None:
    if _HOSTNAME_RE.match(host):
        return None
    return (
        "invalid_hostname",
        "Enter a full hostname such as openix.yourdomain.com (no https://, path or port).",
    )


def _ha_ip(hass: HomeAssistant) -> str:
    """Home Assistant's LAN IPv4 as chosen by HA's own network setup, else a best guess."""
    ip = getattr(getattr(hass.config, "api", None), "local_ip", None)
    if isinstance(ip, str) and ip and ":" not in ip and not ip.startswith("127."):
        return ip
    return detect_local_ipv4()


def _ha_base_url(hass: HomeAssistant) -> str:
    """URL a computer on the LAN can use to reach Home Assistant (honours Internal URL)."""
    try:
        return get_url(
            hass, allow_external=False, allow_cloud=False, allow_ip=True, prefer_external=False
        ).rstrip("/")
    except NoURLAvailableError:
        port = getattr(hass.http, "server_port", 8123) or 8123
        scheme = "https" if getattr(hass.http, "ssl_certificate", None) else "http"
        default_port = 443 if scheme == "https" else 80
        return f"{scheme}://{_ha_ip(hass)}" + ("" if port == default_port else f":{port}")


def _mode_selector() -> SelectSelector:
    return SelectSelector(
        SelectSelectorConfig(
            options=[
                SelectOptionDict(
                    value=CERT_MODE_RELAY,
                    label="Quick Setup — Zero AWS / Zero Domain (ox.15ch.uk relay)",
                ),
                SelectOptionDict(
                    value=CERT_MODE_AWS_ACME,
                    label="Your Own Domain — Automatic AWS ACM Public ACME",
                ),
                SelectOptionDict(
                    value=CERT_MODE_MANUAL,
                    label="Your Own Domain — Bring Your Own Amazon Root CA 1 Certificate",
                ),
            ],
            mode=SelectSelectorMode.LIST,
        )
    )


def _format_cert_error(err: CertProvisionError) -> tuple[str, str]:
    """Return (translation error key, plain-language detail)."""
    known = {
        "relay_unreachable",
        "relay_error",
        "relay_rate_limited",
        "relay_unauthorized",
        "acme_unreachable",
        "acme_auth_failed",
        "acme_domain_pending",
        "acme_order_failed",
        "acme_timeout",
        "invalid_cert_pem",
        "invalid_key_pem",
        "cert_not_rsa2048",
        "key_mismatch",
        "cert_no_key_encipherment",
        "cert_hostname_mismatch",
        "cert_not_amazon_root",
        "cert_expired",
        "invalid_hostname",
    }
    key = err.error_code if err.error_code in known else "cert_error"
    return key, str(err)


def _entry_hub(entry: ConfigEntry | None) -> OpenixHub | None:
    """The running hub of a loaded config entry (None while the entry is not loaded)."""
    if entry is not None and entry.state is ConfigEntryState.LOADED:
        hub: OpenixHub = entry.runtime_data
        return hub
    return None


async def _get_cert_store(hass: HomeAssistant, entry: ConfigEntry | None = None) -> OpenixCertStore:
    hub = _entry_hub(entry)
    if hub is not None:
        return hub.cert_store
    store = OpenixCertStore(Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True))
    await store.async_load()
    return store


def _relay_access_key_field() -> TextSelector:
    """Password-type field: the key of a private relay is a secret and is never shown back."""
    return TextSelector(TextSelectorConfig(type=TextSelectorType.PASSWORD))


def _with_relay_access_key(data: dict[str, Any], access_key: str) -> dict[str, Any]:
    """Entry data carrying the relay access key only when there is one (empty = no key)."""
    data = {key: value for key, value in data.items() if key != CONF_RELAY_ACCESS_KEY}
    if access_key:
        data[CONF_RELAY_ACCESS_KEY] = access_key
    return data


async def _switch_to_relay(
    hass: HomeAssistant, entry: ConfigEntry, relay_url: str, access_key: str = ""
) -> tuple[str, dict[str, Any]]:
    """Provision via the relay; return the (title, data) the entry gets."""
    store = await _get_cert_store(hass, entry)
    res = await store.async_provision_relay(
        async_get_clientsession(hass), relay_url, relay_access_key=access_key
    )
    return f"Openix ({res.hostname})", _with_relay_access_key(
        {
            **entry.data,
            CONF_CERT_MODE: CERT_MODE_RELAY,
            CONF_BROKER_HOST: res.hostname,
            CONF_RELAY_URL: relay_url,
        },
        access_key,
    )


async def _switch_to_aws_acme(
    hass: HomeAssistant,
    entry: ConfigEntry,
    host: str,
    directory: str,
    eab_kid: str | None,
    eab_hmac: str | None,
) -> tuple[str, dict[str, Any]]:
    """Order a certificate from the user's AWS ACME; return the (title, data) the entry gets."""
    host_err = _host_error(host)
    if host_err:
        raise CertProvisionError(host_err[1], error_code=host_err[0])
    store = await _get_cert_store(hass, entry)
    res = await store.async_provision_aws_acme(
        async_get_clientsession(hass), host, directory, eab_kid=eab_kid, eab_hmac=eab_hmac
    )
    return f"Openix ({res.hostname})", {
        **entry.data,
        CONF_CERT_MODE: CERT_MODE_AWS_ACME,
        CONF_BROKER_HOST: res.hostname,
        CONF_ACME_DIRECTORY: directory,
    }


async def _switch_to_manual(
    hass: HomeAssistant, entry: ConfigEntry, host: str, cert_pem: str, key_pem: str
) -> tuple[str, dict[str, Any]]:
    """Verify and install the user's own certificate; return the (title, data) the entry gets."""
    host_err = _host_error(host)
    if host_err:
        raise CertProvisionError(host_err[1], error_code=host_err[0])
    store = await _get_cert_store(hass, entry)
    await store.async_install_manual_cert(host, cert_pem, key_pem)
    return f"Openix ({host})", {
        **entry.data,
        CONF_CERT_MODE: CERT_MODE_MANUAL,
        CONF_BROKER_HOST: host,
    }


def _validate_ports(
    mqtt_port: int,
    auth_port: int,
    *,
    active_mqtt_port: int | None = None,
    active_auth_port: int | None = None,
) -> tuple[str | None, str]:
    """Verify requested ports are distinct and bindable on this Home Assistant host."""
    if mqtt_port == auth_port:
        return (
            "ports_identical",
            f"MQTT port ({mqtt_port}) and pairing port ({auth_port}) must be different.",
        )
    if mqtt_port != active_mqtt_port:
        ok, err = check_port_available(mqtt_port)
        if not ok:
            suggested = pick_free_port(max(DEFAULT_MQTT_PORT, mqtt_port + 1))
            return (
                "mqtt_port_busy",
                f"Port {mqtt_port} is already in use on Home Assistant ({err}). "
                f"Try free port {suggested}.",
            )
    if auth_port != active_auth_port:
        ok, err = check_port_available(auth_port)
        if not ok:
            return (
                "auth_port_busy",
                f"Pairing port {auth_port} is already in use on Home Assistant ({err}).",
            )
    return None, ""


class OpenixConfigFlow(ConfigFlow, domain=DOMAIN):
    """Guided initial setup wizard for the Openix local hub."""

    VERSION = 1

    def __init__(self) -> None:
        self._cert_mode: str = CERT_MODE_RELAY
        self._broker_host: str = ""
        self._mqtt_port: int = pick_free_port(DEFAULT_MQTT_PORT)
        self._auth_port: int = DEFAULT_AUTH_PORT
        self._relay_url: str = DEFAULT_RELAY_URL
        self._relay_access_key: str = ""
        self._acme_directory: str = ""
        self._last_error_detail: str = ""

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 1: Choose how to obtain the Amazon Root CA 1 broker certificate."""
        await self.async_set_unique_id(DOMAIN)
        self._abort_if_unique_id_configured()

        if user_input is not None:
            self._cert_mode = str(user_input[CONF_CERT_MODE])
            if self._cert_mode == CERT_MODE_RELAY:
                return await self.async_step_relay()
            if self._cert_mode == CERT_MODE_AWS_ACME:
                return await self.async_step_aws_acme()
            return await self.async_step_manual()

        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema(
                {vol.Required(CONF_CERT_MODE, default=CERT_MODE_RELAY): _mode_selector()}
            ),
        )

    async def async_step_relay(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2a: Zero-AWS Quick Setup via stateless certificate relay."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            self._relay_url = str(user_input.get(CONF_RELAY_URL, DEFAULT_RELAY_URL)).strip().rstrip("/")
            self._relay_access_key = str(user_input.get(CONF_RELAY_ACCESS_KEY, "")).strip()
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            port_err, port_detail = _validate_ports(self._mqtt_port, self._auth_port)
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    session = async_get_clientsession(self.hass)
                    result = await store.async_provision_relay(
                        session, self._relay_url, relay_access_key=self._relay_access_key
                    )
                    self._broker_host = result.hostname
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix Quick Setup relay failed: %s", err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix relay setup")

        return self.async_show_form(
            step_id="relay",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_RELAY_URL, default=self._relay_url): str,
                    vol.Optional(CONF_RELAY_ACCESS_KEY, default=""): _relay_access_key_field(),
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_aws_acme(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2b: Use Your Own Domain with Automatic AWS ACM Public ACME."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = _clean_host(user_input[CONF_BROKER_HOST])
            directory = str(user_input[CONF_ACME_DIRECTORY]).strip()
            eab_kid = str(user_input.get(CONF_ACME_EAB_KID, "")).strip() or None
            eab_hmac = str(user_input.get(CONF_ACME_EAB_HMAC, "")).strip() or None
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            self._broker_host = host
            self._acme_directory = directory

            port_err, port_detail = _host_error(host) or _validate_ports(
                self._mqtt_port, self._auth_port
            )
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    session = async_get_clientsession(self.hass)
                    result = await store.async_provision_aws_acme(
                        session, host, directory, eab_kid=eab_kid, eab_hmac=eab_hmac
                    )
                    self._broker_host = result.hostname
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix AWS ACME setup failed for %s: %s", host, err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix AWS ACME setup")

        return self.async_show_form(
            step_id="aws_acme",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=self._broker_host): str,
                    vol.Required(CONF_ACME_DIRECTORY, default=self._acme_directory): str,
                    vol.Optional(CONF_ACME_EAB_KID, default=""): str,
                    vol.Optional(CONF_ACME_EAB_HMAC, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_manual(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 2c: Use Your Own Domain with a manually provided Amazon Root CA 1 cert."""
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = _clean_host(user_input[CONF_BROKER_HOST])
            cert_pem = str(user_input[CONF_MANUAL_CERT_PEM]).strip()
            key_pem = str(user_input[CONF_MANUAL_KEY_PEM]).strip()
            self._mqtt_port = int(user_input.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
            self._auth_port = int(user_input.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            self._broker_host = host

            port_err, port_detail = _host_error(host) or _validate_ports(
                self._mqtt_port, self._auth_port
            )
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            else:
                try:
                    store = await _get_cert_store(self.hass)
                    await store.async_install_manual_cert(host, cert_pem, key_pem)
                    return await self.async_step_dns_check()
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                    _LOGGER.warning("Openix manual certificate check failed for %s: %s", host, err)
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
                    _LOGGER.exception("Unexpected error during Openix manual cert setup")

        return self.async_show_form(
            step_id="manual",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_BROKER_HOST, default=self._broker_host): str,
                    vol.Required(CONF_MANUAL_CERT_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MANUAL_KEY_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MQTT_PORT, default=self._mqtt_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Required(CONF_AUTH_PORT, default=self._auth_port): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_dns_check(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Step 3: Verify local router DNS points the broker hostname to Home Assistant.

        Avoids querying DNS on the initial render so hassio_dns does not cache a negative
        NXDOMAIN before the user has had a chance to add the router record.
        """
        ha_ip = _ha_ip(self.hass)
        errors: dict[str, str] = {}
        dns_status = (
            "Add the record above in your router first, then tap Submit to verify it live."
        )

        if user_input is not None:
            skip_dns = bool(user_input.get("skip_dns_check", False))
            try:
                dns = await async_check_dns(self._broker_host, expected_ip=ha_ip)
            except Exception as err:  # noqa: BLE001  (a malformed DNS reply must not crash the wizard)
                _LOGGER.warning("Openix DNS check failed for %s: %s", self._broker_host, err)
                dns = DnsCheckResult(
                    hostname=self._broker_host,
                    resolved_ips=[],
                    expected_ip=ha_ip,
                    matches_ha=False,
                    error=str(err),
                )
            if dns.matches_ha or skip_dns:
                return self.async_create_entry(
                    title=f"Openix ({self._broker_host})",
                    data=_with_relay_access_key(
                        {
                            CONF_CERT_MODE: self._cert_mode,
                            CONF_BROKER_HOST: self._broker_host,
                            CONF_RELAY_URL: self._relay_url,
                            CONF_ACME_DIRECTORY: self._acme_directory,
                        },
                        self._relay_access_key if self._cert_mode == CERT_MODE_RELAY else "",
                    ),
                    options={
                        CONF_MQTT_PORT: self._mqtt_port,
                        CONF_AUTH_PORT: self._auth_port,
                    },
                )
            errors["base"] = "dns_mismatch"
            if dns.resolved_ips:
                dns_status = (
                    f"Checked via {dns.resolver_used}: resolved to {', '.join(dns.resolved_ips)} "
                    f"(expected Home Assistant IP {ha_ip})"
                )
            else:
                dns_status = f"Checked via {dns.resolver_used}: {dns.error or 'no record yet'}"

        return self.async_show_form(
            step_id="dns_check",
            data_schema=vol.Schema(
                {
                    vol.Optional("skip_dns_check", default=False): bool,
                }
            ),
            errors=errors,
            description_placeholders={
                "broker_host": self._broker_host,
                "ha_ip": ha_ip,
                "dns_status": dns_status,
            },
        )

    # -- Reconfigure (certificate mode, broker hostname, MQTT port) ----------------------------
    #
    #   reconfigure (mode + MQTT port) -> reconfigure_relay | reconfigure_aws_acme
    #                                     | reconfigure_manual -> abort "reconfigure_successful"

    async def async_step_reconfigure(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Choose the certificate mode and the MQTT port the purifiers connect to."""
        entry = self._get_reconfigure_entry()
        current = {**entry.data, **entry.options}
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            mqtt_port = int(user_input[CONF_MQTT_PORT])
            hub = _entry_hub(entry)
            active_mqtt = hub.mqtt_port if (hub and hub.mqtt_server.is_running) else None
            # The pairing port is not edited here and is only bound during pairing.
            auth_port = int(current.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))
            port_err, detail = _validate_ports(
                mqtt_port,
                auth_port,
                active_mqtt_port=active_mqtt,
                active_auth_port=auth_port,
            )
            if port_err:
                errors["base"] = port_err
            else:
                self._mqtt_port = mqtt_port
                mode = str(user_input[CONF_CERT_MODE])
                if mode == CERT_MODE_RELAY:
                    return await self.async_step_reconfigure_relay()
                if mode == CERT_MODE_AWS_ACME:
                    return await self.async_step_reconfigure_aws_acme()
                return await self.async_step_reconfigure_manual()

        return self.async_show_form(
            step_id="reconfigure",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_CERT_MODE,
                        default=str(entry.data.get(CONF_CERT_MODE, CERT_MODE_RELAY)),
                    ): _mode_selector(),
                    vol.Required(
                        CONF_MQTT_PORT,
                        default=int(current.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT)),
                    ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def _reconfigure_apply(
        self, entry: ConfigEntry, title: str, data: dict[str, Any]
    ) -> ConfigFlowResult:
        """Save the new certificate settings (and a changed MQTT port) and end the flow.

        When the entry changed, its update listener reloads the whole integration (new hub,
        new certificate, new port), so the running broker is left alone: reloading its TLS at
        the same time could re-bind the port after the entry reload stopped it. When nothing
        changed (same hostname, same port) the renewed certificate is loaded into the running
        broker directly. A changed MQTT port stays where this installation already keeps it
        (options), because setup reads `{**data, **options}`.
        """
        current = {**entry.data, **entry.options}
        port_changed = self._mqtt_port != int(current.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
        if port_changed:
            changed = self.hass.config_entries.async_update_entry(
                entry,
                title=title,
                data=data,
                options={**entry.options, CONF_MQTT_PORT: self._mqtt_port},
            )
        else:
            changed = self.hass.config_entries.async_update_entry(entry, title=title, data=data)
        hub = _entry_hub(entry)
        if not changed and hub is not None:
            await hub.mqtt_server.async_reload_tls()
        return self.async_abort(reason="reconfigure_successful")

    async def async_step_reconfigure_relay(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Quick Setup through the certificate relay."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            relay_url = str(user_input[CONF_RELAY_URL]).strip().rstrip("/")
            # Empty clears the key: the stored secret is never pre-filled into this form.
            access_key = str(user_input.get(CONF_RELAY_ACCESS_KEY, "")).strip()
            try:
                title, data = await _switch_to_relay(self.hass, entry, relay_url, access_key)
                return await self._reconfigure_apply(entry, title, data)
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to relay mode")

        return self.async_show_form(
            step_id="reconfigure_relay",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_RELAY_URL,
                        default=str(entry.data.get(CONF_RELAY_URL, DEFAULT_RELAY_URL)),
                    ): str,
                    vol.Optional(CONF_RELAY_ACCESS_KEY, default=""): _relay_access_key_field(),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_reconfigure_aws_acme(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Your own domain with automatic AWS ACM Public ACME."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = _clean_host(user_input[CONF_BROKER_HOST])
            directory = str(user_input[CONF_ACME_DIRECTORY]).strip()
            eab_kid = str(user_input.get(CONF_ACME_EAB_KID, "")).strip() or None
            eab_hmac = str(user_input.get(CONF_ACME_EAB_HMAC, "")).strip() or None
            try:
                title, data = await _switch_to_aws_acme(
                    self.hass, entry, host, directory, eab_kid, eab_hmac
                )
                return await self._reconfigure_apply(entry, title, data)
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to AWS ACME mode")

        return self.async_show_form(
            step_id="reconfigure_aws_acme",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_BROKER_HOST, default=str(entry.data.get(CONF_BROKER_HOST, ""))
                    ): str,
                    vol.Required(
                        CONF_ACME_DIRECTORY,
                        default=str(entry.data.get(CONF_ACME_DIRECTORY, "")),
                    ): str,
                    vol.Optional(CONF_ACME_EAB_KID, default=""): str,
                    vol.Optional(CONF_ACME_EAB_HMAC, default=""): TextSelector(
                        TextSelectorConfig(type=TextSelectorType.PASSWORD)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    async def async_step_reconfigure_manual(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Your own domain with a manually supplied Amazon Root CA 1 certificate."""
        entry = self._get_reconfigure_entry()
        errors: dict[str, str] = {}
        detail = ""

        if user_input is not None:
            host = _clean_host(user_input[CONF_BROKER_HOST])
            cert_pem = str(user_input[CONF_MANUAL_CERT_PEM]).strip()
            key_pem = str(user_input[CONF_MANUAL_KEY_PEM]).strip()
            try:
                title, data = await _switch_to_manual(self.hass, entry, host, cert_pem, key_pem)
                return await self._reconfigure_apply(entry, title, data)
            except CertProvisionError as err:
                err_key, detail = _format_cert_error(err)
                errors["base"] = err_key
            except Exception as err:  # noqa: BLE001
                errors["base"] = "cert_error"
                detail = str(err)
                _LOGGER.exception("Unexpected error switching Openix to manual cert mode")

        return self.async_show_form(
            step_id="reconfigure_manual",
            data_schema=vol.Schema(
                {
                    vol.Required(
                        CONF_BROKER_HOST, default=str(entry.data.get(CONF_BROKER_HOST, ""))
                    ): str,
                    vol.Required(CONF_MANUAL_CERT_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                    vol.Required(CONF_MANUAL_KEY_PEM): TextSelector(
                        TextSelectorConfig(multiline=True)
                    ),
                }
            ),
            errors=errors,
            description_placeholders={"error_detail": detail or "None"},
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry: ConfigEntry) -> OptionsFlow:
        return OpenixOptionsFlow()


class OpenixOptionsFlow(OptionsFlow):
    """Guided Purifier Pairing Wizard, pairing port, and certificate status."""

    def __init__(self) -> None:
        self._wait_task: asyncio.Task[str | None] | None = None
        self._handled: list[str] = []  # device ids already named in this wizard run
        self._device_id: str | None = None
        self._last_name = ""
        self._name_retry = False
        self._pairing_opened = False

    def _get_hub(self) -> OpenixHub | None:
        return _entry_hub(self.config_entry)

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Main Openix menu: pair a purifier, or pairing port and certificate status."""
        return self.async_show_menu(
            step_id="init",
            menu_options=["pair_purifier", "hub_settings"],
        )

    # -- Pairing wizard ---------------------------------------------------------------------
    #
    #   pair_purifier  (progress, moves on by itself)  -> name_purifier -> pair_next (menu)
    #        ^  (or an error form if the window cannot open)      |            |-> pair_purifier
    #        |                                                    |            `-> pair_finish
    #        `-- pairing_timed_out (menu: try again / close) <----'

    @callback
    def async_remove(self) -> None:
        """Flow dismissed or finished: stop waiting and close the pairing window."""
        if self._wait_task is not None:
            self._wait_task.cancel()
            self._wait_task = None
        hub = self._get_hub()
        if self._pairing_opened and hub is not None and hub.pairing_active:
            self.hass.async_create_task(hub.async_stop_pairing())

    def _progress_placeholders(self) -> dict[str, str]:
        ha_base = _ha_base_url(self.hass)
        mac_cmd, win_cmd = pair_commands(ha_base)
        return {"pair_url": f"{ha_base}{PAIR_PAGE_PATH}", "mac_cmd": mac_cmd, "win_cmd": win_cmd}

    async def async_step_pair_purifier(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Open (or extend) the pairing window and show progress until a purifier pairs."""
        hub = self._get_hub()
        if hub is None:
            return self.async_abort(reason="hub_not_running")

        if self._wait_task is None:
            error = ""
            error_detail = ""
            try:
                await hub.async_start_pairing()  # opens the window, or extends a running one
                self._pairing_opened = True
            except OSError as err:
                error, error_detail = "auth_port_busy", str(err)
            except Exception as err:  # noqa: BLE001
                error, error_detail = "pairing_failed", str(err)
                _LOGGER.exception("Could not open the Openix pairing window")
            if error:
                return self.async_show_form(
                    step_id="pair_purifier",
                    data_schema=vol.Schema({}),
                    errors={"base": error},
                    description_placeholders={"error_detail": error_detail or "None"},
                )
            # A background task: a dialog left open must not hold up Home Assistant's shutdown
            self._wait_task = self.hass.async_create_background_task(
                hub.async_wait_for_pairing(tuple(self._handled)),
                "openix_wait_for_pairing",
            )

        if not self._wait_task.done():
            return self.async_show_progress(
                step_id="pair_purifier",
                progress_action="wait_for_purifier",
                progress_task=self._wait_task,
                description_placeholders=self._progress_placeholders(),
            )

        task, self._wait_task = self._wait_task, None
        try:
            self._device_id = task.result()
        except (asyncio.CancelledError, Exception):  # noqa: BLE001
            self._device_id = None
        self._name_retry = False
        return self.async_show_progress_done(
            next_step_id="name_purifier" if self._device_id else "pairing_timed_out"
        )

    async def async_step_name_purifier(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Name the purifier that just paired and optionally put it in an area."""
        hub = self._get_hub()
        device_id = self._device_id
        if hub is None or not device_id:
            return self.async_abort(reason="hub_not_running")
        dev = hub.devices.get(device_id)
        short = dev.short_id if dev else device_id[-4:].upper()
        default_name = f"Winix C545 {short}"
        errors: dict[str, str] = {}

        if user_input is not None:
            name = str(user_input.get("name") or "").strip() or default_name
            area_id = user_input.get("area") or None
            if await self._async_name_device(device_id, name, area_id) or self._name_retry:
                self._handled.append(device_id)
                self._last_name = name
                return await self.async_step_pair_next()
            self._name_retry = True  # one more try: the device may not be registered yet
            errors["base"] = "device_not_ready"
            default_name = name

        return self.async_show_form(
            step_id="name_purifier",
            data_schema=vol.Schema(
                {
                    vol.Required("name", default=default_name): str,
                    vol.Optional("area"): AreaSelector(),
                }
            ),
            errors=errors,
            description_placeholders={"short_id": short},
        )

    async def _async_name_device(self, device_id: str, name: str, area_id: str | None) -> bool:
        """Set the user-chosen name/area on the device. Its registry entry appears a moment late."""
        registry = dr.async_get(self.hass)
        for attempt in range(7):  # about 3 seconds
            # `async_get_device` is deprecated (identifiers are only unique per config entry)
            entry = next(
                (
                    device
                    for config_entry in self.hass.config_entries.async_entries(DOMAIN)
                    for device in dr.async_entries_for_config_entry(
                        registry, config_entry.entry_id
                    )
                    if (DOMAIN, device_id) in device.identifiers
                ),
                None,
            )
            if entry is not None:
                changes: dict[str, Any] = {"name_by_user": name}
                if area_id:
                    changes["area_id"] = area_id
                registry.async_update_device(entry.id, **changes)
                return True
            if attempt < 6:
                await asyncio.sleep(0.5)
        return False

    async def async_step_pair_next(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """After naming: pair another purifier or finish."""
        return self.async_show_menu(
            step_id="pair_next",
            menu_options=["pair_purifier", "pair_finish"],
            description_placeholders={"name": self._last_name},
        )

    async def async_step_pairing_timed_out(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """The window closed before a purifier paired."""
        return self.async_show_menu(
            step_id="pairing_timed_out",
            menu_options=["pair_purifier", "pair_finish"],
        )

    async def async_step_pair_finish(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Close the pairing window and end the wizard."""
        hub = self._get_hub()
        if hub is not None:
            await hub.async_stop_pairing()
        return self.async_abort(reason="pairing_complete")

    async def async_step_hub_settings(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Set the pairing port, renew the certificate now, and see the certificate's health.

        The MQTT port is changed through Reconfigure; it is only read here so the pairing port
        can never be set to the same number.
        """
        hub = self._get_hub()
        errors: dict[str, str] = {}
        detail = ""
        current = {**self.config_entry.data, **self.config_entry.options}
        mqtt_port = int(current.get(CONF_MQTT_PORT, DEFAULT_MQTT_PORT))
        old_auth = int(current.get(CONF_AUTH_PORT, DEFAULT_AUTH_PORT))

        if user_input is not None:
            new_auth = int(user_input[CONF_AUTH_PORT])
            renew_now = bool(user_input.get("renew_now", False))
            active_mqtt = hub.mqtt_port if (hub and hub.mqtt_server.is_running) else None
            # The pairing port is only bound during pairing: never block saving other
            # settings because an unchanged pairing port is momentarily taken.
            active_auth = old_auth
            port_err, port_detail = _validate_ports(
                mqtt_port,
                new_auth,
                active_mqtt_port=active_mqtt,
                active_auth_port=active_auth,
            )
            if port_err:
                errors["base"] = port_err
                detail = port_detail
            elif renew_now and hub is not None:
                try:
                    await hub.async_renew_certificate(force=True)
                except CertProvisionError as err:
                    err_key, detail = _format_cert_error(err)
                    errors["base"] = err_key
                except Exception as err:  # noqa: BLE001
                    errors["base"] = "cert_error"
                    detail = str(err)
            if not errors:
                if new_auth == old_auth and hub is not None:
                    return self.async_abort(reason="settings_saved")
                # Keep whatever else this installation stores in options (older ones keep the
                # MQTT port there: replacing the options would silently drop it).
                return self.async_create_entry(
                    title="",
                    data={**self.config_entry.options, CONF_AUTH_PORT: new_auth},
                )

        cert_summary = "Unavailable"
        if hub is not None:
            st = hub.get_cert_status()
            if st.valid and st.not_after:
                cert_summary = (
                    f"{st.hostname} ({st.mode}) — valid, {st.days_remaining} days remaining "
                    f"(expires {st.not_after.date().isoformat()})"
                )
            else:
                cert_summary = f"{st.hostname or '(none)'} — {st.error or 'invalid'}"

        return self.async_show_form(
            step_id="hub_settings",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_AUTH_PORT, default=old_auth): vol.All(
                        vol.Coerce(int), vol.Range(min=1, max=65535)
                    ),
                    vol.Optional("renew_now", default=False): bool,
                }
            ),
            errors=errors,
            description_placeholders={
                "cert_summary": cert_summary,
                "error_detail": detail or "None",
            },
        )
