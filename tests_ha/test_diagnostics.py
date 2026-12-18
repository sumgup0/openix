"""Diagnostics downloads: useful for support, and never containing a secret."""

from __future__ import annotations

import json

import pytest
from pytest_homeassistant_custom_component.components.diagnostics import (
    get_diagnostics_for_config_entry,
    get_diagnostics_for_device,
)

from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.setup import async_setup_component

from custom_components.openix.const import (
    CONF_ACME_EAB_HMAC,
    CONF_ACME_EAB_KID,
    CONF_MANUAL_CERT_PEM,
    CONF_MANUAL_KEY_PEM,
    CONF_RELAY_ACCESS_KEY,
    CONF_RELAY_URL,
)

from openix_harness import DEVICE_ID, MAC, Pki

SECRET_BODY = "TOPSECRETKEYBODYTOPSECRETKEYBODY"


def _key_body(pem: str) -> str:
    return next(line for line in pem.splitlines() if line and not line.startswith("-----"))


@pytest.fixture
def seeded_entry(hass: HomeAssistant, config_entry):
    """Entry holding secrets in every place a user could have put one (before it is set up)."""
    hass.config_entries.async_update_entry(
        config_entry,
        data={
            **config_entry.data,
            CONF_ACME_EAB_KID: "EAB-KID-SECRET",
            CONF_ACME_EAB_HMAC: "EAB-HMAC-SECRET",
            CONF_MANUAL_CERT_PEM: f"-----BEGIN CERTIFICATE-----\n{SECRET_BODY}\n-----END CERTIFICATE-----",
            CONF_MANUAL_KEY_PEM: f"-----BEGIN PRIVATE KEY-----\n{SECRET_BODY}\n-----END PRIVATE KEY-----",
            CONF_RELAY_URL: "https://relay-secret.example.org/issue",
        },
    )
    return config_entry


async def test_config_entry_diagnostics_are_useful_and_contain_no_secrets(
    hass: HomeAssistant, hass_client, seeded_entry, online, hub, pki: Pki
) -> None:
    config_entry = seeded_entry
    await online(A02="1", A03="02", A04="03")
    hub.last_renewal_error = (
        f"cannot reach localhost for {MAC} / aa:bb:cc:11:22:33 / aa-bb-cc-11-22-33 via 127.0.0.1"
        f" -----BEGIN PRIVATE KEY-----\n{SECRET_BODY}\n-----END PRIVATE KEY-----"
    )
    hub.broker_error = f"bind failed for {DEVICE_ID}"
    assert await async_setup_component(hass, "diagnostics", {})

    diag = await get_diagnostics_for_config_entry(hass, hass_client, config_entry)
    text = json.dumps(diag)

    forbidden = [
        "EAB-KID-SECRET",
        "EAB-HMAC-SECRET",
        SECRET_BODY,
        "PRIVATE KEY",
        "relay-secret",
        MAC,
        MAC.lower(),
        "aa:bb:cc:11:22:33",
        "aa-bb-cc-11-22-33",
        DEVICE_ID,
        "127.0.0.1",
        "localhost",
        _key_body(pki.storage_data["server_key_pem"]),
        _key_body(pki.storage_data["device_ca_key_pem"]),
        _key_body(pki.storage_data["identity_key_pem"]),
    ]
    leaked = [secret for secret in forbidden if secret.lower() in text.lower()]
    assert not leaked, leaked

    # ...while still telling support what matters
    assert diag["certificate"]["mode"] == "relay"
    assert diag["certificate"]["valid"] is True
    assert diag["certificate"]["renewal_failures"] == 0
    assert diag["broker"]["running"] is True
    assert diag["pairing"]["active"] is False
    (purifier,) = diag["purifiers"]
    assert purifier["connected"] is True
    assert purifier["model_id"] == "C545"
    assert purifier["state"]["power"] is True
    assert "**REDACTED**" in text


RELAY_KEY = "test-relay-key-0123456789"  # obvious dummy, never a real access key


@pytest.fixture
def keyed_entry(hass: HomeAssistant, config_entry):
    """Entry for a private relay, holding its access key (before it is set up)."""
    hass.config_entries.async_update_entry(
        config_entry, data={**config_entry.data, CONF_RELAY_ACCESS_KEY: RELAY_KEY}
    )
    return config_entry


async def test_config_entry_diagnostics_never_contain_the_relay_access_key(
    hass: HomeAssistant, hass_client, keyed_entry, hub
) -> None:
    config_entry = keyed_entry
    assert await async_setup_component(hass, "diagnostics", {})

    diag = await get_diagnostics_for_config_entry(hass, hass_client, config_entry)

    assert RELAY_KEY not in json.dumps(diag)
    assert diag["entry"]["data"][CONF_RELAY_ACCESS_KEY] == "**REDACTED**"


async def test_device_diagnostics_describe_one_purifier_without_secrets(
    hass: HomeAssistant, hass_client, config_entry, online, hub, pki: Pki
) -> None:
    await online(A02="0", A03="01")
    assert await async_setup_component(hass, "diagnostics", {})
    (device,) = dr.async_entries_for_config_entry(dr.async_get(hass), config_entry.entry_id)

    diag = await get_diagnostics_for_device(hass, hass_client, config_entry, device)
    text = json.dumps(diag)

    assert diag["purifier"]["connected"] is True
    assert diag["purifier"]["state"]["power"] is False
    for secret in (MAC, DEVICE_ID, "127.0.0.1", "localhost", "PRIVATE KEY"):
        assert secret.lower() not in text.lower(), secret
