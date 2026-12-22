"""The setup wizard and the reconfigure flow, driven through a real Home Assistant.

All network is replaced (`authority`: relay / AWS ACME / manual-certificate check, `dns`: the
router DNS lookup). Every error is shown and then recovered from inside the same flow.
"""

from __future__ import annotations

from collections.abc import Iterator
import contextlib
import socket
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from homeassistant.config_entries import SOURCE_USER, ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers.network import NoURLAvailableError
from pytest_homeassistant.common import MockConfigEntry

from custom_components.openix import config_flow
from custom_components.openix.acme import CertProvisionError
from custom_components.openix.const import (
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
    DEFAULT_RELAY_URL,
    DOMAIN,
)
from custom_components.openix.hub import OpenixHub

from conftest import async_setup_openix

ACME_DIRECTORY = "https://acme.example.test/directory"
OWN_HOST = "openix.example.com"
HA_IP = "10.10.10.10"  # what the test instance reports as its own LAN address
RELAY_KEY = "test-relay-key"  # obvious dummy, never a real access key


@contextlib.contextmanager
def _listening_on(port: int) -> Iterator[None]:
    """Hold a TCP port open, like another app that already uses it."""
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", port))
    blocker.listen(1)
    try:
        yield
    finally:
        blocker.close()


async def _configure(hass: HomeAssistant, result: dict, user_input: dict | None) -> dict:
    return await hass.config_entries.flow.async_configure(result["flow_id"], user_input)


async def _start(hass: HomeAssistant) -> dict:
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "user"
    return result


async def _finish_dns(hass: HomeAssistant, result: dict, dns, *, host: str) -> dict:
    """The DNS screen: not queried when it first appears, then verified on Submit."""
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "dns_check"
    assert dns.calls == []
    assert result["description_placeholders"]["broker_host"] == host
    assert result["description_placeholders"]["ha_ip"] == HA_IP
    dns.answer([HA_IP])
    return await _configure(hass, result, {})


async def _unload(hass: HomeAssistant, entry: MockConfigEntry) -> None:
    await hass.config_entries.async_unload(entry.entry_id)
    await hass.async_block_till_done()


# --- setup wizard: the three certificate modes ----------------------------------------------


async def test_quick_setup_creates_the_entry_after_a_matching_dns_check(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    mqtt, auth = ports
    result = await _start(hass)
    result = await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_RELAY})
    assert result["step_id"] == "relay"
    result = await _configure(
        hass,
        result,
        {CONF_RELAY_URL: "https://relay.example.test/", CONF_MQTT_PORT: mqtt, CONF_AUTH_PORT: auth},
    )
    result = await _finish_dns(hass, result, dns, host=authority.relay_host)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"Openix ({authority.relay_host})"
    assert result["data"] == {
        CONF_CERT_MODE: CERT_MODE_RELAY,
        CONF_BROKER_HOST: authority.relay_host,
        CONF_RELAY_URL: "https://relay.example.test",
        CONF_ACME_DIRECTORY: "",
    }
    assert result["options"] == {CONF_MQTT_PORT: mqtt, CONF_AUTH_PORT: auth}
    assert authority.relay_calls == ["https://relay.example.test"]
    assert dns.calls == [(authority.relay_host, HA_IP)]

    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    assert entry.unique_id == DOMAIN and entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.mqtt_port == mqtt
    await _unload(hass, entry)


async def test_quick_setup_with_a_relay_access_key_provisions_with_it_and_stores_it(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    mqtt, auth = ports
    result = await _start(hass)
    result = await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_RELAY})
    assert result["step_id"] == "relay"
    result = await _configure(
        hass,
        result,
        {
            CONF_RELAY_URL: "https://relay.example.test",
            CONF_RELAY_ACCESS_KEY: f" {RELAY_KEY} ",
            CONF_MQTT_PORT: mqtt,
            CONF_AUTH_PORT: auth,
        },
    )
    result = await _finish_dns(hass, result, dns, host=authority.relay_host)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"] == {
        CONF_CERT_MODE: CERT_MODE_RELAY,
        CONF_BROKER_HOST: authority.relay_host,
        CONF_RELAY_URL: "https://relay.example.test",
        CONF_RELAY_ACCESS_KEY: RELAY_KEY,
        CONF_ACME_DIRECTORY: "",
    }
    assert authority.relay_access_keys == [RELAY_KEY]
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.cert_store.relay_access_key == RELAY_KEY  # what renewal will send
    await _unload(hass, entry)


async def test_own_domain_with_aws_acme_cleans_the_hostname_and_creates_the_entry(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    mqtt, auth = ports
    result = await _start(hass)
    result = await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_AWS_ACME})
    assert result["step_id"] == "aws_acme"
    result = await _configure(
        hass,
        result,
        {
            CONF_BROKER_HOST: "https://OpenIx.Example.com:8443/some/path",
            CONF_ACME_DIRECTORY: f" {ACME_DIRECTORY} ",
            CONF_ACME_EAB_KID: "kid-1",
            CONF_ACME_EAB_HMAC: "hmac-1",
            CONF_MQTT_PORT: mqtt,
            CONF_AUTH_PORT: auth,
        },
    )
    result = await _finish_dns(hass, result, dns, host=OWN_HOST)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["title"] == f"Openix ({OWN_HOST})"
    assert result["data"] == {
        CONF_CERT_MODE: CERT_MODE_AWS_ACME,
        CONF_BROKER_HOST: OWN_HOST,
        CONF_RELAY_URL: DEFAULT_RELAY_URL,
        CONF_ACME_DIRECTORY: ACME_DIRECTORY,
    }
    assert result["options"] == {CONF_MQTT_PORT: mqtt, CONF_AUTH_PORT: auth}
    assert authority.acme_calls == [(OWN_HOST, ACME_DIRECTORY, "kid-1", "hmac-1")]
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_own_domain_with_a_manual_certificate_creates_the_entry(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    mqtt, auth = ports
    authority.accept_manual = True
    result = await _start(hass)
    result = await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_MANUAL})
    assert result["step_id"] == "manual"
    result = await _configure(
        hass,
        result,
        {
            CONF_BROKER_HOST: OWN_HOST,
            CONF_MANUAL_CERT_PEM: f"\n{authority.manual_cert_pem}\n",
            CONF_MANUAL_KEY_PEM: authority.manual_key_pem,
            CONF_MQTT_PORT: mqtt,
            CONF_AUTH_PORT: auth,
        },
    )
    result = await _finish_dns(hass, result, dns, host=OWN_HOST)

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["data"][CONF_CERT_MODE] == CERT_MODE_MANUAL
    assert result["data"][CONF_BROKER_HOST] == OWN_HOST
    assert result["options"] == {CONF_MQTT_PORT: mqtt, CONF_AUTH_PORT: auth}
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    assert entry.runtime_data.cert_store.mode == CERT_MODE_MANUAL
    await _unload(hass, entry)


# --- one Openix per Home Assistant -----------------------------------------------------------


async def test_a_second_setup_is_refused_while_one_exists(hass: HomeAssistant) -> None:
    MockConfigEntry(domain=DOMAIN, unique_id=DOMAIN).add_to_hass(hass)
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "single_instance_allowed"


async def test_a_setup_window_that_is_already_open_is_not_started_twice(
    hass: HomeAssistant, ports
) -> None:
    first = await _start(hass)
    second = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert second["type"] is FlowResultType.ABORT
    assert second["reason"] == "already_in_progress"
    hass.config_entries.flow.async_abort(first["flow_id"])


# --- errors: each one is shown, then the same flow recovers -----------------------------------


async def _relay_form(hass: HomeAssistant) -> dict:
    result = await _start(hass)
    return await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_RELAY})


async def _acme_form(hass: HomeAssistant) -> dict:
    result = await _start(hass)
    return await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_AWS_ACME})


async def _manual_form(hass: HomeAssistant) -> dict:
    result = await _start(hass)
    return await _configure(hass, result, {CONF_CERT_MODE: CERT_MODE_MANUAL})


def _relay_input(ports, **over) -> dict:
    return {
        CONF_RELAY_URL: DEFAULT_RELAY_URL,
        CONF_MQTT_PORT: ports[0],
        CONF_AUTH_PORT: ports[1],
        **over,
    }


def _acme_input(ports, **over) -> dict:
    return {
        CONF_BROKER_HOST: OWN_HOST,
        CONF_ACME_DIRECTORY: ACME_DIRECTORY,
        CONF_MQTT_PORT: ports[0],
        CONF_AUTH_PORT: ports[1],
        **over,
    }


def _manual_input(authority, ports, **over) -> dict:
    return {
        CONF_BROKER_HOST: OWN_HOST,
        CONF_MANUAL_CERT_PEM: authority.manual_cert_pem,
        CONF_MANUAL_KEY_PEM: authority.manual_key_pem,
        CONF_MQTT_PORT: ports[0],
        CONF_AUTH_PORT: ports[1],
        **over,
    }


async def _created(hass: HomeAssistant, result: dict, dns, host: str) -> None:
    result = await _finish_dns(hass, result, dns, host=host)
    assert result["type"] is FlowResultType.CREATE_ENTRY
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


@pytest.mark.parametrize(
    "code",
    ["relay_unreachable", "relay_error", "relay_rate_limited"],
)
async def test_relay_failure_is_shown_and_a_retry_succeeds(
    hass: HomeAssistant, ports, authority, dns, code: str
) -> None:
    authority.relay_error = CertProvisionError("relay said no", error_code=code)
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "relay"
    assert result["errors"] == {"base": code}
    assert result["description_placeholders"]["error_detail"] == "relay said no"

    authority.relay_error = None
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


async def test_relay_refusing_the_access_key_is_shown_as_its_own_error_and_a_retry_succeeds(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.relay_error = CertProvisionError("needs a key", error_code="relay_unauthorized")
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "relay"
    assert result["errors"] == {"base": "relay_unauthorized"}

    authority.relay_error = None
    result = await _configure(hass, result, _relay_input(ports, **{CONF_RELAY_ACCESS_KEY: RELAY_KEY}))
    assert authority.relay_access_keys == ["", RELAY_KEY]
    await _created(hass, result, dns, authority.relay_host)


async def test_an_unknown_certificate_error_code_is_shown_as_a_general_failure(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.relay_error = CertProvisionError("odd", error_code="something_new")
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    assert result["errors"] == {"base": "cert_error"}
    authority.relay_error = None
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


async def test_an_unexpected_relay_crash_is_shown_and_a_retry_succeeds(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.relay_error = RuntimeError("boom")
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    assert result["errors"] == {"base": "cert_error"}
    assert result["description_placeholders"]["error_detail"] == "boom"
    authority.relay_error = None
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


async def test_identical_ports_are_refused_until_they_differ(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    mqtt, _auth = ports
    result = await _configure(
        hass, await _relay_form(hass), _relay_input(ports, **{CONF_AUTH_PORT: mqtt})
    )
    assert result["errors"] == {"base": "ports_identical"}
    assert authority.relay_calls == []  # nothing was ordered with bad ports
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


async def test_a_busy_mqtt_port_is_refused_with_a_suggestion_until_it_is_free(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    with _listening_on(ports[0]):
        result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
        assert result["errors"] == {"base": "mqtt_port_busy"}
        assert "Try free port" in result["description_placeholders"]["error_detail"]
        assert authority.relay_calls == []
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


async def test_a_busy_pairing_port_is_refused_until_it_is_free(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    with _listening_on(ports[1]):
        result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
        assert result["errors"] == {"base": "auth_port_busy"}
    result = await _configure(hass, result, _relay_input(ports))
    await _created(hass, result, dns, authority.relay_host)


@pytest.mark.parametrize(
    "bad_host",
    ["localhost", "-bad-.example.com", "not a host.example.com", ""],
)
async def test_an_invalid_hostname_is_refused_in_both_own_domain_modes(
    hass: HomeAssistant, ports, authority, dns, bad_host: str
) -> None:
    authority.accept_manual = True
    result = await _configure(
        hass, await _acme_form(hass), _acme_input(ports, **{CONF_BROKER_HOST: bad_host})
    )
    assert result["step_id"] == "aws_acme" and result["errors"] == {"base": "invalid_hostname"}
    assert authority.acme_calls == []
    result = await _configure(hass, result, _acme_input(ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_an_invalid_hostname_is_refused_for_a_manual_certificate_too(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.accept_manual = True
    result = await _configure(
        hass,
        await _manual_form(hass),
        _manual_input(authority, ports, **{CONF_BROKER_HOST: "https://nodots"}),
    )
    assert result["step_id"] == "manual" and result["errors"] == {"base": "invalid_hostname"}
    result = await _configure(hass, result, _manual_input(authority, ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_acme_failure_is_shown_and_a_retry_with_new_credentials_succeeds(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.acme_error = CertProvisionError("EAB rejected", error_code="acme_auth_failed")
    result = await _configure(
        hass, await _acme_form(hass), _acme_input(ports, **{CONF_ACME_EAB_KID: "bad"})
    )
    assert result["errors"] == {"base": "acme_auth_failed"}
    assert result["description_placeholders"]["error_detail"] == "EAB rejected"
    authority.acme_error = None
    result = await _configure(
        hass, result, _acme_input(ports, **{CONF_ACME_EAB_KID: "good", CONF_ACME_EAB_HMAC: "h"})
    )
    await _created(hass, result, dns, OWN_HOST)
    assert authority.acme_calls == [(OWN_HOST, ACME_DIRECTORY, "good", "h")]


async def test_an_unexpected_acme_crash_is_shown_and_a_retry_succeeds(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.acme_error = RuntimeError("acme boom")
    result = await _configure(hass, await _acme_form(hass), _acme_input(ports))
    assert result["errors"] == {"base": "cert_error"}
    authority.acme_error = None
    result = await _configure(hass, result, _acme_input(ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_acme_with_identical_ports_is_refused_until_they_differ(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    result = await _configure(
        hass, await _acme_form(hass), _acme_input(ports, **{CONF_AUTH_PORT: ports[0]})
    )
    assert result["errors"] == {"base": "ports_identical"}
    result = await _configure(hass, result, _acme_input(ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_a_bad_manual_certificate_is_shown_then_a_good_one_is_accepted(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    result = await _configure(
        hass,
        await _manual_form(hass),
        _manual_input(authority, ports, **{CONF_MANUAL_CERT_PEM: "not a certificate"}),
    )
    assert result["step_id"] == "manual" and result["errors"] == {"base": "invalid_cert_pem"}

    # A well-formed certificate issued for another hostname is refused as well
    result = await _configure(hass, result, _manual_input(authority, ports))
    assert result["errors"] == {"base": "cert_hostname_mismatch"}

    authority.accept_manual = True
    result = await _configure(hass, result, _manual_input(authority, ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_an_unexpected_manual_certificate_crash_is_shown_and_a_retry_succeeds(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    authority.accept_manual = True
    form = await _manual_form(hass)
    with patch(
        "custom_components.openix.certs.OpenixCertStore.async_install_manual_cert",
        side_effect=RuntimeError("disk full"),
    ):
        result = await _configure(hass, form, _manual_input(authority, ports))
    assert result["errors"] == {"base": "cert_error"}
    assert result["description_placeholders"]["error_detail"] == "disk full"

    result = await _configure(hass, result, _manual_input(authority, ports))
    await _created(hass, result, dns, OWN_HOST)


async def test_dns_mismatch_is_explained_each_time_until_the_record_resolves(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    assert result["step_id"] == "dns_check" and dns.calls == []

    dns.answer(["10.0.0.9"])  # the record points somewhere else
    result = await _configure(hass, result, {})
    assert result["errors"] == {"base": "dns_mismatch"}
    status = result["description_placeholders"]["dns_status"]
    assert "10.0.0.9" in status and HA_IP in status and "test resolver" in status

    dns.answer([], error="NXDOMAIN")  # no record
    result = await _configure(hass, result, {})
    assert result["errors"] == {"base": "dns_mismatch"}
    assert "NXDOMAIN" in result["description_placeholders"]["dns_status"]

    dns.answer([])  # no record and no explanation
    result = await _configure(hass, result, {})
    assert "no record yet" in result["description_placeholders"]["dns_status"]

    dns.fail(ValueError("malformed reply"))  # a broken DNS answer must not crash the wizard
    result = await _configure(hass, result, {})
    assert result["errors"] == {"base": "dns_mismatch"}
    assert "malformed reply" in result["description_placeholders"]["dns_status"]

    dns.answer([HA_IP])
    result = await _configure(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert len(dns.calls) == 5
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_the_dns_check_can_be_skipped_for_split_dns(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    result = await _configure(hass, await _relay_form(hass), _relay_input(ports))
    dns.answer([])
    result = await _configure(hass, result, {"skip_dns_check": True})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_the_dns_check_guesses_the_address_when_home_assistant_does_not_report_one(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    form = await _relay_form(hass)  # (starting the flow sets Home Assistant's own address up)
    hass.config.api = SimpleNamespace(local_ip="127.0.0.1")  # loopback is never a LAN address
    result = await _configure(hass, form, _relay_input(ports))
    assert result["description_placeholders"]["ha_ip"] == "192.168.1.60"
    dns.answer(["192.168.1.60"])
    result = await _configure(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_the_dns_check_uses_the_address_home_assistant_reports_for_itself(
    hass: HomeAssistant, ports, authority, dns
) -> None:
    form = await _relay_form(hass)
    hass.config.api = SimpleNamespace(local_ip="192.168.1.77")
    result = await _configure(hass, form, _relay_input(ports))
    assert result["description_placeholders"]["ha_ip"] == "192.168.1.77"
    dns.answer(["192.168.1.77"])
    result = await _configure(hass, result, {})
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert dns.calls[0][1] == "192.168.1.77"
    (entry,) = hass.config_entries.async_entries(DOMAIN)
    await hass.async_block_till_done()
    await _unload(hass, entry)


# --- helpers ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("  HTTPS://user:pw@Openix.Example.com:8443/a/b?c#d ", "openix.example.com"),
        ("openix.example.com.", "openix.example.com"),
        ("openix.example.com:8883", "openix.example.com"),
    ],
)
def test_pasted_hostnames_are_cleaned(raw: str, clean: str) -> None:
    assert config_flow._clean_host(raw) == clean


@pytest.mark.parametrize(
    ("ssl_certificate", "port", "expected"),
    [
        (None, 8123, f"http://{HA_IP}:8123"),
        (None, 80, f"http://{HA_IP}"),
        ("/ssl/cert.pem", 443, f"https://{HA_IP}"),
    ],
)
def test_pairing_page_address_falls_back_to_the_lan_address(
    monkeypatch: pytest.MonkeyPatch, ssl_certificate, port: int, expected: str
) -> None:
    def _no_url(*_a, **_k):
        raise NoURLAvailableError

    monkeypatch.setattr(config_flow, "get_url", _no_url)
    monkeypatch.setattr(config_flow, "detect_local_ipv4", lambda: HA_IP)
    fake_hass = SimpleNamespace(
        config=SimpleNamespace(api=None),
        http=SimpleNamespace(server_port=port, ssl_certificate=ssl_certificate),
    )
    assert config_flow._ha_base_url(fake_hass) == expected


def test_pairing_page_address_prefers_home_assistants_own_url(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_flow, "get_url", lambda *_a, **_k: "http://ha.local:8123/")
    assert config_flow._ha_base_url(SimpleNamespace()) == "http://ha.local:8123"


# --- reconfigure -----------------------------------------------------------------------------


async def _reconfigure(hass: HomeAssistant, entry: MockConfigEntry, mode: str, port: int) -> dict:
    result = await entry.start_reconfigure_flow(hass)
    assert result["type"] is FlowResultType.FORM and result["step_id"] == "reconfigure"
    return await _configure(hass, result, {CONF_CERT_MODE: mode, CONF_MQTT_PORT: port})


async def test_reconfigure_offers_the_current_mode_and_port(
    hass: HomeAssistant, installation
) -> None:
    entry, hub = installation
    result = await entry.start_reconfigure_flow(hass)
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults == {CONF_CERT_MODE: CERT_MODE_RELAY, CONF_MQTT_PORT: hub.mqtt_port}
    hass.config_entries.flow.async_abort(result["flow_id"])


async def test_reconfigure_to_a_new_relay_url_restarts_with_the_new_hostname(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, old_hub = installation
    port = old_hub.mqtt_port
    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, port)
    assert result["step_id"] == "reconfigure_relay"
    assert result["data_schema"].schema[CONF_RELAY_URL] is str
    result = await _configure(hass, result, {CONF_RELAY_URL: "https://relay.example.test/"})

    assert result["type"] is FlowResultType.ABORT and result["reason"] == "reconfigure_successful"
    assert entry.title == f"Openix ({authority.relay_host})"
    assert entry.data == {
        CONF_CERT_MODE: CERT_MODE_RELAY,
        CONF_BROKER_HOST: authority.relay_host,
        CONF_RELAY_URL: "https://relay.example.test",
        CONF_ACME_DIRECTORY: "",
    }
    assert entry.options == {CONF_MQTT_PORT: port, CONF_AUTH_PORT: old_hub.auth_port}
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data is not old_hub  # the integration restarted
    assert entry.runtime_data.cert_store.broker_host == authority.relay_host
    assert entry.runtime_data.mqtt_server.is_running
    await _unload(hass, entry)


async def test_reconfigure_relay_stores_an_access_key_and_an_empty_field_clears_it(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, hub.mqtt_port)
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL, CONF_RELAY_ACCESS_KEY: RELAY_KEY})
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.data[CONF_RELAY_ACCESS_KEY] == RELAY_KEY
    assert entry.runtime_data.cert_store.relay_access_key == RELAY_KEY

    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, entry.runtime_data.mqtt_port)
    defaults = {str(k): k.default() for k in result["data_schema"].schema}
    assert defaults[CONF_RELAY_ACCESS_KEY] == ""  # the saved secret is never put back into the form
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL, CONF_RELAY_ACCESS_KEY: ""})
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()

    assert authority.relay_access_keys == [RELAY_KEY, ""]
    assert CONF_RELAY_ACCESS_KEY not in entry.data
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.cert_store.relay_access_key == ""
    await _unload(hass, entry)


async def test_reconfigure_with_nothing_changed_renews_the_certificate_in_place(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    authority.relay_host = "localhost"  # the relay hands back the hostname we already have
    reloads: list[int] = []
    original = hub.mqtt_server.async_reload_tls

    async def _spy() -> None:
        reloads.append(1)
        await original()

    with patch.object(hub.mqtt_server, "async_reload_tls", _spy):
        result = await _reconfigure(hass, entry, CERT_MODE_RELAY, hub.mqtt_port)
        result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
        await hass.async_block_till_done()

    assert result["reason"] == "reconfigure_successful"
    assert authority.relay_calls == [DEFAULT_RELAY_URL]
    assert reloads == [1]  # the new certificate went into the running broker
    assert entry.runtime_data is hub  # and the integration was not restarted
    assert entry.title == "Openix (localhost)" and entry.state is ConfigEntryState.LOADED
    await _unload(hass, entry)


async def test_reconfigure_in_place_also_gives_an_open_pairing_window_the_new_certificate(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    authority.relay_host = "localhost"
    await hub.async_start_pairing()
    reloads: list[int] = []
    original = hub.auth_server.async_reload_tls

    async def _spy() -> None:
        reloads.append(1)
        await original()

    with patch.object(hub.auth_server, "async_reload_tls", _spy):
        result = await _reconfigure(hass, entry, CERT_MODE_RELAY, hub.mqtt_port)
        result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
        await hass.async_block_till_done()

    assert result["reason"] == "reconfigure_successful"
    assert reloads == [1]  # or the window would keep serving the replaced key and certificate
    assert hub.pairing_active  # and it stays open
    await _unload(hass, entry)


async def test_reconfigure_to_aws_acme_cleans_the_hostname_and_restarts(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, old_hub = installation
    result = await _reconfigure(hass, entry, CERT_MODE_AWS_ACME, old_hub.mqtt_port)
    assert result["step_id"] == "reconfigure_aws_acme"
    result = await _configure(
        hass,
        result,
        {
            CONF_BROKER_HOST: "https://OPENIX.example.com:8443/x",
            CONF_ACME_DIRECTORY: f" {ACME_DIRECTORY} ",
            CONF_ACME_EAB_KID: "kid",
            CONF_ACME_EAB_HMAC: "hmac",
        },
    )
    assert result["reason"] == "reconfigure_successful"
    assert authority.acme_calls == [(OWN_HOST, ACME_DIRECTORY, "kid", "hmac")]
    assert entry.title == f"Openix ({OWN_HOST})"
    assert entry.data == {
        CONF_CERT_MODE: CERT_MODE_AWS_ACME,
        CONF_BROKER_HOST: OWN_HOST,
        CONF_RELAY_URL: DEFAULT_RELAY_URL,
        CONF_ACME_DIRECTORY: ACME_DIRECTORY,
    }
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED and entry.runtime_data is not old_hub
    await _unload(hass, entry)


async def test_reconfigure_to_a_manual_certificate_restarts_with_it(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, old_hub = installation
    authority.accept_manual = True
    result = await _reconfigure(hass, entry, CERT_MODE_MANUAL, old_hub.mqtt_port)
    assert result["step_id"] == "reconfigure_manual"
    result = await _configure(
        hass,
        result,
        {
            CONF_BROKER_HOST: f"https://{OWN_HOST}",
            CONF_MANUAL_CERT_PEM: f" {authority.manual_cert_pem} ",
            CONF_MANUAL_KEY_PEM: authority.manual_key_pem,
        },
    )
    assert result["reason"] == "reconfigure_successful"
    assert entry.title == f"Openix ({OWN_HOST})"
    assert entry.data == {
        CONF_CERT_MODE: CERT_MODE_MANUAL,
        CONF_BROKER_HOST: OWN_HOST,
        CONF_RELAY_URL: DEFAULT_RELAY_URL,
        CONF_ACME_DIRECTORY: "",
    }
    await hass.async_block_till_done()
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data.cert_store.mode == CERT_MODE_MANUAL
    assert entry.runtime_data.cert_store.broker_host == OWN_HOST
    await _unload(hass, entry)


async def test_reconfigure_changes_the_mqtt_port_where_the_installation_keeps_it(
    hass: HomeAssistant, installation, authority, ports
) -> None:
    entry, old_hub = installation
    authority.relay_host = "localhost"
    new_port = socket.socket()
    new_port.bind(("0.0.0.0", 0))
    free = new_port.getsockname()[1]
    new_port.close()

    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, free)
    await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    await hass.async_block_till_done()

    assert entry.options == {CONF_MQTT_PORT: free, CONF_AUTH_PORT: ports[1]}
    assert CONF_MQTT_PORT not in entry.data  # nothing moved into data
    assert entry.state is ConfigEntryState.LOADED
    assert entry.runtime_data is not old_hub and entry.runtime_data.mqtt_port == free
    assert entry.runtime_data.mqtt_server.is_running
    await _unload(hass, entry)


async def test_reconfigure_keeps_a_port_that_is_stored_in_data_untouched_when_unchanged(
    hass: HomeAssistant, ports, authority
) -> None:
    """Older entries (and the test fixture) keep both ports in data: leave them there."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Openix",
        unique_id=DOMAIN,
        data={CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: ports[1], CONF_BROKER_HOST: "localhost"},
    )
    entry.add_to_hass(hass)
    hub = await async_setup_openix(hass, entry)
    authority.relay_host = "localhost"
    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, ports[0])
    await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    await hass.async_block_till_done()
    assert entry.options == {}
    assert entry.data[CONF_MQTT_PORT] == ports[0] and entry.data[CONF_AUTH_PORT] == ports[1]
    assert entry.runtime_data.mqtt_port == ports[0]
    assert entry.runtime_data is not hub and entry.runtime_data.mqtt_server.is_running
    await _unload(hass, entry)


async def test_reconfigure_refuses_a_busy_or_clashing_mqtt_port_until_it_is_fixed(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    free = socket.socket()
    free.bind(("0.0.0.0", 0))
    busy_port = free.getsockname()[1]
    free.listen(1)
    try:
        result = await entry.start_reconfigure_flow(hass)
        result = await _configure(
            hass, result, {CONF_CERT_MODE: CERT_MODE_RELAY, CONF_MQTT_PORT: busy_port}
        )
        assert result["step_id"] == "reconfigure" and result["errors"] == {"base": "mqtt_port_busy"}
        assert busy_port == int(result["description_placeholders"]["error_detail"].split()[1])
    finally:
        free.close()

    result = await _configure(
        hass,
        result,
        {CONF_CERT_MODE: CERT_MODE_RELAY, CONF_MQTT_PORT: hub.auth_port},
    )
    assert result["errors"] == {"base": "ports_identical"}

    result = await _configure(
        hass, result, {CONF_CERT_MODE: CERT_MODE_RELAY, CONF_MQTT_PORT: hub.mqtt_port}
    )
    assert result["step_id"] == "reconfigure_relay"  # the port it already runs on is fine
    hass.config_entries.flow.async_abort(result["flow_id"])


async def test_reconfigure_relay_failure_is_shown_and_a_retry_succeeds(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    authority.relay_error = CertProvisionError("down", error_code="relay_unreachable")
    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, hub.mqtt_port)
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    assert result["step_id"] == "reconfigure_relay"
    assert result["errors"] == {"base": "relay_unreachable"}
    assert entry.data[CONF_BROKER_HOST] == "localhost"  # nothing changed

    authority.relay_error = RuntimeError("relay boom")
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    assert result["errors"] == {"base": "cert_error"}
    assert result["description_placeholders"]["error_detail"] == "relay boom"

    authority.relay_error = None
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_BROKER_HOST] == authority.relay_host
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_reconfigure_acme_errors_are_shown_and_a_retry_succeeds(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    form = await _reconfigure(hass, entry, CERT_MODE_AWS_ACME, hub.mqtt_port)
    values = {CONF_BROKER_HOST: OWN_HOST, CONF_ACME_DIRECTORY: ACME_DIRECTORY}

    result = await _configure(hass, form, {**values, CONF_BROKER_HOST: "nodots"})
    assert result["errors"] == {"base": "invalid_hostname"}
    assert authority.acme_calls == []

    authority.acme_error = CertProvisionError("pending", error_code="acme_domain_pending")
    result = await _configure(hass, result, values)
    assert result["errors"] == {"base": "acme_domain_pending"}

    authority.acme_error = RuntimeError("acme boom")
    result = await _configure(hass, result, values)
    assert result["errors"] == {"base": "cert_error"}

    authority.acme_error = None
    result = await _configure(hass, result, values)
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_BROKER_HOST] == OWN_HOST
    await hass.async_block_till_done()
    await _unload(hass, entry)


async def test_reconfigure_manual_errors_are_shown_and_a_retry_succeeds(
    hass: HomeAssistant, installation, authority
) -> None:
    entry, hub = installation
    form = await _reconfigure(hass, entry, CERT_MODE_MANUAL, hub.mqtt_port)
    values = {
        CONF_BROKER_HOST: OWN_HOST,
        CONF_MANUAL_CERT_PEM: authority.manual_cert_pem,
        CONF_MANUAL_KEY_PEM: authority.manual_key_pem,
    }

    result = await _configure(hass, form, {**values, CONF_BROKER_HOST: "nodots"})
    assert result["errors"] == {"base": "invalid_hostname"}

    result = await _configure(hass, result, {**values, CONF_MANUAL_CERT_PEM: "garbage"})
    assert result["errors"] == {"base": "invalid_cert_pem"}

    result = await _configure(hass, result, values)
    assert result["errors"] == {"base": "cert_hostname_mismatch"}
    assert entry.data[CONF_BROKER_HOST] == "localhost"  # nothing changed

    authority.accept_manual = True
    with patch(
        "custom_components.openix.certs.OpenixCertStore.async_install_manual_cert",
        side_effect=RuntimeError("manual boom"),
    ):
        result = await _configure(hass, result, values)
    assert result["errors"] == {"base": "cert_error"}

    result = await _configure(hass, result, values)
    assert result["reason"] == "reconfigure_successful"
    await hass.async_block_till_done()
    assert entry.data[CONF_CERT_MODE] == CERT_MODE_MANUAL
    await _unload(hass, entry)


async def test_reconfigure_works_while_the_integration_is_not_running(
    hass: HomeAssistant, ports, authority
) -> None:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Openix (old)",
        unique_id=DOMAIN,
        data={CONF_CERT_MODE: CERT_MODE_RELAY, CONF_BROKER_HOST: "old.example.com"},
        options={CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: ports[1]},
    )
    entry.add_to_hass(hass)
    assert entry.state is ConfigEntryState.NOT_LOADED

    result = await _reconfigure(hass, entry, CERT_MODE_RELAY, ports[0])
    result = await _configure(hass, result, {CONF_RELAY_URL: DEFAULT_RELAY_URL})
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_BROKER_HOST] == authority.relay_host
    assert entry.state is ConfigEntryState.NOT_LOADED
