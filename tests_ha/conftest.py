"""Fixtures that run the Openix integration inside a real Home Assistant test instance.

Everything is local: the broker certificate comes from a generated test CA, the relay and
ACME are never contacted, and the purifier is an in-process TLS client.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
import copy
from pathlib import Path
import socket
import sys
from unittest.mock import patch

import pytest
from pytest_homeassistant.common import MockConfigEntry

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from homeassistant.const import EVENT_STATE_CHANGED  # noqa: E402
from homeassistant.core import Event, HomeAssistant, State  # noqa: E402
from homeassistant.helpers import entity_registry as er  # noqa: E402

from custom_components.openix import mqtt_server  # noqa: E402
from custom_components.openix import certs as certs_module  # noqa: E402
from custom_components.openix import hub as hub_module  # noqa: E402
from custom_components.openix.certs import (  # noqa: E402
    STORAGE_KEY,
    STORAGE_VERSION,
    CertStatus,
    OpenixCertStore,
)
from custom_components.openix.const import (  # noqa: E402
    CERT_MODE_RELAY,
    CONF_ACME_DIRECTORY,
    CONF_AUTH_PORT,
    CONF_BROKER_HOST,
    CONF_CERT_MODE,
    CONF_MQTT_PORT,
    CONF_RELAY_URL,
    DEFAULT_RELAY_URL,
    DOMAIN,
)
from custom_components.openix.hub import OpenixHub  # noqa: E402
from custom_components.openix.runtime import get_loaded_hub  # noqa: E402

from openix_harness import (  # noqa: E402
    DEVICE_ID,
    FakePurifier,
    Pki,
    build_test_pki,
    wait_for,
)


@pytest.fixture(autouse=True)
def _enable_custom_integrations(enable_custom_integrations: None) -> None:
    """Let Home Assistant load `custom_components/openix` from this repository."""


@pytest.fixture(scope="session")
def pki() -> Pki:
    return build_test_pki()


@pytest.fixture(autouse=True)
def _offline_certificates(hass_storage: dict, pki: Pki) -> Iterator[None]:
    """Seed the certificate store and make any certificate-renewal attempt a test failure."""
    hass_storage[STORAGE_KEY] = {
        "version": STORAGE_VERSION,
        "minor_version": 1,
        "key": STORAGE_KEY,
        "data": copy.deepcopy(pki.storage_data),
    }

    def _valid_status(self: OpenixCertStore) -> CertStatus:
        return CertStatus(
            mode=self.mode,
            hostname=self.broker_host,
            valid=True,
            not_after=None,
            days_remaining=30,
            needs_renewal=False,
        )

    async def _no_network(*_args, **_kwargs):
        raise AssertionError("Openix tried to renew its certificate over the network")

    def _read_harness_storage(path: str):
        # The harness keeps every Store in `hass_storage` and writes no files, so the check that
        # a new broker pair reached the disk reads the same envelope from there (keyed by name)
        envelope = copy.deepcopy(hass_storage.get(Path(path).name))
        return envelope.get("data") if isinstance(envelope, dict) else None

    with (
        patch.object(OpenixCertStore, "get_status", _valid_status),
        patch.object(OpenixCertStore, "async_renew_if_needed", _no_network),
        patch.object(certs_module, "_read_saved_data", _read_harness_storage),
    ):
        yield


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


@pytest.fixture
def ports(socket_enabled: None) -> tuple[int, int]:
    """Free TCP ports for (mqtt_port, auth_port)."""
    mqtt, auth = _free_port(), _free_port()
    while auth == mqtt:
        auth = _free_port()
    return mqtt, auth


@pytest.fixture
def config_entry(hass: HomeAssistant, ports: tuple[int, int]) -> MockConfigEntry:
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Openix",
        data={CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: ports[1]},
    )
    entry.add_to_hass(hass)
    return entry


@pytest.fixture
def short_grace(monkeypatch: pytest.MonkeyPatch) -> Callable[[float], None]:
    """Shorten the reconnect grace period (it is read in both mqtt_server and hub)."""

    def _set(seconds: float) -> None:
        monkeypatch.setattr(mqtt_server, "RECONNECT_GRACE_S", seconds)
        monkeypatch.setattr(hub_module, "RECONNECT_GRACE_S", seconds)

    return _set


async def async_setup_openix(hass: HomeAssistant, entry: MockConfigEntry) -> OpenixHub:
    """Set the entry up, fail loudly if it did not load, and return its hub."""
    assert await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()
    hub: OpenixHub = entry.runtime_data
    hub.mqtt_server.command_timeout_s = 0.3
    # Looked up per request: a reload creates another hub
    FakePurifier.window_key = staticmethod(lambda: getattr(get_loaded_hub(hass), "window_key", None))
    return hub


@pytest.fixture
async def hub(hass: HomeAssistant, config_entry: MockConfigEntry) -> OpenixHub:
    return await async_setup_openix(hass, config_entry)


@pytest.fixture
async def purifier(
    hub: OpenixHub, pki: Pki, ports: tuple[int, int]
) -> AsyncIterator[FakePurifier]:
    """A fake purifier, not yet connected."""
    fake = FakePurifier(pki, ports[0])
    yield fake
    await fake.close()


class Entities:
    """Look up the purifier's entity ids through the entity registry."""

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass

    def id(self, domain: str, key: str, device_id: str = DEVICE_ID) -> str:
        entity_id = er.async_get(self._hass).async_get_entity_id(
            domain, DOMAIN, f"{device_id}_{key}"
        )
        assert entity_id is not None, f"no {domain} entity for {key}"
        return entity_id

    def state(self, domain: str, key: str):
        return self._hass.states.get(self.id(domain, key))


@pytest.fixture
def entities(hass: HomeAssistant) -> Entities:
    return Entities(hass)


@pytest.fixture
def online(
    hass: HomeAssistant, hub: OpenixHub, purifier: FakePurifier
) -> Callable[..., Awaitable[FakePurifier]]:
    """Connect the fake purifier and let it report the given attributes (a full A210)."""

    async def _online(**attrs: str) -> FakePurifier:
        # A purifier the hub does not know yet may only join with a certificate issued in the
        # current pairing window, so pair it the real way (/auth) first; close the window after.
        if DEVICE_ID not in hub.devices:
            await hub.async_start_pairing()
            await purifier.provision(hub.auth_port)
        try:
            await purifier.connect()
            await purifier.report(**attrs)
            await wait_for(lambda: hub.devices[DEVICE_ID].has_status, message="first A210")
        finally:
            if hub.pairing_active:
                await hub.async_stop_pairing()
        await hass.async_block_till_done()
        return purifier

    return _online


@pytest.fixture
def record_states(hass: HomeAssistant) -> Iterator[Callable[[str], list[State]]]:
    """Record every new state an entity is given from now on (what a user could ever see)."""
    unsubs: list[Callable[[], None]] = []

    def _record(entity_id: str) -> list[State]:
        seen: list[State] = []

        def _on_change(event: Event) -> None:
            if event.data["entity_id"] == entity_id:
                seen.append(event.data["new_state"])

        unsubs.append(hass.bus.async_listen(EVENT_STATE_CHANGED, _on_change))
        return seen

    yield _record
    for unsub in unsubs:
        unsub()


@pytest.fixture(autouse=True)
def _no_integration_misuse_warnings(caplog: pytest.LogCaptureFixture) -> Iterator[None]:
    """Home Assistant warns when a custom integration uses a deprecated API: treat that as a failure."""
    yield
    misuse = [
        record.getMessage()
        for record in [*caplog.get_records("setup"), *caplog.get_records("call")]
        if record.name == "homeassistant.helpers.frame" and "openix" in record.getMessage()
    ]
    assert not misuse, misuse


@pytest.fixture
def authority(pki: Pki, monkeypatch: pytest.MonkeyPatch):
    """No-network stand-in for the certificate relay, AWS ACME and the manual-cert check."""
    from custom_components.openix import certs
    from openix_harness import FakeCertAuthority

    fake = FakeCertAuthority(pki)
    monkeypatch.setattr(certs, "request_relay_certificate", fake.request_relay_certificate)
    monkeypatch.setattr(certs, "AwsAcmeClient", fake.acme_client_class)
    monkeypatch.setattr(certs, "validate_c545_chain", fake.validate_c545_chain)
    return fake


@pytest.fixture
def dns(monkeypatch: pytest.MonkeyPatch):
    """Scripted DNS-check answers; when HA reports no address the fallback guess is 192.168.1.60."""
    from custom_components.openix import config_flow
    from openix_harness import FakeDns

    fake = FakeDns()
    monkeypatch.setattr(config_flow, "async_check_dns", fake.check)
    monkeypatch.setattr(config_flow, "detect_local_ipv4", lambda: "192.168.1.60")
    return fake


@pytest.fixture
async def installation(hass: HomeAssistant, ports, authority) -> tuple[MockConfigEntry, OpenixHub]:
    """A running installation as this setup wizard creates it (ports in options)."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="Openix (localhost)",
        unique_id=DOMAIN,
        data={
            CONF_CERT_MODE: CERT_MODE_RELAY,
            CONF_BROKER_HOST: "localhost",
            CONF_RELAY_URL: DEFAULT_RELAY_URL,
            CONF_ACME_DIRECTORY: "",
        },
        options={CONF_MQTT_PORT: ports[0], CONF_AUTH_PORT: ports[1]},
    )
    entry.add_to_hass(hass)
    return entry, await async_setup_openix(hass, entry)
