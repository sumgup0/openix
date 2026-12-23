"""A renewal inside a real Home Assistant: what reaches storage and what both listeners serve."""

from __future__ import annotations

import asyncio
import contextlib
import copy
import logging
import ssl
from unittest.mock import patch

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from homeassistant.core import HomeAssistant
from homeassistant.helpers import storage
from homeassistant.util.file import WriteError

from custom_components.openix.acme import CertProvisionError
from custom_components.openix.certs import STORAGE_KEY, OpenixCertStore
from custom_components.openix.const import C545_TLS_CIPHERS

# Taken at import, before the autouse fixture in conftest.py replaces it with a test failure
_REAL_RENEW = OpenixCertStore.async_renew_if_needed


async def _served_certificate(port: int) -> bytes:
    """DER of the certificate a new TLS connection to the port is given.

    No verification: the test only reads which certificate is served and compares it itself.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers(C545_TLS_CIPHERS)
    _reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=ctx)
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        der = ssl_object.getpeercert(binary_form=True)
        assert der is not None
        return bytes(der)
    finally:
        writer.close()
        with contextlib.suppress(ssl.SSLError, OSError):
            await writer.wait_closed()


def _der(pem: str) -> bytes:
    return x509.load_pem_x509_certificates(pem.encode())[0].public_bytes(serialization.Encoding.DER)


async def test_renewal_while_a_pairing_window_is_open_serves_the_new_certificate_there_too(
    hass: HomeAssistant, hub, authority
) -> None:
    await hub.async_start_pairing()
    old = await _served_certificate(hub.auth_port)
    assert old == _der(hub.cert_store.server_cert_pem)

    with patch.object(OpenixCertStore, "async_renew_if_needed", _REAL_RENEW):
        assert await hub.async_renew_certificate(force=True) is True

    new = await _served_certificate(hub.auth_port)
    assert new != old and new == _der(hub.cert_store.server_cert_pem)
    assert hub.pairing_active  # the window was not closed or restarted by the renewal


async def test_renewal_whose_write_home_assistant_only_logs_keeps_the_old_pair_and_counts_as_failed(
    hass: HomeAssistant, hub, authority, hass_storage: dict, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.ERROR, logger="homeassistant.helpers.storage")
    in_memory = dict(hub.cert_store._data)
    on_disk = copy.deepcopy(hass_storage[STORAGE_KEY])

    async def _disk_full(*_args: object) -> None:
        raise WriteError("[Errno 28] No space left on device")

    # `storage._FileStoreIO` is the harness's in-memory IO here; Store catches WriteError from it
    # exactly as from the real file write
    with (
        patch.object(storage._FileStoreIO, "async_write", _disk_full),
        patch.object(OpenixCertStore, "async_renew_if_needed", _REAL_RENEW),
        pytest.raises(CertProvisionError),
    ):
        await hub.async_renew_certificate(force=True)

    assert any("Error writing config" in r.getMessage() for r in caplog.records)  # swallowed by HA
    assert hub.cert_store._data == in_memory
    assert hass_storage[STORAGE_KEY] == on_disk
    assert hub.renewal_failures == 1 and hub.last_renewal_error


async def test_certificate_store_is_written_with_fsync_from_the_hub_and_from_the_setup_flow(
    hass: HomeAssistant, hub
) -> None:
    """`atomic_writes` makes Store fsync the file and its directory before and after the rename
    (homeassistant/util/file.py and atomicwrites, 2026.12.3): a power cut must not leave a
    certificate on disk whose key was lost. `_io._atomic_writes` is Home Assistant's own flag."""
    from custom_components.openix import config_flow

    flow_store = await config_flow._get_cert_store(hass)
    for store in (hub.cert_store, flow_store):
        assert store._store._io._atomic_writes is True
