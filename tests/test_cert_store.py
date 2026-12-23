"""OpenixCertStore, Local Device CA, chain validation and the TLS context, against a throwaway CA."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import ssl
import stat
import tempfile
import threading
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from openix import acme as acme_mod
from openix import certs as certs_mod
from openix.acme import (
    CertProvisionError,
    b64u,
    derive_relay_hostname,
    dump_private_key_pem,
    validate_c545_chain,
)
from openix.certs import OpenixCertStore, _generate_local_device_ca, mint_purifier_credentials
from openix.const import (
    C545_TLS_CIPHERS,
    CERT_MODE_AWS_ACME,
    CERT_MODE_MANUAL,
    CERT_MODE_RELAY,
    DEFAULT_CERT_RENEW_BEFORE_DAYS,
    DEFAULT_RELAY_URL,
)
from pki_helpers import (
    FakeAcmeServer,
    FakeRelay,
    TestPKI,
    key_pem,
    ok_json,
    ok_text,
    other_key,
    pem,
    server_key,
)

HOST = "u-0123456789ab.ox.test"


@pytest.fixture(scope="module")
def pki() -> TestPKI:
    return TestPKI()


@pytest.fixture(autouse=True)
def fast_polling(monkeypatch: pytest.MonkeyPatch) -> None:
    real_sleep = asyncio.sleep

    async def quick(delay: float, *args: Any, **kwargs: Any) -> Any:
        return await real_sleep(0.002 if delay >= 2.0 else delay, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", quick)


class MemStore:
    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None
        self.loads = 0
        self.saves = 0

    async def async_load(self) -> dict[str, Any] | None:
        self.loads += 1
        return self.data

    async def async_save(self, data: dict[str, Any]) -> None:
        self.saves += 1
        self.data = json.loads(json.dumps(data))  # what a real JSON store would hand back


def run(coro: Any) -> Any:
    return asyncio.run(coro)


async def loaded(backing: MemStore | None = None) -> OpenixCertStore:
    store = OpenixCertStore(backing or MemStore())
    await store.async_load()
    return store


def install(store: OpenixCertStore, pki: TestPKI, host: str = HOST, **leaf: Any) -> str:
    """Put a broker key and a certificate for it straight into the store (as after issuance)."""
    chain = pki.issue(server_key().public_key(), host, **leaf)
    store._data["broker_host"] = host
    store._data["server_key_pem"] = key_pem(server_key())
    store._data["server_cert_pem"] = chain
    return chain


@contextlib.asynccontextmanager
async def serving(app: web.Application) -> AsyncIterator[str]:
    server = TestServer(app)
    await server.start_server()
    try:
        yield str(server.make_url("/")).rstrip("/")
    finally:
        await server.close()


# ============================================================ validate_c545_chain


def _good(pki: TestPKI, **kwargs: Any) -> tuple[str, str]:
    return pki.issue(server_key().public_key(), HOST, **kwargs), key_pem(server_key())


def test_chain_via_amazon_intermediate_name_is_accepted_and_returns_validity(pki: TestPKI) -> None:
    chain, key = _good(pki)
    not_before, not_after = validate_c545_chain(chain, HOST, private_key_pem=key)
    assert not_before < datetime.now(UTC) < not_after
    assert timedelta(days=44) < not_after - datetime.now(UTC) <= timedelta(days=45)


def test_chain_shapes_leaf_only_and_leaf_plus_intermediate(pki: TestPKI) -> None:
    leaf = pki.leaf(server_key().public_key(), HOST)
    validate_c545_chain(pem(leaf) + pem(pki.intermediate), HOST)
    # Issued directly by the root: its issuer is "Amazon Root CA 1" even though the root is not sent
    direct = pki.leaf(server_key().public_key(), HOST, issuer=(pki.root.subject, pki.root_key))
    validate_c545_chain(pem(direct), HOST)


def test_private_key_in_pkcs1_form_is_accepted(pki: TestPKI) -> None:
    chain, _ = _good(pki)
    validate_c545_chain(chain, HOST, private_key_pem=key_pem(server_key(), pkcs1=True))


@pytest.mark.parametrize("which", ["primary", "cross_signed"])
def test_root_recognised_by_fingerprint_for_self_signed_and_cross_signed_shapes(
    pki: TestPKI, monkeypatch: pytest.MonkeyPatch, which: str
) -> None:
    """The real Amazon Root CA 1 is matched by SHA-256 (plain and cross-signed); names alone are not needed."""
    nameless = TestPKI(root_cn="Not Amazon At All", root_org="Elsewhere")
    chain = nameless.issue(server_key().public_key(), HOST)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(chain, HOST)
    assert exc.value.error_code == "cert_not_amazon_root"

    fp_primary = nameless.root_fingerprint if which == "primary" else "00" * 32
    fp_cross = nameless.root_fingerprint if which == "cross_signed" else "11" * 32
    monkeypatch.setattr(acme_mod, "AMAZON_ROOT_CA_1_SHA256", fp_primary)
    monkeypatch.setattr(acme_mod, "AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256", fp_cross)
    validate_c545_chain(chain, HOST)
    # The same fingerprint without the root in the chain gives nothing to match
    with pytest.raises(CertProvisionError):
        validate_c545_chain(
            nameless.fullchain(nameless.leaf(server_key().public_key(), HOST), include_root=False), HOST
        )


def test_chain_to_a_different_root_is_rejected(pki: TestPKI) -> None:
    lets = TestPKI(root_cn="ISRG Root X1", root_org="Internet Security Research Group")
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(lets.issue(server_key().public_key(), HOST), HOST)
    assert exc.value.error_code == "cert_not_amazon_root"


def test_wrong_organisation_on_the_amazon_issuer_name_is_rejected() -> None:
    imitation = TestPKI(root_cn="Amazon Root CA 1", root_org="Amazone")
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(imitation.issue(server_key().public_key(), HOST), HOST)
    assert exc.value.error_code == "cert_not_amazon_root"


def test_self_signed_leaf_claiming_to_be_amazon_is_rejected() -> None:
    now = datetime.now(UTC)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Amazon"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Amazon Root CA 1"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(server_key().public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(HOST)]), critical=False)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .sign(server_key(), hashes.SHA256())
    )
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(pem(cert), HOST)
    assert exc.value.error_code == "cert_not_amazon_root"


def test_expired_leaf_is_rejected_and_one_about_to_expire_is_not(pki: TestPKI) -> None:
    expired, _ = _good(pki, days=-0.01, not_before_days=-30)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(expired, HOST)
    assert exc.value.error_code == "cert_expired"
    soon, _ = _good(pki, days=0.01)  # about 14 minutes left
    _, not_after = validate_c545_chain(soon, HOST)
    assert not_after > datetime.now(UTC)


@pytest.mark.parametrize("asked", ["other.ox.test", "u-0123456789ab.ox.test.evil.example", ""])
def test_wrong_hostname_is_rejected(pki: TestPKI, asked: str) -> None:
    chain, _ = _good(pki)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(chain, asked)
    assert exc.value.error_code == "cert_hostname_mismatch"


def test_hostname_match_ignores_case_and_whitespace_and_any_san_entry_counts(pki: TestPKI) -> None:
    chain = pki.issue(server_key().public_key(), HOST, san_names=["First.example", HOST.upper()])
    validate_c545_chain(chain, f"  {HOST}  ")
    validate_c545_chain(chain, "first.EXAMPLE")


def test_certificate_without_san_is_rejected_even_if_cn_matches(pki: TestPKI) -> None:
    chain = pki.issue(server_key().public_key(), HOST, with_san=False)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(chain, HOST)
    assert exc.value.error_code == "cert_hostname_mismatch"


def test_ip_san_does_not_count_as_hostname(pki: TestPKI) -> None:
    import ipaddress

    leaf_cert = pki.leaf(server_key().public_key(), HOST, with_san=False)
    now = datetime.now(UTC)
    ip_leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_cert.subject)
        .issuer_name(pki.intermediate.subject)
        .public_key(server_key().public_key())
        .serial_number(7)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("10.0.0.5"))]), critical=False)
        .add_extension(x509.KeyUsage(True, False, True, False, False, False, False, False, False), critical=True)
        .sign(pki.int_key, hashes.SHA256())
    )
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(pem(ip_leaf) + pem(pki.intermediate), "10.0.0.5")
    assert exc.value.error_code == "cert_hostname_mismatch"


def test_ecdsa_leaf_is_rejected(pki: TestPKI) -> None:
    chain = pki.issue(ec.generate_private_key(ec.SECP256R1()).public_key(), HOST)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(chain, HOST)
    assert exc.value.error_code == "cert_not_rsa2048"


def test_rsa_leaf_of_the_wrong_size_is_rejected(pki: TestPKI) -> None:
    big = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(pki.issue(big.public_key(), HOST), HOST)
    assert exc.value.error_code == "cert_not_rsa2048"


@pytest.mark.parametrize("leaf", [{"key_encipherment": False}, {"with_key_usage": False}])
def test_leaf_without_key_encipherment_is_rejected(pki: TestPKI, leaf: dict[str, Any]) -> None:
    chain, _ = _good(pki, **leaf)
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(chain, HOST)
    assert exc.value.error_code == "cert_no_key_encipherment"


@pytest.mark.parametrize(
    "text", ["", "   \n", "not a certificate", "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"]
)
def test_unparseable_pem_is_rejected(text: str) -> None:
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(text, HOST)
    assert exc.value.error_code == "invalid_cert_pem"


def test_non_ascii_pem_is_rejected_cleanly() -> None:
    with pytest.raises(CertProvisionError):
        validate_c545_chain("caf\u00e9", HOST)


def test_private_key_checks(pki: TestPKI) -> None:
    chain, _ = _good(pki)

    def code(key_text: str) -> str:
        with pytest.raises(CertProvisionError) as exc:
            validate_c545_chain(chain, HOST, private_key_pem=key_text)
        return exc.value.error_code

    assert code(key_pem(other_key())) == "key_mismatch"  # another RSA key
    assert code(key_pem(ec.generate_private_key(ec.SECP256R1()))) == "key_mismatch"  # not RSA at all
    assert code(key_pem(ed25519.Ed25519PrivateKey.generate())) == "key_mismatch"
    assert code("-----BEGIN PRIVATE KEY-----\nzzzz\n-----END PRIVATE KEY-----\n") == "invalid_key_pem"
    assert code("") == "invalid_key_pem"


# ============================================================ Local Device CA


def test_generated_ca_is_a_25_year_path_length_zero_ca() -> None:
    ca_pem, ca_key_pem = _generate_local_device_ca()
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    assert ca.subject == ca.issuer
    assert ca.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Openix Local Device CA"
    bc = ca.extensions.get_extension_for_class(x509.BasicConstraints)
    assert bc.critical and bc.value.ca and bc.value.path_length == 0
    ku = ca.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.key_cert_sign and ku.crl_sign
    years = (ca.not_valid_after_utc - ca.not_valid_before_utc).days / 365
    assert 24.9 < years < 25.1
    assert ca.not_valid_before_utc < datetime.now(UTC)  # backdated: no clock-skew rejection
    assert ca_key_pem.startswith("-----BEGIN PRIVATE KEY-----")
    key = serialization.load_pem_private_key(ca_key_pem.encode(), None)
    assert isinstance(key, rsa.RSAPrivateKey) and key.key_size == 2048
    assert key.public_key().public_numbers() == ca.public_key().public_numbers()
    ca.verify_directly_issued_by(ca)


def test_device_credentials_are_pkcs1_and_chain_to_the_ca() -> None:
    ca_pem, ca_key_pem = _generate_local_device_ca()
    cert_pem, key_text = mint_purifier_credentials(ca_pem, ca_key_pem, "aa:bb:cc:11:22:33")

    assert key_text.startswith("-----BEGIN RSA PRIVATE KEY-----")  # PKCS#1: the firmware refuses PKCS#8
    key = serialization.load_pem_private_key(key_text.encode(), None)
    assert isinstance(key, rsa.RSAPrivateKey) and key.key_size == 2048

    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    ca = x509.load_pem_x509_certificate(ca_pem.encode())
    cert.verify_directly_issued_by(ca)
    assert cert.issuer == ca.subject
    assert cert.public_key().public_numbers() == key.public_key().public_numbers()
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "openix-aabbcc112233"
    assert not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert ExtendedKeyUsageOID.CLIENT_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
    assert ku.digital_signature and ku.key_encipherment and not ku.key_cert_sign
    assert (cert.not_valid_after_utc - cert.not_valid_before_utc).days > 365 * 24
    # Compact enough for the firmware's /auth buffer
    assert len(json.dumps({"privateKey": key_text, "deviceCert": cert_pem}, separators=(",", ":"))) < 3600


@pytest.mark.parametrize("mac", ["AA:BB:CC:11:22:33", "aa-bb-cc-11-22-33", "aabbcc112233", "AABBCC112233"])
def test_mac_spellings_map_to_the_same_common_name(mac: str) -> None:
    ca_pem, ca_key_pem = _generate_local_device_ca()
    cert_pem, _ = mint_purifier_credentials(ca_pem, ca_key_pem, mac)
    cert = x509.load_pem_x509_certificate(cert_pem.encode())
    assert cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "openix-aabbcc112233"


@pytest.mark.parametrize("mac", ["", "AABBCC11223", "AABBCC1122334", "not a mac at all"])
def test_invalid_mac_is_rejected_before_any_key_is_minted(mac: str) -> None:
    ca_pem, ca_key_pem = _generate_local_device_ca()
    with pytest.raises(ValueError):
        mint_purifier_credentials(ca_pem, ca_key_pem, mac)


def test_every_minted_credential_is_unique() -> None:
    ca_pem, ca_key_pem = _generate_local_device_ca()
    first = mint_purifier_credentials(ca_pem, ca_key_pem, "AABBCC112233")
    second = mint_purifier_credentials(ca_pem, ca_key_pem, "AABBCC112233")
    assert first[1] != second[1]
    assert (
        x509.load_pem_x509_certificate(first[0].encode()).serial_number
        != x509.load_pem_x509_certificate(second[0].encode()).serial_number
    )


# ============================================================ store: load / persist


def test_first_load_creates_and_persists_ca_and_identity_but_no_broker_key() -> None:
    async def go() -> tuple[MemStore, OpenixCertStore]:
        backing = MemStore()
        return backing, await loaded(backing)

    backing, store = run(go())
    assert backing.saves == 1
    saved = backing.data
    assert saved is not None
    for key in ("device_ca_cert_pem", "device_ca_key_pem", "identity_key_pem"):
        assert saved[key]
    # A broker key is only ever stored together with its certificate
    assert "server_key_pem" not in saved and store.server_key_pem == ""
    assert store.device_ca_cert_pem == saved["device_ca_cert_pem"]
    assert isinstance(store._get_identity_key(), ed25519.Ed25519PrivateKey)


def test_reload_after_restart_returns_the_same_ca_and_never_regenerates(monkeypatch: pytest.MonkeyPatch) -> None:
    async def go() -> tuple[OpenixCertStore, OpenixCertStore, MemStore]:
        backing = MemStore()
        first = await loaded(backing)
        calls: list[int] = []
        real = certs_mod._generate_local_device_ca
        monkeypatch.setattr(certs_mod, "_generate_local_device_ca", lambda: calls.append(1) or real())
        second = await loaded(backing)  # a fresh object over the same storage = a Home Assistant restart
        assert not calls
        return first, second, backing

    first, second, backing = run(go())
    assert backing.saves == 1  # the second load found everything and wrote nothing
    assert first.device_ca_cert_pem == second.device_ca_cert_pem
    assert first.device_ca_key_pem == second.device_ca_key_pem
    assert dump_private_key_pem(first._get_identity_key()) == dump_private_key_pem(second._get_identity_key())
    assert first.server_key_pem == second.server_key_pem
    # Credentials minted before the restart still chain to the CA after it
    cert_pem, _ = first.mint_device_credentials("AABBCC112233")
    x509.load_pem_x509_certificate(cert_pem.encode()).verify_directly_issued_by(
        x509.load_pem_x509_certificate(second.device_ca_cert_pem.encode())
    )


def test_loading_twice_on_one_object_touches_storage_once() -> None:
    async def go() -> MemStore:
        backing = MemStore()
        store = await loaded(backing)
        await store.async_load()
        await store.async_load()
        return backing

    assert run(go()).loads == 1


def test_missing_pieces_are_filled_in_without_replacing_what_exists() -> None:
    async def go() -> tuple[dict[str, Any], dict[str, Any]]:
        backing = MemStore()
        before = (await loaded(backing))._data.copy()
        del backing.data["identity_key_pem"]
        backing.data["mode"] = CERT_MODE_MANUAL
        after = (await loaded(backing))._data.copy()
        return before, after

    before, after = run(go())
    assert after["device_ca_cert_pem"] == before["device_ca_cert_pem"]  # the CA is never orphaned
    assert after["device_ca_key_pem"] == before["device_ca_key_pem"]
    assert after["identity_key_pem"] != before["identity_key_pem"]
    assert "server_key_pem" not in after  # no broker key appears without a certificate
    assert after["mode"] == CERT_MODE_MANUAL  # unrelated settings survive


@pytest.mark.parametrize("junk", [[], "text", 5])
def test_non_dict_storage_is_treated_as_a_first_run(junk: Any) -> None:
    async def go() -> OpenixCertStore:
        backing = MemStore()
        backing.data = junk
        return await loaded(backing)

    assert run(go()).device_ca_cert_pem.startswith("-----BEGIN CERTIFICATE-----")


def test_property_defaults_on_a_fresh_store() -> None:
    store = run(loaded())
    assert store.mode == CERT_MODE_RELAY
    assert store.relay_url == DEFAULT_RELAY_URL
    assert store.acme_directory == ""
    assert store.broker_host == "" and store.server_cert_pem == ""


# ============================================================ get_status


def test_status_without_certificate() -> None:
    status = run(loaded()).get_status()
    assert not status.valid and status.needs_renewal and status.error
    assert status.not_after is None and status.days_remaining is None


def test_status_of_a_fresh_certificate(pki: TestPKI) -> None:
    async def go() -> Any:
        store = await loaded()
        install(store, pki)
        return store.get_status()

    status = run(go())
    assert status.valid and not status.needs_renewal and status.error is None
    assert status.hostname == HOST and status.mode == CERT_MODE_RELAY
    assert status.days_remaining == 44  # floored: 44.99 days left
    assert status.not_after is not None and status.not_after > datetime.now(UTC)


@pytest.mark.parametrize(
    ("days", "due"),
    [
        (DEFAULT_CERT_RENEW_BEFORE_DAYS + 1 / 24, False),
        (DEFAULT_CERT_RENEW_BEFORE_DAYS - 1 / 24, True),
        (1.5, True),
        (0.2, True),
    ],
)
def test_renewal_window_boundary(pki: TestPKI, days: float, due: bool) -> None:
    async def go() -> Any:
        store = await loaded()
        install(store, pki, days=days)
        return store.get_status()

    status = run(go())
    assert status.valid and status.needs_renewal is due
    assert status.days_remaining == max(0, int(days - 1 / 86400))


def test_status_of_an_expired_certificate_reports_why(pki: TestPKI) -> None:
    async def go() -> Any:
        store = await loaded()
        install(store, pki, days=-0.5, not_before_days=-30)
        return store.get_status()

    status = run(go())
    assert not status.valid and status.needs_renewal and status.error
    assert status.days_remaining is None and status.not_after is None


def test_status_flags_a_certificate_that_does_not_match_host_or_key(pki: TestPKI) -> None:
    async def go() -> tuple[Any, Any]:
        store = await loaded()
        install(store, pki)
        store._data["broker_host"] = "elsewhere.ox.test"
        wrong_host = store.get_status()
        store._data["broker_host"] = HOST
        store._data["server_key_pem"] = key_pem(other_key())
        return wrong_host, store.get_status()

    wrong_host, wrong_key = run(go())
    assert not wrong_host.valid and wrong_host.error
    assert not wrong_key.valid and wrong_key.error


def test_status_reports_the_configured_mode(pki: TestPKI) -> None:
    async def go() -> str:
        store = await loaded()
        store._data["mode"] = CERT_MODE_AWS_ACME
        return store.get_status().mode

    assert run(go()) == CERT_MODE_AWS_ACME


# ============================================================ manual certificates


def test_manual_install_validates_stores_and_reports_status(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore, Any]:
        backing = MemStore()
        store = await loaded(backing)
        chain = pki.issue(server_key().public_key(), HOST)
        status = await store.async_install_manual_cert(f"  {HOST.upper()} ", chain + "\n\n", key_pem(server_key()))
        return store, backing, status

    store, backing, status = run(go())
    assert status.valid and status.mode == CERT_MODE_MANUAL and status.hostname == HOST
    assert backing.data["mode"] == CERT_MODE_MANUAL and backing.data["broker_host"] == HOST
    assert store.server_cert_pem.endswith("\n") and not store.server_cert_pem.endswith("\n\n")
    assert datetime.fromisoformat(backing.data["not_after"]) > datetime.now(UTC)


def test_rejected_manual_certificate_changes_nothing(pki: TestPKI) -> None:
    async def go() -> tuple[dict[str, Any], dict[str, Any]]:
        backing = MemStore()
        store = await loaded(backing)
        before = json.loads(json.dumps(store._data))
        chain = pki.issue(other_key().public_key(), HOST)
        with pytest.raises(CertProvisionError):
            await store.async_install_manual_cert(HOST, chain, key_pem(server_key()))  # key mismatch
        with pytest.raises(CertProvisionError):
            await store.async_install_manual_cert("wrong.example", chain, key_pem(other_key()))  # hostname
        return before, json.loads(json.dumps(store._data))

    before, after = run(go())
    assert before == after


# ============================================================ renewal: relay


@contextlib.asynccontextmanager
async def relay_env(
    pki: TestPKI, store: OpenixCertStore
) -> AsyncIterator[tuple[FakeRelay, aiohttp.ClientSession, str]]:
    relay = FakeRelay(pki, "ox.test")
    async with serving(relay.app) as base, aiohttp.ClientSession() as session:
        store._data["mode"] = CERT_MODE_RELAY
        store._data["relay_url"] = base
        yield relay, session, base


def test_relay_renewal_issues_when_there_is_no_certificate_yet(pki: TestPKI) -> None:
    async def go() -> tuple[bool, OpenixCertStore, MemStore, FakeRelay]:
        backing = MemStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, _base):
            return await store.async_renew_if_needed(session), store, backing, relay

    renewed, store, backing, relay = run(go())
    raw_pub = (
        store._get_identity_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    assert renewed is True and relay.issue_calls == 1
    assert store.broker_host == derive_relay_hostname(raw_pub, "ox.test")
    assert store.get_status().valid
    assert backing.data["server_cert_pem"] == store.server_cert_pem
    assert backing.data["relay_url"] == store._data["relay_url"]
    assert datetime.fromisoformat(backing.data["not_after"]) > datetime.now(UTC)


def test_relay_renewal_is_skipped_while_the_certificate_is_fresh(pki: TestPKI) -> None:
    async def go() -> tuple[bool, FakeRelay, str, str]:
        store = await loaded()
        install(store, pki, days=DEFAULT_CERT_RENEW_BEFORE_DAYS + 1 / 24)
        before = store.server_cert_pem
        async with relay_env(pki, store) as (relay, session, _base):
            renewed = await store.async_renew_if_needed(session)
        return renewed, relay, before, store.server_cert_pem

    renewed, relay, before, after = run(go())
    assert renewed is False and relay.issue_calls == 0 and before == after


def test_relay_renewal_happens_just_inside_the_window_and_when_forced(pki: TestPKI) -> None:
    async def go() -> list[bool]:
        store = await loaded()
        install(store, pki, days=DEFAULT_CERT_RENEW_BEFORE_DAYS - 1 / 24)
        async with relay_env(pki, store) as (relay, session, _base):
            results = [await store.async_renew_if_needed(session)]
            # The fresh certificate is now far from expiry: only force renews it again
            results.append(await store.async_renew_if_needed(session))
            results.append(await store.async_renew_if_needed(session, force=True))
            assert relay.issue_calls == 2
        return results

    assert run(go()) == [True, False, True]


RELAY_KEY = "test-relay-key"  # obvious dummy, never a real access key


def test_relay_access_key_is_persisted_and_reused_by_automatic_renewal(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore, FakeRelay, bool]:
        backing = MemStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, base):
            relay.required_key = RELAY_KEY
            await store.async_provision_relay(session, base, relay_access_key=RELAY_KEY)
            renewed = await store.async_renew_if_needed(session, force=True)
        return store, backing, relay, renewed

    store, backing, relay, renewed = run(go())
    assert renewed is True and relay.issue_calls == 2
    assert store.relay_access_key == RELAY_KEY
    assert backing.data["relay_access_key"] == RELAY_KEY  # stored next to relay_url
    assert {key for _path, key in relay.seen_keys} == {RELAY_KEY}


def test_provisioning_with_an_empty_relay_access_key_clears_the_stored_one(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore, FakeRelay]:
        backing = MemStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, base):
            await store.async_provision_relay(session, base, relay_access_key=RELAY_KEY)
            await store.async_provision_relay(session, base, relay_access_key="")
            await store.async_renew_if_needed(session, force=True)
        return store, backing, relay

    store, backing, relay = run(go())
    assert store.relay_access_key == "" and backing.data["relay_access_key"] == ""
    assert [key for _path, key in relay.seen_keys] == [RELAY_KEY, RELAY_KEY, None, None, None, None]


def test_stored_data_from_before_the_relay_access_key_loads_and_renews_without_a_key(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, FakeRelay]:
        backing = MemStore()
        await loaded(backing)
        assert backing.data is not None
        backing.data.pop("relay_access_key", None)  # what an older version persisted
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, _base):
            await store.async_renew_if_needed(session, force=True)
        return store, relay

    store, relay = run(go())
    assert store.relay_access_key == ""
    assert relay.issue_calls == 1
    assert {key for _path, key in relay.seen_keys} == {None}


@pytest.mark.parametrize(
    "failure",
    [ok_json({"error": "boom"}, status=500), ok_json({}, status=429), ok_text("not json")],
    ids=["http-500", "rate-limited", "garbage"],
)
def test_failed_renewal_keeps_the_old_certificate_usable_and_reports_status(pki: TestPKI, failure: Any) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore, dict[str, Any], str]:
        backing = MemStore()
        store = await loaded(backing)
        install(store, pki, days=10)  # inside the renewal window, still valid
        await store.async_save()
        snapshot = json.loads(json.dumps(backing.data))
        old_cert = store.server_cert_pem
        async with relay_env(pki, store) as (relay, session, _base):
            relay.issue_override = failure
            with pytest.raises(CertProvisionError):
                await store.async_renew_if_needed(session)
        return store, backing, snapshot, old_cert

    store, backing, snapshot, old_cert = run(go())
    # relay_env wrote mode/relay_url into memory only; the persisted copy is what matters
    assert backing.data == snapshot
    assert store.server_cert_pem == old_cert
    status = store.get_status()
    assert status.valid and status.needs_renewal and status.days_remaining == 9
    ctx = store.build_ssl_context(require_client_cert=False)  # the broker keeps serving the old cert
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_2


def test_a_failed_renewal_does_not_block_the_next_attempt(pki: TestPKI) -> None:
    async def go() -> bool:
        store = await loaded()
        install(store, pki, days=5)
        async with relay_env(pki, store) as (relay, session, _base):
            relay.issue_override = ok_text("down", status=503)
            with pytest.raises(CertProvisionError):
                await store.async_renew_if_needed(session)
            relay.issue_override = None
            return await store.async_renew_if_needed(session)

    assert run(go()) is True


# ============================================================ renewal: AWS ACME


@contextlib.asynccontextmanager
async def acme_env(fake: FakeAcmeServer) -> AsyncIterator[tuple[aiohttp.ClientSession, str]]:
    async with serving(fake.app) as base, aiohttp.ClientSession() as session:
        yield session, f"{base}/dir"


def test_acme_provision_then_renew_reuses_the_saved_account_without_eab(pki: TestPKI) -> None:
    secret = b"eab-secret-bytes-xyz"
    fake = FakeAcmeServer(pki, eab=("kid-1", secret))

    async def go() -> tuple[OpenixCertStore, MemStore, str]:
        backing = MemStore()
        store = await loaded(backing)
        async with acme_env(fake) as (session, directory):
            await store.async_provision_aws_acme(
                session, HOST.upper(), directory, eab_kid="kid-1", eab_hmac=b64u(secret)
            )
            assert store.mode == CERT_MODE_AWS_ACME and store.get_status().valid
            first = store.server_cert_pem
            # Pretend the certificate is about to expire, then renew the way the timer does
            install(store, pki, days=3)
            assert await store.async_renew_if_needed(session) is True
            assert store.server_cert_pem != first
            return store, backing, directory

    store, backing, directory = run(go())
    assert fake.accounts_created == 1  # EAB credentials are single use: renewal must not register again
    assert backing.data["acme_directory"] == directory
    assert backing.data["acme_account_url"].endswith("/acct/1")
    assert "kid-1" not in json.dumps(backing.data) and b64u(secret) not in json.dumps(backing.data)
    assert store.broker_host == HOST and store.get_status().valid


def test_acme_renewal_without_saved_configuration_is_an_error(pki: TestPKI) -> None:
    async def go() -> None:
        store = await loaded()
        store._data["mode"] = CERT_MODE_AWS_ACME
        with pytest.raises(CertProvisionError):
            await store.async_renew_if_needed(None)  # no host, no directory: cannot even try

    run(go())


def test_acme_renewal_failure_keeps_the_old_certificate(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> tuple[str, str, dict[str, Any], dict[str, Any], Any]:
        backing = MemStore()
        store = await loaded(backing)
        async with acme_env(fake) as (session, directory):
            await store.async_provision_aws_acme(session, HOST, directory)
            install(store, pki, days=2)
            await store.async_save()
            snapshot = json.loads(json.dumps(backing.data))
            old = store.server_cert_pem
            fake.new_order_status = "pending"  # e.g. the validation CNAME was removed
            with pytest.raises(CertProvisionError) as exc:
                await store.async_renew_if_needed(session)
            assert exc.value.error_code == "acme_domain_pending"
        return old, store.server_cert_pem, snapshot, backing.data, store.get_status()

    old, now, snapshot, persisted, status = run(go())
    assert old == now and persisted == snapshot
    assert status.valid and status.needs_renewal


def test_failed_first_acme_order_still_saves_the_account_but_not_the_mode(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.new_order_status = "pending"

    async def go() -> tuple[OpenixCertStore, MemStore]:
        backing = MemStore()
        store = await loaded(backing)
        async with acme_env(fake) as (session, directory):
            with pytest.raises(CertProvisionError):
                await store.async_provision_aws_acme(session, HOST, directory)
            fake.new_order_status = "ready"
            await store.async_provision_aws_acme(session, HOST, directory)
        return store, backing

    store, _backing = run(go())
    assert fake.accounts_created == 1  # the retry used the account saved by the failed attempt
    assert store.mode == CERT_MODE_AWS_ACME and store.get_status().valid


def test_failed_attempt_on_a_new_directory_does_not_replace_a_working_acme_setup(pki: TestPKI) -> None:
    good, other = FakeAcmeServer(pki), FakeAcmeServer(pki)

    async def go() -> tuple[OpenixCertStore, dict[str, Any], str, str]:
        store = await loaded()
        async with acme_env(good) as (session_a, dir_a), acme_env(other) as (session_b, dir_b):
            await store.async_provision_aws_acme(session_a, HOST, dir_a)
            saved = {k: store._data[k] for k in ("acme_directory", "acme_account_url", "acme_account_key_pem")}
            other.new_order_status = "invalid"
            with pytest.raises(CertProvisionError):
                await store.async_provision_aws_acme(session_b, HOST, dir_b)
            assert {k: store._data[k] for k in saved} == saved  # untouched by the failed switch
            other.new_order_status = "ready"
            await store.async_provision_aws_acme(session_b, HOST, dir_b)
            return store, saved, dir_a, dir_b

    store, saved, dir_a, dir_b = run(go())
    assert store._data["acme_directory"] == dir_b != dir_a
    assert store._data["acme_account_key_pem"] != saved["acme_account_key_pem"]
    assert store.get_status().valid


# ============================================================ renewal: a new broker key each time

# Replacing any of these changes the hostname or forces every purifier to be paired again.
LASTING_KEYS = ("device_ca_cert_pem", "device_ca_key_pem", "identity_key_pem")


def _public_numbers(key_text: str) -> Any:
    return serialization.load_pem_private_key(key_text.encode(), None).public_key().public_numbers()


def _leaf_numbers(chain: str) -> Any:
    return x509.load_pem_x509_certificates(chain.encode())[0].public_key().public_numbers()


def _pair(data: dict[str, Any]) -> tuple[str, str]:
    return data["server_cert_pem"], data["server_key_pem"]


class RecordingStore(MemStore):
    """Keeps every write, so a test can tell one combined write from two partial ones."""

    def __init__(self) -> None:
        super().__init__()
        self.writes: list[dict[str, Any]] = []
        self.fail_saves = False

    async def async_save(self, data: dict[str, Any]) -> None:
        if self.fail_saves:
            raise OSError("disk full")
        await super().async_save(data)
        assert self.data is not None
        self.writes.append(self.data)


def test_every_relay_issue_uses_a_new_broker_key_and_writes_it_with_its_certificate(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, RecordingStore, FakeRelay]:
        backing = RecordingStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, base):
            await store.async_provision_relay(session, base)
            await store.async_renew_if_needed(session, force=True)
        return store, backing, relay

    store, backing, relay = run(go())
    first_load, issued, renewed = backing.writes  # exactly one write per issue
    assert "server_key_pem" not in first_load  # a broker key is only written with its certificate
    assert issued["server_key_pem"] != renewed["server_key_pem"]
    for write, body in zip((issued, renewed), relay.issue_bodies, strict=True):
        csr = x509.load_pem_x509_csr(body["csr_pem"].encode())
        assert _leaf_numbers(write["server_cert_pem"]) == _public_numbers(write["server_key_pem"])
        assert csr.public_key().public_numbers() == _public_numbers(write["server_key_pem"])
        key = serialization.load_pem_private_key(write["server_key_pem"].encode(), None)
        assert isinstance(key, rsa.RSAPrivateKey) and key.key_size == 2048  # all the firmware accepts
        assert {k: write[k] for k in LASTING_KEYS} == {k: first_load[k] for k in LASTING_KEYS}
    assert issued["broker_host"] == renewed["broker_host"]
    assert _pair(store._data) == _pair(renewed) and store.get_status().valid


def test_acme_renewal_uses_a_new_broker_key_but_keeps_the_account_key(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> RecordingStore:
        backing = RecordingStore()
        store = await loaded(backing)
        async with acme_env(fake) as (session, directory):
            await store.async_provision_aws_acme(session, HOST, directory)
            await store.async_renew_if_needed(session, force=True)
        assert store.get_status().valid
        return backing

    # Registering the account is a write of its own (EAB credentials are single use)
    first_load, account, issued, renewed = run(go()).writes
    assert "server_key_pem" not in first_load
    assert "server_key_pem" not in account and "server_cert_pem" not in account
    assert issued["server_key_pem"] != renewed["server_key_pem"]
    for write in (issued, renewed):
        assert _leaf_numbers(write["server_cert_pem"]) == _public_numbers(write["server_key_pem"])
        assert {k: write[k] for k in LASTING_KEYS} == {k: first_load[k] for k in LASTING_KEYS}
        assert write["acme_account_key_pem"] == account["acme_account_key_pem"]
        assert write["acme_account_url"] == account["acme_account_url"]


def test_broker_key_is_generated_off_the_event_loop(pki: TestPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    async def go() -> list[bool]:
        store = await loaded()
        on_loop: list[bool] = []
        real = rsa.generate_private_key

        def recording(*args: Any, **kwargs: Any) -> rsa.RSAPrivateKey:
            on_loop.append(threading.current_thread() is threading.main_thread())
            return real(*args, **kwargs)

        monkeypatch.setattr(rsa, "generate_private_key", recording)
        async with relay_env(pki, store) as (_relay, session, base):
            await store.async_provision_relay(session, base)
        async with acme_env(FakeAcmeServer(pki)) as (session, directory):
            await store.async_provision_aws_acme(session, HOST, directory)
        return on_loop

    assert run(go()) == [False, False]


def test_certificate_for_another_key_is_refused_and_the_old_pair_stays(pki: TestPKI) -> None:
    """Also what happens if AWS answers a new order with one already finalized for the previous key."""
    fake = FakeAcmeServer(pki)

    async def go() -> tuple[OpenixCertStore, MemStore, tuple[str, str]]:
        backing = MemStore()
        store = await loaded(backing)
        async with acme_env(fake) as (session, directory):
            await store.async_provision_aws_acme(session, HOST, directory)
            old = _pair(store._data)
            fake.new_order_status = "valid"
            fake.preissue_for = serialization.load_pem_private_key(
                store.server_key_pem.encode("ascii"), None
            ).public_key()
            with pytest.raises(CertProvisionError) as exc:
                await store.async_renew_if_needed(session, force=True)
            assert exc.value.error_code == "key_mismatch"
            assert _pair(store._data) == old and store.get_status().valid
            fake.new_order_status = "ready"
            assert await store.async_renew_if_needed(session, force=True) is True  # not stuck
        return store, backing, old

    store, backing, old = run(go())
    assert _pair(store._data) == _pair(backing.data or {}) and store.server_key_pem != old[1]


def test_renewal_cancelled_while_the_relay_works_keeps_the_old_pair(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore, dict[str, Any]]:
        backing = MemStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (relay, session, base):
            await store.async_provision_relay(session, base)
            before = json.loads(json.dumps(store._data))
            relay.issue_delay_s = 1.0
            task = asyncio.create_task(store.async_renew_if_needed(session, force=True))
            while relay.issue_calls < 2:
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        return store, backing, before

    store, backing, before = run(go())
    assert store._data == before and backing.data == before
    assert store.get_status().valid


def test_renewal_that_cannot_be_saved_keeps_the_old_pair_and_is_tried_again(pki: TestPKI) -> None:
    async def go() -> tuple[OpenixCertStore, RecordingStore, dict[str, Any]]:
        backing = RecordingStore()
        store = await loaded(backing)
        async with relay_env(pki, store) as (_relay, session, base):
            await store.async_provision_relay(session, base)
            before = json.loads(json.dumps(store._data))
            backing.fail_saves = True
            with pytest.raises(OSError):
                await store.async_renew_if_needed(session, force=True)
            assert store._data == before and backing.data == before
            backing.fail_saves = False
            assert await store.async_renew_if_needed(session, force=True) is True
        return store, backing, before

    store, backing, before = run(go())
    assert store._data == backing.data and store.server_key_pem != before["server_key_pem"]


class FileBackedStore(MemStore):
    """Behaves like Home Assistant's Store: it has a `path`, writes the storage envelope there,
    and a failed write is only logged, never raised (helpers/storage.py, 2026.12.3)."""

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = str(path)
        self.swallow_writes = False

    async def async_save(self, data: dict[str, Any]) -> None:
        if self.swallow_writes:
            return  # disk full or read-only: Store logs "Error writing config" and returns
        await super().async_save(data)
        envelope = {"version": 1, "minor_version": 1, "key": "openix.certs", "data": data}
        Path(self.path).write_text(json.dumps(envelope), encoding="ascii")

    def on_disk(self) -> dict[str, Any]:
        saved: dict[str, Any] = json.loads(Path(self.path).read_text(encoding="ascii"))["data"]
        return saved


def test_renewal_whose_save_returns_but_never_reaches_the_disk_keeps_the_old_pair_and_fails(
    pki: TestPKI, tmp_path: Path
) -> None:
    async def go() -> tuple[OpenixCertStore, FileBackedStore, dict[str, Any]]:
        backing = FileBackedStore(tmp_path / "openix.certs")
        store = await loaded(backing)
        async with relay_env(pki, store) as (_relay, session, base):
            await store.async_provision_relay(session, base)
            before = json.loads(json.dumps(store._data))
            backing.swallow_writes = True
            with pytest.raises(CertProvisionError):
                await store.async_renew_if_needed(session, force=True)
            assert store._data == before and backing.on_disk() == before
            backing.swallow_writes = False
            assert await store.async_renew_if_needed(session, force=True) is True
        return store, backing, before

    store, backing, before = run(go())
    assert backing.on_disk() == store._data and store.server_key_pem != before["server_key_pem"]


def test_unreadable_storage_file_counts_as_not_saved(tmp_path: Path) -> None:
    broken = tmp_path / "broken"
    broken.write_text("{not json", encoding="ascii")
    listed = tmp_path / "listed"
    listed.write_text("[1, 2]", encoding="ascii")
    for path in (tmp_path / "missing", broken, listed):
        assert certs_mod._read_saved_data(str(path)) is None


def _counting_key_generator(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Record the public key of every broker key generated from now on."""
    made: list[str] = []
    real = certs_mod._generate_server_key

    def recording() -> rsa.RSAPrivateKey:
        key = real()
        made.append(str(key.public_key().public_numbers().n))
        return key

    monkeypatch.setattr(certs_mod, "_generate_server_key", recording)
    return made


def _csr_modulus(body: dict[str, Any]) -> int:
    public = x509.load_pem_x509_csr(body["csr_pem"].encode()).public_key()
    assert isinstance(public, rsa.RSAPublicKey)
    return public.public_numbers().n


def test_attempt_after_a_failed_one_asks_for_the_same_broker_key_and_a_new_one_after_success(
    pki: TestPKI,
) -> None:
    """The CA may have finalized the failed order: a new key would make its certificate useless."""

    async def go() -> tuple[OpenixCertStore, FakeRelay]:
        store = await loaded()
        async with relay_env(pki, store) as (relay, session, base):
            await store.async_provision_relay(session, base)
            relay.issue_override = ok_json({"error": "bad gateway"}, status=502)
            with pytest.raises(CertProvisionError):
                await store.async_renew_if_needed(session, force=True)
            relay.issue_override = None
            assert await store.async_renew_if_needed(session, force=True) is True
            assert await store.async_renew_if_needed(session, force=True) is True
        return store, relay

    store, relay = run(go())
    first, failed, retried, next_renewal = (_csr_modulus(b) for b in relay.issue_bodies)
    assert failed == retried != first
    assert next_renewal != retried
    assert _public_numbers(store.server_key_pem).n == next_renewal


def test_renewal_cancelled_after_the_key_was_made_reuses_that_key_next_time(
    pki: TestPKI, monkeypatch: pytest.MonkeyPatch
) -> None:
    made: list[str] = []

    async def go() -> tuple[OpenixCertStore, FakeRelay]:
        store = await loaded()
        made_now = _counting_key_generator(monkeypatch)  # the first load's key is not counted
        async with relay_env(pki, store) as (relay, session, _base):
            relay.issue_delay_s = 1.0
            task = asyncio.create_task(store.async_renew_if_needed(session, force=True))
            while relay.issue_calls < 1:
                await asyncio.sleep(0.01)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            relay.issue_delay_s = 0.0
            assert await store.async_renew_if_needed(session, force=True) is True
        made.extend(made_now)
        return store, relay

    store, relay = run(go())
    assert len(made) == 1  # the cancelled attempt made the only key; the retry reused it
    assert _csr_modulus(relay.issue_bodies[-1]) == int(made[0])
    assert str(_public_numbers(store.server_key_pem).n) == made[0]


def test_attempt_after_a_key_mismatch_uses_a_new_broker_key(pki: TestPKI, monkeypatch: pytest.MonkeyPatch) -> None:
    """A certificate for another key means the CA holds an order this key cannot use: start over."""
    fake = FakeAcmeServer(pki)
    made: list[str] = []

    async def go() -> OpenixCertStore:
        store = await loaded()
        made_now = _counting_key_generator(monkeypatch)  # the first load's key is not counted
        async with acme_env(fake) as (session, directory):
            await store.async_provision_aws_acme(session, HOST, directory)
            fake.new_order_status = "valid"
            fake.preissue_for = serialization.load_pem_private_key(
                store.server_key_pem.encode("ascii"), None
            ).public_key()
            with pytest.raises(CertProvisionError) as exc:
                await store.async_renew_if_needed(session, force=True)
            assert exc.value.error_code == "key_mismatch"
            fake.new_order_status = "ready"
            assert await store.async_renew_if_needed(session, force=True) is True
        made.extend(made_now)
        return store

    store = run(go())
    issued, refused, retried = made
    assert len({issued, refused, retried}) == 3
    assert str(_public_numbers(store.server_key_pem).n) == retried


@pytest.mark.parametrize("mode", [CERT_MODE_RELAY, CERT_MODE_AWS_ACME])
def test_switching_from_a_manual_certificate_does_not_reuse_the_users_key(pki: TestPKI, mode: str) -> None:
    async def go() -> tuple[OpenixCertStore, MemStore]:
        backing = MemStore()
        store = await loaded(backing)
        users_key = key_pem(other_key())
        await store.async_install_manual_cert(HOST, pki.issue(other_key().public_key(), HOST), users_key)
        assert _public_numbers(store.server_key_pem) == _public_numbers(users_key)
        if mode == CERT_MODE_RELAY:
            relay = FakeRelay(pki, "ox.test")
            async with serving(relay.app) as base, aiohttp.ClientSession() as session:
                await store.async_provision_relay(session, base)
        else:
            async with acme_env(FakeAcmeServer(pki)) as (session, directory):
                await store.async_provision_aws_acme(session, HOST, directory)
        return store, backing

    store, backing = run(go())
    assert store.mode == mode and store.get_status().valid
    assert _public_numbers(store.server_key_pem) != _public_numbers(key_pem(other_key()))
    assert backing.data == store._data


def test_paired_purifier_connects_again_after_a_renewal_with_a_new_key(pki: TestPKI) -> None:
    v12 = (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2)

    async def go() -> tuple[list[bool], bool]:
        store = await loaded()
        async with acme_env(FakeAcmeServer(pki)) as (session, directory):
            await store.async_provision_aws_acme(session, "localhost", directory)
            purifier = _client(
                pki, tls=v12, ciphers=C545_TLS_CIPHERS, cert=store.mint_device_credentials("AABBCC112233")
            )
            old_key = store.server_key_pem
            connected = [await _handshake(await store.async_build_ssl_context(require_client_cert=True), purifier)]
            await store.async_renew_if_needed(session, force=True)
            connected.append(await _handshake(await store.async_build_ssl_context(require_client_cert=True), purifier))
        return connected, store.server_key_pem != old_key

    assert run(go()) == ([True, True], True)


def test_ssl_context_built_during_a_renewal_never_mixes_the_old_and_the_new_pair(
    pki: TestPKI, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The context is built in a thread, so a renewal can finish between its two file writes."""
    certificate_written, renewed = threading.Event(), threading.Event()
    real_open = os.open

    def pausing_open(path: Any, *args: Any, **kwargs: Any) -> int:
        if str(path).endswith("server.key"):
            certificate_written.set()
            assert renewed.wait(20)
        return real_open(path, *args, **kwargs)

    async def go() -> ssl.SSLContext:
        store = await loaded()
        async with relay_env(pki, store) as (_relay, session, base):
            await store.async_provision_relay(session, base)
            monkeypatch.setattr(certs_mod.os, "open", pausing_open)
            build = asyncio.create_task(store.async_build_ssl_context(require_client_cert=False))
            try:
                assert await asyncio.to_thread(certificate_written.wait, 20)
                await store.async_renew_if_needed(session, force=True)
            finally:
                renewed.set()
            return await build

    assert run(go()).verify_mode == ssl.CERT_NONE


# ============================================================ renewal: manual


def test_manual_mode_is_never_renewed_automatically_but_warns(pki: TestPKI, caplog: pytest.LogCaptureFixture) -> None:
    async def go() -> list[bool]:
        store = await loaded()
        install(store, pki, days=3)
        store._data["mode"] = CERT_MODE_MANUAL
        # session=None proves no network is attempted
        return [await store.async_renew_if_needed(None), await store.async_renew_if_needed(None, force=True)]

    with caplog.at_level(logging.WARNING, logger=certs_mod.__name__):
        assert run(go()) == [False, False]
    assert any("needs attention" in r.getMessage() for r in caplog.records)


def test_manual_mode_with_a_healthy_certificate_stays_quiet(pki: TestPKI, caplog: pytest.LogCaptureFixture) -> None:
    async def go() -> bool:
        store = await loaded()
        install(store, pki)
        store._data["mode"] = CERT_MODE_MANUAL
        return await store.async_renew_if_needed(None)

    with caplog.at_level(logging.WARNING, logger=certs_mod.__name__):
        assert run(go()) is False
    assert not caplog.records


# ============================================================ build_ssl_context


def test_ssl_context_refuses_to_build_without_a_certificate() -> None:
    with pytest.raises(CertProvisionError):
        run(loaded()).build_ssl_context(require_client_cert=True)


def test_ssl_context_pins_tls12_and_the_client_cert_policy(pki: TestPKI) -> None:
    async def go() -> tuple[ssl.SSLContext, ssl.SSLContext]:
        store = await loaded()
        install(store, pki, host="localhost")
        return (
            await store.async_build_ssl_context(require_client_cert=True),
            await store.async_build_ssl_context(require_client_cert=False),
        )

    strict, open_ = run(go())
    for ctx in (strict, open_):
        assert ctx.minimum_version == ctx.maximum_version == ssl.TLSVersion.TLSv1_2
    assert strict.verify_mode == ssl.CERT_REQUIRED
    assert open_.verify_mode == ssl.CERT_NONE


SEEN_KEY_FILES: list[tuple[int, int, bool]] = []


def test_key_material_is_private_while_loading_and_gone_afterwards(
    pki: TestPKI, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_mkdtemp = tempfile.mkdtemp
    monkeypatch.setattr(certs_mod.tempfile, "mkdtemp", lambda prefix=None: real_mkdtemp(prefix=prefix, dir=tmp_path))
    real_load = ssl.SSLContext.load_cert_chain

    def recording_load(self: ssl.SSLContext, certfile: str, keyfile: str | None = None, password: Any = None) -> None:
        assert keyfile is not None
        SEEN_KEY_FILES.append(
            (
                stat.S_IMODE(os.stat(keyfile).st_mode),
                stat.S_IMODE(os.stat(os.path.dirname(keyfile)).st_mode),
                os.path.exists(certfile),
            )
        )
        real_load(self, certfile, keyfile, password)

    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", recording_load)
    SEEN_KEY_FILES.clear()

    async def go() -> None:
        store = await loaded()
        install(store, pki, host="localhost")
        store.build_ssl_context(require_client_cert=True)
        store._data["server_key_pem"] = key_pem(other_key())  # key does not match: loading must fail
        with pytest.raises(ssl.SSLError):
            store.build_ssl_context(require_client_cert=True)

    run(go())
    assert SEEN_KEY_FILES == [(0o600, 0o700, True), (0o600, 0o700, True)]
    assert list(tmp_path.iterdir()) == []  # neither the success nor the failure left the key behind


async def _handshake(server_ctx: ssl.SSLContext, client_ctx: ssl.SSLContext) -> bool:
    async def handler(_r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        w.write(b"hi")
        with contextlib.suppress(Exception):
            await w.drain()
        w.close()

    server = await asyncio.start_server(handler, "127.0.0.1", 0, ssl=server_ctx, ssl_handshake_timeout=5)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port, ssl=client_ctx, server_hostname="localhost")
        try:
            return await asyncio.wait_for(reader.readexactly(2), 5) == b"hi"
        finally:
            writer.close()
    except (ssl.SSLError, OSError, asyncio.IncompleteReadError):
        return False
    finally:
        server.close()
        await server.wait_closed()


def _client(
    pki: TestPKI, *, tls: tuple[ssl.TLSVersion, ssl.TLSVersion], ciphers: str | None, cert: tuple[str, str] | None
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version, ctx.maximum_version = tls
    if ciphers:
        ctx.set_ciphers(ciphers)
    ctx.load_verify_locations(cadata=pem(pki.root))
    if cert:
        with tempfile.TemporaryDirectory() as td:
            c, k = Path(td, "c.pem"), Path(td, "k.pem")
            c.write_text(cert[0])
            k.write_text(cert[1])
            ctx.load_cert_chain(str(c), str(k))
    return ctx


def test_real_handshakes_enforce_tls12_ciphers_and_client_certificates(pki: TestPKI) -> None:
    v12 = (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2)

    async def go() -> dict[str, bool]:
        store = await loaded()
        install(store, pki, host="localhost")
        rogue = await loaded()  # a different Local Device CA
        good_creds = store.mint_device_credentials("AABBCC112233")
        rogue_creds = rogue.mint_device_credentials("AABBCC112233")
        strict = store.build_ssl_context(require_client_cert=True)
        open_ = store.build_ssl_context(require_client_cert=False)
        return {
            "good": await _handshake(strict, _client(pki, tls=v12, ciphers=C545_TLS_CIPHERS, cert=good_creds)),
            "no_cert": await _handshake(strict, _client(pki, tls=v12, ciphers=C545_TLS_CIPHERS, cert=None)),
            "rogue_ca": await _handshake(strict, _client(pki, tls=v12, ciphers=C545_TLS_CIPHERS, cert=rogue_creds)),
            "tls13_only": await _handshake(
                strict,
                _client(pki, tls=(ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3), ciphers=None, cert=good_creds),
            ),
            "other_cipher": await _handshake(
                strict, _client(pki, tls=v12, ciphers="ECDHE-RSA-AES128-GCM-SHA256", cert=good_creds)
            ),
            "open_no_cert": await _handshake(open_, _client(pki, tls=v12, ciphers=C545_TLS_CIPHERS, cert=None)),
        }

    assert run(go()) == {
        "good": True,
        "no_cert": False,
        "rogue_ca": False,
        "tls13_only": False,
        "other_cipher": False,
        "open_no_cert": True,
    }
