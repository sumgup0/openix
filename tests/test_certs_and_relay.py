"""Unit tests for Openix certificates, Local Device CA, and stateless relay security."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import json
import sys
import time
import stat
import types
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))
sys.path.insert(0, str(ROOT / "relay"))

from aiohttp.test_utils import TestClient, TestServer  # noqa: E402
from openix import certs as certs_mod  # noqa: E402
from openix.acme import (  # noqa: E402
    AwsAcmeClient,
    CertProvisionError,
    b64u,
    build_rsa_csr,
    request_relay_certificate,
    validate_c545_chain,
)
from openix.certs import OpenixCertStore, _generate_local_device_ca, mint_purifier_credentials  # noqa: E402
from acme_client import AcmeError  # noqa: E402
from server import (  # noqa: E402
    SlidingWindowLimiter,
    RelayState,
    _client_ip,
    _rate_key,
    _write_private_file,
    create_app,
    derive_hostname,
    verify_signed_csr,
)


def _make_self_signed_cert(hostname: str, *, key_type: str = "rsa2048", key_encipherment: bool = True) -> tuple[str, str]:
    if key_type == "ecdsa":
        key = ec.generate_private_key(ec.SECP256R1())
    else:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=45))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(hostname)]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=key_encipherment,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem, key_pem


def test_local_device_ca_and_pkcs1_purifier_creds() -> None:
    ca_cert_pem, ca_key_pem = _generate_local_device_ca()
    dev_cert_pem, dev_key_pem = mint_purifier_credentials(ca_cert_pem, ca_key_pem, "aa:bb:cc:11:22:33")

    # Stock WFM60-SFP201 strictly requires PKCS#1 header & compact JSON payload
    assert dev_key_pem.startswith("-----BEGIN RSA PRIVATE KEY-----")
    assert dev_cert_pem.startswith("-----BEGIN CERTIFICATE-----")

    payload = json.dumps(
        {
            "headers": {"resultCode": "S100", "resultMessage": "device Info generated"},
            "body": {"privateKey": dev_key_pem, "deviceCert": dev_cert_pem},
            "statusCode": 200,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    assert len(payload) < 3600

    cert = x509.load_pem_x509_certificate(dev_cert_pem.encode("ascii"))
    cns = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    assert cns[0].value == "openix-aabbcc112233"


def test_validate_c545_chain_rejects_incompatible_certs() -> None:
    # Non-Amazon self-signed RSA2048 rejected
    cert_pem, key_pem = _make_self_signed_cert("test.example.com")
    with pytest.raises(CertProvisionError) as exc:
        validate_c545_chain(cert_pem, "test.example.com", private_key_pem=key_pem)
    assert exc.value.error_code == "cert_not_amazon_root"

    # ECDSA cert rejected
    ec_cert, ec_key = _make_self_signed_cert("test.example.com", key_type="ecdsa")
    with pytest.raises(CertProvisionError) as exc2:
        validate_c545_chain(ec_cert, "test.example.com", private_key_pem=ec_key)
    assert exc2.value.error_code == "cert_not_rsa2048"

    # Missing Key Encipherment rejected
    no_ke_cert, no_ke_key = _make_self_signed_cert("test.example.com", key_encipherment=False)
    with pytest.raises(CertProvisionError) as exc3:
        validate_c545_chain(no_ke_cert, "test.example.com", private_key_pem=no_ke_key)
    assert exc3.value.error_code == "cert_no_key_encipherment"


def test_relay_stateless_hostname_and_signed_csr_verification() -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    raw_pub = id_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    pub_b64 = b64u(raw_pub)
    expected_host = derive_hostname(raw_pub, "ox.15ch.uk")
    assert expected_host.startswith("u-") and expected_host.endswith(".ox.15ch.uk")

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    csr = build_rsa_csr(srv_key, expected_host)
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    csr_der = csr.public_bytes(serialization.Encoding.DER)

    ts = int(time.time())
    msg = f"openix-issue:{ts}:{hashlib.sha256(csr_der).hexdigest()}".encode("ascii")
    sig_b64 = b64u(id_key.sign(msg))

    host, der_out, install_id = verify_signed_csr(pub_b64, ts, csr_pem, sig_b64, "ox.15ch.uk")
    assert host == expected_host
    assert der_out == csr_der
    assert len(install_id) == 12

    # Wrong hostname CSR must be rejected even if validly signed by same key
    wrong_csr = build_rsa_csr(srv_key, "evil.ox.15ch.uk")
    wrong_der = wrong_csr.public_bytes(serialization.Encoding.DER)
    wrong_msg = f"openix-issue:{ts}:{hashlib.sha256(wrong_der).hexdigest()}".encode("ascii")
    with pytest.raises(ValueError, match="CSR SAN must contain only"):
        verify_signed_csr(
            pub_b64,
            ts,
            wrong_csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
            b64u(id_key.sign(wrong_msg)),
            "ox.15ch.uk",
        )

    # Expired timestamp must be rejected
    with pytest.raises(ValueError, match="timestamp"):
        verify_signed_csr(pub_b64, ts - 1000, csr_pem, sig_b64, "ox.15ch.uk")


def test_relay_install_id_length_is_configurable_from_12_to_61(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    raw = bytes(range(32))
    digest = hashlib.sha256(raw).hexdigest()
    assert derive_hostname(raw, "ox.15ch.uk") == f"u-{digest[:12]}.ox.15ch.uk"  # unset: unchanged
    for n in (12, 13, 32, 61):
        assert derive_hostname(raw, "ox.15ch.uk", hex_len=n) == f"u-{digest[:n]}.ox.15ch.uk"

    monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("OPENIX_INSTALL_ID_HEX_LEN", raising=False)
    assert RelayState().install_id_hex_len == 12  # existing deployments are never silently re-keyed
    monkeypatch.setenv("OPENIX_INSTALL_ID_HEX_LEN", "32")
    assert RelayState().install_id_hex_len == 32
    # 62+ hex would make "u-<hex>" longer than the 63-character DNS label limit.
    for junk in ("11", "62", "64", "0", "32.0", "abc"):
        monkeypatch.setenv("OPENIX_INSTALL_ID_HEX_LEN", junk)
        with pytest.raises(ValueError, match="OPENIX_INSTALL_ID_HEX_LEN"):
            RelayState()


def test_relay_refuses_to_start_when_hostnames_would_not_fit_a_csr_common_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The client puts the hostname in the CSR CN, which X.509 caps at 64 characters."""
    monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
    base = "relay.example-operator.example"  # 30 chars: u- + 32 hex + . + 30 = 65
    monkeypatch.setenv("OPENIX_BASE_DOMAIN", base)
    monkeypatch.setenv("OPENIX_INSTALL_ID_HEX_LEN", "32")
    with pytest.raises(ValueError, match="OPENIX_INSTALL_ID_HEX_LEN.*OPENIX_BASE_DOMAIN"):
        RelayState()
    monkeypatch.setenv("OPENIX_INSTALL_ID_HEX_LEN", "31")  # exactly 64: allowed
    assert RelayState().install_id_hex_len == 31


def test_relay_verifies_csrs_for_the_configured_install_id_length() -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    raw_pub = id_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    host = derive_hostname(raw_pub, "ox.15ch.uk", hex_len=32)
    body = _signed_issue(id_key, _csr(host, [x509.DNSName(host)]))
    got_host, _der, install_id = verify_signed_csr(**body, base_domain="ox.15ch.uk", install_id_hex_len=32)
    assert got_host == host and len(install_id) == 32
    # A CSR for the short name no longer matches once the operator lengthened the binding.
    short = derive_hostname(raw_pub, "ox.15ch.uk")
    with pytest.raises(ValueError, match="SAN must contain only"):
        verify_signed_csr(
            **_signed_issue(id_key, _csr(short, [x509.DNSName(short)])),
            base_domain="ox.15ch.uk",
            install_id_hex_len=32,
        )


def test_relay_hostname_endpoint_uses_the_configured_install_id_length() -> None:
    relay = _StubRelay()
    relay.install_id_hex_len = 32
    raw = bytes(range(32))

    async def go() -> dict:
        async with TestClient(TestServer(create_app(relay))) as client:  # type: ignore[arg-type]
            resp = await client.post("/v1/hostname", json={"public_key_b64": b64u(raw)})
            assert resp.status == 200
            return await resp.json()

    assert asyncio.run(go())["hostname"] == f"u-{hashlib.sha256(raw).hexdigest()[:32]}.ox.15ch.uk"


def test_relay_rate_limiter() -> None:
    lim = SlidingWindowLimiter(max_events=2, window_s=10.0)
    assert lim.allow("k1", now=100.0) is True
    assert lim.allow("k1", now=101.0) is True
    assert lim.allow("k1", now=102.0) is False
    assert lim.allow("k1", now=111.0) is True


# ---------------------------------------------------------------------------
# Regression tests: cert store concurrency, ACME persistence, relay input hardening
# ---------------------------------------------------------------------------


class _FakeResp:
    def __init__(self, status: int, text: str = "") -> None:
        self.status = status
        self._text = text
        self.headers: dict[str, str] = {}

    async def text(self) -> str:
        return self._text

    async def json(self):
        return json.loads(self._text)

    async def __aenter__(self) -> "_FakeResp":
        return self

    async def __aexit__(self, *_exc) -> bool:
        return False


class _FakeSession:
    """Serves queued responses to session.get()/post() in order."""

    def __init__(self, *responses: _FakeResp) -> None:
        self._queue = list(responses)

    def get(self, *_args, **_kwargs) -> _FakeResp:
        return self._queue.pop(0)

    def post(self, *_args, **_kwargs) -> _FakeResp:
        return self._queue.pop(0)


class _MemoryStore:
    def __init__(self, load_delay: float = 0.0) -> None:
        self.data: dict | None = None
        self.saves = 0
        self.fail_next_save = False
        self._load_delay = load_delay

    async def async_load(self) -> dict | None:
        if self._load_delay:
            await asyncio.sleep(self._load_delay)
        return self.data

    async def async_save(self, data: dict) -> None:
        if self.fail_next_save:
            self.fail_next_save = False
            raise OSError("disk full")
        self.saves += 1
        self.data = dict(data)


def test_cert_store_concurrent_first_load_generates_a_single_ca(monkeypatch) -> None:
    calls: list[int] = []
    real = certs_mod._generate_local_device_ca

    def counting():
        calls.append(1)
        return real()

    monkeypatch.setattr(certs_mod, "_generate_local_device_ca", counting)

    async def run() -> tuple[_MemoryStore, OpenixCertStore]:
        store = _MemoryStore(load_delay=0.05)
        certs = OpenixCertStore(store)
        await asyncio.gather(*(certs.async_load() for _ in range(4)))
        return store, certs

    store, certs = asyncio.run(run())
    # Two CAs would orphan every purifier paired against the discarded one.
    assert len(calls) == 1
    assert store.saves == 1
    assert store.data["device_ca_cert_pem"] == certs._data["device_ca_cert_pem"]


def test_cert_store_failed_first_save_is_not_treated_as_loaded() -> None:
    async def run() -> None:
        store = _MemoryStore()
        store.fail_next_save = True
        certs = OpenixCertStore(store)
        with pytest.raises(OSError):
            await certs.async_load()
        assert certs._loaded is False  # never run on a CA that was not persisted
        await certs.async_load()
        assert certs._loaded is True
        assert store.data["device_ca_key_pem"]

    asyncio.run(run())


def test_concurrent_renewals_never_overlap() -> None:
    async def run() -> int:
        certs = OpenixCertStore(_MemoryStore())
        await certs.async_load()
        active = peak = 0

        async def fake_provision(_session, _url) -> None:
            nonlocal active, peak
            active += 1
            peak = max(peak, active)
            await asyncio.sleep(0.02)
            active -= 1

        certs.async_provision_relay = fake_provision  # type: ignore[method-assign]
        await asyncio.gather(
            certs.async_renew_if_needed(None, force=True),
            certs.async_renew_if_needed(None, force=True),
        )
        return peak

    assert asyncio.run(run()) == 1


def test_acme_account_is_saved_before_the_order_so_a_retry_reuses_it(monkeypatch) -> None:
    registrations: list[str | None] = []

    class FakeAcme:
        def __init__(self, _session, _directory, _account_key, account_url=None, **_kw) -> None:
            self.account_url = account_url

        async def ensure_account(self, *, eab_kid=None, eab_hmac=None) -> str:
            if not self.account_url:
                registrations.append(eab_kid)
                self.account_url = "https://acme.example/acct/1"
            return self.account_url

        async def issue_certificate(self, *_args, **_kwargs):
            raise CertProvisionError("pending", error_code="acme_domain_pending")

    monkeypatch.setattr(certs_mod, "AwsAcmeClient", FakeAcme)

    async def run() -> _MemoryStore:
        store = _MemoryStore()
        certs = OpenixCertStore(store)
        for extra in ({"eab_kid": "kid", "eab_hmac": "bWFj"}, {}):
            with pytest.raises(CertProvisionError):
                await certs.async_provision_aws_acme(
                    None, "u-1.ox.example", "https://acme.example/dir", **extra
                )
        return store

    store = asyncio.run(run())
    # AWS EAB credentials are single-use: the retry must not need to register again.
    assert registrations == ["kid"]
    assert store.data["acme_account_url"] == "https://acme.example/acct/1"
    assert store.data["acme_account_key_pem"]


def test_acme_directory_and_eab_errors_are_clean_provision_errors() -> None:
    key = certs_mod.generate_account_key()
    not_a_directory = AwsAcmeClient(
        _FakeSession(_FakeResp(200, '{"hello": "world"}')), "https://acme.example/dir", key
    )
    with pytest.raises(CertProvisionError) as exc:
        asyncio.run(not_a_directory._get_directory())
    assert exc.value.error_code == "acme_error"

    directory = json.dumps({"newNonce": "n", "newAccount": "a", "newOrder": "o"})
    bad_eab = AwsAcmeClient(_FakeSession(_FakeResp(200, directory)), "https://acme.example/dir", key)
    with pytest.raises(CertProvisionError) as exc2:
        asyncio.run(bad_eab.ensure_account(eab_kid="kid", eab_hmac="a"))  # not valid base64url
    assert exc2.value.error_code == "acme_auth_failed"


@pytest.mark.parametrize(
    "hostname_body", ["[]", '{"base_domain": "ox.example"}', '{"hostname": "  "}']
)
def test_relay_client_rejects_malformed_hostname_response(hostname_body: str) -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    session = _FakeSession(_FakeResp(200, hostname_body))
    with pytest.raises(CertProvisionError) as exc:
        asyncio.run(request_relay_certificate(session, "https://relay.example", id_key, srv_key))
    assert exc.value.error_code == "relay_error"


def test_relay_client_rejects_issue_response_without_chain() -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    session = _FakeSession(
        _FakeResp(200, '{"hostname": "u-abc123abc123.ox.example"}'),
        _FakeResp(200, '{"ok": true}'),
    )
    with pytest.raises(CertProvisionError) as exc:
        asyncio.run(request_relay_certificate(session, "https://relay.example", id_key, srv_key))
    assert exc.value.error_code == "relay_error"


def _relay_identity() -> tuple[ed25519.Ed25519PrivateKey, str]:
    id_key = ed25519.Ed25519PrivateKey.generate()
    raw_pub = id_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return id_key, derive_hostname(raw_pub, "ox.15ch.uk")


def _signed_issue(id_key: ed25519.Ed25519PrivateKey, csr: x509.CertificateSigningRequest) -> dict:
    raw_pub = id_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    ts = int(time.time())
    der = csr.public_bytes(serialization.Encoding.DER)
    msg = f"openix-issue:{ts}:{hashlib.sha256(der).hexdigest()}".encode("ascii")
    return {
        "public_key_b64": b64u(raw_pub),
        "timestamp": ts,
        "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        "signature_b64": b64u(id_key.sign(msg)),
    }


def _csr(host: str, sans: list[x509.GeneralName], cns: list[str] | None = None):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn) for cn in (cns or [host])])
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(name)
        .add_extension(x509.SubjectAlternativeName(sans), critical=False)
        .sign(key, hashes.SHA256())
    )


@pytest.mark.parametrize(
    "extra",
    [x509.RFC822Name("ops@example.com"), x509.UniformResourceIdentifier("https://example.com/")],
)
def test_relay_rejects_csr_with_extra_non_dns_san(extra: x509.GeneralName) -> None:
    id_key, host = _relay_identity()
    body = _signed_issue(id_key, _csr(host, [x509.DNSName(host), extra]))
    with pytest.raises(ValueError, match="SAN must contain only"):
        verify_signed_csr(**body, base_domain="ox.15ch.uk")


def test_relay_rejects_csr_when_any_common_name_is_foreign() -> None:
    id_key, host = _relay_identity()
    body = _signed_issue(id_key, _csr(host, [x509.DNSName(host)], cns=[host, "evil.example.com"]))
    with pytest.raises(ValueError, match="Common Name"):
        verify_signed_csr(**body, base_domain="ox.15ch.uk")


def test_relay_client_ip_ignores_client_supplied_forwarded_hops() -> None:
    def req(remote: str, **headers: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(remote=remote, headers=headers)

    trusted = {"127.0.0.1"}
    # The proxy appended the real peer on the right; the left entry is attacker-chosen.
    spoofed = req("127.0.0.1", **{"X-Forwarded-For": "6.6.6.6, 203.0.113.9"})
    assert _client_ip(spoofed, trusted) == "203.0.113.9"
    assert _client_ip(
        req("127.0.0.1", **{"CF-Connecting-IP": "203.0.113.9"}), trusted, client_ip_header="CF-Connecting-IP"
    ) == "203.0.113.9"
    # A direct (untrusted) peer cannot pick its own identity with headers.
    assert _client_ip(req("198.51.100.4", **{"X-Forwarded-For": "6.6.6.6"}), trusted) == "198.51.100.4"


def _req(remote: str, **headers: str) -> types.SimpleNamespace:
    return types.SimpleNamespace(remote=remote, headers=headers)


def test_relay_client_ip_trusts_proxies_given_as_cidr_networks() -> None:
    # Behind the shipped docker-compose the container sees the Docker bridge gateway, not loopback.
    assert _client_ip(_req("172.18.0.1", **{"X-Forwarded-For": "203.0.113.9"}), {"172.16.0.0/12"}) == "203.0.113.9"
    assert _client_ip(
        _req("172.18.0.1", **{"X-Forwarded-For": "6.6.6.6, 203.0.113.9, 172.18.0.5"}), {"172.16.0.0/12"}
    ) == "203.0.113.9"
    assert _client_ip(_req("2001:db8::7", **{"X-Forwarded-For": "203.0.113.9"}), {"2001:db8::/32"}) == "203.0.113.9"


def test_relay_client_ip_header_is_ignored_unless_explicitly_enabled() -> None:
    trusted = {"127.0.0.1"}
    # A proxy that is not Cloudflare passes a client-set CF-Connecting-IP straight through.
    assert _client_ip(_req("127.0.0.1", **{"CF-Connecting-IP": "6.6.6.6"}), trusted) == "127.0.0.1"
    assert _client_ip(
        _req("127.0.0.1", **{"CF-Connecting-IP": "6.6.6.6", "X-Forwarded-For": "203.0.113.9"}), trusted
    ) == "203.0.113.9"
    # Enabled, it is still believed only from a trusted proxy.
    enabled = {"client_ip_header": "CF-Connecting-IP"}
    assert _client_ip(_req("198.51.100.4", **{"CF-Connecting-IP": "6.6.6.6"}), trusted, **enabled) == "198.51.100.4"


def test_relay_client_ip_values_that_are_not_ips_fall_back_to_the_peer() -> None:
    trusted = {"127.0.0.1"}
    assert _client_ip(_req("127.0.0.1", **{"X-Forwarded-For": "not-an-ip"}), trusted) == "127.0.0.1"
    assert _client_ip(
        _req("127.0.0.1", **{"CF-Connecting-IP": "junk"}), trusted, client_ip_header="CF-Connecting-IP"
    ) == "127.0.0.1"


def test_relay_trusted_proxies_and_client_ip_header_come_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("OPENIX_TRUSTED_PROXIES", raising=False)
    monkeypatch.delenv("OPENIX_CLIENT_IP_HEADER", raising=False)
    default = RelayState()
    assert default.trusted_proxies == {"127.0.0.1", "::1"}
    assert default.client_ip_header == ""
    monkeypatch.setenv("OPENIX_TRUSTED_PROXIES", " 172.16.0.0/12 , ::1 ")
    monkeypatch.setenv("OPENIX_CLIENT_IP_HEADER", "CF-Connecting-IP")
    custom = RelayState()
    assert custom.trusted_proxies == {"172.16.0.0/12", "::1"}
    assert custom.client_ip_header == "CF-Connecting-IP"
    monkeypatch.setenv("OPENIX_TRUSTED_PROXIES", "proxy.local")
    with pytest.raises(ValueError, match="OPENIX_TRUSTED_PROXIES"):
        RelayState()


class _StubRelay:
    """The slice of RelayState that the HTTP handlers use."""

    base_domain = "ox.15ch.uk"
    directory_url = "https://acme.invalid/directory"
    trusted_proxies = {"127.0.0.1"}
    client_ip_header = ""
    install_id_hex_len = 12
    _account_url = "https://acme.invalid/acct/1"

    def __init__(self, issue_error: BaseException | None = None) -> None:
        self.ip_limiter = SlidingWindowLimiter(max_events=100, window_s=60.0)
        self.install_limiter = SlidingWindowLimiter(max_events=100, window_s=60.0)
        self.global_limiter = SlidingWindowLimiter(max_events=100, window_s=60.0)
        self._issue_error = issue_error

    async def startup(self, _app) -> None:
        return None

    async def shutdown(self, _app) -> None:
        return None

    async def issue(self, _hostname: str, _csr_der: bytes) -> dict:
        assert self._issue_error is not None
        raise self._issue_error


class _IssuingRelay(_StubRelay):
    """A stub whose upstream issuance always succeeds."""

    async def issue(self, hostname: str, _csr_der: bytes) -> dict:
        return {"hostname": hostname, "fullchain_pem": "-----BEGIN CERTIFICATE-----\n", "not_after": "later"}


async def _post_issue(relay: _StubRelay, payload: str) -> int:
    async with TestClient(TestServer(create_app(relay))) as client:  # type: ignore[arg-type]
        resp = await client.post(
            "/v1/issue", data=payload, headers={"Content-Type": "application/json"}
        )
        return resp.status


def test_relay_issue_rejects_non_finite_timestamp_with_400() -> None:
    payload = '{"public_key_b64":"x","timestamp":1e999,"csr_pem":"x","signature_b64":"x"}'
    assert asyncio.run(_post_issue(_StubRelay(), payload)) == 400


def test_relay_issue_reports_acme_timeout_as_502() -> None:
    id_key, host = _relay_identity()
    body = _signed_issue(id_key, _csr(host, [x509.DNSName(host)]))
    status = asyncio.run(_post_issue(_StubRelay(asyncio.TimeoutError()), json.dumps(body)))
    assert status == 502


def test_relay_rate_key_groups_ipv6_by_64_and_unwraps_ipv4_mapped() -> None:
    assert _rate_key("2001:db8:1:2::1") == _rate_key("2001:DB8:1:2:ffff:ffff:ffff:ffff")
    assert _rate_key("2001:db8:1:2::1") != _rate_key("2001:db8:1:3::1")
    assert _rate_key("::ffff:203.0.113.9") == _rate_key("203.0.113.9") == "203.0.113.9"
    assert _rate_key("203.0.113.9") != _rate_key("203.0.113.10")
    # Junk never mints a fresh bucket: every unparsable value lands in the same one.
    assert _rate_key("not-an-ip") == _rate_key("") == _rate_key("fe80::1%eth0%") == "unparsable"


def test_relay_global_ceiling_env_defaults_to_500_and_rejects_junk(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("OPENIX_RATE_GLOBAL_DAY", raising=False)
    assert RelayState().global_limiter._max == 500
    monkeypatch.setenv("OPENIX_RATE_GLOBAL_DAY", "0")
    assert RelayState().global_limiter._max == 0  # documented: 0 pauses issuance
    for junk in ("-1", "lots"):
        monkeypatch.setenv("OPENIX_RATE_GLOBAL_DAY", junk)
        with pytest.raises(ValueError, match="OPENIX_RATE_GLOBAL_DAY"):
            RelayState()


async def _post_issues(relay: _StubRelay, calls: list[tuple[str, dict[str, str]]]) -> list[tuple[int, dict]]:
    """POST each (payload, extra headers) in order to one app; return (status, json body) per call."""
    out: list[tuple[int, dict]] = []
    async with TestClient(TestServer(create_app(relay))) as client:  # type: ignore[arg-type]
        for payload, headers in calls:
            resp = await client.post(
                "/v1/issue", data=payload, headers={"Content-Type": "application/json", **headers}
            )
            out.append((resp.status, await resp.json()))
    return out


def test_relay_ip_limit_covers_a_whole_ipv6_64() -> None:
    relay = _StubRelay()
    relay.ip_limiter = SlidingWindowLimiter(max_events=1, window_s=60.0)
    junk = "{}"
    results = asyncio.run(
        _post_issues(
            relay,
            [
                (junk, {"X-Forwarded-For": "2001:db8:1:2::1"}),
                (junk, {"X-Forwarded-For": "2001:db8:1:2:ffff::9"}),  # same /64: same subscriber
                (junk, {"X-Forwarded-For": "2001:db8:1:3::1"}),  # different /64
            ],
        )
    )
    assert [status for status, _ in results] == [400, 429, 400]


def test_relay_global_daily_ceiling_is_a_generic_429_and_ignores_rejected_requests() -> None:
    relay = _IssuingRelay()
    relay.global_limiter = SlidingWindowLimiter(max_events=1, window_s=86400.0)
    id_a, host_a = _relay_identity()
    id_b, host_b = _relay_identity()
    good_a = _signed_issue(id_a, _csr(host_a, [x509.DNSName(host_a)]))
    good_b = _signed_issue(id_b, _csr(host_b, [x509.DNSName(host_b)]))
    forged = {**good_a, "signature_b64": b64u(bytes(64))}
    results = asyncio.run(
        _post_issues(relay, [(json.dumps(forged), {}), (json.dumps(good_a), {}), (json.dumps(good_b), {})])
    )
    assert [status for status, _ in results] == [400, 200, 429]
    assert "installation" not in results[2][1]["error"] and "IP" not in results[2][1]["error"]


def test_relay_reserves_allowances_before_acme_and_never_refunds_them() -> None:
    """A failing upstream must not be hammerable for free; a refused (429) request reserves nothing."""
    relay = _StubRelay(AcmeError("upstream down"))
    relay.install_limiter = SlidingWindowLimiter(max_events=1, window_s=86400.0)
    relay.global_limiter = SlidingWindowLimiter(max_events=5, window_s=86400.0)
    id_a, host_a = _relay_identity()
    good = json.dumps(_signed_issue(id_a, _csr(host_a, [x509.DNSName(host_a)])))
    results = asyncio.run(_post_issues(relay, [(good, {}), (good, {}), (good, {})]))
    assert [status for status, _ in results] == [502, 429, 429]
    assert relay.global_limiter.count("all") == 1


def test_relay_warns_the_operator_once_near_and_once_at_the_global_ceiling(
    caplog: pytest.LogCaptureFixture,
) -> None:
    relay = _IssuingRelay()
    relay.global_limiter = SlidingWindowLimiter(max_events=5, window_s=86400.0)
    id_a, host_a = _relay_identity()
    good = json.dumps(_signed_issue(id_a, _csr(host_a, [x509.DNSName(host_a)])))
    with caplog.at_level("WARNING", logger="openix.relay"):
        results = asyncio.run(_post_issues(relay, [(good, {})] * 7))
    assert [status for status, _ in results] == [200] * 5 + [429, 429]
    messages = [r.getMessage() for r in caplog.records]
    assert sum("80%" in m for m in messages) == 1, messages
    assert sum("ceiling reached" in m for m in messages) == 1, messages


def test_relay_forged_signature_cannot_burn_another_installations_bucket() -> None:
    relay = _StubRelay(AcmeError("upstream down"))
    relay.install_limiter = SlidingWindowLimiter(max_events=1, window_s=86400.0)
    id_a, host_a = _relay_identity()
    good = _signed_issue(id_a, _csr(host_a, [x509.DNSName(host_a)]))
    forged = json.dumps({**good, "signature_b64": b64u(bytes(64))})
    results = asyncio.run(_post_issues(relay, [(forged, {}), (forged, {}), (json.dumps(good), {})]))
    assert [status for status, _ in results] == [400, 400, 502]


@pytest.mark.parametrize(
    ("error", "status"),
    [
        (AcmeError('ACME newOrder failed (403): {"detail": "account 7731 is suspended: SECRET-UPSTREAM"}'), 502),
        (RuntimeError("SECRET-UPSTREAM internal state"), 500),
    ],
    ids=["acme-error", "unexpected"],
)
def test_relay_issue_failures_hide_upstream_detail_behind_a_correlation_id(
    caplog: pytest.LogCaptureFixture, error: BaseException, status: int
) -> None:
    id_key, host = _relay_identity()
    body = json.dumps(_signed_issue(id_key, _csr(host, [x509.DNSName(host)])))
    with caplog.at_level("WARNING", logger="openix.relay"):
        [(got_status, payload)] = asyncio.run(_post_issues(_StubRelay(error), [(body, {})]))
    assert got_status == status
    assert "SECRET-UPSTREAM" not in json.dumps(payload)
    ref = payload["ref"]
    assert len(ref) == 16 and ref in payload["error"]
    logged = "\n".join(r.getMessage() + (r.exc_text or "") for r in caplog.records)
    assert ref in logged and "SECRET-UPSTREAM" in logged


def test_relay_private_files_are_0600_and_replaced_atomically(tmp_path: Path) -> None:
    target = tmp_path / "account.key"
    _write_private_file(target, "one")
    _write_private_file(target, "two")
    assert target.read_text(encoding="utf-8") == "two"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert [p.name for p in tmp_path.iterdir()] == ["account.key"]


# Malformed CSRs: cryptography raises exception types that are not ValueError for some inputs
# (verified 2026-12-18 against cryptography 51.0.1). The relay must answer an anonymous caller
# with 400, not an aiohttp 500 and a logged traceback.

_OID_RSA_ENCRYPTION = bytes.fromhex("06092a864886f70d010101")
_OID_UNKNOWN_KEY_ALG = bytes.fromhex("06092a864886f70d010163")  # 1.2.840.113549.1.1.99
_OID_SAN = bytes.fromhex("0603551d11")
_OID_IAN = bytes.fromhex("0603551d12")


def _der_element_end(data: bytes, offset: int) -> int:
    """Offset just past the DER element starting at offset (definite lengths only)."""
    first_len = data[offset + 1]
    if first_len < 0x80:
        return offset + 2 + first_len
    n = first_len & 0x7F
    length = int.from_bytes(data[offset + 2 : offset + 2 + n], "big")
    return offset + 2 + n + length


def _patch_and_resign_csr(csr: x509.CertificateSigningRequest, key: rsa.RSAPrivateKey, old: bytes, new: bytes) -> bytes:
    """Replace bytes inside the CSR's signed body (same length) and sign it again with key.

    cryptography refuses to build these CSRs itself, but a caller can hand-craft them, and with
    a valid self-signature they get past the is_signature_valid check to the extension reads.
    """
    from cryptography.hazmat.primitives.asymmetric import padding

    assert len(old) == len(new)
    der = csr.public_bytes(serialization.Encoding.DER)
    outer_header = 2 + (der[1] & 0x7F if der[1] >= 0x80 else 0)
    tbs_end = _der_element_end(der, outer_header)
    tbs = der[outer_header:tbs_end]
    assert tbs.count(old) == 1
    patched = tbs.replace(old, new)
    signature = key.sign(patched, padding.PKCS1v15(), hashes.SHA256())
    assert len(signature) == 256 and der.endswith(csr.signature)
    return der[:outer_header] + patched + der[tbs_end : len(der) - 256] + signature


def _signed_issue_der(id_key: ed25519.Ed25519PrivateKey, der: bytes) -> dict:
    """Like _signed_issue, for a CSR given as raw DER that cryptography would not build."""
    import base64
    import textwrap

    raw_pub = id_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ts = int(time.time())
    msg = f"openix-issue:{ts}:{hashlib.sha256(der).hexdigest()}".encode("ascii")
    body = "\n".join(textwrap.wrap(base64.b64encode(der).decode("ascii"), 64))
    return {
        "public_key_b64": b64u(raw_pub),
        "timestamp": ts,
        "csr_pem": f"-----BEGIN CERTIFICATE REQUEST-----\n{body}\n-----END CERTIFICATE REQUEST-----\n",
        "signature_b64": b64u(id_key.sign(msg)),
    }


def _malformed_csr_der(kind: str, host: str) -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    builder = x509.CertificateSigningRequestBuilder().subject_name(name)
    builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
    if kind == "unknown-key-algorithm":
        # is_signature_valid and public_key() raise cryptography UnsupportedAlgorithm.
        der = builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        assert der.count(_OID_RSA_ENCRYPTION) == 1
        return der.replace(_OID_RSA_ENCRYPTION, _OID_UNKNOWN_KEY_ALG)
    if kind == "duplicate-san-extension":
        # Reading the extensions raises x509.DuplicateExtension.
        csr = builder.add_extension(x509.IssuerAlternativeName([x509.DNSName(host)]), critical=False).sign(
            key, hashes.SHA256()
        )
        return _patch_and_resign_csr(csr, key, _OID_IAN, _OID_SAN)
    if kind == "x400-address-san":
        # A constructed [3] GeneralName (x400Address) raises x509.UnsupportedGeneralNameType.
        csr = builder.sign(key, hashes.SHA256())
        dns_entry = bytes([0x82, len(host)]) + host.encode("ascii")
        return _patch_and_resign_csr(csr, key, dns_entry, bytes([0xA3, len(host)]) + host.encode("ascii"))
    raise AssertionError(kind)


@pytest.mark.parametrize("kind", ["unknown-key-algorithm", "duplicate-san-extension", "x400-address-san"])
def test_relay_answers_400_json_not_500_for_csrs_that_cryptography_cannot_parse(kind: str) -> None:
    id_key, host = _relay_identity()
    body = json.dumps(_signed_issue_der(id_key, _malformed_csr_der(kind, host)))
    [(status, payload)] = asyncio.run(_post_issues(_IssuingRelay(), [(body, {})]))
    assert status == 400
    assert isinstance(payload["error"], str) and payload["error"]


# OPENIX_ACCESS_KEY: the Docker relay gates requests exactly like the Worker (relay/worker/src/index.js):
# everything except GET /health needs X-Openix-Key, otherwise 401 {"error": "Unauthorized"}.


async def _gate_requests(calls: list[tuple[str, str, dict[str, str]]]) -> list[tuple[int, dict]]:
    """Send each (method, path, headers) to one app over a _IssuingRelay; return (status, json body)."""
    out: list[tuple[int, dict]] = []
    async with TestClient(TestServer(create_app(_IssuingRelay()))) as client:  # type: ignore[arg-type]
        for method, path, headers in calls:
            resp = await client.request(method, path, data="{}", headers={"Content-Type": "application/json", **headers})
            out.append((resp.status, await resp.json()))
    return out


_GATED_ROUTES = [("POST", "/v1/hostname"), ("POST", "/v1/issue")]


def test_relay_without_an_access_key_does_not_ask_for_x_openix_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OPENIX_ACCESS_KEY", raising=False)
    results = asyncio.run(_gate_requests([(m, p, {}) for m, p in _GATED_ROUTES] + [("GET", "/health", {})]))
    # 400: the empty body reaches the handler and is rejected there, not by a gate.
    assert [status for status, _ in results] == [400, 400, 200]


def test_relay_access_key_refuses_missing_or_wrong_x_openix_key_with_401_on_every_gated_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENIX_ACCESS_KEY", "operator-test-key")
    calls = [(m, p, h) for m, p in _GATED_ROUTES for h in ({}, {"X-Openix-Key": "wrong"}, {"X-Openix-Key": ""})]
    results = asyncio.run(_gate_requests(calls))
    assert results == [(401, {"error": "Unauthorized"})] * len(calls)


def test_relay_access_key_lets_the_right_x_openix_key_through_and_leaves_health_open(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENIX_ACCESS_KEY", "operator-test-key")
    right = {"X-Openix-Key": "operator-test-key"}
    results = asyncio.run(_gate_requests([(m, p, right) for m, p in _GATED_ROUTES] + [("GET", "/health", {})]))
    assert [status for status, _ in results] == [400, 400, 200]
    assert results[2][1]["ok"] is True


def test_relay_access_key_is_never_logged(monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture) -> None:
    monkeypatch.setenv("OPENIX_ACCESS_KEY", "operator-test-key")
    with caplog.at_level("DEBUG"):
        asyncio.run(
            _gate_requests(
                [("POST", "/v1/issue", {"X-Openix-Key": "caller-guess"}), ("POST", "/v1/issue", {"X-Openix-Key": "operator-test-key"})]
            )
        )
    logged = "\n".join(r.getMessage() for r in caplog.records)
    assert "operator-test-key" not in logged and "caller-guess" not in logged


def test_relay_startup_exits_with_one_readable_message_when_the_account_key_cannot_be_written(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """A fresh Docker host creates ./data root-owned, so the uid-10001 container cannot write there.

    The tests run as root (chmod would not stop them), so a key path under a missing directory stands
    in for the unwritable data directory: both fail os.open with an OSError.
    """
    monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("OPENIX_ACME_DIRECTORY", "https://acme.invalid/directory")
    monkeypatch.setenv("OPENIX_ACME_ACCOUNT_KEY_PATH", str(tmp_path / "missing" / "account.key"))
    state = RelayState()

    async def start() -> None:
        try:
            await state.startup(None)  # type: ignore[arg-type]
        finally:
            await state.shutdown(None)  # type: ignore[arg-type]

    with caplog.at_level("ERROR", logger="openix.relay"), pytest.raises(SystemExit) as exc:
        asyncio.run(start())
    assert exc.value.code == 1
    [record] = [r for r in caplog.records if r.name == "openix.relay"]
    message = record.getMessage()
    assert str(tmp_path / "missing" / "account.key") in message
    assert "10001" in message and str(tmp_path) in message
    assert record.exc_info is None
