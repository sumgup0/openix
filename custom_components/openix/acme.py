"""Pure-Python RFC 8555 ACMEv2 and Openix Relay certificate clients.

Zero external dependencies beyond Home Assistant's bundled `aiohttp` and `cryptography`.
Validates that every issued or supplied certificate satisfies the stock Winix C545
(WFM60-SFP201) TLS 1.2 requirements:
- RSA 2048 leaf key
- KeyUsage includes key_encipherment (static RSA key exchange)
- SAN includes the exact broker hostname
- Chains to Amazon Root CA 1
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
import json
import random
import re
import time
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding as rsa_padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

AMAZON_ROOT_CA_1_SHA256 = (
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e"
)
AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256 = (
    "87dcd4dc74640a322cd205552506d1be64f12596258096544986b4850bc72706"
)


class CertProvisionError(Exception):
    """Raised when obtaining or validating a broker certificate fails."""

    def __init__(self, message: str, *, error_code: str = "cert_error") -> None:
        super().__init__(message)
        self.error_code = error_code


def b64u(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode URL-safe base64 with or without padding."""
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_account_key() -> ec.EllipticCurvePrivateKey:
    """Generate a P-256 ACME account key."""
    return ec.generate_private_key(ec.SECP256R1())


def dump_private_key_pem(key: Any, *, pkcs1: bool = False) -> str:
    """Serialize a private key to unencrypted PEM."""
    fmt = (
        serialization.PrivateFormat.TraditionalOpenSSL
        if pkcs1
        else serialization.PrivateFormat.PKCS8
    )
    pem: str = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=fmt,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")
    return pem


def load_private_key_pem(pem: str) -> Any:
    """Load an unencrypted private key from PEM."""
    return serialization.load_pem_private_key(pem.encode("ascii"), password=None)


def build_rsa_csr(server_key: rsa.RSAPrivateKey, hostname: str) -> x509.CertificateSigningRequest:
    """Build a PKCS#10 CSR with CN and DNS SAN set to hostname."""
    host = hostname.strip().lower()
    return (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, host)]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(server_key, hashes.SHA256())
    )


# The relay operator picks how many hex digits of sha256(pubkey) go into the hostname label
# (OPENIX_INSTALL_ID_HEX_LEN, 12..61; 12 by default). The client
# accepts any length in that range and still requires the label to be a prefix of its own digest.
RELAY_INSTALL_ID_HEX_LEN_MIN = 12
RELAY_INSTALL_ID_HEX_LEN_MAX = 61  # "u-" + 61 hex = 63, the DNS label limit
_RELAY_LABEL_RE = re.compile(r"u-([0-9a-f]+)")
_DNS_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# The relay hostname becomes the CSR Common Name, which X.509 caps at 64 characters
# (RFC 5280 ub-common-name); a longer DNS name is valid but cannot be put into a CSR.
CERT_COMMON_NAME_MAX_LEN = 64
# A private relay (Worker OPENIX_ACCESS_KEY) answers 401 to every request without this header.
RELAY_ACCESS_KEY_HEADER = "X-Openix-Key"
_RELAY_UNAUTHORIZED_MESSAGE = (
    "Certificate relay refused the request (HTTP 401): it requires an access key, "
    "or the configured access key is wrong."
)


def derive_relay_hostname(raw_pubkey: bytes, base_domain: str, hex_len: int = 12) -> str:
    """Derive deterministic u-<hex_len hex>.<base_domain> from raw 32-byte Ed25519 pubkey."""
    install_id = hashlib.sha256(raw_pubkey).hexdigest()[:hex_len]
    return f"u-{install_id}.{base_domain.strip('.').lower()}"


def _is_dns_hostname(host: str) -> bool:
    """A multi-label LDH hostname (no wildcards, paths, spaces or empty labels)."""
    labels = host.split(".")
    return len(host) <= 253 and len(labels) >= 2 and all(_DNS_LABEL_RE.fullmatch(lbl) for lbl in labels)


def validate_c545_chain(
    fullchain_pem: str,
    expected_hostname: str,
    *,
    private_key_pem: str | None = None,
) -> tuple[datetime, datetime]:
    """Validate that a certificate chain works with stock Winix C545 firmware.

    Raises CertProvisionError with an actionable message and error_code on any issue.
    Returns (not_before_utc, not_after_utc).
    """
    try:
        certs = x509.load_pem_x509_certificates(fullchain_pem.encode("ascii"))
    except Exception as err:  # noqa: BLE001
        raise CertProvisionError(
            f"Could not parse certificate PEM: {err}", error_code="invalid_cert_pem"
        ) from err

    if not certs:
        raise CertProvisionError("Certificate PEM is empty", error_code="invalid_cert_pem")

    leaf = certs[0]
    pub = leaf.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 2048:
        raise CertProvisionError(
            "Winix C545 requires an RSA 2048 certificate (ECDSA and other key sizes fail on stock firmware).",
            error_code="cert_not_rsa2048",
        )

    if private_key_pem is not None:
        try:
            priv = load_private_key_pem(private_key_pem)
        except Exception as err:  # noqa: BLE001
            raise CertProvisionError(
                f"Could not parse private key PEM: {err}", error_code="invalid_key_pem"
            ) from err
        if not isinstance(priv, rsa.RSAPrivateKey):
            raise CertProvisionError(
                "Private key must be an RSA 2048 key.", error_code="key_mismatch"
            )
        if priv.public_key().public_numbers() != pub.public_numbers():
            raise CertProvisionError(
                "Private key does not match the leaf certificate.", error_code="key_mismatch"
            )

    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_encipherment:
            raise CertProvisionError(
                "Certificate lacks 'Key Encipherment' usage required for Winix C545 TLS 1.2.",
                error_code="cert_no_key_encipherment",
            )
    except x509.ExtensionNotFound as err:
        raise CertProvisionError(
            "Certificate is missing the KeyUsage extension.", error_code="cert_no_key_encipherment"
        ) from err

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound as err:
        raise CertProvisionError(
            "Certificate is missing a Subject Alternative Name (DNS).",
            error_code="cert_hostname_mismatch",
        ) from err

    host = expected_hostname.strip().lower()
    if host not in dns_names:
        raise CertProvisionError(
            f"Certificate SANs ({', '.join(dns_names)}) do not match broker hostname '{host}'.",
            error_code="cert_hostname_mismatch",
        )

    has_amazon_root = any(
        c.fingerprint(hashes.SHA256()).hex()
        in (AMAZON_ROOT_CA_1_SHA256, AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256)
        for c in certs
    )
    if not has_amazon_root:
        for c in certs:
            if c.issuer == c.subject:
                continue
            issuer_cns = [
                attr.value for attr in c.issuer.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
            ]
            issuer_orgs = [
                attr.value for attr in c.issuer.get_attributes_for_oid(x509.oid.NameOID.ORGANIZATION_NAME)
            ]
            if issuer_cns == ["Amazon Root CA 1"] and issuer_orgs == ["Amazon"]:
                has_amazon_root = True
                break

    if not has_amazon_root:
        top_issuer = certs[-1].issuer.rfc4514_string()
        raise CertProvisionError(
            f"Certificate issuer ({top_issuer}) does not chain to Amazon Root CA 1. "
            "Stock Winix C545 firmware rejects Let's Encrypt and self-signed server certificates; "
            "use Quick Setup or AWS ACM Public ACME.",
            error_code="cert_not_amazon_root",
        )

    not_before = getattr(leaf, "not_valid_before_utc", None) or leaf.not_valid_before.replace(
        tzinfo=timezone.utc
    )
    not_after = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after.replace(
        tzinfo=timezone.utc
    )
    if not_after <= datetime.now(timezone.utc):
        raise CertProvisionError(
            f"Certificate expired on {not_after.isoformat()}.", error_code="cert_expired"
        )
    return not_before, not_after


@dataclass
class IssuedCertResult:
    """Result from either the Openix relay or direct AWS ACM Public ACME."""

    hostname: str
    fullchain_pem: str
    not_before: datetime
    not_after: datetime
    account_url: str = ""


async def request_relay_certificate(
    session: aiohttp.ClientSession,
    relay_url: str,
    identity_key: ed25519.Ed25519PrivateKey,
    server_key: rsa.RSAPrivateKey,
    *,
    timeout_s: float = 95.0,
    access_key: str = "",
) -> IssuedCertResult:
    """Obtain an Amazon Root CA 1 certificate from an Openix stateless relay.

    The server RSA private key stays strictly local; only the signed CSR is sent.
    `access_key` (optional) goes only into the X-Openix-Key header of every relay request,
    never into a URL, log line or error message.
    """
    base = relay_url.rstrip("/")
    raw_pub = identity_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    pub_b64 = b64u(raw_pub)
    timeout = aiohttp.ClientTimeout(total=timeout_s)
    headers = {RELAY_ACCESS_KEY_HEADER: access_key} if access_key else None

    # Step 1: Ask relay for base_domain / assigned deterministic hostname
    try:
        async with session.post(
            f"{base}/v1/hostname",
            json={"public_key_b64": pub_b64},
            headers=headers,
            timeout=aiohttp.ClientTimeout(total=20.0),
        ) as resp:
            raw = await resp.text()
            if resp.status == 401:
                raise CertProvisionError(_RELAY_UNAUTHORIZED_MESSAGE, error_code="relay_unauthorized")
            if resp.status != 200:
                raise CertProvisionError(
                    f"Certificate relay returned HTTP {resp.status}: {raw[:300]}",
                    error_code="relay_error",
                )
            info = json.loads(raw)
    except CertProvisionError:
        raise
    except Exception as err:  # noqa: BLE001
        raise CertProvisionError(
            f"Could not reach certificate relay at {base}: {err}",
            error_code="relay_unreachable",
        ) from err

    if not isinstance(info, dict) or not str(info.get("hostname", "")).strip():
        raise CertProvisionError(
            f"Certificate relay at {base} returned an unexpected hostname response "
            "(is this really an Openix relay URL?)",
            error_code="relay_error",
        )
    hostname = str(info["hostname"]).strip().lower()
    base_domain = str(info.get("base_domain", "")).strip().lower()
    if not _is_dns_hostname(hostname):
        raise CertProvisionError(
            f"Certificate relay at {base} returned an invalid hostname '{hostname[:100]}'",
            error_code="relay_error",
        )
    if len(hostname) > CERT_COMMON_NAME_MAX_LEN:
        raise CertProvisionError(
            f"Certificate relay at {base} returned a hostname of {len(hostname)} characters, which is too "
            f"long for a certificate name (at most {CERT_COMMON_NAME_MAX_LEN})",
            error_code="relay_error",
        )
    if base_domain:
        # The label length tells us which prefix of our digest the relay used; a label outside
        # the allowed range is compared at the default length and so can never match.
        label = _RELAY_LABEL_RE.fullmatch(hostname.split(".", 1)[0])
        hex_len = len(label.group(1)) if label else RELAY_INSTALL_ID_HEX_LEN_MIN
        if not RELAY_INSTALL_ID_HEX_LEN_MIN <= hex_len <= RELAY_INSTALL_ID_HEX_LEN_MAX:
            hex_len = RELAY_INSTALL_ID_HEX_LEN_MIN
        expected = derive_relay_hostname(raw_pub, base_domain, hex_len)
        if hostname != expected:
            raise CertProvisionError(
                f"Relay returned unexpected hostname '{hostname}' (expected '{expected}')",
                error_code="relay_error",
            )

    # Step 2: Generate CSR locally and sign issuance request with Ed25519 identity key
    csr = build_rsa_csr(server_key, hostname)
    csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")
    csr_der = csr.public_bytes(serialization.Encoding.DER)
    ts = int(time.time())
    csr_hash = hashlib.sha256(csr_der).hexdigest()
    msg = f"openix-issue:{ts}:{csr_hash}".encode("ascii")
    sig_b64 = b64u(identity_key.sign(msg))

    try:
        async with session.post(
            f"{base}/v1/issue",
            json={
                "public_key_b64": pub_b64,
                "timestamp": ts,
                "csr_pem": csr_pem,
                "signature_b64": sig_b64,
            },
            headers=headers,
            timeout=timeout,
        ) as resp:
            raw = await resp.text()
            if resp.status == 401:
                raise CertProvisionError(_RELAY_UNAUTHORIZED_MESSAGE, error_code="relay_unauthorized")
            if resp.status == 429:
                raise CertProvisionError(
                    "Certificate relay rate limit reached. Try again later.",
                    error_code="relay_rate_limited",
                )
            if resp.status != 200:
                detail = raw[:300]
                try:
                    detail = json.loads(raw).get("error", detail)
                except Exception:  # noqa: BLE001
                    pass
                raise CertProvisionError(
                    f"Certificate relay could not issue certificate ({resp.status}): {detail}",
                    error_code="relay_error",
                )
            data = json.loads(raw)
    except CertProvisionError:
        raise
    except Exception as err:  # noqa: BLE001
        raise CertProvisionError(
            f"Certificate relay issuance failed: {err}",
            error_code="relay_unreachable",
        ) from err

    if not isinstance(data, dict) or not str(data.get("fullchain_pem", "")).strip():
        raise CertProvisionError(
            "Certificate relay response did not include a certificate chain.",
            error_code="relay_error",
        )
    fullchain_pem = str(data["fullchain_pem"]).strip() + "\n"
    not_before, not_after = validate_c545_chain(
        fullchain_pem,
        hostname,
        private_key_pem=dump_private_key_pem(server_key),
    )
    return IssuedCertResult(
        hostname=hostname,
        fullchain_pem=fullchain_pem,
        not_before=not_before,
        not_after=not_after,
    )


def _key_jwk(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> tuple[dict[str, str], str]:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        nums = key.public_key().public_numbers()
        if isinstance(key.curve, ec.SECP256R1):
            size, crv, alg = 32, "P-256", "ES256"
        elif isinstance(key.curve, ec.SECP384R1):
            size, crv, alg = 48, "P-384", "ES384"
        else:
            raise CertProvisionError(f"Unsupported ACME EC curve: {key.curve.name}")
        return (
            {
                "crv": crv,
                "kty": "EC",
                "x": b64u(nums.x.to_bytes(size, "big")),
                "y": b64u(nums.y.to_bytes(size, "big")),
            },
            alg,
        )
    rsa_nums = key.public_key().public_numbers()
    e_bytes = rsa_nums.e.to_bytes((rsa_nums.e.bit_length() + 7) // 8, "big")
    n_bytes = rsa_nums.n.to_bytes((rsa_nums.n.bit_length() + 7) // 8, "big")
    return ({"e": b64u(e_bytes), "kty": "RSA", "n": b64u(n_bytes)}, "RS256")


def _sign_jws(
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    protected: dict[str, Any],
    payload: dict[str, Any] | str,
) -> dict[str, str]:
    prot_b64 = b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
    pay_b64 = "" if payload == "" else b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")

    if isinstance(key, ec.EllipticCurvePrivateKey):
        hash_alg: hashes.HashAlgorithm
        if isinstance(key.curve, ec.SECP256R1):
            hash_alg, size = hashes.SHA256(), 32
        else:
            hash_alg, size = hashes.SHA384(), 48
        der_sig = key.sign(signing_input, ec.ECDSA(hash_alg))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    else:
        raw_sig = key.sign(signing_input, rsa_padding.PKCS1v15(), hashes.SHA256())

    return {"protected": prot_b64, "payload": pay_b64, "signature": b64u(raw_sig)}


def _build_eab(
    account_jwk: dict[str, str],
    new_account_url: str,
    eab_kid: str,
    eab_hmac_b64u: str,
) -> dict[str, str]:
    protected = {"alg": "HS256", "kid": eab_kid, "url": new_account_url}
    prot_b64 = b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64u(json.dumps(account_jwk, separators=(",", ":")).encode("utf-8"))
    hmac_key = b64u_decode(eab_hmac_b64u.strip())
    mac = hmac.new(hmac_key, f"{prot_b64}.{pay_b64}".encode("ascii"), hashlib.sha256).digest()
    return {"protected": prot_b64, "payload": pay_b64, "signature": b64u(mac)}


# AWS documents 0.2 FinalizeOrder requests per second (limits page read 2026-12-22), so two orders
# within seconds of each other can collide on a shared relay. Such a finalize is retried on the same
# order at most twice, and only while the wait ends within FINALIZE_RETRY_WINDOW_S of the first
# answer: the last retry then starts with at least 9 s of the shortest polling deadline (the Worker's
# 25 s) left, which has to cover both its own answer and signing.
# Keep in step with relay/acme_client.py and relay/worker/src/index.js.
FINALIZE_MAX_RETRIES = 2
FINALIZE_RETRY_WINDOW_S = 16.0
FINALIZE_RETRY_DEFAULT_S = 5.0
_ACME_RATE_LIMITED = b"urn:ietf:params:acme:error:rateLimited"
_SANE_RETRY_AFTER_RE = re.compile(r"[1-9]|10")  # whole seconds


def _is_rate_limited(status: int, body: bytes) -> bool:
    return status == 429 or (status >= 400 and _ACME_RATE_LIMITED in body)


def _finalize_retry_delay(headers: dict[str, str]) -> float:
    """Seconds to wait: Retry-After if it is 1 to 10 whole seconds, else the default, plus jitter."""
    value = next((v.strip() for k, v in headers.items() if k.lower() == "retry-after"), "")
    base = float(value) if _SANE_RETRY_AFTER_RE.fullmatch(value) else FINALIZE_RETRY_DEFAULT_S
    return base + random.uniform(0.5, 2.0)


class AwsAcmeClient:
    """Minimal async RFC 8555 ACMEv2 client for Bring-Your-Own AWS ACM Public ACME."""

    def __init__(
        self,
        session: aiohttp.ClientSession,
        directory_url: str,
        account_key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
        account_url: str | None = None,
        timeout_s: float = 30.0,
    ) -> None:
        self._session = session
        self._directory_url = directory_url.strip()
        self._account_key = account_key
        self.account_url = account_url
        self._timeout = aiohttp.ClientTimeout(total=timeout_s)
        self._directory: dict[str, Any] | None = None
        self._nonce: str | None = None

    async def _get_directory(self) -> dict[str, Any]:
        if self._directory is None:
            try:
                async with self._session.get(self._directory_url, timeout=self._timeout) as resp:
                    if resp.status != 200:
                        text = await resp.text()
                        raise CertProvisionError(
                            f"ACME directory failed ({resp.status}): {text[:300]}",
                            error_code="acme_error",
                        )
                    directory = await resp.json()
                    missing = [
                        key
                        for key in ("newNonce", "newAccount", "newOrder")
                        if not isinstance(directory, dict) or key not in directory
                    ]
                    if missing:
                        raise CertProvisionError(
                            f"{self._directory_url} is not an ACME directory "
                            f"(missing {', '.join(missing)}). Check the directory URL.",
                            error_code="acme_error",
                        )
                    self._directory = directory
            except CertProvisionError:
                raise
            except Exception as err:  # noqa: BLE001
                raise CertProvisionError(
                    f"Could not reach ACME directory {self._directory_url}: {err}",
                    error_code="acme_unreachable",
                ) from err
        return self._directory

    async def _get_nonce(self) -> str:
        if self._nonce:
            nonce = self._nonce
            self._nonce = None
            return nonce
        directory = await self._get_directory()
        try:
            async with self._session.head(directory["newNonce"], timeout=self._timeout) as resp:
                fresh = resp.headers.get("Replay-Nonce")
                if not fresh:
                    raise CertProvisionError("ACME server did not return Replay-Nonce", error_code="acme_error")
                return fresh
        except CertProvisionError:
            raise
        except Exception as err:  # noqa: BLE001
            raise CertProvisionError(
                f"Failed to get ACME Replay-Nonce: {err}", error_code="acme_unreachable"
            ) from err

    async def _post(
        self,
        url: str,
        payload: dict[str, Any] | str,
        *,
        use_jwk: bool = False,
    ) -> tuple[int, dict[str, str], bytes]:
        jwk, alg = _key_jwk(self._account_key)
        for attempt in range(3):
            nonce = await self._get_nonce()
            protected: dict[str, Any] = {"alg": alg, "nonce": nonce, "url": url}
            if use_jwk:
                protected["jwk"] = jwk
            else:
                if not self.account_url:
                    raise CertProvisionError("ACME account not registered", error_code="acme_error")
                protected["kid"] = self.account_url

            body = json.dumps(_sign_jws(self._account_key, protected, payload)).encode("utf-8")
            try:
                async with self._session.post(
                    url,
                    data=body,
                    headers={"Content-Type": "application/jose+json"},
                    timeout=self._timeout,
                ) as resp:
                    if "Replay-Nonce" in resp.headers:
                        self._nonce = resp.headers["Replay-Nonce"]
                    raw = await resp.read()
                    if resp.status == 400 and b"badNonce" in raw and attempt < 2:
                        continue
                    return resp.status, dict(resp.headers), raw
            except Exception as err:  # noqa: BLE001
                raise CertProvisionError(
                    f"ACME HTTP request failed: {err}", error_code="acme_unreachable"
                ) from err
        raise CertProvisionError("ACME request failed after badNonce retries", error_code="acme_error")

    async def ensure_account(
        self,
        *,
        eab_kid: str | None = None,
        eab_hmac: str | None = None,
    ) -> str:
        """Register or look up the ACME account URL."""
        if self.account_url:
            return self.account_url
        directory = await self._get_directory()
        new_account_url = directory["newAccount"]
        jwk, _ = _key_jwk(self._account_key)
        payload: dict[str, Any] = {"termsOfServiceAgreed": True}
        if eab_kid and eab_hmac:
            try:
                payload["externalAccountBinding"] = _build_eab(
                    jwk, new_account_url, eab_kid, eab_hmac
                )
            except ValueError as err:
                raise CertProvisionError(
                    "The EAB HMAC key is not valid base64url text. Copy the value exactly as AWS shows it.",
                    error_code="acme_auth_failed",
                ) from err
        status, headers, raw = await self._post(new_account_url, payload, use_jwk=True)
        if status not in (200, 201):
            raise CertProvisionError(
                f"AWS ACME account registration failed ({status}): {raw.decode('utf-8', 'replace')[:350]}",
                error_code="acme_auth_failed",
            )
        location = headers.get("Location") or headers.get("location")
        if not location:
            raise CertProvisionError("ACME newAccount missing Location header", error_code="acme_error")
        self.account_url = location
        return location

    async def issue_certificate(
        self,
        hostname: str,
        server_key: rsa.RSAPrivateKey,
        *,
        eab_kid: str | None = None,
        eab_hmac: str | None = None,
        poll_timeout_s: float = 90.0,
    ) -> IssuedCertResult:
        """Order, finalize, download, and verify a C545-compatible certificate."""
        host = hostname.strip().lower()
        await self.ensure_account(eab_kid=eab_kid, eab_hmac=eab_hmac)
        directory = await self._get_directory()

        status, headers, raw = await self._post(
            directory["newOrder"],
            {"identifiers": [{"type": "dns", "value": host}]},
        )
        if status not in (200, 201):
            raise CertProvisionError(
                f"AWS ACME newOrder for {host} failed ({status}): {raw.decode('utf-8', 'replace')[:350]}",
                error_code="acme_order_failed",
            )
        order_url = headers.get("Location") or headers.get("location")
        try:
            order = json.loads(raw.decode("utf-8"))
        except Exception as err:  # noqa: BLE001
            raise CertProvisionError(
                f"AWS ACME returned invalid order JSON: {err}", error_code="acme_order_failed"
            ) from err

        if order.get("status") == "pending":
            raise CertProvisionError(
                f"AWS ACME domain validation for '{host}' is still pending. "
                "Verify the CNAME record in your AWS ACM Public ACME endpoint is active.",
                error_code="acme_domain_pending",
            )
        if order.get("status") not in ("ready", "valid"):
            raise CertProvisionError(
                f"Unexpected ACME order status: {order.get('status')}",
                error_code="acme_order_failed",
            )

        loop = asyncio.get_running_loop()
        deadline = loop.time() + poll_timeout_s
        if order.get("status") == "ready":
            finalize_url = order.get("finalize")
            if not finalize_url:
                raise CertProvisionError(
                    "AWS ACME order has no finalize URL.", error_code="acme_order_failed"
                )
            csr = build_rsa_csr(server_key, host)
            csr_der = csr.public_bytes(serialization.Encoding.DER)
            finalize_payload = {"csr": b64u(csr_der)}
            f_status, f_headers, f_raw = await self._post(finalize_url, finalize_payload)
            # Retries and polling share the one deadline, counted from the first answer.
            first_answer = loop.time()
            deadline = first_answer + poll_timeout_s
            for _ in range(FINALIZE_MAX_RETRIES):
                if not _is_rate_limited(f_status, f_raw):
                    break
                delay = _finalize_retry_delay(f_headers)
                if loop.time() + delay > first_answer + FINALIZE_RETRY_WINDOW_S:
                    break
                await asyncio.sleep(delay)
                f_status, f_headers, f_raw = await self._post(finalize_url, finalize_payload)
            if f_status not in (200, 201):
                raise CertProvisionError(
                    f"AWS ACME finalize failed ({f_status}): {f_raw.decode('utf-8', 'replace')[:350]}",
                    error_code="acme_order_failed",
                )
            try:
                order = json.loads(f_raw.decode("utf-8"))
            except Exception as err:  # noqa: BLE001
                raise CertProvisionError(
                    f"AWS ACME finalize returned invalid JSON: {err}",
                    error_code="acme_order_failed",
                ) from err

        # The order is polled at least once: slow finalize retries can use up the deadline although
        # AWS accepted the order, and only a poll can tell whether it has been signed by then. The
        # deadline itself is not extended. Keep in step with relay/acme_client.py and
        # relay/worker/src/index.js.
        polled = False
        while order.get("status") in ("pending", "processing", "ready"):
            if polled and loop.time() > deadline:
                raise CertProvisionError(
                    f"Timed out waiting for AWS ACME to sign certificate for {host}.",
                    error_code="acme_timeout",
                )
            await asyncio.sleep(2.0)
            if not order_url:
                raise CertProvisionError("ACME order missing Location URL", error_code="acme_error")
            p_status, _, p_raw = await self._post(order_url, "")
            if p_status != 200:
                raise CertProvisionError(
                    f"AWS ACME poll failed ({p_status}): {p_raw.decode('utf-8', 'replace')[:300]}",
                    error_code="acme_order_failed",
                )
            try:
                order = json.loads(p_raw.decode("utf-8"))
            except Exception as err:  # noqa: BLE001
                raise CertProvisionError(
                    f"AWS ACME poll returned invalid JSON: {err}", error_code="acme_order_failed"
                ) from err
            polled = True

        if order.get("status") != "valid" or not order.get("certificate"):
            raise CertProvisionError(
                f"AWS ACME order did not succeed (status={order.get('status')}).",
                error_code="acme_order_failed",
            )

        c_status, _, c_raw = await self._post(order["certificate"], "")
        if c_status != 200:
            raise CertProvisionError(
                f"Failed to download signed certificate ({c_status}).",
                error_code="acme_order_failed",
            )

        try:
            fullchain_pem = c_raw.decode("ascii").strip() + "\n"
        except UnicodeDecodeError as err:
            raise CertProvisionError(
                "Downloaded certificate is not valid PEM text.", error_code="invalid_cert_pem"
            ) from err
        not_before, not_after = validate_c545_chain(
            fullchain_pem,
            host,
            private_key_pem=dump_private_key_pem(server_key),
        )
        return IssuedCertResult(
            hostname=host,
            fullchain_pem=fullchain_pem,
            not_before=not_before,
            not_after=not_after,
            account_url=self.account_url or "",
        )
