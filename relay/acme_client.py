"""Minimal pure-Python RFC 8555 ACMEv2 client for AWS ACM Public ACME.

Uses only Python stdlib + `cryptography` + `aiohttp` (all bundled in Home Assistant
and lightweight Docker images). Supports ES256 account keys, EAB (HS256), pre-validated
AWS ACM Public ACME orders, and Amazon Root CA 1 compatibility verification.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import random
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

AMAZON_ROOT_CA_1_SHA256 = (
    "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e"
)
AMAZON_ROOT_CA_1_CROSS_SIGNED_SHA256 = (
    "87dcd4dc74640a322cd205552506d1be64f12596258096544986b4850bc72706"
)


class AcmeError(Exception):
    """Raised when an ACME exchange or certificate check fails."""


def b64u(data: bytes) -> str:
    """URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Decode URL-safe base64 with or without padding."""
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def generate_account_key() -> ec.EllipticCurvePrivateKey:
    """Generate a new P-256 account key for RFC 8555 ES256 signing."""
    return ec.generate_private_key(ec.SECP256R1())


def dump_account_key_pem(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> str:
    """Serialize an ACME account private key to PKCS#8 PEM."""
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("ascii")


def load_account_key_pem(pem: str) -> ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey:
    """Load an EC (P-256/P-384) or RSA ACME account private key from PEM."""
    key = serialization.load_pem_private_key(pem.encode("ascii"), password=None)
    if not isinstance(key, (ec.EllipticCurvePrivateKey, rsa.RSAPrivateKey)):
        raise AcmeError("Unsupported ACME account key type")
    return key


def _key_jwk(key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> tuple[dict[str, str], str]:
    """Return (public JWK dict, JWS alg name) for an EC or RSA key."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        nums = key.public_key().public_numbers()
        if isinstance(key.curve, ec.SECP256R1):
            size, crv, alg = 32, "P-256", "ES256"
        elif isinstance(key.curve, ec.SECP384R1):
            size, crv, alg = 48, "P-384", "ES384"
        else:
            raise AcmeError(f"Unsupported EC curve: {key.curve.name}")
        return (
            {
                "crv": crv,
                "kty": "EC",
                "x": b64u(nums.x.to_bytes(size, "big")),
                "y": b64u(nums.y.to_bytes(size, "big")),
            },
            alg,
        )
    nums = key.public_key().public_numbers()
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    return ({"e": b64u(e_bytes), "kty": "RSA", "n": b64u(n_bytes)}, "RS256")


def _sign_jws(
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey,
    protected: dict[str, Any],
    payload: dict[str, Any] | str,
) -> dict[str, str]:
    """Build a flattened RFC 7515 JWS JSON object."""
    prot_b64 = b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
    if payload == "":
        pay_b64 = ""
    else:
        pay_b64 = b64u(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{prot_b64}.{pay_b64}".encode("ascii")

    if isinstance(key, ec.EllipticCurvePrivateKey):
        if isinstance(key.curve, ec.SECP256R1):
            hash_alg, size = hashes.SHA256(), 32
        else:
            hash_alg, size = hashes.SHA384(), 48
        der_sig = key.sign(signing_input, ec.ECDSA(hash_alg))
        r, s = decode_dss_signature(der_sig)
        raw_sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    else:
        from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding

        raw_sig = key.sign(signing_input, rsa_padding.PKCS1v15(), hashes.SHA256())

    return {
        "protected": prot_b64,
        "payload": pay_b64,
        "signature": b64u(raw_sig),
    }


def _build_eab(
    account_jwk: dict[str, str],
    new_account_url: str,
    eab_kid: str,
    eab_hmac_b64u: str,
) -> dict[str, str]:
    """Build an RFC 8555 Section 7.3.4 External Account Binding JWS (HS256)."""
    protected = {"alg": "HS256", "kid": eab_kid, "url": new_account_url}
    prot_b64 = b64u(json.dumps(protected, separators=(",", ":")).encode("utf-8"))
    pay_b64 = b64u(json.dumps(account_jwk, separators=(",", ":")).encode("utf-8"))
    hmac_key = b64u_decode(eab_hmac_b64u.strip())
    mac = hmac.new(hmac_key, f"{prot_b64}.{pay_b64}".encode("ascii"), hashlib.sha256).digest()
    return {"protected": prot_b64, "payload": pay_b64, "signature": b64u(mac)}


def parse_pem_chain(fullchain_pem: str) -> list[x509.Certificate]:
    """Parse one or more PEM certificates from a chain string."""
    certs = x509.load_pem_x509_certificates(fullchain_pem.encode("ascii"))
    if not certs:
        raise AcmeError("Empty certificate chain returned by ACME server")
    return certs


def validate_c545_chain(fullchain_pem: str, expected_hostname: str) -> tuple[datetime, datetime]:
    """Verify a certificate chain matches Winix C545 stock firmware requirements.

    Checks:
    - Leaf key is RSA 2048
    - Leaf KeyUsage includes key_encipherment (required for static TLS_RSA_WITH_AES_*)
    - Leaf SAN matches expected_hostname
    - Chain ends at or is issued by Amazon Root CA 1
    Returns (not_before_utc, not_after_utc).
    """
    certs = parse_pem_chain(fullchain_pem)
    leaf = certs[0]
    pub = leaf.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 2048:
        raise AcmeError("Certificate leaf key must be RSA 2048 for Winix C545")

    try:
        ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_encipherment:
            raise AcmeError("Certificate lacks Key Encipherment usage required by C545 TLS 1.2")
    except x509.ExtensionNotFound as err:
        raise AcmeError("Certificate missing KeyUsage extension") from err

    try:
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns_names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound as err:
        raise AcmeError("Certificate missing SubjectAlternativeName") from err

    if expected_hostname.lower() not in dns_names:
        raise AcmeError(
            f"Certificate SANs {dns_names} do not include expected hostname {expected_hostname}"
        )

    # Check if Amazon Root CA 1 (self-signed or Starfield cross-signed) is in chain,
    # or any non-self-signed cert in chain is directly issued by Amazon Root CA 1 (O=Amazon)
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
        raise AcmeError(
            "Certificate does not chain to Amazon Root CA 1 (required by stock Winix C545 firmware)"
        )

    not_before = getattr(leaf, "not_valid_before_utc", None) or leaf.not_valid_before.replace(
        tzinfo=timezone.utc
    )
    not_after = getattr(leaf, "not_valid_after_utc", None) or leaf.not_valid_after.replace(
        tzinfo=timezone.utc
    )
    return not_before, not_after


@dataclass
class IssuedCertificate:
    """Result of an ACME certificate issuance."""

    hostname: str
    fullchain_pem: str
    not_before: datetime
    not_after: datetime
    account_url: str


# AWS documents 0.2 FinalizeOrder requests per second (limits page read 2026-12-22), so two orders
# within seconds of each other can collide on a shared relay. Such a finalize is retried on the same
# order at most twice, and only while the wait ends within FINALIZE_RETRY_WINDOW_S of the first
# answer: the last retry then starts with at least 9 s of the shortest polling deadline (the Worker's
# 25 s) left, which has to cover both its own answer and signing.
# Keep in step with custom_components/openix/acme.py and relay/worker/src/index.js.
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


class AcmeClient:
    """Minimal async RFC 8555 ACMEv2 client (AWS ACM Public ACME compatible)."""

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
            async with self._session.get(self._directory_url, timeout=self._timeout) as resp:
                if resp.status != 200:
                    text = await resp.text()
                    raise AcmeError(f"ACME directory failed ({resp.status}): {text[:300]}")
                self._directory = await resp.json()
        return self._directory

    async def _get_nonce(self) -> str:
        if self._nonce:
            nonce = self._nonce
            self._nonce = None
            return nonce
        directory = await self._get_directory()
        async with self._session.head(directory["newNonce"], timeout=self._timeout) as resp:
            nonce = resp.headers.get("Replay-Nonce")
            if not nonce:
                raise AcmeError("ACME server did not provide Replay-Nonce")
            return nonce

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
                    raise AcmeError("ACME account not registered yet")
                protected["kid"] = self.account_url

            body = json.dumps(_sign_jws(self._account_key, protected, payload)).encode("utf-8")
            headers = {"Content-Type": "application/jose+json"}
            async with self._session.post(
                url, data=body, headers=headers, timeout=self._timeout
            ) as resp:
                if "Replay-Nonce" in resp.headers:
                    self._nonce = resp.headers["Replay-Nonce"]
                raw = await resp.read()
                resp_headers = dict(resp.headers)
                if resp.status == 400 and b"badNonce" in raw and attempt < 2:
                    self._nonce = resp.headers.get("Replay-Nonce")
                    continue
                return resp.status, resp_headers, raw
        raise AcmeError("ACME request failed after badNonce retries")

    async def ensure_account(
        self,
        *,
        eab_kid: str | None = None,
        eab_hmac: str | None = None,
        contact_email: str | None = None,
    ) -> str:
        """Register or look up the ACME account URL."""
        if self.account_url:
            return self.account_url

        directory = await self._get_directory()
        new_account_url = directory["newAccount"]
        jwk, _ = _key_jwk(self._account_key)

        payload: dict[str, Any] = {"termsOfServiceAgreed": True}
        if contact_email:
            payload["contact"] = [f"mailto:{contact_email}"]
        if eab_kid and eab_hmac:
            payload["externalAccountBinding"] = _build_eab(
                jwk, new_account_url, eab_kid, eab_hmac
            )

        status, headers, raw = await self._post(new_account_url, payload, use_jwk=True)
        if status not in (200, 201):
            raise AcmeError(f"ACME account registration failed ({status}): {raw.decode('utf-8', 'replace')[:400]}")

        location = headers.get("Location") or headers.get("location")
        if not location:
            raise AcmeError("ACME newAccount response missing Location header")
        self.account_url = location
        return location

    async def issue_from_csr(
        self,
        hostname: str,
        csr_der: bytes,
        *,
        poll_timeout_s: float = 90.0,
    ) -> IssuedCertificate:
        """Order, finalize, and download an Amazon Root CA 1 certificate for a CSR."""
        if not self.account_url:
            await self.ensure_account()

        directory = await self._get_directory()
        order_payload = {"identifiers": [{"type": "dns", "value": hostname}]}
        status, headers, raw = await self._post(directory["newOrder"], order_payload)
        if status not in (200, 201):
            raise AcmeError(
                f"ACME newOrder for {hostname} failed ({status}): "
                f"{raw.decode('utf-8', 'replace')[:400]}"
            )
        order_url = headers.get("Location") or headers.get("location")
        order = json.loads(raw.decode("utf-8"))

        order_status = order.get("status")
        if order_status == "pending":
            # AWS ACM Public ACME with pre-validated domain authorization moves to "ready"
            # immediately. If still pending, surface a clear diagnostic.
            raise AcmeError(
                f"ACME order for {hostname} is 'pending' authorization. "
                "Verify your domain validation CNAME is active in AWS ACM Public ACME."
            )
        if order_status not in ("ready", "valid"):
            raise AcmeError(f"Unexpected ACME order status: {order_status} ({order})")

        loop = asyncio.get_running_loop()
        deadline = loop.time() + poll_timeout_s
        if order_status == "ready":
            finalize_url = order["finalize"]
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
                raise AcmeError(
                    f"ACME finalize failed ({f_status}): {f_raw.decode('utf-8', 'replace')[:400]}"
                )
            order = json.loads(f_raw.decode("utf-8"))

        # The order is polled at least once: slow finalize retries can use up the deadline although
        # AWS accepted the order, and only a poll can tell whether it has been signed by then. The
        # deadline itself is not extended. Keep in step with custom_components/openix/acme.py and
        # relay/worker/src/index.js.
        polled = False
        while order.get("status") in ("pending", "processing", "ready"):
            if polled and loop.time() > deadline:
                raise AcmeError(f"Timed out waiting for ACME order for {hostname} to complete")
            await asyncio.sleep(2.0)
            if not order_url:
                raise AcmeError("ACME order missing Location URL for polling")
            p_status, _, p_raw = await self._post(order_url, "")
            if p_status != 200:
                raise AcmeError(f"ACME order poll failed ({p_status}): {p_raw.decode('utf-8', 'replace')[:300]}")
            order = json.loads(p_raw.decode("utf-8"))
            polled = True

        if order.get("status") != "valid" or not order.get("certificate"):
            raise AcmeError(f"ACME order did not succeed: {order}")

        c_status, _, c_raw = await self._post(order["certificate"], "")
        if c_status != 200:
            raise AcmeError(f"ACME certificate download failed ({c_status})")

        fullchain_pem = c_raw.decode("ascii").strip() + "\n"
        not_before, not_after = validate_c545_chain(fullchain_pem, hostname)
        return IssuedCertificate(
            hostname=hostname,
            fullchain_pem=fullchain_pem,
            not_before=not_before,
            not_after=not_after,
            account_url=self.account_url or "",
        )
