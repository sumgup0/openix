"""Certificate & Local Device CA manager for Openix.

Stores all private keys and certificates securely in Home Assistant's `.storage/`
directory (never in config entry JSON and never logged). Manages:
1. Local 25-year Openix Device CA (for strict local mTLS with each purifier).
2. Per-purifier PKCS#1 RSA-2048 client key + X.509 certificate minting.
3. Server TLS certificate (Amazon Root CA 1 chain) via:
   - Quick Setup (stateless Openix certificate relay, zero AWS account), OR
   - Bring-Your-Own Domain with AWS ACM Public ACME, OR
   - Bring-Your-Own Domain with manually supplied PEM certificate + key.
4. Automatic background renewal before expiry + live SSLContext creation. Every automatic
   issue or renewal uses a new broker key, stored together with its certificate. A key whose
   attempt failed is used again by the next attempt (see `_async_new_server_key`).
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import ssl
import tempfile
from typing import Any

import aiohttp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .acme import (
    AwsAcmeClient,
    CertProvisionError,
    IssuedCertResult,
    dump_private_key_pem,
    generate_account_key,
    load_private_key_pem,
    request_relay_certificate,
    validate_c545_chain,
)
from .const import (
    C545_TLS_CIPHERS,
    CERT_MODE_AWS_ACME,
    CERT_MODE_MANUAL,
    CERT_MODE_RELAY,
    DEFAULT_CERT_RENEW_BEFORE_DAYS,
    DEFAULT_RELAY_URL,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)
STORAGE_VERSION = 1
STORAGE_KEY = f"{DOMAIN}.certs"


@dataclass(frozen=True)
class CertStatus:
    """Non-secret certificate health summary."""

    mode: str
    hostname: str
    valid: bool
    not_after: datetime | None
    days_remaining: int | None
    needs_renewal: bool
    error: str | None = None


def _generate_local_device_ca() -> tuple[str, str]:
    """Generate a 25-year RSA-2048 local CA for authenticating purifiers over mTLS."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Openix Local"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Openix Local Device CA"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365 * 25))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    return (
        ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        dump_private_key_pem(ca_key),
    )


# Stored next to every fingerprint, so a later version can tell which hash made it
FINGERPRINT_ALG = "sha384"


def certificate_fingerprint(cert_der: bytes) -> str:
    """Identify one certificate: SHA-384 over its whole DER encoding, in lower-case hex."""
    return hashlib.sha384(cert_der).hexdigest()


def _generate_server_key() -> rsa.RSAPrivateKey:
    """Generate a broker TLS key; RSA-2048 is the only kind the purifier firmware accepts."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


# The fields that must have reached the disk before a new broker pair is used
_PAIR_FIELDS = ("server_cert_pem", "server_key_pem")


def _read_saved_data(path: str) -> Any:
    """The `data` of the storage file Home Assistant's Store wrote at `path`, or None.

    Blocking file read: call it in an executor. Its content is never logged.
    """
    try:
        with open(path, encoding="utf-8") as saved:
            envelope = json.load(saved)
    except (OSError, ValueError):
        return None
    return envelope.get("data") if isinstance(envelope, dict) else None


def mint_purifier_credentials(
    ca_cert_pem: str, ca_key_pem: str, mac_upper: str
) -> tuple[str, str]:
    """Mint a 25-year purifier client certificate and PKCS#1 RSA-2048 private key.

    CRITICAL: Stock WFM60-SFP201 firmware requires PKCS#1 (`BEGIN RSA PRIVATE KEY`)
    and expects the total /auth JSON payload to remain compact (~3.0-3.5 KB).
    """
    clean_mac = "".join(ch for ch in mac_upper.upper() if ch in "0123456789ABCDEF")
    if len(clean_mac) != 12:
        raise ValueError(f"Invalid purifier MAC: {mac_upper!r}")

    ca_cert = x509.load_pem_x509_certificate(ca_cert_pem.encode("ascii"))
    ca_key = load_private_key_pem(ca_key_pem)
    dev_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    now = datetime.now(timezone.utc)
    cn = f"openix-{clean_mac.lower()}"
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    dev_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(dev_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365 * 25))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )

    cert_pem = dev_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    # PKCS#1 TraditionalOpenSSL format is strictly required by Winix WFM60-SFP201!
    key_pem = dump_private_key_pem(dev_key, pkcs1=True)
    return cert_pem, key_pem


class OpenixCertStore:
    """Manages persistent Openix TLS keys, server cert, and Local Device CA."""

    def __init__(self, store: Any) -> None:
        self._store = store
        self._data: dict[str, Any] = {}
        self._loaded = False
        # Serialises first-run key generation: two overlapping loads must never mint two
        # different Local Device CAs (that would orphan every paired purifier).
        self._load_lock = asyncio.Lock()
        # Serialises renewals so the timer, service call and options flow never order twice.
        self._renew_lock = asyncio.Lock()
        # The broker key of an attempt that has not been committed yet. Memory only: it is never
        # stored, logged or shown. Kept after a failed attempt because the CA may already have
        # finalized that order (a poll timeout, a relay 502, a cancellation): if it hands the
        # same order back next time, only this key matches its certificate.
        self._pending_server_key: rsa.RSAPrivateKey | None = None

    async def async_load(self) -> None:
        """Load persisted key material from HA storage, creating CA/identity on first run."""
        if self._loaded:
            return
        async with self._load_lock:
            if not self._loaded:
                await self._async_load_locked()

    async def _async_load_locked(self) -> None:
        stored = await self._store.async_load()
        self._data = dict(stored) if isinstance(stored, dict) else {}
        changed = False

        if not self._data.get("device_ca_cert_pem") or not self._data.get("device_ca_key_pem"):
            ca_cert, ca_key = await asyncio.to_thread(_generate_local_device_ca)
            self._data["device_ca_cert_pem"] = ca_cert
            self._data["device_ca_key_pem"] = ca_key
            changed = True
            _LOGGER.info("Generated new 25-year Openix Local Device CA for mTLS")

        if not self._data.get("identity_key_pem"):
            id_key = ed25519.Ed25519PrivateKey.generate()
            self._data["identity_key_pem"] = dump_private_key_pem(id_key)
            changed = True

        # No broker key here: one is only ever stored together with its certificate (see
        # `_async_commit`), and every issue makes its own or brings one.

        # Only hand out freshly generated keys once they are persisted: a failed first save must
        # fail loudly (setup retries) instead of running on a CA that vanishes at the next restart.
        if changed:
            await self.async_save()
        self._loaded = True

    async def async_save(self) -> None:
        """Persist current store state."""
        await self._store.async_save(self._data)

    async def _async_commit(self, changes: dict[str, Any]) -> None:
        """Apply `changes` as one unit: one new state in memory, one write to storage.

        The state is replaced, never edited in place, so whoever holds the previous one (a TLS
        context being built in a thread) keeps a certificate and key that belong together. If
        the write fails or is cancelled the previous state comes back, so the caller can retry.
        """
        previous = self._data
        updated = {**previous, **changes}
        self._data = updated
        try:
            await self.async_save()
            await self._async_verify_saved(updated)
        except BaseException:
            if self._data is updated:
                self._data = previous
            raise

    async def _async_verify_saved(self, expected: dict[str, Any]) -> None:
        """Raise unless the broker pair in `expected` is what the storage file now holds.

        Home Assistant's `Store.async_save` catches its own write errors (`WriteError`,
        `SerializationError`), logs them and returns normally (helpers/storage.py,
        `_async_handle_write_data`, 2026.12.3). On a full or read-only disk the new pair would
        then be used from memory while the disk keeps the old one, and the next restart would
        load a key the purifiers no longer see. Reading the file back is the only way to know.
        """
        path = getattr(self._store, "path", None)
        if not isinstance(path, str):
            # Deliberately skipped: only Home Assistant's Store has a file to read back. The test
            # fakes keep their data in memory, and their save raises when it fails.
            return
        saved = await asyncio.to_thread(_read_saved_data, path)
        if not isinstance(saved, dict) or any(
            saved.get(field) != expected.get(field) for field in _PAIR_FIELDS
        ):
            raise CertProvisionError(
                "The new broker certificate could not be written to Home Assistant's storage "
                "(is the disk full or read-only?). The previous certificate stays in use.",
                error_code="cert_not_saved",
            )

    async def _async_new_server_key(self) -> rsa.RSAPrivateKey:
        """The broker key for the next issue: the one of a failed attempt, or a new one.

        A new key every time a certificate is actually installed: the purifiers offer no forward
        secrecy, so one leaked key opens all traffic recorded while it was in use.
        """
        if self._pending_server_key is None:
            key = await asyncio.to_thread(_generate_server_key)
            # Another attempt may have made one meanwhile: keep a single pending key
            if self._pending_server_key is None:
                self._pending_server_key = key
        return self._pending_server_key

    def _end_attempt(self, server_key: rsa.RSAPrivateKey) -> None:
        """Forget `server_key` as the pending key: committed, or refused by its CA."""
        if self._pending_server_key is server_key:
            self._pending_server_key = None

    def _note_failed_attempt(self, server_key: rsa.RSAPrivateKey, err: BaseException) -> None:
        """Keep the key for the next attempt, unless the CA certified a different one.

        `key_mismatch` means the CA answered with a certificate for another key (an order it had
        finalized for an earlier one): this key can never complete that order, so start over.
        """
        if isinstance(err, CertProvisionError) and err.error_code == "key_mismatch":
            self._end_attempt(server_key)

    @property
    def broker_host(self) -> str:
        return str(self._data.get("broker_host", ""))

    @property
    def mode(self) -> str:
        return str(self._data.get("mode", CERT_MODE_RELAY))

    @property
    def relay_url(self) -> str:
        return str(self._data.get("relay_url", DEFAULT_RELAY_URL))

    @property
    def relay_access_key(self) -> str:
        # Stores written before the optional access key existed have no field: that means no key.
        return str(self._data.get("relay_access_key", ""))

    @property
    def acme_directory(self) -> str:
        return str(self._data.get("acme_directory", ""))

    @property
    def server_cert_pem(self) -> str:
        return str(self._data.get("server_cert_pem", ""))

    @property
    def server_key_pem(self) -> str:
        return str(self._data.get("server_key_pem", ""))

    @property
    def device_ca_cert_pem(self) -> str:
        return str(self._data.get("device_ca_cert_pem", ""))

    @property
    def device_ca_key_pem(self) -> str:
        return str(self._data.get("device_ca_key_pem", ""))

    def _get_identity_key(self) -> ed25519.Ed25519PrivateKey:
        key = load_private_key_pem(self._data["identity_key_pem"])
        assert isinstance(key, ed25519.Ed25519PrivateKey)
        return key

    def mint_device_credentials(self, mac_upper: str) -> tuple[str, str]:
        """Mint a purifier client cert + PKCS#1 private key signed by our Local Device CA."""
        return mint_purifier_credentials(
            self.device_ca_cert_pem, self.device_ca_key_pem, mac_upper
        )

    def get_status(self) -> CertStatus:
        """Return non-secret validation and expiry status of the active server cert."""
        host = self.broker_host
        mode = self.mode
        if not host or not self.server_cert_pem or not self.server_key_pem:
            return CertStatus(
                mode=mode,
                hostname=host,
                valid=False,
                not_after=None,
                days_remaining=None,
                needs_renewal=True,
                error="No broker certificate installed yet",
            )
        try:
            _, not_after = validate_c545_chain(
                self.server_cert_pem,
                host,
                private_key_pem=self.server_key_pem,
            )
        except CertProvisionError as err:
            return CertStatus(
                mode=mode,
                hostname=host,
                valid=False,
                not_after=None,
                days_remaining=None,
                needs_renewal=True,
                error=str(err),
            )

        remaining = (not_after - datetime.now(timezone.utc)).total_seconds() / 86400.0
        days_left = max(0, int(remaining))
        needs_renewal = remaining <= DEFAULT_CERT_RENEW_BEFORE_DAYS
        return CertStatus(
            mode=mode,
            hostname=host,
            valid=True,
            not_after=not_after,
            days_remaining=days_left,
            needs_renewal=needs_renewal,
        )

    async def async_provision_relay(
        self,
        session: aiohttp.ClientSession,
        relay_url: str = DEFAULT_RELAY_URL,
        relay_access_key: str | None = None,
    ) -> IssuedCertResult:
        """Issue or renew server certificate via an Openix stateless relay (zero AWS).

        `relay_access_key`: the optional X-Openix-Key of a private relay. None keeps the stored
        key (automatic renewal), "" clears it, any other value replaces it once issuance works.
        """
        await self.async_load()
        access_key = self.relay_access_key if relay_access_key is None else relay_access_key
        # The key in use stays until this one is saved (see `_async_new_server_key`)
        server_key = await self._async_new_server_key()
        try:
            result = await request_relay_certificate(
                session,
                relay_url,
                self._get_identity_key(),
                server_key,
                access_key=access_key,
            )
            await self._async_commit(
                {
                    "mode": CERT_MODE_RELAY,
                    "relay_url": relay_url.rstrip("/"),
                    "relay_access_key": access_key,
                    "broker_host": result.hostname,
                    "server_cert_pem": result.fullchain_pem,
                    "server_key_pem": dump_private_key_pem(server_key),
                    "not_after": result.not_after.isoformat(),
                }
            )
        except BaseException as err:
            self._note_failed_attempt(server_key, err)
            raise
        self._end_attempt(server_key)
        _LOGGER.info(
            "Provisioned Amazon Root CA 1 certificate for %s via relay (expires %s)",
            result.hostname,
            result.not_after.date().isoformat(),
        )
        return result

    async def async_provision_aws_acme(
        self,
        session: aiohttp.ClientSession,
        hostname: str,
        directory_url: str,
        *,
        eab_kid: str | None = None,
        eab_hmac: str | None = None,
    ) -> IssuedCertResult:
        """Issue or renew server certificate directly via the user's own AWS ACM Public ACME."""
        await self.async_load()
        host = hostname.strip().lower()
        directory = directory_url.strip()

        # Reuse persisted ACME account key/URL when staying on the same directory
        if (
            self._data.get("acme_directory") == directory
            and self._data.get("acme_account_key_pem")
        ):
            acct_key = load_private_key_pem(self._data["acme_account_key_pem"])
            acct_url = self._data.get("acme_account_url")
        else:
            acct_key = generate_account_key()
            acct_url = None

        client = AwsAcmeClient(session, directory, acct_key, account_url=acct_url)
        # Register (or look up) the ACME account first and persist it immediately. AWS EAB
        # credentials are single-use: if the order below fails (e.g. the domain CNAME is not
        # active yet) a retry must reuse this same account instead of needing fresh EAB values.
        acct_url = await client.ensure_account(eab_kid=eab_kid, eab_hmac=eab_hmac)
        # Do not swap the saved account of a working ACME setup for one on a different
        # directory until an order has actually succeeded (a failed attempt must change nothing).
        replaces_live_account = (
            self.mode == CERT_MODE_AWS_ACME and self._data.get("acme_directory") != directory
        )
        if not replaces_live_account and (
            self._data.get("acme_directory") != directory
            or self._data.get("acme_account_url") != acct_url
        ):
            self._data["acme_directory"] = directory
            self._data["acme_account_key_pem"] = dump_private_key_pem(acct_key)
            self._data["acme_account_url"] = acct_url
            await self.async_save()
        server_key = await self._async_new_server_key()  # as for the relay
        try:
            result = await client.issue_certificate(
                host,
                server_key,
                eab_kid=eab_kid,
                eab_hmac=eab_hmac,
            )

            # Persist only the registered ACME account key & URL; EAB secrets are NOT stored.
            await self._async_commit(
                {
                    "mode": CERT_MODE_AWS_ACME,
                    "broker_host": result.hostname,
                    "acme_directory": directory,
                    "acme_account_key_pem": dump_private_key_pem(acct_key),
                    "acme_account_url": result.account_url,
                    "server_cert_pem": result.fullchain_pem,
                    "server_key_pem": dump_private_key_pem(server_key),
                    "not_after": result.not_after.isoformat(),
                }
            )
        except BaseException as err:
            self._note_failed_attempt(server_key, err)
            raise
        self._end_attempt(server_key)
        _LOGGER.info(
            "Provisioned Amazon Root CA 1 certificate for %s via AWS ACME (expires %s)",
            result.hostname,
            result.not_after.date().isoformat(),
        )
        return result

    async def async_install_manual_cert(
        self,
        hostname: str,
        fullchain_pem: str,
        private_key_pem: str,
    ) -> CertStatus:
        """Validate and store a user-supplied Amazon Root CA 1 certificate and RSA-2048 key."""
        await self.async_load()
        host = hostname.strip().lower()
        _, not_after = validate_c545_chain(
            fullchain_pem, host, private_key_pem=private_key_pem
        )
        await self._async_commit(
            {
                "mode": CERT_MODE_MANUAL,
                "broker_host": host,
                "server_cert_pem": fullchain_pem.strip() + "\n",
                "server_key_pem": private_key_pem.strip() + "\n",
                "not_after": not_after.isoformat(),
            }
        )
        _LOGGER.info(
            "Installed verified manual certificate for %s (expires %s)",
            host,
            not_after.date().isoformat(),
        )
        return self.get_status()

    async def async_renew_if_needed(
        self,
        session: aiohttp.ClientSession,
        *,
        force: bool = False,
    ) -> bool:
        """Renew the broker certificate automatically if eligible and within renewal window.

        Returns True if a new certificate was issued, False if not needed or manual mode.
        """
        await self.async_load()
        async with self._renew_lock:
            status = self.get_status()
            if not force and status.valid and not status.needs_renewal:
                return False

            if self.mode == CERT_MODE_RELAY:
                # No access key argument: async_provision_relay then reuses the stored key.
                await self.async_provision_relay(session, self.relay_url)
                return True
            if self.mode == CERT_MODE_AWS_ACME:
                if not self.broker_host or not self.acme_directory:
                    raise CertProvisionError("Missing saved AWS ACME configuration for renewal")
                await self.async_provision_aws_acme(
                    session, self.broker_host, self.acme_directory
                )
                return True
            # Manual mode cannot auto-renew
            if not status.valid or status.needs_renewal:
                _LOGGER.warning(
                    "Openix manual certificate for %s needs attention (days_remaining=%s, error=%s)",
                    self.broker_host,
                    status.days_remaining,
                    status.error,
                )
            return False

    async def async_build_ssl_context(self, *, require_client_cert: bool) -> ssl.SSLContext:
        """Build the TLS 1.2 SSLContext off the event loop."""
        return await asyncio.to_thread(
            self.build_ssl_context, require_client_cert=require_client_cert
        )

    def build_ssl_context(self, *, require_client_cert: bool) -> ssl.SSLContext:
        """Build a Winix C545-compatible TLS 1.2 SSLContext from stored PEM material."""
        # This runs in a thread while a renewal may finish: read the state once, so that the
        # certificate and the key come from the same one (see `_async_commit`).
        state = self._data
        cert_pem, key_pem = state.get("server_cert_pem"), state.get("server_key_pem")
        if not cert_pem or not key_pem:
            raise CertProvisionError("Server certificate not provisioned")

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(C545_TLS_CIPHERS)

        # Load server cert+key via ephemeral temp files (stdlib ssl requires paths). The
        # directory is 0700 and the key file is created 0600 so it is never readable by others.
        tmp_dir = tempfile.mkdtemp(prefix="openix-tls-")
        try:
            cert_path = Path(tmp_dir) / "fullchain.pem"
            key_path = Path(tmp_dir) / "server.key"
            cert_path.write_text(str(cert_pem), encoding="ascii")
            key_fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(key_fd, "w", encoding="ascii") as key_file:
                key_file.write(str(key_pem))
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        finally:
            for name in ("fullchain.pem", "server.key"):
                p = Path(tmp_dir) / name
                if p.exists():
                    p.unlink()
            Path(tmp_dir).rmdir()

        if require_client_cert:
            ctx.load_verify_locations(cadata=self.device_ca_cert_pem)
            ctx.verify_mode = ssl.CERT_REQUIRED
        else:
            ctx.verify_mode = ssl.CERT_NONE

        return ctx
