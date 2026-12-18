"""Stateless Openix Certificate Relay for zero-AWS Winix C545 onboarding.

Architecture:
- Each Home Assistant installation generates its own Ed25519 identity keypair and
  RSA-2048 TLS broker private key locally. Private keys NEVER leave the user's HA.
- The user's assigned broker hostname is cryptographically derived from their
  Ed25519 public key:  u-<sha256(pubkey)[:n]>.<OPENIX_BASE_DOMAIN>
  (e.g. u-a1b2c3d4e5f6.ox.15ch.uk), n = OPENIX_INSTALL_ID_HEX_LEN (12..61, default 12).
- Because the hostname is bound to the caller's public key, no user database is
  required and no other installation can claim or renew that hostname.
- The relay verifies the Ed25519 signature, verifies the CSR is RSA-2048 for ONLY
  that exact hostname, enforces per-install and per-IP rate limits, submits the CSR
  to the operator's pre-validated AWS ACM Public ACME endpoint, and returns the
  signed Amazon Root CA 1 certificate chain.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import time
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable, Collection
from pathlib import Path
from typing import Any

import aiohttp
from aiohttp import web
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from acme_client import (
    AcmeClient,
    AcmeError,
    b64u_decode,
    dump_account_key_pem,
    generate_account_key,
    load_account_key_pem,
)

logging.basicConfig(
    level=os.environ.get("OPENIX_LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
_LOGGER = logging.getLogger("openix.relay")

MAX_CLOCK_SKEW_S = 300
MAX_CSR_BYTES = 16384
DAY_S = 86400.0
# Hex digits of sha256(pubkey) in the hostname label. 12 hex (48 bits) is within reach of a GPU
# vanity-key search for a second preimage on one victim's name, so new deployments should use
# 32; the code default stays 12 because changing it re-keys every existing user's hostname
# (forcing them to pair their purifiers again).
DEFAULT_INSTALL_ID_HEX_LEN = 12
MIN_INSTALL_ID_HEX_LEN = 12
# "u-" + 61 hex is 63 characters, the DNS label limit.
MAX_INSTALL_ID_HEX_LEN = 61
# The client puts the hostname in its CSR Common Name, which X.509 caps at 64 characters.
MAX_HOSTNAME_FOR_CN = 64
# Default ceiling on certificates the whole relay requests from the operator's ACME account per
# day. Per-install keys are free to generate, so only this bounds how much of the account's
# issuance quota one bad day can burn. 500/day is 100x the per-install limit and covers ~15,000
# installations renewing monthly; operators should keep it below their ACM account quota.
DEFAULT_RATE_GLOBAL_DAY = 500
# Every client address that cannot be parsed shares one bucket, so junk values cannot mint
# fresh buckets.
UNPARSABLE_IP_KEY = "unparsable"


def _write_private_file(path: Path, text: str) -> None:
    """Create a secret file with mode 0600 from the first byte and replace it atomically."""
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(text)
    os.replace(tmp, path)


def _install_id_hex_len_from_env() -> int:
    """Read OPENIX_INSTALL_ID_HEX_LEN; anything but an integer in range fails startup."""
    raw = os.environ.get("OPENIX_INSTALL_ID_HEX_LEN", "").strip()
    if not raw:
        return DEFAULT_INSTALL_ID_HEX_LEN
    if not (raw.isascii() and raw.isdigit()) or not MIN_INSTALL_ID_HEX_LEN <= int(raw) <= MAX_INSTALL_ID_HEX_LEN:
        raise ValueError(
            f"OPENIX_INSTALL_ID_HEX_LEN must be an integer from {MIN_INSTALL_ID_HEX_LEN} to "
            f"{MAX_INSTALL_ID_HEX_LEN} (got {raw!r})"
        )
    return int(raw)


def _check_hostname_fits_cn(base_domain: str, hex_len: int) -> None:
    """Fail at startup if every issued hostname would be too long for the client's CSR CN."""
    length = len("u-") + hex_len + 1 + len(base_domain)
    if length > MAX_HOSTNAME_FOR_CN:
        raise ValueError(
            f"OPENIX_INSTALL_ID_HEX_LEN={hex_len} with OPENIX_BASE_DOMAIN={base_domain!r} gives "
            f"{length}-character hostnames, but the CSR Common Name allows at most "
            f"{MAX_HOSTNAME_FOR_CN}; lower OPENIX_INSTALL_ID_HEX_LEN or use a shorter base domain"
        )


def _install_id(raw_pubkey: bytes, hex_len: int) -> str:
    if len(raw_pubkey) != 32:
        raise ValueError("Ed25519 public key must be 32 raw bytes")
    if not MIN_INSTALL_ID_HEX_LEN <= hex_len <= MAX_INSTALL_ID_HEX_LEN:
        raise ValueError(f"install id length must be {MIN_INSTALL_ID_HEX_LEN}..{MAX_INSTALL_ID_HEX_LEN}")
    return hashlib.sha256(raw_pubkey).hexdigest()[:hex_len]


def derive_hostname(
    raw_pubkey: bytes, base_domain: str, hex_len: int = DEFAULT_INSTALL_ID_HEX_LEN
) -> str:
    """Deterministically bind a 32-byte Ed25519 public key to its subdomain."""
    return f"u-{_install_id(raw_pubkey, hex_len)}.{base_domain.strip('.').lower()}"


def _env_count(name: str, default: int) -> int:
    """Read a non-negative integer limit from the environment; fail at startup if malformed."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as err:
        raise ValueError(f"{name} must be a non-negative integer (got {raw!r})") from err
    if value < 0:
        raise ValueError(f"{name} must be a non-negative integer (got {raw!r})")
    return value


def _parse_ip(text: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Parse an address; IPv4-mapped IPv6 (dual-stack sockets) is returned as the IPv4 address."""
    try:
        addr = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_trusted_proxies(raw: str) -> set[str]:
    """Validate OPENIX_TRUSTED_PROXIES (IPs and CIDR networks) at startup, failing closed."""
    entries = {p.strip() for p in raw.split(",") if p.strip()}
    for entry in entries:
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError as err:
            raise ValueError(
                f"OPENIX_TRUSTED_PROXIES entry {entry!r} is not an IP address or CIDR network"
            ) from err
    return entries


def _is_trusted(text: str, trusted_proxies: Collection[str]) -> bool:
    addr = _parse_ip(text)
    if addr is None:
        return False
    for entry in trusted_proxies:
        try:
            if addr in ipaddress.ip_network(entry, strict=False):
                return True
        except ValueError:
            continue
    return False


def _rate_key(ip: str) -> str:
    """Bucket key for a client address.

    IPv6 subscribers are routinely given a whole /64 (2^64 addresses), so keying on the full
    address would give one caller unlimited buckets; the /64 is the smallest unit one subscriber
    reliably controls. IPv4-mapped IPv6 is the IPv4 client itself.
    """
    try:
        addr = ipaddress.ip_address(ip.strip())
    except ValueError:
        return UNPARSABLE_IP_KEY
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def verify_signed_csr(
    public_key_b64: str,
    timestamp: int,
    csr_pem: str,
    signature_b64: str,
    base_domain: str,
    *,
    now: float | None = None,
    install_id_hex_len: int = DEFAULT_INSTALL_ID_HEX_LEN,
) -> tuple[str, bytes, str]:
    """Validate an incoming /v1/issue request.

    Returns (expected_hostname, csr_der, install_id).
    Raises ValueError on any invalid input or signature.
    """
    current = time.time() if now is None else now
    if abs(current - float(timestamp)) > MAX_CLOCK_SKEW_S:
        raise ValueError("Request timestamp outside allowed ±5 minute window")

    try:
        raw_pub = b64u_decode(public_key_b64)
        pub = ed25519.Ed25519PublicKey.from_public_bytes(raw_pub)
    except Exception as err:  # noqa: BLE001
        raise ValueError("Invalid Ed25519 public_key_b64") from err

    if len(csr_pem.encode("utf-8")) > MAX_CSR_BYTES:
        raise ValueError("CSR exceeds maximum allowed size")

    try:
        csr = x509.load_pem_x509_csr(csr_pem.encode("ascii"))
    except Exception as err:  # noqa: BLE001
        raise ValueError("Invalid PEM CSR") from err

    # cryptography loads a CSR lazily, so these reads can still fail on attacker-shaped input, and
    # not always with ValueError (an unknown key algorithm OID raises UnsupportedAlgorithm). The
    # handler only maps ValueError to 400; anything else would be an anonymous 500 with a traceback.
    try:
        signature_valid = csr.is_signature_valid
    except Exception as err:  # noqa: BLE001
        raise ValueError("Invalid PEM CSR") from err
    if not signature_valid:
        raise ValueError("CSR self-signature is invalid")

    try:
        csr_pub = csr.public_key()
    except Exception as err:  # noqa: BLE001
        raise ValueError("Invalid PEM CSR") from err
    if not isinstance(csr_pub, rsa.RSAPublicKey) or csr_pub.key_size != 2048:
        raise ValueError("CSR must use an RSA-2048 key (required by Winix C545)")

    csr_der = csr.public_bytes(serialization.Encoding.DER)
    csr_hash = hashlib.sha256(csr_der).hexdigest()
    expected_msg = f"openix-issue:{int(timestamp)}:{csr_hash}".encode("ascii")

    try:
        sig = b64u_decode(signature_b64)
        pub.verify(sig, expected_msg)
    except (InvalidSignature, ValueError) as err:
        raise ValueError("Invalid Ed25519 request signature") from err

    expected_host = derive_hostname(raw_pub, base_domain, install_id_hex_len)

    # Enforce strict SAN match: exactly one DNSName equal to expected_host, no IP SANs
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as err:
        raise ValueError("CSR must include a SubjectAlternativeName extension") from err
    except Exception as err:  # noqa: BLE001
        # e.g. x509.DuplicateExtension or x509.UnsupportedGeneralNameType (x400Address SAN).
        raise ValueError("Invalid PEM CSR") from err

    dns_names = [n.lower() for n in san.get_values_for_type(x509.DNSName)]
    # len(san) == 1 also rejects e-mail/URI/other SAN types that the Worker (hasNonDnsSan) and
    # AWS-style issuers would not treat as the single allowed hostname.
    if len(san) != 1 or dns_names != [expected_host]:
        raise ValueError(
            f"CSR SAN must contain only DNS:{expected_host} (got {dns_names})"
        )

    cns = csr.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    if any(str(cn.value).lower() != expected_host for cn in cns):
        raise ValueError(f"CSR Common Name must match {expected_host}")

    return expected_host, csr_der, _install_id(raw_pub, install_id_hex_len)


class SlidingWindowLimiter:
    """In-memory sliding-window rate limiter with bounded bucket eviction."""

    def __init__(self, max_events: int, window_s: float, *, max_keys: int = 10000) -> None:
        self._max = max_events
        self._window = window_s
        self._max_keys = max_keys
        self._buckets: dict[str, deque[float]] = defaultdict(deque)
        self._ops = 0

    def _prune_expired(self, cutoff: float) -> None:
        stale = [k for k, q in self._buckets.items() if not q or q[-1] < cutoff]
        for k in stale:
            del self._buckets[k]
        # Hard cap against cardinality floods
        if len(self._buckets) > self._max_keys:
            oldest = sorted(self._buckets.items(), key=lambda item: item[1][-1])
            for k, _ in oldest[: len(self._buckets) - self._max_keys]:
                del self._buckets[k]

    def _live(self, key: str, t: float) -> deque[float]:
        cutoff = t - self._window
        self._ops += 1
        if self._ops % 256 == 0 or len(self._buckets) > self._max_keys:
            self._prune_expired(cutoff)
        q = self._buckets[key]
        while q and q[0] < cutoff:
            q.popleft()
        return q

    def has_capacity(self, key: str, now: float | None = None) -> bool:
        """Whether one more event fits, without recording it (check several limits, then charge)."""
        t = time.monotonic() if now is None else now
        return len(self._live(key, t)) < self._max

    def allow(self, key: str, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        q = self._live(key, t)
        if len(q) >= self._max:
            return False
        q.append(t)
        return True

    def count(self, key: str, now: float | None = None) -> int:
        """Events recorded for key inside the current window."""
        t = time.monotonic() if now is None else now
        return len(self._live(key, t))

    @property
    def max_events(self) -> int:
        return self._max


class _CeilingWarnings:
    """Log the global ceiling nearing (80 %) and being hit, each at most once per window."""

    NEAR_FRACTION = 0.8

    def __init__(self, window_s: float = DAY_S) -> None:
        self._window = window_s
        self._last: dict[str, float] = {}

    def _due(self, kind: str) -> bool:
        now = time.monotonic()
        last = self._last.get(kind)
        if last is not None and now - last < self._window:
            return False
        self._last[kind] = now
        return True

    def after_charge(self, used: int, limit: int) -> None:
        if limit > 0 and used >= limit * self.NEAR_FRACTION and self._due("near"):
            _LOGGER.warning(
                "Global daily issuance at %d/%d (80%% or more of OPENIX_RATE_GLOBAL_DAY)", used, limit
            )

    def hit(self, limit: int) -> None:
        if self._due("hit"):
            _LOGGER.warning(
                "Global daily issuance ceiling reached (%d); refusing new certificates until it frees up",
                limit,
            )


class RelayState:
    """Holds ACME credentials, rate limiters, and HTTP client."""

    def __init__(self) -> None:
        self.base_domain = os.environ.get("OPENIX_BASE_DOMAIN", "ox.15ch.uk").strip(".").lower()
        self.install_id_hex_len = _install_id_hex_len_from_env()
        _check_hostname_fits_cn(self.base_domain, self.install_id_hex_len)
        self.directory_url = os.environ.get("OPENIX_ACME_DIRECTORY", "").strip()
        self.eab_kid = os.environ.get("OPENIX_ACME_EAB_KID", "").strip() or None
        self.eab_hmac = os.environ.get("OPENIX_ACME_EAB_HMAC", "").strip() or None
        self.data_dir = Path(os.environ.get("OPENIX_DATA_DIR", "/data"))
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.account_key_path = Path(
            os.environ.get("OPENIX_ACME_ACCOUNT_KEY_PATH", str(self.data_dir / "account.key"))
        )
        self.account_meta_path = self.data_dir / "account.json"

        self.install_limiter = SlidingWindowLimiter(
            max_events=int(os.environ.get("OPENIX_RATE_PER_INSTALL_DAY", "5")),
            window_s=DAY_S,
        )
        self.ip_limiter = SlidingWindowLimiter(
            max_events=int(os.environ.get("OPENIX_RATE_PER_IP_DAY", "25")),
            window_s=DAY_S,
        )
        # 0 pauses all issuance, the same meaning 0 has for the per-IP and per-install limits.
        self.global_limiter = SlidingWindowLimiter(
            max_events=_env_count("OPENIX_RATE_GLOBAL_DAY", DEFAULT_RATE_GLOBAL_DAY),
            window_s=DAY_S,
        )
        # Peers (IPs or CIDR networks) allowed to say who the real client is.
        self.trusted_proxies = _parse_trusted_proxies(
            os.environ.get("OPENIX_TRUSTED_PROXIES", "127.0.0.1,::1")
        )
        # A single-value client-IP header (e.g. CF-Connecting-IP) is only believed when the
        # operator names it here: a proxy that is not Cloudflare passes a client-set copy through.
        self.client_ip_header = os.environ.get("OPENIX_CLIENT_IP_HEADER", "").strip()
        self._acct_lock = asyncio.Lock()
        self._session: aiohttp.ClientSession | None = None
        self._account_key: Any = None
        self._account_url: str | None = None
        self._directory_cache: dict[str, Any] | None = None

    def _load_or_create_account_key(self) -> Any:
        if self.account_key_path.exists():
            return load_account_key_pem(self.account_key_path.read_text(encoding="ascii"))
        key = generate_account_key()
        _write_private_file(self.account_key_path, dump_account_key_pem(key))
        return key

    def _load_account_url(self) -> str | None:
        if not self.account_meta_path.exists():
            return None
        try:
            meta = json.loads(self.account_meta_path.read_text(encoding="utf-8"))
            if meta.get("directory_url") == self.directory_url:
                return meta.get("account_url")
        except Exception:  # noqa: BLE001
            return None
        return None

    def _save_account_url(self, account_url: str) -> None:
        _write_private_file(
            self.account_meta_path,
            json.dumps({"directory_url": self.directory_url, "account_url": account_url}),
        )

    async def startup(self, _app: web.Application) -> None:
        self._session = aiohttp.ClientSession()
        if not self.directory_url:
            _LOGGER.warning("OPENIX_ACME_DIRECTORY not set; /v1/issue will return 503")
            return
        try:
            self._account_key = self._load_or_create_account_key()
        except OSError as err:
            # Usually a fresh Docker host: the bind-mounted ./data is created root-owned and the
            # container runs as uid 10001. One readable line beats a startup traceback loop.
            _LOGGER.error(
                "Cannot read or write the ACME account key %s (%s); the data directory %s must be "
                "writable by uid 10001 (on the host: mkdir -p data && sudo chown 10001:10001 data)",
                self.account_key_path, err.strerror or err, self.data_dir,
            )
            await self.shutdown(_app)
            raise SystemExit(1) from None
        self._account_url = self._load_account_url()
        try:
            await self._ensure_account()
            _LOGGER.info("ACME account ready for base domain %s", self.base_domain)
        except Exception as err:  # noqa: BLE001
            _LOGGER.error("ACME startup check failed (will retry on request): %s", err)

    async def shutdown(self, _app: web.Application) -> None:
        if self._session is not None:
            await self._session.close()
            self._session = None

    async def _ensure_account(self) -> tuple[str, dict[str, Any]]:
        if self._session is None or self._account_key is None:
            raise AcmeError("Relay ACME backend is not configured")
        if self._account_url and self._directory_cache:
            return self._account_url, self._directory_cache
        async with self._acct_lock:
            if self._account_url and self._directory_cache:
                return self._account_url, self._directory_cache
            client = AcmeClient(
                self._session,
                self.directory_url,
                self._account_key,
                account_url=self._account_url,
            )
            directory = await client._get_directory()
            url = await client.ensure_account(eab_kid=self.eab_kid, eab_hmac=self.eab_hmac)
            self._account_url = url
            self._directory_cache = directory
            self._save_account_url(url)
            return url, directory

    async def issue(self, hostname: str, csr_der: bytes) -> dict[str, Any]:
        if not self.directory_url or self._session is None or self._account_key is None:
            raise AcmeError("Relay ACME backend is not configured")
        account_url, directory = await self._ensure_account()
        # Use a dedicated AcmeClient per request so concurrent orders poll in parallel
        client = AcmeClient(
            self._session,
            self.directory_url,
            self._account_key,
            account_url=account_url,
        )
        client._directory = directory
        issued = await client.issue_from_csr(hostname, csr_der)
        return {
            "hostname": issued.hostname,
            "fullchain_pem": issued.fullchain_pem,
            "not_before": issued.not_before.isoformat(),
            "not_after": issued.not_after.isoformat(),
        }


def _client_ip(
    request: web.Request, trusted_proxies: Collection[str], client_ip_header: str = ""
) -> str:
    """The address to rate-limit: the socket peer, unless a trusted proxy vouches for another.

    Anything a header yields must parse as an IP; otherwise the socket peer is used, so a
    caller cannot pick an arbitrary bucket name.
    """
    remote = request.remote or "unknown"
    if not _is_trusted(remote, trusted_proxies):
        return remote
    if client_ip_header:
        value = request.headers.get(client_ip_header, "").strip()
        if value:
            addr = _parse_ip(value)
            return str(addr) if addr is not None else remote
    # X-Forwarded-For is client-appendable: the leftmost entry is whatever the caller
    # claimed. Trust only the rightmost hop that is not one of our own proxies.
    hops = [h.strip() for h in request.headers.get("X-Forwarded-For", "").split(",")]
    for hop in reversed([h for h in hops if h]):
        if not _is_trusted(hop, trusted_proxies):
            addr = _parse_ip(hop)
            return str(addr) if addr is not None else remote
    return remote


def _upstream_failure(ref: str) -> web.Response:
    return web.json_response(
        {"error": f"Certificate issuance failed upstream; try again later (ref {ref})", "ref": ref},
        status=502,
    )


def create_app(state: RelayState | None = None) -> web.Application:
    """Create the aiohttp web application."""
    relay = state or RelayState()
    # Optional private access key, the same gate as the Worker's (relay/worker/src/index.js): when
    # set, every request except GET /health must carry it in X-Openix-Key. Empty or unset leaves the
    # relay public. Neither the key nor a caller's header value is ever logged.
    access_key = os.environ.get("OPENIX_ACCESS_KEY", "")

    @web.middleware
    async def access_key_gate(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        if access_key and not (request.method == "GET" and request.path == "/health"):
            provided = request.headers.get("X-Openix-Key", "")
            # Hash both sides first (as the Worker does) so the comparison is constant time for any
            # input and does not reveal the key's length.
            if not hmac.compare_digest(
                hashlib.sha256(provided.encode("utf-8", "surrogateescape")).digest(),
                hashlib.sha256(access_key.encode("utf-8", "surrogateescape")).digest(),
            ):
                return web.json_response({"error": "Unauthorized"}, status=401)
        return await handler(request)

    app = web.Application(client_max_size=32768, middlewares=[access_key_gate])
    app["relay"] = relay
    app.on_startup.append(relay.startup)
    app.on_cleanup.append(relay.shutdown)
    ceiling_warnings = _CeilingWarnings()

    async def handle_health(_request: web.Request) -> web.Response:
        return web.json_response(
            {
                "ok": True,
                "service": "openix-cert-relay",
                "base_domain": relay.base_domain,
                "acme_configured": bool(relay.directory_url),
                "acme_ready": bool(relay._account_url),
            }
        )

    async def handle_info(request: web.Request) -> web.Response:
        """Preview the deterministic hostname for a given public key without issuing."""
        try:
            body = await request.json()
            raw_pub = b64u_decode(str(body["public_key_b64"]))
            hostname = derive_hostname(raw_pub, relay.base_domain, relay.install_id_hex_len)
        except Exception as err:  # noqa: BLE001
            return web.json_response({"error": f"Invalid request: {err}"}, status=400)
        return web.json_response({"hostname": hostname, "base_domain": relay.base_domain})

    async def handle_issue(request: web.Request) -> web.Response:
        if not relay.directory_url:
            return web.json_response({"error": "Relay ACME backend not configured"}, status=503)

        ip = _client_ip(request, relay.trusted_proxies, relay.client_ip_header)
        # Charged before verification on purpose: it bounds signature/CSR work per caller.
        if not relay.ip_limiter.allow(_rate_key(ip)):
            return web.json_response({"error": "Rate limit exceeded for IP"}, status=429)

        try:
            body = await request.json()
            hostname, csr_der, install_id = verify_signed_csr(
                public_key_b64=str(body["public_key_b64"]),
                timestamp=int(body["timestamp"]),
                csr_pem=str(body["csr_pem"]),
                signature_b64=str(body["signature_b64"]),
                base_domain=relay.base_domain,
                install_id_hex_len=relay.install_id_hex_len,
            )
        except (KeyError, TypeError, ValueError, OverflowError) as err:
            return web.json_response({"error": str(err)}, status=400)

        # The install and global buckets are only charged once the signature has proven the
        # caller owns the key (so nobody can burn another installation's bucket), and only when
        # every limit has room (so a request refused here spends nothing). No await separates
        # the checks from the charges, so concurrent requests cannot interleave between them.
        # Allowances are reserved BEFORE ACME is called and never refunded: in-flight requests
        # cannot overshoot the caps and a failing upstream cannot be hammered for free (an
        # upstream outage costs each installation at most its per-install daily count).
        if not relay.install_limiter.has_capacity(install_id):
            return web.json_response(
                {"error": "Daily issuance limit reached for this installation"},
                status=429,
            )
        if not relay.global_limiter.has_capacity("all"):
            ceiling_warnings.hit(relay.global_limiter.max_events)
            return web.json_response(
                {"error": "Relay is busy; try again later"},
                status=429,
            )
        relay.install_limiter.allow(install_id)
        relay.global_limiter.allow("all")
        ceiling_warnings.after_charge(relay.global_limiter.count("all"), relay.global_limiter.max_events)

        try:
            result = await relay.issue(hostname, csr_der)
        # Upstream ACME errors carry account and order detail that is the operator's business,
        # not an anonymous caller's: the caller gets a generic message with a short reference,
        # and the full detail is logged under that reference.
        except AcmeError as err:
            ref = secrets.token_hex(8)
            _LOGGER.warning("Issuance failed for %s (ref %s): %s", hostname, ref, err)
            return _upstream_failure(ref)
        except (aiohttp.ClientError, asyncio.TimeoutError) as err:
            ref = secrets.token_hex(8)
            _LOGGER.warning(
                "ACME server unreachable while issuing for %s (ref %s): %r", hostname, ref, err
            )
            return _upstream_failure(ref)
        except Exception:  # noqa: BLE001
            ref = secrets.token_hex(8)
            _LOGGER.exception("Unexpected issuance error for %s (ref %s)", hostname, ref)
            return web.json_response(
                {"error": f"Internal issuance error (ref {ref})", "ref": ref}, status=500
            )

        _LOGGER.info("Issued Amazon Root CA 1 cert for %s (expires %s)", hostname, result["not_after"])
        return web.json_response(result, status=200)

    app.router.add_get("/health", handle_health)
    app.router.add_post("/v1/hostname", handle_info)
    app.router.add_post("/v1/issue", handle_issue)
    return app


def main() -> None:
    host = os.environ.get("OPENIX_BIND_HOST", "0.0.0.0")
    port = int(os.environ.get("OPENIX_BIND_PORT", "8080"))
    web.run_app(create_app(), host=host, port=port, access_log=None)


if __name__ == "__main__":
    main()
