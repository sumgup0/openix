"""Shared test PKI plus in-process fake ACME and relay servers (loopback, no network).

The fake ACME server implements the RFC 8555 subset the Openix client uses and really verifies
every JWS (nonce, url, signature, EAB), so a client bug in signing shows up as a rejected request.
Leaf certificates are signed by a throwaway "Amazon Root CA 1"-named CA so
`validate_c545_chain` accepts them through its issuer-name path.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import hmac
import json
import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.x509.oid import NameOID

from openix.acme import b64u, b64u_decode, derive_relay_hostname


@functools.cache
def server_key() -> rsa.RSAPrivateKey:
    """One shared RSA-2048 key (key generation dominates test time)."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@functools.cache
def other_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _name(cn: str, org: str | None = None) -> x509.Name:
    attrs = []
    if org:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
    attrs.append(x509.NameAttribute(NameOID.COMMON_NAME, cn))
    return x509.Name(attrs)


def _key_usage(*, key_encipherment: bool = True, cert_sign: bool = False) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=key_encipherment,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=cert_sign,
        crl_sign=cert_sign,
        encipher_only=False,
        decipher_only=False,
    )


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def key_pem(key: Any, *, pkcs1: bool = False) -> str:
    fmt = serialization.PrivateFormat.TraditionalOpenSSL if pkcs1 else serialization.PrivateFormat.PKCS8
    return key.private_bytes(serialization.Encoding.PEM, fmt, serialization.NoEncryption()).decode("ascii")


class TestPKI:
    """Root + intermediate shaped like Amazon's chain (names only; the keys are throwaway)."""

    __test__ = False

    def __init__(self, root_cn: str = "Amazon Root CA 1", root_org: str = "Amazon") -> None:
        now = datetime.now(timezone.utc)
        self.root_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        root_name = _name(root_cn, root_org)
        self.root = (
            x509.CertificateBuilder()
            .subject_name(root_name)
            .issuer_name(root_name)
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(self.root_key, hashes.SHA256())
        )
        self.int_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.intermediate = (
            x509.CertificateBuilder()
            .subject_name(_name("Amazon RSA 2048 M01", "Amazon"))
            .issuer_name(root_name)
            .public_key(self.int_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=3000))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(self.root_key, hashes.SHA256())
        )

    @property
    def root_fingerprint(self) -> str:
        return self.root.fingerprint(hashes.SHA256()).hex()

    def leaf(
        self,
        public_key: Any,
        hostname: str,
        *,
        days: float = 45,
        not_before_days: float = -1,
        key_encipherment: bool = True,
        with_key_usage: bool = True,
        with_san: bool = True,
        san_names: list[str] | None = None,
        issuer: tuple[x509.Name, Any] | None = None,
    ) -> x509.Certificate:
        now = datetime.now(timezone.utc)
        issuer_name, signer = issuer or (self.intermediate.subject, self.int_key)
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(hostname))
            .issuer_name(issuer_name)
            .public_key(public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now + timedelta(days=not_before_days))
            .not_valid_after(now + timedelta(days=days))
        )
        if with_san:
            names = san_names if san_names is not None else [hostname]
            builder = builder.add_extension(
                x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False
            )
        if with_key_usage:
            builder = builder.add_extension(
                _key_usage(key_encipherment=key_encipherment), critical=True
            )
        return builder.sign(signer, hashes.SHA256())

    def fullchain(self, leaf: x509.Certificate, *, include_root: bool = True) -> str:
        out = pem(leaf) + pem(self.intermediate)
        if include_root:
            out += pem(self.root)
        return out

    def issue(self, public_key: Any, hostname: str, **kwargs: Any) -> str:
        """PEM fullchain (leaf + intermediate + root) valid for the Openix C545 checks."""
        return self.fullchain(self.leaf(public_key, hostname, **kwargs))


# ----------------------------------------------------------------------------- fake ACME


def _public_key_from_jwk(jwk: dict[str, str]) -> Any:
    if jwk["kty"] == "EC":
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1()}[jwk["crv"]]
        return ec.EllipticCurvePublicNumbers(
            int.from_bytes(b64u_decode(jwk["x"]), "big"),
            int.from_bytes(b64u_decode(jwk["y"]), "big"),
            curve,
        ).public_key()
    return rsa.RSAPublicNumbers(
        int.from_bytes(b64u_decode(jwk["e"]), "big"), int.from_bytes(b64u_decode(jwk["n"]), "big")
    ).public_key()


def _verify_signature(public_key: Any, alg: str, signing_input: bytes, sig: bytes) -> None:
    if alg in ("ES256", "ES384"):
        size = 32 if alg == "ES256" else 48
        der = encode_dss_signature(
            int.from_bytes(sig[:size], "big"), int.from_bytes(sig[size:], "big")
        )
        public_key.verify(der, signing_input, ec.ECDSA(hashes.SHA256() if alg == "ES256" else hashes.SHA384()))
    elif alg == "RS256":
        public_key.verify(sig, signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(f"unsupported alg {alg}")


Override = Callable[[web.Request], web.StreamResponse]


class FakeAcmeServer:
    """RFC 8555 subset: directory, newNonce, newAccount (+EAB), newOrder, finalize, order, cert."""

    def __init__(self, pki: TestPKI, *, eab: tuple[str, bytes] | None = None) -> None:
        self.pki = pki
        self.eab = eab
        self.nonces: set[str] = set()
        self.bad_nonce_remaining = 0
        self.account_jwk: dict[str, str] | None = None
        self.account_url_path = "/acct/1"
        self.accounts_created = 0
        self.orders: dict[str, dict[str, Any]] = {}
        self.requests: list[tuple[str, str]] = []  # (method, endpoint)
        # Scenario knobs
        self.overrides: dict[str, Override] = {}
        self.new_order_status = "ready"
        self.final_status = "valid"  # what polling ends in
        self.after_finalize_status = "processing"
        self.processing_polls = 1
        self.omit_order_location = False
        self.omit_finalize_url = False
        self.omit_account_location = False
        self.no_replay_nonce_header = False
        self.preissue_for: Any = None  # public key for orders that are already valid
        self.leaf_kwargs: dict[str, Any] = {}
        self.app = web.Application()
        r = self.app.router
        r.add_get("/dir", self._directory)
        r.add_route("HEAD", "/nonce", self._new_nonce)
        r.add_post("/new-account", self._wrap("new_account", self._new_account))
        r.add_post("/new-order", self._wrap("new_order", self._new_order))
        r.add_post("/finalize/{oid}", self._wrap("finalize", self._finalize))
        r.add_post("/order/{oid}", self._wrap("order", self._order))
        r.add_post("/cert/{oid}", self._wrap("cert", self._cert))
        r.add_post("/acct/1", self._wrap("acct", self._acct))

    # -- helpers
    def _fresh_nonce(self) -> str:
        nonce = secrets.token_urlsafe(12)
        self.nonces.add(nonce)
        return nonce

    def _reply(self, resp: web.StreamResponse) -> web.StreamResponse:
        if not self.no_replay_nonce_header:
            resp.headers["Replay-Nonce"] = self._fresh_nonce()
        return resp

    def _json(self, status: int, body: Any, **headers: str) -> web.StreamResponse:
        resp = web.Response(
            status=status, text=json.dumps(body), content_type="application/json", headers=headers
        )
        return self._reply(resp)

    def _problem(self, status: int, kind: str, detail: str = "") -> web.StreamResponse:
        resp = web.Response(
            status=status,
            text=json.dumps({"type": f"urn:ietf:params:acme:error:{kind}", "detail": detail}),
            content_type="application/problem+json",
        )
        return self._reply(resp)

    def base(self, request: web.Request) -> str:
        return str(request.url.origin())

    # -- unauthenticated endpoints
    async def _directory(self, request: web.Request) -> web.StreamResponse:
        self.requests.append(("GET", "directory"))
        if "directory" in self.overrides:
            return self.overrides["directory"](request)
        base = self.base(request)
        return web.json_response(
            {
                "newNonce": f"{base}/nonce",
                "newAccount": f"{base}/new-account",
                "newOrder": f"{base}/new-order",
            }
        )

    async def _new_nonce(self, request: web.Request) -> web.StreamResponse:
        self.requests.append((request.method, "new_nonce"))
        if "new_nonce" in self.overrides:
            return self.overrides["new_nonce"](request)
        return self._reply(web.Response(status=200))

    # -- JWS plumbing
    def _wrap(self, name: str, handler: Callable[..., Any]) -> Callable[[web.Request], Any]:
        async def run(request: web.Request) -> web.StreamResponse:
            self.requests.append(("POST", name))
            try:
                body = json.loads(await request.read())
                protected = json.loads(b64u_decode(body["protected"]))
                payload_raw = b64u_decode(body["payload"]) if body["payload"] else b""
                sig = b64u_decode(body["signature"])
            except Exception:  # noqa: BLE001
                return self._problem(400, "malformed", "not a JWS")
            if protected.get("nonce") not in self.nonces:
                return self._problem(400, "badNonce", "unknown nonce")
            self.nonces.discard(protected["nonce"])
            if self.bad_nonce_remaining > 0:
                self.bad_nonce_remaining -= 1
                return self._problem(400, "badNonce", "forced badNonce")
            if protected.get("url") != str(request.url):
                return self._problem(400, "unauthorized", "url mismatch")
            if "jwk" in protected:
                jwk = protected["jwk"]
            elif protected.get("kid") == self.base(request) + self.account_url_path and self.account_jwk:
                jwk = self.account_jwk
            else:
                return self._problem(400, "accountDoesNotExist", "unknown kid")
            signing_input = f"{body['protected']}.{body['payload']}".encode("ascii")
            try:
                _verify_signature(_public_key_from_jwk(jwk), protected["alg"], signing_input, sig)
            except Exception:  # noqa: BLE001
                return self._problem(400, "malformed", "bad JWS signature")
            payload = json.loads(payload_raw) if payload_raw else ""
            if name in self.overrides:
                return self._reply(self.overrides[name](request))
            return await handler(request, protected, payload)

        return run

    # -- authenticated endpoints
    async def _new_account(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        if self.eab is not None:
            eab = payload.get("externalAccountBinding") if isinstance(payload, dict) else None
            if not eab:
                return self._problem(403, "externalAccountRequired", "EAB required")
            kid, key = self.eab
            try:
                eab_prot = json.loads(b64u_decode(eab["protected"]))
                good = (
                    eab_prot["alg"] == "HS256"
                    and eab_prot["kid"] == kid
                    and eab_prot["url"] == str(request.url)
                    and json.loads(b64u_decode(eab["payload"])) == protected["jwk"]
                    and hmac.compare_digest(
                        hmac.new(key, f"{eab['protected']}.{eab['payload']}".encode(), hashlib.sha256).digest(),
                        b64u_decode(eab["signature"]),
                    )
                )
            except Exception:  # noqa: BLE001
                good = False
            if not good:
                return self._problem(401, "unauthorized", "EAB rejected")
        elif isinstance(payload, dict) and "externalAccountBinding" in payload:
            return self._problem(400, "malformed", "unexpected EAB")
        if not (isinstance(payload, dict) and payload.get("termsOfServiceAgreed") is True):
            return self._problem(403, "userActionRequired", "agree to the terms")
        self.account_jwk = protected["jwk"]
        self.accounts_created += 1
        headers = {} if self.omit_account_location else {"Location": self.base(request) + self.account_url_path}
        return self._json(201, {"status": "valid"}, **headers)

    async def _acct(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        return self._json(200, {"status": "valid"})

    async def _new_order(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        host = payload["identifiers"][0]["value"]
        oid = secrets.token_hex(4)
        order = {"id": oid, "host": host, "status": self.new_order_status, "polls_left": self.processing_polls}
        if self.new_order_status == "valid" and self.preissue_for is not None:
            order["cert_pem"] = self.pki.issue(self.preissue_for, host, **self.leaf_kwargs)
        self.orders[oid] = order
        headers = {} if self.omit_order_location else {"Location": f"{self.base(request)}/order/{oid}"}
        return self._json(201, self._order_body(request, order), **headers)

    def _order_body(self, request: web.Request, order: dict[str, Any]) -> dict[str, Any]:
        base = self.base(request)
        body: dict[str, Any] = {
            "status": order["status"],
            "identifiers": [{"type": "dns", "value": order["host"]}],
            "authorizations": [],
        }
        if not self.omit_finalize_url:
            body["finalize"] = f"{base}/finalize/{order['id']}"
        if order["status"] == "valid" and "cert_pem" in order:
            body["certificate"] = f"{base}/cert/{order['id']}"
        return body

    async def _finalize(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        order = self.orders[request.match_info["oid"]]
        if order["status"] != "ready":
            return self._problem(403, "orderNotReady", "order is not ready")
        csr = x509.load_der_x509_csr(b64u_decode(payload["csr"]))
        if not csr.is_signature_valid:
            return self._problem(400, "badCSR", "bad csr signature")
        sans = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if sans.get_values_for_type(x509.DNSName) != [order["host"]]:
            return self._problem(400, "badCSR", "csr names do not match the order")
        order["cert_pem"] = self.pki.issue(csr.public_key(), order["host"], **self.leaf_kwargs)
        order["status"] = self.after_finalize_status
        return self._json(200, self._order_body(request, order))

    async def _order(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        order = self.orders[request.match_info["oid"]]
        if payload != "":
            return self._problem(400, "malformed", "order polls must be POST-as-GET")
        if order["status"] == "processing":
            if order["polls_left"] > 0:
                order["polls_left"] -= 1
            else:
                order["status"] = self.final_status
        return self._json(200, self._order_body(request, order))

    async def _cert(self, request: web.Request, protected: dict, payload: Any) -> web.StreamResponse:
        order = self.orders[request.match_info["oid"]]
        if payload != "":
            return self._problem(400, "malformed", "certificate download must be POST-as-GET")
        return self._reply(
            web.Response(text=order["cert_pem"], content_type="application/pem-certificate-chain")
        )


# ----------------------------------------------------------------------------- fake relay


class FakeRelay:
    """Openix stateless relay: /v1/hostname and /v1/issue, verifying the Ed25519 signed CSR."""

    def __init__(self, pki: TestPKI, base_domain: str = "ox.test") -> None:
        self.pki = pki
        self.base_domain = base_domain
        self.hostname_override: Callable[[web.Request], web.StreamResponse] | None = None
        self.issue_override: Callable[[web.Request], web.StreamResponse] | None = None
        self.issue_delay_s = 0.0
        self.leaf_kwargs: dict[str, Any] = {}
        self.issue_calls = 0
        self.issue_bodies: list[dict[str, Any]] = []
        self.issued_for: list[str] = []
        # Like the Worker's optional OPENIX_ACCESS_KEY gate: when set, every request without the
        # matching X-Openix-Key header gets 401 before it reaches the endpoint.
        self.required_key: str | None = None
        self.seen_keys: list[tuple[str, str | None]] = []  # (path, X-Openix-Key or None) per request
        self.app = web.Application(middlewares=[self._key_gate])
        self.app.router.add_post("/v1/hostname", self._hostname)
        self.app.router.add_post("/v1/issue", self._issue)

    @web.middleware
    async def _key_gate(
        self, request: web.Request, handler: Callable[[web.Request], Any]
    ) -> web.StreamResponse:
        provided = request.headers.get("X-Openix-Key")
        self.seen_keys.append((request.path, provided))
        if self.required_key is not None and provided != self.required_key:
            return web.json_response({"error": "Unauthorized"}, status=401)
        response: web.StreamResponse = await handler(request)
        return response

    async def _hostname(self, request: web.Request) -> web.StreamResponse:
        if self.hostname_override:
            return self.hostname_override(request)
        data = await request.json()
        raw_pub = b64u_decode(data["public_key_b64"])
        return web.json_response(
            {
                "hostname": derive_relay_hostname(raw_pub, self.base_domain),
                "base_domain": self.base_domain,
            }
        )

    async def _issue(self, request: web.Request) -> web.StreamResponse:
        self.issue_calls += 1
        if self.issue_delay_s:
            await asyncio.sleep(self.issue_delay_s)
        data = await request.json()
        self.issue_bodies.append(data)
        if self.issue_override:
            return self.issue_override(request)
        raw_pub = b64u_decode(data["public_key_b64"])
        csr = x509.load_pem_x509_csr(data["csr_pem"].encode("ascii"))
        csr_hash = hashlib.sha256(csr.public_bytes(serialization.Encoding.DER)).hexdigest()
        message = f"openix-issue:{data['timestamp']}:{csr_hash}".encode("ascii")
        try:
            ed25519.Ed25519PublicKey.from_public_bytes(raw_pub).verify(
                b64u_decode(data["signature_b64"]), message
            )
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "bad signature"}, status=403)
        host = derive_relay_hostname(raw_pub, self.base_domain)
        self.issued_for.append(host)
        return web.json_response(
            {"fullchain_pem": self.pki.issue(csr.public_key(), host, **self.leaf_kwargs)}
        )


def ok_text(text: str, status: int = 200) -> Callable[[web.Request], web.StreamResponse]:
    return lambda _request: web.Response(status=status, text=text)


def ok_json(body: Any, status: int = 200) -> Callable[[web.Request], web.StreamResponse]:
    return lambda _request: web.json_response(body, status=status)
