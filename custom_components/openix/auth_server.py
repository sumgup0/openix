"""On-demand local HTTPS /auth server for zero-cloud Winix C545 provisioning.

Runs ONLY while the user has opened a pairing window in Home Assistant. Serves
the exact two-step HTTPS exchange that WFM60-SFP201 executes after SoftAP DP0400:
  1. GET /auth/register/token/{MAC_UPPER}         -> S100 + 10-char one-time token
  2. GET /auth/register/auth/{MAC_UPPER}/{TOKEN}  -> S100 + freshly minted deviceCert + PKCS#1 privateKey

In a window with a key, /auth is followed by /{KEY} in both. The purifier takes that from the
address the pairing helper gives it; a request without the key gets a 404.

Never contacts Winix cloud servers. Every key is minted locally against Home
Assistant's own 25-year Openix Local Device CA.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import ssl
import string
import time
from collections.abc import Awaitable, Callable
from typing import Any, NamedTuple

from .certs import OpenixCertStore
from .const import DEFAULT_HANDSHAKE_TIMEOUT_S, SOCKET_CLOSE_TIMEOUT_S
from .mqtt_server import ListenerLimits, TlsGate

_LOGGER = logging.getLogger(__name__)

_TOKEN_PATH_RE = re.compile(r"^/auth/register/token/([0-9A-Fa-f]{12})/?$")
_AUTH_PATH_RE = re.compile(r"^/auth/register/auth/([0-9A-Fa-f]{12})/([A-Za-z0-9_-]{4,64})/?$")
# An address with a key: the segment between /auth and the path the purifier appends
_KEYED_PATH_RE = re.compile(r"^/auth/([^/]*)(/register/.*)$")
# Whatever stands where a key belongs, also one from an earlier window
_KEY_SEGMENT_RE = re.compile(r"^(/+auth/+)(?!register(?:/|$))[^/]+")
_TOKEN_ALPHABET = string.ascii_uppercase + string.digits
_TOKEN_TTL_S = 300.0
_WINDOW_KEY_ALPHABET = string.ascii_letters + string.digits
# 62**16 is about 95 bits, for a secret that can only be guessed online and only while a pairing
# window is open. A C545 accepts at most about 63 characters for the whole /auth address (measured
# 2026-12-21: 63 works, 71 does not); 16 leaves room for the relay's hostname with any port.
WINDOW_KEY_LEN = 16
_MAX_PENDING_TOKENS = 64  # LAN noise must not be able to grow the token table without bound

# Half of the broker's limits (sizing reasons are at `BROKER_LIMITS`). Pairing is one unit at a
# time in the wizard, each unit makes two short connections one after the other, and the listener
# exists only while a pairing window is open: 8 handshakes per address is still four units behind
# one router with a stale attempt each. No client certificate is asked for here, so a finished
# handshake proves nothing; what frees those connections is the 15 s request timeout and, for a
# client that got its answer but never closes, `SOCKET_CLOSE_TIMEOUT_S` (asyncio waits 30 s).
AUTH_LIMITS = ListenerLimits(connections=32, connections_per_host=16, handshakes=16, handshakes_per_host=8)


def new_window_key() -> str:
    """A fresh one-time key for a pairing window."""
    return "".join(secrets.choice(_WINDOW_KEY_ALPHABET) for _ in range(WINDOW_KEY_LEN))


class Refusal(NamedTuple):
    """Why a purifier may not have a certificate now.

    `stage` is a short fixed id: the pairing helpers choose their message by it. `reason` ends
    a sentence in the pairing log. `report_mac` False keeps the MAC out of the event, so the
    status JSON gives no `mac_tail` for it: anyone on the network can ask for a made-up MAC
    with the tail of a real purifier, and its helper would take the refusal for its own.
    """

    stage: str
    reason: str
    report_mac: bool = True


def _printable(text: str, limit: int = 80) -> str:
    """Make untrusted LAN input safe for logs and the pairing UI (ASCII only, bounded)."""
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in text)
    return cleaned if len(cleaned) <= limit else cleaned[:limit] + "..."


def _format_mac(mac_upper: str) -> str:
    return ":".join(mac_upper[i : i + 2] for i in range(0, 12, 2))


def _http_json_response(status: int, reason: str, body: dict[str, Any]) -> bytes:
    raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
    headers = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: application/json; charset=utf-8\r\n"
        f"Content-Length: {len(raw)}\r\n"
        f"Cache-Control: no-cache\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii")
    return headers + raw


def _rejected_response() -> bytes:
    """What Winix's own server answers for a purifier it does not know; the unit asks again."""
    return _http_json_response(
        200,
        "OK",
        {
            "headers": {"resultCode": "F100", "resultMessage": "valid pairing info not found"},
            "body": {},
            "statusCode": 200,
        },
    )


class OpenixAuthServer:
    """Temporary TLS 1.2 local /auth server started during purifier pairing."""

    def __init__(
        self,
        cert_store: OpenixCertStore,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 443,
        on_event: Callable[[str, str, dict[str, Any] | None], None] | None = None,
        on_issued: Callable[[str, str, str], Awaitable[None]] | None = None,
        may_issue: Callable[[str, str], Refusal | None] | None = None,
        on_minting: Callable[[str, str], object] | None = None,
        token_for: Callable[[str], str | None] | None = None,
    ) -> None:
        self._certs = cert_store
        self.bind_host = bind_host
        self.port = port
        self._on_event = on_event
        # Awaited with (MAC, peer address, certificate PEM) before a certificate is sent. If it
        # raises, the purifier gets an error instead of a certificate nobody knows about.
        self._on_issued = on_issued
        # Asked with (MAC, peer address) at both requests and again when the certificate is
        # ready: why this MAC may not have one now, or None when it may
        self._may_issue = may_issue
        # Told (MAC, peer address) once the token is accepted and before the key is generated,
        # which takes a while: from here on the MAC can be reserved for this address
        self._on_minting = on_minting
        # Asked with the MAC for the token it must get, or None for a random one. The purifier
        # builds its device id from the token, so a known one has to get its old token again.
        self._token_for = token_for
        # The key every request must carry in its path (/auth/<key>/register/...), or None when
        # this window has none. Set before `async_start`, and not cleared by `async_stop`: a
        # request still being handled must not find a server that asks for nothing.
        self.window_key: str | None = None
        self._server: asyncio.AbstractServer | None = None
        # Read for every new connection, so a renewal can swap it without closing the window
        self._ssl_ctx: ssl.SSLContext | None = None
        self._tokens: dict[str, tuple[str, float]] = {}  # mac_upper -> (token, expires_at)
        self._active_writers: set[asyncio.StreamWriter] = set()
        self._tasks: set[asyncio.Task[None]] = set()
        self._gate = TlsGate(AUTH_LIMITS, lambda message: self._emit("warning", message))
        self._lifecycle_lock = asyncio.Lock()

    @property
    def is_running(self) -> bool:
        return self._server is not None

    def _emit(self, level: str, message: str, meta: dict[str, Any] | None = None) -> None:
        if level == "error":
            _LOGGER.error("Openix /auth: %s", message)
        elif level == "warning":
            _LOGGER.warning("Openix /auth: %s", message)
        else:
            _LOGGER.info("Openix /auth: %s", message)
        if self._on_event:
            self._on_event(level, message, meta)

    async def async_start(self) -> None:
        """Bind and start the TLS 1.2 /auth listener."""
        async with self._lifecycle_lock:
            if self._server is not None:
                return
            self._ssl_ctx = await self._certs.async_build_ssl_context(require_client_cert=False)
            try:
                # Plain TCP here on purpose: `TlsGate` starts TLS on every connection it lets in
                self._server = await asyncio.start_server(
                    self._client_connected,
                    host=self.bind_host,
                    port=self.port,
                    reuse_address=True,
                )
            except OSError as err:
                self._ssl_ctx = None
                self._emit(
                    "error",
                    f"Cannot bind local pairing endpoint on port {self.port}: {err}. "
                    "If another app uses port 443, check Hub & Port Settings.",
                    {"port": self.port, "error": str(err)},
                )
                raise
            self._tokens.clear()
            self._emit(
                "info",
                f"Local pairing server listening on TLS port {self.port} — waiting for purifier.",
                {"port": self.port},
            )

    async def async_stop(self) -> None:
        """Stop the temporary /auth listener and clear pending tokens."""
        async with self._lifecycle_lock:
            self._tokens.clear()
            if self._server is None:
                return
            server = self._server
            self._server = None
            self._ssl_ctx = None  # holds the broker key: keep it only while the window is open
            server.close()
            if hasattr(server, "close_clients"):
                server.close_clients()
            # Before the first await below: a handshake whose socket is torn down while its task
            # still waits ends "successfully" without a transport, and asyncio then logs an
            # AttributeError when the writer is collected (Python 3.14.3).
            tasks = list(self._tasks)
            for task in tasks:
                task.cancel()
            for w in list(self._active_writers):
                await self._close_writer(w)
            self._active_writers.clear()
            if tasks:
                await asyncio.wait(tasks, timeout=SOCKET_CLOSE_TIMEOUT_S)
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass
            self._emit("info", "Local pairing server closed.", None)

    async def async_reload_tls(self) -> None:
        """Serve the stored certificate to new connections; a no-op while the server is stopped.

        The new context is built before anything changes, so a failure leaves the old one in
        use and the caller can try again. Neither the listener nor the pending tokens are
        touched: a renewal must not close a pairing window or break a pairing in progress.
        Connections already in their handshake keep the context they started with.
        """
        async with self._lifecycle_lock:
            if self._server is None:
                return
            ssl_ctx = await self._certs.async_build_ssl_context(require_client_cert=False)
            self._ssl_ctx = ssl_ctx

    def _client_connected(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        # Synchronous on purpose: `TlsGate.accept` must run in this callback (see AGENTS.md)
        ssl_ctx = self._ssl_ctx
        if ssl_ctx is None:
            # Only reachable while the listener is being torn down
            writer.close()
            return
        task = self._gate.accept(
            reader,
            writer,
            ssl_ctx=ssl_ctx,
            handler=self._handle_client,
            handshake_timeout_s=DEFAULT_HANDSHAKE_TIMEOUT_S,
            shutdown_timeout_s=SOCKET_CLOSE_TIMEOUT_S,
        )
        if task is not None:
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._active_writers.add(writer)
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
        try:
            try:
                raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
            except TimeoutError:
                self._emit("warning", f"Pairing connection from {peer_ip} timed out waiting for HTTP request.")
                return
            except asyncio.LimitOverrunError:
                self._emit("warning", f"Pairing request from {peer_ip} exceeded header size limit.")
                return
            except (asyncio.IncompleteReadError, ssl.SSLError, OSError) as err:
                self._emit("warning", f"Pairing connection from {peer_ip} ended early: {err}")
                return

            request_line = raw_req.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            parts = request_line.split()
            if len(parts) < 2:
                writer.write(_http_json_response(400, "Bad Request", {"error": "malformed request"}))
                await writer.drain()
                return
            method, path = parts[0].upper(), parts[1].split("?", 1)[0]
            if method != "GET":
                writer.write(_http_json_response(405, "Method Not Allowed", {"error": "GET only"}))
                await writer.drain()
                return

            response = await self._route_request(path, peer_ip)
            writer.write(response)
            await writer.drain()
        except Exception as err:  # noqa: BLE001
            self._emit("error", f"Error handling pairing request from {peer_ip}: {err}")
            try:
                writer.write(
                    _http_json_response(
                        500,
                        "Internal Server Error",
                        {
                            "headers": {"resultCode": "F500", "resultMessage": "internal error"},
                            "body": {},
                            "statusCode": 500,
                        },
                    )
                )
                await writer.drain()
            except OSError:
                pass
        finally:
            self._active_writers.discard(writer)
            await self._close_writer(writer)

    def _remember_token(self, mac_upper: str, token: str, now: float) -> None:
        for stale in [m for m, (_, exp) in self._tokens.items() if exp < now]:
            del self._tokens[stale]
        while mac_upper not in self._tokens and len(self._tokens) >= _MAX_PENDING_TOKENS:
            del self._tokens[min(self._tokens, key=lambda m: self._tokens[m][1])]
        self._tokens[mac_upper] = (token, now + _TOKEN_TTL_S)

    def forget_mac(self, mac_upper: str) -> None:
        """Drop a pending token: its purifier was removed and has to start over."""
        self._tokens.pop(mac_upper, None)

    def _refused(self, mac_upper: str, peer_ip: str) -> bool:
        """Whether this MAC may not have a certificate now; logs why."""
        refusal = self._may_issue(mac_upper, peer_ip) if self._may_issue is not None else None
        if refusal is None:
            return False
        meta: dict[str, Any] = {"stage": refusal.stage, "ip": peer_ip}
        if refusal.report_mac:
            meta["mac"] = mac_upper
        self._emit(
            "warning",
            f"Purifier {_format_mac(mac_upper)} ({peer_ip}) was not given a certificate: {refusal.reason}.",
            meta,
        )
        return True

    def _masked(self, path: str) -> str:
        """A request path that may be logged and shown on the page anyone can open."""
        if self.window_key:
            path = path.replace(self.window_key, "[key]")
        return _KEY_SEGMENT_RE.sub(r"\1[key]", path)

    def _not_found(self, path: str, peer_ip: str) -> bytes:
        safe_path = _printable(self._masked(path))
        self._emit(
            "warning",
            f"Unexpected pairing path '{safe_path}' from {peer_ip}.",
            {"stage": "unknown_path", "path": safe_path, "ip": peer_ip},
        )
        return _http_json_response(404, "Not Found", {"error": "not found"})

    def _without_key(self, path: str, key: str, peer_ip: str) -> str | None:
        """The path with the window's key taken out, or None when it does not carry that key.

        A refusal is logged per kind of request: whether a purifier keeps the key in its second
        request is only known from the log.
        """
        keyed = _KEYED_PATH_RE.match(path)
        supplied, plain = (keyed.group(1), "/auth" + keyed.group(2)) if keyed else ("", path)
        # As bytes: compare_digest refuses text that is not ASCII
        if secrets.compare_digest(supplied.encode(), key.encode()):
            return plain
        token, cert = _TOKEN_PATH_RE.match(plain), _AUTH_PATH_RE.match(plain)
        asked = token or cert
        if asked is None:
            self._not_found(path, peer_ip)
            return None
        mac_upper = asked.group(1).upper()
        self._emit(
            "warning",
            f"Purifier {_format_mac(mac_upper)} ({peer_ip}) asked for a "
            f"{'setup token' if token else 'certificate'} "
            f"{'with a wrong' if keyed else 'without the'} pairing key: refused.",
            # No "mac": any device on the network can send this with a MAC it made up, and the
            # unauthenticated status page would show its end as if it were a purifier's
            {"stage": "window_key", "ip": peer_ip},
        )
        return None

    async def _route_request(self, path: str, peer_ip: str) -> bytes:
        now = time.monotonic()
        with_key = ""
        if self.window_key is not None:
            plain = self._without_key(path, self.window_key, peer_ip)
            if plain is None:
                return _http_json_response(404, "Not Found", {"error": "not found"})
            path, with_key = plain, " with the pairing key"

        # Request #1: GET /auth/register/token/{MAC_UPPER}
        m_tok = _TOKEN_PATH_RE.match(path)
        if m_tok:
            mac_upper = m_tok.group(1).upper()
            if self._refused(mac_upper, peer_ip):
                return _rejected_response()
            # Repeat requests inside the token's lifetime get the same token with its original
            # expiry. Minting a fresh one each time let any LAN host invalidate the token a real
            # purifier was about to present, blocking its pairing for as long as it kept asking.
            pending = self._tokens.get(mac_upper)
            if pending is not None and pending[1] >= now:
                token = pending[0]
            else:
                token = (self._token_for(mac_upper) if self._token_for is not None else None) or (
                    "".join(secrets.choice(_TOKEN_ALPHABET) for _ in range(10))
                )
                self._remember_token(mac_upper, token, now)
            self._emit(
                "info",
                f"Purifier {_format_mac(mac_upper)} ({peer_ip}) requested setup token{with_key} — issued.",
                {"stage": "token", "mac": mac_upper, "ip": peer_ip},
            )
            return _http_json_response(
                200,
                "OK",
                {
                    "headers": {"resultCode": "S100", "resultMessage": "token is generated"},
                    "body": {"token": token},
                    "statusCode": 200,
                },
            )

        # Request #2: GET /auth/register/auth/{MAC_UPPER}/{TOKEN}
        m_auth = _AUTH_PATH_RE.match(path)
        if m_auth:
            mac_upper = m_auth.group(1).upper()
            supplied = m_auth.group(2)
            if self._refused(mac_upper, peer_ip):
                return _rejected_response()
            expected = self._tokens.get(mac_upper)
            if not expected or expected[1] < now or not secrets.compare_digest(expected[0], supplied):
                self._emit(
                    "warning",
                    f"Purifier {_format_mac(mac_upper)} ({peer_ip}) sent invalid or expired setup token.",
                    {"stage": "auth_rejected", "mac": mac_upper, "ip": peer_ip},
                )
                return _rejected_response()

            # One-time token consumed; mint 25-year local mTLS device cert + PKCS#1 private key
            del self._tokens[mac_upper]
            if self._on_minting is not None:
                self._on_minting(mac_upper, peer_ip)
            # RSA-2048 key generation takes 0.1-2+ s: never on the event loop (it would stall the
            # MQTT broker and every other purifier's handshake while a unit is pairing).
            device_cert_pem, private_key_pem = await asyncio.to_thread(self._certs.mint_device_credentials, mac_upper)
            # It may have connected meanwhile with the certificate from an earlier request
            if self._refused(mac_upper, peer_ip):
                return _rejected_response()
            if self._on_issued is not None:
                await self._on_issued(mac_upper, peer_ip, device_cert_pem)
            payload = {
                "headers": {"resultCode": "S100", "resultMessage": "device Info generated"},
                "body": {
                    "privateKey": private_key_pem,
                    "deviceCert": device_cert_pem,
                },
                "statusCode": 200,
            }
            resp_bytes = _http_json_response(200, "OK", payload)
            self._emit(
                "info",
                f"Purifier {_format_mac(mac_upper)} ({peer_ip}) received local 25-year mTLS certificate ({len(resp_bytes)} B), requested{with_key or ' without a pairing key'} — waiting for MQTT connection...",
                {"stage": "cert_issued", "mac": mac_upper, "ip": peer_ip},
            )
            return resp_bytes

        return self._not_found(path, peer_ip)

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
