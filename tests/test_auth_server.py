"""Tests for the temporary local /auth pairing server: minting, token table, lifecycle."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, UTC
import json
from pathlib import Path
import ssl
import sys
import threading
from typing import Any
from collections.abc import AsyncIterator

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from openix import auth_server as auth_mod  # noqa: E402
from openix.auth_server import OpenixAuthServer  # noqa: E402
from openix.certs import OpenixCertStore  # noqa: E402


class _MemoryStore:
    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None

    async def async_load(self) -> dict[str, Any] | None:
        return self.data

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = dict(data)


def _seed_server_cert(store: OpenixCertStore, host: str = "localhost") -> str:
    """Install a self-signed RSA-2048 server cert so loopback TLS works without any relay."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    store._data["broker_host"] = host
    store._data["server_cert_pem"] = cert_pem
    store._data["server_key_pem"] = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return cert_pem


def _client_ctx(server_ca_pem: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
    ctx.load_verify_locations(cadata=server_ca_pem)
    return ctx


async def _raw_get(port: int, path: str, server_ca_pem: str) -> bytes:
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=_client_ctx(server_ca_pem), server_hostname="localhost"
    )
    try:
        writer.write(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        await writer.drain()
        return await reader.read()
    finally:
        writer.close()
        await writer.wait_closed()


def _json_body(raw: bytes) -> dict[str, Any]:
    return json.loads(raw.split(b"\r\n\r\n", 1)[1])


@asynccontextmanager
async def _running_server(
    events: list[str] | None = None,
) -> AsyncIterator[tuple[OpenixAuthServer, OpenixCertStore, int, str]]:
    certs = OpenixCertStore(_MemoryStore())
    await certs.async_load()
    server_pem = _seed_server_cert(certs)
    srv = OpenixAuthServer(
        certs,
        bind_host="127.0.0.1",
        port=0,
        on_event=(lambda _lvl, msg, _meta: events.append(msg)) if events is not None else None,
    )
    await srv.async_start()
    assert srv._server is not None
    port = srv._server.sockets[0].getsockname()[1]
    try:
        yield srv, certs, port, server_pem
    finally:
        await srv.async_stop()


async def _pair(port: int, server_pem: str, mac: str) -> bytes:
    token = _json_body(await _raw_get(port, f"/auth/register/token/{mac}", server_pem))["body"]["token"]
    return await _raw_get(port, f"/auth/register/auth/{mac}/{token}", server_pem)


def test_request_two_is_compact_pkcs1_and_minted_off_the_event_loop() -> None:
    async def run() -> None:
        async with _running_server() as (_srv, certs, port, server_pem):
            minted_on: list[int] = []
            real = certs.mint_device_credentials

            def spy(mac_upper: str) -> tuple[str, str]:
                minted_on.append(threading.get_ident())
                return real(mac_upper)

            certs.mint_device_credentials = spy  # type: ignore[method-assign]
            raw = await _pair(port, server_pem, "AABBCC112233")
            body = _json_body(raw)

            assert body["headers"]["resultCode"] == "S100"
            assert body["body"]["privateKey"].startswith("-----BEGIN RSA PRIVATE KEY-----")
            # The stock firmware's receive buffer is ~3.6 KB: keep the JSON compact.
            assert len(raw.split(b"\r\n\r\n", 1)[1]) < 3600
            cert = x509.load_pem_x509_certificate(body["body"]["deviceCert"].encode("ascii"))
            cn = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
            assert cn == "openix-aabbcc112233"
            # RSA keygen on the loop would freeze MQTT for every other purifier.
            assert minted_on and minted_on[0] != threading.get_ident()

    asyncio.run(run())


def test_concurrent_pairings_get_distinct_credentials() -> None:
    macs = ["AABBCC000001", "AABBCC000002", "AABBCC000003"]

    async def run() -> list[dict[str, Any]]:
        async with _running_server() as (_srv, _certs, port, server_pem):
            raws = await asyncio.gather(*(_pair(port, server_pem, mac) for mac in macs))
            return [_json_body(raw) for raw in raws]

    bodies = asyncio.run(run())
    cns = []
    for body in bodies:
        assert body["headers"]["resultCode"] == "S100"
        cert = x509.load_pem_x509_certificate(body["body"]["deviceCert"].encode("ascii"))
        cns.append(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
    assert cns == [f"openix-{mac.lower()}" for mac in macs]
    assert len({body["body"]["privateKey"] for body in bodies}) == 3


def test_pending_token_table_is_bounded_and_prunes_expired() -> None:
    async def run() -> None:
        srv = OpenixAuthServer(None)  # type: ignore[arg-type]  # token requests never touch certs
        total = auth_mod._MAX_PENDING_TOKENS * 3
        for i in range(total):
            await srv._route_request(f"/auth/register/token/{i:012X}", "10.0.0.9")
        assert len(srv._tokens) <= auth_mod._MAX_PENDING_TOKENS
        assert f"{total - 1:012X}" in srv._tokens  # newest request is never the one dropped

        stale_mac = next(iter(srv._tokens))
        srv._tokens[stale_mac] = (srv._tokens[stale_mac][0], 0.0)  # long expired
        await srv._route_request("/auth/register/token/FFFFFFFFFFFF", "10.0.0.9")
        assert stale_mac not in srv._tokens

    asyncio.run(run())


def test_unexpected_path_is_sanitised_before_it_reaches_the_ui_log() -> None:
    async def run() -> list[str]:
        events: list[str] = []
        srv = OpenixAuthServer(None, on_event=lambda _l, msg, _m: events.append(msg))  # type: ignore[arg-type]
        await srv._route_request("/\x1b[31m\u00e9vil\n" + "A" * 500, "10.0.0.9")
        return events

    (message,) = asyncio.run(run())
    assert all(32 <= ord(ch) < 127 for ch in message)
    assert len(message) < 200


def test_concurrent_start_binds_the_port_once(monkeypatch) -> None:
    binds: list[int] = []
    real_start_server = asyncio.start_server

    async def counting(*args: Any, **kwargs: Any) -> asyncio.AbstractServer:
        binds.append(1)
        return await real_start_server(*args, **kwargs)

    monkeypatch.setattr(asyncio, "start_server", counting)

    async def run() -> None:
        certs = OpenixCertStore(_MemoryStore())
        await certs.async_load()
        _seed_server_cert(certs)
        srv = OpenixAuthServer(certs, bind_host="127.0.0.1", port=0)
        await asyncio.gather(srv.async_start(), srv.async_start())
        await srv.async_stop()
        assert not srv.is_running

    asyncio.run(run())
    assert len(binds) == 1  # a second bind would leak the first listener


def test_oversized_header_block_does_not_take_the_server_down() -> None:
    async def run() -> None:
        async with _running_server() as (_srv, _certs, port, server_pem):
            reader, writer = await asyncio.open_connection(
                "127.0.0.1", port, ssl=_client_ctx(server_pem), server_hostname="localhost"
            )
            try:
                writer.write(b"GET /" + b"A" * 200_000)
                await writer.drain()
                await reader.read()
            except (ssl.SSLError, OSError):
                pass  # the server may reset the connection; that is the intended outcome
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except (ssl.SSLError, OSError):
                    pass

            body = _json_body(await _raw_get(port, "/auth/register/token/AABBCC112233", server_pem))
            assert body["headers"]["resultCode"] == "S100"

    asyncio.run(run())


def _replace_server_cert(certs: OpenixCertStore) -> str:
    """What a renewal does: a new state with a new key and certificate, the old one untouched."""
    previous = certs._data
    certs._data = dict(previous)
    return _seed_server_cert(certs)


def test_reloaded_tls_serves_the_new_certificate_while_the_window_and_its_tokens_stay() -> None:
    async def run() -> None:
        async with _running_server() as (srv, certs, port, old_pem):
            mac = "AABBCC112233"
            token = _json_body(await _raw_get(port, f"/auth/register/token/{mac}", old_pem))["body"]["token"]
            listener = srv._server
            new_pem = _replace_server_cert(certs)
            await srv.async_reload_tls()

            assert srv._server is listener  # not restarted: the window stays open as it was
            try:
                await _raw_get(port, f"/auth/register/token/{mac}", old_pem)
            except ssl.SSLCertVerificationError:
                pass
            else:
                raise AssertionError("a new connection was still served the replaced certificate")
            body = _json_body(await _raw_get(port, f"/auth/register/auth/{mac}/{token}", new_pem))
            assert body["headers"]["resultCode"] == "S100"  # the token from before the reload works

    asyncio.run(run())


def test_reloading_tls_while_the_pairing_server_is_stopped_does_nothing() -> None:
    async def run() -> None:
        certs = OpenixCertStore(_MemoryStore())
        await certs.async_load()  # no broker certificate: building a context would raise
        srv = OpenixAuthServer(certs, bind_host="127.0.0.1", port=0)
        await srv.async_reload_tls()
        assert not srv.is_running

    asyncio.run(run())
