"""Pairing HTTP endpoint: hostile or broken requests, token rules, bind failures and shutdown.

Requests are fed straight to `OpenixAuthServer._handle_client` through in-memory streams, so every
branch of the real request handling runs without TLS handshakes or RSA key generation.
"""

from __future__ import annotations

import asyncio
import json
import socket
import ssl
import threading
import time
from typing import Any

import openix.auth_server as auth_mod
import pytest
from openix.auth_server import (
    OpenixAuthServer,
    Refusal,
    _format_mac,
    _http_json_response,
    _printable,
)
from stream_helpers import FakeWriter

MAC = "AABBCC112233"


class Events:
    def __init__(self) -> None:
        self.items: list[tuple[str, str, dict[str, Any] | None]] = []

    def __call__(self, level: str, message: str, meta: dict[str, Any] | None = None) -> None:
        self.items.append((level, message, meta))

    def stages(self) -> list[str]:
        return [m["stage"] for _l, _msg, m in self.items if m and "stage" in m]

    def levels(self) -> list[str]:
        return [lvl for lvl, _m, _meta in self.items]


class StubCerts:
    """Stands in for the certificate store: minting is fast and TLS contexts are empty."""

    def __init__(self) -> None:
        self.minted: list[str] = []

    def mint_device_credentials(self, mac: str) -> tuple[str, str]:
        self.minted.append(mac)
        return (f"CERT-{mac}", f"KEY-{mac}")

    async def async_build_ssl_context(self, *, require_client_cert: bool) -> ssl.SSLContext:
        assert require_client_cert is False  # the pairing endpoint must not demand a client cert
        return ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)


def make_server(**kwargs: Any) -> tuple[OpenixAuthServer, Events, StubCerts]:
    events, certs = Events(), StubCerts()
    return OpenixAuthServer(certs, on_event=events, **kwargs), events, certs  # type: ignore[arg-type]


async def exchange(
    srv: OpenixAuthServer,
    raw: bytes,
    *,
    eof: bool = True,
    limit: int = 2**16,
    writer: FakeWriter | None = None,
    error: Exception | None = None,
) -> tuple[FakeWriter, int | None, dict[str, str], Any]:
    reader = asyncio.StreamReader(limit=limit)
    reader.feed_data(raw)
    if eof:
        reader.feed_eof()
    if error is not None:
        reader.set_exception(error)
    writer = writer or FakeWriter()
    await srv._handle_client(reader, writer)  # type: ignore[arg-type]
    return (writer, *parse_response(bytes(writer.buffer)))


def parse_response(data: bytes) -> tuple[int | None, dict[str, str], Any]:
    if not data:
        return None, {}, None
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode().split("\r\n")
    status = int(lines[0].split()[1])
    headers = {k.lower(): v for k, v in (line.split(": ", 1) for line in lines[1:])}
    assert int(headers["content-length"]) == len(body)  # the length we promise is the length we send
    return status, headers, json.loads(body)


def get(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()


def run(coro: Any) -> Any:
    return asyncio.run(coro)


# ------------------------------------------------------------------ small helpers


def test_untrusted_text_is_made_printable_and_bounded() -> None:
    assert _printable("ok /path") == "ok /path"
    assert _printable("a\x00b\x7f\u00e9\n") == "a?b???"
    assert _printable("x" * 80) == "x" * 80
    assert _printable("x" * 81) == "x" * 80 + "..."


def test_mac_formatting_and_json_responses() -> None:
    assert _format_mac("AABBCC112233") == "AA:BB:CC:11:22:33"
    raw = _http_json_response(418, "Teapot", {"k": "é"})
    status, headers, body = parse_response(raw)
    assert (status, body) == (418, {"k": "é"})
    assert headers["connection"] == "close" and headers["content-type"].startswith("application/json")
    assert raw.startswith(b"HTTP/1.1 418 Teapot\r\n")


# ------------------------------------------------------------------ request parsing


@pytest.mark.parametrize("raw", [b"\r\n\r\n", b"GET\r\n\r\n", b"   \r\n\r\n"], ids=["blank", "no-path", "spaces"])
def test_request_line_without_a_path_is_a_400(raw: bytes) -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        writer, status, _headers, body = await exchange(srv, raw)
        assert status == 400 and body == {"error": "malformed request"}
        assert writer.closed and not srv._active_writers and not events.items

    run(go())


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "HEAD", "OPTIONS"])
def test_only_get_is_served(method: str) -> None:
    async def go() -> None:
        srv, _events, certs = make_server()
        writer, status, _h, body = await exchange(srv, f"{method} /auth/register/token/{MAC} HTTP/1.1\r\n\r\n".encode())
        assert status == 405 and body == {"error": "GET only"}
        assert not srv._tokens and not certs.minted  # a refused request must not have side effects
        assert writer.closed

    run(go())


def test_method_is_case_insensitive_and_the_query_string_is_ignored() -> None:
    async def go() -> None:
        srv, _events, _ = make_server()
        _w, status, _h, body = await exchange(srv, f"get /auth/register/token/{MAC}?x=1&y=2 HTTP/1.1\r\n\r\n".encode())
        assert status == 200 and body["headers"]["resultCode"] == "S100"
        assert MAC in srv._tokens

    run(go())


def test_connection_that_closes_before_finishing_the_request_gets_no_reply() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        for raw in (b"", b"GET /auth/reg"):
            writer, status, _h, _b = await exchange(srv, raw)
            assert status is None and writer.closed
        assert events.levels() == ["warning", "warning"] and not srv._active_writers

    run(go())


def test_connection_reset_while_reading_is_a_warning_not_a_crash() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        writer, status, _h, _b = await exchange(srv, b"", eof=False, error=ConnectionResetError("reset"))
        assert status is None and writer.closed and events.levels() == ["warning"]

    run(go())


def test_header_block_larger_than_the_stream_limit_is_dropped_with_a_warning() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        writer, status, _h, _b = await exchange(srv, b"GET /" + b"A" * 500, eof=False, limit=64)
        assert status is None and writer.closed
        assert events.levels() == ["warning"]

    run(go())


def test_client_that_never_finishes_its_request_is_cut_off(monkeypatch: pytest.MonkeyPatch) -> None:
    real = asyncio.wait_for
    asked: list[float | None] = []

    async def fast(awaitable: Any, timeout: float | None) -> Any:
        asked.append(timeout)
        return await real(awaitable, timeout=0.05)

    monkeypatch.setattr(auth_mod.asyncio, "wait_for", fast)

    async def go() -> None:
        srv, events, _ = make_server()
        writer, status, _h, _b = await exchange(srv, b"GET /auth", eof=False)
        assert status is None and writer.closed and not srv._active_writers
        assert events.levels() == ["warning"]

    run(go())
    assert asked == [15.0]  # a stalled purifier ties up a connection for 15 s at most


# ------------------------------------------------------------------ routing and tokens


def test_unknown_paths_are_404_and_logged_sanitised() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        for path in (
            "/",
            "/auth",
            f"/auth/register/token/{MAC[:-1]}",
            f"/auth/register/token/{MAC}Z",
            "/auth/register/token/%41ABBCC112233",
            f"/auth/register/auth/{MAC}/abc",
        ):
            _w, status, _h, body = await exchange(srv, get(path))
            assert (status, body) == (404, {"error": "not found"}), path
        assert events.stages() == ["unknown_path"] * 6 and set(events.levels()) == {"warning"}
        assert not srv._tokens

    run(go())


def test_token_request_accepts_either_case_and_a_trailing_slash() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        _w, status, _h, body = await exchange(srv, get(f"/auth/register/token/{MAC.lower()}/"))
        assert status == 200
        token = body["body"]["token"]
        assert len(token) == 10 and token.isalnum() and token == token.upper()
        assert srv._tokens[MAC][0] == token  # stored under the upper-case MAC
        assert events.stages() == ["token"]

    run(go())


def test_a_repeat_token_request_returns_the_pending_token_and_keeps_its_expiry() -> None:
    # Was test_a_new_token_request_replaces_the_old_token: replacing the token let any LAN host
    # invalidate the one a purifier was about to present, so a repeat now returns the same token.
    async def go() -> None:
        srv, _events, certs = make_server()
        first = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        expires_at = srv._tokens[MAC][1]
        second = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        assert first == second
        assert srv._tokens[MAC][1] == expires_at  # repeats must not keep a token alive forever
        _w, _s, _h, ok = await exchange(srv, get(f"/auth/register/auth/{MAC}/{first}"))
        assert ok["headers"]["resultCode"] == "S100" and certs.minted == [MAC]

    run(go())


def test_a_token_request_after_the_pending_token_expired_mints_a_new_one() -> None:
    async def go() -> None:
        srv, _events, certs = make_server()
        first = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        srv._tokens[MAC] = (first, time.monotonic() - 1)
        second = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        assert second != first
        _w, _s, _h, stale = await exchange(srv, get(f"/auth/register/auth/{MAC}/{first}"))
        assert stale["headers"]["resultCode"] == "F100" and not certs.minted
        _w, _s, _h, fresh = await exchange(srv, get(f"/auth/register/auth/{MAC}/{second}"))
        assert fresh["headers"]["resultCode"] == "S100"

    run(go())


def test_token_works_once_and_only_for_its_own_mac() -> None:
    async def go() -> None:
        srv, events, certs = make_server()
        token = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]

        _w, _s, _h, other_mac = await exchange(srv, get(f"/auth/register/auth/AABBCC000001/{token}"))
        assert other_mac["headers"]["resultCode"] == "F100"
        assert MAC in srv._tokens  # a stranger's failed guess does not burn the real token

        _w, status, _h, ok = await exchange(srv, get(f"/auth/register/auth/{MAC.lower()}/{token}"))
        assert status == 200 and ok["headers"]["resultCode"] == "S100"
        assert ok["body"] == {"privateKey": f"KEY-{MAC}", "deviceCert": f"CERT-{MAC}"}
        assert certs.minted == [MAC] and MAC not in srv._tokens

        _w, _s, _h, again = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert again["headers"]["resultCode"] == "F100" and again["body"] == {}
        assert certs.minted == [MAC]  # no second certificate for a replayed token
        assert events.stages() == ["token", "auth_rejected", "cert_issued", "auth_rejected"]

    run(go())


def test_wrong_token_is_rejected_and_leaves_the_real_one_usable() -> None:
    async def go() -> None:
        srv, _events, certs = make_server()
        token = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        wrong = ("B" if token[0] == "A" else "A") + token[1:]
        _w, _s, _h, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{wrong}"))
        assert body["headers"]["resultCode"] == "F100" and not certs.minted
        _w, _s, _h, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert body["headers"]["resultCode"] == "S100"

    run(go())


def test_expired_token_is_rejected_even_with_the_right_value() -> None:
    async def go() -> None:
        srv, _events, certs = make_server()
        token = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]
        srv._tokens[MAC] = (token, time.monotonic() - 1)
        _w, _s, _h, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert body["headers"]["resultCode"] == "F100" and not certs.minted

    run(go())


def test_auth_without_ever_asking_for_a_token_is_rejected() -> None:
    async def go() -> None:
        srv, _events, certs = make_server()
        _w, status, _h, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/ABCDEFGHIJ"))
        assert status == 200 and body["headers"]["resultCode"] == "F100" and not certs.minted

    run(go())


def test_internal_failure_is_a_500_and_reported_but_does_not_kill_the_server(monkeypatch: pytest.MonkeyPatch) -> None:
    async def go() -> None:
        srv, events, certs = make_server()
        token = (await exchange(srv, get(f"/auth/register/token/{MAC}")))[3]["body"]["token"]

        def broken(_mac: str) -> tuple[str, str]:
            raise RuntimeError("entropy source down")

        monkeypatch.setattr(certs, "mint_device_credentials", broken)
        writer, status, _h, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert status == 500 and body["headers"]["resultCode"] == "F500" and writer.closed
        assert events.levels()[-1] == "error"
        assert not srv._active_writers

        _w, status, _h, _b = await exchange(srv, get(f"/auth/register/token/{MAC}"))
        assert status == 200  # still serving

    run(go())


def test_500_reply_to_a_peer_that_already_left_is_swallowed() -> None:
    async def go() -> None:
        srv, events, _ = make_server()

        async def boom(_path: str, _ip: str) -> bytes:
            raise RuntimeError("bug")

        srv._route_request = boom  # type: ignore[method-assign]
        writer = FakeWriter()
        writer.drain_error = ConnectionResetError("peer gone")
        _w, _s, _h, _b = await exchange(srv, get("/x"), writer=writer)
        assert writer.closed and events.levels() == ["error"]

    run(go())


def test_peer_without_an_address_is_still_served() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        _w, status, _h, _b = await exchange(srv, get(f"/auth/register/token/{MAC}"), writer=FakeWriter(peername=None))
        assert status == 200
        assert "unknown" in events.items[0][1]

    run(go())


def test_server_without_an_event_listener_still_works() -> None:
    async def go() -> None:
        srv = OpenixAuthServer(StubCerts())  # type: ignore[arg-type]
        _w, status, _h, _b = await exchange(srv, get(f"/auth/register/token/{MAC}"))
        assert status == 200

    run(go())


# ------------------------------------------------------------------ lifecycle


def test_bind_failure_is_reported_raised_and_leaves_the_server_restartable() -> None:
    async def go() -> None:
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        blocker.listen()
        port = blocker.getsockname()[1]
        srv, events, _ = make_server(bind_host="127.0.0.1", port=port)
        try:
            with pytest.raises(OSError):
                await srv.async_start()
            assert not srv.is_running
            (level, message, meta) = events.items[-1]
            assert level == "error" and meta is not None and meta["port"] == port and str(port) in message

            blocker.close()  # the other app goes away: pairing can now be retried
            await srv.async_start()
            assert srv.is_running
        finally:
            blocker.close()
            await srv.async_stop()
        assert not srv.is_running

    run(go())


def test_starting_clears_old_tokens_and_a_second_start_is_a_no_op() -> None:
    async def go() -> None:
        srv, events, _ = make_server(bind_host="127.0.0.1", port=0)
        srv._tokens["STALE"] = ("x", time.monotonic() + 100)
        try:
            await srv.async_start()
            assert srv._tokens == {}
            before = len(events.items)
            first = srv._server
            await srv.async_start()
            assert srv._server is first and len(events.items) == before
        finally:
            await srv.async_stop()

    run(go())


def test_stop_when_not_running_only_forgets_tokens() -> None:
    async def go() -> None:
        srv, events, _ = make_server()
        srv._tokens[MAC] = ("T", time.monotonic() + 100)
        await srv.async_stop()
        await srv.async_stop()
        assert srv._tokens == {} and not events.items

    run(go())


def test_stop_closes_open_connections_and_survives_a_listener_that_will_not_close() -> None:
    class Listener:
        def __init__(self) -> None:
            self.calls: list[str] = []

        def close(self) -> None:
            self.calls.append("close")

        def close_clients(self) -> None:
            self.calls.append("close_clients")

        async def wait_closed(self) -> None:
            raise RuntimeError("stuck")

    async def go() -> None:
        srv, events, _ = make_server()
        listener = Listener()
        srv._server = listener  # type: ignore[assignment]
        open_conn, broken_conn = FakeWriter(), FakeWriter()

        async def failing_wait_closed() -> None:
            raise OSError("already torn down")

        broken_conn.wait_closed = failing_wait_closed  # type: ignore[method-assign]
        srv._active_writers = {open_conn, broken_conn}  # type: ignore[assignment]
        srv._tokens[MAC] = ("T", time.monotonic() + 100)
        await srv.async_stop()
        assert listener.calls == ["close", "close_clients"]
        assert open_conn.closed and broken_conn.closed and not srv._active_writers
        assert srv._tokens == {} and not srv.is_running
        assert events.items[-1][0] == "info"

    run(go())


# ------------------------------------------------------------------ reporting issued certificates


async def _token(srv: OpenixAuthServer) -> str:
    _w, _status, _headers, body = await exchange(srv, get(f"/auth/register/token/{MAC}"))
    return str(body["body"]["token"])


def test_an_issued_certificate_is_reported_before_the_purifier_gets_it() -> None:
    async def go() -> None:
        writer = FakeWriter()
        reported: list[tuple[str, str, str, bytes]] = []

        async def on_issued(mac: str, peer_ip: str, cert_pem: str) -> None:
            await asyncio.sleep(0)
            reported.append((mac, peer_ip, cert_pem, bytes(writer.buffer)))

        srv, _events, _certs = make_server(on_issued=on_issued)
        token = await _token(srv)
        assert reported == []  # a token alone is not a certificate
        _w, status, _headers, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"), writer=writer)
        assert status == 200 and body["body"]["deviceCert"] == f"CERT-{MAC}"
        assert reported == [(MAC, "10.0.0.5", f"CERT-{MAC}", b"")]

    asyncio.run(go())


def test_a_certificate_that_could_not_be_recorded_is_not_handed_out() -> None:
    async def go() -> None:
        async def on_issued(mac: str, peer_ip: str, cert_pem: str) -> None:
            raise RuntimeError("cannot record")

        srv, events, _certs = make_server(on_issued=on_issued)
        token = await _token(srv)
        writer, status, _headers, _body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert status == 500
        assert b"CERT-" not in writer.buffer and b"KEY-" not in writer.buffer
        assert "cert_issued" not in events.stages()

    asyncio.run(go())


def test_a_refused_mac_gets_neither_a_token_nor_a_certificate() -> None:
    async def go() -> None:
        refusal: list[Refusal | None] = [None]
        asked: list[tuple[str, str]] = []

        def may_issue(mac: str, peer_ip: str) -> Refusal | None:
            asked.append((mac, peer_ip))
            return refusal[0]

        srv, events, certs = make_server(may_issue=may_issue)
        token = await _token(srv)
        refusal[0] = Refusal("other_purifier", "not this one")
        for path in (f"/auth/register/token/{MAC}", f"/auth/register/auth/{MAC}/{token}"):
            _w, status, _headers, body = await exchange(srv, get(path))
            assert (status, body["headers"]["resultCode"], body["body"]) == (200, "F100", {})
        assert asked == [(MAC, "10.0.0.5")] * 3
        assert certs.minted == []
        assert events.stages() == ["token", "other_purifier", "other_purifier"]
        assert "not this one" in events.items[-1][1]

        # A refusal does not use the token up
        refusal[0] = None
        _w, _status, _headers, body = await exchange(srv, get(f"/auth/register/auth/{MAC}/{token}"))
        assert body["headers"]["resultCode"] == "S100"

    asyncio.run(go())


def test_a_refusal_names_the_mac_only_when_the_hub_says_it_belongs_to_a_purifier() -> None:
    async def go() -> None:
        refusal: list[Refusal] = [Refusal("other_purifier", "not this one", report_mac=False)]
        srv, events, _certs = make_server(may_issue=lambda _mac, _ip: refusal[0])
        await exchange(srv, get(f"/auth/register/token/{MAC}"))
        refusal[0] = Refusal("other_purifier", "not this one")
        await exchange(srv, get(f"/auth/register/token/{MAC}"))
        metas = [meta or {} for _level, _message, meta in events.items]
        assert [meta.get("stage") for meta in metas] == ["other_purifier", "other_purifier"]
        assert "mac" not in metas[0] and metas[1]["mac"] == MAC

    asyncio.run(go())


def test_a_second_request_during_key_generation_is_refused() -> None:
    async def go() -> None:
        first: dict[str, str] = {}
        started, finish = threading.Event(), threading.Event()

        def may_issue(mac: str, peer_ip: str) -> Refusal | None:
            return Refusal("second_address", "taken") if first.get(mac, peer_ip) != peer_ip else None

        srv, events, certs = make_server(may_issue=may_issue, on_minting=first.setdefault)
        mint = certs.mint_device_credentials

        def slow_mint(mac: str) -> tuple[str, str]:
            started.set()
            assert finish.wait(5)
            return mint(mac)

        certs.mint_device_credentials = slow_mint  # type: ignore[method-assign]
        token = await _token(srv)
        winner = asyncio.create_task(srv._route_request(f"/auth/register/auth/{MAC}/{token}", "10.0.0.5"))
        await asyncio.to_thread(started.wait, 5)
        for path in (f"/auth/register/token/{MAC}", f"/auth/register/auth/{MAC}/{token}"):
            assert b"F100" in await srv._route_request(path, "10.0.0.6")
        finish.set()
        assert b"S100" in await winner
        assert len(certs.minted) == 1
        assert events.stages().count("second_address") == 2

    asyncio.run(go())


def test_a_request_with_a_wrong_token_does_not_reserve_the_mac() -> None:
    async def go() -> None:
        reserved: list[tuple[str, str]] = []
        srv, _events, _certs = make_server(on_minting=lambda mac, ip: reserved.append((mac, ip)))
        token = await _token(srv)
        await srv._route_request(f"/auth/register/auth/{MAC}/WRONGTOKEN", "10.0.0.6")
        assert reserved == []
        await srv._route_request(f"/auth/register/auth/{MAC}/{token}", "10.0.0.5")
        assert reserved == [(MAC, "10.0.0.5")]

    asyncio.run(go())


def test_a_certificate_that_is_no_longer_allowed_when_ready_is_not_sent() -> None:
    async def go() -> None:
        issued: list[str] = []
        paired = False

        async def on_issued(mac: str, peer_ip: str, cert_pem: str) -> None:
            issued.append(mac)

        srv, _events, certs = make_server(
            may_issue=lambda _mac, _ip: Refusal("already_paired", "x") if paired else None,
            on_issued=on_issued,
        )
        mint = certs.mint_device_credentials

        def mint_while_it_connects(mac: str) -> tuple[str, str]:
            nonlocal paired
            paired = True  # it connected with the certificate from its earlier request
            return mint(mac)

        certs.mint_device_credentials = mint_while_it_connects  # type: ignore[method-assign]
        token = await _token(srv)
        reply = await srv._route_request(f"/auth/register/auth/{MAC}/{token}", "10.0.0.5")
        assert b"F100" in reply and b"KEY-" not in reply
        assert issued == []

    asyncio.run(go())
