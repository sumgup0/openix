"""Connection and TLS handshake caps of the MQTT broker and the /auth listener.

Everything here runs over real loopback sockets, because the point is what happens before and
during the TLS handshake. An idle TCP connection that never sends a ClientHello stands in for a
stalled handshake, and 127.0.0.2, 127.0.0.3 ... stand in for other hosts on the network.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
import contextlib
from dataclasses import dataclass
import gc
import logging
from pathlib import Path
import socket
import ssl
import sys
from typing import Any

import pytest
from stream_helpers import FakeWriter, connect_packet, control_topic, settle, subscribe_packet
from test_servers_e2e import _https_get, _MemoryStore, _seed_test_server_cert

import openix.auth_server as auth_mod
from openix.auth_server import OpenixAuthServer
from openix.certs import OpenixCertStore
import openix.mqtt_server as mqtt_mod
from openix.mqtt_server import OpenixMqttServer
from openix.protocol import read_mqtt_packet

DEV = "AABBCC112233_edge"
CONNACK, SUBACK, PINGRESP = 2, 9, 13

Stream = tuple[asyncio.StreamReader, asyncio.StreamWriter]


@dataclass
class Pki:
    certs: OpenixCertStore
    server_pem: str
    client_ctx: ssl.SSLContext


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> Pki:
    async def load() -> OpenixCertStore:
        certs = OpenixCertStore(_MemoryStore())
        await certs.async_load()
        return certs

    certs = asyncio.run(load())
    server_pem = _seed_test_server_cert(certs)
    cert_pem, key_pem = certs.mint_device_credentials("AABBCC112233")
    folder: Path = tmp_path_factory.mktemp("device")
    (folder / "dev.crt").write_text(cert_pem, encoding="ascii")
    (folder / "dev.key").write_text(key_pem, encoding="ascii")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
    ctx.load_verify_locations(cadata=server_pem)
    ctx.load_cert_chain(folder / "dev.crt", folder / "dev.key")
    return Pki(certs, server_pem, ctx)


class Net:
    """The clients of one listener; closes whatever a test leaves open."""

    def __init__(self, server: Any, pki: Pki) -> None:
        self.server = server
        self.pki = pki
        self._open: list[asyncio.StreamWriter] = []

    @property
    def port(self) -> int:
        port: int = self.server._server.sockets[0].getsockname()[1]
        return port

    async def idle(self, host: str = "127.0.0.1") -> Stream:
        """Connect and say nothing: an unfinished TLS handshake for as long as it is allowed."""
        stream = await asyncio.open_connection("127.0.0.1", self.port, local_addr=(host, 0))
        self._open.append(stream[1])
        return stream

    async def idles(self, count: int, host: str = "127.0.0.1") -> list[Stream]:
        return [await self.idle(host) for _ in range(count)]

    async def tls(self, sock: socket.socket | None = None) -> Stream:
        """Complete the (m)TLS handshake, optionally over an already connected socket."""
        where = {"sock": sock} if sock else {"host": "127.0.0.1", "port": self.port}
        stream = await asyncio.wait_for(
            asyncio.open_connection(**where, ssl=self.pki.client_ctx, server_hostname="localhost"), 10
        )
        self._open.append(stream[1])
        return stream

    async def session(self, sock: socket.socket | None = None) -> Stream:
        """A purifier that got as far as CONNACK."""
        reader, writer = await self.tls(sock)
        writer.write(connect_packet())
        assert await reply(reader) == CONNACK
        return reader, writer

    async def close(self) -> None:
        for writer in self._open:
            writer.close()
        for writer in self._open:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 2)


async def reply(reader: asyncio.StreamReader) -> int:
    packet = await asyncio.wait_for(read_mqtt_packet(reader), 5)
    assert packet is not None
    return packet[0]


async def refused(stream: Stream, within_s: float = 0.4) -> bool:
    """True when the listener closed this connection, False when it is still being served."""
    try:
        return await asyncio.wait_for(stream[0].read(1), within_s) == b""
    except TimeoutError:
        return False
    except ConnectionError:
        return True


async def count_refused(streams: list[Stream]) -> int:
    return sum(await asyncio.gather(*(refused(s) for s in streams)))


@contextlib.asynccontextmanager
async def broker(pki: Pki) -> AsyncIterator[Net]:
    server = OpenixMqttServer(pki.certs, bind_host="127.0.0.1", port=0)
    await server.async_start()
    net = Net(server, pki)
    try:
        yield net
    finally:
        await net.close()
        await asyncio.wait_for(server.async_stop(), 5)


@contextlib.asynccontextmanager
async def auth(pki: Pki, events: list[tuple[str, str]] | None = None) -> AsyncIterator[Net]:
    def record(level: str, message: str, _meta: dict[str, Any] | None) -> None:
        if events is not None:
            events.append((level, message))

    server = OpenixAuthServer(pki.certs, bind_host="127.0.0.1", port=0, on_event=record)
    await server.async_start()
    net = Net(server, pki)
    try:
        yield net
    finally:
        await net.close()
        await asyncio.wait_for(server.async_stop(), 5)


Listener = Callable[[Pki], contextlib.AbstractAsyncContextManager[Net]]

# (listener, handshakes one host may have in flight, handshakes in flight overall)
both = pytest.mark.parametrize(
    ("listener", "per_host", "overall"), [(broker, 16, 32), (auth, 8, 16)], ids=["broker", "auth"]
)


# ------------------------------------------------------------------ handshake caps


@both
def test_one_host_cannot_exceed_its_share_of_unfinished_handshakes(
    pki: Pki, listener: Listener, per_host: int, overall: int
) -> None:
    async def go() -> None:
        async with listener(pki) as net:
            held = await net.idles(per_host)
            extra = await net.idles(3)
            assert await count_refused(extra) == 3
            assert await count_refused(held) == 0  # the refusals disturbed nobody

    asyncio.run(go())


@both
def test_other_hosts_still_get_in_until_the_overall_cap(
    pki: Pki, listener: Listener, per_host: int, overall: int
) -> None:
    async def go() -> None:
        async with listener(pki) as net:
            held = await net.idles(per_host + 1, "127.0.0.2")
            assert await count_refused(held) == 1
            others = await net.idles(overall - per_host, "127.0.0.3")
            assert await count_refused(others) == 0
            assert await refused(await net.idle("127.0.0.4"))

    asyncio.run(go())


@both
def test_handshakes_that_fail_give_their_slots_back(
    pki: Pki, listener: Listener, per_host: int, overall: int
) -> None:
    async def go() -> None:
        async with listener(pki) as net:
            for how in ("hang up", "garbage"):
                held = await net.idles(per_host)
                assert await count_refused(held) == 0, how
                for _reader, writer in held:
                    if how == "garbage":
                        writer.write(b"GET / HTTP/1.1\r\n\r\n")
                    else:
                        writer.close()
                await asyncio.sleep(0.2)
            assert not await refused(await net.idle())

    asyncio.run(go())


@both
def test_handshakes_that_time_out_give_their_slots_back(
    pki: Pki, listener: Listener, per_host: int, overall: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_mod, "DEFAULT_HANDSHAKE_TIMEOUT_S", 0.8)
    monkeypatch.setattr(auth_mod, "DEFAULT_HANDSHAKE_TIMEOUT_S", 0.8)

    async def go() -> None:
        async with listener(pki) as net:
            held = await net.idles(per_host)
            assert await refused(await net.idle())
            assert all(await asyncio.gather(*(refused(s, 3) for s in held)))
            assert not await refused(await net.idle())

    asyncio.run(go())


@both
def test_stopping_mid_handshake_is_quick_and_a_restart_begins_with_every_slot_free(
    pki: Pki, listener: Listener, per_host: int, overall: int
) -> None:
    async def go() -> None:
        async with listener(pki) as net:
            held = await net.idles(per_host)
            assert await count_refused(held) == 0
            held += [await net.idle("127.0.0.2")]  # its task may not even have started yet
            await asyncio.wait_for(net.server.async_stop(), 3)
            assert await count_refused(held) == per_host + 1
            await net.server.async_start()
            assert await count_refused(await net.idles(per_host)) == 0

    asyncio.run(go())


def test_closing_the_pairing_window_mid_handshake_leaves_no_stray_errors(
    pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Waiting for the active connection gives the event loop time to tear down the sockets of the
    # unfinished handshakes; asyncio then leaves their writers without a transport.
    stray: list[str] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda args: stray.append(repr(args.exc_value)))

    async def go() -> None:
        async with auth(pki) as net:
            await net.tls()
            await net.idles(3)
            await asyncio.sleep(0.2)
            await asyncio.wait_for(net.server.async_stop(), 3)
            await asyncio.sleep(0.1)
            gc.collect()

    asyncio.run(go())
    assert stray == []


def test_a_connection_cancelled_before_its_handshake_starts_leaves_no_slot_behind() -> None:
    class Transport:
        aborted = False

        def pause_reading(self) -> None:
            pass

        def abort(self) -> None:
            self.aborted = True

    async def never(_reader: Any, _writer: Any) -> None:
        raise AssertionError("a connection without TLS must not reach the handler")

    async def go() -> None:
        only_one = mqtt_mod.ListenerLimits(1, 1, 1, 1)
        gate = mqtt_mod.TlsGate(only_one, lambda _message: None)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        for _ in range(3):
            writer = FakeWriter()
            writer.transport = Transport()  # type: ignore[assignment]
            task = gate.accept(
                asyncio.StreamReader(),
                writer,  # type: ignore[arg-type]
                ssl_ctx=ctx,
                handler=never,
                handshake_timeout_s=45.0,
            )
            assert task is not None  # refused here if the previous round had kept its slot
            task.cancel()  # before the event loop ever ran it
            await asyncio.wait([task])
            await asyncio.sleep(0)
            assert writer.transport.aborted

    asyncio.run(go())


def test_the_memory_of_proven_addresses_is_bounded_and_keeps_the_latest() -> None:
    gate = mqtt_mod.TlsGate(mqtt_mod.ListenerLimits(2, 1, 1, 1), lambda _message: None)
    for host in ("a", "b", "a", "c"):
        gate._remember(host)
    assert list(gate._proven_hosts) == ["a", "c"]


# ------------------------------------------------------------------ real purifiers


def test_a_household_of_purifiers_reconnecting_at_once_all_get_in(pki: Pki) -> None:
    # Sixteen units behind one address (a NAT router or a container bridge), every handshake
    # open at the same time, as after a power cut.
    async def go() -> None:
        async with broker(pki) as net:
            loop = asyncio.get_running_loop()
            socks = [socket.create_connection(("127.0.0.1", net.port)) for _ in range(16)]
            for sock in socks:
                sock.setblocking(False)
            await asyncio.sleep(0.2)  # all accepted, none has sent its ClientHello yet
            started = loop.time()
            await asyncio.gather(*(net.session(sock) for sock in socks))
            assert loop.time() - started < 10

    asyncio.run(go())


def test_a_live_purifier_is_untouched_while_its_own_address_is_over_the_cap(pki: Pki) -> None:
    async def go() -> None:
        async with broker(pki) as net:
            reader, writer = await net.session()
            writer.write(subscribe_packet(1, (control_topic(DEV), 1)))
            assert await reply(reader) == SUBACK
            assert await count_refused(await net.idles(40)) == 24  # 16 of 40 may handshake
            writer.write(b"\xc0\x00")
            assert await reply(reader) == PINGRESP
            assert net.server.devices[DEV].connected

    asyncio.run(go())


def test_a_known_purifier_can_reconnect_while_strangers_fill_the_overall_handshake_cap(pki: Pki) -> None:
    # One device can take several addresses, so per-address caps alone would let it hold every
    # handshake slot and keep a purifier that dropped off the network from coming back.
    async def go() -> None:
        async with broker(pki) as net:
            _reader, writer = await net.session()
            writer.close()
            await asyncio.sleep(0.2)
            held = await net.idles(16, "127.0.0.2") + await net.idles(16, "127.0.0.3")
            assert await refused(await net.idle("127.0.0.4"))  # never proved itself
            await net.session()
            # ... but a known address is still held to its own share
            assert await count_refused(await net.idles(17)) == 1
            assert await count_refused(held) == 0

    asyncio.run(go())


def test_a_finished_pairing_handshake_earns_no_exemption(pki: Pki) -> None:
    # /auth asks for no client certificate, so anyone can finish its handshake
    async def go() -> None:
        async with auth(pki) as net:
            await _https_get(net.port, "/auth/register/token/AABBCC112233", pki.server_pem)
            await net.idles(8, "127.0.0.2")
            await net.idles(8, "127.0.0.3")
            assert await refused(await net.idle())

    asyncio.run(go())


def test_established_sessions_count_against_the_connection_cap_and_free_it_when_they_end(pki: Pki) -> None:
    async def go() -> None:
        async with broker(pki) as net:
            sessions = [await net.session() for _ in range(32)]  # finished handshakes free that budget
            assert await refused(await net.idle())
            assert not await refused(await net.idle("127.0.0.2"))
            sessions[0][1].close()
            await asyncio.sleep(0.2)
            assert not await refused(await net.idle())

    asyncio.run(go())


def test_connections_from_many_hosts_stop_at_the_overall_connection_cap(pki: Pki) -> None:
    async def go() -> None:
        async with auth(pki) as net:
            # The pairing listener asks for no client certificate, so finished handshakes that
            # never send a request are what has to be bounded here.
            for host in ("127.0.0.2", "127.0.0.3"):
                for _ in range(16):
                    sock = socket.create_connection(("127.0.0.1", net.port), source_address=(host, 0))
                    sock.setblocking(False)
                    await net.tls(sock)
            assert await refused(await net.idle("127.0.0.4"))

    asyncio.run(go())


def test_auth_requests_give_their_slots_back(pki: Pki) -> None:
    async def go() -> None:
        async with auth(pki) as net:
            for _ in range(20):  # more than the per-host connection cap
                body = await _https_get(net.port, "/auth/register/token/AABBCC112233", pki.server_pem)
                assert body["headers"]["resultCode"] == "S100"

    asyncio.run(go())


def test_an_answered_auth_client_that_never_closes_gives_its_slot_back(
    pki: Pki, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(auth_mod, "SOCKET_CLOSE_TIMEOUT_S", 0.3)

    def ask_and_hold(port: int) -> ssl.SSLSocket:
        # A blocking socket: an asyncio client would answer the TLS shutdown by itself
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        client = pki.client_ctx.wrap_socket(raw, server_hostname="localhost")
        client.sendall(b"GET /auth/register/token/AABBCC112233 HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert client.recv(4096).startswith(b"HTTP/1.1 200")
        return client

    async def go() -> None:
        async with auth(pki) as net:
            client = await asyncio.to_thread(ask_and_hold, net.port)
            try:
                await settle(lambda: not net.server._gate._slots)
            finally:
                client.close()

    asyncio.run(go())


# ------------------------------------------------------------------ logging


def test_a_flood_of_refusals_is_one_log_line_per_interval(
    pki: Pki, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    def lines() -> list[str]:
        return [r.getMessage() for r in caplog.records if "Refused" in r.getMessage()]

    async def go() -> None:
        async with broker(pki) as net:
            assert await count_refused(await net.idles(46)) == 30
            assert len(lines()) == 1
            assert "127.0.0.1" in lines()[0] and len(lines()[0]) < 250
            monkeypatch.setattr(mqtt_mod, "REFUSAL_LOG_INTERVAL_S", 0.0)
            assert await refused(await net.idle())
            assert len(lines()) == 2 and "30" in lines()[1]  # 29 kept quiet, plus this one

    with caplog.at_level(logging.WARNING):
        asyncio.run(go())


def test_auth_refusals_reach_the_pairing_log_once(pki: Pki) -> None:
    events: list[tuple[str, str]] = []

    async def go() -> None:
        async with auth(pki, events) as net:
            assert await count_refused(await net.idles(12)) == 4
            await settle(lambda: any("Refused" in m for _l, m in events))

    asyncio.run(go())
    assert [lvl for lvl, message in events if "Refused" in message] == ["warning"]
