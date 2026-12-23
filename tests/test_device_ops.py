"""Per-purifier operations: one coalesced update, fail-fast confirmation, reconnect grace."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import ssl
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
from openix.certs import OpenixCertStore
from openix.const import RECONNECT_GRACE_S
from openix.mqtt_server import OpenixCommandError, OpenixMqttServer
from openix.protocol import (
    MQTT_CONNACK,
    MQTT_PUBLISH,
    MQTT_SUBACK,
    build_mqtt_puback,
    build_mqtt_publish,
    parse_mqtt_publish,
    read_mqtt_packet,
)
from test_servers_e2e import (
    _build_connect_pkt,
    _build_subscribe_pkt,
    _MemoryStore,
    _seed_test_server_cert,
)

DEV_ID = "AABBCC112233_ops"
Snapshot = tuple[bool, bool, str, str]


class FakePurifier:
    """Loopback C545: applies each A211 attribute and echoes a full A210, like the real unit."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        ignore: tuple[str, ...] = (),
    ) -> None:
        self.reader = reader
        self.writer = writer
        self.attrs = {"A02": "0", "A03": "01", "A04": "01", "A07": "1", "A21": "100"}
        self.ignore = set(ignore)
        self.received: list[tuple[str, str]] = []
        self._pid = 100
        self._task = asyncio.create_task(self._run())

    async def _run(self) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ssl.SSLError, OSError):
            while (pkt := await read_mqtt_packet(self.reader, timeout_s=30)) is not None:
                pkt_type, flags, body = pkt
                if pkt_type != MQTT_PUBLISH:
                    continue
                _topic, _qos, pid, payload = parse_mqtt_publish(flags, body)
                if pid is not None:
                    self.writer.write(build_mqtt_puback(pid))
                ((key, value),) = json.loads(payload)["values"]["attributes"].items()
                self.received.append((key, value))
                if key in self.ignore:
                    continue
                self.attrs[key] = value
                await self.report()

    async def report(self) -> None:
        self._pid += 1
        message = json.dumps(
            {
                "header": {"deviceId": DEV_ID},
                "values": {
                    "apiNo": "A210",
                    "deviceGroup": "Air01",
                    "modelId": "C545",
                    "attributes": dict(self.attrs),
                },
            }
        ).encode()
        self.writer.write(
            build_mqtt_publish(
                f"Winix/Event/Air01/C545/{DEV_ID}", message, qos=1, packet_id=self._pid
            )
        )
        await self.writer.drain()

    async def close(self) -> None:
        self._task.cancel()
        self.writer.close()
        with contextlib.suppress(Exception):
            await self.writer.wait_closed()


@contextlib.asynccontextmanager
async def _session(
    *, ignore: tuple[str, ...] = ()
) -> AsyncIterator[tuple[OpenixMqttServer, FakePurifier, list[Snapshot]]]:
    """Broker + one connected fake purifier that has already reported its (off) state."""
    cert_store = OpenixCertStore(_MemoryStore())
    await cert_store.async_load()
    server_cert = _seed_test_server_cert(cert_store, host="localhost")
    dev_cert, dev_key = cert_store.mint_device_credentials("AABBCC112233")

    updates: list[Snapshot] = []
    server = OpenixMqttServer(
        cert_store,
        bind_host="127.0.0.1",
        port=0,
        on_device_update=lambda dev: updates.append(
            (dev.connected, dev.state.power, dev.state.mode, dev.state.fan_speed)
        ),
    )
    server.command_timeout_s = 0.3
    await server.async_start()
    assert server._server is not None
    port = server._server.sockets[0].getsockname()[1]

    with tempfile.TemporaryDirectory() as tmp:
        cert_path, key_path = Path(tmp) / "dev.crt", Path(tmp) / "dev.key"
        cert_path.write_text(dev_cert, encoding="ascii")
        key_path.write_text(dev_key, encoding="ascii")
        os.chmod(key_path, 0o600)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
        ctx.load_verify_locations(cadata=server_cert)
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=ctx, server_hostname="localhost"
        )

    writer.write(_build_connect_pkt("c545-ops"))
    await writer.drain()
    assert (await read_mqtt_packet(reader))[0] == MQTT_CONNACK
    writer.write(_build_subscribe_pkt(1, f"Winix/Control/Air01/C545/{DEV_ID}"))
    await writer.drain()
    assert (await read_mqtt_packet(reader))[0] == MQTT_SUBACK

    purifier = FakePurifier(reader, writer, ignore=ignore)
    await purifier.report()
    await _settle(lambda: server.devices[DEV_ID].has_status)
    updates.clear()
    try:
        yield server, purifier, updates
    finally:
        await purifier.close()
        await asyncio.wait_for(server.async_stop(), timeout=5.0)


async def _settle(condition, timeout_s: float = 2.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "condition never became true"
        await asyncio.sleep(0.01)


def test_multi_step_speed_change_publishes_only_the_final_state() -> None:
    async def _run() -> None:
        async with _session() as (server, purifier, updates):
            # Off + Auto -> High needs power on, Manual, then the speed: three A210 echoes
            await server.async_set_speed(DEV_ID, "high")

            assert purifier.received == [("A02", "1"), ("A03", "02"), ("A04", "03")]
            assert updates == [(True, True, "manual", "high")]

    asyncio.run(_run())


def test_overlapping_operations_publish_once_with_the_last_request() -> None:
    async def _run() -> None:
        async with _session() as (server, purifier, updates):
            await server.async_set_speed(DEV_ID, "low")
            updates.clear()
            purifier.received.clear()

            # e.g. a dragged HomeKit slider: both requests queue before either finishes
            await asyncio.gather(
                server.async_set_speed(DEV_ID, "medium"),
                server.async_set_speed(DEV_ID, "turbo"),
            )

            assert purifier.received == [("A04", "02"), ("A04", "05")]
            assert updates == [(True, True, "manual", "turbo")]

    asyncio.run(_run())


def test_unconfirmed_step_raises_and_skips_the_rest_of_the_sequence() -> None:
    async def _run() -> None:
        async with _session(ignore=("A03",)) as (server, purifier, updates):
            with pytest.raises(OpenixCommandError, match="did not confirm"):
                await server.async_set_speed(DEV_ID, "high")

            # The speed is never sent on top of an unconfirmed mode change...
            assert purifier.received == [("A02", "1"), ("A03", "02")]
            # ...and Home Assistant still learns what the purifier really did
            assert updates == [(True, True, "auto", "low")]

    asyncio.run(_run())


def test_dropped_link_fails_commands_at_once_but_stays_reachable_for_the_grace_period() -> None:
    async def _run() -> None:
        async with _session() as (server, purifier, updates):
            dev = server.devices[DEV_ID]
            await purifier.close()
            await _settle(lambda: not dev.connected)

            assert updates[-1][0] is False
            with pytest.raises(OpenixCommandError, match="offline"):
                await server.async_set_power(DEV_ID, True)

            assert dev.reachable is True
            assert dev.link_lost_at is not None
            dev.link_lost_at -= RECONNECT_GRACE_S
            assert dev.reachable is False

    asyncio.run(_run())


def test_failed_certificate_reload_leaves_the_running_broker_and_sessions_untouched() -> None:
    async def _run() -> None:
        async with _session() as (server, _purifier, _updates):

            async def _broken_context(**_kwargs):
                raise ssl.SSLError("renewed certificate is unusable")

            server._certs.async_build_ssl_context = _broken_context
            with pytest.raises(ssl.SSLError):
                await server.async_reload_tls()

            assert server.is_running
            assert server.devices[DEV_ID].connected

    asyncio.run(_run())
