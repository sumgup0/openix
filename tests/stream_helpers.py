"""In-memory stand-ins for an accepted client connection, for driving `_handle_client` directly."""

from __future__ import annotations

import asyncio
import contextlib
import json
import struct
from collections.abc import Callable
from typing import Any

from openix.protocol import (
    MQTT_CONNECT,
    MQTT_PUBLISH,
    MQTT_SUBSCRIBE,
    _encode_remaining_length,
    build_mqtt_publish,
    parse_mqtt_publish,
)

DEV = "AABBCC112233_edge"
GROUP = "Air01"


async def settle(condition: Callable[[], bool], timeout_s: float = 3.0) -> None:
    """Wait until `condition()` holds (polling the loop), failing loudly instead of hanging."""
    deadline = asyncio.get_running_loop().time() + timeout_s
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "condition never became true"
        await asyncio.sleep(0.005)


class FakeSock:
    def __init__(self, fail: bool = False) -> None:
        self.opts: list[tuple[int, int, int]] = []
        self.fail = fail

    def setsockopt(self, level: int, opt: int, val: int) -> None:
        if self.fail:
            raise OSError("not supported")
        self.opts.append((level, opt, val))


class FakeSSL:
    def __init__(self, cert: Any, der: Any = None) -> None:
        self._cert = cert
        self._der = der

    def getpeercert(self, binary_form: bool = False) -> Any:
        if isinstance(self._cert, Exception):
            raise self._cert
        return self._der if binary_form else self._cert


def cert_for(cn: str) -> dict[str, Any]:
    return {"subject": ((("organizationName", "Openix Local"),), (("commonName", cn),))}


class FakeTransport:
    def __init__(self, fail_abort: bool = False) -> None:
        self.aborted = False
        self.fail_abort = fail_abort

    def abort(self) -> None:
        if self.fail_abort:
            raise RuntimeError("already gone")
        self.aborted = True


class FakeWriter:
    """Records writes, optionally forwards each to a hook, and EOFs the peer's reader on close."""

    def __init__(
        self,
        *,
        peername: Any = ("10.0.0.5", 4000),
        extra: dict[str, Any] | None = None,
        on_write: Callable[[bytes], None] | None = None,
    ) -> None:
        self.peername = peername
        self.extra = extra or {}
        self.on_write = on_write
        self.buffer = bytearray()
        self.closed = False
        self.drain_error: Exception | None = None
        self.write_error: Exception | None = None
        self.hang_on_close = False
        self.transport = FakeTransport()
        self.reader: asyncio.StreamReader | None = None

    def get_extra_info(self, name: str, default: Any = None) -> Any:
        if name == "peername":
            return self.peername
        return self.extra.get(name, default)

    def write(self, data: bytes) -> None:
        if self.write_error is not None:
            raise self.write_error
        self.buffer += data
        if self.on_write:
            self.on_write(bytes(data))

    async def drain(self) -> None:
        if self.drain_error is not None:
            raise self.drain_error

    def close(self) -> None:
        self.closed = True
        if self.reader is not None:
            self.reader.feed_eof()

    async def wait_closed(self) -> None:
        if self.hang_on_close:
            await asyncio.sleep(3600)


def split_packets(data: bytes) -> list[tuple[int, int, bytes]]:
    out: list[tuple[int, int, bytes]] = []
    i = 0
    while i < len(data):
        b0 = data[i]
        i += 1
        mult, rem = 1, 0
        while True:
            enc = data[i]
            i += 1
            rem += (enc & 0x7F) * mult
            mult *= 128
            if not enc & 0x80:
                break
        out.append((b0 >> 4, b0 & 0x0F, data[i : i + rem]))
        i += rem
    return out


def connect_packet(client_id: str = "c545", keepalive: int = 60) -> bytes:
    body = b"\x00\x04MQTT\x04\x02" + struct.pack("!H", keepalive)
    body += struct.pack("!H", len(client_id)) + client_id.encode()
    return bytes([MQTT_CONNECT << 4]) + _encode_remaining_length(len(body)) + body


def subscribe_packet(pid: int, *topics: tuple[str, int]) -> bytes:
    body = struct.pack("!H", pid)
    for topic, qos in topics:
        raw = topic.encode()
        body += struct.pack("!H", len(raw)) + raw + bytes([qos])
    return bytes([(MQTT_SUBSCRIBE << 4) | 2]) + _encode_remaining_length(len(body)) + body


def control_topic(dev_id: str = DEV, group: str = GROUP) -> str:
    return f"Winix/Control/{group}/C545/{dev_id}"


def event_message(
    api_no: str,
    attrs: dict[str, Any] | None,
    *,
    dev_id: str = DEV,
    group: str = GROUP,
    model: str = "C545",
) -> bytes:
    values: dict[str, Any] = {"apiNo": api_no, "deviceGroup": group, "modelId": model}
    if attrs is not None:
        values["attributes"] = attrs
    return json.dumps({"header": {"deviceId": dev_id}, "values": values}).encode()


class Link:
    """The purifier end of one connection to OpenixMqttServer, with an optional C545 simulation."""

    def __init__(
        self,
        server: Any,
        *,
        cn: str | None = "openix-aabbcc112233",
        peer: Any = ("10.0.0.5", 4000),
        simulate: bool = False,
        dev_id: str = DEV,
        reader_limit: int = 2**16,
        der: bytes | None = b"certificate",
    ) -> None:
        self.dev_id = dev_id
        self.reader = asyncio.StreamReader(limit=reader_limit)
        extra: dict[str, Any] = {"socket": FakeSock()}
        if cn is not None:
            extra["ssl_object"] = FakeSSL(cert_for(cn), der)
        self.writer = FakeWriter(peername=peer, extra=extra, on_write=self._on_write)
        self.writer.reader = self.reader
        self.sock: FakeSock = extra["socket"]
        self.received: list[tuple[int, int, bytes]] = []
        self.commands: list[tuple[str, str]] = []
        self.attrs = {"A02": "0", "A03": "01", "A04": "01", "A07": "1", "A21": "100"}
        self.simulate = simulate
        self.ignore: set[str] = set()
        self.task = asyncio.create_task(server._handle_client(self.reader, self.writer))
        server._active_tasks.add(self.task)
        self.task.add_done_callback(server._active_tasks.discard)

    # --- purifier side behaviour
    def _on_write(self, data: bytes) -> None:
        for pkt in split_packets(data):
            self.received.append(pkt)
            if pkt[0] == MQTT_PUBLISH:
                _topic, _qos, _pid, payload = parse_mqtt_publish(pkt[1], pkt[2])
                ((key, value),) = json.loads(payload)["values"]["attributes"].items()
                self.commands.append((key, value))
                if self.simulate and key not in self.ignore:
                    self.attrs[key] = value
                    self.event("A210", dict(self.attrs))

    def packets(self, ptype: int) -> list[tuple[int, int, bytes]]:
        return [p for p in self.received if p[0] == ptype]

    # --- sending
    def send(self, data: bytes) -> None:
        self.reader.feed_data(data)

    def event(
        self,
        api_no: str,
        attrs: dict[str, Any] | None,
        *,
        qos: int = 0,
        pid: int = 7,
        topic: str | None = None,
        dev_id: str | None = None,
        group: str = GROUP,
        model: str = "C545",
    ) -> None:
        dev_id = dev_id or self.dev_id
        kind = "Conn" if api_no == "A100" else "Event"
        self.send(
            build_mqtt_publish(
                topic or f"Winix/{kind}/{group}/C545/{dev_id}",
                event_message(api_no, attrs, dev_id=dev_id, group=group, model=model),
                qos=qos,
                packet_id=pid if qos else None,
            )
        )

    async def connect(self, keepalive: int = 60) -> None:
        self.send(connect_packet(keepalive=keepalive))
        await settle(lambda: self.packets(2))

    async def subscribe(self, *topics: tuple[str, int]) -> list[int]:
        before = len(self.packets(9))
        self.send(subscribe_packet(1, *(topics or ((control_topic(self.dev_id), 1),))))
        await settle(lambda: len(self.packets(9)) > before)
        return list(self.packets(9)[-1][2][2:])

    async def attach(self, keepalive: int = 60) -> None:
        """CONNECT + SUBSCRIBE like the real unit; the device is bound once this returns."""
        await self.connect(keepalive)
        await self.subscribe()

    async def finish(self) -> None:
        """End the session the way a dropped socket would, and wait for the handler to return."""
        self.reader.feed_eof()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.wait_for(self.task, 3.0)
