"""End-to-end loopback TLS 1.2 + mTLS tests for OpenixAuthServer and OpenixMqttServer."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import ssl
import struct
import sys
import tempfile
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from openix.auth_server import OpenixAuthServer  # noqa: E402
from openix.certs import OpenixCertStore  # noqa: E402
from openix.mqtt_server import OpenixMqttServer, PowerOutageSnapshot  # noqa: E402
from openix.protocol import (  # noqa: E402
    MQTT_CONNACK,
    MQTT_CONNECT,
    MQTT_PUBACK,
    MQTT_PUBLISH,
    MQTT_SUBACK,
    MQTT_SUBSCRIBE,
    PurifierState,
    build_mqtt_puback,
    build_mqtt_publish,
    parse_mqtt_publish,
    read_mqtt_packet,
)
from openix.provisioning import render_pair_ps1, render_pair_script  # noqa: E402


class _MemoryStore:
    def __init__(self) -> None:
        self.data: dict[str, Any] | None = None

    async def async_load(self) -> dict[str, Any] | None:
        return self.data

    async def async_save(self, data: dict[str, Any]) -> None:
        self.data = dict(data)


def _seed_test_server_cert(store: OpenixCertStore, host: str = "localhost") -> str:
    """Install a local RSA-2048 server cert directly into the test store for loopback TLS."""
    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(timezone.utc)
    subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subj)
        .issuer_name(subj)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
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
        .sign(srv_key, hashes.SHA256())
    )
    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
    key_pem = srv_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    store._data["broker_host"] = host
    store._data["server_cert_pem"] = cert_pem
    store._data["server_key_pem"] = key_pem
    return cert_pem


async def _https_get(port: int, path: str, server_ca_pem: str) -> dict[str, Any]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
    ctx.load_verify_locations(cadata=server_ca_pem)
    ctx.check_hostname = True

    reader, writer = await asyncio.open_connection(
        "127.0.0.1", port, ssl=ctx, server_hostname="localhost"
    )
    try:
        req = f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii")
        writer.write(req)
        await writer.drain()
        raw = await reader.read()
        _, body = raw.split(b"\r\n\r\n", 1)
        return json.loads(body.decode("utf-8"))
    finally:
        writer.close()
        await writer.wait_closed()


def _build_connect_pkt(client_id: str) -> bytes:
    proto = b"\x00\x04MQTT\x04\x02\x00\x3c"
    cid = struct.pack("!H", len(client_id)) + client_id.encode("ascii")
    body = proto + cid
    return bytes([MQTT_CONNECT << 4, len(body)]) + body


def _build_subscribe_pkt(pid: int, topic: str) -> bytes:
    tb = topic.encode("utf-8")
    body = struct.pack("!HH", pid, len(tb)) + tb + b"\x01"
    return bytes([(MQTT_SUBSCRIBE << 4) | 0x02, len(body)]) + body


def test_full_local_auth_then_mtls_mqtt_control_e2e() -> None:
    async def _run() -> None:
        cert_store = OpenixCertStore(_MemoryStore())
        await cert_store.async_load()
        srv_cert_pem = _seed_test_server_cert(cert_store, host="localhost")

        events: list[str] = []
        auth_srv = OpenixAuthServer(
            cert_store,
            bind_host="127.0.0.1",
            port=0,
            on_event=lambda _lvl, msg, _m: events.append(msg),
        )
        await auth_srv.async_start()
        assert auth_srv._server is not None
        auth_port = auth_srv._server.sockets[0].getsockname()[1]

        mqtt_srv = OpenixMqttServer(cert_store, bind_host="127.0.0.1", port=0)
        await mqtt_srv.async_start()
        assert mqtt_srv._server is not None
        mqtt_port = mqtt_srv._server.sockets[0].getsockname()[1]

        try:
            # Step 1: Purifier calls /auth/register/token/{MAC}
            r1 = await _https_get(auth_port, "/auth/register/token/AABBCC112233", srv_cert_pem)
            assert r1["headers"]["resultCode"] == "S100"
            token = r1["body"]["token"]
            assert len(token) == 10

            # Step 2: Purifier calls /auth/register/auth/{MAC}/{TOKEN}
            r2 = await _https_get(
                auth_port, f"/auth/register/auth/AABBCC112233/{token}", srv_cert_pem
            )
            assert r2["headers"]["resultCode"] == "S100"
            dev_cert_pem = r2["body"]["deviceCert"]
            dev_key_pem = r2["body"]["privateKey"]
            assert dev_key_pem.startswith("-----BEGIN RSA PRIVATE KEY-----")

            # Token replay must fail with F100
            r2_replay = await _https_get(
                auth_port, f"/auth/register/auth/AABBCC112233/{token}", srv_cert_pem
            )
            assert r2_replay["headers"]["resultCode"] == "F100"

            # Step 3: Purifier connects to OpenixMqttServer with strict mTLS using minted creds
            with tempfile.TemporaryDirectory() as td:
                cpath = Path(td) / "dev.crt"
                kpath = Path(td) / "dev.key"
                cpath.write_text(dev_cert_pem, encoding="ascii")
                kpath.write_text(dev_key_pem, encoding="ascii")
                os.chmod(kpath, 0o600)

                cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
                cli_ctx.load_verify_locations(cadata=srv_cert_pem)
                cli_ctx.load_cert_chain(certfile=str(cpath), keyfile=str(kpath))

                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", mqtt_port, ssl=cli_ctx, server_hostname="localhost"
                )
                try:
                    # CONNECT -> CONNACK
                    writer.write(_build_connect_pkt("c545-test"))
                    await writer.drain()
                    p = await read_mqtt_packet(reader)
                    assert p is not None and p[0] == MQTT_CONNACK

                    # SUBSCRIBE -> SUBACK
                    dev_id = "AABBCC112233_test"
                    writer.write(_build_subscribe_pkt(1, f"Winix/Control/Air01/C545/{dev_id}"))
                    await writer.drain()
                    p = await read_mqtt_packet(reader)
                    assert p is not None and p[0] == MQTT_SUBACK

                    # Publish A100 + A210 + A240
                    a100 = json.dumps(
                        {
                            "header": {"deviceId": dev_id},
                            "values": {"apiNo": "A100", "deviceGroup": "Air01", "modelId": "C545"},
                        }
                    ).encode()
                    writer.write(
                        build_mqtt_publish(f"Winix/Conn/Air01/C545/{dev_id}", a100, qos=1, packet_id=2)
                    )
                    a210 = json.dumps(
                        {
                            "header": {"deviceId": dev_id},
                            "values": {
                                "apiNo": "A210",
                                "deviceGroup": "Air01",
                                "modelId": "C545",
                                "attributes": {
                                    "A02": "1",
                                    "A03": "01",
                                    "A04": "01",
                                    "A07": "1",
                                    "A21": "100",
                                    "S07": "01",
                                    "S08": "15",
                                    "S14": "200",
                                },
                            },
                        }
                    ).encode()
                    writer.write(
                        build_mqtt_publish(f"Winix/Event/Air01/C545/{dev_id}", a210, qos=1, packet_id=3)
                    )
                    await writer.drain()
                    # Drain 2 PUBACKs
                    assert (await read_mqtt_packet(reader))[0] == MQTT_PUBACK
                    assert (await read_mqtt_packet(reader))[0] == MQTT_PUBACK
                    await asyncio.sleep(0.05)

                    dev = mqtt_srv.devices[dev_id]
                    assert dev.connected is True
                    assert dev.mac_hint == "AA:BB:CC:11:22:33"
                    assert dev.state.power is True
                    assert dev.state.fan_speed == "low"

                    # Step 4: Send A211 command from HA -> mock purifier receives & replies A210
                    cmd_task = asyncio.create_task(
                        mqtt_srv.async_send_command(dev_id, "A04", "05")
                    )
                    pkt = await read_mqtt_packet(reader)
                    assert pkt is not None and pkt[0] == MQTT_PUBLISH
                    topic, qos, pid, cmd_payload = parse_mqtt_publish(pkt[1], pkt[2])
                    assert topic == f"Winix/Control/Air01/C545/{dev_id}"
                    assert qos == 1 and pid is not None
                    cmd_json = json.loads(cmd_payload.decode("utf-8"))
                    assert cmd_json["values"]["attributes"] == {"A04": "05"}
                    writer.write(build_mqtt_puback(pid))

                    # Reply with updated A210 confirming Turbo (05)
                    a210_turbo = json.dumps(
                        {
                            "header": {"deviceId": dev_id},
                            "values": {
                                "apiNo": "A210",
                                "deviceGroup": "Air01",
                                "modelId": "C545",
                                "attributes": {
                                    "A02": "1",
                                    "A03": "02",
                                    "A04": "05",
                                    "A07": "1",
                                    "S07": "01",
                                },
                            },
                        }
                    ).encode()
                    writer.write(
                        build_mqtt_publish(
                            f"Winix/Event/Air01/C545/{dev_id}", a210_turbo, qos=1, packet_id=4
                        )
                    )
                    await writer.drain()

                    ok = await cmd_task
                    assert ok is True
                    assert dev.state.fan_speed == "turbo"
                    assert dev.state.last_command_latency_ms is not None
                    assert dev.state.last_command_latency_ms < 2000

                    # Regression test (Python 3.12+ wait_closed deadlock):
                    # Calling async_reload_tls() and async_stop() WHILE a purifier
                    # is still actively connected must complete cleanly within 3 s!
                    await asyncio.wait_for(mqtt_srv.async_reload_tls(), timeout=3.0)
                    assert mqtt_srv.is_running
                finally:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except ConnectionError:
                        # The reload above already dropped this socket from the broker side;
                        # whether the client sees a clean close or a reset is a timing matter
                        pass
        finally:
            await asyncio.wait_for(auth_srv.async_stop(), timeout=3.0)
            await asyncio.wait_for(mqtt_srv.async_stop(), timeout=3.0)

    asyncio.run(_run())


def test_generated_pair_script_compiles_cleanly() -> None:
    script = render_pair_script(
        broker_host="u-abcdef123456.ox.15ch.uk",
        auth_url="https://u-abcdef123456.ox.15ch.uk/auth",
        mqtt_port=8894,
    )
    compile(script, "openix_pair.py", "exec")
    assert "u-abcdef123456.ox.15ch.uk" in script
    assert "8894" in script

    ps1 = render_pair_ps1(
        broker_host="u-abcdef123456.ox.15ch.uk",
        auth_url="https://u-abcdef123456.ox.15ch.uk/auth",
        mqtt_port=8894,
    )
    assert "u-abcdef123456.ox.15ch.uk" in ps1
    assert "8894" in ps1
    assert "System.Security.Cryptography.Aes" in ps1


def test_a100_reconnect_preserves_state_and_power_outage_cold_boot_triggers_resume() -> None:
    async def _run() -> None:
        cert_store = OpenixCertStore(_MemoryStore())
        await cert_store.async_load()
        srv_cert_pem = _seed_test_server_cert(cert_store, host="localhost")
        dev_cert_pem, dev_key_pem = cert_store.mint_device_credentials("AABBCC112233")

        boot_events: list[tuple[str, PowerOutageSnapshot]] = []
        mqtt_srv = OpenixMqttServer(
            cert_store,
            bind_host="127.0.0.1",
            port=0,
            on_power_outage_boot=lambda dev, snap: boot_events.append((dev.device_id, snap)),
        )
        # Seed persisted state from before HA restart / outage
        dev_id = "AABBCC112233_outage"
        mqtt_srv.seed_device(
            dev_id,
            mac_hint="AA:BB:CC:11:22:33",
            restored_state=PurifierState(
                has_status=True,
                power=True,
                mode="manual",
                fan_speed="high",
                plasmawave=True,
                air_quality="good",
                filter_hours=4038,
                rated_hours=6480,
                wifi_version="5595",
                mcu_version="1.3.0",
            ),
            restore_after_power_loss=True,
        )
        await mqtt_srv.async_start()
        assert mqtt_srv._server is not None
        mqtt_port = mqtt_srv._server.sockets[0].getsockname()[1]

        async def _connect_mock() -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            with tempfile.TemporaryDirectory() as td:
                cpath = Path(td) / "dev.crt"
                kpath = Path(td) / "dev.key"
                cpath.write_text(dev_cert_pem, encoding="ascii")
                kpath.write_text(dev_key_pem, encoding="ascii")
                os.chmod(kpath, 0o600)

                cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
                cli_ctx.load_verify_locations(cadata=srv_cert_pem)
                cli_ctx.load_cert_chain(certfile=str(cpath), keyfile=str(kpath))

                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", mqtt_port, ssl=cli_ctx, server_hostname="localhost"
                )
            writer.write(_build_connect_pkt("c545-outage"))
            await writer.drain()
            assert (await read_mqtt_packet(reader))[0] == MQTT_CONNACK
            writer.write(_build_subscribe_pkt(1, f"Winix/Control/Air01/C545/{dev_id}"))
            await writer.drain()
            assert (await read_mqtt_packet(reader))[0] == MQTT_SUBACK
            return reader, writer

        try:
            # 1) HA-restart reconnect: purifier sends ONLY A100 (no A210, no A240).
            #    Restored state must stay immediately available, and NO outage resume fires!
            r1, w1 = await _connect_mock()
            a100 = json.dumps(
                {
                    "header": {"deviceId": dev_id},
                    "values": {"apiNo": "A100", "deviceGroup": "Air01", "modelId": "C545"},
                }
            ).encode()
            w1.write(build_mqtt_publish(f"Winix/Conn/Air01/C545/{dev_id}", a100, qos=1, packet_id=2))
            await w1.drain()
            assert (await read_mqtt_packet(r1))[0] == MQTT_PUBACK
            await asyncio.sleep(0.05)

            dev = mqtt_srv.devices[dev_id]
            assert dev.connected is True
            assert dev.has_status is True
            assert dev.state.power is True
            assert dev.state.fan_speed == "high"
            assert dev.state.filter_hours == 4038
            assert boot_events == []

            w1.close()
            await w1.wait_closed()
            await asyncio.sleep(0.05)

            # 2) True power-outage cold boot: purifier reconnects and sends A210 (A02="0", A04="00")
            #    followed by A240 (version/lifetime). Outage resume must trigger ONCE with snapshot!
            r2, w2 = await _connect_mock()
            a210_off = json.dumps(
                {
                    "header": {"deviceId": dev_id},
                    "values": {
                        "apiNo": "A210",
                        "deviceGroup": "Air01",
                        "modelId": "C545",
                        "attributes": {"A02": "0", "A03": "02", "A04": "00", "A07": "0", "A21": "4038"},
                    },
                }
            ).encode()
            a240 = json.dumps(
                {
                    "header": {"deviceId": dev_id},
                    "values": {
                        "apiNo": "A240",
                        "deviceGroup": "Air01",
                        "modelId": "C545",
                        "attributes": {"P01": "6480", "V01": "5595", "V02": "1.3.0"},
                    },
                }
            ).encode()
            w2.write(build_mqtt_publish(f"Winix/Event/Air01/C545/{dev_id}", a210_off, qos=1, packet_id=3))
            w2.write(build_mqtt_publish(f"Winix/Event/Air01/C545/{dev_id}", a240, qos=1, packet_id=4))
            await w2.drain()
            assert (await read_mqtt_packet(r2))[0] == MQTT_PUBACK
            assert (await read_mqtt_packet(r2))[0] == MQTT_PUBACK
            await asyncio.sleep(0.05)

            assert len(boot_events) == 1
            assert boot_events[0][0] == dev_id
            assert boot_events[0][1] == PowerOutageSnapshot(
                mode="manual", fan_speed="high", plasmawave=True
            )

            # 3) If purifier was OFF before power outage, cold boot must NOT trigger resume!
            w2.close()
            await w2.wait_closed()
            await asyncio.sleep(0.05)
            dev.state.power = False

            r3, w3 = await _connect_mock()
            w3.write(build_mqtt_publish(f"Winix/Event/Air01/C545/{dev_id}", a240, qos=1, packet_id=5))
            w3.write(build_mqtt_publish(f"Winix/Event/Air01/C545/{dev_id}", a210_off, qos=1, packet_id=6))
            await w3.drain()
            assert (await read_mqtt_packet(r3))[0] == MQTT_PUBACK
            assert (await read_mqtt_packet(r3))[0] == MQTT_PUBACK
            await asyncio.sleep(0.05)
            assert len(boot_events) == 1

            w3.close()
            await w3.wait_closed()
        finally:
            await asyncio.wait_for(mqtt_srv.async_stop(), timeout=3.0)

    asyncio.run(_run())


def test_non_c545_model_c710_subscribe_events_and_command() -> None:
    async def _run() -> None:
        cert_store = OpenixCertStore(_MemoryStore())
        await cert_store.async_load()
        srv_cert_pem = _seed_test_server_cert(cert_store, host="localhost")
        dev_cert_pem, dev_key_pem = cert_store.mint_device_credentials("AABBCC445566")

        mqtt_srv = OpenixMqttServer(cert_store, bind_host="127.0.0.1", port=0)
        await mqtt_srv.async_start()
        assert mqtt_srv._server is not None
        mqtt_port = mqtt_srv._server.sockets[0].getsockname()[1]

        try:
            with tempfile.TemporaryDirectory() as td:
                cpath = Path(td) / "dev.crt"
                kpath = Path(td) / "dev.key"
                cpath.write_text(dev_cert_pem, encoding="ascii")
                kpath.write_text(dev_key_pem, encoding="ascii")
                os.chmod(kpath, 0o600)

                cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                cli_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                cli_ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
                cli_ctx.load_verify_locations(cadata=srv_cert_pem)
                cli_ctx.load_cert_chain(certfile=str(cpath), keyfile=str(kpath))

                reader, writer = await asyncio.open_connection(
                    "127.0.0.1", mqtt_port, ssl=cli_ctx, server_hostname="localhost"
                )
                try:
                    dev_id = "AABBCC445566_c710"
                    writer.write(_build_connect_pkt("c710-test"))
                    await writer.drain()
                    assert (await read_mqtt_packet(reader))[0] == MQTT_CONNACK

                    writer.write(_build_subscribe_pkt(1, f"Winix/Control/Air01/C710_US/{dev_id}"))
                    await writer.drain()
                    suback = await read_mqtt_packet(reader)
                    assert suback is not None and suback[0] == MQTT_SUBACK
                    assert suback[2][2:] == b"\x01"

                    a210 = json.dumps(
                        {
                            "header": {"deviceId": dev_id},
                            "values": {
                                "apiNo": "A210",
                                "deviceGroup": "Air01",
                                "modelId": "C710_US",
                                "attributes": {"A02": "1", "A03": "01", "A04": "01", "A07": "1", "S07": "01"},
                            },
                        }
                    ).encode()
                    writer.write(
                        build_mqtt_publish(f"Winix/Event/Air01/C710_US/{dev_id}", a210, qos=1, packet_id=2)
                    )
                    await writer.drain()
                    assert (await read_mqtt_packet(reader))[0] == MQTT_PUBACK
                    await asyncio.sleep(0.05)

                    dev = mqtt_srv.devices[dev_id]
                    assert dev.model_id == "C710_US"
                    assert dev.state.power is True

                    cmd_task = asyncio.create_task(mqtt_srv.async_send_command(dev_id, "A04", "03"))
                    pkt = await read_mqtt_packet(reader)
                    assert pkt is not None and pkt[0] == MQTT_PUBLISH
                    topic, _, pid, cmd_payload = parse_mqtt_publish(pkt[1], pkt[2])
                    assert topic == f"Winix/Control/Air01/C710_US/{dev_id}"
                    assert json.loads(cmd_payload)["values"]["modelId"] == "C710_US"
                    assert pid is not None
                    writer.write(build_mqtt_puback(pid))
                    a210_high = json.dumps(
                        {
                            "header": {"deviceId": dev_id},
                            "values": {
                                "apiNo": "A210",
                                "deviceGroup": "Air01",
                                "modelId": "C710_US",
                                "attributes": {"A02": "1", "A03": "02", "A04": "03", "A07": "1", "S07": "01"},
                            },
                        }
                    ).encode()
                    writer.write(
                        build_mqtt_publish(f"Winix/Event/Air01/C710_US/{dev_id}", a210_high, qos=1, packet_id=3)
                    )
                    await writer.drain()
                    assert await cmd_task is True
                    assert dev.state.fan_speed == "high"
                finally:
                    writer.close()
                    await writer.wait_closed()
        finally:
            await asyncio.wait_for(mqtt_srv.async_stop(), timeout=3.0)

    asyncio.run(_run())
