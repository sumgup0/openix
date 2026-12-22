"""Test doubles for running Openix inside a real Home Assistant test instance.

`Pki` is a locally generated certificate set (no network, no relay, no ACME) and
`FakePurifier` is an asyncio TLS client that behaves like a Winix C545 on the MQTT side.
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable
import contextlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import ssl
import tempfile
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa
from cryptography.x509.oid import NameOID

from custom_components.openix.acme import (
    CertProvisionError,
    IssuedCertResult,
    dump_private_key_pem,
    validate_c545_chain,
)
from custom_components.openix.certs import (
    _generate_local_device_ca,
    mint_purifier_credentials,
)
from custom_components.openix.protocol import (
    MQTT_CONNACK,
    MQTT_CONNECT,
    MQTT_PUBLISH,
    MQTT_SUBACK,
    MQTT_SUBSCRIBE,
    build_mqtt_puback,
    build_mqtt_publish,
    parse_mqtt_publish,
    read_mqtt_packet,
)

BROKER_HOST = "localhost"
MAC = "AABBCC112233"
DEVICE_ID = "AABBCC112233_HA00000001"  # MAC plus the setup token of its last pairing


async def wait_for(
    condition: Callable[[], Any], timeout_s: float = 5.0, message: str = "condition"
) -> None:
    """Poll until `condition()` is truthy; fail the test if it never becomes true."""
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout_s
    while not condition():
        if loop.time() > deadline:
            raise AssertionError(f"{message} never became true within {timeout_s}s")
        await asyncio.sleep(0.01)


@dataclass(frozen=True)
class Pki:
    """Device CA, broker certificate and one purifier client certificate."""


    storage_data: dict[str, Any]
    server_cert_pem: str
    device_cert_pem: str
    device_key_pem: str


def build_test_pki() -> Pki:
    """Generate all key material locally; expensive (RSA), so build it once per session."""
    ca_cert_pem, ca_key_pem = _generate_local_device_ca()

    srv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    server_cert_pem = self_signed_broker_cert(srv_key)

    device_cert_pem, device_key_pem = mint_purifier_credentials(ca_cert_pem, ca_key_pem, MAC)
    return Pki(
        storage_data={
            "device_ca_cert_pem": ca_cert_pem,
            "device_ca_key_pem": ca_key_pem,
            "identity_key_pem": dump_private_key_pem(ed25519.Ed25519PrivateKey.generate()),
            "server_key_pem": dump_private_key_pem(srv_key),
            "server_cert_pem": server_cert_pem,
            "broker_host": BROKER_HOST,
        },
        server_cert_pem=server_cert_pem,
        device_cert_pem=device_cert_pem,
        device_key_pem=device_key_pem,
    )


def self_signed_broker_cert(srv_key: rsa.RSAPrivateKey) -> str:
    """A broker certificate for `srv_key` that the simulated purifier can be told to trust."""
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, BROKER_HOST)])
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(BROKER_HOST)]), critical=False)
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
    return server_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _boot_attrs() -> dict[str, str]:
    """What a C545 reports right after a cold boot: Off, Auto, PlasmaWave on."""
    return {
        "A02": "0",
        "A03": "01",
        "A04": "01",
        "A05": "0",
        "A07": "1",
        "A21": "100",
        "S07": "01",
        "S08": "20",
        "S14": "50",
    }


class FakePurifier:
    """Loopback Winix C545 speaking the purifier's side of the local MQTT protocol.

    Like the real unit it applies every incoming A211 attribute and answers with a *full*
    A210 report, also when the value did not change. Sleep forces Manual + PlasmaWave off
    and leaving it (a mode change while sleeping) drops back to Low, as on the real unit.

    Pairing it again gives it a new device id: its MAC plus the setup token it was handed (seen
    on a C545 on 2026-12-21). `device_id` is the id from the pairing before the test.
    """

    # What the helper would put in the address right now: the key of the window that is open
    window_key: Callable[[], str | None] = staticmethod(lambda: None)

    def __init__(
        self, pki: Pki, port: int, *, mac: str = MAC, device_id: str = DEVICE_ID, model: str = "C545"
    ) -> None:
        self._pki = pki
        self._port = port
        self.mac = mac
        self.device_id = device_id
        self.model = model  # the model id the unit names in its topics and reports
        # The pre-made certificate belongs to the default unit; a new unit must call provision()
        self._credentials: tuple[str, str] | None = (
            (pki.device_cert_pem, pki.device_key_pem) if mac == MAC else None
        )
        self.attrs: dict[str, str] = _boot_attrs()
        self.ignore: set[str] = set()
        self.received: list[tuple[str, str]] = []
        self._pid = 100
        self._was_in_use = False
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._task: asyncio.Task[None] | None = None

    @property
    def connected(self) -> bool:
        return self._task is not None and not self._task.done()

    @property
    def control_topic(self) -> str:
        return f"Winix/Control/Air01/{self.model}/{self.device_id}"

    async def provision(self, auth_port: int) -> None:
        """Fetch the client certificate from the local /auth server, as a factory-reset unit does."""
        token = (await self._auth_get(auth_port, f"/auth/register/token/{self.mac}"))["body"][
            "token"
        ]
        reply = await self._auth_get(auth_port, f"/auth/register/auth/{self.mac}/{token}")
        assert reply["headers"]["resultCode"] == "S100", reply
        self._credentials = (reply["body"]["deviceCert"], reply["body"]["privateKey"])
        if self._was_in_use:
            self.device_id = f"{self.mac}_{token}"

    async def _auth_get(self, port: int, path: str) -> dict[str, Any]:
        return (await self.auth_request(port, path, key=self.window_key()))[1]

    async def auth_request(self, port: int, path: str, *, key: str | None) -> tuple[int, dict[str, Any]]:
        """One request to the local /auth server with this key in the address (None: none).

        Returns the HTTP status and the JSON body. `provision()` always passes the key of the
        open window; this is for asking without it or with a wrong one.
        """
        if key:
            # Part of the address the helper gives the unit, which builds its requests from it
            path = path.replace("/auth/", f"/auth/{key}/", 1)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
        ctx.load_verify_locations(cadata=self._pki.server_cert_pem)
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", port, ssl=ctx, server_hostname=BROKER_HOST
        )
        try:
            writer.write(
                f"GET {path} HTTP/1.1\r\nHost: {BROKER_HOST}\r\nConnection: close\r\n\r\n".encode()
            )
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(), timeout=30)
            head, body = raw.split(b"\r\n\r\n", 1)
            return int(head.split()[1]), json.loads(body)
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()

    async def connect(self, *, announce: bool = True) -> None:
        """Open the mTLS session, subscribe to the control topic and (optionally) send A100."""
        assert self._credentials is not None, "call provision() first"
        cert_pem, key_pem = self._credentials
        with tempfile.TemporaryDirectory() as tmp:
            cert_path, key_path = Path(tmp) / "dev.crt", Path(tmp) / "dev.key"
            cert_path.write_text(cert_pem, encoding="ascii")
            key_path.write_text(key_pem, encoding="ascii")
            os.chmod(key_path, 0o600)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
            ctx.set_ciphers("AES128-SHA256:AES256-SHA256")
            ctx.load_verify_locations(cadata=self._pki.server_cert_pem)
            ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        reader, writer = await asyncio.open_connection(
            "127.0.0.1", self._port, ssl=ctx, server_hostname=BROKER_HOST
        )
        proto = b"\x00\x04MQTT\x04\x02\x00\x3c"
        client_id = b"c545-ha-test"
        body = proto + len(client_id).to_bytes(2, "big") + client_id
        writer.write(bytes([MQTT_CONNECT << 4, len(body)]) + body)
        await writer.drain()
        assert (await read_mqtt_packet(reader, timeout_s=5))[0] == MQTT_CONNACK

        topic = self.control_topic.encode()
        sub = (1).to_bytes(2, "big") + len(topic).to_bytes(2, "big") + topic + b"\x01"
        writer.write(bytes([(MQTT_SUBSCRIBE << 4) | 0x02, len(sub)]) + sub)
        await writer.drain()
        assert (await read_mqtt_packet(reader, timeout_s=5))[0] == MQTT_SUBACK

        self._was_in_use = True
        self._reader, self._writer = reader, writer
        self._task = asyncio.create_task(self._run(reader, writer))
        if announce:
            await self.send("A100", {}, topic=f"Winix/Conn/Air01/{self.model}/{self.device_id}")

    async def _run(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(asyncio.IncompleteReadError, ssl.SSLError, OSError):
            while (pkt := await read_mqtt_packet(reader, timeout_s=60)) is not None:
                pkt_type, flags, body = pkt
                if pkt_type != MQTT_PUBLISH:
                    continue
                _topic, _qos, pid, payload = parse_mqtt_publish(flags, body)
                if pid is not None:
                    writer.write(build_mqtt_puback(pid))
                ((key, value),) = json.loads(payload)["values"]["attributes"].items()
                self.received.append((key, value))
                if key in self.ignore:
                    continue
                self._apply(key, value)
                await self.send("A210", dict(self.attrs))

    def _apply(self, key: str, value: str) -> None:
        was_sleeping = self.attrs.get("A04") == "06"
        self.attrs[key] = value
        if key == "A04" and value == "06":
            self.attrs["A03"] = "02"
            self.attrs["A07"] = "0"
        elif key == "A03" and was_sleeping:
            self.attrs["A04"] = "01"

    async def send(
        self, api_no: str, attributes: dict[str, str], *, topic: str | None = None
    ) -> None:
        """Publish one Winix event (A100/A210/A220/A240...) to the broker."""
        assert self._writer is not None
        topic = topic or f"Winix/Event/Air01/{self.model}/{self.device_id}"
        self._pid += 1
        message = json.dumps(
            {
                "header": {"deviceId": self.device_id},
                "values": {
                    "apiNo": api_no,
                    "deviceGroup": "Air01",
                    "modelId": self.model,
                    "attributes": attributes,
                },
            }
        ).encode()
        self._writer.write(build_mqtt_publish(topic, message, qos=1, packet_id=self._pid))
        await self._writer.drain()

    async def report(self, **overrides: str) -> None:
        """Send a full A210 after changing attributes locally (e.g. a button press)."""
        self.attrs.update(overrides)
        await self.send("A210", dict(self.attrs))

    def cold_boot(self) -> None:
        """Forget all settings, as after a power cut: the unit comes back Off in Auto."""
        self.attrs = _boot_attrs()

    async def drop(self) -> None:
        """Lose the connection abruptly, like a Wi-Fi blip or a power cut (no TLS goodbye)."""
        writer, task = self._writer, self._task
        self._reader = self._writer = self._task = None
        if writer is not None:
            writer.transport.abort()
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def close(self) -> None:
        await self.drop()


class FakeCertAuthority:
    """Stands in for the certificate relay, AWS ACME and the manual-certificate check.

    Nothing touches the network. Like the real services it certifies the key of each request
    (a new one every time), so a running broker can load the result. Set `relay_error` /
    `acme_error` to make the next calls fail; `accept_manual` swaps the real Amazon-Root-CA
    check for a pass.
    """

    def __init__(self, pki: Pki) -> None:
        self.pki = pki
        self.relay_host = "u-0123456789ab.ox.example.test"
        self.relay_error: Exception | None = None
        self.relay_calls: list[str] = []
        self.relay_access_keys: list[str] = []  # the access_key each relay call carried
        self.acme_error: Exception | None = None
        self.acme_calls: list[tuple[str, str, str | None, str | None]] = []
        self.accept_manual = False

    def _issued(self, host: str, server_key: rsa.RSAPrivateKey, account_url: str = "") -> IssuedCertResult:
        now = datetime.now(timezone.utc)
        return IssuedCertResult(
            hostname=host,
            fullchain_pem=self_signed_broker_cert(server_key),
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=60),
            account_url=account_url,
        )

    async def request_relay_certificate(
        self, _session: Any, relay_url: str, _identity_key: Any, server_key: Any, **_kw: Any
    ) -> IssuedCertResult:
        self.relay_calls.append(relay_url)
        self.relay_access_keys.append(str(_kw.get("access_key", "")))
        if self.relay_error is not None:
            raise self.relay_error
        return self._issued(self.relay_host, server_key)

    @property
    def acme_client_class(self) -> type:
        authority = self

        class _Client:
            def __init__(self, _session: Any, directory: str, _key: Any, account_url: Any = None):
                self.directory = directory

            async def ensure_account(self, *, eab_kid: str | None, eab_hmac: str | None) -> str:
                self.eab = (eab_kid, eab_hmac)
                if authority.acme_error is not None:
                    raise authority.acme_error
                return "https://acme.example.test/acct/1"

            async def issue_certificate(
                self, host: str, server_key: Any, *, eab_kid: str | None, eab_hmac: str | None
            ) -> IssuedCertResult:
                authority.acme_calls.append((host, self.directory, eab_kid, eab_hmac))
                return authority._issued(host, server_key, "https://acme.example.test/acct/1")

        return _Client

    def validate_c545_chain(
        self, fullchain_pem: str, expected_hostname: str, *, private_key_pem: str | None = None
    ) -> tuple[datetime, datetime]:
        if not self.accept_manual:
            return validate_c545_chain(
                fullchain_pem, expected_hostname, private_key_pem=private_key_pem
            )
        now = datetime.now(timezone.utc)
        return now - timedelta(days=1), now + timedelta(days=60)

    @property
    def manual_cert_pem(self) -> str:
        return self.pki.server_cert_pem

    @property
    def manual_key_pem(self) -> str:
        return self.pki.storage_data["server_key_pem"]


class FakeDns:
    """Scripted answers for the wizard's live DNS check (nothing is resolved for real).

    Queue answers with `answer([...ips])` or `fail(exception)`; the last one repeats.
    """

    def __init__(self) -> None:
        self._answers: list[tuple[list[str], str | None] | Exception] = []
        self.calls: list[tuple[str, str | None]] = []

    def answer(self, ips: list[str], error: str | None = None) -> None:
        self._answers.append((ips, error))

    def fail(self, err: Exception) -> None:
        self._answers.append(err)

    async def check(self, hostname: str, expected_ip: str | None = None) -> Any:
        from custom_components.openix.hub import DnsCheckResult

        self.calls.append((hostname, expected_ip))
        item = self._answers[min(len(self.calls), len(self._answers)) - 1]
        if isinstance(item, Exception):
            raise item
        ips, error = item
        return DnsCheckResult(
            hostname=hostname,
            resolved_ips=ips,
            expected_ip=expected_ip or "",
            matches_ha=expected_ip in ips,
            resolver_used="test resolver",
            error=error,
        )
