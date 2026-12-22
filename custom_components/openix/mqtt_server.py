"""In-process pure-Python TLS 1.2 mTLS MQTT 3.1.1 broker for Winix C545 purifiers.

Supports multiple C545 units simultaneously with:
- Strict mTLS (`CERT_REQUIRED`) against Home Assistant's Openix Local Device CA
- TLS 1.2 static RSA (`AES128-SHA256:AES256-SHA256`) with 45 s handshake timeout
  (WFM60-SFP201 takes ~14.5 s to sign its RSA-2048 CertificateVerify)
- TCP_NODELAY + serialized per-device QoS 1 A211 command queue for ~100 ms round-trip
- Per-purifier operations whose intermediate A210 reports are coalesced into one update
- Listener restart on certificate renewal (new TLS context is built before the old one stops)
- Caps on open connections and unfinished TLS handshakes, overall and per source address
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
import contextlib
from dataclasses import dataclass, field
import functools
import json
import logging
import re
import socket
import ssl
import time
from typing import Any, NoReturn, cast

from .certs import OpenixCertStore, certificate_fingerprint
from .const import (
    ATTR_CHILD_LOCK,
    ATTR_DISPLAY_BRIGHTNESS,
    ATTR_FAN,
    ATTR_MODE,
    ATTR_PLASMA,
    ATTR_POWER,
    BRIGHTNESS_TO_CODE,
    DEFAULT_CLIENT_IDLE_TIMEOUT_S,
    DEFAULT_COMMAND_TIMEOUT_S,
    DEFAULT_HANDSHAKE_TIMEOUT_S,
    FAN_SLEEP,
    FAN_SPEED_TO_CODE,
    MAX_CLIENT_IDLE_TIMEOUT_S,
    MODE_AUTO,
    MODE_MANUAL,
    POWER_OUTAGE_BOOT_WINDOW_S,
    RECONNECT_GRACE_S,
    SOCKET_CLOSE_TIMEOUT_S,
)
from .protocol import (
    CONTROL_TOPIC_RE,
    MQTT_CONNECT,
    MQTT_DISCONNECT,
    MQTT_PINGREQ,
    MQTT_PUBACK,
    MQTT_PUBLISH,
    MQTT_PUBREL,
    MQTT_SUBSCRIBE,
    MQTT_UNSUBSCRIBE,
    PurifierState,
    apply_winix_event,
    build_a211_command,
    build_mqtt_connack,
    build_mqtt_pingresp,
    build_mqtt_puback,
    build_mqtt_pubcomp,
    build_mqtt_publish,
    build_mqtt_pubrec,
    build_mqtt_suback,
    build_mqtt_unsuback,
    parse_mqtt_connect,
    parse_mqtt_publish,
    parse_mqtt_subscribe,
    read_mqtt_packet,
)

_LOGGER = logging.getLogger(__name__)

# A purifier id ends up in MQTT topics, HA unique ids, registry identifiers and dispatcher
# signal names, so only a conservative shape is accepted: ASCII letters/digits first, then
# letters, digits and `_ . : -`, at most 64 characters. That covers the hex-MAC-plus-suffix
# shape the tests model (`AABBCC112233_edge`) with room to spare, and keeps MQTT wildcards,
# topic separators, whitespace, control and non-ASCII characters out.
DEVICE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}")

# The model id comes from the same client (MQTT topic or report) and is logged, saved and
# shown as the device model and name, so it is held to the same kind of shape: an ASCII
# token of at most 32 characters. Seen on hardware: `C545`, `C710_US`.
# Checked 2026-12-21 against the Winix cloud model catalogue captured in iprak/winix
# (`data/model_info.json`): all 59 `modelId` values match, the longest is `TOWERXQ_WA`
# (10 characters), and every one is capitals, digits and `_`. The neighbouring fields do
# not all match (`modelGroupId` has `ZERO+` and a Korean name, `modelName` has spaces, `/`
# and `*`), so loosen this before ever reading one of those instead. See docs/research.md.
MODEL_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}")


def _valid_model_id(model_id: object) -> bool:
    return isinstance(model_id, str) and MODEL_ID_RE.fullmatch(model_id) is not None


class OpenixCommandError(Exception):
    """A purifier command was not valid, could not be delivered or was not confirmed.

    `reason` is machine readable (`offline`, `not_confirmed`, `unknown_device`,
    `unsupported_brightness` or `unsupported_speed`) so the Home Assistant layer can show a
    translated message; `str(err)` stays plain English.
    """

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class _BindRefused(Exception):
    """A session asked to speak for a purifier its client certificate does not belong to."""


@dataclass
class _PendingCommand:
    attr_key: str
    attr_value: str
    sent_at: float
    future: asyncio.Future[bool]


@dataclass(frozen=True)
class PowerOutageSnapshot:
    """Pre-outage operating state to restore after a cold boot."""

    mode: str
    fan_speed: str
    plasmawave: bool


@dataclass
class OpenixDevice:
    """Live connection and decoded state for one Winix C545 purifier."""

    device_id: str
    device_group: str = "Air01"
    model_id: str = "C545"
    mac_hint: str = ""
    client_cn: str = ""
    peer_ip: str = ""
    control_topic: str = ""
    connected: bool = False
    last_seen: float = 0.0
    state: PurifierState = field(default_factory=PurifierState)
    restore_after_power_loss: bool = True
    session_connected_at: float = 0.0
    session_saw_a240: bool = False
    session_saw_a210: bool = False
    session_first_a210_off: bool = False
    resume_candidate: PowerOutageSnapshot | None = None
    writer: asyncio.StreamWriter | None = None
    write_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    cmd_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    pending: _PendingCommand | None = None
    next_packet_id: int = 1
    op_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    hold_count: int = 0
    update_held: bool = False
    link_lost_at: float | None = None

    @property
    def has_status(self) -> bool:
        return self.state.has_status

    @property
    def reachable(self) -> bool:
        """Connected, or disconnected so recently that a reconnect is still expected."""
        if self.connected:
            return True
        return (
            self.link_lost_at is not None
            and time.monotonic() - self.link_lost_at < RECONNECT_GRACE_S
        )

    @property
    def sw_version(self) -> str | None:
        parts: list[str] = []
        if self.state.wifi_version:
            parts.append(f"WiFi {self.state.wifi_version}")
        if self.state.mcu_version:
            parts.append(f"MCU {self.state.mcu_version}")
        return " / ".join(parts) or None

    @property
    def short_id(self) -> str:
        raw = self.mac_hint or self.device_id
        clean = "".join(ch for ch in raw if ch.isalnum())
        return clean[-4:].upper() if len(clean) >= 4 else raw.upper()

    @property
    def supports_child_lock(self) -> bool:
        return (
            self.state.child_lock is not None
            or "A08" in self.state.seen_attributes
            or self.model_id.upper().startswith("C710")
        )

    @property
    def supports_display_brightness(self) -> bool:
        return (
            self.state.display_brightness is not None
            or "A16" in self.state.seen_attributes
            or self.model_id.upper().startswith("C710")
        )

    @property
    def supports_pm1(self) -> bool:
        return self.state.pm1 is not None or "S02" in self.state.seen_attributes

    @property
    def supports_pm25(self) -> bool:
        return (
            self.state.pm25 is not None
            or "S04" in self.state.seen_attributes
            or self.model_id.upper().startswith("C710")
        )

    @property
    def supports_pm10(self) -> bool:
        return self.state.pm10 is not None or "S06" in self.state.seen_attributes

    @property
    def supports_co2(self) -> bool:
        return self.state.co2 is not None or "S17" in self.state.seen_attributes

    @property
    def supports_fan_rpm(self) -> bool:
        return self.state.fan_rpm is not None or "S15" in self.state.seen_attributes

    @property
    def supports_air_purification_index(self) -> bool:
        return (
            self.state.air_purification_index is not None
            or "S18" in self.state.seen_attributes
            or self.model_id.upper().startswith("C710")
        )

    @property
    def supports_gas_sensor(self) -> bool:
        return (
            self.state.air_quality_raw is not None
            or "S08" in self.state.seen_attributes
            or self.model_id.upper().startswith("C545")
        )

    def alloc_packet_id(self) -> int:
        pid = self.next_packet_id
        self.next_packet_id = (pid % 65535) + 1
        return pid


def _extract_peer_cn(ssl_obj: Any) -> str:
    if ssl_obj is None:
        return ""
    try:
        cert = ssl_obj.getpeercert()
    except Exception:  # noqa: BLE001
        return ""
    if not isinstance(cert, dict):
        return ""
    for rdn in cert.get("subject", ()):
        for key, val in rdn:
            if key == "commonName":
                return str(val)
    return ""


def _extract_peer_fingerprint(ssl_obj: Any) -> str:
    """Fingerprint of the client certificate, or "" when it cannot be read."""
    if ssl_obj is None:
        return ""
    try:
        der = ssl_obj.getpeercert(binary_form=True)
    except Exception:  # noqa: BLE001
        return ""
    return certificate_fingerprint(der) if isinstance(der, bytes) and der else ""


def _mac_from_cn(cn: str) -> str:
    if cn.lower().startswith("openix-") and len(cn) == 19:
        raw = cn[7:].upper()
        if all(ch in "0123456789ABCDEF" for ch in raw):
            return ":".join(raw[i : i + 2] for i in range(0, 12, 2))
    return ""


def _bare_mac(value: str) -> str:
    """Upper-case hex digits only, so `AA:BB:..`, `aa:bb:..` and `aabb..` compare equal."""
    return "".join(ch for ch in value.upper() if ch in "0123456789ABCDEF")


def _configure_client_socket(raw_sock: Any) -> None:
    """Enable low-latency TCP_NODELAY and fast dead-peer detection via TCP keepalive."""
    if raw_sock is None:
        return
    for level, opt, val in (
        (socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPIDLE", None), 30),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL", None), 10),
        (socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPCNT", None), 3),
        # Detect half-open dead sockets quickly when sending a command (15 s on Linux)
        (socket.IPPROTO_TCP, getattr(socket, "TCP_USER_TIMEOUT", None), 15000),
    ):
        if opt is None:
            continue
        try:
            raw_sock.setsockopt(level, opt, val)
        except OSError:
            pass


@dataclass(frozen=True)
class ListenerLimits:
    """How much of a TLS listener may be in use at once, overall and by one source address."""

    connections: int
    connections_per_host: int
    handshakes: int
    handshakes_per_host: int


# Sizing (2026-12-21). A purifier needs about 14.5 s for its handshake and may use up to 45 s, so
# after a power cut every unit in the house is handshaking at the same time, and a unit that gave
# up and retried can briefly hold two slots. A household has a handful of units, but they can all
# arrive from one address (a masquerading router between VLANs, a container bridge), so the
# per-address handshake cap alone has to fit all of them: 16 is eight units with a stale attempt
# each. The overall cap is twice that, so one misbehaving host can never use the whole budget.
# Connections are twice the handshakes: a client without a valid certificate never gets past the
# handshake, so half of the connection budget stays free for real sessions and for purifiers that
# reconnect while strangers hold every handshake slot (see `handshake_proves_host`).
# Cost ceiling: asyncio allocates a 256 KiB read buffer per TLS connection (measured on Python
# 3.14.3: `SSLProtocol.max_size`), so 64 connections are about 16 MiB.
BROKER_LIMITS = ListenerLimits(
    connections=64, connections_per_host=32, handshakes=32, handshakes_per_host=16
)

# A flood of refused connections must not become a flood of log lines
REFUSAL_LOG_INTERVAL_S = 60.0

# A session must bind a purifier this soon after its CONNACK, or it is closed. Any holder of a
# device certificate gets this far, and PINGREQs alone would keep it open, holding a slot of
# `BROKER_LIMITS` without ever being checked. A real purifier subscribes about 0.1 s after
# connecting, so this leaves ample room for a slow network.
UNBOUND_SESSION_TIMEOUT_S = 30.0


@dataclass(eq=False)
class _Slot:
    host: str
    handshaking: bool = True


class TlsGate:
    """Admits plain TCP connections within `ListenerLimits` and only then starts TLS on them.

    `asyncio.start_server(ssl=...)` tells the application about a connection only once its
    handshake has succeeded, so pending handshakes can be neither counted nor refused there.
    The listeners therefore accept plain TCP and hand every connection to `accept`, which
    refuses it before any TLS work is done or upgrades it with the listener's TLS context.
    The connection handler never sees a connection whose handshake did not complete.

    With `handshake_proves_host` (the listener demands a client certificate), an address that
    completed a handshake is exempt from the overall handshake cap from then on. Without that,
    one device using two addresses could hold every slot and keep a purifier from reconnecting.
    Its own per-address caps and the overall connection cap still apply.
    """

    def __init__(
        self,
        limits: ListenerLimits,
        warn: Callable[[str], None],
        *,
        handshake_proves_host: bool = False,
    ) -> None:
        self._limits = limits
        self._warn = warn
        self._handshake_proves_host = handshake_proves_host
        self._proven_hosts: dict[str, None] = {}  # insertion ordered, latest last
        self._slots: set[_Slot] = set()
        self._refused = 0  # since the last log line
        self._last_warning: float | None = None

    def _refusal(self, host: str) -> str | None:
        """Why a new connection from `host` may not come in now, or None when it may."""
        limits = self._limits
        same_host = [slot for slot in self._slots if slot.host == host]
        if len(same_host) >= limits.connections_per_host:
            return "too many open connections from this address"
        if sum(slot.handshaking for slot in same_host) >= limits.handshakes_per_host:
            return "too many unfinished TLS handshakes from this address"
        if len(self._slots) >= limits.connections:
            return "too many open connections"
        if (
            host not in self._proven_hosts
            and sum(slot.handshaking for slot in self._slots) >= limits.handshakes
        ):
            return "too many unfinished TLS handshakes"
        return None

    def _remember(self, host: str) -> None:
        self._proven_hosts.pop(host, None)
        self._proven_hosts[host] = None
        if len(self._proven_hosts) > self._limits.connections:
            del self._proven_hosts[next(iter(self._proven_hosts))]

    def _report(self, host: str, refusal: str) -> None:
        self._refused += 1
        now = time.monotonic()
        if self._last_warning is not None and now - self._last_warning < REFUSAL_LOG_INTERVAL_S:
            return
        self._warn(
            f"Refused {self._refused} connection(s) since the last such message, "
            f"most recently from {host}: {refusal}"
        )
        self._refused = 0
        self._last_warning = now

    def accept(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        ssl_ctx: ssl.SSLContext,
        handler: Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]],
        handshake_timeout_s: float,
        shutdown_timeout_s: float | None = None,
    ) -> asyncio.Task[None] | None:
        """Refuse the connection (None) or return the task that does its handshake and session.

        Must be called straight from the `start_server` callback, not from a task: the
        connection is not being read yet at that point, and it has to stay that way until TLS
        is in place. The client speaks first, and a ClientHello that ends up in the plaintext
        reader is lost to the handshake.
        """
        transport = cast(asyncio.Transport, writer.transport)
        peer = writer.get_extra_info("peername")
        host = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        refusal = self._refusal(host)
        if refusal is not None:
            transport.abort()
            self._report(host, refusal)
            return None
        transport.pause_reading()

        slot = _Slot(host)
        self._slots.add(slot)

        async def serve() -> None:
            try:
                await writer.start_tls(
                    ssl_ctx,
                    ssl_handshake_timeout=handshake_timeout_s,
                    ssl_shutdown_timeout=shutdown_timeout_s,
                )
            except Exception as err:  # noqa: BLE001
                # Port scans, wrong certificates and timeouts all end here
                _LOGGER.debug("TLS handshake with %s failed: %.200r", host, err)
                transport.abort()
                return
            slot.handshaking = False
            if self._handshake_proves_host:
                self._remember(host)
            await handler(reader, writer)

        def ended(task: asyncio.Task[None]) -> None:
            # A callback, not a `finally` in `serve`: a task cancelled before its first step
            # never runs any of its own code, and would keep its slot and socket for good.
            self._slots.discard(slot)
            if task.cancelled():
                transport.abort()

        task = asyncio.create_task(serve())
        task.add_done_callback(ended)
        return task


class OpenixMqttServer:
    """Pure-Python multi-device TLS 1.2 mTLS MQTT 3.1.1 broker."""

    def __init__(
        self,
        cert_store: OpenixCertStore,
        *,
        bind_host: str = "0.0.0.0",
        port: int = 8884,
        on_device_new: Callable[[OpenixDevice], None] | None = None,
        on_device_features: Callable[[OpenixDevice], None] | None = None,
        on_device_update: Callable[[OpenixDevice], None] | None = None,
        on_pairing_device_connected: Callable[[OpenixDevice], None] | None = None,
        on_power_outage_boot: Callable[[OpenixDevice, PowerOutageSnapshot], None] | None = None,
        allow_new_device: Callable[[str], bool] | None = None,
        on_certificate_bound: Callable[[str, str, str], None] | None = None,
        check_certificate: Callable[[str, str, str], str | None] | None = None,
        on_certificate_refused: Callable[[OpenixDevice], None] | None = None,
    ) -> None:
        self._certs = cert_store
        self.bind_host = bind_host
        self.port = port
        self._on_device_new = on_device_new
        self._on_device_features = on_device_features
        self._on_device_update = on_device_update
        self._on_pairing_device_connected = on_pairing_device_connected
        self._on_power_outage_boot = on_power_outage_boot
        # Asked with the certificate's MAC when an unknown purifier id tries to bind; None
        # allows it (standalone use). Home Assistant allows it only for a certificate issued
        # in the pairing window that is open right now.
        self._allow_new_device = allow_new_device
        # Told (device id, certificate MAC, certificate fingerprint) for every authorized bind,
        # before the purifier is announced as new or updated
        self._on_certificate_bound = on_certificate_bound
        # Asked with the same three values (the fingerprint is "" when the certificate cannot be
        # read) for a bind that is otherwise fine: why it is refused, or None. A MAC in a
        # certificate says who it was issued for, not that it is the one the purifier holds now.
        self._check_certificate = check_certificate
        # Told which known purifier somebody was refused for by that check
        self._on_certificate_refused = on_certificate_refused
        # Refusals already logged as a warning: (certificate CN, reason, known purifier or "")
        self._warned_refusals: set[tuple[str, str, str]] = set()
        self.devices: dict[str, OpenixDevice] = {}
        self._server: asyncio.AbstractServer | None = None
        self._active_tasks: set[asyncio.Task[Any]] = set()
        self._gate = TlsGate(
            BROKER_LIMITS,
            lambda message: _LOGGER.warning("Openix MQTT broker: %s", message),
            handshake_proves_host=True,  # strict mTLS: only our own Device CA gets this far
        )
        self.command_timeout_s = DEFAULT_COMMAND_TIMEOUT_S

    @property
    def is_running(self) -> bool:
        return self._server is not None

    def seed_device(
        self,
        device_id: str,
        *,
        mac_hint: str = "",
        model_id: str | None = None,
        wifi_version: str | None = None,
        mcu_version: str | None = None,
        restored_state: PurifierState | None = None,
        restore_after_power_loss: bool | None = None,
    ) -> OpenixDevice:
        """Pre-register a known purifier from storage / HA device registry on startup."""
        if not _valid_model_id(model_id):
            # Saved before the model id was checked, or edited by hand in the device registry
            model_id = None
        dev = self.devices.get(device_id)
        if dev is None:
            dev = OpenixDevice(
                device_id=device_id,
                mac_hint=mac_hint,
                model_id=model_id or "C545",
            )
            self.devices[device_id] = dev
        else:
            if mac_hint and not dev.mac_hint:
                dev.mac_hint = mac_hint
            if model_id and dev.model_id == "C545":
                dev.model_id = model_id

        if restored_state is not None and not dev.state.has_status:
            dev.state = restored_state
            if restored_state.has_status and not dev.connected:
                # Startup grace: keep showing the saved state while the purifier reconnects
                dev.link_lost_at = time.monotonic()
        if restore_after_power_loss is not None:
            dev.restore_after_power_loss = restore_after_power_loss
        if wifi_version and not dev.state.wifi_version:
            dev.state.wifi_version = wifi_version
        if mcu_version and not dev.state.mcu_version:
            dev.state.mcu_version = mcu_version
        return dev

    async def async_remove_device(self, device_id: str) -> None:
        """Forget a purifier and close its session, if it has one.

        The record goes before the socket is closed. The session then ends without publishing
        anything, so nothing is set up again for a purifier that no longer exists. Whether it
        may come back is up to `allow_new_device`.
        """
        dev = self.devices.pop(device_id, None)
        if dev is None:
            return
        writer, dev.writer = dev.writer, None
        dev.connected = False
        self._fail_pending(dev)
        if writer is not None:
            await self._close_writer(writer)

    async def async_start(self) -> None:
        """Start the TLS 1.2 mTLS MQTT listener."""
        if self._server is not None:
            return
        await self._async_listen(
            await self._certs.async_build_ssl_context(require_client_cert=True)
        )

    async def _async_listen(self, ssl_ctx: ssl.SSLContext) -> None:
        # Plain TCP here on purpose: `TlsGate` starts TLS on every connection it lets in
        self._server = await asyncio.start_server(
            functools.partial(self._client_connected, ssl_ctx),
            host=self.bind_host,
            port=self.port,
            reuse_address=True,
        )
        _LOGGER.info(
            "Openix mTLS MQTT broker listening on %s:%s (TLS 1.2, strict Device CA)",
            self.bind_host,
            self.port,
        )

    async def async_reload_tls(self) -> None:
        """Restart the listener with a newly renewed server certificate.

        The new TLS context is built first, so an unusable certificate leaves the running
        broker untouched. Purifiers reconnect on their own within the reconnect grace period.
        """
        ssl_ctx = await self._certs.async_build_ssl_context(require_client_cert=True)
        _LOGGER.info("Reloading Openix mTLS MQTT broker with renewed server certificate")
        await self.async_stop()
        await self._async_listen(ssl_ctx)

    async def async_stop(self) -> None:
        """Stop the broker and disconnect all active purifier sockets."""
        server = self._server
        self._server = None
        if server is not None:
            server.close()
            if hasattr(server, "close_clients"):
                server.close_clients()

        writers: list[asyncio.StreamWriter] = []
        for dev in self.devices.values():
            if dev.writer is not None:
                writers.append(dev.writer)
                dev.writer = None
            if dev.connected:
                dev.connected = False
                dev.link_lost_at = time.monotonic()
                self._fail_pending(dev)
                self._notify(dev)

        for task in list(self._active_tasks):
            task.cancel()
        if writers:
            await asyncio.gather(*(self._close_writer(w) for w in writers))
        if self._active_tasks:
            await asyncio.gather(*self._active_tasks, return_exceptions=True)
        self._active_tasks.clear()

        if server is not None:
            try:
                await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            except Exception:  # noqa: BLE001
                pass

    def _client_connected(
        self,
        ssl_ctx: ssl.SSLContext,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = self._gate.accept(
            reader,
            writer,
            ssl_ctx=ssl_ctx,
            handler=self._handle_client,
            handshake_timeout_s=DEFAULT_HANDSHAKE_TIMEOUT_S,
            shutdown_timeout_s=SOCKET_CLOSE_TIMEOUT_S,
        )
        if task is not None:
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        # Disable Nagle's algorithm and enable OS TCP keepalive for fast outage detection
        _configure_client_socket(writer.get_extra_info("socket"))

        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if isinstance(peer, tuple) and peer else "unknown"
        ssl_obj = writer.get_extra_info("ssl_object")
        client_cn = _extract_peer_cn(ssl_obj)
        mac_hint = _mac_from_cn(client_cn)
        cert_fingerprint = _extract_peer_fingerprint(ssl_obj)

        _LOGGER.debug(
            "Accepted mTLS connection from %s (client_cn=%r)", peer_ip, client_cn[:80]
        )

        bound_device: OpenixDevice | None = None
        control_topic: str | None = None
        idle_timeout = DEFAULT_CLIENT_IDLE_TIMEOUT_S
        reason = ""
        pid: int | None

        try:
            # First packet must be CONNECT
            first = await read_mqtt_packet(reader, timeout_s=20.0)
            if first is None or first[0] != MQTT_CONNECT:
                _LOGGER.warning("Closing %s: expected MQTT CONNECT", peer_ip)
                return
            conn = parse_mqtt_connect(first[2])
            keepalive = int(conn.get("keepalive", 60))
            if keepalive > 0:
                idle_timeout = min(MAX_CLIENT_IDLE_TIMEOUT_S, max(90.0, keepalive * 2.5))
            writer.write(build_mqtt_connack(0))
            await writer.drain()
            bind_deadline = asyncio.get_running_loop().time() + UNBOUND_SESSION_TIMEOUT_S

            while True:
                try:
                    async with asyncio.timeout_at(bind_deadline if bound_device is None else None):
                        pkt = await read_mqtt_packet(reader, timeout_s=idle_timeout)
                except TimeoutError:
                    if bound_device is not None or asyncio.get_running_loop().time() < bind_deadline:
                        raise  # the ordinary idle timeout
                    reason = "no purifier bound in time"
                    # Debug only: whoever does this can repeat it at will
                    _LOGGER.debug(
                        "Closing %s: no purifier bound within %.0f s of connecting",
                        peer_ip,
                        UNBOUND_SESSION_TIMEOUT_S,
                    )
                    break
                if pkt is None:
                    break
                if bound_device is not None and (
                    self.devices.get(bound_device.device_id) is not bound_device
                    or bound_device.writer is not writer
                ):
                    # Removed meanwhile, or superseded by a newer session of the purifier (whose
                    # close of this socket takes a while): packets already received must not be
                    # applied over what the newer session reports
                    break
                pkt_type, flags, body = pkt

                if pkt_type == MQTT_PINGREQ:
                    writer.write(build_mqtt_pingresp())
                    await writer.drain()
                    if bound_device is not None:
                        bound_device.last_seen = time.time()
                    continue

                if pkt_type == MQTT_DISCONNECT:
                    break

                if pkt_type == MQTT_PUBACK:
                    continue

                if pkt_type == MQTT_PUBREL:
                    if len(body) >= 2:
                        pid = int.from_bytes(body[:2], "big")
                        writer.write(build_mqtt_pubcomp(pid))
                        await writer.drain()
                    continue

                if pkt_type == MQTT_UNSUBSCRIBE:
                    if len(body) >= 2:
                        pid = int.from_bytes(body[:2], "big")
                        writer.write(build_mqtt_unsuback(pid))
                        await writer.drain()
                    continue

                if pkt_type == MQTT_SUBSCRIBE:
                    pid, topics = parse_mqtt_subscribe(body)
                    return_codes: list[int] = []
                    refused = False
                    for topic, qos in topics:
                        m = CONTROL_TOPIC_RE.match(topic)
                        if m and refused:
                            # After a refusal nothing else in this packet may bind
                            return_codes.append(0x80)
                        elif m:
                            group_id, model_id, dev_id = m.group(1), m.group(2), m.group(3)
                            try:
                                bound_device = self._bind_device(
                                    device_id=dev_id,
                                    device_group=group_id,
                                    model_id=model_id,
                                    control_topic=topic,
                                    writer=writer,
                                    peer_ip=peer_ip,
                                    client_cn=client_cn,
                                    mac_hint=mac_hint,
                                    cert_fingerprint=cert_fingerprint,
                                    bound_device=bound_device,
                                )
                            except _BindRefused as err:
                                refused = True
                                reason = f"refused: {err}"
                                return_codes.append(0x80)
                                continue
                            control_topic = topic
                            return_codes.append(min(qos, 1))
                        else:
                            _LOGGER.warning(
                                "Rejected unexpected MQTT subscribe topic: %r", topic[:80]
                            )
                            return_codes.append(0x80)
                    writer.write(build_mqtt_suback(pid, return_codes))
                    await writer.drain()
                    if refused:
                        # Never leave an unauthorized mTLS session open
                        break
                    continue

                if pkt_type == MQTT_PUBLISH:
                    topic, qos, pid, payload = parse_mqtt_publish(flags, body)
                    if qos == 1 and pid is not None:
                        writer.write(build_mqtt_puback(pid))
                        await writer.drain()
                    elif qos == 2 and pid is not None:
                        writer.write(build_mqtt_pubrec(pid))
                        await writer.drain()

                    try:
                        bound_device = self._handle_publish(
                            topic=topic,
                            payload=payload,
                            bound_device=bound_device,
                            control_topic=control_topic,
                            writer=writer,
                            peer_ip=peer_ip,
                            client_cn=client_cn,
                            mac_hint=mac_hint,
                            cert_fingerprint=cert_fingerprint,
                        )
                    except _BindRefused as err:
                        reason = f"refused: {err}"
                        break
                    continue

        except asyncio.TimeoutError:
            reason = f"timed out after {idle_timeout:.0f}s idle"
            # A purifier that was bound gets one info line when it drops (below); only
            # sessions that never bound to a purifier are worth their own line here.
            _LOGGER.log(
                logging.DEBUG if bound_device else logging.INFO,
                "Purifier %s (%s) %s",
                bound_device.device_id if bound_device else "unknown",
                peer_ip,
                reason,
            )
        except asyncio.CancelledError:
            raise
        except (asyncio.IncompleteReadError, ssl.SSLError, ValueError, OSError) as err:
            reason = str(err) or type(err).__name__
            _LOGGER.log(
                logging.DEBUG if bound_device else logging.INFO,
                "Purifier %s (%s) disconnected: %s",
                bound_device.device_id if bound_device else "unknown",
                peer_ip,
                err,
            )
        except Exception:  # noqa: BLE001
            reason = "unexpected error"
            _LOGGER.exception("Unexpected error in Openix purifier session from %s", peer_ip)
        finally:
            # Normally the purifier bound in this session. After an error while binding, the
            # purifier that already holds this socket: it must not stay "connected" on a dead link.
            lost = bound_device or next(
                (dev for dev in self.devices.values() if dev.writer is writer), None
            )
            if lost is not None and lost.writer is writer:
                # Publish the loss before the (bounded) TLS close so entities never lag behind
                lost.writer = None
                lost.connected = False
                lost.link_lost_at = time.monotonic()
                self._fail_pending(lost)
                _LOGGER.info(
                    "Winix C545 %s disconnected%s",
                    lost.device_id,
                    f" ({reason})" if reason else "",
                )
                self._notify(lost)
            await self._close_writer(writer)

    def _bind_refusal(
        self, device_id: str, mac_hint: str, bound_device: OpenixDevice | None
    ) -> str | None:
        """Why this session may not speak for `device_id`, or None when it may.

        The client certificate CN names exactly one purifier (`certs.mint_purifier_credentials`),
        and the MAC it carries is what the broker remembers per purifier (`mac_hint`, persisted
        by the hub). Without this check any holder of any Local Device CA certificate could take
        over another purifier's id or create purifiers at will.
        """
        if bound_device is not None and bound_device.device_id != device_id:
            return "session is already bound to another purifier"
        if not mac_hint:
            return "client certificate does not name a purifier"
        dev = self.devices.get(device_id)
        if dev is None:
            if self._allow_new_device is not None and not self._allow_new_device(mac_hint):
                return "unknown purifier without a certificate issued in the current pairing window"
            return None
        if dev.mac_hint:
            if _bare_mac(dev.mac_hint) != _bare_mac(mac_hint):
                return "client certificate belongs to another purifier"
            return None
        # A known purifier without a stored MAC (saved before MACs were recorded) adopts this
        # one: trust on first use. The hub persists it because `mac_hint` is in its save
        # signature. Never at the expense of a live session: that one may be the real purifier.
        if dev.connected:
            return "purifier is connected and has no stored MAC to compare against"
        # Nor for a MAC that already belongs to another purifier: that one (the same unit under
        # another id, or a different unit) is what this certificate was issued for.
        if any(
            other is not dev and _bare_mac(other.mac_hint) == _bare_mac(mac_hint)
            for other in self.devices.values()
        ):
            return "client certificate belongs to another purifier"
        return None

    def _refuse(
        self, device_id: object, peer_ip: str, client_cn: str, refusal: str
    ) -> NoReturn:
        """Log one bounded, repr-escaped line and refuse the bind (the caller closes the session).

        A refused purifier keeps retrying, so only the first attempt is a warning until that
        certificate gets in again. Unknown ids share one entry: the client makes them up, and
        must not be able to grow the set or repeat the warning with them.
        """
        shown = device_id[:80] if isinstance(device_id, str) else type(device_id).__name__
        known_id = device_id if isinstance(device_id, str) and device_id in self.devices else ""
        key = (client_cn, refusal, known_id)
        level = logging.DEBUG if key in self._warned_refusals else logging.WARNING
        self._warned_refusals.add(key)
        _LOGGER.log(
            level,
            "Refused purifier session from %s (cn=%r, device_id=%r): %s"
            " (further attempts are logged at debug level)",
            peer_ip,
            client_cn[:80],
            shown,
            refusal,
        )
        raise _BindRefused(refusal)

    def _bind_device(
        self,
        *,
        device_id: object,
        device_group: str,
        model_id: str = "C545",
        control_topic: str,
        writer: asyncio.StreamWriter,
        peer_ip: str,
        client_cn: str,
        mac_hint: str,
        cert_fingerprint: str = "",
        bound_device: OpenixDevice | None = None,
    ) -> OpenixDevice:
        """Bind this session to a purifier, or raise `_BindRefused` without touching any purifier.

        Authorization runs before anything else, so a refused attempt never closes or disturbs
        the session that legitimately holds the purifier.
        """
        if not isinstance(device_id, str) or not DEVICE_ID_RE.fullmatch(device_id):
            self._refuse(device_id, peer_ip, client_cn, "malformed device id")
        if not _valid_model_id(model_id):
            self._refuse(device_id, peer_ip, client_cn, "malformed model id")
        refusal = self._bind_refusal(device_id, mac_hint, bound_device)
        if refusal is not None:
            self._refuse(device_id, peer_ip, client_cn, refusal)
        if self._check_certificate is not None:
            refusal = self._check_certificate(device_id, mac_hint, cert_fingerprint)
            if refusal is not None:
                known = self.devices.get(device_id)
                if known is not None and self._on_certificate_refused is not None:
                    self._on_certificate_refused(known)
                self._refuse(device_id, peer_ip, client_cn, refusal)
        self._warned_refusals = {key for key in self._warned_refusals if key[0] != client_cn}

        is_new = device_id not in self.devices
        dev = self.devices.get(device_id)
        if dev is None:
            dev = OpenixDevice(device_id=device_id, model_id=model_id)
            self.devices[device_id] = dev

        # Close any superseded socket cleanly
        if dev.writer is not None and dev.writer is not writer:
            task = asyncio.create_task(self._close_writer(dev.writer))
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)
            self._fail_pending(dev)

        dev.device_group = device_group
        if model_id:
            dev.model_id = model_id
        dev.control_topic = control_topic
        dev.writer = writer
        dev.peer_ip = peer_ip
        dev.client_cn = client_cn
        if mac_hint:
            dev.mac_hint = mac_hint
        dev.connected = True
        dev.link_lost_at = None
        dev.last_seen = time.time()
        dev.session_connected_at = time.monotonic()
        dev.session_saw_a240 = False
        dev.session_saw_a210 = False
        dev.session_first_a210_off = False
        # Snapshot pre-disconnect running state so a cold boot after power loss can resume cleanly
        if dev.state.has_status and dev.state.power:
            dev.resume_candidate = PowerOutageSnapshot(
                mode=dev.state.mode,
                fan_speed=dev.state.fan_speed,
                plasmawave=dev.state.plasmawave,
            )
        else:
            dev.resume_candidate = None

        _LOGGER.info(
            "Winix %s %s subscribed from %s (cn=%s)",
            dev.model_id,
            device_id,
            peer_ip,
            client_cn or "<none>",
        )
        if cert_fingerprint and self._on_certificate_bound:
            self._on_certificate_bound(device_id, mac_hint, cert_fingerprint)
        if is_new and self._on_device_new:
            self._on_device_new(dev)
        self._notify(dev)
        if self._on_pairing_device_connected:
            self._on_pairing_device_connected(dev)
        return dev

    def _handle_publish(
        self,
        *,
        topic: str,
        payload: bytes,
        bound_device: OpenixDevice | None,
        control_topic: str | None,
        writer: asyncio.StreamWriter,
        peer_ip: str,
        client_cn: str,
        mac_hint: str,
        cert_fingerprint: str,
    ) -> OpenixDevice | None:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return bound_device

        if not isinstance(data, dict):
            return bound_device
        header = data.get("header")
        values = data.get("values")
        if not isinstance(header, dict) or not isinstance(values, dict):
            return bound_device

        dev_id = header.get("deviceId")
        dev_group = values.get("deviceGroup")
        model_id = values.get("modelId")
        api_no = str(values.get("apiNo", ""))
        if not dev_id or not dev_group or not isinstance(model_id, str) or not _valid_model_id(model_id):
            return bound_device
        if bound_device is not None and dev_id != bound_device.device_id:
            # One connection speaks for one purifier; a report for another id is ignored
            return bound_device

        suffix = f"{dev_group}/{model_id}/{dev_id}"
        expected_control = f"Winix/Control/{suffix}"
        if control_topic and control_topic != expected_control:
            return bound_device

        if bound_device is None:
            # No str() coercion: a non-string id is refused by `_bind_device`
            bound_device = self._bind_device(
                device_id=dev_id,
                device_group=str(dev_group),
                model_id=model_id,
                control_topic=expected_control,
                writer=writer,
                peer_ip=peer_ip,
                client_cn=client_cn,
                mac_hint=mac_hint,
                cert_fingerprint=cert_fingerprint,
            )

        bound_device.last_seen = time.time()

        if topic == f"Winix/Conn/{suffix}" and api_no == "A100":
            _LOGGER.debug("Winix %s %s ready (A100)", bound_device.model_id, bound_device.device_id)
            self._notify(bound_device)
            return bound_device

        if topic != f"Winix/Event/{suffix}":
            return bound_device

        attrs = values.get("attributes")
        if not isinstance(attrs, dict):
            return bound_device

        _LOGGER.debug(
            "Winix %s %s event %.40r attrs=%.400r",
            bound_device.model_id,
            bound_device.device_id,
            api_no,
            attrs,
        )

        seen_before = len(bound_device.state.seen_attributes)
        matched = apply_winix_event(bound_device.state, api_no, attrs)
        if len(bound_device.state.seen_attributes) > seen_before and self._on_device_features:
            self._on_device_features(bound_device)

        # Detect cold boot after a power outage: Winix C545 emits A240 (version/lifetime,
        # sent only on boot) AND an initial A210 with A02="0" (hardware defaults to OFF).
        within_boot = (
            time.monotonic() - bound_device.session_connected_at
        ) <= POWER_OUTAGE_BOOT_WINDOW_S
        if api_no == "A240" and within_boot:
            bound_device.session_saw_a240 = True
        elif api_no == "A210":
            if not bound_device.session_saw_a210:
                bound_device.session_saw_a210 = True
                if bound_device.state.power:
                    bound_device.resume_candidate = None
                elif within_boot:
                    bound_device.session_first_a210_off = True
            else:
                bound_device.resume_candidate = None

        if (
            bound_device.resume_candidate is not None
            and bound_device.session_saw_a240
            and bound_device.session_first_a210_off
        ):
            snapshot = bound_device.resume_candidate
            bound_device.resume_candidate = None
            if bound_device.restore_after_power_loss and self._on_power_outage_boot:
                self._on_power_outage_boot(bound_device, snapshot)

        # Complete awaiting command confirmation immediately on matching A210
        pending = bound_device.pending
        if pending and api_no == "A210" and matched.get(pending.attr_key) == pending.attr_value:
            elapsed_ms = int((time.monotonic() - pending.sent_at) * 1000)
            bound_device.state.last_command_latency_ms = elapsed_ms
            bound_device.pending = None
            if not pending.future.done():
                pending.future.set_result(True)
            _LOGGER.debug(
                "Winix C545 %s confirmed %s=%s in %d ms",
                bound_device.device_id,
                pending.attr_key,
                pending.attr_value,
                elapsed_ms,
            )

        self._notify(bound_device)
        return bound_device

    async def async_send_command(
        self,
        device_id: str,
        attr_key: str,
        attr_value: str,
        *,
        timeout_s: float = DEFAULT_COMMAND_TIMEOUT_S,
    ) -> bool:
        """Send a serialized QoS 1 A211 command and wait for matching A210 confirmation."""
        dev = self.devices.get(device_id)
        if dev is None or not dev.connected or dev.writer is None or not dev.control_topic:
            raise ConnectionError(f"Winix C545 {device_id} is not connected")

        async with dev.cmd_lock:
            if not dev.connected or dev.writer is None:
                raise ConnectionError(f"Winix C545 {device_id} disconnected before send")
            # Explicit user/automation commands always supersede any pending outage resume
            dev.resume_candidate = None

            payload = build_a211_command(
                dev.device_id, dev.device_group, attr_key, attr_value, model_id=dev.model_id
            )
            pid = dev.alloc_packet_id()
            packet = build_mqtt_publish(dev.control_topic, payload, qos=1, packet_id=pid)

            loop = asyncio.get_running_loop()
            fut: asyncio.Future[bool] = loop.create_future()
            pending = _PendingCommand(
                attr_key=attr_key,
                attr_value=attr_value,
                sent_at=time.monotonic(),
                future=fut,
            )
            dev.pending = pending

            try:
                async with dev.write_lock:
                    if dev.writer is None:
                        raise ConnectionError(f"Winix C545 {device_id} disconnected")
                    dev.writer.write(packet)
                    await dev.writer.drain()
                return await asyncio.wait_for(fut, timeout=timeout_s)
            except asyncio.TimeoutError:
                if dev.pending is pending:
                    dev.pending = None
                _LOGGER.warning(
                    "Winix C545 %s did not confirm %s=%s within %.1fs",
                    device_id,
                    attr_key,
                    attr_value,
                    timeout_s,
                )
                return False
            except Exception:
                if dev.pending is pending:
                    dev.pending = None
                raise

    # ------------------------------------------------------------------
    # User-level operations: serialized per purifier, one coalesced update each
    # ------------------------------------------------------------------

    def _notify(self, dev: OpenixDevice) -> None:
        """Publish a device update, or hold it while an operation is running.

        Every A211 step is confirmed by its own full A210 report, so a sequence such as
        power on -> Manual -> High would publish two intermediate states. Holding them lets
        Home Assistant and HomeKit see a single clean transition to the final state.
        """
        if self.devices.get(dev.device_id) is not dev:
            return  # removed while an operation was still running
        if dev.hold_count:
            dev.update_held = True
            return
        if self._on_device_update:
            self._on_device_update(dev)

    @contextlib.asynccontextmanager
    async def _operation(self, device_id: str) -> AsyncIterator[OpenixDevice]:
        """Run one operation at a time per purifier and publish its result once."""
        dev = self.devices.get(device_id)
        if dev is None:
            raise OpenixCommandError(
                "unknown_device", "This purifier is not known to Openix"
            )
        # Held from the moment the operation is queued, so back-to-back operations
        # (e.g. a dragged HomeKit slider) also publish only their final state.
        dev.hold_count += 1
        try:
            async with dev.op_lock:
                yield dev
        finally:
            dev.hold_count -= 1
            if not dev.hold_count and dev.update_held:
                dev.update_held = False
                self._notify(dev)

    async def _step(self, dev: OpenixDevice, attr_key: str, attr_value: str) -> None:
        """Send one A211 attribute and require its A210 confirmation."""
        try:
            confirmed = await self.async_send_command(
                dev.device_id, attr_key, attr_value, timeout_s=self.command_timeout_s
            )
        except OSError as err:  # includes ConnectionError and TLS errors while sending
            raise OpenixCommandError("offline", "The purifier is offline") from err
        if not confirmed:
            raise OpenixCommandError(
                "not_confirmed", "The purifier did not confirm the change"
            )

    async def _ensure_on(self, dev: OpenixDevice) -> None:
        if not (dev.state.has_status and dev.state.power):
            await self._step(dev, ATTR_POWER, "1")

    async def async_set_power(self, device_id: str, on: bool) -> None:
        async with self._operation(device_id) as dev:
            await self._step(dev, ATTR_POWER, "1" if on else "0")

    async def async_set_plasmawave(self, device_id: str, on: bool) -> None:
        async with self._operation(device_id) as dev:
            await self._step(dev, ATTR_PLASMA, "1" if on else "0")

    async def async_set_child_lock(self, device_id: str, locked: bool) -> None:
        async with self._operation(device_id) as dev:
            await self._step(dev, ATTR_CHILD_LOCK, "1" if locked else "0")

    async def async_set_display_brightness(self, device_id: str, level: str) -> None:
        code = BRIGHTNESS_TO_CODE.get(level)
        if code is None:
            raise OpenixCommandError(
                "unsupported_brightness", f"Unsupported display brightness: {level!r}"
            )
        async with self._operation(device_id) as dev:
            await self._step(dev, ATTR_DISPLAY_BRIGHTNESS, code)

    async def async_set_auto(self, device_id: str) -> None:
        """Switch to Auto mode, powering on first if needed."""
        async with self._operation(device_id) as dev:
            await self._ensure_on(dev)
            await self._step(dev, ATTR_MODE, "01")

    async def async_set_speed(self, device_id: str, speed: str) -> None:
        """Set a fixed speed (or Sleep), powering on and leaving Auto first if needed."""
        code = FAN_SPEED_TO_CODE.get(speed)
        if not code:
            raise OpenixCommandError("unsupported_speed", f"Unsupported fan speed: {speed!r}")
        async with self._operation(device_id) as dev:
            await self._ensure_on(dev)
            # Sleep is accepted from Auto directly; a fixed speed needs Manual mode first
            if speed != FAN_SLEEP and dev.state.mode == MODE_AUTO:
                await self._step(dev, ATTR_MODE, "02")
            await self._step(dev, ATTR_FAN, code)

    async def async_restore_snapshot(
        self, device_id: str, snapshot: PowerOutageSnapshot
    ) -> None:
        """Bring a purifier back to the mode, speed and PlasmaWave it had before an outage."""
        async with self._operation(device_id) as dev:
            await self._step(dev, ATTR_POWER, "1")
            if snapshot.fan_speed == FAN_SLEEP and snapshot.mode != MODE_AUTO:
                # Sleep sets Manual + PlasmaWave off by itself. (Auto at sleep speed in a
                # dark room is restored as Auto below.)
                await self._step(dev, ATTR_FAN, FAN_SPEED_TO_CODE[FAN_SLEEP])
                return
            if snapshot.mode == MODE_AUTO:
                if dev.state.mode != MODE_AUTO:
                    await self._step(dev, ATTR_MODE, "01")
            else:
                if dev.state.mode != MODE_MANUAL:
                    await self._step(dev, ATTR_MODE, "02")
                if snapshot.fan_speed in FAN_SPEED_TO_CODE:
                    await self._step(dev, ATTR_FAN, FAN_SPEED_TO_CODE[snapshot.fan_speed])
            if dev.state.plasmawave != snapshot.plasmawave:
                await self._step(dev, ATTR_PLASMA, "1" if snapshot.plasmawave else "0")

    @staticmethod
    def _fail_pending(dev: OpenixDevice) -> None:
        pending = dev.pending
        dev.pending = None
        if pending and not pending.future.done():
            pending.future.set_result(False)

    @staticmethod
    async def _close_writer(writer: asyncio.StreamWriter) -> None:
        """Close a client socket, aborting if the peer never completes the TLS shutdown."""
        try:
            writer.close()
            await asyncio.wait_for(writer.wait_closed(), timeout=SOCKET_CLOSE_TIMEOUT_S)
        except Exception:  # noqa: BLE001
            with contextlib.suppress(Exception):
                writer.transport.abort()
