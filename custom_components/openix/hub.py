"""Central Openix hub coordinating certificates, mTLS MQTT broker, and pairing."""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Awaitable, Collection
from dataclasses import dataclass
from datetime import datetime, timezone
import logging
import re
import secrets
import socket
import ssl
import struct
import time
from typing import Any

from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.storage import Store

from .auth_server import WINDOW_KEY_LEN, OpenixAuthServer, Refusal, new_window_key
from .certs import (
    CertStatus,
    OpenixCertStore,
    STORAGE_KEY,
    STORAGE_VERSION,
    certificate_fingerprint,
)
from .const import (
    BROKER_RESTART_RETRY_S,
    CERT_CHECK_INTERVAL_S,
    CERT_RETRY_INTERVAL_S,
    DEFAULT_AUTH_PORT,
    MAX_AUTH_URL_LEN,
    DEFAULT_MQTT_HOST,
    DEFAULT_MQTT_PORT,
    DEFAULT_PAIRING_TIMEOUT_S,
    DOMAIN,
    NEW_CERTIFICATE_GRACE_S,
    RECONNECT_GRACE_S,
    SIGNAL_DEVICE_FEATURES,
    SIGNAL_DEVICE_NEW,
    SIGNAL_DEVICE_REMOVED,
    SIGNAL_DEVICE_UPDATE,
    SIGNAL_PAIRING_UPDATE,
    STATE_SAVE_DELAY_S,
    STATE_STORAGE_KEY,
    STATE_STORAGE_VERSION,
)
from .issuance import CertificateLedger, CertificatePin
from .issues import (
    async_clear_all_refused_issues,
    async_clear_refused_issue,
    async_raise_refused_issue,
    async_update_broker_issue,
    async_update_certificate_issue,
    async_update_second_address_issue,
)
from .mqtt_server import (
    OpenixCommandError,
    OpenixDevice,
    OpenixMqttServer,
    PowerOutageSnapshot,
)
from .protocol import PurifierState

_LOGGER = logging.getLogger(__name__)

# `OpenixCommandError.reason` -> key in the `exceptions` section of strings.json
_COMMAND_ERROR_KEYS = {
    "offline": "device_offline",
    "not_confirmed": "command_not_confirmed",
    "unknown_device": "unknown_device",
    "unsupported_brightness": "unsupported_brightness",
    "unsupported_speed": "unsupported_speed",
}

# Shape of one purifier's entry in the state store; entries without it are version 1. The store's
# own version stays 1: raising it would make an older release fail to load the file and lose
# every purifier's saved state on a downgrade.
_RECORD_VERSION = 2

# Contested MACs kept for the "second address" repair issue. Requests come from anywhere on the
# network, so the oldest are dropped beyond this.
MAX_CONTESTED_MACS = 16

# MACs that get a certificate in one window for new purifiers. Any device on the network can ask
# for any MAC, and each one served costs an RSA key generation and a record in the ledger
# (`_claims`, `_issued`) that stays until the next window. A household pairs a handful.
MAX_MACS_PER_WINDOW = 32


_TOKEN_RE = re.compile(r"[A-Za-z0-9]{10}")
# The MAC at the start of a device id shaped like the ones purifiers build (`_token_in_id`)
_ID_MAC_RE = re.compile(r"([0-9A-Fa-f]{12})_")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _normalize_mac(value: str) -> str:
    """Bare upper-case hex, so `84:72:07:AA:BB:CC` and `847207aabbcc` compare equal."""
    return "".join(ch for ch in value if ch.isalnum()).upper()


def _token_in_id(device_id: str, mac: str) -> str | None:
    """The setup token a purifier built its id from at its last pairing, or None.

    An id is the MAC, an underscore and that token. Seen on a C545 on 2026-12-21: pairing it
    again changed only the last part, which has the length and alphabet of our tokens.
    """
    prefix, _, token = device_id.partition("_")
    return token if prefix.upper() == mac and _TOKEN_RE.fullmatch(token) else None


def purifier_device_entry(hass: HomeAssistant, device_id: str) -> dr.DeviceEntry | None:
    """The device registry entry of a purifier, if it has one yet."""
    registry = dr.async_get(hass)
    # `async_get_device` is deprecated (identifiers are only unique per config entry)
    return next(
        (
            device
            for config_entry in hass.config_entries.async_entries(DOMAIN)
            for device in dr.async_entries_for_config_entry(registry, config_entry.entry_id)
            if (DOMAIN, device_id) in device.identifiers
        ),
        None,
    )


@dataclass(frozen=True)
class DnsCheckResult:
    """Result of verifying local DNS resolution for the broker hostname."""

    hostname: str
    resolved_ips: list[str]
    expected_ip: str
    matches_ha: bool
    resolver_used: str = "system"
    error: str | None = None


def check_port_available(port: int, host: str = "0.0.0.0") -> tuple[bool, str | None]:
    """Test whether a local TCP port can be bound and listened on right now."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, int(port)))
        sock.listen(1)
        return True, None
    except OSError as err:
        return False, str(err)
    finally:
        sock.close()


def pick_free_port(preferred: int, host: str = "0.0.0.0", span: int = 20) -> int:
    """Return preferred port if free, otherwise the first free port in [preferred..preferred+span]."""
    for candidate in range(preferred, min(65535, preferred + span) + 1):
        ok, _ = check_port_available(candidate, host=host)
        if ok:
            return candidate
    return preferred


def detect_default_gateway_ipv4() -> str | None:
    """Read Linux default IPv4 gateway from /proc/net/route (e.g. 192.168.1.1)."""
    try:
        with open("/proc/net/route", encoding="utf-8") as fh:
            for line in fh.readlines()[1:]:
                parts = line.strip().split()
                if len(parts) >= 3 and parts[1] == "00000000":
                    gw_hex = parts[2]
                    if len(gw_hex) == 8:
                        raw = bytes.fromhex(gw_hex)
                        # /proc/net/route stores IPv4 in host byte order (little-endian on x86/arm)
                        return socket.inet_ntoa(raw[::-1])
    except OSError:
        pass
    return None


def _encode_dns_a_query(hostname: str, txid: int) -> bytes:
    """Encode a minimal RFC 1035 UDP DNS query for an IPv4 A record."""
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in hostname.strip(".").split("."):
        raw = label.encode("ascii")
        qname.append(len(raw))
        qname.extend(raw)
    qname.append(0)
    return header + bytes(qname) + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN


def _skip_dns_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    raise ValueError("Truncated DNS name")


def _parse_dns_a_response(buf: bytes, expected_txid: int) -> tuple[int, list[str]]:
    """Parse RFC 1035 DNS response -> (rcode, [ipv4_strings])."""
    if len(buf) < 12:
        raise ValueError("DNS response too short")
    txid, flags, qdcount, ancount, _, _ = struct.unpack_from("!HHHHHH", buf, 0)
    if txid != expected_txid:
        raise ValueError("DNS transaction ID mismatch")
    rcode = flags & 0x0F
    off = 12
    for _ in range(qdcount):
        off = _skip_dns_name(buf, off) + 4
    ips: list[str] = []
    for _ in range(ancount):
        off = _skip_dns_name(buf, off)
        if off + 10 > len(buf):
            break
        rtype, rclass, _, rdlen = struct.unpack_from("!HHIH", buf, off)
        off += 10
        if off + rdlen > len(buf):
            break
        if rtype == 1 and rclass == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(buf[off : off + 4]))
        off += rdlen
    return rcode, sorted(set(ips))


def _query_udp_dns_a(hostname: str, nameserver: str, timeout_s: float = 2.5) -> tuple[int, list[str]]:
    txid = secrets.randbits(16)
    query = _encode_dns_a_query(hostname, txid)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_s)
        sock.sendto(query, (nameserver, 53))
        data, _ = sock.recvfrom(1500)
        return _parse_dns_a_response(data, txid)
    finally:
        sock.close()


def detect_local_ipv4() -> str:
    """Best-effort detection of Home Assistant's primary LAN IPv4 address."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            ip = str(s.getsockname()[0])
            if ip and not ip.startswith("127."):
                return ip
    except OSError:
        pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass
    return "192.168.1.x"


async def async_check_dns(hostname: str, expected_ip: str | None = None) -> DnsCheckResult:
    """Resolve hostname live against the LAN router first (bypassing hassio_dns cache)."""
    # Both probe the host with blocking calls (/proc read, socket): keep them off the event loop
    expected = expected_ip
    if not expected:
        expected = await asyncio.to_thread(detect_local_ipv4)
    gateway = await asyncio.to_thread(detect_default_gateway_ipv4)

    # 1. Direct query to LAN gateway/router DNS avoids hassio_dns's 30-min NXDOMAIN cache.
    #    Only short-circuit on a match; if the gateway doesn't have the record (e.g. user
    #    runs Pi-hole or AdGuard Home on a separate IP), fall through to the system resolver.
    gw_note: str | None = None
    if gateway:
        try:
            rcode, ips = await asyncio.to_thread(_query_udp_dns_a, hostname, gateway)
            if expected in ips:
                return DnsCheckResult(
                    hostname=hostname,
                    resolved_ips=ips,
                    expected_ip=expected,
                    matches_ha=True,
                    resolver_used=f"router ({gateway})",
                    error=None,
                )
            if ips:
                gw_note = f"Router {gateway} returned {', '.join(ips)}"
            elif rcode == 3:
                gw_note = f"Router {gateway} returned NXDOMAIN"
        except (OSError, ValueError):
            pass

    # 2. Fallback to system resolver (covers Pi-hole, AdGuard Home, custom DNS servers)
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(hostname, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
            timeout=5.0,
        )
        ips = sorted({str(item[4][0]) for item in infos if item[4]})
    except asyncio.TimeoutError:
        return DnsCheckResult(
            hostname=hostname,
            resolved_ips=[],
            expected_ip=expected,
            matches_ha=False,
            resolver_used="system",
            error=gw_note or "DNS lookup timed out",
        )
    except OSError as err:
        return DnsCheckResult(
            hostname=hostname,
            resolved_ips=[],
            expected_ip=expected,
            matches_ha=False,
            resolver_used="system",
            error=gw_note or str(err),
        )

    return DnsCheckResult(
        hostname=hostname,
        resolved_ips=ips,
        expected_ip=expected,
        matches_ha=expected in ips,
        resolver_used="system",
        error=None if ips else (gw_note or "No IPv4 A record returned"),
    )


class OpenixHub:
    """Manages local TLS 1.2 mTLS MQTT broker, on-demand /auth pairing, and cert renewal."""

    def __init__(
        self,
        hass: HomeAssistant,
        *,
        mqtt_host: str = DEFAULT_MQTT_HOST,
        mqtt_port: int = DEFAULT_MQTT_PORT,
        auth_port: int = DEFAULT_AUTH_PORT,
    ) -> None:
        self.hass = hass
        self.mqtt_host = mqtt_host
        self.mqtt_port = mqtt_port
        self.auth_port = auth_port

        # atomic_writes: fsync before the rename, so a power cut cannot lose a new broker key
        # whose certificate the purifiers already trust (helpers/storage.py, util/file.py)
        self.cert_store = OpenixCertStore(
            Store(hass, STORAGE_VERSION, STORAGE_KEY, private=True, atomic_writes=True)
        )
        self._state_store: Store[dict[str, Any]] = Store(
            hass, STATE_STORAGE_VERSION, STATE_STORAGE_KEY
        )
        self.mqtt_server = OpenixMqttServer(
            self.cert_store,
            bind_host=mqtt_host,
            port=mqtt_port,
            on_device_new=self._on_device_new,
            on_device_features=self._on_device_features,
            on_device_update=self._on_device_update,
            on_pairing_device_connected=self._on_pairing_device_connected,
            on_power_outage_boot=self._on_power_outage_boot,
            allow_new_device=self._new_device_allowed,
            on_certificate_bound=self._on_certificate_bound,
            check_certificate=self._certificate_refusal,
            on_certificate_refused=self._on_certificate_refused,
        )
        self.auth_server = OpenixAuthServer(
            self.cert_store,
            bind_host=mqtt_host,
            port=auth_port,
            on_event=self._record_pairing_event,
            on_issued=self._async_on_certificate_issued,
            may_issue=self._issue_refusal,
            token_for=self._setup_token,
            on_minting=lambda mac, peer_ip: self._ledger.claim(_normalize_mac(mac), peer_ip),
        )
        self._ledger = CertificateLedger()

        self._renewal_task: asyncio.Task[Any] | None = None
        self._pairing_timeout_task: asyncio.Task[Any] | None = None
        # Held for the whole of every start and stop of a pairing window. A start awaits the
        # listener after it chose the window's key and purpose: a second call in that gap would
        # see no open window and replace the first one, key and all.
        self._pairing_lock = asyncio.Lock()
        self._background_saves: set[asyncio.Task[None]] = set()
        self._recovery_tasks: set[asyncio.Task[Any]] = set()
        self._grace_timers: dict[str, asyncio.TimerHandle] = {}
        self._saved_sigs: dict[str, tuple[Any, ...]] = {}
        self._sw_versions: dict[str, tuple[str | None, str | None]] = {}
        self._tls_reload_pending = False
        self._stopped = False
        self._pairing_deadline: float = 0.0
        # When the last window closed. Counts from the start too: the purifier may have been
        # given its new certificate just before a restart.
        self._pairing_closed_at = time.monotonic()
        self._pairing_window = object()
        self._pairing_events: deque[dict[str, Any]] = deque(maxlen=40)
        self._pairing_known_ids: set[str] = set()
        # The one purifier the current window is for, or None when it is for new ones
        self._pair_again_id: str | None = None
        # Paired purifiers that asked in the current window for new ones: device id -> address
        self.refused_known: dict[str, str] = {}
        # MACs a second address asked for: in the current window, and those not settled yet
        self._contested_now: set[str] = set()
        self._contested: dict[str, None] = {}
        # Purifiers with a repair issue about a refused certificate, and whether the purifier
        # was connected during any of those refusals
        self._refused: dict[str, bool] = {}
        self._newly_paired_ids: list[str] = []
        self._pairing_changed = asyncio.Event()
        # Repair-issue bookkeeping: what the renewal loop and renewals have seen going wrong
        self.renewal_failures = 0
        self.last_renewal_error: str | None = None
        self.broker_error: str | None = None
        self._broker_down_since: float | None = None
        self._loop_failing = False

    @property
    def devices(self) -> dict[str, OpenixDevice]:
        return self.mqtt_server.devices

    @property
    def auth_url(self) -> str:
        host = self.cert_store.broker_host
        if self.auth_port == 443:
            return f"https://{host}/auth"
        return f"https://{host}:{self.auth_port}/auth"

    @property
    def pairing_active(self) -> bool:
        return self.auth_server.is_running

    @property
    def window_key(self) -> str | None:
        """The key a purifier must have in its /auth address, or None without a window or a key.

        Only for a logged-in administrator (the wizard, the response of the action). Never put
        it into `auth_url`, the snapshot, a log line or anything else served without a login.
        """
        return self.auth_server.window_key if self.pairing_active else None

    @property
    def window_key_fits(self) -> bool:
        """Whether the hostname and port leave room for a key in the /auth address."""
        return len(self.auth_url) + 1 + WINDOW_KEY_LEN <= MAX_AUTH_URL_LEN

    def is_open_window(self, window: object) -> bool:
        """Whether the window `async_start_pairing` returned is still the one that is open."""
        return self.pairing_active and self._pairing_window is window

    def _new_device_allowed(self, mac: str) -> bool:
        """Whether an unknown purifier with this certificate MAC may join the broker.

        Only a certificate issued in the pairing window that is open now qualifies, so a removed
        purifier cannot re-add itself with its old certificate (not even while a window is
        open): it has to be paired again. A window for pairing a known purifier again adds none:
        its certificate must not be usable to create a second purifier with the same MAC.
        """
        return (
            self.pairing_active
            and self._pair_again_id is None
            and self._ledger.was_issued(_normalize_mac(mac))
        )

    def seed_device(
        self,
        device_id: str,
        *,
        mac_hint: str = "",
        model_id: str | None = None,
        wifi_version: str | None = None,
        mcu_version: str | None = None,
    ) -> OpenixDevice:
        return self.mqtt_server.seed_device(
            device_id,
            mac_hint=mac_hint,
            model_id=model_id,
            wifi_version=wifi_version,
            mcu_version=mcu_version,
        )

    async def async_start(self) -> None:
        """Load certificates & saved purifier state, then start local mTLS broker offline-first."""
        await self.cert_store.async_load()
        await self._async_load_states()
        status = self.cert_store.get_status()
        # Offline-first: only block startup on internet renewal if no valid cert exists yet.
        # If the current cert is still valid (even if within 15 days of expiry), start the local
        # broker immediately so power/internet outages never delay local purifier reconnection.
        if not status.valid:
            session = async_get_clientsession(self.hass)
            await self.cert_store.async_renew_if_needed(session)

        # Left over from before a reload; whatever still applies is raised again. Before the
        # broker starts, or it could remove one that was only just raised.
        async_clear_all_refused_issues(self.hass)
        await self.mqtt_server.async_start()
        self._stopped = False
        for dev in self.devices.values():
            self._saved_sigs[dev.device_id] = self._persist_sig(dev)
            self._arm_grace_timer(dev)
        self._renewal_task = asyncio.create_task(self._renewal_loop())
        self._update_issues()
        async_update_second_address_issue(self.hass, self._contested)

    async def async_stop(self) -> None:
        """Stop background tasks, close local mTLS listeners, and flush saved state."""
        self._stopped = True
        if self._renewal_task is not None:
            self._renewal_task.cancel()
            try:
                await self._renewal_task
            except asyncio.CancelledError:
                pass
            self._renewal_task = None

        for task in list(self._recovery_tasks):
            task.cancel()
        if self._recovery_tasks:
            await asyncio.gather(*self._recovery_tasks, return_exceptions=True)
        self._recovery_tasks.clear()

        for handle in self._grace_timers.values():
            handle.cancel()
        self._grace_timers.clear()

        await self.async_stop_pairing()
        await self.mqtt_server.async_stop()
        if self._background_saves:
            await asyncio.gather(*self._background_saves)
        await self._async_save_states()

    async def _renewal_loop(self) -> None:
        """Keep the broker certificate fresh and the listener up, retrying quickly on failure."""
        status = self.cert_store.get_status()
        delay_s: float = 15.0 if status.needs_renewal else float(CERT_CHECK_INTERVAL_S)
        while True:
            await asyncio.sleep(delay_s)
            try:
                if not self.mqtt_server.is_running:
                    # A failed listener restart must never leave purifiers offline until
                    # the next Home Assistant restart
                    await self.mqtt_server.async_start()
                await self.async_renew_certificate(force=False)
                delay_s = float(CERT_CHECK_INTERVAL_S)
                self._note_loop_success()
            except asyncio.CancelledError:
                raise
            except Exception as err:  # noqa: BLE001
                delay_s = float(
                    CERT_RETRY_INTERVAL_S
                    if self.mqtt_server.is_running
                    else BROKER_RESTART_RETRY_S
                )
                self._note_loop_failure(err, delay_s)

    def _note_loop_failure(self, err: Exception, retry_s: float) -> None:
        """Log an outage once, and remember what went wrong for the repair issues."""
        if self.mqtt_server.is_running:
            self._broker_down_since = None
            self.broker_error = None
        else:
            if self._broker_down_since is None:
                self._broker_down_since = time.monotonic()
            self.broker_error = str(err)[:300]
        if not self._loop_failing:
            self._loop_failing = True
            _LOGGER.warning(
                "Openix certificate/broker check failed (retrying every %d s until it works): %s",
                int(retry_s),
                err,
            )
        else:
            _LOGGER.debug("Openix certificate/broker check still failing: %s", err)
        self._update_issues()

    def _note_loop_success(self) -> None:
        self._broker_down_since = None
        self.broker_error = None
        if self._loop_failing:
            self._loop_failing = False
            _LOGGER.info("Openix certificate/broker check is working again")
        self._update_issues()

    def _update_issues(self) -> None:
        """Raise or clear the repair issues for the current certificate and broker state."""
        async_update_certificate_issue(
            self.hass,
            self.cert_store.get_status(),
            renewal_failures=self.renewal_failures,
            last_error=self.last_renewal_error,
        )
        async_update_broker_issue(
            self.hass,
            port=self.mqtt_port,
            down_since=self._broker_down_since,
            error=self.broker_error,
        )

    async def _async_load_states(self) -> None:
        """Restore last known purifier states & power-outage preferences from HA storage."""
        try:
            stored = await self._state_store.async_load()
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Could not load cached Openix device states: %s", err)
            return
        if not isinstance(stored, dict):
            return
        devices_blob = stored.get("devices")
        if not isinstance(devices_blob, dict):
            return
        for dev_id, entry in devices_blob.items():
            if not isinstance(dev_id, str) or not isinstance(entry, dict):
                continue
            raw_state = entry.get("state")
            restored = (
                PurifierState.from_dict(raw_state)
                if isinstance(raw_state, dict)
                else None
            )
            raw_model = entry.get("model_id")
            self.mqtt_server.seed_device(
                dev_id,
                mac_hint=str(entry.get("mac_hint", "")),
                model_id=str(raw_model) if isinstance(raw_model, str) and raw_model else None,
                restored_state=restored,
                restore_after_power_loss=bool(entry.get("restore_after_power_loss", True)),
            )
            if "cert" in entry and not self._ledger.load_pin(dev_id, entry["cert"]):
                _LOGGER.warning(
                    "The saved certificate record of purifier %s cannot be read. It is kept as it "
                    "is; pairing the purifier again replaces it",
                    dev_id,
                )
            self._ledger.load_next(dev_id, entry.get("next_certs"))

    @staticmethod
    def _persist_sig(dev: OpenixDevice) -> tuple[Any, ...]:
        """Fields worth a disk write; raw sensor readings alone never trigger one."""
        s = dev.state
        return (
            dev.mac_hint,
            dev.model_id,
            dev.restore_after_power_loss,
            s.has_status,
            s.power,
            s.mode,
            s.fan_speed,
            s.plasmawave,
            s.child_lock,
            s.display_brightness,
            s.air_quality,
            s.filter_hours,
            s.rated_hours,
            s.wifi_version,
            s.mcu_version,
            s.indicator_code,
            tuple(sorted(s.seen_attributes)),
        )

    def _state_payload(self) -> dict[str, Any]:
        devices: dict[str, dict[str, Any]] = {}
        for dev_id, dev in self.devices.items():
            devices[dev_id] = {
                "v": _RECORD_VERSION,
                "mac_hint": dev.mac_hint,
                "model_id": dev.model_id,
                "restore_after_power_loss": dev.restore_after_power_loss,
                "state": dev.state.to_dict(),
            }
            cert = self._ledger.saved_pin(dev_id)
            if cert is not None:
                devices[dev_id]["cert"] = cert
            next_certs = self._ledger.saved_next(dev_id)
            if next_certs:
                devices[dev_id]["next_certs"] = next_certs
        return {"devices": devices}

    async def _async_save_states(self) -> None:
        """Persist every known purifier's latest state & outage preference to HA storage."""
        try:
            await self._state_store.async_save(self._state_payload())
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning("Could not persist Openix device states: %s", err)

    async def async_renew_certificate(self, *, force: bool = False) -> bool:
        """Renew the broker certificate if due (or forced) and reload TLS listeners."""
        session = async_get_clientsession(self.hass)
        try:
            renewed = await self.cert_store.async_renew_if_needed(session, force=force)
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001
            self.renewal_failures += 1
            self.last_renewal_error = str(err)[:300]
            self._update_issues()
            raise
        self.renewal_failures = 0
        self.last_renewal_error = None
        if renewed:
            self._tls_reload_pending = True
        if self._tls_reload_pending:
            # Stays pending across retries, so a failed reload is attempted again
            await self.mqtt_server.async_reload_tls()
            # An open pairing window must not keep handing out the replaced key and certificate
            if self.auth_server.is_running:
                await self.auth_server.async_reload_tls()
            self._tls_reload_pending = False
            _LOGGER.info("Openix broker certificate renewed and loaded cleanly")
        self._update_issues()
        return renewed

    def get_cert_status(self) -> CertStatus:
        return self.cert_store.get_status()

    # ------------------------------------------------------------------
    # Pairing window lifecycle & live guided status
    # ------------------------------------------------------------------

    def _record_pairing_event(
        self, level: str, message: str, meta: dict[str, Any] | None = None
    ) -> None:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
        self._pairing_events.append(
            {"time": stamp, "level": level, "message": message, "meta": meta or {}}
        )
        async_dispatcher_send(self.hass, SIGNAL_PAIRING_UPDATE)

    async def _async_on_certificate_issued(self, mac: str, peer_ip: str, cert_pem: str) -> None:
        """Remember a certificate the pairing server is about to hand out."""
        mac = _normalize_mac(mac)
        fingerprint = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert_pem))
        self._ledger.record_issued(mac, fingerprint)
        if self._pair_again_id is not None:
            # Saved before the purifier gets it: it may connect with it after a restart. Home
            # Assistant's Store logs a failed write and does not report it, so on a full disk
            # this can be lost; pairing the purifier again repairs that.
            self._ledger.add_next(self._pair_again_id, fingerprint, _utc_now())
            await self._async_save_states()

    def _issue_refusal(self, mac: str, peer_ip: str) -> Refusal | None:
        """Why the pairing server may not give this MAC a certificate now, or None.

        Anyone on the network can ask for any MAC, so a purifier that is already paired gets a
        new certificate only in a window the user opened for it.
        """
        mac = _normalize_mac(mac)
        holder = self._ledger.claimed_by(mac)
        if holder is not None and holder != peer_ip:
            # Either address may be the real purifier, and only the user can find out
            self._contested_now.add(mac)
            self._contested[mac] = None
            while len(self._contested) > MAX_CONTESTED_MACS:
                # Any device can name any MAC; the issue lists only a few of them anyway
                del self._contested[next(iter(self._contested))]
            async_update_second_address_issue(self.hass, self._contested)
            return Refusal("second_address", f"{holder} already asked for the same purifier")

        known = self._id_in_use(mac)
        if known is not None and self._ledger.paired_now(known, mac):
            return Refusal("already_paired", "it was already paired while this window was open")
        if self._pair_again_id is None:
            if known is None:
                if holder is None and self._ledger.claimed_count() >= MAX_MACS_PER_WINDOW:
                    return Refusal(
                        "window_full",
                        "too many purifiers got a certificate in this window; open a new one",
                    )
                return None
            self.refused_known[known] = peer_ip
            self._pairing_changed.set()
            return Refusal(
                "already_paired", "it is already paired; to pair it again, use Re-pair a Purifier"
            )
        if known is not None and known == self._pair_again_id:
            return None
        # Only a purifier Openix knows is told by MAC: a made-up one could carry the tail of the
        # purifier being paired again and stop its helper (see `Refusal.report_mac`)
        return Refusal(
            "other_purifier",
            "this window is open for pairing another purifier again",
            report_mac=known is not None,
        )

    def _id_in_use(self, mac: str) -> str | None:
        """The device id the purifier with this MAC goes by, or None when there is none.

        One paired twice with an older version has two ids here; it uses only the later one.
        """
        ids = [
            dev.device_id for dev in self.devices.values() if _normalize_mac(dev.mac_hint) == mac
        ]
        return max(
            reversed(ids),  # the later one, if nothing else tells them apart
            key=lambda one: (self.devices[one].connected, self._ledger.pin(one) is not None),
            default=None,
        )

    def _setup_token(self, mac: str) -> str | None:
        """The token that makes the purifier being paired again come back with the same id."""
        mac = _normalize_mac(mac)
        if self._pair_again_id is None or self._id_in_use(mac) != self._pair_again_id:
            return None
        return _token_in_id(self._pair_again_id, mac)

    def pair_again_ids(self) -> list[str]:
        """Purifiers that can be paired again.

        Their MAC decides who may have a certificate, and it must be possible to give them the
        same id again: under any other one they would be refused, and stay locked out.
        """
        return [
            dev.device_id
            for dev in self.devices.values()
            if (mac := _normalize_mac(dev.mac_hint))
            and self._id_in_use(mac) == dev.device_id
            and _token_in_id(dev.device_id, mac)
        ]

    async def async_start_pairing(
        self,
        timeout_s: int = DEFAULT_PAIRING_TIMEOUT_S,
        *,
        pair_again_id: str | None = None,
        with_key: bool = True,
    ) -> object:
        """Open (or extend) a temporary local HTTPS /auth window.

        By default it is for new purifiers. With `pair_again_id` it serves only that known
        purifier. Such a window is never extended or reused: whatever is open is closed first,
        so nothing issued or paired for one purpose counts for the other.

        Every fresh window gets a new key (see `window_key`), unless the caller has no way to
        pass it on (`with_key=False`) or the address has no room for it. An open window never
        loses its key, and one without a key is replaced, not extended, when a key is wanted.

        Returns a marker for this window (the same one when it was extended), so that whoever
        opened it does not close a later one: see `is_open_window`.

        Starts and stops run one after the other (`_pairing_lock`).
        """
        async with self._pairing_lock:
            return await self._async_start_pairing_locked(
                timeout_s, pair_again_id=pair_again_id, with_key=with_key
            )

    async def _async_start_pairing_locked(
        self, timeout_s: int, *, pair_again_id: str | None, with_key: bool
    ) -> object:
        """`async_start_pairing` for a caller that holds `_pairing_lock`."""
        chosen = self.devices.get(pair_again_id) if pair_again_id is not None else None
        if chosen is not None:
            pair_again_id = self._id_in_use(_normalize_mac(chosen.mac_hint))
        if pair_again_id is not None and pair_again_id not in self.pair_again_ids():
            raise HomeAssistantError(
                translation_domain=DOMAIN, translation_key="cannot_pair_again"
            )
        needs_key = with_key and self.window_key_fits
        if self.pairing_active and (
            pair_again_id or self._pair_again_id or (needs_key and self.window_key is None)
        ):
            await self._async_stop_pairing_locked()
        self._pair_again_id = pair_again_id
        if not self.pairing_active:
            # A fresh window; extending a running one keeps what was paired in it
            self._pairing_window = object()
            self._pairing_events.clear()
            self._newly_paired_ids.clear()
            if self._ledger.start_window(pair_again_id):
                self._save_states_now()  # expired offers went
            self.refused_known.clear()
            self._contested_now.clear()
            self._drop_contested_strangers()
            self._pairing_known_ids = set(self.devices)
            self.auth_server.window_key = new_window_key() if needs_key else None
            if not needs_key:
                self._warn_no_window_key(with_key)
        window = self._pairing_window
        if self._pairing_timeout_task is not None:
            self._pairing_timeout_task.cancel()
            self._pairing_timeout_task = None

        await self.auth_server.async_start()
        self._pairing_deadline = time.monotonic() + float(timeout_s)

        async def _auto_close() -> None:
            try:
                await asyncio.sleep(float(timeout_s))
                self._record_pairing_event(
                    "info", "Pairing window expired automatically."
                )
                self._pairing_closed_at = time.monotonic()
                await self.auth_server.async_stop()
                self._pairing_changed.set()
            except asyncio.CancelledError:
                raise

        self._pairing_timeout_task = asyncio.create_task(_auto_close())
        return window

    def _warn_no_window_key(self, wanted: bool) -> None:
        reason = (
            "the hub's hostname is too long for one"
            if wanted
            else "openix.start_pairing was called without asking for its response"
        )
        message = (
            f"This pairing window is open without a pairing key, because {reason}. Any device "
            "on your network that asks before the purifier does can get its certificate."
        )
        _LOGGER.warning(message)
        self._record_pairing_event("warning", message)

    async def async_stop_pairing(self) -> None:
        """Close the temporary local HTTPS /auth listener."""
        async with self._pairing_lock:
            await self._async_stop_pairing_locked()

    async def _async_stop_pairing_locked(self) -> None:
        """`async_stop_pairing` for a caller that holds `_pairing_lock`."""
        if self._pairing_timeout_task is not None:
            self._pairing_timeout_task.cancel()
            self._pairing_timeout_task = None
        self._pairing_deadline = 0.0
        if self.pairing_active:
            self._pairing_closed_at = time.monotonic()
        await self.auth_server.async_stop()
        self._pairing_changed.set()

    async def async_wait_for_pairing(
        self, already_seen: Collection[str] = (), *, refused_seen: Collection[str] | None = None
    ) -> str | None:
        """Wait for the next purifier paired in this window.

        Returns its device id, or None once the window has closed without one. Pass the
        ids already handled to wait for a further purifier in the same window. One that is
        deleted and paired again counts as a further one.

        With `refused_seen` it also returns None, with the window still open, as soon as a
        paired purifier not listed there was refused (see `refused_known`).
        """
        seen = set(already_seen)
        while True:
            seen.intersection_update(self._newly_paired_ids)
            for device_id in self._newly_paired_ids:
                if device_id not in seen:
                    return device_id
            if not self.pairing_active:
                return None
            if refused_seen is not None and not self.refused_known.keys() <= set(refused_seen):
                return None
            self._pairing_changed.clear()
            await self._pairing_changed.wait()

    def get_pairing_snapshot(self) -> dict[str, Any]:
        """Return a non-secret live status snapshot for the HA wizard and /openix/pair."""
        remaining = (
            max(0, int(self._pairing_deadline - time.monotonic()))
            if self.pairing_active
            else 0
        )
        return {
            "active": self.pairing_active,
            "remaining_s": remaining,
            "broker_host": self.cert_store.broker_host,
            "mqtt_port": self.mqtt_port,
            "auth_url": self.auth_url,
            "window_key_required": self.window_key is not None,
            "newly_paired": list(self._newly_paired_ids),
            "connected_devices": [
                d.mac_hint or d.device_id for d in self.devices.values() if d.connected
            ],
            "events": list(self._pairing_events),
        }

    # ------------------------------------------------------------------
    # Device event callbacks & low-latency control helpers
    # ------------------------------------------------------------------

    def _on_device_new(self, dev: OpenixDevice) -> None:
        async_dispatcher_send(self.hass, SIGNAL_DEVICE_NEW, dev.device_id)

    def certificate_pin(self, device_id: str) -> CertificatePin | None:
        """The certificate this purifier is known to connect with, if one is recorded."""
        return self._ledger.pin(device_id)

    def _certificate_refusal(self, device_id: str, mac: str, fingerprint: str) -> str | None:
        """Why the broker must not accept this certificate, or None. Changes nothing."""
        mac = _normalize_mac(mac)
        if device_id in self.devices:
            if self._ledger.pin(device_id) is None and any(
                self._ledger.pin(other) is not None
                for other, dev in self.devices.items()
                if other != device_id and _normalize_mac(dev.mac_hint) == mac
            ):
                # Paired twice with an older version: only the id in use got a pin. Adopting a
                # certificate for the other one would let any old copy in under that id.
                return "another id of this purifier has a certificate on record"
            if self._ledger.accepts(device_id, mac, fingerprint):
                return None
            return "not the certificate recorded for this purifier"
        if any(_normalize_mac(dev.mac_hint) == mac for dev in self.devices.values()):
            return "its MAC address belongs to a purifier with another id"
        named = _ID_MAC_RE.match(device_id)
        if named is not None and named.group(1).upper() != mac:
            # A purifier builds its id from its own MAC (see `_token_in_id`), so an id naming
            # another one was made up, perhaps to occupy that purifier's id before it is paired
            return "its id names another MAC address than its certificate"
        if not self._ledger.issued_now(mac, fingerprint):
            return "unknown purifier with a certificate from an earlier pairing window"
        return None

    def _on_certificate_refused(self, dev: OpenixDevice) -> None:
        reported = self._refused.get(dev.device_id)
        if reported or reported == dev.connected:
            # Reported already; it keeps retrying. Once two devices have claimed to be this
            # purifier, a refusal while it is offline must not turn that into the milder issue,
            # which the wrong device could then clear by reconnecting.
            return
        self._refused[dev.device_id] = dev.connected
        entry = purifier_device_entry(self.hass, dev.device_id)
        async_raise_refused_issue(
            self.hass,
            dev.device_id,
            name=(entry and (entry.name_by_user or entry.name)) or dev.short_id,
            connected=dev.connected,
        )

    def _settle_refused(self, device_id: str) -> None:
        if self._refused.pop(device_id, None) is not None:
            async_clear_refused_issue(self.hass, device_id)

    def _on_certificate_bound(self, device_id: str, mac: str, fingerprint: str) -> None:
        changed = self._ledger.bind(device_id, _normalize_mac(mac), fingerprint, _utc_now())
        if changed:
            self._save_states_now()
            pin = self._ledger.pin(device_id)
            if pin is not None and pin.origin == "adopted":
                _LOGGER.info(
                    "Purifier %s had no certificate on record: the first certificate it connected"
                    " with is now the only one accepted",
                    device_id,
                )
        # If the purifier was connected while somebody else was refused, connecting again proves
        # nothing: the connected one may be the wrong one. Pairing it again settles that.
        if changed or self._refused.get(device_id) is False:
            self._settle_refused(device_id)

    def _save_states_now(self) -> None:
        # Written now, not with the debounced state save: that one waits for a first report, and
        # each later report may push it back. A crash in between would lose the pin.
        task = asyncio.create_task(self._async_save_states())
        self._background_saves.add(task)
        task.add_done_callback(self._background_saves.discard)

    def _on_device_features(self, dev: OpenixDevice) -> None:
        async_dispatcher_send(self.hass, SIGNAL_DEVICE_FEATURES, dev.device_id)

    def _on_device_update(self, dev: OpenixDevice) -> None:
        if not self._stopped:
            if (
                dev.connected
                and not self.pairing_active
                and time.monotonic() - self._pairing_closed_at >= NEW_CERTIFICATE_GRACE_S
                and self._ledger.drop_unused(dev.device_id, _normalize_mac(dev.mac_hint))
            ):
                # An update while connected means the purifier just sent something. (That its
                # socket is still open would prove nothing: it may be a dead one left behind by
                # a purifier that has just been paired again.) Not right after the window closed:
                # that sender may be somebody with a copy of the old certificate, while the
                # purifier is still on its way with the new one.
                self._save_states_now()
            sig = self._persist_sig(dev)
            if self._saved_sigs.get(dev.device_id) != sig:
                self._saved_sigs[dev.device_id] = sig
                if dev.state.has_status or dev.state.wifi_version or dev.state.mcu_version:
                    # Debounced by HA's Store, which also flushes on shutdown
                    self._state_store.async_delay_save(
                        self._state_payload, STATE_SAVE_DELAY_S
                    )
            self._arm_grace_timer(dev)
            self._sync_sw_version(dev)
        async_dispatcher_send(self.hass, f"{SIGNAL_DEVICE_UPDATE}_{dev.device_id}")

    def _arm_grace_timer(self, dev: OpenixDevice) -> None:
        """Re-publish a disconnected purifier the moment its reconnect grace runs out."""
        handle = self._grace_timers.pop(dev.device_id, None)
        if handle is not None:
            handle.cancel()
        if dev.connected or dev.link_lost_at is None:
            return
        remaining = RECONNECT_GRACE_S - (time.monotonic() - dev.link_lost_at)
        if remaining > 0:
            self._grace_timers[dev.device_id] = self.hass.loop.call_later(
                remaining + 0.1, self._grace_expired, dev.device_id
            )

    def _grace_expired(self, device_id: str) -> None:
        self._grace_timers.pop(device_id, None)
        async_dispatcher_send(self.hass, f"{SIGNAL_DEVICE_UPDATE}_{device_id}")

    def _sync_sw_version(self, dev: OpenixDevice) -> None:
        """Keep the device registry firmware current (A240 can arrive after entity setup)."""
        versions = (dev.state.wifi_version, dev.state.mcu_version)
        if self._sw_versions.get(dev.device_id) == versions:
            return
        self._sw_versions[dev.device_id] = versions
        sw_version = dev.sw_version
        if sw_version is None:
            return
        entry = purifier_device_entry(self.hass, dev.device_id)
        if entry is not None and entry.sw_version != sw_version:
            dr.async_get(self.hass).async_update_device(entry.id, sw_version=sw_version)

    def _on_power_outage_boot(
        self, dev: OpenixDevice, snapshot: PowerOutageSnapshot
    ) -> None:
        task = asyncio.create_task(
            self._async_restore_power_outage(dev.device_id, snapshot)
        )
        self._recovery_tasks.add(task)
        task.add_done_callback(self._recovery_tasks.discard)

    async def _async_restore_power_outage(
        self, device_id: str, snapshot: PowerOutageSnapshot
    ) -> None:
        """Resume a purifier's pre-outage operating state after a cold boot."""
        try:
            await asyncio.sleep(1.2)
            dev = self.devices.get(device_id)
            if (
                dev is None
                or not dev.connected
                or not dev.restore_after_power_loss
                or dev.state.power
            ):
                return

            _LOGGER.info(
                "Winix C545 %s cold-booted after power loss; restoring mode=%s speed=%s plasmawave=%s",
                device_id,
                snapshot.mode,
                snapshot.fan_speed,
                snapshot.plasmawave,
            )
            await self.mqtt_server.async_restore_snapshot(device_id, snapshot)
        except asyncio.CancelledError:
            raise
        except Exception as err:  # noqa: BLE001
            _LOGGER.warning(
                "Could not restore Winix C545 %s after power outage: %s",
                device_id,
                err,
            )

    async def async_set_restore_after_power_loss(
        self, device_id: str, enabled: bool
    ) -> None:
        """Toggle automatic post-outage power restoration for one purifier."""
        dev = self.devices.get(device_id)
        if dev is None:
            return
        dev.restore_after_power_loss = enabled
        self._saved_sigs[device_id] = self._persist_sig(dev)
        await self._async_save_states()
        async_dispatcher_send(self.hass, f"{SIGNAL_DEVICE_UPDATE}_{device_id}")

    async def async_forget_device(self, device_id: str) -> None:
        """Drop a purifier and everything that would let it back in, closing its session."""
        dev = self.devices.get(device_id)
        mac = _normalize_mac(dev.mac_hint) if dev is not None else ""
        if device_id == self._pair_again_id and self.pairing_active:
            await self.async_stop_pairing()
        # First, so that it cannot rejoin while its session is still being closed
        self._ledger.forget(device_id, mac)
        self.auth_server.forget_mac(mac)
        self.refused_known.pop(device_id, None)
        self._settle_refused(device_id)
        self._settle_second_address(mac)
        if device_id in self._newly_paired_ids:
            # Paired again in this window, it has to be announced again
            self._newly_paired_ids.remove(device_id)
            self._pairing_changed.set()  # whoever waits has to forget it as well
        await self.mqtt_server.async_remove_device(device_id)
        self._saved_sigs.pop(device_id, None)
        self._sw_versions.pop(device_id, None)
        handle = self._grace_timers.pop(device_id, None)
        if handle is not None:
            handle.cancel()
        await self._async_save_states()
        async_dispatcher_send(self.hass, SIGNAL_DEVICE_REMOVED, device_id)

    def _settle_second_address(self, mac: str) -> None:
        self._contested_now.discard(mac)
        if mac in self._contested:
            del self._contested[mac]
            async_update_second_address_issue(self.hass, self._contested)

    def _drop_contested_strangers(self) -> None:
        """Forget contested MACs that no known purifier has.

        Nothing else would clear them: only pairing or removing a purifier with that MAC does,
        and a MAC that was made up never gets one. A real one that is still unpaired is
        contested again if two addresses ask for it in the new window.
        """
        known = {_normalize_mac(dev.mac_hint) for dev in self.devices.values()}
        strangers = [mac for mac in self._contested if mac not in known]
        for mac in strangers:
            del self._contested[mac]
        if strangers:
            async_update_second_address_issue(self.hass, self._contested)

    def _on_pairing_device_connected(self, dev: OpenixDevice) -> None:
        if not self.pairing_active:
            return
        is_new = dev.device_id not in self._pairing_known_ids
        # With its new certificate: one that is still on the old one has not been paired again
        reissued = self._ledger.paired_now(dev.device_id, _normalize_mac(dev.mac_hint))
        if not (is_new or reissued):
            # An already-paired purifier merely reconnected while the window was open
            return
        mac = _normalize_mac(dev.mac_hint)
        if mac not in self._contested_now:
            self._settle_second_address(mac)
        label = dev.mac_hint or dev.device_id
        if dev.device_id not in self._newly_paired_ids:
            self._newly_paired_ids.append(dev.device_id)
        self._pairing_changed.set()
        self._record_pairing_event(
            "info",
            f"Purifier {label} ({dev.peer_ip}) connected over strict local mTLS! Ready in Home Assistant.",
            {"stage": "mqtt_connected", "device_id": dev.device_id, "mac": dev.mac_hint},
        )

    async def _async_run(self, operation: Awaitable[None]) -> None:
        """Run a purifier operation, turning delivery failures into a readable HA error."""
        try:
            await operation
        except OpenixCommandError as err:
            raise HomeAssistantError(
                translation_domain=DOMAIN,
                translation_key=_COMMAND_ERROR_KEYS[err.reason],
            ) from err

    async def async_set_power(self, device_id: str, on: bool) -> None:
        await self._async_run(self.mqtt_server.async_set_power(device_id, on))

    async def async_set_auto(self, device_id: str) -> None:
        await self._async_run(self.mqtt_server.async_set_auto(device_id))

    async def async_set_fan_speed(self, device_id: str, speed: str) -> None:
        await self._async_run(self.mqtt_server.async_set_speed(device_id, speed))

    async def async_set_plasmawave(self, device_id: str, on: bool) -> None:
        await self._async_run(self.mqtt_server.async_set_plasmawave(device_id, on))

    async def async_set_child_lock(self, device_id: str, locked: bool) -> None:
        await self._async_run(self.mqtt_server.async_set_child_lock(device_id, locked))

    async def async_set_display_brightness(self, device_id: str, level: str) -> None:
        await self._async_run(
            self.mqtt_server.async_set_display_brightness(device_id, level)
        )
