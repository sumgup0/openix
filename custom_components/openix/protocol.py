"""Pure-Python MQTT 3.1.1 framing and Winix C545 payload codec."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import re
import struct
import time
from typing import Any

from .const import (
    AQI_CODE_TO_LEVEL,
    ATTR_AIR_PURIFICATION_INDEX,
    ATTR_AMBIENT_LIGHT,
    ATTR_AQI_LEVEL,
    ATTR_AQI_RAW,
    ATTR_CHILD_LOCK,
    ATTR_CO2,
    ATTR_DISPLAY_BRIGHTNESS,
    ATTR_FAN,
    ATTR_FAN_RPM,
    ATTR_FILTER_HOURS,
    ATTR_INDICATOR,
    ATTR_MCU_VER,
    ATTR_MODE,
    ATTR_PLASMA,
    ATTR_PM1,
    ATTR_PM1_LEVEL,
    ATTR_PM10,
    ATTR_PM10_LEVEL,
    ATTR_PM25,
    ATTR_PM25_LEVEL,
    ATTR_POWER,
    ATTR_RATED_HOURS,
    ATTR_WIFI_VER,
    C545_DEFAULT_RATED_HOURS,
    CODE_TO_BRIGHTNESS,
    CODE_TO_FAN_SPEED,
    FAN_OFF,
    FAN_SLEEP,
    MODE_AUTO,
    MODE_MANUAL,
)

# MQTT 3.1.1 packet types (upper nibble of byte 0)
MQTT_CONNECT = 1
MQTT_CONNACK = 2
MQTT_PUBLISH = 3
MQTT_PUBACK = 4
MQTT_PUBREC = 5
MQTT_PUBREL = 6
MQTT_PUBCOMP = 7
MQTT_SUBSCRIBE = 8
MQTT_SUBACK = 9
MQTT_UNSUBSCRIBE = 10
MQTT_UNSUBACK = 11
MQTT_PINGREQ = 12
MQTT_PINGRESP = 13
MQTT_DISCONNECT = 14

MAX_MQTT_PACKET_SIZE = 65536
CONTROL_TOPIC_RE = re.compile(r"^Winix/Control/([^/+#]+)/([^/+#]+)/([^/+#]+)$")

# Attribute names a purifier reports are remembered per purifier (`seen_attributes`) so
# entities can appear for models nobody has tested. The purifier chooses those names and the
# set is saved to disk, so it is bounded twice: only names shaped like the real ones (one
# capital letter and two or three digits: A02, S08, P01) are kept, and at most
# MAX_UNKNOWN_SEEN_ATTRIBUTES that the integration does not itself read. Names it does read
# are always kept, so a full set never hides a feature. Measured 2026-12-21 without the
# bound: 20,000 reports with a fresh name each left 20,000 entries and a 4.2 MB payload.
ATTRIBUTE_KEY_RE = re.compile(r"[A-Z][0-9]{2,3}")
MAX_UNKNOWN_SEEN_ATTRIBUTES = 64
KNOWN_ATTRIBUTE_KEYS: frozenset[str] = frozenset(
    {
        ATTR_AIR_PURIFICATION_INDEX,
        ATTR_AMBIENT_LIGHT,
        ATTR_AQI_LEVEL,
        ATTR_AQI_RAW,
        ATTR_CHILD_LOCK,
        ATTR_CO2,
        ATTR_DISPLAY_BRIGHTNESS,
        ATTR_FAN,
        ATTR_FAN_RPM,
        ATTR_FILTER_HOURS,
        ATTR_INDICATOR,
        ATTR_MCU_VER,
        ATTR_MODE,
        ATTR_PLASMA,
        ATTR_PM1,
        ATTR_PM1_LEVEL,
        ATTR_PM10,
        ATTR_PM10_LEVEL,
        ATTR_PM25,
        ATTR_PM25_LEVEL,
        ATTR_POWER,
        ATTR_RATED_HOURS,
        ATTR_WIFI_VER,
    }
)


def note_seen_attribute(seen: set[str], key: object) -> None:
    """Remember an attribute name a purifier reported, within the bounds described above."""
    if not isinstance(key, str) or key in seen:
        return
    if key in KNOWN_ATTRIBUTE_KEYS:
        seen.add(key)
    elif (
        ATTRIBUTE_KEY_RE.fullmatch(key)
        and len(seen - KNOWN_ATTRIBUTE_KEYS) < MAX_UNKNOWN_SEEN_ATTRIBUTES
    ):
        seen.add(key)


# ---------------------------------------------------------------------------
# MQTT 3.1.1 wire codec
# ---------------------------------------------------------------------------


def _encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def _encode_mqtt_string(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def parse_mqtt_string(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a length-prefixed UTF-8 MQTT string starting at offset."""
    if offset + 2 > len(buf):
        raise ValueError("Truncated MQTT string length")
    str_len = struct.unpack_from("!H", buf, offset)[0]
    offset += 2
    if offset + str_len > len(buf):
        raise ValueError("Truncated MQTT string payload")
    return buf[offset : offset + str_len].decode("utf-8", errors="replace"), offset + str_len


async def read_mqtt_packet(
    reader: asyncio.StreamReader, *, timeout_s: float = 180.0
) -> tuple[int, int, bytes] | None:
    """Read one MQTT 3.1.1 packet; returns (pkt_type, flags, body) or None on EOF."""
    try:
        first = await asyncio.wait_for(reader.readexactly(1), timeout=timeout_s)
    except asyncio.IncompleteReadError:
        return None

    b0 = first[0]
    pkt_type = (b0 >> 4) & 0x0F
    flags = b0 & 0x0F

    multiplier = 1
    remaining = 0
    for _ in range(4):
        raw_b = await asyncio.wait_for(reader.readexactly(1), timeout=15.0)
        encoded = raw_b[0]
        remaining += (encoded & 0x7F) * multiplier
        if (encoded & 0x80) == 0:
            break
        multiplier *= 128
    else:
        raise ValueError("Malformed MQTT remaining length")

    if remaining > MAX_MQTT_PACKET_SIZE:
        raise ValueError(f"MQTT packet exceeds limit ({remaining} > {MAX_MQTT_PACKET_SIZE})")

    body = (
        await asyncio.wait_for(reader.readexactly(remaining), timeout=15.0)
        if remaining > 0
        else b""
    )
    return pkt_type, flags, body


def parse_mqtt_connect(body: bytes) -> dict[str, Any]:
    """Parse an MQTT 3.1 / 3.1.1 CONNECT packet body."""
    proto_name, off = parse_mqtt_string(body, 0)
    if off + 4 > len(body):
        raise ValueError("Truncated MQTT CONNECT header")
    proto_level = body[off]
    connect_flags = body[off + 1]
    keepalive = struct.unpack_from("!H", body, off + 2)[0]
    off += 4
    client_id, off = parse_mqtt_string(body, off)
    return {
        "protocol_name": proto_name,
        "protocol_level": proto_level,
        "connect_flags": connect_flags,
        "keepalive": keepalive,
        "client_id": client_id,
    }


def parse_mqtt_subscribe(body: bytes) -> tuple[int, list[tuple[str, int]]]:
    """Parse an MQTT SUBSCRIBE packet body -> (packet_id, [(topic, qos), ...])."""
    if len(body) < 2:
        raise ValueError("Truncated SUBSCRIBE packet")
    packet_id = struct.unpack_from("!H", body, 0)[0]
    off = 2
    topics: list[tuple[str, int]] = []
    while off < len(body):
        topic, off = parse_mqtt_string(body, off)
        if off >= len(body):
            raise ValueError("Truncated SUBSCRIBE QoS byte")
        qos = body[off] & 0x03
        off += 1
        topics.append((topic, qos))
    return packet_id, topics


def parse_mqtt_publish(flags: int, body: bytes) -> tuple[str, int, int | None, bytes]:
    """Parse an MQTT PUBLISH packet -> (topic, qos, packet_id, payload)."""
    qos = (flags >> 1) & 0x03
    topic, off = parse_mqtt_string(body, 0)
    packet_id: int | None = None
    if qos > 0:
        if off + 2 > len(body):
            raise ValueError("Truncated PUBLISH packet_id")
        packet_id = struct.unpack_from("!H", body, off)[0]
        off += 2
    return topic, qos, packet_id, body[off:]


def build_mqtt_connack(return_code: int = 0, session_present: bool = False) -> bytes:
    return bytes([MQTT_CONNACK << 4, 2, 1 if session_present else 0, return_code & 0xFF])


def build_mqtt_suback(packet_id: int, return_codes: list[int]) -> bytes:
    payload = struct.pack("!H", packet_id) + bytes(return_codes)
    return bytes([MQTT_SUBACK << 4]) + _encode_remaining_length(len(payload)) + payload


def build_mqtt_unsuback(packet_id: int) -> bytes:
    return bytes([MQTT_UNSUBACK << 4, 2]) + struct.pack("!H", packet_id)


def build_mqtt_puback(packet_id: int) -> bytes:
    return bytes([MQTT_PUBACK << 4, 2]) + struct.pack("!H", packet_id)


def build_mqtt_pubrec(packet_id: int) -> bytes:
    return bytes([MQTT_PUBREC << 4, 2]) + struct.pack("!H", packet_id)


def build_mqtt_pubcomp(packet_id: int) -> bytes:
    return bytes([MQTT_PUBCOMP << 4, 2]) + struct.pack("!H", packet_id)


def build_mqtt_pingresp() -> bytes:
    return bytes([MQTT_PINGRESP << 4, 0])


def build_mqtt_publish(
    topic: str,
    payload: bytes,
    *,
    qos: int = 1,
    packet_id: int | None = None,
    retain: bool = False,
) -> bytes:
    flags = ((qos & 0x03) << 1) | (1 if retain else 0)
    body = bytearray(_encode_mqtt_string(topic))
    if qos > 0:
        if packet_id is None:
            raise ValueError("packet_id required when qos > 0")
        body.extend(struct.pack("!H", packet_id & 0xFFFF))
    body.extend(payload)
    return bytes([(MQTT_PUBLISH << 4) | flags]) + _encode_remaining_length(len(body)) + bytes(body)


# ---------------------------------------------------------------------------
# Winix C545 device state & command codec
# ---------------------------------------------------------------------------


@dataclass
class PurifierState:
    """Decoded live state for one Winix C545 air purifier."""

    has_status: bool = False
    power: bool = False
    mode: str = MODE_AUTO  # "auto" | "manual"
    fan_speed: str = FAN_OFF  # "off" | "low" | "medium" | "high" | "turbo" | "sleep"
    plasmawave: bool = False
    child_lock: bool | None = None  # A08 (C710 and similar)
    display_brightness: str | None = None  # A16: "off" | "low" | "medium" | "high"
    air_quality: str | None = None  # "good" | "fair" | "poor" | "very_poor" (S07/S03/S05/S01)
    air_quality_raw: int | None = None  # S08 raw gas/odor sensor value (C545)
    pm1: int | None = None  # S02 laser PM1.0 in ug/m3
    pm25: int | None = None  # S04 laser PM2.5 in ug/m3 (C710 and similar)
    pm10: int | None = None  # S06 laser PM10 in ug/m3
    co2: int | None = None  # S17 CO2 in ppm
    fan_rpm: int | None = None  # S15 fan motor RPM
    air_purification_index: int | None = None  # S18 air purification index % (C710)
    ambient_light: int | None = None  # S14 raw ambient light sensor
    filter_hours: int | None = None  # A21 operating hours
    rated_hours: int = C545_DEFAULT_RATED_HOURS  # P01 rated hours (default 6480)
    wifi_version: str | None = None  # V01
    mcu_version: str | None = None  # V02
    indicator_code: str | None = None  # A05
    error_code: str | None = None  # A230
    seen_attributes: set[str] = field(default_factory=set)
    last_reported: float = 0.0
    last_command_latency_ms: int | None = None

    @property
    def filter_life_percent(self) -> int | None:
        if self.filter_hours is None or self.rated_hours <= 0:
            return None
        used_ratio = self.filter_hours / float(self.rated_hours)
        return max(0, min(100, round((1.0 - used_ratio) * 100)))

    @property
    def filter_needs_replacement(self) -> bool | None:
        if self.filter_hours is None or self.rated_hours <= 0:
            return None
        return self.filter_hours >= self.rated_hours

    @property
    def is_sleep(self) -> bool:
        return self.power and self.fan_speed == FAN_SLEEP

    def to_dict(self) -> dict[str, Any]:
        """Serialize state snapshot for persistence across Home Assistant restarts."""
        return {
            "has_status": self.has_status,
            "power": self.power,
            "mode": self.mode,
            "fan_speed": self.fan_speed,
            "plasmawave": self.plasmawave,
            "child_lock": self.child_lock,
            "display_brightness": self.display_brightness,
            "air_quality": self.air_quality,
            "air_quality_raw": self.air_quality_raw,
            "pm1": self.pm1,
            "pm25": self.pm25,
            "pm10": self.pm10,
            "co2": self.co2,
            "fan_rpm": self.fan_rpm,
            "air_purification_index": self.air_purification_index,
            "ambient_light": self.ambient_light,
            "filter_hours": self.filter_hours,
            "rated_hours": self.rated_hours,
            "wifi_version": self.wifi_version,
            "mcu_version": self.mcu_version,
            "indicator_code": self.indicator_code,
            "seen_attributes": sorted(self.seen_attributes),
            "last_reported": self.last_reported,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PurifierState:
        """Restore a persisted PurifierState snapshot safely."""
        mode = data.get("mode")
        fan_speed = data.get("fan_speed")
        aqi = data.get("air_quality")
        brightness = data.get("display_brightness")
        raw_lock = data.get("child_lock")
        rated = _parse_int(data.get("rated_hours"))
        raw_seen = data.get("seen_attributes")
        # Same bounds as live reports: a list saved before they existed is trimmed here
        seen: set[str] = set()
        if isinstance(raw_seen, list):
            for k in raw_seen:
                note_seen_attribute(seen, k)
        return cls(
            has_status=bool(data.get("has_status", False)),
            power=bool(data.get("power", False)),
            mode=mode if mode in (MODE_AUTO, MODE_MANUAL) else MODE_AUTO,
            fan_speed=(
                fan_speed
                if isinstance(fan_speed, str) and fan_speed in CODE_TO_FAN_SPEED.values()
                else FAN_OFF
            ),
            plasmawave=bool(data.get("plasmawave", False)),
            child_lock=bool(raw_lock) if isinstance(raw_lock, bool) else None,
            display_brightness=(
                brightness
                if isinstance(brightness, str) and brightness in CODE_TO_BRIGHTNESS.values()
                else None
            ),
            air_quality=aqi if aqi in AQI_CODE_TO_LEVEL.values() else None,
            air_quality_raw=_parse_int(data.get("air_quality_raw")),
            pm1=_parse_int(data.get("pm1")),
            pm25=_parse_int(data.get("pm25")),
            pm10=_parse_int(data.get("pm10")),
            co2=_parse_int(data.get("co2")),
            fan_rpm=_parse_int(data.get("fan_rpm")),
            air_purification_index=_parse_int(data.get("air_purification_index")),
            ambient_light=_parse_int(data.get("ambient_light")),
            filter_hours=_parse_int(data.get("filter_hours")),
            rated_hours=rated if rated and rated > 0 else C545_DEFAULT_RATED_HOURS,
            wifi_version=str(data["wifi_version"]) if data.get("wifi_version") else None,
            mcu_version=str(data["mcu_version"]) if data.get("mcu_version") else None,
            indicator_code=str(data["indicator_code"]) if data.get("indicator_code") else None,
            seen_attributes=seen,
            last_reported=_parse_float(data.get("last_reported")),
        )


def _parse_float(val: Any) -> float:
    """A saved timestamp, or 0.0 when the stored value is missing or corrupt."""
    try:
        return float(val or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _parse_int(val: Any) -> int | None:
    if isinstance(val, int):
        return val
    if isinstance(val, str) and re.fullmatch(r"\d{1,8}", val.strip()):
        return int(val.strip())
    return None


def apply_winix_event(
    state: PurifierState, api_no: str, attributes: dict[str, Any]
) -> dict[str, str]:
    """Reconcile a Winix A210/A220/A230/A240 event into PurifierState.

    Returns the normalized string attribute dict for command-confirmation matching
    (only populated for A210 full state reports).
    """
    matched_attrs: dict[str, str] = {}

    if api_no == "A240":
        rated = _parse_int(attributes.get(ATTR_RATED_HOURS))
        if rated is not None and rated > 0:
            state.rated_hours = rated
        v01 = attributes.get(ATTR_WIFI_VER)
        if isinstance(v01, str) and v01.strip():
            state.wifi_version = v01.strip()
        v02 = attributes.get(ATTR_MCU_VER)
        if isinstance(v02, str) and v02.strip():
            state.mcu_version = v02.strip()
        return matched_attrs

    if api_no == "A230":
        code = attributes.get("E01") or attributes.get("errorCode")
        if code is not None:
            state.error_code = str(code)
        return matched_attrs

    if api_no == "A220":
        for k in attributes:
            note_seen_attribute(state.seen_attributes, k)
        # Note: A220 S07/S03 use float strings ("1.0" vs "01"), so only update numeric
        # sensor readings from A220 when present; A210 is authoritative for state & AQI level.
        s02 = _parse_int(attributes.get(ATTR_PM1))
        if s02 is not None:
            state.pm1 = s02
        s04 = _parse_int(attributes.get(ATTR_PM25))
        if s04 is not None:
            state.pm25 = s04
        s06 = _parse_int(attributes.get(ATTR_PM10))
        if s06 is not None:
            state.pm10 = s06
        s08 = _parse_int(attributes.get(ATTR_AQI_RAW))
        if s08 is not None:
            state.air_quality_raw = s08
        s14 = _parse_int(attributes.get(ATTR_AMBIENT_LIGHT))
        if s14 is not None:
            state.ambient_light = s14
        s15 = _parse_int(attributes.get(ATTR_FAN_RPM))
        if s15 is not None:
            state.fan_rpm = s15
        s17 = _parse_int(attributes.get(ATTR_CO2))
        if s17 is not None:
            state.co2 = s17
        s18 = _parse_int(attributes.get(ATTR_AIR_PURIFICATION_INDEX))
        if s18 is not None:
            state.air_purification_index = s18
        return matched_attrs

    if api_no != "A210":
        return matched_attrs

    # Authoritative A210 full device state reconciliation
    state.has_status = True
    state.last_reported = time.time()

    for k, v in attributes.items():
        note_seen_attribute(state.seen_attributes, k)
        if isinstance(v, str):
            matched_attrs[k] = v

    a02 = str(attributes.get(ATTR_POWER, ""))
    if a02 in ("0", "1"):
        state.power = a02 == "1"

    a03 = str(attributes.get(ATTR_MODE, ""))
    if a03 == "01":
        state.mode = MODE_AUTO
    elif a03 == "02":
        state.mode = MODE_MANUAL

    a04 = str(attributes.get(ATTR_FAN, ""))
    if not state.power:
        state.fan_speed = FAN_OFF
    elif a04 in CODE_TO_FAN_SPEED:
        state.fan_speed = CODE_TO_FAN_SPEED[a04]

    a07 = str(attributes.get(ATTR_PLASMA, ""))
    if a07 in ("0", "1"):
        state.plasmawave = a07 == "1"

    a08 = str(attributes.get(ATTR_CHILD_LOCK, ""))
    if a08 in ("0", "1"):
        state.child_lock = a08 == "1"

    a16 = str(attributes.get(ATTR_DISPLAY_BRIGHTNESS, ""))
    if a16 in CODE_TO_BRIGHTNESS:
        state.display_brightness = CODE_TO_BRIGHTNESS[a16]

    a05 = attributes.get(ATTR_INDICATOR)
    if isinstance(a05, str) and a05:
        state.indicator_code = a05

    for aqi_key in (ATTR_AQI_LEVEL, ATTR_PM25_LEVEL, ATTR_PM10_LEVEL, ATTR_PM1_LEVEL):
        code = str(attributes.get(aqi_key, ""))
        if code in AQI_CODE_TO_LEVEL:
            state.air_quality = AQI_CODE_TO_LEVEL[code]
            break

    s02 = _parse_int(attributes.get(ATTR_PM1))
    if s02 is not None:
        state.pm1 = s02

    s04 = _parse_int(attributes.get(ATTR_PM25))
    if s04 is not None:
        state.pm25 = s04

    s06 = _parse_int(attributes.get(ATTR_PM10))
    if s06 is not None:
        state.pm10 = s06

    s08 = _parse_int(attributes.get(ATTR_AQI_RAW))
    if s08 is not None:
        state.air_quality_raw = s08

    s14 = _parse_int(attributes.get(ATTR_AMBIENT_LIGHT))
    if s14 is not None:
        state.ambient_light = s14

    s15 = _parse_int(attributes.get(ATTR_FAN_RPM))
    if s15 is not None:
        state.fan_rpm = s15

    s17 = _parse_int(attributes.get(ATTR_CO2))
    if s17 is not None:
        state.co2 = s17

    s18 = _parse_int(attributes.get(ATTR_AIR_PURIFICATION_INDEX))
    if s18 is not None:
        state.air_purification_index = s18

    a21 = _parse_int(attributes.get(ATTR_FILTER_HOURS))
    if a21 is not None:
        state.filter_hours = a21

    p01 = _parse_int(attributes.get(ATTR_RATED_HOURS))
    if p01 is not None and p01 > 0:
        state.rated_hours = p01

    return matched_attrs


def build_a211_command(
    device_id: str,
    device_group: str,
    attr_key: str,
    attr_value: str,
    *,
    model_id: str = "C545",
) -> bytes:
    """Build a verified Winix C545 A211 JSON command payload."""
    now = datetime.now(timezone.utc)
    snd_date = now.strftime("%Y%m%d%H%M%S") + f"{now.microsecond // 1000:03d}"
    payload = {
        "header": {"deviceId": device_id, "sndDate": snd_date},
        "values": {
            "apiNo": "A211",
            "apiGroup": "001",
            "deviceGroup": device_group,
            "modelId": model_id,
            "attributes": {attr_key: attr_value},
        },
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")
