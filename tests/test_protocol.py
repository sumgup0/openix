"""Unit tests for Openix MQTT 3.1.1 codec and Winix C545 state machine."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from openix.protocol import (  # noqa: E402
    MQTT_CONNACK,
    MQTT_CONNECT,
    MQTT_PINGREQ,
    MQTT_PINGRESP,
    MQTT_PUBACK,
    MQTT_PUBLISH,
    MQTT_SUBACK,
    MQTT_SUBSCRIBE,
    PurifierState,
    apply_winix_event,
    build_a211_command,
    build_mqtt_connack,
    build_mqtt_pingresp,
    build_mqtt_puback,
    build_mqtt_publish,
    build_mqtt_suback,
    parse_mqtt_publish,
    parse_mqtt_subscribe,
    read_mqtt_packet,
)


def test_mqtt_publish_roundtrip() -> None:
    payload = b'{"ok":true}'
    pkt = build_mqtt_publish("Winix/Control/Air01/C545/dev1", payload, qos=1, packet_id=42)

    async def _read():
        reader = asyncio.StreamReader()
        reader.feed_data(pkt)
        reader.feed_eof()
        return await read_mqtt_packet(reader)

    parsed = asyncio.run(_read())
    assert parsed is not None
    pkt_type, flags, body = parsed
    assert pkt_type == MQTT_PUBLISH
    topic, qos, pid, data = parse_mqtt_publish(flags, body)
    assert topic == "Winix/Control/Air01/C545/dev1"
    assert qos == 1
    assert pid == 42
    assert data == payload


def test_mqtt_control_packets() -> None:
    assert build_mqtt_connack(0)[0] >> 4 == MQTT_CONNACK
    assert build_mqtt_suback(7, [1])[0] >> 4 == MQTT_SUBACK
    assert build_mqtt_puback(7)[0] >> 4 == MQTT_PUBACK
    assert build_mqtt_pingresp()[0] >> 4 == MQTT_PINGRESP

    # Minimal SUBSCRIBE body: packet_id=9, topic="a/b", qos=1
    sub_body = b"\x00\x09\x00\x03a/b\x01"
    pid, topics = parse_mqtt_subscribe(sub_body)
    assert pid == 9
    assert topics == [("a/b", 1)]


def test_winix_state_reconciliation_and_sleep_quirks() -> None:
    st = PurifierState()
    assert not st.has_status

    # A240 version + rated hours
    apply_winix_event(st, "A240", {"P01": "6480", "V01": "7596", "V02": "1.3.0"})
    assert st.rated_hours == 6480
    assert st.wifi_version == "7596"
    assert st.mcu_version == "1.3.0"
    assert not st.has_status  # Still waiting for A210

    # A210 running Auto / Low / PlasmaWave on / Good AQI
    matched = apply_winix_event(
        st,
        "A210",
        {
            "A02": "1",
            "A03": "01",
            "A04": "01",
            "A07": "1",
            "A21": "648",
            "S07": "01",
            "S08": "22",
            "S14": "180",
        },
    )
    assert st.has_status
    assert matched["A02"] == "1"
    assert st.power is True
    assert st.mode == "auto"
    assert st.fan_speed == "low"
    assert st.plasmawave is True
    assert st.air_quality == "good"
    assert st.air_quality_raw == 22
    assert st.ambient_light == 180
    assert st.filter_hours == 648
    assert st.filter_life_percent == 90
    assert st.filter_needs_replacement is False

    # A220 must NOT overwrite A210's S07 enum ("1.0" format differs from A210)
    apply_winix_event(st, "A220", {"S07": "2.0", "S08": "45", "S14": "120"})
    assert st.air_quality == "good"
    assert st.air_quality_raw == 45
    assert st.ambient_light == 120

    # Sleep mode turns PlasmaWave off & forces manual + fan 06
    apply_winix_event(st, "A210", {"A02": "1", "A03": "02", "A04": "06", "A07": "0", "S07": "02"})
    assert st.is_sleep is True
    assert st.mode == "manual"
    assert st.plasmawave is False
    assert st.air_quality == "fair"

    # Power off clears fan_speed to "off" even if A04 is "00"
    apply_winix_event(st, "A210", {"A02": "0", "A03": "02", "A04": "00", "A07": "0"})
    assert st.power is False
    assert st.fan_speed == "off"


def test_purifier_state_persistence_roundtrip() -> None:
    st = PurifierState()
    apply_winix_event(st, "A240", {"P01": "6480", "V01": "5595", "V02": "1.3.0"})
    apply_winix_event(
        st,
        "A210",
        {
            "A02": "1",
            "A03": "01",
            "A04": "02",
            "A07": "1",
            "A21": "4038",
            "S07": "01",
            "S08": "19",
            "S14": "32",
        },
    )
    restored = PurifierState.from_dict(st.to_dict())
    assert restored.has_status is True
    assert restored.power is True
    assert restored.mode == "auto"
    assert restored.fan_speed == "medium"
    assert restored.plasmawave is True
    assert restored.air_quality == "good"
    assert restored.air_quality_raw == 19
    assert restored.ambient_light == 32
    assert restored.filter_hours == 4038
    assert restored.rated_hours == 6480
    assert restored.wifi_version == "5595"
    assert restored.mcu_version == "1.3.0"

    # Corrupt/unknown persisted fields fall back cleanly without raising
    fallback = PurifierState.from_dict({"has_status": True, "mode": "bogus", "fan_speed": "99", "rated_hours": "0"})
    assert fallback.has_status is True
    assert fallback.mode == "auto"
    assert fallback.fan_speed == "off"
    assert fallback.rated_hours == 6480


def test_winix_c710_attributes_and_persistence() -> None:
    st = PurifierState()
    apply_winix_event(
        st,
        "A210",
        {
            "A02": "1",
            "A03": "01",
            "A04": "01",
            "A05": "01",
            "A07": "1",
            "A08": "1",
            "A16": "70",
            "A21": "12",
            "S03": "04",
            "S04": "38",
            "S14": "34",
            "S18": "82",
        },
    )
    assert st.has_status is True
    assert st.child_lock is True
    assert st.display_brightness == "medium"
    assert st.air_quality == "very_poor"
    assert st.pm25 == 38
    assert st.air_purification_index == 82

    # A220 updates numeric PM2.5 (S04) & API (S18) without overwriting S03 enum
    apply_winix_event(st, "A220", {"S03": "1.0", "S04": "9", "S14": "40", "S18": "96"})
    assert st.air_quality == "very_poor"
    assert st.pm25 == 9
    assert st.air_purification_index == 96

    restored = PurifierState.from_dict(st.to_dict())
    assert restored.child_lock is True
    assert restored.display_brightness == "medium"
    assert restored.air_quality == "very_poor"
    assert restored.pm25 == 9
    assert restored.air_purification_index == 96
    assert {"A08", "A16", "S03", "S04", "S18"}.issubset(restored.seen_attributes)


def test_experimental_winix_sensors_and_seen_attributes() -> None:
    st = PurifierState()
    apply_winix_event(
        st,
        "A210",
        {
            "A02": "1",
            "A03": "01",
            "A04": "02",
            "S02": "4",
            "S04": "11",
            "S05": "02",
            "S06": "19",
            "S15": "840",
            "S17": "520",
        },
    )
    assert st.pm1 == 4
    assert st.pm25 == 11
    assert st.pm10 == 19
    assert st.air_quality == "fair"
    assert st.fan_rpm == 840
    assert st.co2 == 520
    assert {"S02", "S04", "S05", "S06", "S15", "S17"}.issubset(st.seen_attributes)

    restored = PurifierState.from_dict(st.to_dict())
    assert restored.pm1 == 4
    assert restored.pm10 == 19
    assert restored.fan_rpm == 840
    assert restored.co2 == 520
    assert restored.seen_attributes == st.seen_attributes


def test_build_a211_command() -> None:
    raw = build_a211_command("dev123", "Air01", "A04", "05")
    obj = json.loads(raw.decode("utf-8"))
    assert obj["header"]["deviceId"] == "dev123"
    assert len(obj["header"]["sndDate"]) == 17
    assert obj["values"]["apiNo"] == "A211"
    assert obj["values"]["apiGroup"] == "001"
    assert obj["values"]["deviceGroup"] == "Air01"
    assert obj["values"]["modelId"] == "C545"
    assert obj["values"]["attributes"] == {"A04": "05"}


def test_seen_attributes_keep_only_attribute_shaped_keys_and_stay_bounded() -> None:
    # A purifier chooses its own attribute names, and the set is saved to disk. Without a
    # limit, 20,000 reports with a fresh name each left 20,000 entries and a 4 MB payload.
    st = PurifierState()
    for i in range(2000):
        apply_winix_event(st, "A220", {f"Z{i % 1000:03d}": "1", f"junk-{i}" + "x" * 200: "1"})
        apply_winix_event(st, "A210", {f"Y{i % 1000:03d}": "1", "": "1", "a08": "1", "A08\n": "1"})
    assert len(st.seen_attributes) <= 64
    assert all(len(k) <= 4 and k[0].isupper() and k[1:].isdigit() for k in st.seen_attributes)
    assert len(json.dumps(st.to_dict())) < 4096

    # A full set still records the attributes that entities are created from
    apply_winix_event(st, "A210", {"A08": "1", "A16": "70"})
    apply_winix_event(st, "A220", {"S04": "9", "S18": "96"})
    assert {"A08", "A16", "S04", "S18"}.issubset(st.seen_attributes)


def test_a_saved_state_with_an_oversized_seen_attribute_list_is_trimmed_on_restore() -> None:
    saved = PurifierState().to_dict()
    saved["seen_attributes"] = ["S04", *[f"X{i:03d}" for i in range(500)], "not a key", "B" * 300, "A08"]
    restored = PurifierState.from_dict(saved)
    assert {"S04", "A08"}.issubset(restored.seen_attributes)
    assert len(restored.seen_attributes) <= 64 + 2
    assert "not a key" not in restored.seen_attributes and "B" * 300 not in restored.seen_attributes
