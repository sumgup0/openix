"""MQTT 3.1.1 framing and C545 payload codec: malformed input, boundaries and bad persisted data."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Any

import pytest
from openix.const import C545_DEFAULT_RATED_HOURS, FAN_OFF, MODE_AUTO
from openix.protocol import (
    MAX_MQTT_PACKET_SIZE,
    MQTT_CONNECT,
    MQTT_PUBLISH,
    PurifierState,
    _encode_remaining_length,
    _parse_int,
    apply_winix_event,
    build_a211_command,
    build_mqtt_connack,
    build_mqtt_pingresp,
    build_mqtt_pubcomp,
    build_mqtt_publish,
    build_mqtt_pubrec,
    build_mqtt_unsuback,
    parse_mqtt_connect,
    parse_mqtt_publish,
    parse_mqtt_string,
    parse_mqtt_subscribe,
    read_mqtt_packet,
)


async def _read(data: bytes, *, eof: bool = True, timeout_s: float = 1.0) -> Any:
    reader = asyncio.StreamReader()
    reader.feed_data(data)
    if eof:
        reader.feed_eof()
    return await read_mqtt_packet(reader, timeout_s=timeout_s)


def read(data: bytes, **kwargs: Any) -> Any:
    return asyncio.run(_read(data, **kwargs))


# ------------------------------------------------------------------ framing


@pytest.mark.parametrize("length", [0, 1, 127, 128, 16383, 16384, 65536, 2_097_151, 2_097_152])
def test_remaining_length_encoding_matches_the_spec_at_every_byte_boundary(length: int) -> None:
    encoded = _encode_remaining_length(length)
    expected_len = 1 + (length >= 128) + (length >= 16384) + (length >= 2_097_152)
    assert len(encoded) == expected_len
    value = multiplier = 0
    multiplier = 1
    for byte in encoded:
        value += (byte & 0x7F) * multiplier
        multiplier *= 128
    assert value == length
    assert [b & 0x80 != 0 for b in encoded] == [True] * (expected_len - 1) + [False]


@pytest.mark.parametrize("size", [0, 127, 128, 16383, 16384])
def test_packets_of_any_size_roundtrip_through_the_reader(size: int) -> None:
    payload = bytes(i % 251 for i in range(size))
    pkt = build_mqtt_publish("t", payload, qos=0)
    pkt_type, flags, body = read(pkt)
    assert pkt_type == MQTT_PUBLISH and flags == 0
    topic, qos, pid, data = parse_mqtt_publish(flags, body)
    assert (topic, qos, pid, data) == ("t", 0, None, payload)


def test_clean_eof_between_packets_is_none() -> None:
    assert read(b"") is None


def test_connection_cut_inside_a_packet_is_an_error_not_a_clean_end() -> None:
    pkt = build_mqtt_publish("topic", b"payload", qos=0)
    for cut in (2, len(pkt) - 1):  # after the length byte, and one byte short of the body
        with pytest.raises(asyncio.IncompleteReadError):
            read(pkt[:cut])


def test_zero_length_packet_has_an_empty_body() -> None:
    assert read(b"\xc0\x00") == (12, 0, b"")  # PINGREQ


def test_five_byte_remaining_length_is_rejected() -> None:
    with pytest.raises(ValueError, match="remaining length"):
        read(b"\x30\xff\xff\xff\xff\x01")


def test_oversized_packet_is_rejected_before_its_body_is_read() -> None:
    declared = MAX_MQTT_PACKET_SIZE + 1
    header = bytes([0x30]) + _encode_remaining_length(declared)
    with pytest.raises(ValueError, match="exceeds"):
        read(header, eof=False)  # no body is ever sent: it must fail on the header alone
    assert read(bytes([0xC0, 0]))  # sanity: small packets still fine


def test_packet_at_exactly_the_size_limit_is_accepted() -> None:
    body = b"x" * MAX_MQTT_PACKET_SIZE
    header = bytes([0x30]) + _encode_remaining_length(len(body))
    assert read(header + body)[2] == body


def test_silent_peer_times_out_waiting_for_the_first_byte() -> None:
    async def go() -> None:
        await read_mqtt_packet(asyncio.StreamReader(), timeout_s=0.05)

    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(go())


def test_peer_that_stalls_mid_packet_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    """After the first byte the remaining reads have a hard 15 s limit; shrink it, don't wait for it."""
    real_wait_for = asyncio.wait_for

    async def short(awaitable: Any, timeout: float) -> Any:
        return await real_wait_for(awaitable, timeout=min(timeout, 0.05))

    monkeypatch.setattr("openix.protocol.asyncio.wait_for", short)
    with pytest.raises(asyncio.TimeoutError):
        read(b"\x30", eof=False)  # type byte only, never a length
    with pytest.raises(asyncio.TimeoutError):
        read(b"\x30\x05ab", eof=False)  # promises 5 body bytes, delivers 2


# ------------------------------------------------------------------ strings / CONNECT


def test_mqtt_string_truncation_is_detected() -> None:
    with pytest.raises(ValueError, match="length"):
        parse_mqtt_string(b"\x00", 0)
    with pytest.raises(ValueError, match="payload"):
        parse_mqtt_string(b"\x00\x05abc", 0)
    assert parse_mqtt_string(b"\x00\x03abc", 0) == ("abc", 5)
    assert parse_mqtt_string(b"xx\x00\x00", 2) == ("", 4)


def test_mqtt_string_with_invalid_utf8_is_replaced_not_fatal() -> None:
    text, off = parse_mqtt_string(b"\x00\x02\xff\xfe", 0)
    assert off == 4 and "\ufffd" in text


def _connect_body(
    proto: bytes = b"MQTT", level: int = 4, flags: int = 2, keepalive: int = 60, cid: bytes = b"c1"
) -> bytes:
    return (
        struct.pack("!H", len(proto))
        + proto
        + bytes([level, flags])
        + struct.pack("!H", keepalive)
        + struct.pack("!H", len(cid))
        + cid
    )


def test_connect_parsing_for_3_1_and_3_1_1() -> None:
    new = parse_mqtt_connect(_connect_body())
    assert new == {"protocol_name": "MQTT", "protocol_level": 4, "connect_flags": 2, "keepalive": 60, "client_id": "c1"}
    old = parse_mqtt_connect(_connect_body(proto=b"MQIsdp", level=3, keepalive=0, cid=b""))
    assert old["protocol_name"] == "MQIsdp" and old["protocol_level"] == 3
    assert old["keepalive"] == 0 and old["client_id"] == ""


@pytest.mark.parametrize("cut", [0, 1, 3, 6, 8, 9, 10])
def test_truncated_connect_is_a_value_error(cut: int) -> None:
    body = _connect_body()
    assert cut < len(body)
    with pytest.raises(ValueError):
        parse_mqtt_connect(body[:cut])


def test_connect_missing_flags_and_keepalive_is_reported_as_truncated_header() -> None:
    with pytest.raises(ValueError, match="CONNECT header"):
        parse_mqtt_connect(b"\x00\x04MQTT\x04")


# ------------------------------------------------------------------ SUBSCRIBE / PUBLISH


def test_subscribe_with_several_topics_masks_reserved_qos_bits() -> None:
    def entry(topic: str, qos_byte: int) -> bytes:
        raw = topic.encode()
        return struct.pack("!H", len(raw)) + raw + bytes([qos_byte])

    body = struct.pack("!H", 9) + entry("a/b", 1) + entry("c", 0xFE) + entry("", 2)
    assert parse_mqtt_subscribe(body) == (9, [("a/b", 1), ("c", 2), ("", 2)])
    assert parse_mqtt_subscribe(struct.pack("!H", 3)) == (3, [])  # no topics at all


@pytest.mark.parametrize(
    "body",
    [
        b"",
        b"\x00",
        struct.pack("!H", 1) + b"\x00",
        struct.pack("!H", 1) + b"\x00\x03ab",
        struct.pack("!H", 1) + b"\x00\x01a",
    ],
    ids=["empty", "one-byte", "dangling-length", "truncated-topic", "missing-qos"],
)
def test_malformed_subscribe_is_a_value_error(body: bytes) -> None:
    with pytest.raises(ValueError):
        parse_mqtt_subscribe(body)


def test_publish_qos_levels_and_flag_bits() -> None:
    topic = b"\x00\x01t"
    assert parse_mqtt_publish(0b0000, topic + b"data") == ("t", 0, None, b"data")
    assert parse_mqtt_publish(0b1001, topic + b"data") == ("t", 0, None, b"data")  # DUP/RETAIN ignored
    assert parse_mqtt_publish(0b0010, topic + b"\x01\x02data") == ("t", 1, 0x0102, b"data")
    assert parse_mqtt_publish(0b0100, topic + b"\xff\xffx") == ("t", 2, 0xFFFF, b"x")
    assert parse_mqtt_publish(0b0010, topic + b"\x00\x07") == ("t", 1, 7, b"")  # empty payload


def test_publish_with_qos_but_no_packet_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="packet_id"):
        parse_mqtt_publish(0b0010, b"\x00\x01t\x00")
    with pytest.raises(ValueError):
        parse_mqtt_publish(0b0000, b"\x00\x09short")


def test_building_a_qos_publish_requires_a_packet_id() -> None:
    with pytest.raises(ValueError, match="packet_id"):
        build_mqtt_publish("t", b"x", qos=1)
    assert build_mqtt_publish("t", b"x", qos=0)[0] == 0x30  # qos 0 needs none


def test_publish_builder_flags_and_packet_id_masking() -> None:
    pkt = build_mqtt_publish("t", b"x", qos=2, packet_id=0x1_0005, retain=True)
    assert pkt[0] == 0x30 | 0b0100 | 0b0001
    _type, flags, body = read(pkt)
    assert parse_mqtt_publish(flags, body)[2] == 5  # truncated to 16 bits like the wire format


# ------------------------------------------------------------------ fixed control packets


def test_fixed_control_packets_are_byte_exact() -> None:
    assert build_mqtt_connack(0) == b"\x20\x02\x00\x00"
    assert build_mqtt_connack(5, session_present=True) == b"\x20\x02\x01\x05"
    assert build_mqtt_connack(0x1FF) == b"\x20\x02\x00\xff"  # return code is one byte
    assert build_mqtt_unsuback(0x0102) == b"\xb0\x02\x01\x02"
    assert build_mqtt_pubrec(0x0A0B) == b"\x50\x02\x0a\x0b"
    assert build_mqtt_pubcomp(1) == b"\x70\x02\x00\x01"
    assert build_mqtt_pingresp() == b"\xd0\x00"


def test_connect_packet_type_constant_matches_the_wire() -> None:
    assert (read(b"\x10\x00")[0]) == MQTT_CONNECT


# ------------------------------------------------------------------ PurifierState


def test_int_parsing_accepts_digit_strings_only() -> None:
    assert _parse_int(7) == 7 and _parse_int(" 42 ") == 42 and _parse_int("00012") == 12
    for bad in (None, "", "abc", "1.5", "-3", "123456789", [1], {"a": 1}, 3.0):
        assert _parse_int(bad) is None


def test_filter_life_and_replacement_boundaries() -> None:
    state = PurifierState(rated_hours=1000)
    assert state.filter_life_percent is None and state.filter_needs_replacement is None
    cases = [(0, 100, False), (500, 50, False), (999, 0, False), (1000, 0, True), (5000, 0, True)]
    for hours, percent, replace in cases:
        state.filter_hours = hours
        assert (state.filter_life_percent, state.filter_needs_replacement) == (percent, replace), hours
    state.rated_hours = 0  # a bad rating must not divide by zero
    assert state.filter_life_percent is None and state.filter_needs_replacement is None


def test_is_sleep_needs_power() -> None:
    assert PurifierState(power=True, fan_speed="sleep").is_sleep
    assert not PurifierState(power=False, fan_speed="sleep").is_sleep
    assert not PurifierState(power=True, fan_speed="high").is_sleep


def test_state_roundtrips_through_storage() -> None:
    state = PurifierState(
        has_status=True,
        power=True,
        mode="manual",
        fan_speed="turbo",
        plasmawave=True,
        air_quality="fair",
        air_quality_raw=3,
        ambient_light=120,
        filter_hours=77,
        rated_hours=5000,
        wifi_version="1.2",
        mcu_version="3.4",
        indicator_code="7",
        last_reported=1234.5,
    )
    restored = PurifierState.from_dict(json.loads(json.dumps(state.to_dict())))
    assert restored == PurifierState(**{**state.__dict__, "error_code": None, "last_command_latency_ms": None})


def test_from_dict_of_an_empty_snapshot_is_the_default_state() -> None:
    assert PurifierState.from_dict({}) == PurifierState()


@pytest.mark.parametrize(
    ("field", "bad"),
    [
        ("mode", "turbo"),
        ("mode", 5),
        ("mode", None),
        ("fan_speed", "ludicrous"),
        ("fan_speed", 3),
        ("air_quality", "excellent"),
        ("air_quality", 1),
    ],
)
def test_from_dict_replaces_unknown_enum_values_with_safe_defaults(field: str, bad: Any) -> None:
    state = PurifierState.from_dict({field: bad})
    assert state.mode == MODE_AUTO and state.fan_speed == FAN_OFF and state.air_quality is None


@pytest.mark.parametrize("bad", [0, -5, "0", "abc", None, "", [], 1.5])
def test_from_dict_bad_rated_hours_fall_back_to_the_default(bad: Any) -> None:
    assert PurifierState.from_dict({"rated_hours": bad}).rated_hours == C545_DEFAULT_RATED_HOURS


def test_from_dict_numeric_strings_and_garbage_numbers() -> None:
    state = PurifierState.from_dict(
        {"filter_hours": "120", "air_quality_raw": "x", "ambient_light": None, "rated_hours": "5000"}
    )
    assert state.filter_hours == 120 and state.air_quality_raw is None and state.ambient_light is None
    assert state.rated_hours == 5000


def test_from_dict_empty_version_strings_become_none() -> None:
    state = PurifierState.from_dict({"wifi_version": "", "mcu_version": 0, "indicator_code": None})
    assert state.wifi_version is None and state.mcu_version is None and state.indicator_code is None
    assert PurifierState.from_dict({"wifi_version": 12}).wifi_version == "12"


@pytest.mark.parametrize("stamp", [None, 0, "", "12.5", 12.5, 7])
def test_from_dict_last_reported_accepts_the_shapes_a_store_may_hold(stamp: Any) -> None:
    assert isinstance(PurifierState.from_dict({"last_reported": stamp}).last_reported, float)


def test_from_dict_survives_a_corrupt_last_reported() -> None:
    assert PurifierState.from_dict({"last_reported": "yesterday"}).last_reported == 0.0


# ------------------------------------------------------------------ apply_winix_event


def test_a230_error_code_from_either_key_and_ignored_when_absent() -> None:
    state = PurifierState()
    assert apply_winix_event(state, "A230", {"E01": 12}) == {}
    assert state.error_code == "12"
    apply_winix_event(state, "A230", {"errorCode": "E7"})
    assert state.error_code == "E7"
    apply_winix_event(state, "A230", {"unrelated": 1})
    assert state.error_code == "E7"  # no code in the event: keep what we had
    assert not state.has_status  # A230 never claims the unit reported its state


def test_a240_updates_versions_and_rating_only_with_sane_values() -> None:
    state = PurifierState()
    apply_winix_event(state, "A240", {"P01": "5000", "V01": " 1.0.2 ", "V02": "3.0"})
    assert (state.rated_hours, state.wifi_version, state.mcu_version) == (5000, "1.0.2", "3.0")
    apply_winix_event(state, "A240", {"P01": "0", "V01": "   ", "V02": 5})
    assert (state.rated_hours, state.wifi_version, state.mcu_version) == (5000, "1.0.2", "3.0")


def test_a220_updates_raw_sensor_readings_only() -> None:
    state = PurifierState(power=True, mode="manual")
    apply_winix_event(state, "A220", {"S08": "55", "S14": "9", "S07": "03", "A02": "0"})
    assert (state.air_quality_raw, state.ambient_light) == (55, 9)
    assert state.air_quality is None and state.power and not state.has_status
    apply_winix_event(state, "A220", {"S08": "junk", "S14": None})
    assert (state.air_quality_raw, state.ambient_light) == (55, 9)


def test_unknown_api_numbers_change_nothing() -> None:
    state = PurifierState()
    assert apply_winix_event(state, "A999", {"A02": "1"}) == {}
    assert state == PurifierState()


def test_a210_partial_reports_keep_unmentioned_fields_and_off_forces_fan_off() -> None:
    state = PurifierState()
    matched = apply_winix_event(
        state,
        "A210",
        {
            "A02": "1",
            "A03": "02",
            "A04": "03",
            "A07": "1",
            "A05": "ind",
            "S07": "02",
            "S08": "40",
            "S14": "7",
            "A21": "10",
            "P01": "6000",
            "extra": 5,
        },
    )
    assert matched["A04"] == "03" and "extra" not in matched  # only string attributes can confirm commands
    assert (state.power, state.mode, state.fan_speed, state.plasmawave) == (True, "manual", "high", True)
    assert state.indicator_code == "ind" and state.air_quality_raw == 40 and state.ambient_light == 7
    assert (state.filter_hours, state.rated_hours, state.has_status) == (10, 6000, True)

    apply_winix_event(state, "A210", {"A04": "01"})  # fan only: power/mode stay
    assert state.power and state.mode == "manual" and state.fan_speed == "low"
    apply_winix_event(state, "A210", {"A02": "0", "A04": "05"})
    assert not state.power and state.fan_speed == FAN_OFF  # an off purifier has no fan speed
    apply_winix_event(state, "A210", {"A03": "99", "A07": "x", "A05": "", "S07": "zz", "P01": "0"})
    assert state.mode == "manual" and state.plasmawave and state.indicator_code == "ind"
    assert state.air_quality is not None and state.rated_hours == 6000


def test_a211_command_payload_shape() -> None:
    payload = json.loads(build_a211_command("dev-1", "Air01", "A02", "1"))
    assert payload["header"]["deviceId"] == "dev-1" and len(payload["header"]["sndDate"]) == 17
    assert payload["values"] == {
        "apiNo": "A211",
        "apiGroup": "001",
        "deviceGroup": "Air01",
        "modelId": "C545",
        "attributes": {"A02": "1"},
    }
    assert json.loads(build_a211_command("d", "g", "A03", "02", model_id="X"))["values"]["modelId"] == "X"
