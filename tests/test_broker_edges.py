"""MQTT broker behaviour at the edges: bad clients, reconnects, cold boots, command delivery failures.

Sessions are driven in memory through `OpenixMqttServer._handle_client` (see `stream_helpers.py`)
so the real session loop, parsing, binding and command code run without TLS handshakes.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import socket
import ssl
import time
from typing import Any

import openix.mqtt_server as mqtt_mod
import pytest
from openix.mqtt_server import (
    OpenixCommandError,
    OpenixDevice,
    OpenixMqttServer,
    PowerOutageSnapshot,
    _configure_client_socket,
    _extract_peer_cn,
    _mac_from_cn,
)
from openix.protocol import PurifierState, build_mqtt_publish
from stream_helpers import (
    DEV,
    FakeSock,
    FakeSSL,
    FakeWriter,
    Link,
    cert_for,
    control_topic,
    settle,
    subscribe_packet,
)

PINGREQ, DISCONNECT = 12, 14
PUBACK, PUBREC, PUBREL, PUBCOMP, UNSUBACK, PINGRESP, SUBACK = 4, 5, 6, 7, 11, 13, 9


class Rig:
    """A broker with recording callbacks."""

    def __init__(self, **kwargs: Any) -> None:
        self.new: list[OpenixDevice] = []
        self.updates: list[OpenixDevice] = []
        self.pairing: list[OpenixDevice] = []
        self.boots: list[tuple[OpenixDevice, PowerOutageSnapshot]] = []
        self.fail_next_update: Exception | None = None
        self.server = OpenixMqttServer(
            None,  # type: ignore[arg-type]  # the TLS layer is not used in memory
            on_device_new=self.new.append,
            on_device_update=self._update,
            on_pairing_device_connected=self.pairing.append,
            on_power_outage_boot=lambda dev, snap: self.boots.append((dev, snap)),
            **kwargs,
        )
        self.server.command_timeout_s = 1.0

    def _update(self, dev: OpenixDevice) -> None:
        if self.fail_next_update is not None:
            err, self.fail_next_update = self.fail_next_update, None
            raise err
        self.updates.append(dev)


def scenario(**server_kwargs: Any) -> Any:
    """Run `async def test(rig, ...)` on a fresh loop and broker, stopping the broker afterwards."""

    def deco(fn: Any) -> Any:
        sig = inspect.signature(fn)
        remaining = list(sig.parameters.values())[1:]

        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> None:
            async def go() -> None:
                rig = Rig(**server_kwargs)
                try:
                    await fn(rig, *args, **kwargs)
                finally:
                    await rig.server.async_stop()

            asyncio.run(go())

        wrapper.__signature__ = sig.replace(parameters=remaining)  # type: ignore[attr-defined]
        return wrapper

    return deco


async def sync(link: Link) -> None:
    """Round trip a PINGREQ: everything sent before it has been processed once this returns."""
    before = len(link.packets(PINGRESP))
    link.send(b"\xc0\x00")
    await settle(lambda: len(link.packets(PINGRESP)) > before)


def dev_of(rig: Rig, dev_id: str = DEV) -> OpenixDevice:
    return rig.server.devices[dev_id]


@pytest.fixture
def read_log(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """Record every read timeout the session asks for."""
    seen: list[float] = []
    real = mqtt_mod.read_mqtt_packet

    async def recording(reader: Any, timeout_s: float) -> Any:
        seen.append(timeout_s)
        return await real(reader, timeout_s=timeout_s)

    monkeypatch.setattr(mqtt_mod, "read_mqtt_packet", recording)
    return seen


# ------------------------------------------------------------------ pure helpers


@pytest.mark.parametrize(
    ("cert", "expected"),
    [
        (None, ""),
        (ValueError("handshake gone"), ""),
        ("not a dict", ""),
        ({}, ""),
        ({"subject": ()}, ""),
        ({"subject": ((("organizationName", "x"),),)}, ""),
        (cert_for("openix-aabbcc112233"), "openix-aabbcc112233"),
        ({"subject": ((("commonName", 123),),)}, "123"),
    ],
)
def test_peer_common_name_is_extracted_defensively(cert: Any, expected: str) -> None:
    assert _extract_peer_cn(FakeSSL(cert)) == expected


def test_peer_common_name_without_a_tls_object_is_empty() -> None:
    assert _extract_peer_cn(None) == ""


@pytest.mark.parametrize(
    ("cn", "mac"),
    [
        ("openix-aabbcc112233", "AA:BB:CC:11:22:33"),
        ("OPENIX-AABBCC112233", "AA:BB:CC:11:22:33"),
        ("openix-aabbcc11223", ""),
        ("openix-aabbcc1122334", ""),
        ("openix-gggggggggggg", ""),
        ("winix-aabbcc112233", ""),
        ("", ""),
    ],
)
def test_mac_is_derived_only_from_a_wellformed_openix_common_name(cn: str, mac: str) -> None:
    assert _mac_from_cn(cn) == mac


def test_socket_tuning_covers_nodelay_keepalive_and_dead_peer_detection() -> None:
    sock = FakeSock()
    _configure_client_socket(sock)
    opts = {(lvl, opt): val for lvl, opt, val in sock.opts}
    assert opts[(socket.IPPROTO_TCP, socket.TCP_NODELAY)] == 1
    assert opts[(socket.SOL_SOCKET, socket.SO_KEEPALIVE)] == 1
    assert opts[(socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT)] == 15000


def test_socket_tuning_tolerates_no_socket_failing_options_and_missing_platform_options(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _configure_client_socket(None)
    _configure_client_socket(FakeSock(fail=True))  # every setsockopt raises OSError: must not escape
    monkeypatch.delattr(socket, "TCP_KEEPIDLE")
    monkeypatch.delattr(socket, "TCP_USER_TIMEOUT")
    sock = FakeSock()
    _configure_client_socket(sock)
    names = {opt for _lvl, opt, _val in sock.opts}
    assert socket.TCP_NODELAY in names and socket.TCP_KEEPINTVL in names
    assert len(sock.opts) == 4  # the two platform-specific ones were skipped, not failed


def test_device_properties() -> None:
    dev = OpenixDevice(device_id="ABCDEF123456_x")
    assert dev.sw_version is None
    dev.state.wifi_version = "1.0"
    assert dev.sw_version == "WiFi 1.0"
    dev.state.mcu_version = "2.0"
    assert dev.sw_version == "WiFi 1.0 / MCU 2.0"
    dev.state.wifi_version = None
    assert dev.sw_version == "MCU 2.0"

    assert dev.short_id == "456X"  # falls back to the id, alphanumerics only
    dev.mac_hint = "AA:BB:CC:11:22:33"
    assert dev.short_id == "2233"
    assert OpenixDevice(device_id="ab").short_id == "AB"  # too short to trim
    assert OpenixDevice(device_id="a-b").short_id == "A-B"


def test_reachability_covers_connected_never_seen_and_the_grace_window(monkeypatch: pytest.MonkeyPatch) -> None:
    dev = OpenixDevice(device_id="d")
    assert not dev.reachable  # never connected
    dev.connected = True
    assert dev.reachable
    dev.connected = False
    dev.link_lost_at = time.monotonic()
    assert dev.reachable  # blip: a reconnect is still expected
    dev.link_lost_at = time.monotonic() - mqtt_mod.RECONNECT_GRACE_S - 1
    assert not dev.reachable


def test_packet_ids_wrap_without_ever_being_zero() -> None:
    dev = OpenixDevice(device_id="d", next_packet_id=65534)
    assert [dev.alloc_packet_id() for _ in range(4)] == [65534, 65535, 1, 2]


# ------------------------------------------------------------------ seed_device


def test_seed_device_fills_gaps_without_overwriting_live_data() -> None:
    server = OpenixMqttServer(None)  # type: ignore[arg-type]
    saved = PurifierState(has_status=True, power=True, mode="manual", fan_speed="high")
    dev = server.seed_device(
        "d1", restored_state=saved, restore_after_power_loss=False, wifi_version="1", mcu_version="2"
    )
    assert dev.state is saved and dev.state.has_status
    assert dev.link_lost_at is not None and dev.reachable  # startup grace for a saved live state
    assert not dev.restore_after_power_loss
    assert (dev.state.wifi_version, dev.state.mcu_version) == ("1", "2")

    # A second seed (e.g. registry pass) only backfills what is missing
    other = PurifierState(has_status=True, power=False)
    again = server.seed_device("d1", mac_hint="AA:BB", restored_state=other, wifi_version="9", mcu_version="9")
    assert again is dev and dev.mac_hint == "AA:BB"
    assert dev.state is saved  # a state we already have is never replaced by an older one
    assert (dev.state.wifi_version, dev.state.mcu_version) == ("1", "2")
    server.seed_device("d1", mac_hint="CC:DD")
    assert dev.mac_hint == "AA:BB"
    assert dev.restore_after_power_loss is False  # None means "leave it"


def test_seeding_a_state_without_status_gives_no_grace_period() -> None:
    server = OpenixMqttServer(None)  # type: ignore[arg-type]
    dev = server.seed_device("d", restored_state=PurifierState())
    assert dev.link_lost_at is None and not dev.reachable


# ------------------------------------------------------------------ session start / framing


@scenario()
async def test_session_must_open_with_connect(rig: Rig, read_log: list[float]) -> None:
    link = Link(rig.server)
    link.send(b"\xc0\x00")  # PINGREQ first
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed and not link.received  # not even a CONNACK
    assert not rig.server.devices


@scenario()
async def test_connection_that_closes_before_connect_is_dropped_quietly(rig: Rig) -> None:
    link = Link(rig.server)
    await link.finish()
    assert link.writer.closed and not link.received


@scenario()
async def test_silent_connection_is_dropped_after_the_connect_deadline(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = mqtt_mod.read_mqtt_packet
    asked: list[float] = []

    async def capped(reader: Any, timeout_s: float) -> Any:
        asked.append(timeout_s)
        return await real(reader, timeout_s=0.05)

    monkeypatch.setattr(mqtt_mod, "read_mqtt_packet", capped)
    link = Link(rig.server)
    await asyncio.wait_for(link.task, 2.0)
    assert asked == [20.0]  # a silent socket gets 20 s to say CONNECT, no more
    assert link.writer.closed and not link.received


@scenario()
async def test_malformed_connect_closes_the_session_without_a_connack(rig: Rig) -> None:
    link = Link(rig.server)
    link.send(b"\x10\x03\x00\x04M")
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed and not link.packets(2)


@pytest.mark.parametrize(
    "garbage",
    [b"\x30\xff\xff\xff\xff\x01", b"\x30\x80\x80\x05"],
    ids=["five-byte-length", "oversized"],
)
@scenario()
async def test_invalid_framing_after_connect_ends_the_session(rig: Rig, garbage: bytes) -> None:
    link = Link(rig.server)
    await link.attach()
    link.send(garbage)
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed and not dev_of(rig).connected


@pytest.mark.parametrize(
    ("keepalive", "expected"),
    [(0, 180.0), (1, 90.0), (10, 90.0), (60, 150.0), (100, 250.0), (500, 300.0), (65535, 300.0)],
)
@scenario()
async def test_idle_timeout_follows_the_keepalive_the_purifier_announced(
    rig: Rig, read_log: list[float], keepalive: int, expected: float
) -> None:
    link = Link(rig.server)
    await link.connect(keepalive)
    await settle(lambda: len(read_log) >= 2)
    assert read_log[0] == 20.0  # the CONNECT read
    assert read_log[1] == expected
    await link.finish()


@scenario()
async def test_idle_purifier_is_marked_offline_and_its_command_fails(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mqtt_mod, "DEFAULT_CLIENT_IDLE_TIMEOUT_S", 0.15)
    link = Link(rig.server)
    await link.attach(keepalive=0)
    dev = dev_of(rig)
    assert dev.connected
    await asyncio.wait_for(link.task, 3.0)
    assert not dev.connected and dev.writer is None and dev.link_lost_at is not None
    assert link.writer.closed
    assert rig.updates[-1] is dev  # the loss was published


@scenario()
async def test_unbound_idle_session_just_closes(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mqtt_mod, "DEFAULT_CLIENT_IDLE_TIMEOUT_S", 0.05)
    link = Link(rig.server)
    await link.connect(keepalive=0)
    await asyncio.wait_for(link.task, 3.0)
    assert link.writer.closed and not rig.server.devices and not rig.updates


def test_a_session_has_thirty_seconds_after_connack_to_bind_a_purifier() -> None:
    assert mqtt_mod.UNBOUND_SESSION_TIMEOUT_S == 30.0


async def _keep_pinging(link: Link) -> None:
    """Stay alive the way a client may: PINGREQ well inside its keepalive, but never subscribe."""
    while not link.task.done():
        link.send(b"\xc0\x00")
        await asyncio.sleep(0.02)


@scenario()
async def test_a_session_that_never_binds_a_purifier_is_closed_even_while_it_pings(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    # It holds a valid device certificate, so it could otherwise fill the connection caps
    monkeypatch.setattr(mqtt_mod, "UNBOUND_SESSION_TIMEOUT_S", 0.2)
    link = Link(rig.server)
    await link.connect()
    pinger = asyncio.create_task(_keep_pinging(link))
    try:
        await asyncio.wait_for(asyncio.shield(link.task), 2.0)
    finally:
        pinger.cancel()
    assert link.writer.closed and not rig.server.devices and not rig.updates


@scenario()
async def test_a_silent_session_that_never_binds_is_closed_before_its_idle_timeout(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_mod, "UNBOUND_SESSION_TIMEOUT_S", 0.2)
    link = Link(rig.server)
    await link.connect()  # an idle timeout of 150 s
    await asyncio.wait_for(asyncio.shield(link.task), 2.0)
    assert link.writer.closed


@scenario()
async def test_a_bound_session_outlives_the_time_given_for_binding(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mqtt_mod, "UNBOUND_SESSION_TIMEOUT_S", 0.1)
    link = Link(rig.server)
    await link.attach()
    pinger = asyncio.create_task(_keep_pinging(link))
    await asyncio.sleep(0.4)
    pinger.cancel()
    assert not link.task.done() and dev_of(rig).connected
    await sync(link)


@scenario()
async def test_a_session_bound_by_a_report_outlives_the_time_given_for_binding(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_mod, "UNBOUND_SESSION_TIMEOUT_S", 0.1)
    link = Link(rig.server)
    await link.connect()
    link.event("A100", None)
    await asyncio.sleep(0.3)
    assert not link.task.done() and dev_of(rig).connected


@scenario()
async def test_socket_error_ends_the_session_and_marks_the_device_offline(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.reader.set_exception(ConnectionResetError("reset by peer"))
    await asyncio.wait_for(link.task, 2.0)
    assert not dev_of(rig).connected and link.writer.closed


@scenario()
async def test_unexpected_handler_error_is_contained_and_cleaned_up(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    dev = dev_of(rig)
    rig.fail_next_update = RuntimeError("callback blew up")
    link.event("A210", {"A02": "1"})
    await asyncio.wait_for(link.task, 2.0)  # the task must not propagate the error
    assert not dev.connected and dev.writer is None and link.writer.closed


@scenario()
async def test_error_while_binding_does_not_leave_a_ghost_connection(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    rig.fail_next_update = RuntimeError("callback blew up")
    link.send(subscribe_packet(1, (control_topic(), 1)))
    await asyncio.wait_for(link.task, 2.0)
    assert not dev_of(rig).connected and dev_of(rig).writer is None


# ------------------------------------------------------------------ control packets


@scenario()
async def test_ping_is_answered_and_refreshes_last_seen(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    dev = dev_of(rig)
    dev.last_seen = 0.0
    await sync(link)
    assert link.packets(PINGRESP)[0][2] == b""
    assert dev.last_seen > 0.0


@scenario()
async def test_ping_before_binding_is_fine(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    await sync(link)
    assert not rig.server.devices


@scenario()
async def test_disconnect_ends_the_session_and_marks_the_device_offline(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.send(b"\xe0\x00")
    await asyncio.wait_for(link.task, 2.0)
    dev = dev_of(rig)
    assert not dev.connected and dev.writer is None and link.writer.closed
    assert dev.link_lost_at is not None


@scenario()
async def test_qos_handshake_packets_are_answered_and_noise_is_ignored(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.send(b"\x40\x02\x00\x09")  # PUBACK for something we sent: nothing to do
    link.send(b"\x62\x02\x12\x34")  # PUBREL -> PUBCOMP
    link.send(b"\x62\x00")  # PUBREL without a packet id: ignored
    link.send(b"\xa2\x02\xab\xcd")  # UNSUBSCRIBE -> UNSUBACK
    link.send(b"\xa2\x01\x00")  # truncated UNSUBSCRIBE: ignored
    link.send(b"\x70\x02\x00\x01")  # stray PUBCOMP: ignored
    await sync(link)
    assert [p[2] for p in link.packets(PUBCOMP)] == [b"\x12\x34"]
    assert [p[2] for p in link.packets(UNSUBACK)] == [b"\xab\xcd"]
    assert not link.packets(PUBACK)
    assert dev_of(rig).connected


@scenario()
async def test_publish_acknowledgement_matches_its_qos(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.event("A210", {"A02": "1"}, qos=0)
    link.event("A210", {"A02": "1"}, qos=1, pid=0x0A0B)
    link.event("A210", {"A02": "1"}, qos=2, pid=0x0C0D)
    await sync(link)
    assert [p[2] for p in link.packets(PUBACK)] == [b"\x0a\x0b"]
    assert [p[2] for p in link.packets(PUBREC)] == [b"\x0c\x0d"]
    link.send(b"\x62\x02\x0c\x0d")
    await sync(link)
    assert [p[2] for p in link.packets(PUBCOMP)] == [b"\x0c\x0d"]
    assert dev_of(rig).state.power  # every one of the three publishes was processed


# ------------------------------------------------------------------ subscribe


@scenario()
async def test_subscribe_grants_at_most_qos1_rejects_foreign_topics_and_a_second_purifier(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    codes = await link.subscribe(
        (control_topic(), 2),
        ("Winix/Control/Air01/C545/#", 1),
        ("Winix/Control/Air01/C545/a/b", 1),
        ("#", 0),
        ("Winix/Event/Air01/C545/x", 1),
        ("Winix/Control/Air01/C710_US/SECOND", 0),
    )
    assert codes == [1, 0x80, 0x80, 0x80, 0x80, 0x80]
    assert set(rig.server.devices) == {DEV}  # nothing bound for the rejected ones
    # One certificate speaks for one purifier: asking for a second one ends the session
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed and not dev_of(rig).connected


def one_line_each(caplog: pytest.LogCaptureFixture, limit: int) -> list[str]:
    messages = [r.getMessage() for r in caplog.records if r.name == mqtt_mod.__name__]
    for message in messages:
        assert message.isprintable() and message.isascii(), message
        assert len(message) <= limit, len(message)
    return messages


@pytest.mark.parametrize("topic", ["evil\n2026-12-21 ERROR forged \x1b[31mline", "x" * 5000], ids=["newline", "long"])
@scenario()
async def test_a_rejected_topic_is_logged_escaped_and_bounded(
    rig: Rig, caplog: pytest.LogCaptureFixture, topic: str
) -> None:
    caplog.set_level("WARNING")
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe((topic, 1)) == [0x80]
    (message,) = one_line_each(caplog, 200)
    assert "Rejected unexpected MQTT subscribe topic" in message and topic[:4] in message
    await link.finish()


@scenario()
async def test_debug_lines_escape_and_bound_what_a_client_chose(rig: Rig, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level("DEBUG")
    link = Link(rig.server)
    await link.attach()
    link.event("A210\nforged", {"A02": "1"})
    link.event("A210", {"A02": "1", "A99": "\u202e" * 5000})
    await sync(link)
    assert dev_of(rig).state.power is True  # the odd report was still applied
    await link.finish()
    stranger = Link(rig.server, cn="someone\nforged" + "x" * 500)
    await stranger.finish()
    messages = one_line_each(caplog, 600)
    assert sum("event" in m for m in messages) == 2
    assert any("Accepted mTLS connection" in m and "someone" in m for m in messages)


@scenario()
async def test_subscribe_with_only_rejected_topics_binds_nothing(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe(("Winix/Control/Air01/C545/+", 1)) == [0x80]
    assert not rig.server.devices and not rig.new


@pytest.mark.parametrize(
    "model",
    ["C545 x", "C5\n45 WARNING forged", "A" * 33, "-C545", "C545\u00e9", "C545;rm"],
)
@scenario()
async def test_subscribe_with_a_malformed_model_id_is_refused_and_binds_nothing(rig: Rig, model: str) -> None:
    # The model id is logged, saved and shown as the device name, so it gets the same
    # treatment as the device id: a short ASCII token, or the bind is refused.
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe((f"Winix/Control/Air01/{model}/{DEV}", 1)) == [0x80]
    assert not rig.server.devices and not rig.new


@scenario()
async def test_a_report_naming_a_malformed_model_id_is_ignored(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.event("A210", {"A02": "1"}, model="C5\n45")
    await sync(link)
    assert dev_of(rig).model_id == "C545" and not dev_of(rig).state.power


@scenario()
async def test_a_stored_malformed_model_id_falls_back_to_the_default(rig: Rig) -> None:
    assert rig.server.seed_device("SEEDED1", model_id="C5\n45 " + "A" * 100).model_id == "C545"
    assert rig.server.seed_device("SEEDED2", model_id="C710_US").model_id == "C710_US"


@scenario()
async def test_malformed_subscribe_ends_the_session(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    link.send(b"\x82\x04\x00\x01\x00\x09")  # topic length runs past the end
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed and not link.packets(SUBACK)


@scenario()
async def test_client_without_a_purifier_certificate_name_is_refused_and_disconnected(rig: Rig) -> None:
    link = Link(rig.server, cn=None, peer=None)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await asyncio.wait_for(link.task, 2.0)
    assert link.writer.closed
    assert not rig.server.devices and not rig.new


@scenario()
async def test_certificate_name_supplies_mac_and_peer_details(rig: Rig) -> None:
    link = Link(rig.server, cn="openix-aabbcc112233", peer=("192.168.1.50", 5))
    await link.attach()
    dev = dev_of(rig)
    assert (dev.mac_hint, dev.client_cn, dev.peer_ip) == ("AA:BB:CC:11:22:33", "openix-aabbcc112233", "192.168.1.50")
    assert dev.control_topic == control_topic()
    assert link.sock.opts  # socket tuning was applied to the live connection


# ------------------------------------------------------------------ publish filtering


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(b"{not json", id="bad-json"),
        pytest.param(b"\xff\xfe\xfd", id="not-utf8"),
        pytest.param(b"[1, 2]", id="not-an-object"),
        pytest.param(b'{"values": {}}', id="no-header"),
        pytest.param(b'{"header": [], "values": {}}', id="header-not-a-dict"),
        pytest.param(b'{"header": {"deviceId": "D"}, "values": 5}', id="values-not-a-dict"),
        pytest.param(b'{"header": {}, "values": {"deviceGroup": "Air01", "modelId": "C545"}}', id="no-device-id"),
        pytest.param(b'{"header": {"deviceId": "D"}, "values": {"modelId": "C545"}}', id="no-group"),
        pytest.param(
            b'{"header": {"deviceId": "D"}, "values": {"deviceGroup": "Air01", "modelId": "C100"}}', id="other-model"
        ),
        pytest.param(
            b'{"header": {"deviceId": "OTHER"}, "values": {"deviceGroup": "Air01", "modelId": "C545", '
            b'"apiNo": "A210", "attributes": {"A02": "1"}}}',
            id="other-device-than-subscribed",
        ),
    ],
)
@scenario()
async def test_unusable_publishes_are_ignored_and_the_session_survives(rig: Rig, bad: bytes) -> None:
    link = Link(rig.server)
    await link.attach()
    link.send(build_mqtt_publish(f"Winix/Event/Air01/C545/{DEV}", bad, qos=0))
    link.event("A210", {"A02": "1", "A03": "02"})
    await sync(link)
    dev = dev_of(rig)
    assert dev.state.power and dev.state.mode == "manual"  # the good message after it still lands
    assert set(rig.server.devices) == {DEV}


@scenario()
async def test_publish_on_a_foreign_topic_or_with_bad_attributes_changes_nothing(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.event("A210", {"A02": "1"}, topic="Winix/Other/Air01/C545/" + DEV)
    link.event("A210", [1, 2])  # attributes must be an object
    link.event("A210", None)
    await sync(link)
    assert not dev_of(rig).state.has_status


@scenario()
async def test_a100_announcement_binds_an_unsubscribed_session_and_notifies(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    link.event("A100", None)
    await sync(link)
    dev = dev_of(rig)
    assert dev.connected and dev.control_topic == control_topic()
    assert not dev.state.has_status  # an announcement carries no state
    assert rig.new == [dev] and rig.pairing == [dev]


@scenario()
async def test_callbacks_fire_once_for_new_devices_and_on_every_bind(rig: Rig) -> None:
    first = Link(rig.server)
    await first.attach()
    await first.finish()
    second = Link(rig.server)
    await second.attach()
    assert len(rig.new) == 1
    assert len(rig.pairing) == 2
    assert len(rig.updates) >= 3  # bind, drop, bind again


# ------------------------------------------------------------------ reconnects


@scenario()
async def test_second_connection_supersedes_the_first_cleanly(rig: Rig) -> None:
    first = Link(rig.server)
    await first.attach()
    first.attrs["A02"] = "1"
    first.simulate = True
    first.ignore = {"A02"}  # stay silent so the command stays pending
    dev = dev_of(rig)
    command = asyncio.create_task(rig.server.async_send_command(DEV, "A02", "0", timeout_s=5.0))
    await settle(lambda: dev.pending is not None)

    second = Link(rig.server)
    await second.attach()

    assert await asyncio.wait_for(command, 2.0) is False  # the old session's command was failed, not left hanging
    await asyncio.wait_for(first.task, 2.0)
    assert first.writer.closed and not second.writer.closed
    assert dev.writer is second.writer and dev.connected  # the old session's exit must not mark it offline
    assert dev.pending is None

    second.simulate = True
    assert await rig.server.async_send_command(DEV, "A02", "1", timeout_s=2.0) is True
    assert second.commands[-1] == ("A02", "1") and not [c for c in first.commands if c == ("A02", "1")]

    await second.finish()
    assert not dev.connected


# ------------------------------------------------------------------ cold boot detection


async def previously_on(rig: Rig, **attrs: str) -> OpenixDevice:
    """A purifier that was running (Manual/High/PlasmaWave on) and then lost its link."""
    link = Link(rig.server)
    await link.attach()
    link.event("A210", {"A02": "1", "A03": "02", "A04": "03", "A07": "1", **attrs})
    dev = dev_of(rig)
    await settle(lambda: dev.state.has_status and dev.state.power)
    await link.finish()
    await settle(lambda: not dev.connected)
    return dev


BOOT_A240 = {"P01": "6480", "V01": "1.0", "V02": "2.0"}
OFF_A210 = {"A02": "0", "A03": "01", "A04": "00", "A07": "0"}


@scenario()
async def test_cold_boot_is_detected_in_either_event_order(rig: Rig) -> None:
    for order in (("A240", "A210"), ("A210", "A240")):
        rig.boots.clear()
        await previously_on(rig)
        link = Link(rig.server)
        await link.attach()
        for api in order:
            link.event(api, BOOT_A240 if api == "A240" else OFF_A210)
        await sync(link)
        assert len(rig.boots) == 1, order
        dev, snap = rig.boots[0]
        assert (snap.mode, snap.fan_speed, snap.plasmawave) == ("manual", "high", True)
        assert dev.resume_candidate is None
        link.event("A240", BOOT_A240)
        link.event("A210", OFF_A210)
        await sync(link)
        assert len(rig.boots) == 1  # reported once per boot, never again
        await link.finish()


@scenario()
async def test_no_resume_when_the_unit_comes_back_on_by_itself(rig: Rig) -> None:
    await previously_on(rig)
    link = Link(rig.server)
    await link.attach()
    link.event("A240", BOOT_A240)
    link.event("A210", {"A02": "1", "A03": "02", "A04": "03", "A07": "1"})  # first report says on: not a power loss
    link.event("A210", OFF_A210)
    await sync(link)
    assert not rig.boots and dev_of(rig).resume_candidate is None


@scenario()
async def test_a_later_report_cancels_the_resume(rig: Rig) -> None:
    """Only the very first A210 after connecting counts; a second one means this is not a fresh boot."""
    await previously_on(rig)
    link = Link(rig.server)
    await link.attach()
    link.event("A210", OFF_A210)
    link.event("A210", OFF_A210)
    link.event("A240", BOOT_A240)
    await sync(link)
    assert not rig.boots and dev_of(rig).resume_candidate is None


@scenario()
async def test_no_resume_for_a_unit_that_was_already_off(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.event("A210", OFF_A210)
    await settle(lambda: dev_of(rig).state.has_status)
    await link.finish()
    again = Link(rig.server)
    await again.attach()
    assert dev_of(rig).resume_candidate is None
    again.event("A240", BOOT_A240)
    again.event("A210", OFF_A210)
    await sync(again)
    assert not rig.boots


@scenario()
async def test_boot_reports_outside_the_boot_window_are_not_a_boot(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mqtt_mod, "POWER_OUTAGE_BOOT_WINDOW_S", -1.0)
    await previously_on(rig)
    link = Link(rig.server)
    await link.attach()
    link.event("A240", BOOT_A240)
    link.event("A210", OFF_A210)
    await sync(link)
    assert not rig.boots


@scenario()
async def test_opted_out_purifier_is_not_resumed_but_the_snapshot_is_consumed(rig: Rig) -> None:
    dev = await previously_on(rig)
    dev.restore_after_power_loss = False
    link = Link(rig.server)
    await link.attach()
    link.event("A240", BOOT_A240)
    link.event("A210", OFF_A210)
    await sync(link)
    assert not rig.boots and dev.resume_candidate is None


@scenario()
async def test_a_user_command_cancels_a_pending_resume(rig: Rig) -> None:
    dev = await previously_on(rig)
    link = Link(rig.server, simulate=True)
    await link.attach()
    assert dev.resume_candidate is not None
    await rig.server.async_set_plasmawave(DEV, False)
    assert dev.resume_candidate is None
    link.event("A240", BOOT_A240)
    link.event("A210", OFF_A210)
    await sync(link)
    assert not rig.boots


def test_cold_boot_without_a_registered_callback_is_harmless() -> None:
    async def go() -> None:
        server = OpenixMqttServer(None)  # type: ignore[arg-type]
        try:
            link = Link(server)
            await link.attach()
            link.event("A210", {"A02": "1"})
            await settle(lambda: server.devices[DEV].state.power)
            await link.finish()
            again = Link(server)
            await again.attach()
            again.event("A240", BOOT_A240)
            again.event("A210", OFF_A210)
            await sync(again)
            assert server.devices[DEV].resume_candidate is None  # consumed even with nobody listening
        finally:
            await server.async_stop()

    asyncio.run(go())


# ------------------------------------------------------------------ sending commands


@scenario()
async def test_command_to_an_unknown_or_offline_purifier_is_refused(rig: Rig) -> None:
    with pytest.raises(ConnectionError):
        await rig.server.async_send_command("nope", "A02", "1")
    link = Link(rig.server)
    await link.attach()
    await link.finish()
    with pytest.raises(ConnectionError):
        await rig.server.async_send_command(DEV, "A02", "1")


@scenario()
async def test_command_queued_behind_another_notices_a_disconnect_before_sending(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    dev = dev_of(rig)
    await dev.cmd_lock.acquire()
    task = asyncio.create_task(rig.server.async_send_command(DEV, "A02", "1"))
    await asyncio.sleep(0.02)
    dev.connected = False
    dev.cmd_lock.release()
    with pytest.raises(ConnectionError):
        await asyncio.wait_for(task, 2.0)
    assert not link.commands and dev.pending is None


@scenario()
async def test_connection_lost_while_waiting_for_the_write_lock(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    dev = dev_of(rig)
    await dev.write_lock.acquire()
    task = asyncio.create_task(rig.server.async_send_command(DEV, "A02", "1"))
    await settle(lambda: dev.pending is not None)
    dev.writer = None
    dev.write_lock.release()
    with pytest.raises(ConnectionError):
        await asyncio.wait_for(task, 2.0)
    assert dev.pending is None and not link.commands


@scenario()
async def test_failed_write_is_an_offline_error_and_leaves_nothing_pending(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.writer.drain_error = ConnectionResetError("Connection lost")
    with pytest.raises(OpenixCommandError) as err:
        await rig.server.async_set_power(DEV, True)
    assert err.value.reason == "offline"
    assert dev_of(rig).pending is None


@scenario()
async def test_tls_failure_while_sending_is_reported_like_any_other_offline_error(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    link.writer.drain_error = ssl.SSLError("bad record mac")
    with pytest.raises(OpenixCommandError):
        await rig.server.async_set_power(DEV, True)


@scenario()
async def test_unconfirmed_command_times_out_with_false_and_clears_pending(rig: Rig) -> None:
    link = Link(rig.server, simulate=True)
    link.ignore = {"A02"}
    await link.attach()
    assert await rig.server.async_send_command(DEV, "A02", "1", timeout_s=0.05) is False
    assert dev_of(rig).pending is None
    with pytest.raises(OpenixCommandError) as err:
        rig.server.command_timeout_s = 0.05
        await rig.server.async_set_power(DEV, True)
    assert err.value.reason == "not_confirmed"


@scenario()
async def test_commands_to_unknown_purifier_report_why(rig: Rig) -> None:
    for call in (
        rig.server.async_set_power("ghost", True),
        rig.server.async_set_auto("ghost"),
        rig.server.async_set_plasmawave("ghost", True),
        rig.server.async_set_speed("ghost", "high"),
        rig.server.async_restore_snapshot("ghost", PowerOutageSnapshot("auto", "low", False)),
    ):
        with pytest.raises(OpenixCommandError) as err:
            await call
        assert err.value.reason == "unknown_device"


@scenario()
async def test_commands_to_a_dropped_purifier_report_offline(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    await link.finish()
    with pytest.raises(OpenixCommandError) as err:
        await rig.server.async_set_auto(DEV)
    assert err.value.reason == "offline"


# ------------------------------------------------------------------ user-level operations


async def running_purifier(rig: Rig, **attrs: str) -> tuple[Link, OpenixDevice]:
    link = Link(rig.server, simulate=True)
    link.attrs.update(attrs)
    await link.attach()
    link.event("A210", dict(link.attrs))
    dev = dev_of(rig)
    await settle(lambda: dev.state.has_status)
    return link, dev


@scenario()
async def test_plasmawave_and_power_are_single_steps(rig: Rig) -> None:
    link, dev = await running_purifier(rig)
    await rig.server.async_set_plasmawave(DEV, False)
    await rig.server.async_set_power(DEV, True)
    await rig.server.async_set_power(DEV, False)
    assert link.commands == [("A07", "0"), ("A02", "1"), ("A02", "0")]
    assert not dev.state.power and not dev.state.plasmawave


@pytest.mark.parametrize(
    ("start", "speed", "steps"),
    [
        ({"A02": "0", "A03": "01"}, "turbo", [("A02", "1"), ("A03", "02"), ("A04", "05")]),
        ({"A02": "1", "A03": "01"}, "turbo", [("A03", "02"), ("A04", "05")]),
        ({"A02": "1", "A03": "02"}, "medium", [("A04", "02")]),
        ({"A02": "1", "A03": "01"}, "sleep", [("A04", "06")]),  # Sleep is reachable straight from Auto
        ({"A02": "0", "A03": "01"}, "sleep", [("A02", "1"), ("A04", "06")]),
    ],
)
@scenario()
async def test_speed_requests_take_only_the_steps_they_need(
    rig: Rig, start: dict[str, str], speed: str, steps: list[tuple[str, str]]
) -> None:
    link, _dev = await running_purifier(rig, **start)
    before = len(rig.updates)
    await rig.server.async_set_speed(DEV, speed)
    assert link.commands == steps
    assert len(rig.updates) == before + 1  # one coalesced update for the whole operation


@scenario()
async def test_unsupported_speed_is_rejected_before_anything_is_sent(rig: Rig) -> None:
    link, _dev = await running_purifier(rig)
    for bad in ("warp", "off", ""):
        with pytest.raises(OpenixCommandError) as err:
            await rig.server.async_set_speed(DEV, bad)
        assert err.value.reason == "unsupported_speed"
    assert not link.commands


@pytest.mark.parametrize(
    ("start", "steps"),
    [({"A02": "0", "A03": "02"}, [("A02", "1"), ("A03", "01")]), ({"A02": "1", "A03": "02"}, [("A03", "01")])],
)
@scenario()
async def test_auto_powers_on_first_when_needed(rig: Rig, start: dict[str, str], steps: list[tuple[str, str]]) -> None:
    link, _dev = await running_purifier(rig, **start)
    await rig.server.async_set_auto(DEV)
    assert link.commands == steps


@pytest.mark.parametrize(
    ("device", "snapshot", "steps"),
    [
        # already Auto with PlasmaWave on: only the power step is needed
        ({"A03": "01", "A07": "1"}, ("auto", "low", True), [("A02", "1")]),
        # Auto but PlasmaWave must go off
        ({"A03": "01", "A07": "1"}, ("auto", "low", False), [("A02", "1"), ("A07", "0")]),
        # leave Auto for Manual, set the speed, then fix PlasmaWave
        (
            {"A03": "01", "A07": "1"},
            ("manual", "high", False),
            [("A02", "1"), ("A03", "02"), ("A04", "03"), ("A07", "0")],
        ),
        # already Manual: no mode step
        ({"A03": "02", "A07": "1"}, ("manual", "high", True), [("A02", "1"), ("A04", "03")]),
        # Manual with an unusable remembered speed: still gets Manual, but no fan step
        ({"A03": "01", "A07": "1"}, ("manual", "off", True), [("A02", "1"), ("A03", "02")]),
        # back to Auto from Manual
        ({"A03": "02", "A07": "0"}, ("auto", "low", True), [("A02", "1"), ("A03", "01"), ("A07", "1")]),
        # Sleep sets Manual and PlasmaWave itself: nothing after the speed step
        ({"A03": "01", "A07": "1"}, ("manual", "sleep", False), [("A02", "1"), ("A04", "06")]),
    ],
)
@scenario()
async def test_power_outage_restore_replays_only_what_differs(
    rig: Rig, device: dict[str, str], snapshot: tuple[str, str, bool], steps: list[tuple[str, str]]
) -> None:
    link, dev = await running_purifier(rig, A02="0", **device)
    before = len(rig.updates)
    await rig.server.async_restore_snapshot(DEV, PowerOutageSnapshot(*snapshot))
    assert link.commands == steps
    assert len(rig.updates) == before + 1
    assert dev.state.power


@scenario()
async def test_restore_gives_up_with_a_clear_error_when_the_unit_stops_answering(rig: Rig) -> None:
    link, _dev = await running_purifier(rig, A02="0")
    link.ignore = {"A03"}
    rig.server.command_timeout_s = 0.1
    with pytest.raises(OpenixCommandError) as err:
        await rig.server.async_restore_snapshot(DEV, PowerOutageSnapshot("manual", "high", True))
    assert err.value.reason == "not_confirmed"
    assert link.commands == [("A02", "1"), ("A03", "02")]  # stopped at the failing step


@scenario()
async def test_concurrent_operations_on_one_purifier_do_not_interleave(rig: Rig) -> None:
    link, _dev = await running_purifier(rig, A02="0")
    await asyncio.gather(rig.server.async_set_speed(DEV, "high"), rig.server.async_set_plasmawave(DEV, False))
    assert link.commands in (
        [("A02", "1"), ("A03", "02"), ("A04", "03"), ("A07", "0")],
        [("A07", "0"), ("A02", "1"), ("A03", "02"), ("A04", "03")],
    )


# ------------------------------------------------------------------ shutdown


@scenario()
async def test_stopping_the_broker_drops_everyone_and_fails_pending_commands(rig: Rig) -> None:
    link, dev = await running_purifier(rig)
    link.ignore = {"A02"}
    command = asyncio.create_task(rig.server.async_send_command(DEV, "A02", "1", timeout_s=5.0))
    await settle(lambda: dev.pending is not None)
    updates = len(rig.updates)
    await rig.server.async_stop()
    assert await asyncio.wait_for(command, 2.0) is False
    assert not dev.connected and dev.writer is None and dev.link_lost_at is not None
    assert link.writer.closed and link.task.done()
    assert len(rig.updates) > updates and not rig.server._active_tasks
    assert not rig.server.is_running


@scenario()
async def test_stop_survives_a_listener_that_fails_to_finish_closing(rig: Rig) -> None:
    class BrokenListener:
        closed = False

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            raise RuntimeError("socket gone")

    listener = BrokenListener()
    rig.server._server = listener  # type: ignore[assignment]
    assert rig.server.is_running
    await rig.server.async_stop()
    assert listener.closed and not rig.server.is_running
    await rig.server.async_stop()  # and stopping twice is harmless


@scenario()
async def test_close_aborts_a_socket_whose_peer_never_finishes_the_tls_shutdown(
    rig: Rig, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(mqtt_mod, "SOCKET_CLOSE_TIMEOUT_S", 0.05)
    writer = FakeWriter()
    writer.hang_on_close = True
    await OpenixMqttServer._close_writer(writer)  # type: ignore[arg-type]
    assert writer.closed and writer.transport.aborted

    broken = FakeWriter()
    broken.hang_on_close = True
    broken.transport.fail_abort = True
    await OpenixMqttServer._close_writer(broken)  # type: ignore[arg-type]  # even a failing abort is contained


# ------------------------------------------------------------------ real listener lifecycle


def test_starting_twice_keeps_the_same_listener_and_reload_swaps_it() -> None:
    from openix.certs import OpenixCertStore
    from test_servers_e2e import _MemoryStore, _seed_test_server_cert

    async def go() -> None:
        certs = OpenixCertStore(_MemoryStore())
        await certs.async_load()
        _seed_test_server_cert(certs)
        server = OpenixMqttServer(certs, bind_host="127.0.0.1", port=0)
        try:
            await server.async_start()
            first = server._server
            assert first is not None
            await server.async_start()
            assert server._server is first
            await server.async_reload_tls()
            assert server.is_running and server._server is not first
        finally:
            await server.async_stop()
        assert not server.is_running

    asyncio.run(go())


@scenario()
async def test_a_superseded_session_applies_nothing_it_receives_before_its_socket_is_closed(rig: Rig) -> None:
    first = Link(rig.server)
    await first.attach()
    first.writer.reader = None  # a real TLS close takes a while: packets can still come in
    second = Link(rig.server)
    await second.attach()
    dev = dev_of(rig)
    assert dev.writer is second.writer and first.writer.closed
    rig.updates.clear()

    first.event("A210", {"A02": "1", "A03": "02", "A04": "03"})
    await settle(lambda: first.task.done() or dev.state.has_status)

    assert not dev.state.has_status and rig.updates == []
    await asyncio.wait_for(first.task, 2.0)
    assert dev.writer is second.writer and dev.connected
    await sync(second)


# ------------------------------------------------------------------ removing a purifier


@scenario()
async def test_removing_a_connected_purifier_closes_its_session_without_a_last_update(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    dev = dev_of(rig)
    rig.updates.clear()

    # Already received, but not yet processed when the purifier is removed
    link.event("A210", {"A02": "1", "A03": "02", "A04": "03"})
    await rig.server.async_remove_device(DEV)
    await asyncio.wait_for(link.task, 2.0)

    assert link.writer.closed and DEV not in rig.server.devices
    assert not dev.connected and dev.writer is None
    assert rig.updates == [] and not dev.state.has_status


@scenario()
async def test_removing_a_purifier_ends_its_running_command_without_an_update(rig: Rig) -> None:
    link = Link(rig.server, simulate=True)
    await link.attach()
    link.ignore = {"A03"}
    dev = dev_of(rig)
    # Power on is confirmed and its update held back; the mode change then stays unanswered
    command = asyncio.create_task(rig.server.async_set_auto(DEV))
    await settle(lambda: dev.update_held and dev.pending is not None and dev.pending.attr_key == "A03")
    rig.updates.clear()

    await rig.server.async_remove_device(DEV)
    with pytest.raises(OpenixCommandError):
        await asyncio.wait_for(command, 2.0)
    assert rig.updates == []


@scenario()
async def test_removing_an_unknown_or_disconnected_purifier_is_harmless(rig: Rig) -> None:
    await rig.server.async_remove_device("nobody")
    link = Link(rig.server)
    await link.attach()
    await link.finish()
    await rig.server.async_remove_device(DEV)
    assert rig.server.devices == {}
