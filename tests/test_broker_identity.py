"""Broker identity binding: which mTLS connection may speak for which purifier.

Every Local Device CA certificate names one purifier in its CN (`openix-<12 hex mac>`,
see `certs.mint_purifier_credentials`). The broker must bind a session only to the purifier
that certificate belongs to, and create new purifiers only while new devices are allowed
(the pairing window in Home Assistant). Sessions are driven in memory like
`test_broker_edges.py`.
"""

from __future__ import annotations

import asyncio
import json
import logging

import pytest
from stream_helpers import DEV, FakeSSL, Link, control_topic, settle
from test_broker_edges import SUBACK, Rig, dev_of, scenario, sync

from openix.certs import certificate_fingerprint
from openix.mqtt_server import _extract_peer_fingerprint
from openix.protocol import build_mqtt_publish

OTHER_CN = "openix-112233445566"
OWN_MAC = "AA:BB:CC:11:22:33"


async def ended(link: Link) -> None:
    """The broker closed this session on its own."""
    await asyncio.wait_for(asyncio.shield(link.task), 2.0)
    assert link.writer.closed


# ------------------------------------------------------------------ impersonation (bug 1)


@scenario()
async def test_certificate_of_another_purifier_cannot_take_over_a_connected_device(rig: Rig) -> None:
    owner = Link(rig.server)
    await owner.attach()
    dev = dev_of(rig)

    intruder = Link(rig.server, cn=OTHER_CN, peer=("10.0.0.66", 4000))
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    await ended(intruder)

    # The legitimate session is untouched: still bound, still open, same identity
    assert dev.writer is owner.writer and dev.connected and not owner.writer.closed
    assert (dev.mac_hint, dev.client_cn, dev.peer_ip) == (OWN_MAC, "openix-aabbcc112233", "10.0.0.5")
    await sync(owner)


@scenario()
async def test_rejected_takeover_leaves_the_owners_pending_command_alone(rig: Rig) -> None:
    owner = Link(rig.server, simulate=True)
    await owner.attach()
    owner.ignore = {"A02"}  # stay silent so the command stays pending
    dev = dev_of(rig)
    command = asyncio.create_task(rig.server.async_send_command(DEV, "A02", "1", timeout_s=5.0))
    await settle(lambda: dev.pending is not None)

    intruder = Link(rig.server, cn=OTHER_CN)
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    await ended(intruder)

    assert not command.done() and dev.pending is not None
    owner.event("A210", {**owner.attrs, "A02": "1"})
    assert await asyncio.wait_for(command, 2.0) is True


@scenario()
async def test_certificate_of_another_purifier_cannot_publish_as_a_known_device(rig: Rig) -> None:
    owner = Link(rig.server)
    await owner.attach()
    owner.event("A210", {"A02": "1", "A03": "02", "A04": "03"})
    await sync(owner)
    dev = dev_of(rig)

    intruder = Link(rig.server, cn=OTHER_CN)
    await intruder.connect()
    intruder.event("A210", {"A02": "0", "A03": "01", "A04": "01"})
    await ended(intruder)

    assert dev.state.power  # the forged "off" report never landed
    assert dev.writer is owner.writer and dev.connected


@scenario()
async def test_takeover_is_refused_even_while_the_owner_is_offline(rig: Rig) -> None:
    owner = Link(rig.server)
    await owner.attach()
    await owner.finish()
    dev = dev_of(rig)
    await settle(lambda: not dev.connected)

    intruder = Link(rig.server, cn=OTHER_CN)
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    await ended(intruder)
    assert not dev.connected and dev.mac_hint == OWN_MAC


@pytest.mark.parametrize("cn", [None, "rogue-client", "openix-c545-spare"])
@scenario()
async def test_certificate_without_a_purifier_mac_binds_nothing(rig: Rig, cn: str | None) -> None:
    link = Link(rig.server, cn=cn)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)
    assert not rig.server.devices and not rig.new


@scenario()
async def test_stored_mac_is_compared_without_regard_to_case_or_separators(rig: Rig) -> None:
    # The device registry stores MACs as `aa:bb:...`; `__init__.py` upper-cases them
    rig.server.seed_device(DEV, mac_hint="aa:bb:cc:11:22:33")
    link = Link(rig.server)
    await link.attach()
    assert dev_of(rig).connected and dev_of(rig).writer is link.writer


@scenario()
async def test_known_device_without_a_stored_mac_adopts_the_first_certificate(rig: Rig) -> None:
    # Upgrade path: a purifier saved before the MAC was recorded is trusted on first use
    rig.server.seed_device(DEV)
    owner = Link(rig.server)
    await owner.attach()
    dev = dev_of(rig)
    assert dev.mac_hint == OWN_MAC and dev.connected
    assert rig.updates and rig.updates[-1].mac_hint == OWN_MAC  # the hub sees it and persists it

    intruder = Link(rig.server, cn=OTHER_CN)
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    await ended(intruder)
    assert dev.writer is owner.writer and dev.mac_hint == OWN_MAC


@scenario()
async def test_first_use_adoption_never_displaces_a_live_session(rig: Rig) -> None:
    # A known purifier without a stored MAC whose live session has no certificate MAC
    # (e.g. bound before this check existed): a newcomer must not take it over by "adopting".
    rig.server.seed_device(DEV)
    dev = dev_of(rig)
    live = Link(rig.server)
    await live.attach()
    dev.mac_hint = ""  # model the pre-upgrade live session: connected, nothing stored yet

    newcomer = Link(rig.server, cn=OTHER_CN)
    await newcomer.connect()
    assert await newcomer.subscribe() == [0x80]
    await ended(newcomer)
    assert dev.writer is live.writer and dev.connected and not live.writer.closed
    assert dev.mac_hint == ""


@scenario()
async def test_a_record_without_a_stored_mac_does_not_adopt_a_mac_another_purifier_has(rig: Rig) -> None:
    # The same purifier under another id (paired twice with an older version) owns this MAC
    rig.server.seed_device("AABBCC112233_other", mac_hint=OWN_MAC)
    rig.server.seed_device(DEV)
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)
    assert dev_of(rig).mac_hint == "" and not dev_of(rig).connected


# ------------------------------------------------------------------ rogue devices (bug 6)


@scenario(allow_new_device=lambda mac: False)
async def test_unknown_purifier_is_not_created_while_new_devices_are_not_allowed(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)
    assert not rig.server.devices and not rig.new and not rig.pairing


@scenario(allow_new_device=lambda mac: False)
async def test_unknown_purifier_cannot_create_itself_by_publishing_either(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    link.event("A100", None)
    await ended(link)
    assert not rig.server.devices and not rig.new


@scenario(allow_new_device=lambda mac: False)
async def test_known_purifier_reconnects_while_new_devices_are_not_allowed(rig: Rig) -> None:
    rig.server.seed_device(DEV, mac_hint=OWN_MAC)
    link = Link(rig.server)
    await link.attach()
    assert dev_of(rig).connected and not rig.new


def test_new_device_gate_is_asked_with_the_certificates_mac() -> None:
    asked: list[str] = []

    def issued_in_this_window(mac: str) -> bool:
        asked.append(mac)
        return mac == OWN_MAC

    @scenario(allow_new_device=issued_in_this_window)
    async def run(rig: Rig) -> None:
        other = Link(rig.server, cn=OTHER_CN, dev_id="112233445566_other")
        await other.connect()
        assert await other.subscribe() == [0x80]
        await ended(other)
        own = Link(rig.server)
        await own.attach()
        assert set(rig.server.devices) == {DEV}
        assert asked == ["11:22:33:44:55:66", OWN_MAC]

    run()


def test_new_devices_follow_the_callback_at_the_moment_of_binding() -> None:
    window = {"open": True}

    @scenario(allow_new_device=lambda mac: window["open"])
    async def run(rig: Rig) -> None:
        first = Link(rig.server)
        await first.attach()
        assert rig.new == [dev_of(rig)]
        window["open"] = False
        late = Link(rig.server, cn=OTHER_CN, dev_id="112233445566_late")
        await late.connect()
        assert await late.subscribe() == [0x80]
        await ended(late)
        assert set(rig.server.devices) == {DEV}

    run()


@pytest.mark.parametrize(
    "dev_id",
    [
        pytest.param("has space", id="space"),
        pytest.param("x" * 65, id="too-long"),
        pytest.param("caf\u00e9", id="non-ascii"),
        pytest.param("-leading-dash", id="leading-punctuation"),
    ],
)
@scenario()
async def test_malformed_device_id_is_refused(rig: Rig, dev_id: str) -> None:
    link = Link(rig.server, dev_id=dev_id)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)
    assert not rig.server.devices and not rig.new


@pytest.mark.parametrize("dev_id", [12345, ["AABBCC112233_edge"], {"x": 1}, True])
@scenario()
async def test_non_string_device_id_in_a_report_is_refused_not_coerced(rig: Rig, dev_id: object) -> None:
    link = Link(rig.server)
    await link.connect()
    payload = json.dumps(
        {"header": {"deviceId": dev_id}, "values": {"apiNo": "A100", "deviceGroup": "Air01", "modelId": "C545"}}
    ).encode()
    link.send(build_mqtt_publish(f"Winix/Conn/Air01/C545/{dev_id}", payload, qos=0))
    await ended(link)
    assert not rig.server.devices and not rig.new


@pytest.mark.parametrize("dev_id", ["dev1", "D", "AABBCC112233_edge", "aabbccddeeff_new", "a.b:c-d_e"])
@scenario()
async def test_wellformed_device_ids_bind(rig: Rig, dev_id: str) -> None:
    link = Link(rig.server, dev_id=dev_id)
    await link.attach()
    assert dev_of(rig, dev_id).connected


# ------------------------------------------------------------------ one purifier per connection


@scenario()
async def test_a_bound_session_cannot_subscribe_for_a_second_purifier(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    assert await link.subscribe((control_topic("AABBCC112233_second"), 1)) == [0x80]
    await ended(link)
    assert set(rig.server.devices) == {DEV} and len(rig.new) == 1


@scenario()
async def test_resubscribing_to_its_own_purifier_is_fine(rig: Rig) -> None:
    link = Link(rig.server)
    await link.attach()
    assert await link.subscribe() == [1]
    await sync(link)
    assert dev_of(rig).writer is link.writer and not link.writer.closed


@scenario()
async def test_a_session_bound_by_a_report_ignores_reports_for_another_purifier(rig: Rig) -> None:
    link = Link(rig.server)
    await link.connect()
    link.event("A100", None)  # binds DEV without a subscription
    await sync(link)
    link.event("A210", {"A02": "1", "A03": "02"}, dev_id="AABBCC112233_second")
    await sync(link)
    assert set(rig.server.devices) == {DEV}
    assert not dev_of(rig).state.has_status  # the other purifier's report was not applied to DEV


# ------------------------------------------------------------------ logging


@scenario()
async def test_refusal_is_logged_once_with_peer_certificate_and_requested_id(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    owner = Link(rig.server)
    await owner.attach()
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="openix.mqtt_server"):
        intruder = Link(rig.server, cn=OTHER_CN, peer=("10.0.0.66", 4000))
        await intruder.connect()
        await intruder.subscribe()
        await ended(intruder)
    warnings = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warnings) == 1
    text = warnings[0].getMessage()
    assert "10.0.0.66" in text and repr(OTHER_CN) in text and repr(DEV) in text
    assert len(intruder.packets(SUBACK)) == 1


# ------------------------------------------------------------------ which certificate was used


@scenario()
async def test_an_authorized_bind_reports_the_certificate_before_the_purifier_is_announced(rig: Rig) -> None:
    calls: list[tuple[str, ...]] = []
    rig.server._on_certificate_bound = lambda *args: calls.append(args)
    rig.server._on_device_new = lambda dev: calls.append(("new", dev.device_id))

    link = Link(rig.server, der=b"the certificate")
    await link.attach()

    assert calls == [(DEV, OWN_MAC, certificate_fingerprint(b"the certificate")), ("new", DEV)]


@scenario()
async def test_a_refused_bind_reports_no_certificate(rig: Rig) -> None:
    await Link(rig.server).attach()
    calls: list[tuple[str, ...]] = []
    rig.server._on_certificate_bound = lambda *args: calls.append(args)

    intruder = Link(rig.server, cn=OTHER_CN)
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    assert calls == []


@pytest.mark.parametrize("der", [None, b""])
@scenario()
async def test_a_certificate_that_cannot_be_read_is_not_reported(rig: Rig, der: bytes | None) -> None:
    calls: list[tuple[str, ...]] = []
    rig.server._on_certificate_bound = lambda *args: calls.append(args)
    await Link(rig.server, der=der).attach()
    assert calls == []


@pytest.mark.parametrize("ssl_obj", [None, FakeSSL(ValueError("handshake gone")), FakeSSL({}, "text")])
def test_the_certificate_fingerprint_is_extracted_defensively(ssl_obj: object) -> None:
    assert _extract_peer_fingerprint(ssl_obj) == ""


# ------------------------------------------------------------------ certificates the hub refuses


@scenario()
async def test_a_valid_certificate_with_another_fingerprint_is_refused_for_a_known_purifier(rig: Rig) -> None:
    good = certificate_fingerprint(b"good")
    asked: list[tuple[str, str, str]] = []
    refused: list[tuple[str, bool]] = []

    def check(device_id: str, mac: str, fingerprint: str) -> str | None:
        asked.append((device_id, mac, fingerprint))
        return None if fingerprint == good else "not the recorded one"

    rig.server._check_certificate = check
    rig.server._on_certificate_refused = lambda dev: refused.append((dev.device_id, dev.connected))
    owner = Link(rig.server, der=b"good")
    await owner.attach()
    dev = dev_of(rig)

    intruder = Link(rig.server, der=b"other", peer=("10.0.0.66", 4000))
    await intruder.connect()
    assert await intruder.subscribe() == [0x80]
    await ended(intruder)
    reporter = Link(rig.server, der=b"other")
    await reporter.connect()
    reporter.event("A210", {"A02": "0"})
    await ended(reporter)

    assert dev.writer is owner.writer and dev.connected and dev.peer_ip == "10.0.0.5"
    assert asked[1] == (DEV, OWN_MAC, certificate_fingerprint(b"other"))
    assert refused == [(DEV, True), (DEV, True)]
    await sync(owner)


@scenario()
async def test_a_refused_certificate_creates_no_purifier_and_reports_none(rig: Rig) -> None:
    refused: list[object] = []
    rig.server._check_certificate = lambda *_args: "no"
    rig.server._on_certificate_refused = refused.append
    link = Link(rig.server)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)
    assert not rig.server.devices and not rig.new and refused == []


@pytest.mark.parametrize("der", [None, b""])
@scenario()
async def test_a_certificate_that_cannot_be_read_is_left_to_the_check(rig: Rig, der: bytes | None) -> None:
    rig.server._check_certificate = lambda _dev, _mac, fingerprint: None if fingerprint else "unreadable"
    link = Link(rig.server, der=der)
    await link.connect()
    assert await link.subscribe() == [0x80]
    await ended(link)


@scenario()
async def test_a_purifier_that_keeps_retrying_is_warned_about_once_until_it_gets_in(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    allowed = False
    rig.server._check_certificate = lambda *_args: None if allowed else "not the recorded one"
    rig.server.seed_device(DEV, mac_hint=OWN_MAC)

    async def attempt() -> None:
        link = Link(rig.server)
        await link.connect()
        await link.subscribe()
        if allowed:
            await link.finish()
        else:
            await ended(link)

    def levels() -> list[int]:
        return [r.levelno for r in caplog.records if "Refused purifier session" in r.getMessage()]

    with caplog.at_level(logging.DEBUG, logger="openix.mqtt_server"):
        for _ in range(3):
            await attempt()
        assert levels() == [logging.WARNING, logging.DEBUG, logging.DEBUG]
        other = Link(rig.server, cn=OTHER_CN)  # another certificate gets its own warning
        await other.connect()
        await other.subscribe()
        assert levels()[-1] == logging.WARNING
        allowed = True
        await attempt()
        allowed = False
        await attempt()
        assert levels()[-1] == logging.WARNING


@scenario(allow_new_device=lambda mac: False)
async def test_inventing_device_ids_does_not_bring_the_refusal_warning_back(
    rig: Rig, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.WARNING, logger="openix.mqtt_server"):
        for n in range(4):
            link = Link(rig.server, dev_id=f"AABBCC112233_{n}")
            await link.connect()
            await link.subscribe()
            await ended(link)
    assert len([r for r in caplog.records if "Refused purifier session" in r.getMessage()]) == 1
