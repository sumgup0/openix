"""Runtime behaviour: setup errors, log noise, the renewal loop and event-loop hygiene."""

from __future__ import annotations

import asyncio
import logging
import socket
import threading

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant

from custom_components.openix import hub as hub_module
from custom_components.openix.certs import OpenixCertStore

from openix_harness import DEVICE_ID, FakePurifier, wait_for

OPENIX_LOGGER = "custom_components.openix"


def _noisy(caplog: pytest.LogCaptureFixture, start: int = 0) -> list[logging.LogRecord]:
    return [r for r in caplog.records[start:] if r.levelno >= logging.INFO and "openix" in r.name]


async def test_a_busy_port_is_a_retryable_setup_problem_with_a_readable_reason(
    hass: HomeAssistant, config_entry, ports
) -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", ports[0]))
    blocker.listen(1)
    try:
        await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
        assert config_entry.state is ConfigEntryState.SETUP_RETRY
        assert str(ports[0]) in str(config_entry.reason)
        assert "retry" in str(config_entry.reason).lower()
    finally:
        blocker.close()


async def test_a_dropped_purifier_is_logged_once_and_so_is_its_return(
    hass: HomeAssistant, online, entities, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.INFO, logger=OPENIX_LOGGER)
    purifier: FakePurifier = await online(A02="1", A03="02", A04="03")
    connected_id = entities.id("binary_sensor", "connected")

    mark = len(caplog.records)
    await purifier.drop()
    await wait_for(lambda: hass.states.get(connected_id).state == "off")
    await hass.async_block_till_done()
    drops = _noisy(caplog, mark)
    assert len(drops) == 1, [r.getMessage() for r in drops]
    assert "disconnected" in drops[0].getMessage()

    mark = len(caplog.records)
    await purifier.connect()
    await wait_for(lambda: hass.states.get(connected_id).state == "on")
    await hass.async_block_till_done()
    returns = _noisy(caplog, mark)
    assert len(returns) == 1, [r.getMessage() for r in returns]
    assert "subscribed" in returns[0].getMessage()


async def test_renewal_outage_logs_one_warning_and_one_recovery_and_keeps_retrying(
    hass: HomeAssistant, hub, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.DEBUG, logger=OPENIX_LOGGER)
    calls = {"n": 0, "fail": True}

    async def _renew(self, *_a, **_kw):
        calls["n"] += 1
        if calls["fail"]:
            raise OSError("relay unreachable")
        return False

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _renew)
    monkeypatch.setattr(hub_module, "CERT_CHECK_INTERVAL_S", 0.05)
    monkeypatch.setattr(hub_module, "CERT_RETRY_INTERVAL_S", 0.05)
    # Restart the loop so it uses the short intervals
    hub._renewal_task.cancel()
    await asyncio.gather(hub._renewal_task, return_exceptions=True)
    hub._renewal_task = asyncio.create_task(hub._renewal_loop())

    await wait_for(lambda: calls["n"] >= 4, message="four failed attempts")
    warnings = [r for r in caplog.records if r.levelno == logging.WARNING and "check failed" in r.getMessage()]
    assert len(warnings) == 1, [r.getMessage() for r in caplog.records]
    assert hub.renewal_failures >= 4
    assert hub.last_renewal_error == "relay unreachable"

    calls["fail"] = False
    await wait_for(lambda: hub.renewal_failures == 0, message="recovery")
    await asyncio.sleep(0.2)  # several more successful rounds must stay silent
    recovered = [r for r in caplog.records if "working again" in r.getMessage()]
    assert len(recovered) == 1 and recovered[0].levelno == logging.INFO
    assert len([r for r in caplog.records if r.levelno == logging.WARNING and "check failed" in r.getMessage()]) == 1
    assert hub.last_renewal_error is None


async def test_a_broker_that_went_down_is_started_again_once_its_port_is_free(
    hass: HomeAssistant, hub, ports, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def _nothing_due(self, *_a, **_kw):
        return False

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _nothing_due)
    monkeypatch.setattr(hub_module, "CERT_CHECK_INTERVAL_S", 0.05)
    monkeypatch.setattr(hub_module, "BROKER_RESTART_RETRY_S", 0.05)
    await hub.mqtt_server.async_stop()
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("0.0.0.0", ports[0]))
    blocker.listen(1)
    try:
        hub._renewal_task.cancel()
        await asyncio.gather(hub._renewal_task, return_exceptions=True)
        hub._renewal_task = asyncio.create_task(hub._renewal_loop())
        await wait_for(lambda: hub.broker_error is not None, message="failed restart")
        down_since = hub._broker_down_since
        await asyncio.sleep(0.2)  # several more failed attempts
        assert hub._broker_down_since == down_since, "the outage is timed from its start"
        assert not hub.mqtt_server.is_running
    finally:
        blocker.close()

    await wait_for(lambda: hub.mqtt_server.is_running, message="broker back")
    await wait_for(lambda: hub.broker_error is None, message="outage cleared")
    failures = [r for r in caplog.records if r.levelno == logging.WARNING and "check failed" in r.getMessage()]
    assert len(failures) == 1


async def test_dns_check_probes_the_network_off_the_event_loop(
    hass: HomeAssistant, socket_enabled, monkeypatch: pytest.MonkeyPatch
) -> None:
    loop_thread = threading.get_ident()
    seen: dict[str, int] = {}

    def _local_ip() -> str:
        seen["local"] = threading.get_ident()
        return "192.168.1.60"

    def _gateway() -> str:
        seen["gateway"] = threading.get_ident()
        return ""

    monkeypatch.setattr(hub_module, "detect_local_ipv4", _local_ip)
    monkeypatch.setattr(hub_module, "detect_default_gateway_ipv4", _gateway)
    result = await hub_module.async_check_dns("localhost")

    assert result.expected_ip == "192.168.1.60"
    assert set(seen) == {"local", "gateway"}
    assert loop_thread not in seen.values()


async def test_a_purifier_that_goes_silent_is_logged_once_when_its_session_times_out(
    hass: HomeAssistant, hub, purifier, entities, caplog: pytest.LogCaptureFixture, monkeypatch
) -> None:
    from custom_components.openix import mqtt_server

    monkeypatch.setattr(mqtt_server, "MAX_CLIENT_IDLE_TIMEOUT_S", 0.5)
    caplog.set_level(logging.INFO, logger=OPENIX_LOGGER)
    await hub.async_start_pairing()  # a new purifier only joins when paired in the window
    await purifier.provision(hub.auth_port)
    await purifier.connect()
    await purifier.report(A02="1", A03="02", A04="03")
    await wait_for(lambda: hub.devices[DEVICE_ID].has_status, message="first A210")
    await hub.async_stop_pairing()
    connected_id = entities.id("binary_sensor", "connected")

    mark = len(caplog.records)
    await wait_for(lambda: hass.states.get(connected_id).state == "off", message="timeout")
    await hass.async_block_till_done()
    drops = _noisy(caplog, mark)
    assert len(drops) == 1, [r.getMessage() for r in drops]
    assert "disconnected" in drops[0].getMessage() and "timed out" in drops[0].getMessage()
