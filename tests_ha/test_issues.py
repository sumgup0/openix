"""Repair issues: only for real, lasting problems; gone again as soon as the problem is."""

from __future__ import annotations

from datetime import timedelta
import socket
import time
from unittest.mock import patch

import pytest

from homeassistant.config_entries import ConfigEntryState
from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir
from homeassistant.util import dt as dt_util

from pytest_homeassistant.common import async_fire_time_changed

from custom_components.openix import issues
from custom_components.openix.acme import CertProvisionError
from custom_components.openix.certs import CertStatus, OpenixCertStore
from custom_components.openix.const import CERT_MODE_MANUAL, DOMAIN

from openix_harness import wait_for


def _open_issues(hass: HomeAssistant) -> set[str]:
    return {
        issue_id
        for (domain, issue_id) in ir.async_get(hass).issues
        if domain == DOMAIN
    }


def _status(mode: str = "relay", days: int | None = 30, valid: bool = True) -> CertStatus:
    return CertStatus(
        mode=mode,
        hostname="h",
        valid=valid,
        not_after=None,
        days_remaining=days if valid else None,
        needs_renewal=False,
        error=None if valid else "broken",
    )


@pytest.fixture
def cert_status(monkeypatch: pytest.MonkeyPatch):
    """Let a test choose what the certificate store reports."""
    current = {"status": _status()}
    monkeypatch.setattr(OpenixCertStore, "get_status", lambda self: current["status"])
    return lambda **kw: current.__setitem__("status", _status(**kw))


@pytest.fixture
def failing_renewal(monkeypatch: pytest.MonkeyPatch):
    state = {"fail": True}

    async def _renew(self, *_a, **_kw):
        if state["fail"]:
            raise CertProvisionError("relay unreachable")
        return False

    monkeypatch.setattr(OpenixCertStore, "async_renew_if_needed", _renew)
    return state


async def _renew_and_ignore_errors(hub) -> None:
    try:
        await hub.async_renew_certificate()
    except CertProvisionError:
        pass


async def test_a_healthy_installation_has_no_issues(hass: HomeAssistant, hub, online) -> None:
    await online(A02="1", A03="02", A04="03")
    assert _open_issues(hass) == set()


async def test_failing_renewal_with_plenty_of_certificate_left_is_not_an_issue(
    hass: HomeAssistant, hub, cert_status, failing_renewal
) -> None:
    cert_status(days=30)
    for _ in range(4):
        await _renew_and_ignore_errors(hub)
    assert hub.renewal_failures == 4
    assert _open_issues(hass) == set()


async def test_certificate_issue_needs_repeated_failures_and_little_time_left_and_clears_itself(
    hass: HomeAssistant, hub, cert_status, failing_renewal
) -> None:
    cert_status(days=5)
    await _renew_and_ignore_errors(hub)
    assert _open_issues(hass) == set(), "one failure may be a blip"

    await _renew_and_ignore_errors(hub)
    assert _open_issues(hass) == {issues.ISSUE_CERTIFICATE_EXPIRING}
    issue = ir.async_get(hass).async_get_issue(DOMAIN, issues.ISSUE_CERTIFICATE_EXPIRING)
    assert issue.translation_placeholders["days"] == "5"
    assert issue.translation_placeholders["error"] == "relay unreachable"
    assert not issue.is_fixable

    failing_renewal["fail"] = False
    await hub.async_renew_certificate()
    assert hub.renewal_failures == 0
    assert _open_issues(hass) == set()


async def test_an_expired_certificate_after_repeated_failures_is_an_issue(
    hass: HomeAssistant, hub, cert_status, failing_renewal
) -> None:
    cert_status(valid=False)
    await _renew_and_ignore_errors(hub)
    await _renew_and_ignore_errors(hub)
    assert _open_issues(hass) == {issues.ISSUE_CERTIFICATE_EXPIRING}


async def test_manual_certificates_are_flagged_two_weeks_ahead_and_clear_when_replaced(
    hass: HomeAssistant, hub, cert_status
) -> None:
    cert_status(mode=CERT_MODE_MANUAL, days=30)
    hub._update_issues()
    assert _open_issues(hass) == set()

    cert_status(mode=CERT_MODE_MANUAL, days=14)
    hub._update_issues()
    assert _open_issues(hass) == {issues.ISSUE_CERTIFICATE_EXPIRING_MANUAL}

    cert_status(mode=CERT_MODE_MANUAL, days=300)
    hub._update_issues()
    assert _open_issues(hass) == set()


async def test_switching_certificate_mode_replaces_the_issue_that_no_longer_applies(
    hass: HomeAssistant, hub, cert_status
) -> None:
    cert_status(mode=CERT_MODE_MANUAL, days=3)
    hub._update_issues()
    assert _open_issues(hass) == {issues.ISSUE_CERTIFICATE_EXPIRING_MANUAL}
    cert_status(mode="relay", days=30)
    hub._update_issues()
    assert _open_issues(hass) == set()


async def test_broker_issue_appears_only_after_two_minutes_down_and_clears_when_back(
    hass: HomeAssistant, hub
) -> None:
    hub._broker_down_since = time.monotonic() - 30
    hub.broker_error = "address already in use"
    hub._update_issues()
    assert _open_issues(hass) == set()

    hub._broker_down_since = time.monotonic() - 130
    hub._update_issues()
    assert _open_issues(hass) == {issues.ISSUE_BROKER_NOT_RUNNING}
    issue = ir.async_get(hass).async_get_issue(DOMAIN, issues.ISSUE_BROKER_NOT_RUNNING)
    assert issue.translation_placeholders == {
        "port": str(hub.mqtt_port),
        "error": "address already in use",
    }

    hub._broker_down_since = None
    hub._update_issues()
    assert _open_issues(hass) == set()


async def test_a_port_that_stays_taken_becomes_an_issue_and_everything_recovers_when_freed(
    hass: HomeAssistant, config_entry, ports
) -> None:
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.bind(("0.0.0.0", ports[0]))
    blocker.listen(1)
    try:
        await hass.config_entries.async_setup(config_entry.entry_id)
        await hass.async_block_till_done()
        assert config_entry.state is ConfigEntryState.SETUP_RETRY
        assert _open_issues(hass) == set(), "the first failure is not an issue yet"

        # ...but a port that is still taken minutes later is
        hass.data[issues._FIRST_START_FAILURE_KEY] -= 200
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=10))
        await wait_for(
            lambda: _open_issues(hass) == {issues.ISSUE_BROKER_NOT_RUNNING},
            timeout_s=10,
            message="broker issue",
        )
        await hass.async_block_till_done()
        assert config_entry.state is ConfigEntryState.SETUP_RETRY
    finally:
        blocker.close()

    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(minutes=30))
    await wait_for(lambda: config_entry.state is ConfigEntryState.LOADED, timeout_s=10)
    await hass.async_block_till_done()
    assert _open_issues(hass) == set()
    assert issues._FIRST_START_FAILURE_KEY not in hass.data


async def test_removing_the_integration_removes_its_issues(
    hass: HomeAssistant, hub, config_entry
) -> None:
    hub._broker_down_since = time.monotonic() - 500
    hub._update_issues()
    assert _open_issues(hass) == {issues.ISSUE_BROKER_NOT_RUNNING}
    await hass.config_entries.async_remove(config_entry.entry_id)
    await hass.async_block_till_done()
    assert _open_issues(hass) == set()
