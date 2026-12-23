"""Repair issues for problems the user can act on.

An issue is raised only for a condition that persists (never for one that fixes itself) and
is removed again as soon as the condition is gone.
"""

from __future__ import annotations

import time
from collections.abc import Collection

from homeassistant.core import HomeAssistant
from homeassistant.helpers import issue_registry as ir

from .certs import CertStatus
from .const import (
    CERT_MODE_MANUAL,
    DOMAIN,
    ISSUE_BROKER_DOWN_AFTER_S,
    ISSUE_CERT_EXPIRING_DAYS,
    ISSUE_MANUAL_CERT_EXPIRING_DAYS,
    ISSUE_RENEWAL_FAILURES,
)

ISSUE_CERTIFICATE_EXPIRING = "certificate_expiring"
ISSUE_CERTIFICATE_EXPIRING_MANUAL = "certificate_expiring_manual"
ISSUE_BROKER_NOT_RUNNING = "broker_not_running"
ISSUE_SECOND_ADDRESS = "pairing_second_address"
# One per purifier: this prefix plus the device id
_REFUSED_PREFIX = "purifier_refused_"
ALL_ISSUES = (
    ISSUE_CERTIFICATE_EXPIRING,
    ISSUE_CERTIFICATE_EXPIRING_MANUAL,
    ISSUE_BROKER_NOT_RUNNING,
    ISSUE_SECOND_ADDRESS,
)
# Any device on the network can add to that list, so the text shows only so many
_MAX_LISTED_PURIFIERS = 5

# hass.data key: when the hub first failed to start (setup retries run without a hub)
_FIRST_START_FAILURE_KEY = f"{DOMAIN}_first_start_failure"


def async_update_certificate_issue(
    hass: HomeAssistant,
    status: CertStatus,
    *,
    renewal_failures: int,
    last_error: str | None,
) -> None:
    """Raise or clear the certificate issue that matches the certificate mode.

    Automatic modes: only when the certificate runs out within a week AND renewal keeps
    failing. Manual mode cannot renew itself, so it is flagged two weeks ahead.
    """
    days_left = status.days_remaining if status.valid else 0
    manual = status.mode == CERT_MODE_MANUAL
    if manual:
        due = days_left is not None and days_left <= ISSUE_MANUAL_CERT_EXPIRING_DAYS
    else:
        due = (
            renewal_failures >= ISSUE_RENEWAL_FAILURES
            and days_left is not None
            and days_left <= ISSUE_CERT_EXPIRING_DAYS
        )

    wanted = (
        (ISSUE_CERTIFICATE_EXPIRING_MANUAL if manual else ISSUE_CERTIFICATE_EXPIRING)
        if due
        else None
    )
    for issue_id in (ISSUE_CERTIFICATE_EXPIRING, ISSUE_CERTIFICATE_EXPIRING_MANUAL):
        if issue_id != wanted:
            ir.async_delete_issue(hass, DOMAIN, issue_id)
    if wanted is None:
        return
    ir.async_create_issue(
        hass,
        DOMAIN,
        wanted,
        is_fixable=False,
        severity=ir.IssueSeverity.ERROR if days_left == 0 else ir.IssueSeverity.WARNING,
        translation_key=wanted,
        translation_placeholders={
            "days": str(days_left),
            "error": last_error or "unknown",
        },
    )


def async_update_broker_issue(
    hass: HomeAssistant, *, port: int, down_since: float | None, error: str | None
) -> None:
    """Raise the broker issue once the local broker has been down for a while, else clear it."""
    if down_since is None:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_BROKER_NOT_RUNNING)
        return
    if time.monotonic() - down_since < ISSUE_BROKER_DOWN_AFTER_S:
        return
    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_BROKER_NOT_RUNNING,
        is_fixable=False,
        severity=ir.IssueSeverity.ERROR,
        translation_key=ISSUE_BROKER_NOT_RUNNING,
        translation_placeholders={"port": str(port), "error": error or "unknown"},
    )


def async_update_second_address_issue(hass: HomeAssistant, macs: Collection[str]) -> None:
    """Raise the issue for MACs that two addresses wanted a certificate for, or clear it.

    One issue for all of them: with one each, a hostile device could fill the repairs page.
    """
    if not macs:
        ir.async_delete_issue(hass, DOMAIN, ISSUE_SECOND_ADDRESS)
        return
    listed = ", ".join(mac[-4:] for mac in list(macs)[:_MAX_LISTED_PURIFIERS])
    ir.async_create_issue(
        hass,
        DOMAIN,
        ISSUE_SECOND_ADDRESS,
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING,
        translation_key=ISSUE_SECOND_ADDRESS,
        translation_placeholders={
            "purifiers": listed + (", ..." if len(macs) > _MAX_LISTED_PURIFIERS else "")
        },
    )


def async_raise_refused_issue(
    hass: HomeAssistant, device_id: str, *, name: str, connected: bool
) -> None:
    """Somebody was refused as this purifier because of the certificate they used.

    When it is offline, that is most likely the purifier itself. When it is connected, one of
    the two is not the real purifier, and Openix cannot tell which.
    """
    key = "purifier_identity_used" if connected else "purifier_certificate_refused"
    ir.async_create_issue(
        hass,
        DOMAIN,
        _REFUSED_PREFIX + device_id,
        is_fixable=False,
        severity=ir.IssueSeverity.WARNING,
        translation_key=key,
        translation_placeholders={"name": name},
    )


def async_clear_refused_issue(hass: HomeAssistant, device_id: str) -> None:
    ir.async_delete_issue(hass, DOMAIN, _REFUSED_PREFIX + device_id)


def async_clear_all_refused_issues(hass: HomeAssistant) -> None:
    refused = [
        issue_id
        for domain, issue_id in ir.async_get(hass).issues
        if domain == DOMAIN and issue_id.startswith(_REFUSED_PREFIX)
    ]
    for issue_id in refused:
        ir.async_delete_issue(hass, DOMAIN, issue_id)


def async_note_start_failure(hass: HomeAssistant, *, port: int, error: str) -> None:
    """A setup attempt could not start the broker; raise the issue if it keeps happening."""
    first = hass.data.setdefault(_FIRST_START_FAILURE_KEY, time.monotonic())
    async_update_broker_issue(hass, port=port, down_since=first, error=error)


def async_clear_start_failure(hass: HomeAssistant) -> None:
    """The broker started: forget earlier failed attempts and clear the issue."""
    hass.data.pop(_FIRST_START_FAILURE_KEY, None)
    ir.async_delete_issue(hass, DOMAIN, ISSUE_BROKER_NOT_RUNNING)


def async_clear_all(hass: HomeAssistant) -> None:
    """Remove every Openix issue (the integration was removed)."""
    hass.data.pop(_FIRST_START_FAILURE_KEY, None)
    for issue_id in ALL_ISSUES:
        ir.async_delete_issue(hass, DOMAIN, issue_id)
    async_clear_all_refused_issues(hass)
