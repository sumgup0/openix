"""Diagnostics for Openix: state of the broker, certificate and purifiers, with secrets removed."""

from __future__ import annotations

import re
import time
from typing import Any

from homeassistant.components.diagnostics import async_redact_data
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceEntry

from .const import DOMAIN
from .hub import OpenixHub
from .mqtt_server import OpenixDevice
from .runtime import OpenixConfigEntry

REDACTED = "**REDACTED**"

# Keys whose value is a secret or identifies the user's network or hardware.
TO_REDACT = {
    "acme_eab_kid",
    "acme_eab_hmac",
    "manual_cert_pem",
    "manual_key_pem",
    "identity_key_pem",
    "server_key_pem",
    "device_ca_key_pem",
    "broker_host",
    "hostname",
    "relay_url",
    "relay_access_key",
    "acme_directory",
    "mac_hint",
    "client_cn",
    "peer_ip",
    "device_id",
    "control_topic",
    "token",
    "access_token",
    "password",
}

_PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----", re.DOTALL)
_MAC_RE = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


def _scrubber(hub: OpenixHub) -> re.Pattern[str] | None:
    """Pattern for the literal secrets that may appear inside free text such as error messages."""
    needles: set[str] = {hub.cert_store.broker_host}
    for dev in hub.devices.values():
        needles.update({dev.device_id, dev.mac_hint, dev.client_cn, dev.peer_ip})
        # `AABBCC112233_ha`: the part before the underscore is the MAC address
        needles.add(dev.device_id.split("_", 1)[0])
    needles = {n for n in needles if n and len(n) >= 4}
    if not needles:
        return None
    ordered = sorted(needles, key=len, reverse=True)
    return re.compile("|".join(re.escape(n) for n in ordered), re.IGNORECASE)


def _scrub(value: Any, pattern: re.Pattern[str] | None) -> Any:
    """Recursively replace secrets inside every string of a (JSON-like) structure."""
    if isinstance(value, str):
        value = _PEM_RE.sub(REDACTED, value)
        value = _MAC_RE.sub(REDACTED, value)
        return pattern.sub(REDACTED, value) if pattern else value
    if isinstance(value, dict):
        return {key: _scrub(item, pattern) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_scrub(item, pattern) for item in value]
    return value


def _purifier(
    hub: OpenixHub, dev: OpenixDevice, now_wall: float, now_mono: float
) -> dict[str, Any]:
    pin = hub.certificate_pin(dev.device_id)
    return {
        "device_id": dev.device_id,
        "mac_hint": dev.mac_hint,
        "client_cn": dev.client_cn,
        "peer_ip": dev.peer_ip,
        "control_topic": dev.control_topic,
        "model_id": dev.model_id,
        "device_group": dev.device_group,
        "connected": dev.connected,
        "reachable": dev.reachable,
        "seconds_since_last_message": (
            round(now_wall - dev.last_seen, 1) if dev.last_seen else None
        ),
        "seconds_since_link_lost": (
            round(now_mono - dev.link_lost_at, 1) if dev.link_lost_at is not None else None
        ),
        "certificate": {"pinned": pin is not None, "origin": pin.origin if pin else None},
        "restore_after_power_loss": dev.restore_after_power_loss,
        "session": {
            "saw_a240": dev.session_saw_a240,
            "saw_a210": dev.session_saw_a210,
            "first_a210_off": dev.session_first_a210_off,
        },
        "has_resume_snapshot": dev.resume_candidate is not None,
        "seen_attributes": sorted(dev.state.seen_attributes),
        "state": dev.state.to_dict(),
    }


def _hub_summary(hub: OpenixHub) -> dict[str, Any]:
    status = hub.get_cert_status()
    pairing = hub.get_pairing_snapshot()
    return {
        "certificate": {
            "mode": status.mode,
            "hostname": status.hostname,
            "valid": status.valid,
            "not_after": status.not_after.isoformat() if status.not_after else None,
            "days_remaining": status.days_remaining,
            "needs_renewal": status.needs_renewal,
            "error": status.error,
            "renewal_failures": hub.renewal_failures,
            "last_renewal_error": hub.last_renewal_error,
        },
        "broker": {
            "running": hub.mqtt_server.is_running,
            "port": hub.mqtt_port,
            "last_error": hub.broker_error,
        },
        "pairing": {
            "active": pairing["active"],
            "remaining_s": pairing["remaining_s"],
            "auth_port": hub.auth_port,
            "recorded_events": len(pairing["events"]),
        },
    }


def _finish(hub: OpenixHub, data: dict[str, Any]) -> dict[str, Any]:
    scrubbed: dict[str, Any] = _scrub(async_redact_data(data, TO_REDACT), _scrubber(hub))
    return scrubbed


async def async_get_config_entry_diagnostics(
    hass: HomeAssistant, entry: OpenixConfigEntry
) -> dict[str, Any]:
    """Diagnostics for the whole integration."""
    hub = entry.runtime_data
    now_wall, now_mono = time.time(), time.monotonic()
    return _finish(
        hub,
        {
            "entry": {"data": dict(entry.data), "options": dict(entry.options)},
            **_hub_summary(hub),
            "purifiers": [
                _purifier(hub, dev, now_wall, now_mono) for dev in hub.devices.values()
            ],
        },
    )


async def async_get_device_diagnostics(
    hass: HomeAssistant, entry: OpenixConfigEntry, device: DeviceEntry
) -> dict[str, Any]:
    """Diagnostics for one purifier."""
    hub = entry.runtime_data
    now_wall, now_mono = time.time(), time.monotonic()
    device_id = next((ident for dom, ident in device.identifiers if dom == DOMAIN), None)
    dev = hub.devices.get(device_id) if device_id else None
    return _finish(
        hub,
        {
            **_hub_summary(hub),
            "purifier": _purifier(hub, dev, now_wall, now_mono) if dev else None,
        },
    )
