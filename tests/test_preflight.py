"""Unit tests for Openix setup preflight checks (port availability & cache-free DNS)."""

from __future__ import annotations

import socket
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

# Stub minimal homeassistant helpers needed by hub.py
import types

for mod_name in (
    "homeassistant.exceptions",
    "homeassistant.helpers",
    "homeassistant.helpers.device_registry",
    "homeassistant.helpers.issue_registry",
    "homeassistant.helpers.aiohttp_client",
    "homeassistant.helpers.dispatcher",
    "homeassistant.helpers.storage",
):
    if mod_name not in sys.modules:
        m = types.ModuleType(mod_name)
        m.async_get_clientsession = lambda _h: None
        m.async_dispatcher_send = lambda *_a, **_kw: None
        m.Store = object
        m.HomeAssistantError = type("HomeAssistantError", (Exception,), {})
        sys.modules[mod_name] = m

from openix.hub import (
    _encode_dns_a_query,
    _parse_dns_a_response,
    check_port_available,
    pick_free_port,
)


def test_port_availability_and_free_port_picker() -> None:
    # Occupy an ephemeral port on 127.0.0.1
    blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    blocker.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    blocker.bind(("127.0.0.1", 0))
    blocker.listen(1)
    busy_port = blocker.getsockname()[1]
    try:
        ok, err = check_port_available(busy_port, host="127.0.0.1")
        assert ok is False
        assert err is not None

        picked = pick_free_port(busy_port, host="127.0.0.1", span=10)
        assert picked != busy_port
        ok2, _ = check_port_available(picked, host="127.0.0.1")
        assert ok2 is True
    finally:
        blocker.close()


def test_dns_a_query_and_compressed_response_parser() -> None:
    q = _encode_dns_a_query("u-abcdef123456.ox.15ch.uk", 0x1234)
    assert q[:2] == b"\x12\x34"
    assert b"\x0eu-abcdef123456\x02ox\x0415ch\x02uk\x00" in q

    # Build a synthetic RFC 1035 response using a 0xC00C compression pointer to qname
    question = q[12:]
    header = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("192.0.2.55")
    rcode, ips = _parse_dns_a_response(header + question + answer, 0x1234)
    assert rcode == 0
    assert ips == ["192.0.2.55"]
