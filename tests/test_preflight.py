"""Unit tests for Openix setup preflight checks (port availability & cache-free DNS)."""

from __future__ import annotations

import asyncio
import io
import socket
import struct
import sys
from pathlib import Path

import pytest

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
    "homeassistant.util",
    "homeassistant.util.hass_dict",
):
    if mod_name not in sys.modules:
        m = types.ModuleType(mod_name)
        m.async_get_clientsession = lambda _h: None
        m.async_dispatcher_send = lambda *_a, **_kw: None
        m.Store = object
        m.HassKey = str
        m.HomeAssistantError = type("HomeAssistantError", (Exception,), {})
        sys.modules[mod_name] = m

from openix import hub as hub_module  # noqa: E402
from openix.hub import (  # noqa: E402
    DnsCheckResult,
    _encode_dns_a_query,
    _parse_dns_a_response,
    async_check_dns,
    check_port_available,
    detect_default_gateway_ipv4,
    detect_local_ipv4,
    pick_free_port,
)

HOST = "openix.example.com"
HA_IP = "192.0.2.10"
ROUTER = "192.0.2.1"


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


def test_the_preferred_port_is_returned_when_every_port_in_the_range_is_taken(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The setup form then shows the "port is in use" error for a port the user recognises
    monkeypatch.setattr(hub_module, "check_port_available", lambda *_a, **_kw: (False, "in use"))
    assert pick_free_port(8894) == 8894


def _dns_reply(txid: int, answers: bytes, count: int, rcode: int = 0) -> bytes:
    question = _encode_dns_a_query(HOST, txid)[12:]
    return struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, count, 0, 0) + question + answers


def _a_record(ip: str) -> bytes:
    return b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ip)


@pytest.mark.parametrize(
    ("reply", "problem"),
    [
        (b"\x12\x34", "too short"),
        (_dns_reply(0x9999, _a_record(HA_IP), 1), "transaction ID"),
        # A question whose name never ends
        (struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 0, 0, 0) + b"\x06openix", "Truncated"),
    ],
)
def test_a_malformed_or_foreign_dns_reply_is_refused(reply: bytes, problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        _parse_dns_a_response(reply, 0x1234)


@pytest.mark.parametrize(
    "cut",
    [
        b"\xc0\x0c\x00\x01",  # ends inside the record header
        b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + b"\xc0\x00",  # ends inside the address
    ],
)
def test_a_dns_reply_cut_off_in_a_record_keeps_the_complete_ones(cut: bytes) -> None:
    reply = _dns_reply(0x1234, _a_record(HA_IP) + cut, 2)
    assert _parse_dns_a_response(reply, 0x1234) == (0, [HA_IP])


# -- What the checks find out about the host's network -------------------------------------

_ROUTES = "Iface\tDestination\tGateway\tFlags\n"


@pytest.mark.parametrize(
    ("routes", "gateway"),
    [
        (_ROUTES + "eth0\t000200C0\t00000000\t0001\neth0\t00000000\t010200C0\t0003\n", ROUTER),
        (_ROUTES + "eth0\t000200C0\t00000000\t0001\n", None),  # no default route
        (_ROUTES + "eth0\t00000000\t0102\t0003\n", None),  # not an IPv4 address
    ],
)
def test_the_router_is_read_from_the_default_route(
    monkeypatch: pytest.MonkeyPatch, routes: str, gateway: str | None
) -> None:
    monkeypatch.setattr(hub_module, "open", lambda *_a, **_kw: io.StringIO(routes), raising=False)
    assert detect_default_gateway_ipv4() == gateway


def test_a_host_without_a_linux_route_table_has_no_known_router(monkeypatch: pytest.MonkeyPatch) -> None:
    def _missing(*_args: object, **_kwargs: object) -> io.StringIO:
        raise FileNotFoundError("/proc/net/route")

    monkeypatch.setattr(hub_module, "open", _missing, raising=False)
    assert detect_default_gateway_ipv4() is None


class FakeUdpSocket:
    """The parts of a UDP socket the network checks use; nothing leaves the host."""

    own_ip: str | None = HA_IP
    answers: bytes = b""
    count = 0
    instances: list[FakeUdpSocket]

    def __init__(self, *_args: object) -> None:
        self.sent: tuple[bytes, tuple[str, int]] | None = None
        self.closed = False
        type(self).instances.append(self)

    def __enter__(self) -> FakeUdpSocket:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def connect(self, _address: tuple[str, int]) -> None:
        if self.own_ip is None:
            raise OSError("Network is unreachable")

    def getsockname(self) -> tuple[str | None, int]:
        return self.own_ip, 40000

    def settimeout(self, _seconds: float) -> None:
        pass

    def sendto(self, query: bytes, address: tuple[str, int]) -> None:
        self.sent = (query, address)

    def recvfrom(self, _size: int) -> tuple[bytes, tuple[str, int]]:
        assert self.sent is not None
        query, address = self.sent
        return _dns_reply(struct.unpack_from("!H", query)[0], self.answers, self.count), address

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def udp(monkeypatch: pytest.MonkeyPatch) -> type[FakeUdpSocket]:
    fake = type("Udp", (FakeUdpSocket,), {"instances": []})
    monkeypatch.setattr(hub_module.socket, "socket", fake)
    return fake


@pytest.mark.parametrize(
    ("routed_ip", "name_ip", "expected"),
    [
        (HA_IP, "192.0.2.99", HA_IP),
        (None, "192.0.2.99", "192.0.2.99"),  # no route out: ask for the host's own name
        ("127.0.0.1", "192.0.2.99", "192.0.2.99"),  # loopback is no use to a purifier
        (None, "127.0.1.1", "192.168.1.x"),  # Debian maps the host name to loopback
        (None, None, "192.168.1.x"),
    ],
)
def test_the_address_of_home_assistant_is_never_loopback(
    monkeypatch: pytest.MonkeyPatch,
    udp: type[FakeUdpSocket],
    routed_ip: str | None,
    name_ip: str | None,
    expected: str,
) -> None:
    def _by_name(_name: str) -> str:
        if name_ip is None:
            raise socket.gaierror("Name or service not known")
        return name_ip

    udp.own_ip = routed_ip
    monkeypatch.setattr(hub_module.socket, "gethostbyname", _by_name)
    assert detect_local_ipv4() == expected
    assert all(one.closed for one in udp.instances)


# -- The DNS check of the setup wizard -----------------------------------------------------


def _check(
    monkeypatch: pytest.MonkeyPatch,
    *,
    router: tuple[int, list[str]] | Exception | None,
    system: list[str] | Exception,
) -> DnsCheckResult:
    """Run the check against a router and a system resolver with scripted answers."""
    monkeypatch.setattr(hub_module, "detect_default_gateway_ipv4", lambda: ROUTER if router else None)

    def _ask_router(hostname: str, nameserver: str) -> tuple[int, list[str]]:
        assert (hostname, nameserver) == (HOST, ROUTER)
        if isinstance(router, Exception):
            raise router
        assert router is not None
        return router

    async def _getaddrinfo(*_args: object, **_kwargs: object) -> list[tuple]:
        if isinstance(system, Exception):
            raise system
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in system]

    async def _run() -> DnsCheckResult:
        monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", _getaddrinfo)
        return await async_check_dns(HOST, HA_IP)

    monkeypatch.setattr(hub_module, "_query_udp_dns_a", _ask_router)
    return asyncio.run(_run())


def test_the_router_is_asked_on_port_53(udp: type[FakeUdpSocket]) -> None:
    udp.answers, udp.count = _a_record(HA_IP), 1
    assert hub_module._query_udp_dns_a(HOST, ROUTER) == (0, [HA_IP])
    (used,) = udp.instances
    assert used.sent is not None and used.sent[1] == (ROUTER, 53)
    assert used.closed


def test_a_match_from_the_router_settles_the_check(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _check(monkeypatch, router=(0, [HA_IP]), system=OSError("must not be asked"))
    assert result.matches_ha and result.error is None
    assert result.resolver_used == f"router ({ROUTER})"


@pytest.mark.parametrize(
    "router", [(3, []), (0, ["192.0.2.77"]), TimeoutError("no answer"), ValueError("garbage"), None]
)
def test_a_record_kept_on_another_dns_server_still_passes(
    monkeypatch: pytest.MonkeyPatch, router: tuple[int, list[str]] | Exception | None
) -> None:
    # Pi-hole or AdGuard Home on its own address: the router does not know the name
    result = _check(monkeypatch, router=router, system=[HA_IP])
    assert result.matches_ha and result.error is None
    assert result.resolver_used == "system"


@pytest.mark.parametrize(
    ("router", "system", "error"),
    [
        # What the router said is the more useful hint, so it wins over the system's error
        ((3, []), OSError("Name does not resolve"), f"Router {ROUTER} returned NXDOMAIN"),
        ((0, ["192.0.2.77"]), TimeoutError(), f"Router {ROUTER} returned 192.0.2.77"),
        ((3, []), [], f"Router {ROUTER} returned NXDOMAIN"),
        (None, OSError("Name does not resolve"), "Name does not resolve"),
        (None, TimeoutError(), "DNS lookup timed out"),
        (None, [], "No IPv4 A record returned"),
    ],
)
def test_a_failed_check_says_what_was_found(
    monkeypatch: pytest.MonkeyPatch,
    router: tuple[int, list[str]] | None,
    system: list[str] | Exception,
    error: str,
) -> None:
    result = _check(monkeypatch, router=router, system=system)
    assert not result.matches_ha and result.resolved_ips == []
    assert result.error == error


def test_a_name_that_points_elsewhere_is_reported_with_that_address(monkeypatch: pytest.MonkeyPatch) -> None:
    result = _check(monkeypatch, router=None, system=["192.0.2.77"])
    assert not result.matches_ha
    assert (result.resolved_ips, result.expected_ip) == (["192.0.2.77"], HA_IP)
