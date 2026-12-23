"""AwsAcmeClient and the relay client driven against in-process fake ACME / relay servers."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from openix.acme import (
    AwsAcmeClient,
    CertProvisionError,
    IssuedCertResult,
    b64u,
    b64u_decode,
    build_rsa_csr,
    derive_relay_hostname,
    dump_private_key_pem,
    generate_account_key,
    request_relay_certificate,
)
from pki_helpers import (
    FakeAcmeServer,
    FakeRelay,
    TestPKI,
    ok_json,
    ok_text,
    other_key,
    server_key,
)

HOST = "u-0123456789ab.ox.test"
DEAD_URL = "http://127.0.0.1:1"  # nothing listens on port 1: connection refused


@pytest.fixture(scope="module")
def pki() -> TestPKI:
    return TestPKI()


@pytest.fixture(autouse=True)
def fast_polling(monkeypatch: pytest.MonkeyPatch) -> None:
    """The client waits 2 s between order polls; keep every other sleep untouched."""
    real_sleep = asyncio.sleep

    async def quick(delay: float, *args: Any, **kwargs: Any) -> Any:
        return await real_sleep(0.002 if delay >= 2.0 else delay, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", quick)


@contextlib.asynccontextmanager
async def serving(app: web.Application) -> AsyncIterator[str]:
    server = TestServer(app)
    await server.start_server()
    try:
        yield str(server.make_url("/")).rstrip("/")
    finally:
        await server.close()


@contextlib.asynccontextmanager
async def acme_client(
    fake: FakeAcmeServer, *, key: Any = None, account_url: str | None = None, timeout_s: float = 10.0
) -> AsyncIterator[tuple[AwsAcmeClient, str]]:
    async with serving(fake.app) as base, aiohttp.ClientSession() as session:
        yield (
            AwsAcmeClient(
                session, f"{base}/dir", key or generate_account_key(), account_url=account_url, timeout_s=timeout_s
            ),
            base,
        )


def run(coro: Any) -> Any:
    return asyncio.run(coro)


def endpoints(fake: FakeAcmeServer) -> list[str]:
    return [name for _method, name in fake.requests]


# ------------------------------------------------------------------------ happy paths


def test_issue_certificate_full_flow_signs_the_leaf_for_our_key(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> IssuedCertResult:
        async with acme_client(fake) as (client, base):
            result = await client.issue_certificate(HOST.upper() + " ", server_key())
            assert result.account_url == f"{base}/acct/1"
            return result

    result = run(go())
    assert result.hostname == HOST
    leaf = x509.load_pem_x509_certificates(result.fullchain_pem.encode())[0]
    assert leaf.public_key().public_numbers() == server_key().public_key().public_numbers()
    assert result.fullchain_pem.endswith("\n") and not result.fullchain_pem.endswith("\n\n")
    assert timedelta(days=44) < result.not_after - datetime.now(UTC) < timedelta(days=46)
    assert result.not_before < datetime.now(UTC)
    # account -> order -> finalize -> poll until valid -> download, each exactly once or more
    names = endpoints(fake)
    for step in ("new_account", "new_order", "finalize", "order", "cert"):
        assert step in names
    assert names.index("finalize") < names.index("order") < names.index("cert")
    assert fake.accounts_created == 1


@pytest.mark.parametrize(
    "make_key",
    [
        generate_account_key,
        lambda: ec.generate_private_key(ec.SECP384R1()),
        other_key,
    ],
    ids=["ES256", "ES384", "RS256"],
)
def test_every_supported_account_key_type_produces_signatures_the_server_accepts(pki: TestPKI, make_key: Any) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> str:
        async with acme_client(fake, key=make_key()) as (client, _base):
            return (await client.issue_certificate(HOST, server_key())).hostname

    assert run(go()) == HOST


def test_unsupported_account_curve_is_a_clean_error(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake, key=ec.generate_private_key(ec.SECP521R1())) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError):
        run(go())


def test_account_registered_once_and_reused_by_the_same_client(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            first = await client.ensure_account()
            assert await client.ensure_account() == first
            await client.issue_certificate(HOST, server_key())

    run(go())
    assert fake.accounts_created == 1
    assert endpoints(fake).count("new_account") == 1


def test_known_account_url_is_trusted_without_any_network_call(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> str:
        async with acme_client(fake, account_url="https://acme.example/acct/9") as (client, _base):
            return await client.ensure_account()

    assert run(go()) == "https://acme.example/acct/9"
    assert fake.requests == []


def test_stale_saved_account_url_fails_the_order_cleanly(pki: TestPKI) -> None:
    """A saved account the server no longer knows must surface as an order failure, not a crash."""
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake, account_url="http://127.0.0.1/acct/gone") as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_order_failed"


def test_already_valid_order_skips_finalize_and_downloads(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.new_order_status = "valid"
    fake.preissue_for = server_key().public_key()

    async def go() -> str:
        async with acme_client(fake) as (client, _base):
            return (await client.issue_certificate(HOST, server_key())).hostname

    assert run(go()) == HOST
    assert "finalize" not in endpoints(fake)


def test_order_that_is_valid_right_after_finalize_needs_no_location_header(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    fake.omit_order_location = True

    async def go() -> str:
        async with acme_client(fake) as (client, _base):
            return (await client.issue_certificate(HOST, server_key())).hostname

    assert run(go()) == HOST
    assert "order" not in endpoints(fake)


# ------------------------------------------------------------------------ EAB


def test_external_account_binding_is_built_so_the_server_verifies_it(pki: TestPKI) -> None:
    secret = b"\x01\x02sixteen-byte-hmac-secret\xff"
    fake = FakeAcmeServer(pki, eab=("kid-123", secret))

    async def go() -> str:
        async with acme_client(fake) as (client, base):
            url = await client.ensure_account(eab_kid="kid-123", eab_hmac=b64u(secret))
            assert url == f"{base}/acct/1"
            return url

    run(go())
    assert fake.accounts_created == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"eab_kid": "kid-123", "eab_hmac": b64u(b"the wrong secret")},
        {"eab_kid": "other-kid", "eab_hmac": b64u(b"right-secret-bytes")},
        {},  # server demands EAB and the user supplied none
    ],
    ids=["wrong-hmac", "wrong-kid", "missing"],
)
def test_server_rejecting_the_eab_is_an_auth_failure(pki: TestPKI, kwargs: dict[str, str]) -> None:
    fake = FakeAcmeServer(pki, eab=("kid-123", b"right-secret-bytes"))

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account(**kwargs)

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_auth_failed"
    assert fake.accounts_created == 0


def test_half_an_eab_pair_is_not_sent(pki: TestPKI) -> None:
    """kid without hmac (or the reverse) means no binding; a server without EAB then accepts."""
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account(eab_kid="only-a-kid")

    run(go())
    assert fake.accounts_created == 1


# ------------------------------------------------------------------------ directory / nonce


def test_directory_is_fetched_once_and_cached(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            first = await client._get_directory()
            assert await client._get_directory() is first

    run(go())
    assert endpoints(fake).count("directory") == 1


@pytest.mark.parametrize(
    ("override", "code"),
    [
        (ok_text("", status=500), "acme_error"),
        (ok_json(["not", "a", "directory"]), "acme_error"),
        (ok_json({"newNonce": "x", "newAccount": "y"}), "acme_error"),  # newOrder missing
        (ok_text("<html>definitely not json</html>"), "acme_unreachable"),
    ],
    ids=["http-500", "json-list", "missing-key", "not-json"],
)
def test_bad_directory_responses_are_clean_errors(pki: TestPKI, override: Any, code: str) -> None:
    fake = FakeAcmeServer(pki)
    fake.overrides["directory"] = override

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == code


def test_unreachable_directory_host_is_reported_as_unreachable() -> None:
    async def go() -> None:
        async with aiohttp.ClientSession() as session:
            client = AwsAcmeClient(session, f"{DEAD_URL}/dir", generate_account_key(), timeout_s=2.0)
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_unreachable"


def test_server_without_replay_nonce_is_an_acme_error(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.overrides["new_nonce"] = lambda _request: web.Response(status=200)

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_error"


def test_unreachable_nonce_endpoint_is_reported_as_unreachable(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    def dead_nonce_directory(request: web.Request) -> web.StreamResponse:
        base = str(request.url.origin())
        return web.json_response(
            {"newNonce": f"{DEAD_URL}/nonce", "newAccount": f"{base}/new-account", "newOrder": f"{base}/new-order"}
        )

    fake.overrides["directory"] = dead_nonce_directory

    async def go() -> None:
        async with acme_client(fake, timeout_s=2.0) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_unreachable"


def test_unreachable_post_endpoint_is_reported_as_unreachable(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    def dead_account_directory(request: web.Request) -> web.StreamResponse:
        base = str(request.url.origin())
        return web.json_response(
            {"newNonce": f"{base}/nonce", "newAccount": f"{DEAD_URL}/new-account", "newOrder": f"{base}/new-order"}
        )

    fake.overrides["directory"] = dead_account_directory

    async def go() -> None:
        async with acme_client(fake, timeout_s=2.0) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_unreachable"


def test_nonce_comes_from_the_previous_response_instead_of_a_new_head_request(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    run(go())
    assert endpoints(fake).count("new_nonce") == 1  # only the very first request needs a HEAD


def test_bad_nonce_is_retried_transparently(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.bad_nonce_remaining = 2

    async def go() -> str:
        async with acme_client(fake) as (client, _base):
            return (await client.issue_certificate(HOST, server_key())).hostname

    assert run(go()) == HOST
    assert endpoints(fake).count("new_account") == 3  # two rejected attempts plus the one that worked
    assert fake.bad_nonce_remaining == 0


def test_persistent_bad_nonce_gives_up_after_three_attempts(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.bad_nonce_remaining = 99

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_auth_failed"
    assert fake.bad_nonce_remaining == 99 - 3


def test_posting_without_an_account_is_refused_locally(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    async def go() -> None:
        async with acme_client(fake) as (client, base):
            await client._post(f"{base}/new-order", {})

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_error"
    assert "new_order" not in endpoints(fake)


# ------------------------------------------------------------------------ account failures


def test_account_response_without_location_is_an_acme_error(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.omit_account_location = True

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_error"


def test_connection_dropped_mid_post_is_reported_as_unreachable(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)

    def drop(request: web.Request) -> web.StreamResponse:
        assert request.transport is not None
        request.transport.close()
        return web.Response()

    fake.overrides["new_account"] = drop

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.ensure_account()

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_unreachable"


# ------------------------------------------------------------------------ order failures


@pytest.mark.parametrize(
    ("status", "code"),
    [("pending", "acme_domain_pending"), ("invalid", "acme_order_failed"), ("deactivated", "acme_order_failed")],
)
def test_orders_that_are_not_ready_are_reported_with_the_right_code(pki: TestPKI, status: str, code: str) -> None:
    fake = FakeAcmeServer(pki)
    fake.new_order_status = status

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == code
    assert "finalize" not in endpoints(fake)  # never submits a CSR for an order that cannot be signed


def test_order_that_turns_invalid_while_signing_fails(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.final_status = "invalid"

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_order_failed"
    assert "cert" not in endpoints(fake)


def test_order_that_never_finishes_times_out(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.processing_polls = 10**9

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key(), poll_timeout_s=0.2)

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_timeout"
    assert endpoints(fake).count("order") >= 2  # it really kept polling until the deadline


def test_processing_order_without_location_cannot_be_polled(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.omit_order_location = True

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_error"


def test_ready_order_without_finalize_url_fails(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.omit_finalize_url = True

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_order_failed"


def test_valid_order_without_certificate_url_fails(pki: TestPKI) -> None:
    fake = FakeAcmeServer(pki)
    fake.new_order_status = "valid"  # nothing was issued, so the body has no `certificate`

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "acme_order_failed"


def _problem(status: int) -> Any:
    return lambda _r: web.Response(
        status=status,
        text='{"type":"urn:ietf:params:acme:error:serverInternal"}',
        content_type="application/problem+json",
    )


@pytest.mark.parametrize(
    ("endpoint", "override", "code"),
    [
        ("new_order", _problem(500), "acme_order_failed"),
        ("new_order", ok_text("{{ not json"), "acme_order_failed"),
        ("finalize", _problem(403), "acme_order_failed"),
        ("finalize", ok_text("<html>"), "acme_order_failed"),
        ("order", _problem(500), "acme_order_failed"),
        ("order", ok_text("<html>"), "acme_order_failed"),
        ("cert", _problem(404), "acme_order_failed"),
        ("cert", lambda _r: web.Response(body=b"\xff\xfe\x00 not ascii"), "invalid_cert_pem"),
        ("cert", ok_text("this is not a PEM certificate"), "invalid_cert_pem"),
    ],
    ids=[
        "newOrder-500",
        "newOrder-bad-json",
        "finalize-403",
        "finalize-bad-json",
        "poll-500",
        "poll-bad-json",
        "download-404",
        "download-binary",
        "download-garbage",
    ],
)
def test_server_errors_at_each_step_are_clean_provision_errors(
    pki: TestPKI, endpoint: str, override: Any, code: str
) -> None:
    fake = FakeAcmeServer(pki)
    fake.overrides[endpoint] = override

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == code


@pytest.mark.parametrize(
    ("leaf_kwargs", "code"),
    [
        ({"san_names": ["someone-else.example"]}, "cert_hostname_mismatch"),
        ({"key_encipherment": False}, "cert_no_key_encipherment"),
        ({"with_key_usage": False}, "cert_no_key_encipherment"),
        ({"days": -1, "not_before_days": -10}, "cert_expired"),
    ],
)
def test_issued_certificate_that_the_c545_cannot_use_is_rejected(
    pki: TestPKI, leaf_kwargs: dict[str, Any], code: str
) -> None:
    fake = FakeAcmeServer(pki)
    fake.leaf_kwargs = leaf_kwargs

    async def go() -> None:
        async with acme_client(fake) as (client, _base):
            await client.issue_certificate(HOST, server_key())

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == code


# ------------------------------------------------------------------------ helpers


def test_base64url_helpers_roundtrip_with_and_without_padding() -> None:
    for data in (b"", b"a", b"ab", b"abc", bytes(range(256))):
        text = b64u(data)
        assert "=" not in text
        assert b64u_decode(text) == data
        assert b64u_decode(text + "=" * ((4 - len(text) % 4) % 4)) == data


def test_relay_hostname_is_deterministic_and_normalised() -> None:
    raw = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    )
    host = derive_relay_hostname(raw, ".Ox.Example.")
    assert host == derive_relay_hostname(raw, "ox.example")
    assert host.startswith("u-") and host.endswith(".ox.example") and len(host.split(".")[0]) == 14


def test_private_key_pem_formats() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert dump_private_key_pem(key).startswith("-----BEGIN PRIVATE KEY-----")
    assert dump_private_key_pem(key, pkcs1=True).startswith("-----BEGIN RSA PRIVATE KEY-----")
    ed = ed25519.Ed25519PrivateKey.generate()
    assert dump_private_key_pem(ed).startswith("-----BEGIN PRIVATE KEY-----")


# ------------------------------------------------------------------------ relay client


@contextlib.asynccontextmanager
async def relay_session(relay: FakeRelay) -> AsyncIterator[tuple[aiohttp.ClientSession, str]]:
    async with serving(relay.app) as base, aiohttp.ClientSession() as session:
        yield session, base


def relay_call(relay: FakeRelay, *, timeout_s: float = 10.0, url_suffix: str = "") -> IssuedCertResult:
    async def go() -> IssuedCertResult:
        id_key = ed25519.Ed25519PrivateKey.generate()
        async with relay_session(relay) as (session, base):
            return await request_relay_certificate(
                session, base + url_suffix, id_key, server_key(), timeout_s=timeout_s
            )

    return run(go())


def test_relay_success_returns_a_certificate_for_the_derived_hostname(pki: TestPKI) -> None:
    relay = FakeRelay(pki, "ox.test")
    result = relay_call(relay, url_suffix="/")  # a trailing slash on the configured URL is tolerated
    assert result.hostname.startswith("u-") and result.hostname.endswith(".ox.test")
    assert relay.issued_for == [result.hostname]
    leaf = x509.load_pem_x509_certificates(result.fullchain_pem.encode())[0]
    assert leaf.public_key().public_numbers() == server_key().public_key().public_numbers()
    assert result.not_after > datetime.now(UTC) + timedelta(days=44)


def test_relay_hostname_without_base_domain_is_used_normalised_in_the_csr(pki: TestPKI) -> None:
    """Without base_domain the client cannot cross-check; it signs a CSR for the stripped, lower-cased name."""
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": "  U-ABCDEF123456.OX.TEST "})
    relay.issue_override = ok_json({"error": "stop here"}, status=400)
    with pytest.raises(CertProvisionError):
        relay_call(relay)
    csr = x509.load_pem_x509_csr(relay.issue_bodies[0]["csr_pem"].encode())
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["u-abcdef123456.ox.test"]


def test_relay_rejects_a_hostname_that_does_not_match_the_key(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": "u-000000000000.ox.test", "base_domain": "ox.test"})
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_error"
    assert relay.issue_calls == 0  # never asks for a certificate under a name it did not derive


def _relay_call_with_key(relay: FakeRelay, id_key: ed25519.Ed25519PrivateKey) -> IssuedCertResult:
    async def go() -> IssuedCertResult:
        async with relay_session(relay) as (session, base):
            return await request_relay_certificate(session, base, id_key, server_key(), timeout_s=10.0)

    return run(go())


def _digest(id_key: ed25519.Ed25519PrivateKey) -> str:
    raw = id_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return hashlib.sha256(raw).hexdigest()


# Issuance is exercised up to 40 hex: past ~50 (with this base domain) the hostname no longer fits
# an X.509 CN (64 chars), which the relays refuse to be configured for.
@pytest.mark.parametrize("hex_len", [12, 13, 32, 40])
def test_relay_may_choose_any_install_id_length_from_12_to_61(pki: TestPKI, hex_len: int) -> None:
    """Operators can lengthen the hostname binding; the client still checks it against its own key."""
    id_key = ed25519.Ed25519PrivateKey.generate()
    host = f"u-{_digest(id_key)[:hex_len]}.ox.test"
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": host, "base_domain": "ox.test"})
    relay.issue_override = lambda _request: web.json_response(
        {"fullchain_pem": pki.issue(server_key().public_key(), host)}
    )
    assert _relay_call_with_key(relay, id_key).hostname == host
    raw = bytes(32)
    assert derive_relay_hostname(raw, "ox.test", hex_len) == f"u-{hashlib.sha256(raw).hexdigest()[:hex_len]}.ox.test"


@pytest.mark.parametrize(
    "label_for",
    [
        lambda digest: f"u-{digest[:11]}",  # shorter than the 12-hex floor
        lambda digest: f"u-{'0' * 32}",  # right length, not our key
        lambda digest: f"u-{digest[:31]}{'f' if digest[31] != 'f' else '0'}",  # last hex digit wrong
        lambda digest: f"u-{digest[:32]}x",  # not hex
        lambda digest: f"u-{digest[:62]}",  # longer than the 61-hex ceiling
    ],
    ids=["too-short", "foreign-32", "one-digit-off", "not-hex", "too-long"],
)
def test_relay_hostname_of_any_length_must_be_a_prefix_of_our_key_digest(pki: TestPKI, label_for: Any) -> None:
    id_key = ed25519.Ed25519PrivateKey.generate()
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": f"{label_for(_digest(id_key))}.ox.test", "base_domain": "ox.test"})
    with pytest.raises(CertProvisionError) as exc:
        _relay_call_with_key(relay, id_key)
    assert exc.value.error_code == "relay_error"
    assert relay.issue_calls == 0


@pytest.mark.parametrize(
    "hostname",
    [
        "*.ox.test",
        "u-abc.ox.test/../x",
        "evil host.ox.test",
        "localhost",
        "u-abc..ox.test",
        "-u.ox.test",
        "a" * 64 + ".ox.test",
    ],
)
def test_relay_hostname_without_base_domain_must_still_be_a_dns_name(pki: TestPKI, hostname: str) -> None:
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": hostname})
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_error"
    assert relay.issue_calls == 0


def test_relay_hostname_longer_than_a_certificate_common_name_is_a_relay_error(pki: TestPKI) -> None:
    """A valid DNS name over 64 characters cannot be a CSR Common Name (X.509 ub-common-name)."""
    hostname = "u-abcdef123456." + "a" * 50 + ".ox.test"
    assert len(hostname) > 64
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": hostname})
    with pytest.raises(CertProvisionError, match="too long for a certificate name") as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_error"
    assert relay.issue_calls == 0


def test_relay_hostname_of_exactly_64_characters_still_reaches_issuance(pki: TestPKI) -> None:
    hostname = "u-abcdef123456." + "a" * 41 + ".ox.test"
    assert len(hostname) == 64
    relay = FakeRelay(pki)
    relay.hostname_override = ok_json({"hostname": hostname})
    relay.issue_override = ok_json({"error": "stop here"}, status=400)
    with pytest.raises(CertProvisionError, match="stop here"):
        relay_call(relay)
    assert relay.issue_calls == 1


@pytest.mark.parametrize(
    ("override", "code"),
    [
        (ok_text("", status=503), "relay_error"),
        (ok_text("<html>maintenance</html>"), "relay_unreachable"),
        (ok_json(["unexpected"]), "relay_error"),
        (ok_json({"base_domain": "ox.test"}), "relay_error"),
    ],
    ids=["http-503", "not-json", "json-list", "no-hostname"],
)
def test_relay_hostname_step_failures(pki: TestPKI, override: Any, code: str) -> None:
    relay = FakeRelay(pki)
    relay.hostname_override = override
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == code


def test_unreachable_relay_is_reported_as_unreachable() -> None:
    async def go() -> None:
        async with aiohttp.ClientSession() as session:
            await request_relay_certificate(
                session, DEAD_URL, ed25519.Ed25519PrivateKey.generate(), server_key(), timeout_s=2.0
            )

    with pytest.raises(CertProvisionError) as exc:
        run(go())
    assert exc.value.error_code == "relay_unreachable"


def test_relay_rate_limit_has_its_own_code(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    relay.issue_override = ok_json({"error": "slow down"}, status=429)
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_rate_limited"


@pytest.mark.parametrize(
    "override",
    [
        ok_json({"error": "bad signature"}, status=403),
        ok_text("<html>boom</html>", status=502),
        ok_text("", status=500),
    ],
    ids=["json-error", "html-error", "empty-error"],
)
def test_relay_issue_http_errors(pki: TestPKI, override: Any) -> None:
    relay = FakeRelay(pki)
    relay.issue_override = override
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_error"


def test_relay_json_error_detail_reaches_the_user(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    relay.issue_override = ok_json({"error": "clock skew too large"}, status=400)
    with pytest.raises(CertProvisionError, match="clock skew too large"):
        relay_call(relay)


def test_relay_generic_upstream_failure_still_gives_the_user_a_reference(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    relay.issue_override = ok_json(
        {
            "error": "Certificate issuance failed upstream; try again later (ref 0123456789abcdef)",
            "ref": "0123456789abcdef",
        },
        status=502,
    )
    with pytest.raises(CertProvisionError, match=r"try again later.*0123456789abcdef") as exc:
        relay_call(relay)
    assert exc.value.error_code == "relay_error"


@pytest.mark.parametrize(
    ("override", "code"),
    [
        (ok_text("{{ nope"), "relay_unreachable"),
        (ok_json(["list"]), "relay_error"),
        (ok_json({"fullchain_pem": "  "}), "relay_error"),
        (ok_json({"fullchain_pem": "not a certificate"}), "invalid_cert_pem"),
    ],
    ids=["bad-json", "json-list", "blank-chain", "garbage-chain"],
)
def test_relay_issue_body_variants(pki: TestPKI, override: Any, code: str) -> None:
    relay = FakeRelay(pki)
    relay.issue_override = override
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == code


RELAY_KEY = "test-relay-key"  # obvious dummy, never a real access key


def relay_call_with_access_key(relay: FakeRelay, access_key: str) -> IssuedCertResult:
    async def go() -> IssuedCertResult:
        id_key = ed25519.Ed25519PrivateKey.generate()
        async with relay_session(relay) as (session, base):
            return await request_relay_certificate(
                session, base, id_key, server_key(), timeout_s=10.0, access_key=access_key
            )

    return run(go())


def test_relay_access_key_is_sent_on_both_the_hostname_and_the_issue_request(pki: TestPKI) -> None:
    relay = FakeRelay(pki, "ox.test")
    relay.required_key = RELAY_KEY
    result = relay_call_with_access_key(relay, RELAY_KEY)
    assert relay.issued_for == [result.hostname]
    assert relay.seen_keys == [("/v1/hostname", RELAY_KEY), ("/v1/issue", RELAY_KEY)]


def test_relay_without_an_access_key_sends_no_key_header_at_all(pki: TestPKI) -> None:
    default_call, explicit_empty = FakeRelay(pki, "ox.test"), FakeRelay(pki, "ox.test")
    relay_call(default_call)
    relay_call_with_access_key(explicit_empty, "")
    for relay in (default_call, explicit_empty):
        assert relay.seen_keys == [("/v1/hostname", None), ("/v1/issue", None)]


@pytest.mark.parametrize("supplied", ["", "wrong-test-relay-key"], ids=["no-key", "wrong-key"])
def test_relay_401_on_the_hostname_request_is_reported_as_unauthorized(pki: TestPKI, supplied: str) -> None:
    relay = FakeRelay(pki, "ox.test")
    relay.required_key = RELAY_KEY
    with pytest.raises(CertProvisionError, match="access key") as exc:
        relay_call_with_access_key(relay, supplied)
    assert exc.value.error_code == "relay_unauthorized"
    assert relay.issue_calls == 0
    if supplied:
        assert supplied not in str(exc.value)  # the key never ends up in an error message


def test_relay_401_on_the_issue_request_is_reported_as_unauthorized_without_the_key(pki: TestPKI) -> None:
    relay = FakeRelay(pki, "ox.test")
    relay.issue_override = ok_json({"error": "Unauthorized"}, status=401)
    with pytest.raises(CertProvisionError, match="access key") as exc:
        relay_call_with_access_key(relay, RELAY_KEY)
    assert exc.value.error_code == "relay_unauthorized"
    assert RELAY_KEY not in str(exc.value)


def test_relay_slow_issuance_times_out_as_unreachable(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    relay.issue_delay_s = 1.0
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay, timeout_s=0.1)
    assert exc.value.error_code == "relay_unreachable"


def test_relay_certificate_for_someone_elses_key_is_rejected(pki: TestPKI) -> None:
    """The relay must not be able to hand back a certificate our private key cannot use."""
    relay = FakeRelay(pki)

    def wrong_key(request: web.Request) -> web.StreamResponse:
        return web.json_response({"fullchain_pem": pki.issue(other_key().public_key(), "u-x.ox.test")})

    relay.issue_override = wrong_key
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code in ("key_mismatch", "cert_hostname_mismatch")


def test_relay_certificate_not_from_amazon_is_rejected(pki: TestPKI) -> None:
    relay = FakeRelay(pki)
    foreign = TestPKI(root_cn="Some Other Root", root_org="Elsewhere")
    relay.hostname_override = ok_json({"hostname": "u-abc123abc123.ox.example"})

    def foreign_chain(request: web.Request) -> web.StreamResponse:
        return web.json_response(
            {"fullchain_pem": foreign.issue(server_key().public_key(), "u-abc123abc123.ox.example")}
        )

    relay.issue_override = foreign_chain
    with pytest.raises(CertProvisionError) as exc:
        relay_call(relay)
    assert exc.value.error_code == "cert_not_amazon_root"


def test_relay_request_is_signed_and_csr_contains_only_the_public_key(pki: TestPKI) -> None:
    """The private server key must never be sent: only a CSR signed with it."""
    relay = FakeRelay(pki)
    result = relay_call(relay)
    body = relay.issue_bodies[0]
    assert set(body) == {"public_key_b64", "timestamp", "csr_pem", "signature_b64"}
    assert "PRIVATE KEY" not in json.dumps(body)
    csr = x509.load_pem_x509_csr(body["csr_pem"].encode())
    assert csr.is_signature_valid
    assert csr.public_key().public_numbers() == server_key().public_key().public_numbers()
    assert result.hostname == relay.issued_for[0]
    assert abs(body["timestamp"] - datetime.now(UTC).timestamp()) < 30


def test_build_rsa_csr_names_the_host_in_cn_and_san() -> None:
    csr = build_rsa_csr(server_key(), "u-1.ox.test")
    assert csr.subject.rfc4514_string() == "CN=u-1.ox.test"
    san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["u-1.ox.test"]
