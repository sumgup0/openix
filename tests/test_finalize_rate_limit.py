"""A short AWS rate limit on ACME finalize delays an order instead of failing it.

The same behaviour is needed in both Python ACME clients (the integration's own and the Docker
relay's), so every test here runs against both. The Worker has its own copy of these cases in
relay/worker/test_worker.mjs.
"""

from __future__ import annotations

import asyncio
import json
import random
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "relay"))

from acme_client import AcmeClient, AcmeError  # noqa: E402
from openix.acme import (  # noqa: E402
    AwsAcmeClient,
    CertProvisionError,
    build_rsa_csr,
    generate_account_key,
    request_relay_certificate,
)
from pki_helpers import FakeAcmeServer, TestPKI, server_key  # noqa: E402
from server import RelayState, create_app  # noqa: E402

HOST = "u-0123456789ab.ox.test"
RATE_LIMITED = "urn:ietf:params:acme:error:rateLimited"

Issue = Callable[..., Any]


async def _issue_direct(session: aiohttp.ClientSession, directory_url: str, **kwargs: Any) -> Any:
    client = AwsAcmeClient(session, directory_url, generate_account_key())
    return await client.issue_certificate(HOST, server_key(), **kwargs)


async def _issue_docker_relay(session: aiohttp.ClientSession, directory_url: str, **kwargs: Any) -> Any:
    client = AcmeClient(session, directory_url, generate_account_key())
    csr_der = build_rsa_csr(server_key(), HOST).public_bytes(serialization.Encoding.DER)
    return await client.issue_from_csr(HOST, csr_der, **kwargs)


@pytest.fixture(params=[_issue_direct, _issue_docker_relay], ids=["integration", "docker-relay"])
def issue(request: pytest.FixtureRequest) -> Issue:
    return request.param


@pytest.fixture(scope="module")
def pki() -> TestPKI:
    return TestPKI()


class VirtualClock:
    """Sleeps of a second or more return at once and move the running loop's clock instead."""

    def __init__(self) -> None:
        self.sleeps: list[float] = []

    def advance(self, seconds: float) -> None:
        loop = asyncio.get_running_loop()
        before = loop.time
        loop.time = lambda: before() + seconds  # type: ignore[method-assign]


@pytest.fixture(autouse=True)
def clock(monkeypatch: pytest.MonkeyPatch) -> VirtualClock:
    virtual = VirtualClock()
    real_sleep = asyncio.sleep

    async def sleep(delay: float, *args: Any, **kwargs: Any) -> Any:
        if delay < 1.0:
            return await real_sleep(delay, *args, **kwargs)
        virtual.sleeps.append(delay)
        virtual.advance(delay)
        return await real_sleep(0, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", sleep)
    return virtual


def refuse_finalize(
    fake: FakeAcmeServer,
    times: int,
    *,
    status: int = 429,
    kind: str = RATE_LIMITED,
    headers: dict[str, str] | None = None,
    before_reply: Callable[[], None] = lambda: None,
) -> None:
    """Make the fake refuse the first `times` finalize calls, then behave normally."""
    left = times

    def refuse(_request: web.Request) -> web.StreamResponse:
        nonlocal left
        left -= 1
        if left <= 0:
            del fake.overrides["finalize"]
        before_reply()
        return web.Response(status=status, text=json.dumps({"type": kind}), headers=headers)

    fake.overrides["finalize"] = refuse


def run_issue(issue: Issue, fake: FakeAcmeServer, **kwargs: Any) -> Any:
    async def go() -> Any:
        async with TestServer(fake.app) as server, aiohttp.ClientSession() as session:
            return await issue(session, str(server.make_url("/dir")), **kwargs)

    return asyncio.run(go())


def calls(fake: FakeAcmeServer, endpoint: str) -> int:
    return [name for _method, name in fake.requests].count(endpoint)


@pytest.mark.parametrize(
    ("status", "kind"),
    [(429, RATE_LIMITED), (429, "about:blank"), (403, RATE_LIMITED)],
    ids=["429-rateLimited", "bare-429", "rateLimited-with-another-status"],
)
def test_rate_limited_finalize_is_retried_on_the_same_order_after_a_little_over_5_seconds(
    pki: TestPKI, clock: VirtualClock, issue: Issue, status: int, kind: str
) -> None:
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    refuse_finalize(fake, 1, status=status, kind=kind)

    assert run_issue(issue, fake).hostname == HOST
    assert calls(fake, "finalize") == 2
    assert calls(fake, "new_order") == 1
    assert len(clock.sleeps) == 1
    assert 5.0 < clock.sleeps[0] <= 7.0


def test_persistent_rate_limit_gives_up_after_two_retries_with_the_usual_error(
    pki: TestPKI, clock: VirtualClock, issue: Issue
) -> None:
    fake = FakeAcmeServer(pki)
    refuse_finalize(fake, 99)

    with pytest.raises((CertProvisionError, AcmeError), match=r"finalize failed \(429\).*rateLimited") as exc:
        run_issue(issue, fake)
    assert getattr(exc.value, "error_code", "acme_order_failed") == "acme_order_failed"
    assert calls(fake, "finalize") == 3
    assert calls(fake, "new_order") == 1
    assert len(clock.sleeps) == 2


def test_retries_stop_at_two_even_when_short_waits_leave_room_for_more(
    pki: TestPKI, clock: VirtualClock, issue: Issue
) -> None:
    fake = FakeAcmeServer(pki)
    refuse_finalize(fake, 99, headers={"Retry-After": "1"})

    with pytest.raises((CertProvisionError, AcmeError), match=r"finalize failed \(429\)"):
        run_issue(issue, fake)
    assert calls(fake, "finalize") == 3
    assert len(clock.sleeps) == 2
    assert all(1.0 < delay <= 3.0 for delay in clock.sleeps)


@pytest.mark.parametrize("name", ["Retry-After", "retry-after"])
def test_sane_retry_after_is_honoured(pki: TestPKI, clock: VirtualClock, issue: Issue, name: str) -> None:
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    refuse_finalize(fake, 1, headers={name: "9"})

    assert run_issue(issue, fake).hostname == HOST
    assert len(clock.sleeps) == 1
    assert 9.0 < clock.sleeps[0] <= 11.0


@pytest.mark.parametrize("value", ["0", "-3", "1.5", "soon", "11", "3600", "9" * 5000])
def test_retry_after_that_is_not_1_to_10_whole_seconds_falls_back_to_the_default_wait(
    pki: TestPKI, clock: VirtualClock, issue: Issue, value: str
) -> None:
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    refuse_finalize(fake, 1, headers={"Retry-After": value})

    assert run_issue(issue, fake).hostname == HOST
    assert len(clock.sleeps) == 1
    assert 5.0 < clock.sleeps[0] <= 7.0


def test_a_wait_that_would_leave_too_little_time_for_signing_is_not_started(
    pki: TestPKI, clock: VirtualClock, issue: Issue
) -> None:
    fake = FakeAcmeServer(pki)
    refuse_finalize(fake, 99, headers={"Retry-After": "10"})

    with pytest.raises((CertProvisionError, AcmeError), match=r"finalize failed \(429\)"):
        run_issue(issue, fake)
    assert calls(fake, "finalize") == 2
    assert len(clock.sleeps) == 1


def test_slow_finalize_answers_count_towards_the_retry_time(
    pki: TestPKI, clock: VirtualClock, issue: Issue
) -> None:
    fake = FakeAcmeServer(pki)
    refuse_finalize(fake, 99, before_reply=lambda: clock.advance(9.0))

    with pytest.raises((CertProvisionError, AcmeError), match=r"finalize failed \(429\)"):
        run_issue(issue, fake)
    assert calls(fake, "finalize") == 2


def test_retries_and_polling_share_one_deadline(pki: TestPKI, clock: VirtualClock, issue: Issue) -> None:
    fake = FakeAcmeServer(pki)
    fake.processing_polls = 10**9
    refuse_finalize(fake, 2)

    with pytest.raises((CertProvisionError, AcmeError), match="Timed out"):
        run_issue(issue, fake, poll_timeout_s=25.0)
    assert calls(fake, "order") >= 1
    # The last 2 s poll wait may start just before the deadline, as it always could.
    assert sum(clock.sleeps) <= 25.0 + 2.0


def test_order_is_polled_once_even_when_a_slow_retried_finalize_answers_after_the_deadline(
    pki: TestPKI, clock: VirtualClock, issue: Issue
) -> None:
    fake = FakeAcmeServer(pki)
    fake.processing_polls = 0  # the order is valid on the first poll
    refuse_finalize(fake, 1)

    @web.middleware
    async def slow_accepted_finalize(request: web.Request, handler: Any) -> web.StreamResponse:
        response: web.StreamResponse = await handler(request)
        if request.path.startswith("/finalize/") and response.status == 200:
            clock.advance(25.0)  # the accepted retry answers only after the 25 s deadline
        return response

    fake.app.middlewares.append(slow_accepted_finalize)

    assert run_issue(issue, fake, poll_timeout_s=25.0).hostname == HOST
    assert calls(fake, "finalize") == 2
    assert calls(fake, "order") == 1


@pytest.mark.parametrize(
    ("slow_answer_s", "taken"),
    [(3.3, True), (3.7, False)],
    ids=["second-wait-ends-at-15.8s", "second-wait-would-end-at-16.2s"],
)
def test_second_wait_is_taken_only_if_it_ends_within_16_seconds_of_the_first_answer(
    pki: TestPKI,
    clock: VirtualClock,
    issue: Issue,
    monkeypatch: pytest.MonkeyPatch,
    slow_answer_s: float,
    taken: bool,
) -> None:
    monkeypatch.setattr(random, "uniform", lambda low, high: (low + high) / 2)  # every wait is 6.25 s
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    refusals = 0

    def slow_second_refusal() -> None:
        nonlocal refusals
        refusals += 1
        if refusals == 2:
            clock.advance(slow_answer_s)

    # The second wait would end 6.25 + slow_answer_s + 6.25 s after the first answer.
    refuse_finalize(fake, 2, before_reply=slow_second_refusal)

    if taken:
        assert run_issue(issue, fake).hostname == HOST
    else:
        with pytest.raises((CertProvisionError, AcmeError), match=r"finalize failed \(429\)"):
            run_issue(issue, fake)
    assert calls(fake, "finalize") == (3 if taken else 2)
    assert clock.sleeps == ([6.25, 6.25] if taken else [6.25])


@pytest.mark.parametrize(
    ("status", "kind"),
    [(403, "urn:ietf:params:acme:error:unauthorized"), (500, "urn:ietf:params:acme:error:serverInternal"), (503, "")],
)
def test_other_finalize_errors_are_not_retried(
    pki: TestPKI, clock: VirtualClock, issue: Issue, status: int, kind: str
) -> None:
    fake = FakeAcmeServer(pki)
    refuse_finalize(fake, 1, status=status, kind=kind, headers={"Retry-After": "2"})

    with pytest.raises((CertProvisionError, AcmeError), match=rf"finalize failed \({status}\)"):
        run_issue(issue, fake)
    assert calls(fake, "finalize") == 1
    assert clock.sleeps == []


def test_docker_relay_request_with_finalize_retries_uses_one_unit_of_each_allowance(
    pki: TestPKI, clock: VirtualClock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = FakeAcmeServer(pki)
    fake.after_finalize_status = "valid"
    refuse_finalize(fake, 2)

    async def go() -> RelayState:
        async with TestServer(fake.app) as acme:
            monkeypatch.setenv("OPENIX_ACME_DIRECTORY", str(acme.make_url("/dir")))
            monkeypatch.setenv("OPENIX_BASE_DOMAIN", "ox.test")
            monkeypatch.setenv("OPENIX_DATA_DIR", str(tmp_path))
            relay = RelayState()
            async with TestClient(TestServer(create_app(relay))) as client:
                base = str(client.make_url("")).rstrip("/")
                await request_relay_certificate(
                    client.session, base, ed25519.Ed25519PrivateKey.generate(), server_key()
                )
            return relay

    relay = asyncio.run(go())
    assert calls(fake, "finalize") == 3
    assert calls(fake, "new_order") == 1
    assert relay.global_limiter.count("all") == 1
    assert [len(bucket) for bucket in relay.install_limiter._buckets.values()] == [1]
