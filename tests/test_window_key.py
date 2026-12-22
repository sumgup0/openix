"""The one-time key of a pairing window: who gets a certificate, and where the key may not appear.

The key is an extra path segment of the /auth address, handed over only by the logged-in wizard.
"""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import re
from pathlib import Path

import pytest
import test_provisioning
from openix import auth_server
from openix.auth_server import WINDOW_KEY_LEN, new_window_key
from openix.provisioning import OpenixPairPageView, pair_commands, render_pair_ps1, render_pair_script
from test_auth_edges import MAC, exchange, get, make_server
from test_provisioning import (
    _HELPERS,
    _WINDOWS_SHELLS,
    AUTH,
    BROKER,
    HOME_BSSID,
    PORT,
    FakeHomeAssistant,
    FakePurifier,
    _fake_hub,
    _helper_output,
    _page_request,
    _run_ps1,
    _run_py,
    _run_windows_command,
    _windows_temp_files,
)
from test_provisioning import MAC as MAC_COLONS

KEY = "Ab3dEf6hIj9kLm2n"
OLD_KEY = "Zz9yXx8wVv7uTt6s"
TOKEN_PATH = f"register/token/{MAC}"


def _keyed_server(**kwargs):
    srv, events, certs = make_server(**kwargs)
    srv.window_key = KEY
    return srv, events, certs


def _everything_said(events, caplog: pytest.LogCaptureFixture) -> str:
    return caplog.text + repr(events.items)


# ------------------------------------------------------------------ the pairing server


def test_window_keys_are_random_and_short_enough_for_the_firmware() -> None:
    keys = {new_window_key() for _ in range(200)}
    assert len(keys) == 200
    assert WINDOW_KEY_LEN == 16  # 62**16 is about 95 bits
    assert all(re.fullmatch(r"[A-Za-z0-9]{16}", key) for key in keys)


def test_a_purifier_that_keeps_the_key_in_both_requests_gets_its_certificate(caplog) -> None:
    caplog.set_level(logging.DEBUG)

    async def go() -> None:
        srv, events, certs = _keyed_server()
        _w, status, _h, body = await exchange(srv, get(f"/auth/{KEY}/{TOKEN_PATH}"))
        assert status == 200
        token = body["body"]["token"]
        _w, status, _h, body = await exchange(srv, get(f"/auth/{KEY}/register/auth/{MAC}/{token}"))
        assert status == 200 and body["body"]["deviceCert"] == f"CERT-{MAC}"
        assert certs.minted == [MAC]
        assert events.stages() == ["token", "cert_issued"]
        # The hardware check reads this from the log
        assert all("with the pairing key" in message for _l, message, _m in events.items)
        assert KEY not in _everything_said(events, caplog)

    asyncio.run(go())


@pytest.mark.parametrize(
    "prefix",
    [
        "/auth",
        "/auth/",
        "/auth/\u00e9",
        f"/auth/{OLD_KEY}",
        f"/auth/{KEY[:-1]}",
        f"/auth/{KEY}x",
        f"/auth/{KEY.lower()}",
    ],
)
def test_a_request_without_the_right_key_gets_a_404_before_anything_else_happens(prefix: str, caplog) -> None:
    caplog.set_level(logging.DEBUG)
    asked: list[str] = []

    async def go() -> None:
        srv, events, certs = _keyed_server(may_issue=lambda mac, _ip: asked.append(mac))
        _w, status, _h, body = await exchange(srv, get(f"{prefix}/{TOKEN_PATH}"))
        assert (status, body) == (404, {"error": "not found"})
        assert not srv._tokens

        # Even with the token of a purifier that did have the key
        _w, _s, _h, body = await exchange(srv, get(f"/auth/{KEY}/{TOKEN_PATH}"))
        token = body["body"]["token"]
        asked.clear()
        _w, status, _h, body = await exchange(srv, get(f"{prefix}/register/auth/{MAC}/{token}"))
        assert (status, body) == (404, {"error": "not found"})
        assert asked == [] and certs.minted == []
        assert srv._tokens[MAC][0] == token  # the real purifier can still use it
        said = _everything_said(events, caplog)
        assert KEY not in said and OLD_KEY not in said and KEY[:-1] not in said

    asyncio.run(go())


@pytest.mark.parametrize(
    "prefix,how", [("/auth", "without the pairing key"), (f"/auth/{OLD_KEY}", "with a wrong pairing key")]
)
def test_the_log_tells_which_request_came_without_the_key(prefix: str, how: str) -> None:
    async def go() -> None:
        srv, events, _ = _keyed_server()
        await exchange(srv, get(f"{prefix}/{TOKEN_PATH}"))
        await exchange(srv, get(f"{prefix}/register/auth/{MAC}/ABCDEFGHIJ"))
        first, second = (message for _l, message, _m in events.items)
        assert how in first and "setup token" in first
        assert how in second and "certificate" in second
        assert events.stages() == ["window_key", "window_key"] and events.levels() == ["warning", "warning"]

    asyncio.run(go())


def test_the_key_is_compared_in_constant_time(monkeypatch) -> None:
    compared: list[tuple[bytes, bytes]] = []
    real = auth_server.secrets.compare_digest

    def spy(a, b):
        compared.append((a, b))
        return real(a, b)

    monkeypatch.setattr(auth_server.secrets, "compare_digest", spy)

    async def go() -> None:
        srv, _events, _ = _keyed_server()
        await exchange(srv, get(f"/auth/{OLD_KEY}/{TOKEN_PATH}"))

    asyncio.run(go())
    assert compared == [(OLD_KEY.encode(), KEY.encode())]


@pytest.mark.parametrize("keyed", [True, False])
@pytest.mark.parametrize(
    "path",
    [
        f"/auth/{KEY}/nonsense",
        f"/auth/{KEY}",
        f"/auth/{OLD_KEY}/x",
        f"/x/{KEY}/{TOKEN_PATH}",
        f"//auth/{KEY}/" + "A" * 100,
    ],
)
def test_an_unexpected_path_is_reported_with_the_key_masked(path: str, keyed: bool, caplog) -> None:
    caplog.set_level(logging.DEBUG)

    async def go() -> None:
        srv, events, _ = _keyed_server()
        if not keyed:
            if not path.startswith("/auth/"):
                pytest.skip("without a key there is nothing to look for elsewhere in the path")
            srv.window_key = None  # a helper left over from an earlier window
        _w, status, _h, _b = await exchange(srv, get(path))
        assert status == 404
        assert events.stages() == ["unknown_path"]
        said = _everything_said(events, caplog)
        assert "[key]" in said
        assert KEY not in said and OLD_KEY not in said

    asyncio.run(go())


def test_a_window_without_a_key_does_not_serve_an_address_with_one() -> None:
    async def go() -> None:
        srv, _events, _ = make_server()
        _w, status, _h, _b = await exchange(srv, get(f"/auth/{KEY}/{TOKEN_PATH}"))
        assert status == 404

    asyncio.run(go())


# ------------------------------------------------------------------ commands, helpers and page


def test_the_commands_of_the_wizard_carry_the_key_and_the_plain_ones_do_not() -> None:
    mac, win = pair_commands("http://ha.local:8123", KEY)
    assert mac.endswith(f'python3 -I "$f" --window-key {KEY})')
    assert f"-File $f -WindowKey {KEY} }} finally {{" in win  # an argument of the helper, inside the try
    assert "window" not in "".join(pair_commands("http://ha.local:8123")).lower()


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_the_windows_command_passes_the_key_to_the_downloaded_helper_and_still_cleans_up(
    tmp_path: Path, shell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(test_provisioning, "pair_commands", functools.partial(pair_commands, window_key=KEY))
    helper = "param([string]$WindowKey = 'none'); Write-Output $WindowKey; exit 3"
    res, tmp_dir = _run_windows_command(tmp_path, shell, helper, after='; "$? $LASTEXITCODE"')
    assert res.stdout.splitlines() == [KEY, "False 3"], res.stdout + res.stderr
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]  # only the one that was there before


@pytest.fixture
def key_required(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let `_run_py` and `_run_ps1` render the helpers as they are served while a window needs a key."""
    for name in ("render_pair_script", "render_pair_ps1"):
        keyed = functools.partial(getattr(test_provisioning, name), key_required=True)
        monkeypatch.setattr(test_provisioning, name, keyed)


def _run_helper(kind: str, tmp_path: Path, *key: str, status_url: str = ""):
    srv = FakePurifier("lower", [("Home WiFi", HOME_BSSID)])
    option = ("--window-key",) if kind == "py" else ("-WindowKey",)
    argv = (*option, *key) if key else ()
    if status_url:
        argv = (*argv, "--status-url" if kind == "py" else "-StatusUrl", status_url)
    try:
        if kind == "py":
            res = _run_py(tmp_path, srv, "--mac", MAC_COLONS, "--ssid", "Home WiFi", "--password", "pw", *argv)
        else:
            res = _run_ps1(tmp_path, srv, "-Mac", MAC_COLONS, "-Ssid", "Home WiFi", "-Password", "pw", *argv)
    finally:
        srv.close()
    return res, srv


@pytest.mark.parametrize("kind", _HELPERS)
def test_the_helper_gives_the_purifier_the_address_with_the_key_and_does_not_print_it(
    tmp_path: Path, kind: str, key_required: None
) -> None:
    res, srv = _run_helper(kind, tmp_path, KEY)
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.received["dp0200"]["uris"][2:] == [f"{AUTH}/{KEY}", BROKER]
    assert KEY not in res.stdout + res.stderr


@pytest.mark.parametrize("kind", _HELPERS)
@pytest.mark.parametrize("key", [(), ("KEY_FROM_HOME_ASSISTANT",), ("abc/../x",)])
def test_the_helper_stops_before_touching_the_purifier_without_a_usable_key(
    tmp_path: Path, kind: str, key: tuple[str, ...], key_required: None
) -> None:
    res, srv = _run_helper(kind, tmp_path, *key)
    assert res.returncode == 2, res.stdout + res.stderr
    assert "Copy the whole command from the pairing screen in Home Assistant" in res.stdout
    assert srv.received == {}


@pytest.mark.parametrize("kind", _HELPERS)
@pytest.mark.parametrize("length", [WINDOW_KEY_LEN - 1, WINDOW_KEY_LEN, WINDOW_KEY_LEN + 1])
def test_the_helper_accepts_only_a_key_of_the_full_length_and_checks_before_any_network_use(
    tmp_path: Path, kind: str, length: int, key_required: None
) -> None:
    """A key cut short when copying would otherwise only show up as a purifier that never pairs."""
    ha = FakeHomeAssistant([0, 1])  # a good pairing is confirmed at once
    try:
        res, srv = _run_helper(kind, tmp_path, (KEY + OLD_KEY)[:length], status_url=ha.url)
    finally:
        ha.close()
    if length == WINDOW_KEY_LEN:
        assert res.returncode == 0, res.stdout + res.stderr
        assert srv.received["dp0200"]["uris"][2] == f"{AUTH}/{KEY}"
        return
    assert res.returncode == 2, res.stdout + res.stderr
    assert "Copy the whole command from the pairing screen in Home Assistant again" in res.stdout
    assert srv.received == {} and ha.requests == 0


def test_the_helpers_take_the_length_of_the_key_from_the_integration() -> None:
    settings = {"broker_host": BROKER, "auth_url": AUTH, "mqtt_port": PORT}
    assert f"\nWINDOW_KEY_LEN = {WINDOW_KEY_LEN}\n" in render_pair_script(**settings)
    assert f"\n$WindowKeyLen = {WINDOW_KEY_LEN}\n" in render_pair_ps1(**settings)


def _key_refusal(time_: str) -> dict[str, str]:
    # As /openix/pair/status shows it: such a request names no purifier
    return {"time": time_, "level": "warning", "message": "refused", "stage": "window_key", "mac_tail": ""}


_KEY_HINT = "wrong or missing pairing key"


@pytest.mark.parametrize("kind", _HELPERS)
def test_the_helper_mentions_a_request_without_the_right_key_when_the_purifier_does_not_show_up(
    tmp_path: Path, kind: str
) -> None:
    ha = FakeHomeAssistant([0], events=[[], [_key_refusal("10:00:30")]])
    out = _helper_output(kind, tmp_path, ha, "1")
    assert "has not shown up" in out
    assert _KEY_HINT in out and "the key changes with every pairing window" in out


@pytest.mark.parametrize("kind", _HELPERS)
def test_a_request_without_the_right_key_neither_ends_the_wait_nor_is_mentioned_when_old_or_paired(
    tmp_path: Path, kind: str
) -> None:
    # Any device on the network can send one: the helper keeps waiting for the purifier
    events = [[], [_key_refusal("10:00:30")]]
    out = _helper_output(kind, tmp_path, FakeHomeAssistant([0, 0, 1], events=events), "30")
    assert "[DONE]" in out and _KEY_HINT not in out
    old = _key_refusal("09:00:00")
    out = _helper_output(kind, tmp_path, FakeHomeAssistant([0], events=[[old], [old]]), "1")
    assert "has not shown up" in out and _KEY_HINT not in out


def test_the_served_helpers_only_say_that_a_key_is_needed() -> None:
    settings = {"broker_host": BROKER, "auth_url": AUTH, "mqtt_port": PORT}
    assert "KEY_REQUIRED = True" in render_pair_script(**settings, key_required=True)
    assert "KEY_REQUIRED = False" in render_pair_script(**settings)
    assert "$KeyRequired = $true" in render_pair_ps1(**settings, key_required=True)
    assert "$KeyRequired = $false" in render_pair_ps1(**settings)
    for text in (render_pair_script(**settings, key_required=True), render_pair_ps1(**settings, key_required=True)):
        assert text.isascii() and "@@" not in text


def _page(*, required: bool) -> str:
    hub = _fake_hub([], [])
    snapshot = {**hub.get_pairing_snapshot(), "window_key_required": required}
    hub.get_pairing_snapshot = lambda: snapshot
    return asyncio.run(OpenixPairPageView().get(_page_request(hub))).text


def test_the_page_takes_the_key_from_its_own_address_and_accepts_nothing_else_there() -> None:
    page = _page(required=True)
    # Pasted into a shell, so a crafted link must not be able to add anything to the command
    assert "/^#([A-Za-z0-9]{16})$/.exec(location.hash)" in page
    assert page.count("KEY_FROM_HOME_ASSISTANT") == 3  # both commands and the script that fills them in
    assert "copy the command from the pairing screen in Home Assistant" in page
    assert "const keyRequired = true;" in page

    plain = _page(required=False)
    assert "const keyRequired = false;" in plain
    assert "-window-key" not in plain and "-WindowKey" not in plain


def test_wizard_texts_explain_a_window_without_a_key() -> None:
    root = Path(__file__).resolve().parents[1] / "custom_components/openix"
    strings = json.loads((root / "strings.json").read_text(encoding="utf-8"))
    assert "too long" in strings["options"]["error"]["no_window_key"]
    assert "window_key" in strings["services"]["start_pairing"]["description"]
