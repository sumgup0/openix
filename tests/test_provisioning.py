"""End-to-end tests for the generated pairing helpers (`pair.py` / `pair.ps1`).

Each generated script is run as a real subprocess against a loopback fake of the
purifier's GEN2 SoftAP service (AES-128-ECB, DP0100-DP0400) so framing, key
derivation and hostile Wi-Fi names/passwords are verified byte for byte.
"""

from __future__ import annotations

import ast
import contextlib
import hashlib
import html
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "custom_components"))

from openix.provisioning import (
    HelperDigests,
    OpenixPairPageView,
    OpenixPairStatusView,
    helper_digests,
    mac_tail,
    pair_commands,
    render_pair_ps1,
    render_pair_script,
)

MAC = "84:72:07:aa:bb:cc"
HOME_BSSID = bytes.fromhex("a1b2c3d4e5f6")
BROKER = "u-abc123def456.ox.15ch.uk"
AUTH = "https://u-abc123def456.ox.15ch.uk/auth"
PORT = 8894

# SSIDs / passwords that break naive quoting in Python, PowerShell or shells.
HOSTILE = [
    ("Home WiFi", "plain pass"),
    ("O'Brien's \"Net\"", "p'a\"ss\\w$ord`x"),
    ("Café 日本語 📶", "pässwörd-日本語"),
    ("$(whoami);`id`", "$HOME;rm -rf /;`id`'\"\\"),
]


def _aes(key: bytes, data: bytes, encrypt: bool) -> bytes:
    c = Cipher(algorithms.AES(key), modes.ECB())
    if encrypt:
        p = padding.PKCS7(128).padder()
        e = c.encryptor()
        return e.update(p.update(data) + p.finalize()) + e.finalize()
    d = c.decryptor()
    u = padding.PKCS7(128).unpadder()
    return u.update(d.update(data) + d.finalize()) + u.finalize()


def _skey(r: bytes, mac_ascii: bytes) -> bytes:
    m = mac_ascii
    return bytes([r[0], m[0], m[2], m[4], r[1], m[6], m[8], m[10], r[2], m[1], m[3], m[5], r[3], m[7], m[9], m[11]])


def _recv(conn: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


class FakePurifier:
    """Loopback GEN2 SoftAP server (mirrors the stock app's dataLength quirk)."""

    def __init__(
        self,
        mac_case: str = "lower",
        ssids: list[tuple[str, bytes]] | None = None,
        delay: float = 0.0,
        model: bytes = b"C545",
    ) -> None:
        self.model = model
        self.mac_ascii = MAC.replace(":", "")
        self.mac_ascii = (self.mac_ascii.lower() if mac_case == "lower" else self.mac_ascii.upper()).encode()
        self.ssids = ssids if ssids is not None else []
        self.received: dict = {}
        self.rkey = b""  # session key the helper sent in DP0100
        self.error: Exception | None = None
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.delay = delay  # > 0: the port is bound but refuses connections until the delay is over
        if not delay:
            self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _send(self, conn: socket.socket, hi: int, lo: int, plain: bytes, rkey: bytes) -> None:
        enc = _aes(_skey(rkey, self.mac_ascii), plain, True)
        hdr = b"GEN2" + bytes([hi, lo]) + b"\x00" * 10
        conn.sendall(struct.pack("<I", len(hdr) + len(enc)) + hdr + enc)

    def _run(self) -> None:
        try:
            if self.delay:
                time.sleep(self.delay)
                self.srv.listen(1)
            conn, _ = self.srv.accept()
            conn.settimeout(10)
            rkey = b""
            while True:
                try:
                    (dlen,) = struct.unpack("<I", _recv(conn, 4))
                except EOFError:
                    return
                hdr = _recv(conn, 16)
                assert hdr[:4] == b"GEN2" and hdr[6:] == b"\x00" * 10
                dp = hdr[4:6]
                if dp == b"\x00\x01":
                    body = _recv(conn, dlen - 16)
                    assert body[0] == 1 and len(body) == 5
                    rkey = self.rkey = body[1:]
                    plain = (
                        b"WINIX-AB".ljust(16, b"\0")
                        + self.model.ljust(32, b"\0")
                        + b"\x00"
                        + b"1.3.0".ljust(16, b"\0")
                        + b"7596".ljust(16, b"\0")
                    )
                    self._send(conn, 1, 1, plain, rkey)
                elif dp == b"\x00\x02":
                    body = _recv(conn, ((dlen - 16) // 16 + 1) * 16)
                    p = _aes(_skey(rkey, self.mac_ascii), body, False)
                    (cnt,) = struct.unpack_from("<H", p, 0)
                    off, uris = 2, []
                    for _ in range(cnt):
                        (ln,) = struct.unpack_from("<H", p, off)
                        uris.append(p[off + 2 : off + 2 + ln].decode())
                        off += 2 + ln
                    (port,) = struct.unpack_from("<H", p, off)
                    self.received["dp0200"] = {
                        "uris": uris,
                        "port": port,
                        "region": p[off + 2],
                        "end": off + 3 == len(p),
                    }
                    self._send(conn, 1, 2, b"\x00", rkey)
                elif dp == b"\x00\x03":
                    assert dlen == 16
                    out = struct.pack("<H", len(self.ssids))
                    for i, (ssid, bssid) in enumerate(self.ssids):
                        sb = ssid.encode()
                        out += struct.pack("<HH", i, len(sb)) + sb + bssid + struct.pack("<hHB", -40 - i, 6, 3)
                    self._send(conn, 1, 3, out + b"\x00", rkey)
                elif dp == b"\x00\x04":
                    body = _recv(conn, ((dlen - 16) // 16 + 1) * 16)
                    p = _aes(_skey(rkey, self.mac_ascii), body, False)
                    (sl,) = struct.unpack_from("<H", p, 0)
                    ssid = p[2 : 2 + sl].decode()
                    (pl,) = struct.unpack_from("<H", p, 2 + sl)
                    pw = p[4 + sl : 4 + sl + pl].decode()
                    bssid = p[4 + sl + pl :]
                    self.received["dp0400"] = {"ssid": ssid, "password": pw, "bssid": bssid}
                    self._send(conn, 1, 4, b"\x00", rkey)
                else:
                    raise AssertionError(f"unexpected dp {dp!r}")
        except Exception as err:  # noqa: BLE001
            self.error = err

    def close(self) -> None:
        self.srv.close()


def _pwsh() -> str | None:
    found = shutil.which("pwsh")
    if found:
        return found
    cand = os.environ.get("OPENIX_TEST_PWSH")
    return cand if cand and Path(cand).exists() else None


class FakeHomeAssistant:
    """Serves /openix/pair/status with a scripted list of `newly_paired_count` values."""

    def __init__(
        self, counts: list[int], active: bool = True, events: list[list[dict[str, str]]] | None = None
    ) -> None:
        self.counts = list(counts)
        self.requests = 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                idx = min(outer.requests, len(outer.counts) - 1)
                shown = events[min(outer.requests, len(events) - 1)] if events else []
                outer.requests += 1
                body = json.dumps(
                    {"active": active, "remaining_s": 500, "newly_paired_count": outer.counts[idx], "events": shown}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args: object) -> None:
                pass

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/openix/pair/status"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


# Tests never depend on the host's Wi-Fi or on a hotspot appearing: no waiting, no detection.
_PY_QUIET = ("--no-wait", "--home-ssid", "")
_PS_QUIET = ("-NoWait", "-HomeSsid", "")


def _run_py(
    tmp_path: Path, srv: FakePurifier, *extra: str, stdin: str = "", encoding: str = "utf-8", quiet: bool = True
) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "openix_pair.py"
    script.write_text(render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT), encoding="utf-8")
    return subprocess.run(
        [
            sys.executable,
            str(script),
            "--host",
            "127.0.0.1",
            "--port",
            str(srv.port),
            *(_PY_QUIET if quiet else ()),
            *extra,
        ],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        encoding="utf-8",
        env={**os.environ, "PYTHONIOENCODING": encoding},
    )


def _run_ps1(
    tmp_path: Path, srv: FakePurifier, *extra: str, stdin: str | None = None, quiet: bool = True
) -> subprocess.CompletedProcess[str]:
    script = tmp_path / "openix_pair.ps1"
    script.write_text(render_pair_ps1(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT), encoding="utf-8")
    env = {**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}
    return subprocess.run(
        [
            _pwsh(),
            "-NoProfile",
            *(["-NonInteractive"] if stdin is None else []),
            "-File",
            str(script),
            "-SoftApHost",
            "127.0.0.1",
            "-SoftApPort",
            str(srv.port),
            *(_PS_QUIET if quiet else ()),
            *extra,
        ],
        input=stdin,
        capture_output=True,
        text=True,
        timeout=90,
        encoding="utf-8",
        env=env,
    )


@pytest.mark.parametrize("ssid,password", HOSTILE)
@pytest.mark.parametrize("mac_case", ["lower", "upper"])
def test_pair_py_sends_exact_credentials(tmp_path: Path, ssid: str, password: str, mac_case: str) -> None:
    srv = FakePurifier(mac_case, [("Neighbour", b"\x01" * 6), (ssid, HOME_BSSID)])
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--ssid", ssid, "--password", password)
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.error is None
    assert srv.received["dp0200"] == {
        "uris": [
            "http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem",
            "",
            AUTH,
            BROKER,
        ],
        "port": PORT,
        "region": 1,
        "end": True,
    }
    assert srv.received["dp0400"] == {"ssid": ssid, "password": password, "bssid": HOME_BSSID}


def _rkey_whose_wrong_case_decrypt_passes_padding() -> bytes:
    """First 4-byte key for which the DP0201 reply of an upper-case purifier also unpads under the lower-case key."""
    mac = MAC.replace(":", "")
    for i in range(1 << 20):
        rkey = i.to_bytes(4, "big")
        enc = _aes(_skey(rkey, mac.upper().encode()), b"\x00", True)
        try:
            wrong = _aes(_skey(rkey, mac.lower().encode()), enc, False)
        except ValueError:
            continue
        if wrong[:1] != b"\x00":
            return rkey
    raise AssertionError("no colliding key found")


def test_pair_py_reads_later_replies_with_the_key_the_handshake_settled(tmp_path: Path) -> None:
    # A wrong-case key passes PKCS7 unpadding about once in 256 replies. Once the handshake has
    # shown which case the purifier uses, later replies must not be tried against the other one:
    # the garbage it yields was reported as "Purifier rejected local endpoint configuration".
    rkey = _rkey_whose_wrong_case_decrypt_passes_padding()
    script = tmp_path / "openix_pair.py"
    script.write_text(render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT), encoding="utf-8")
    srv = FakePurifier("upper", [("Home WiFi", HOME_BSSID)])
    argv = [
        str(script),
        "--host",
        "127.0.0.1",
        "--port",
        str(srv.port),
        *_PY_QUIET,
        "--mac",
        MAC,
        "--ssid",
        "Home WiFi",
        "--password",
        "plain pass",
    ]
    launcher = (
        "import os, runpy, sys\n"
        f"os.urandom = lambda n: bytes.fromhex({rkey.hex()!r})\n"
        f"sys.argv = {argv!r}\n"
        "runpy.run_path(sys.argv[0], run_name='__main__')\n"
    )
    try:
        res = subprocess.run(
            [sys.executable, "-c", launcher],
            capture_output=True,
            text=True,
            timeout=60,
            encoding="utf-8",
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.error is None
    assert srv.received["dp0400"] == {"ssid": "Home WiFi", "password": "plain pass", "bssid": HOME_BSSID}


def test_pair_py_interactive_pick_uses_the_chosen_network(tmp_path: Path) -> None:
    # Menu is sorted strongest first: 1) First (-40 dBm), 2) Second (-41 dBm).
    srv = FakePurifier("lower", [("First", b"\x01" * 6), ("Second", HOME_BSSID)])
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--password", "pw", stdin="2\n")
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.received["dp0400"] == {"ssid": "Second", "password": "pw", "bssid": HOME_BSSID}


def test_pair_py_hidden_network_via_menu_and_legacy_console(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Caf\u00e9 \u65e5\u672c", b"\x01" * 6)])
    try:
        # ASCII-only console (old Windows code pages) must not crash on odd SSIDs; 0 = not listed.
        res = _run_py(
            tmp_path,
            srv,
            "--mac",
            MAC,
            "--password",
            "pw",
            stdin="0\nHidden Net\nnot-a-mac\na1:b2:c3:d4:e5:f6\n",
            encoding="ascii",
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.received["dp0400"] == {"ssid": "Hidden Net", "password": "pw", "bssid": HOME_BSSID}


def test_pair_py_unknown_ssid_is_a_clean_error_not_a_traceback(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Other", b"\x01" * 6)])
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--ssid", "Missing", "--password", "x")
    finally:
        srv.close()
    assert res.returncode == 1
    assert "Traceback" not in res.stderr
    assert "Missing" in res.stdout and "5 GHz" in res.stdout


def test_pair_py_hidden_network_with_explicit_bssid(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Other", b"\x01" * 6)])
    try:
        res = _run_py(
            tmp_path, srv, "--mac", MAC, "--ssid", "Hidden Net", "--bssid", "a1:b2:c3:d4:e5:f6", "--password", "x"
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.received["dp0400"] == {"ssid": "Hidden Net", "password": "x", "bssid": HOME_BSSID}


def test_pair_py_wrong_mac_and_dead_hotspot_give_plain_errors(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Net", HOME_BSSID)])
    try:
        res = _run_py(tmp_path, srv, "--mac", "11:22:33:44:55:66", "--ssid", "Net", "--password", "x")
    finally:
        srv.close()
    assert res.returncode == 1 and "Traceback" not in res.stderr
    assert "MAC" in res.stdout

    dead = socket.socket()
    dead.bind(("127.0.0.1", 0))
    port = dead.getsockname()[1]
    dead.close()  # nothing listens here any more
    script = tmp_path / "dead.py"
    script.write_text(render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT), encoding="utf-8")
    res = subprocess.run(
        [sys.executable, str(script), "--host", "127.0.0.1", "--port", str(port), *_PY_QUIET],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert res.returncode == 1 and "Traceback" not in res.stderr
    assert "WINIX SMART" in res.stdout
    assert "Waiting for it" not in res.stdout  # --no-wait fails at once


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
@pytest.mark.parametrize("ssid,password", HOSTILE)
def test_pair_ps1_sends_exact_credentials(tmp_path: Path, ssid: str, password: str) -> None:
    srv = FakePurifier("lower", [("Neighbour", b"\x01" * 6), (ssid, HOME_BSSID)])
    try:
        # Interactive-style inputs are avoided: SSID/password are passed as parameters.
        res = _run_ps1(tmp_path, srv, "-Mac", MAC, "-Ssid", ssid, "-Password", password)
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.error is None
    assert srv.received["dp0200"]["uris"][2:] == [AUTH, BROKER]
    assert srv.received["dp0200"]["port"] == PORT and srv.received["dp0200"]["end"]
    assert srv.received["dp0400"] == {"ssid": ssid, "password": password, "bssid": HOME_BSSID}


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
def test_pair_ps1_hidden_network_and_wrong_mac(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Other", b"\x01" * 6)])
    try:
        res = _run_ps1(
            tmp_path, srv, "-Mac", MAC, "-Ssid", "Hidden Net", "-Bssid", "a1-b2-c3-d4-e5-f6", "-Password", "x"
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.received["dp0400"] == {"ssid": "Hidden Net", "password": "x", "bssid": HOME_BSSID}

    srv = FakePurifier("lower", [("Net", HOME_BSSID)])
    try:
        res = _run_ps1(tmp_path, srv, "-Mac", "11:22:33:44:55:66", "-Ssid", "Net", "-Password", "x")
    finally:
        srv.close()
    assert res.returncode == 1 and "[ERROR]" in res.stdout and "MAC" in res.stdout

    srv = FakePurifier("lower", [("Other", b"\x01" * 6)])
    try:
        res = _run_ps1(tmp_path, srv, "-Mac", MAC, "-Ssid", "Missing", "-Password", "x")
    finally:
        srv.close()
    assert res.returncode == 1 and "5 GHz" in res.stdout


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
def test_pair_ps1_reads_later_replies_with_the_key_the_handshake_settled(tmp_path: Path) -> None:
    # Same collision as the pair.py test above. The helper has no way to set its session key, so
    # the test pins it by rewriting the one line that draws it, in the test's own copy.
    rkey = _rkey_whose_wrong_case_decrypt_passes_padding()
    draw = "try { $rng.GetBytes($rkey) } finally { $rng.Dispose() }"
    text = render_pair_ps1(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT)
    assert text.count(draw) == 1
    script = tmp_path / "openix_pair.ps1"
    script.write_text(text.replace(draw, f"$rkey = [byte[]]@({', '.join(str(b) for b in rkey)})"), encoding="utf-8")
    srv = FakePurifier("upper", [("Home WiFi", HOME_BSSID)])
    try:
        res = subprocess.run(
            [
                _pwsh(),
                "-NoProfile",
                "-NonInteractive",
                "-File",
                str(script),
                "-SoftApHost",
                "127.0.0.1",
                "-SoftApPort",
                str(srv.port),
                *_PS_QUIET,
                "-Mac",
                MAC,
                "-Ssid",
                "Home WiFi",
                "-Password",
                "plain pass",
            ],
            capture_output=True,
            text=True,
            timeout=90,
            encoding="utf-8",
            env={**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"},
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert srv.error is None
    assert srv.rkey == rkey  # the pinned key really was the one on the wire
    assert srv.received["dp0400"] == {"ssid": "Home WiFi", "password": "plain pass", "bssid": HOME_BSSID}


def test_pair_py_waits_for_the_hotspot_then_completes(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Home WiFi", HOME_BSSID)], delay=2.5)  # hotspot "appears" after 2.5 s
    started = time.monotonic()
    try:
        res = _run_py(
            tmp_path,
            srv,
            "--home-ssid",
            "",
            "--mac",
            MAC,
            "--ssid",
            "Home WiFi",
            "--password",
            "pw",
            "--wait-seconds",
            "30",
            quiet=False,
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Waiting for it" in res.stdout and "WINIX SMART" in res.stdout
    assert time.monotonic() - started >= 2.0
    assert srv.received["dp0400"]["ssid"] == "Home WiFi"


def test_pair_py_gives_up_after_the_wait_and_no_wait_fails_at_once(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [], delay=60)  # never starts listening during the test
    try:
        started = time.monotonic()
        res = _run_py(tmp_path, srv, "--mac", MAC, "--password", "x")  # quiet => --no-wait
        assert res.returncode == 1 and time.monotonic() - started < 8
        assert "Waiting for it" not in res.stdout and "Traceback" not in res.stderr
        res = _run_py(
            tmp_path, srv, "--home-ssid", "", "--wait-seconds", "2", "--mac", MAC, "--password", "x", quiet=False
        )
        assert res.returncode == 1 and "Waiting for it" in res.stdout and "Traceback" not in res.stderr
    finally:
        srv.close()


def test_pair_py_offers_the_home_network_as_default_and_enter_picks_it(tmp_path: Path) -> None:
    scan = [("Neighbour", b"\x01" * 6), ("Home WiFi", HOME_BSSID)]
    srv = FakePurifier("lower", scan)
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--password", "pw", "--home-ssid", "Home WiFi", stdin="\n")
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert 'press Enter to use "Home WiFi"' in res.stdout
    assert srv.received["dp0400"] == {"ssid": "Home WiFi", "password": "pw", "bssid": HOME_BSSID}

    # A home network the purifier cannot see is not offered; a bare Enter then just asks again.
    srv = FakePurifier("lower", scan)
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--password", "pw", "--home-ssid", "Elsewhere", stdin="\n1\n")
    finally:
        srv.close()
    assert "press Enter" not in res.stdout
    assert srv.received["dp0400"]["ssid"] == "Neighbour"


def test_pair_py_confirms_with_home_assistant_and_never_fails_a_good_pairing(tmp_path: Path) -> None:
    ha = FakeHomeAssistant([0, 0, 1])  # first reading is the baseline
    srv = FakePurifier("lower", [("Home WiFi", HOME_BSSID)])
    try:
        res = _run_py(
            tmp_path,
            srv,
            "--mac",
            MAC,
            "--ssid",
            "Home WiFi",
            "--password",
            "pw",
            "--status-url",
            ha.url,
        )
    finally:
        srv.close()
        ha.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert "[DONE]" in res.stdout

    srv = FakePurifier("lower", [("Home WiFi", HOME_BSSID)])
    try:
        res = _run_py(
            tmp_path,
            srv,
            "--mac",
            MAC,
            "--ssid",
            "Home WiFi",
            "--password",
            "pw",
            "--status-url",
            "http://127.0.0.1:1/openix/pair/status",
            "--confirm-seconds",
            "1",
        )
    finally:
        srv.close()
    assert res.returncode == 0 and "[SUCCESS]" in res.stdout  # unreachable Home Assistant is only a note
    assert "could not reach Home Assistant" in res.stdout and "Traceback" not in res.stderr


def _load_script_namespace() -> dict:
    ns: dict = {"__name__": "openix_pair_under_test"}
    exec(compile(render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT), "pair.py", "exec"), ns)
    return ns


def _detect(system: str, outputs: dict[tuple[str, ...], str]) -> str:
    ns = _load_script_namespace()

    class _Platform:
        @staticmethod
        def system() -> str:
            return system

    ns["platform"] = _Platform
    ns["_cmd_output"] = lambda cmd, timeout=3.0: outputs.get(tuple(cmd), "")
    return ns["detect_home_ssid"]()


def test_home_network_detection_per_os_and_hidden_names_are_ignored() -> None:
    netsh = (
        "    Name                   : Wi-Fi\n    State                  : connected\n"
        "    SSID                   : Home WiFi\n    BSSID                  : aa:bb:cc:dd:ee:ff\n"
    )
    assert _detect("Windows", {("netsh", "wlan", "show", "interfaces"): netsh}) == "Home WiFi"
    assert _detect("Windows", {("netsh", "wlan", "show", "interfaces"): netsh.replace("Home WiFi", "")}) == ""
    ports = "Hardware Port: Ethernet\nDevice: en5\n\nHardware Port: Wi-Fi\nDevice: en1\n"
    mac = {
        ("networksetup", "-listallhardwareports"): ports,
        ("networksetup", "-getairportnetwork", "en1"): "Current Wi-Fi Network: Home WiFi\n",
    }
    assert _detect("Darwin", mac) == "Home WiFi"
    hidden = {
        ("networksetup", "-listallhardwareports"): ports,
        ("networksetup", "-getairportnetwork", "en1"): "You are not associated with an AirPort network.\n",
        ("ipconfig", "getsummary", "en1"): "  SSID : <redacted>\n",
    }
    assert _detect("Darwin", hidden) == ""
    summary = {**hidden, ("ipconfig", "getsummary", "en1"): "  SSID : Home WiFi\n"}
    assert _detect("Darwin", summary) == "Home WiFi"
    nm = {("nmcli", "-t", "-f", "active,ssid", "dev", "wifi"): "no:Other\nyes:Home\\:Net\n"}
    assert _detect("Linux", nm) == "Home:Net"
    assert _detect("Linux", {("iwgetid", "-r"): "Home WiFi\n"}) == "Home WiFi"
    assert _detect("Linux", {("iwgetid", "-r"): "WINIX SMART 1234\n"}) == ""  # already on the setup network


def _status_server(send: object) -> HTTPServer:
    """A local status endpoint whose answer is written by `send(wfile)`."""

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            send(self)  # type: ignore[operator]

        def log_message(self, *_args: object) -> None:
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _oversized(handler: BaseHTTPRequestHandler) -> None:
    # Valid JSON, just too much of it: whoever answers the unchecked request must not fill memory.
    body = b'{"active": true, "pad": "' + b"x" * 70000 + b'"}'
    handler.send_response(200)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _dripping(handler: BaseHTTPRequestHandler) -> None:
    # One byte at a time, each well inside the per-read timeout: only an overall deadline ends it.
    handler.send_response(200)
    handler.send_header("Content-Length", "100000")
    handler.end_headers()
    try:
        for _ in range(100):
            handler.wfile.write(b" ")
            handler.wfile.flush()
            time.sleep(0.05)
    except OSError:
        pass


def test_the_helper_reads_a_small_status_and_treats_a_huge_or_endless_one_as_unreachable() -> None:
    ns = _load_script_namespace()
    assert ns["STATUS_MAX_BYTES"] == 65536 and ns["STATUS_DEADLINE_S"] == 8.0
    ns["STATUS_DEADLINE_S"] = 1.0  # the real deadline, shortened so the test stays fast

    def small(handler: BaseHTTPRequestHandler) -> None:
        body = b'{"active": true, "newly_paired_count": 1}'
        handler.send_response(200)
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    for send, expected in ((small, {"active": True, "newly_paired_count": 1}), (_oversized, None), (_dripping, None)):
        server = _status_server(send)
        try:
            started = time.monotonic()
            assert ns["fetch_status"](f"http://127.0.0.1:{server.server_port}/openix/pair/status") == expected, send
            assert time.monotonic() - started < 3.0, send
        finally:
            server.shutdown()
            server.server_close()


def _slow_headers(handler: BaseHTTPRequestHandler) -> None:
    # The status line, then a header that never ends, each byte well inside the per-read timeout.
    # The body is never reached, so a deadline that is only checked between body reads misses it.
    try:
        handler.wfile.write(b"HTTP/1.1 200 OK\r\nX-Pad: ")
        for _ in range(120):
            handler.wfile.write(b"x")
            handler.wfile.flush()
            time.sleep(0.05)
    except OSError:
        pass


def test_the_helper_gives_up_on_a_status_whose_headers_drip_in() -> None:
    ns = _load_script_namespace()
    ns["STATUS_DEADLINE_S"] = 1.0  # the real deadline, shortened so the test stays fast
    server = _status_server(_slow_headers)
    try:
        started = time.monotonic()
        assert ns["fetch_status"](f"http://127.0.0.1:{server.server_port}/openix/pair/status") is None
        assert time.monotonic() - started < 3.0
    finally:
        server.shutdown()
        server.server_close()


def test_command_helper_never_raises_or_hangs() -> None:
    ns = _load_script_namespace()
    assert ns["_cmd_output"](["definitely-not-a-real-command-xyz"]) == ""
    started = time.monotonic()
    assert ns["_cmd_output"]([sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.5) == ""
    assert time.monotonic() - started < 5


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
def test_pair_ps1_waits_for_hotspot_default_network_and_confirms(tmp_path: Path) -> None:
    ha = FakeHomeAssistant([0, 1])
    srv = FakePurifier("lower", [("Neighbour", b"\x01" * 6), ("Home WiFi", HOME_BSSID)], delay=2.5)
    try:
        res = _run_ps1(
            tmp_path,
            srv,
            "-HomeSsid",
            "Home WiFi",
            "-Mac",
            MAC,
            "-Password",
            "pw",
            "-WaitSeconds",
            "30",
            "-StatusUrl",
            ha.url,
            stdin="\n",
            quiet=False,
        )
    finally:
        srv.close()
        ha.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Waiting for it" in res.stdout and 'press Enter to use "Home WiFi"' in res.stdout
    assert "[DONE]" in res.stdout
    assert srv.received["dp0400"]["ssid"] == "Home WiFi"

    srv = FakePurifier("lower", [], delay=60)
    try:
        started = time.monotonic()
        res = _run_ps1(tmp_path, srv, "-Mac", MAC, "-Password", "x")  # quiet => -NoWait
        assert res.returncode == 1 and "[ERROR]" in res.stdout and "Waiting for it" not in res.stdout
        assert time.monotonic() - started < 30
    finally:
        srv.close()


# Names a neighbour can broadcast to drive the terminal: ESC (clear screen), CR (overwrite the
# line), LF (fake a line), C1 CSI (a one-character ESC [) and a right-to-left override.
CONTROL_SSID = "Ev\x1b[2Jil\rA\nB\x9b\u202eC"


def _assert_no_raw_controls(out: str) -> None:
    for char in ("\x1b", "\x9b", "\u202e"):
        assert char not in out, ascii(out)


def test_pair_py_shows_control_characters_in_wifi_names_escaped_but_sends_them_raw(tmp_path: Path) -> None:
    # Menu, "press Enter" prompt and the final "Sending" line.
    srv = FakePurifier("lower", [(CONTROL_SSID, HOME_BSSID)])
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--password", "pw", "--home-ssid", CONTROL_SSID, stdin="\n")
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_raw_controls(res.stdout)
    shown = "Ev\\x1b[2Jil\\rA\\nB\\x9b\\u202eC"
    assert f"1) {shown}  (ch 6" in res.stdout and f'press Enter to use "{shown}"' in res.stdout
    assert srv.received["dp0400"] == {"ssid": CONTROL_SSID, "password": "pw", "bssid": HOME_BSSID}

    # The list of visible networks in the "not found" error.
    srv = FakePurifier("lower", [(CONTROL_SSID, HOME_BSSID)])
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--ssid", "Missing", "--password", "x")
    finally:
        srv.close()
    assert res.returncode == 1
    _assert_no_raw_controls(res.stdout)
    assert f"can see: {shown}" in res.stdout


def test_pair_py_shows_harmless_unusual_characters_in_wifi_names_as_they_are() -> None:
    printable = _load_script_namespace()["printable"]
    for name in ("\u5bb6\u3000Net", "My\u00a0Net", "\uf8ff Net", "Caf\u00e9 \U0001f4f6"):
        assert printable(name) == name
    # Zero-width joiner, line and paragraph separators, DEL: invisible or line-breaking.
    assert printable("a\u200db\u2028c\u2029d\x7f") == "a\\u200db\\u2028c\\u2029d\\x7f"


def test_pair_py_never_prints_a_model_name_with_control_characters(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Net", HOME_BSSID)], model=b"C5\x1b[2J45")
    try:
        res = _run_py(tmp_path, srv, "--mac", MAC, "--ssid", "Net", "--password", "x")
    finally:
        srv.close()
    assert res.returncode == 1 and "Traceback" not in res.stderr
    assert "\x1b" not in res.stdout and "Handshake OK" not in res.stdout


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
def test_pair_ps1_shows_control_characters_in_wifi_names_escaped_but_sends_them_raw(tmp_path: Path) -> None:
    shown = "Ev\\u001b[2Jil\\u000dA\\u000aB\\u009b\\u202eC"
    srv = FakePurifier("lower", [(CONTROL_SSID, HOME_BSSID)])
    try:
        res = _run_ps1(
            tmp_path,
            srv,
            "-NoWait",
            "-HomeSsid",
            CONTROL_SSID,
            "-Mac",
            MAC,
            "-Password",
            "pw",
            stdin="\n",
            quiet=False,
        )
    finally:
        srv.close()
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_raw_controls(res.stdout)
    assert f"Home Wi-Fi detected: '{shown}'" in res.stdout
    assert f"1) {shown}  (ch 6" in res.stdout and f'press Enter to use "{shown}"' in res.stdout
    assert f"Sending Wi-Fi credentials for '{shown}'" in res.stdout
    assert srv.received["dp0400"] == {"ssid": CONTROL_SSID, "password": "pw", "bssid": HOME_BSSID}

    srv = FakePurifier("lower", [(CONTROL_SSID, HOME_BSSID)])
    try:
        res = _run_ps1(tmp_path, srv, "-Mac", MAC, "-Ssid", "Missing", "-Password", "x")
    finally:
        srv.close()
    assert res.returncode == 1
    _assert_no_raw_controls(res.stdout)
    assert f"can see: {shown}" in res.stdout


@pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")
def test_pair_ps1_never_prints_a_model_name_with_control_characters(tmp_path: Path) -> None:
    srv = FakePurifier("lower", [("Net", HOME_BSSID)], model=b"C5\x1b[2J45")
    try:
        res = _run_ps1(tmp_path, srv, "-Mac", MAC, "-Ssid", "Net", "-Password", "x")
    finally:
        srv.close()
    assert res.returncode == 1
    assert "\x1b" not in res.stdout and "Handshake OK" not in res.stdout


def test_generated_scripts_are_ascii_only() -> None:
    # Windows PowerShell 5.1 reads BOM-less files as ANSI: any non-ASCII byte can become a
    # smart quote and break parsing.
    for text in (
        render_pair_ps1(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT),
        render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT),
    ):
        assert text.isascii()


def test_hostile_broker_values_cannot_break_out_of_the_scripts() -> None:
    evil = "x'; Remove-Item -Recurse /; '\"\n"
    ps1 = render_pair_ps1(broker_host=evil, auth_url=evil, mqtt_port=PORT)
    assert "\n; Remove-Item" not in ps1 and ps1.count("Remove-Item") == 2
    py = render_pair_script(broker_host=evil, auth_url=evil, mqtt_port=PORT)
    ast.parse(py)


# --- strings.json completeness -------------------------------------------------------------


def _flow_ids() -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, set[str]]]:
    """Static scan of config_flow.py: steps, abort reasons and error keys per flow class."""
    tree = ast.parse((ROOT / "custom_components/openix/config_flow.py").read_text(encoding="utf-8"))
    steps: dict[str, set[str]] = {"config": set(), "options": set()}
    aborts: dict[str, set[str]] = {"config": set(), "options": set()}
    errors: dict[str, set[str]] = {"config": set(), "options": set()}
    helper_errors: set[str] = set()
    for fn in [n for n in tree.body if isinstance(n, ast.FunctionDef)]:
        for node in ast.walk(fn):
            if fn.name == "_format_cert_error" and isinstance(node, ast.Set):
                helper_errors.update(e.value for e in node.elts if isinstance(e, ast.Constant))
            if (
                fn.name in ("_validate_ports", "_host_error")
                and isinstance(node, ast.Return)
                and isinstance(node.value, ast.Tuple)
            ):
                first = node.value.elts[0]
                if isinstance(first, ast.Constant) and isinstance(first.value, str):
                    helper_errors.add(first.value)
    for cls in [n for n in tree.body if isinstance(n, ast.ClassDef)]:
        key = "options" if "Options" in cls.name else "config"
        for node in ast.walk(cls):
            if isinstance(node, ast.AsyncFunctionDef) and node.name.startswith("async_step_"):
                steps[key].add(node.name[len("async_step_") :])
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", "")
                if name == "async_abort":
                    aborts[key].update(
                        kw.value.value
                        for kw in node.keywords
                        if kw.arg == "reason" and isinstance(kw.value, ast.Constant)
                    )
                if name == "_abort_if_unique_id_configured":
                    aborts[key].add("already_configured")
                if name == "async_set_unique_id":
                    aborts[key].add("already_in_progress")  # raised by HA while another flow is open
            if (
                isinstance(node, ast.Assign)
                and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)
            ):
                for t in node.targets:
                    if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == "errors":
                        errors[key].add(node.value.value)
    for key in errors:
        errors[key] |= helper_errors
    return steps, aborts, errors


# Steps that only act and abort (no form, menu or progress screen), so they have no text.
NO_SCREEN_STEPS = {"pair_finish"}


def test_every_flow_step_error_and_abort_has_a_translation() -> None:
    base = ROOT / "custom_components/openix"
    strings = json.loads((base / "strings.json").read_text(encoding="utf-8"))
    assert (base / "strings.json").read_bytes() == (base / "translations/en.json").read_bytes()
    steps, aborts, errors = _flow_ids()
    for flow in ("config", "options"):
        section = strings[flow]
        assert steps[flow] and errors[flow]
        for step in steps[flow] - NO_SCREEN_STEPS:
            assert step in section["step"], f"{flow} step {step!r} has no translation"
        for reason in aborts[flow]:
            assert reason in section["abort"], f"{flow} abort {reason!r} has no translation"
        for err in errors[flow]:
            assert err in section["error"], f"{flow} error {err!r} has no translation"


def _menus_and_progress() -> tuple[set[str], dict[str, set[str]]]:
    """Static scan of config_flow.py: progress actions and {menu step: option ids} it shows."""
    tree = ast.parse((ROOT / "custom_components/openix/config_flow.py").read_text(encoding="utf-8"))
    progress: set[str] = set()
    menus: dict[str, set[str]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        kws = {kw.arg: kw.value for kw in node.keywords}
        name = getattr(node.func, "attr", "")
        if name == "async_show_progress" and isinstance(kws.get("progress_action"), ast.Constant):
            progress.add(kws["progress_action"].value)
        if name == "async_show_menu" and isinstance(kws.get("step_id"), ast.Constant):
            opts = kws.get("menu_options")
            assert isinstance(opts, ast.List), "menu_options must be a literal list"
            menus[kws["step_id"].value] = {e.value for e in opts.elts}
    return progress, menus


def test_the_waiting_screens_say_that_nothing_checks_the_commands_themselves() -> None:
    # The commands check the helper, but they arrive with the screen: over plain http, or behind
    # a certificate the browser warned about, whoever is on the path can alter them. The pairing
    # page says so; the wizard shows the same commands and has to say it too.
    base = ROOT / "custom_components/openix"
    texts = json.loads((base / "strings.json").read_text(encoding="utf-8"))["options"]["progress"]
    for action in ("wait_for_purifier", "wait_for_purifier_again"):
        text = texts[action]
        assert "nothing checks the commands themselves" in text, action
        assert "plain http" in text and "certificate" in text and "network you trust" in text, action
        assert text.index("{win_cmd}") < text.index("network you trust"), action  # after the commands


def test_wizard_progress_and_menus_have_translations_and_real_steps() -> None:
    base = ROOT / "custom_components/openix"
    options = json.loads((base / "strings.json").read_text(encoding="utf-8"))["options"]
    steps, _aborts, errors = _flow_ids()
    progress, menus = _menus_and_progress()
    assert "wait_for_purifier" in progress
    for action in progress:
        text = options["progress"][action]
        # The placeholders the wizard supplies must be the only ones the text uses.
        used = set(re.findall(r"\{(\w+)\}", text))
        supplied = {"pair_url", "mac_cmd", "win_cmd"}
        if action == "wait_for_purifier_again":
            supplied.add("name")  # the one the user chose
        assert used <= supplied, used
    assert {"init", "pair_next", "pairing_timed_out"} <= set(menus)
    for step, opts in menus.items():
        translated = options["step"][step]["menu_options"]
        for opt in opts:
            assert opt in translated, f"menu {step!r} option {opt!r} has no label"
            assert opt in steps["options"], f"menu {step!r} option {opt!r} is not a step"
    # The wizard's own error ids: the failure form and the naming retry.
    assert {"auth_port_busy", "pairing_failed", "device_not_ready"} <= set(options["error"])
    assert "device_not_ready" in errors["options"]


def test_pair_commands_download_to_a_file_then_run_it() -> None:
    mac, win = pair_commands("http://ha.local:8123/")
    assert "http://ha.local:8123/openix/pair.py" in mac and "http://ha.local:8123/openix/pair.ps1" in win
    # Piping into the interpreter would take the keyboard away from the helper's questions.
    for cmd in (mac, win):
        assert "|" not in cmd and "iex" not in cmd.lower()
    assert "-o " in mac and "python3 " in mac
    assert "-OutFile" in win and "-File" in win


@pytest.fixture(params=["unpinned", "pinned"])
def form(request: pytest.FixtureRequest) -> str:
    """Which one-liner a command test runs: the fallback without a hash, or the pinned one."""
    return str(request.param)


def _mac_digests(shell: str, curl_body: str, scratch: Path) -> HelperDigests:
    """Digests matching whatever the stand-in `curl` writes, so the pinned command runs it.

    The body is run once on its own (own session: some bodies "press Ctrl-C"); if it wrote no
    file, the download fails anyway and any digest will do.
    """
    out = scratch / "probe_download"
    with contextlib.suppress(subprocess.TimeoutExpired):
        subprocess.run(
            [shell, "-c", curl_body, "curl", "-fsSLk", "URL", "-o", str(out)],
            capture_output=True,
            timeout=10,
            start_new_session=True,
        )
    data = out.read_bytes() if out.exists() else b""
    return HelperDigests(py=hashlib.sha384(data).hexdigest() if data else "0" * 96, ps1="")


def _run_mac_command(
    tmp_path: Path, shell: str, curl_body: str, *, form: str | None = None, stubs: dict[str, str] | None = None
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the Mac/Linux one-liner in a real shell with a stand-in `curl`; returns the result and its TMPDIR.

    `form` "pinned" renders the command with digests of what the stand-in writes; None or
    "unpinned" calls `pair_commands` without them. `stubs` adds more stand-in programs.
    """
    bin_dir, tmp_dir, cwd = tmp_path / "bin", tmp_path / "tmp dir", tmp_path / "cwd"
    bin_dir.mkdir()
    tmp_dir.mkdir()
    cwd.mkdir()
    for name, body in {"curl": f"# called as: curl -fsSL(k) URL -o FILE\n{curl_body}", **(stubs or {})}.items():
        (bin_dir / name).write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        (bin_dir / name).chmod(0o755)
    if form == "pinned":
        (tmp_path / "probe").mkdir()
        mac, _win = pair_commands("http://ha.local:8123", None, _mac_digests(shell, curl_body, tmp_path / "probe"))
    else:
        mac, _win = pair_commands("http://ha.local:8123")
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "TMPDIR": str(tmp_dir)}
    # A module another local user planted next to the download must not be imported by the helper.
    (tmp_dir / "argparse.py").write_text("print('PLANTED MODULE RAN')\n", encoding="utf-8")
    # The same for the hash check of the pinned command (python3 -c): it would import from the
    # current directory, which may be one somebody else can write to.
    (cwd / "hashlib.py").write_text("print('PLANTED MODULE RAN')\n", encoding="utf-8")
    # The fixed name the command used to write to, pre-created by another local user.
    (tmp_dir / "openix_pair.py").write_text("print('PRE-CREATED FILE')\n", encoding="utf-8")
    res = subprocess.run(
        [shell, "-c", mac],
        input="typed\n",
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
        cwd=cwd,
        start_new_session=True,
    )  # own process group, so a test can "press Ctrl-C" in it
    return res, tmp_dir


_POSIX_SHELLS = [
    pytest.param(
        name, marks=pytest.mark.skipif(os.name == "nt" or shutil.which(name) is None, reason=f"{name} not available")
    )
    for name in ("bash", "zsh")
]


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
def test_mac_command_runs_the_helper_from_a_private_unique_file_and_removes_it(
    tmp_path: Path, shell: str, form: str
) -> None:
    helper = "import argparse, os, sys; print(oct(os.stat(sys.argv[0]).st_mode & 0o777), sys.argv[0], input())"
    res, tmp_dir = _run_mac_command(tmp_path, shell, f"echo '{helper}' > \"$4\"", form=form)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "PLANTED" not in res.stdout and res.stderr == ""
    # Owner-only, in TMPDIR, with a random part, and the keyboard still reaches the helper.
    assert re.fullmatch(rf"0o600 {re.escape(str(tmp_dir))}/openix_pair\.\w{{6,}} typed\n", res.stdout), res.stdout
    assert sorted(p.name for p in tmp_dir.iterdir()) == ["argparse.py", "openix_pair.py"]
    assert (tmp_dir / "openix_pair.py").read_text(encoding="utf-8") == "print('PRE-CREATED FILE')\n"


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
@pytest.mark.parametrize("curl_body,status", [("exit 22", 22), ("echo 'raise SystemExit(3)' > \"$4\"", 3)])
def test_mac_command_reports_the_status_of_the_step_that_failed(
    tmp_path: Path, shell: str, curl_body: str, status: int, form: str
) -> None:
    res, _tmp_dir = _run_mac_command(tmp_path, shell, curl_body, form=form)
    assert res.returncode == status, res.stdout + res.stderr


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
@pytest.mark.parametrize(
    "curl_body",
    [
        pytest.param("kill -INT 0; sleep 5", id="during-download"),
        pytest.param("echo 'import os; os.killpg(0, 2); input()' > \"$4\"", id="during-helper"),
    ],
)
def test_mac_command_removes_the_file_when_interrupted(tmp_path: Path, shell: str, curl_body: str, form: str) -> None:
    res, tmp_dir = _run_mac_command(tmp_path, shell, curl_body, form=form)
    assert res.returncode != 0
    assert sorted(p.name for p in tmp_dir.iterdir()) == ["argparse.py", "openix_pair.py"]


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
def test_mac_command_runs_nothing_and_leaves_nothing_when_the_download_fails(
    tmp_path: Path, shell: str, form: str
) -> None:
    res, tmp_dir = _run_mac_command(tmp_path, shell, 'echo \'print("PARTIAL")\' > "$4"; exit 22', form=form)
    assert res.stdout == ""
    assert sorted(p.name for p in tmp_dir.iterdir()) == ["argparse.py", "openix_pair.py"]
    assert (tmp_dir / "openix_pair.py").read_text(encoding="utf-8") == "print('PRE-CREATED FILE')\n"


def test_windows_command_creates_a_unique_file_and_never_reuses_an_existing_one() -> None:
    _mac, win = pair_commands("http://ha.local:8123")
    assert win.isascii() and "\n" not in win
    assert "openix_pair.ps1" not in win  # the fixed name anyone could prepare in advance
    assert "[guid]::NewGuid()" in win
    # Without -Force, New-Item fails on a name that is already taken.
    assert "New-Item $f -ItemType File" in win and "-Force" not in win


_WINDOWS_SHELLS = [
    pytest.param(
        name,
        marks=pytest.mark.skipif(
            os.name != "nt" or shutil.which(name) is None, reason=f"{name} on Windows not available"
        ),
    )
    for name in ("powershell", "pwsh")
]


def _run_windows_command(
    tmp_path: Path,
    shell: str,
    helper: str | None,
    *,
    before: str = "",
    after: str = "",
    guid: str | None = None,
    form: str | None = None,
    env: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run the Windows one-liner in a real PowerShell against a local server; returns the result and its TEMP.

    `helper` is the script the server hands out (None: it answers 500). `guid` pins the random part.
    `form` "pinned" renders the command with the digest of `helper`; None or "unpinned" calls
    `pair_commands` without digests. `env` adds to the child's environment.
    """
    tmp_dir = tmp_path / "tmp dir"
    tmp_dir.mkdir()
    # The fixed name the command used to write to, pre-created by someone else.
    (tmp_dir / "openix_pair.ps1").write_text("Write-Output 'PRE-CREATED FILE'", encoding="ascii")
    if guid is not None:
        (tmp_dir / f"openix_pair.{guid}.ps1").write_text("Write-Output 'PLANTED FILE'", encoding="ascii")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"Write-Output 'ERROR BODY RAN'" if helper is None else helper.encode("ascii")
            self.send_response(500 if helper is None else 200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{server.server_port}"
            if form == "pinned":
                ps1 = hashlib.sha384(helper.encode("ascii")).hexdigest() if helper is not None else "0" * 96
                _mac, win = pair_commands(base, None, HelperDigests(py="", ps1=ps1))
            else:
                _mac, win = pair_commands(base)
            if guid is not None:
                assert win.count("[guid]::NewGuid()") == 1
                win = win.replace("[guid]::NewGuid()", f"'{guid}'")
            res = subprocess.run(
                [shell, "-NoProfile", "-Command", f"{before}{win}{after}"],
                input="typed\n",
                capture_output=True,
                text=True,
                timeout=90,
                env={**os.environ, "TEMP": str(tmp_dir), "TMP": str(tmp_dir), **(env or {})},
            )
        finally:
            server.shutdown()
    return res, tmp_dir


def _windows_temp_files(tmp_dir: Path) -> list[str]:
    """The helper files left in TEMP (PowerShell puts files of its own there too)."""
    return sorted(p.name for p in tmp_dir.glob("openix_pair*"))


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_windows_command_runs_the_helper_from_a_unique_file_and_removes_it(
    tmp_path: Path, shell: str, form: str
) -> None:
    helper = "Write-Output $PSCommandPath; Write-Output ('got ' + [Console]::In.ReadLine())"
    res, tmp_dir = _run_windows_command(
        tmp_path, shell, helper, before="$f='mine'; ", after='; "f=$f eap=$ErrorActionPreference"', form=form
    )
    assert res.returncode == 0, res.stdout + res.stderr
    path, typed, session = res.stdout.splitlines()
    assert Path(path).parent == tmp_dir
    assert re.fullmatch(r"openix_pair\.[0-9a-f-]{36}\.ps1", Path(path).name), path
    assert typed == "got typed"  # the keyboard still reaches the helper
    assert session == "f=mine eap=Continue"  # nothing leaks into the user's session
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]
    assert "PRE-CREATED" in (tmp_dir / "openix_pair.ps1").read_text(encoding="ascii")


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_windows_command_keeps_the_status_of_a_failed_helper_and_removes_the_file(
    tmp_path: Path, shell: str, form: str
) -> None:
    res, tmp_dir = _run_windows_command(tmp_path, shell, "exit 3", after='; "$? $LASTEXITCODE"', form=form)
    assert res.stdout == "False 3\n", res.stdout + res.stderr
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_windows_command_runs_nothing_and_leaves_nothing_when_the_download_fails(
    tmp_path: Path, shell: str, form: str
) -> None:
    res, tmp_dir = _run_windows_command(tmp_path, shell, None, form=form)
    assert res.returncode != 0
    assert res.stdout == "" and res.stderr != ""
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_windows_command_neither_runs_nor_touches_a_file_that_already_has_its_name(
    tmp_path: Path, shell: str, form: str
) -> None:
    res, tmp_dir = _run_windows_command(tmp_path, shell, "Write-Output 'HELPER RAN'", guid="taken", form=form)
    assert res.returncode != 0
    assert res.stdout == ""
    assert "PLANTED" in (tmp_dir / "openix_pair.taken.ps1").read_text(encoding="ascii")


def _fake_hub(events: list[dict], newly: list[str]):
    return SimpleNamespace(
        pairing_active=True,
        mqtt_port=8883,
        auth_url="https://openix.example.com:47000/auth",
        cert_store=SimpleNamespace(broker_host="openix.example.com"),
        devices={},
        get_pairing_snapshot=lambda: {
            "active": True,
            "remaining_s": 500,
            "newly_paired": newly,
            "connected_devices": [],
            "events": events,
        },
    )


def _view_request(hub):
    from aiohttp import web
    from aiohttp.test_utils import make_mocked_request

    app = web.Application()
    loaded = [SimpleNamespace(runtime_data=hub)] if hub is not None else []
    app["hass"] = SimpleNamespace(config_entries=SimpleNamespace(async_loaded_entries=lambda _domain: loaded))
    return make_mocked_request("GET", "/openix/pair", headers={"Host": "ha.local:8123"}, app=app)


def test_pair_page_shows_one_command_per_os_with_copy_buttons_and_checklist() -> None:
    import asyncio

    resp = asyncio.run(OpenixPairPageView().get(_view_request(_fake_hub([], []))))
    page = resp.text
    digests = helper_digests(
        broker_host="openix.example.com",
        auth_url="https://openix.example.com:47000/auth",
        mqtt_port=8883,
        key_required=False,
    )
    mac, win = pair_commands("http://ha.local:8123", None, digests)  # pinned to the hub's helpers
    assert resp.status == 200
    assert html.escape(mac) in page and html.escape(win) in page
    assert page.count('onclick="copyCmd(') == 2
    assert "The purifier asked Home Assistant for its certificate" in page
    assert "The purifier is connected" in page
    assert "Stuck?" in page
    assert "mTLS" not in page and "{{" not in page


def test_pair_status_events_carry_the_stage_for_the_page_checklist() -> None:
    import asyncio

    events = [
        {"time": "10:00:00", "level": "info", "message": "x", "meta": {"stage": "cert_issued", "mac": "AA"}},
        {"time": "10:00:05", "level": "info", "message": "y", "meta": {}},
    ]
    resp = asyncio.run(OpenixPairStatusView().get(_view_request(_fake_hub(events, ["id1"]))))
    body = json.loads(resp.text)
    assert [e["stage"] for e in body["events"]] == ["cert_issued", ""]
    assert body["newly_paired_count"] == 1
    assert "AA" not in resp.text  # the purifier's MAC never leaves the hub


def _page_request(hub, *, host: str = "ha.local:8123", scheme: str = "http"):
    req = _view_request(hub)
    return req.clone(headers={"Host": host}, scheme=scheme)


def test_pair_status_masks_purifier_macs_and_lan_addresses_in_event_messages() -> None:
    import asyncio

    # The real hub messages (auth_server._emit, hub._on_pairing_device_connected) embed the
    # purifier MAC and its LAN address; the status endpoint is unauthenticated.
    events = [
        {
            "time": "10:00:00",
            "level": "info",
            "message": "Purifier AA:BB:CC:DD:EE:FF (192.168.1.50) requested setup token - issued.",
            "meta": {"stage": "token", "mac": "AABBCCDDEEFF", "ip": "192.168.1.50"},
        },
        {
            "time": "10:00:03",
            "level": "warning",
            "message": "Pairing connection from fe80::1c2d:3e4f:5a6b:7c8d timed out waiting for HTTP request.",
            "meta": {},
        },
        {
            "time": "10:00:05",
            "level": "info",
            "message": "Purifier A1B2C3D4E5F6_x9 (::ffff:10.0.0.7) connected over strict local mTLS! Ready.",
            "meta": {"stage": "mqtt_connected", "device_id": "A1B2C3D4E5F6_x9", "mac": ""},
        },
    ]
    resp = asyncio.run(OpenixPairStatusView().get(_view_request(_fake_hub(events, ["A1B2C3D4E5F6_x9"]))))
    body = json.loads(resp.text)
    for secret in ("AA:BB:CC:DD", "AABBCCDD", "192.168.1.50", "fe80::1c2d", "A1B2C3D4", "10.0.0.7"):
        assert secret not in resp.text, secret
    messages = [e["message"] for e in body["events"]]
    # Enough is left to tell two purifiers apart in the log.
    assert "**:**:**:**:EE:FF" in messages[0]
    assert "E5F6" in messages[2]
    assert [e["stage"] for e in body["events"]] == ["token", "", "mqtt_connected"]
    assert body["newly_paired_count"] == 1


def test_pair_page_warns_that_commands_travel_unencrypted_over_plain_http() -> None:
    import asyncio

    page = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), scheme="http"))).text
    assert 'id="http-warning"' in page
    assert "unencrypted" in page and "same network" in page


def test_pair_page_shows_no_http_warning_when_reached_over_https() -> None:
    import asyncio

    resp = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), scheme="https")))
    assert resp.status == 200
    assert 'id="http-warning"' not in resp.text
    assert "https://ha.local:8123/openix/pair.py" in resp.text


def test_pair_page_over_http_shows_the_warning_and_not_the_https_note() -> None:
    import asyncio

    page = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), scheme="http"))).text
    assert 'id="http-warning"' in page
    assert 'id="https-note"' not in page


def test_pair_page_over_https_notes_that_a_certificate_warning_was_the_only_check() -> None:
    import asyncio

    resp = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), scheme="https")))
    page = resp.text
    assert resp.status == 200
    assert 'id="https-note"' in page and 'id="http-warning"' not in page
    note = re.search(r'<div id="https-note"[^>]*>(.*?)</div>', page, re.S)
    assert note is not None
    # A self-signed certificate: the server cannot tell whether the browser trusted it, and the
    # commands skip the check themselves, so the browser's warning was the only one.
    text = note.group(1)
    assert "warned" in text and "only check" in text and "do not check the certificate" in text
    assert "network you trust" in text
    assert "<script" not in note.group(0)


@pytest.mark.parametrize(
    "host",
    [
        'ha.local";touch /tmp/pwned;"',
        "ha.local$(id)",
        "ha.local:8123/x' ; rm -rf ~ ; '",
        "ha.local`id`",
        "ha.local;calc",
        "ha local",
    ],
)
def test_pair_page_refuses_to_build_commands_from_an_unsafe_host_header(host: str) -> None:
    import asyncio

    resp = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), host=host)))
    assert resp.status == 400
    assert "/openix/pair.py" not in resp.text and "/openix/pair.ps1" not in resp.text


@pytest.mark.parametrize(
    "host", ["ha.local:8123", "homeassistant", "192.168.1.10:8123", "[fd00::10]:8123", "ha.example.com"]
)
def test_pair_page_accepts_ordinary_host_headers(host: str) -> None:
    import asyncio

    resp = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], []), host=host)))
    assert resp.status == 200
    assert f"http://{host}/openix/pair.py" in resp.text


def test_pair_commands_single_quote_the_url_for_the_shell() -> None:
    mac, win = pair_commands("http://ha.local:8123")
    assert "curl -fsSL 'http://ha.local:8123/openix/pair.py' -o" in mac
    assert "irm 'http://ha.local:8123/openix/pair.ps1' -OutFile" in win
    # A quote inside the URL cannot end the literal early.
    mac, win = pair_commands("http://h'x")
    assert "'http://h'\\''x/openix/pair.py'" in mac
    assert "'http://h''x/openix/pair.ps1'" in win


# --- a refused purifier -------------------------------------------------------------------

_TAIL = MAC.replace(":", "")[-4:].upper()


def _event(stage: str, tail: str = _TAIL, time_: str = "10:00:30") -> dict[str, str]:
    return {"time": time_, "level": "warning", "message": f"{stage} {tail}", "stage": stage, "mac_tail": tail}


def _helper_output(kind: str, tmp_path: Path, ha: FakeHomeAssistant, seconds: str) -> str:
    srv = FakePurifier("lower", [("Home WiFi", HOME_BSSID)])
    try:
        if kind == "py":
            res = _run_py(
                tmp_path,
                srv,
                "--mac",
                MAC,
                "--ssid",
                "Home WiFi",
                "--password",
                "pw",
                "--status-url",
                ha.url,
                "--confirm-seconds",
                seconds,
            )
        else:
            res = _run_ps1(
                tmp_path,
                srv,
                "-Mac",
                MAC,
                "-Ssid",
                "Home WiFi",
                "-Password",
                "pw",
                "-StatusUrl",
                ha.url,
                "-ConfirmSeconds",
                seconds,
            )
    finally:
        srv.close()
        ha.close()
    assert res.returncode == 0, res.stdout + res.stderr
    assert "Traceback" not in res.stderr
    return res.stdout


_HELPERS = [
    "py",
    pytest.param("ps1", marks=pytest.mark.skipif(_pwsh() is None, reason="PowerShell (pwsh) not installed")),
]


@pytest.mark.parametrize("kind", _HELPERS)
@pytest.mark.parametrize(
    "stage,said",
    [
        ("already_paired", "already paired"),
        ("other_purifier", "open for a different purifier"),
    ],
)
def test_the_helper_says_at_once_that_a_known_purifier_needs_the_re_pair_choice(
    tmp_path: Path, kind: str, stage: str, said: str
) -> None:
    ha = FakeHomeAssistant([0], events=[[], [_event("token", "0000")], [_event(stage)]])
    started = time.monotonic()
    out = _helper_output(kind, tmp_path, ha, "60")
    assert time.monotonic() - started < 40
    assert said in out and "Re-pair a Purifier" in out
    # Refused by a window for another purifier, this one may also be new
    assert ("Pair a New Purifier" in out) == (stage == "other_purifier")
    assert "Check:" not in out and "[DONE]" not in out
    # Seen on a C545: it keeps asking for two minutes; after that only the helper brings it back
    assert "still blinks 2 minutes after that, run this helper again" in out
    assert ("offline" in out) == (stage == "already_paired")


@pytest.mark.parametrize("kind", _HELPERS)
def test_the_helper_does_not_ask_for_a_name_because_a_re_paired_purifier_has_one(tmp_path: Path, kind: str) -> None:
    out = _helper_output(kind, tmp_path, FakeHomeAssistant([0, 1]), "30")
    assert "[DONE]" in out and "Home Assistant screen" in out
    assert "to name it" not in out


def test_everything_that_mentions_the_wifi_button_covers_a_light_that_already_blinks() -> None:
    """A refused purifier blinks all the time, so "until it blinks" says nothing to its owner."""
    import asyncio

    page = asyncio.run(OpenixPairPageView().get(_page_request(_fake_hub([], [])))).text
    strings = json.loads((ROOT / "custom_components/openix/strings.json").read_text(encoding="utf-8"))
    texts = {
        "py": render_pair_script(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT),
        "ps1": render_pair_ps1(broker_host=BROKER, auth_url=AUTH, mqtt_port=PORT),
        "page": page,
        "wizard": strings["options"]["progress"]["wait_for_purifier"],
        "wizard, re-pair": strings["options"]["progress"]["wait_for_purifier_again"],
    }
    for name, text in texts.items():
        assert "even if its light already blinks" in text, name
        assert not re.search(r"until (it|its light) blinks", text), name


@pytest.mark.parametrize("kind", _HELPERS)
def test_the_helper_ignores_refusals_that_are_old_or_about_another_purifier(tmp_path: Path, kind: str) -> None:
    old = _event("already_paired", time_="09:00:00")
    ha = FakeHomeAssistant([0], events=[[old], [old, _event("already_paired", "0000")]])
    out = _helper_output(kind, tmp_path, ha, "1")
    assert "already paired" not in out and "has not shown up" in out


@pytest.mark.parametrize("kind", _HELPERS)
def test_the_helper_keeps_waiting_when_another_device_asked_and_mentions_it_at_the_end(
    tmp_path: Path, kind: str
) -> None:
    events = [[], [_event("second_address")]]
    assert "[DONE]" in _helper_output(kind, tmp_path, FakeHomeAssistant([0, 0, 1], events=events), "30")
    out = _helper_output(kind, tmp_path, FakeHomeAssistant([0], events=events), "1")
    assert "another address" in out


def test_pair_status_gives_only_the_end_of_the_mac() -> None:
    import asyncio

    events = [
        {"time": "1", "level": "warning", "message": "x", "meta": {"stage": "already_paired", "mac": "AABBCCDDEEFF"}},
        {"time": "2", "level": "info", "message": "y", "meta": {"mac": "AA:BB:CC:DD:EE:01"}},
        {"time": "3", "level": "info", "message": "z", "meta": {}},
    ]
    resp = asyncio.run(OpenixPairStatusView().get(_view_request(_fake_hub(events, []))))
    assert [e["mac_tail"] for e in json.loads(resp.text)["events"]] == ["EEFF", "EE01", ""]
    assert "CC" not in resp.text


def test_mac_tail_is_empty_for_anything_but_a_full_mac() -> None:
    assert mac_tail("aa-bb-cc-dd-ee-ff") == "EEFF"
    # A device id ends in a setup token, not in the MAC: its end would match no purifier
    assert mac_tail("A1B2C3D4E5F6_x9") == ""
    assert mac_tail("A1B2C3D4E5F6X9") == ""
    assert mac_tail("not a mac") == ""
    assert mac_tail("AA:BB:CC:DD:EE") == ""
    assert mac_tail("") == ""


@pytest.mark.parametrize(
    "status",
    [
        None,
        {},
        {"events": None},
        {"events": "x"},
        {"events": {"stage": "already_paired"}},
        {"events": 3},
    ],
)
def test_the_helper_reads_no_events_from_a_status_without_an_event_list(status: object) -> None:
    ns = _load_script_namespace()
    assert ns["status_events"](status) == []
    assert ns["refusal_of"](status, MAC, set()) == ""


def test_the_helper_skips_event_entries_that_are_not_objects() -> None:
    ns = _load_script_namespace()
    good = _event("already_paired")
    status = {"events": ["already_paired", None, 7, ["stage"], good]}
    assert ns["status_events"](status) == [good]
    assert ns["refusal_of"](status, MAC, set()) == "already_paired"


def test_pair_page_can_tell_that_a_purifier_is_already_paired() -> None:
    import asyncio

    page = asyncio.run(OpenixPairPageView().get(_view_request(_fake_hub([], [])))).text
    assert 'id="refused-note"' in page and "Re-pair a Purifier" in page
    assert 'stages.has("already_paired")' in page
    assert "still blinks after 2 minutes, run the helper again" in page
    assert "to name your purifier" not in page  # a re-paired one has its name already
