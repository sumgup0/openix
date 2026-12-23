"""The one-liners download the helper without trusting the connection and check its SHA-384."""

from __future__ import annotations

import asyncio
import functools
import hashlib
import os
import re
import shutil
import ssl
import subprocess
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
import test_provisioning
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from openix.provisioning import (
    HelperDigests,
    OpenixPairPageView,
    OpenixPairPs1View,
    OpenixPairScriptView,
    helper_digests,
    pair_commands,
    render_pair_ps1,
    render_pair_script,
)
from test_provisioning import (
    _POSIX_SHELLS,
    _WINDOWS_SHELLS,
    _fake_hub,
    _page_request,
    _run_mac_command,
    _run_windows_command,
    _windows_temp_files,
)

SETTINGS = {"broker_host": "openix.example.com", "auth_url": "https://openix.example.com:47000/auth", "mqtt_port": 8883}
BASE = "https://ha.local:8123"


def _sha384(text: str) -> str:
    return hashlib.sha384(text.encode("ascii")).hexdigest()


def test_digests_are_of_the_helpers_rendered_without_an_address_of_their_own() -> None:
    # The status address depends on how the request arrived (proxy, scheme); the pinned helper
    # must not, or the hash in the command could never be known in advance.
    for key_required in (False, True):
        digests = helper_digests(**SETTINGS, key_required=key_required)
        assert digests.py == _sha384(render_pair_script(**SETTINGS, key_required=key_required))
        assert digests.ps1 == _sha384(render_pair_ps1(**SETTINGS, key_required=key_required))
        assert len(digests.py) == len(digests.ps1) == 96
    assert helper_digests(**SETTINGS, key_required=True) != helper_digests(**SETTINGS, key_required=False)


def test_pinned_commands_skip_the_certificate_check_but_carry_the_hash_and_the_status_address() -> None:
    digests = HelperDigests(py="a" * 96, ps1="b" * 96)
    mac, win = pair_commands(BASE, "K" * 16, digests)
    assert f"curl -fsSLk '{BASE}/openix/pair.py?pinned' -o" in mac
    assert '$c="$env:SystemRoot\\System32\\curl.exe"' in win  # the Windows copy, not one on PATH
    assert f"& $c -fsSLk -o $f '{BASE}/openix/pair.ps1?pinned'" in win
    assert "a" * 96 in mac and "sha384" in mac
    assert "b" * 96 in win and "-Algorithm SHA384" in win
    assert f"--status-url '{BASE}/openix/pair/status' --window-key {'K' * 16}" in mac
    assert f"-StatusUrl '{BASE}/openix/pair/status' -WindowKey {'K' * 16}" in win
    # irm only as the fallback without that curl.exe, and with its normal certificate check
    assert win.count("irm ") == 1 and f"else {{ irm '{BASE}/openix/pair.ps1?pinned' -OutFile $f }}" in win
    assert "SkipCertificateCheck" not in win and "CertificateValidationCallback" not in win
    for cmd in (mac, win):
        # Never piped into an interpreter ("||" is fine): that would take the keyboard away
        assert re.search(r"(?<!\|)\|(?!\|)", cmd) is None and "iex" not in cmd.lower() and cmd.isascii()


def _served(view: object, hub: object, query: str) -> str:
    request = _page_request(hub)
    request = request.clone(rel_url=str(request.rel_url.with_path(view.url)) + query)  # type: ignore[attr-defined]
    return asyncio.run(view.get(request)).text  # type: ignore[attr-defined]


def _pairing_hub(*, key: str | None = None) -> object:
    hub = _fake_hub([], [])
    hub.pairing_active = True
    hub.window_key = key
    snapshot = {**hub.get_pairing_snapshot(), "window_key_required": key is not None}
    hub.get_pairing_snapshot = lambda: snapshot
    return hub


@pytest.mark.parametrize("key", [None, "K" * 16])
def test_the_page_shows_the_hash_of_exactly_what_the_pinned_download_serves(key: str | None) -> None:
    hub = _pairing_hub(key=key)
    page = asyncio.run(OpenixPairPageView().get(_page_request(hub))).text
    py = _served(OpenixPairScriptView(), hub, "?pinned")
    ps1 = _served(OpenixPairPs1View(), hub, "?pinned")
    assert _sha384(py) in page and _sha384(ps1) in page
    # Without ?pinned the helper still knows where to ask, for people who save and run it by hand
    plain = _served(OpenixPairScriptView(), hub, "")
    assert "/openix/pair/status" in plain and "/openix/pair/status" not in py


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
def test_mac_command_runs_the_helper_only_if_its_hash_matches(
    tmp_path: Path, shell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    helper = "import sys; print('HELPER RAN', sys.argv[1:])"
    good = HelperDigests(py=hashlib.sha384((helper + "\n").encode()).hexdigest(), ps1="")
    for name, digests, ran in (("good", good, True), ("bad", HelperDigests(py="0" * 96, ps1=""), False)):
        monkeypatch.setattr(test_provisioning, "pair_commands", functools.partial(pair_commands, digests=digests))
        (tmp_path / name).mkdir()
        res, tmp_dir = _run_mac_command(tmp_path / name, shell, f"""printf '%s\\n' "{helper}" > "$4" """)
        assert ("HELPER RAN ['--status-url', 'http://ha.local:8123/openix/pair/status']" in res.stdout) is ran, res
        assert (res.returncode == 0) is ran
        assert ("not the one Home Assistant offered" in res.stderr) is not ran
        assert not list(tmp_dir.glob("openix_pair.??????"))


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
def test_pinned_mac_command_reports_a_failed_download_as_curl_failing_and_not_as_another_helper(
    tmp_path: Path, shell: str
) -> None:
    res, tmp_dir = _run_mac_command(tmp_path, shell, 'echo \'print("PARTIAL")\' > "$4"; exit 22', form="pinned")
    assert res.returncode == 22, res.stdout + res.stderr
    assert res.stdout == ""
    assert "not the one Home Assistant offered" not in res.stderr
    assert sorted(p.name for p in tmp_dir.iterdir()) == ["argparse.py", "openix_pair.py"]


@pytest.mark.parametrize("shell", _POSIX_SHELLS)
def test_pinned_mac_command_without_a_working_python3_shows_that_and_not_a_wrong_helper(
    tmp_path: Path, shell: str
) -> None:
    # The macOS stub that offers to install the developer tools, or no python3 at all: the user
    # must see that, not "the downloaded helper is not the one Home Assistant offered".
    stub = "echo 'xcode-select: note: No developer tools were found, requesting install.' >&2; exit 1"
    res, tmp_dir = _run_mac_command(
        tmp_path, shell, 'echo \'print("HELPER RAN")\' > "$4"', form="pinned", stubs={"python3": stub}
    )
    assert res.returncode != 0
    assert "No developer tools were found" in res.stderr
    assert "not the one Home Assistant offered" not in res.stderr, res.stderr
    assert "HELPER RAN" not in res.stdout
    assert sorted(p.name for p in tmp_dir.iterdir()) == ["argparse.py", "openix_pair.py"]


def test_the_message_of_the_hash_check_fits_in_the_single_quoted_shell_argument() -> None:
    from openix.provisioning import _NOT_OFFERED, _PY_HASH_CHECK

    assert "'" not in _PY_HASH_CHECK and "'" not in _NOT_OFFERED and '"' not in _NOT_OFFERED
    assert _NOT_OFFERED in _PY_HASH_CHECK


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_windows_command_runs_the_helper_only_if_its_hash_matches(
    tmp_path: Path, shell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    helper = "param([string]$StatusUrl) Write-Output ('HELPER RAN ' + $StatusUrl); exit 4"
    good = HelperDigests(py="", ps1=hashlib.sha384(helper.encode("ascii")).hexdigest())
    for name, digests, ran in (("good", good, True), ("bad", HelperDigests(py="", ps1="0" * 96), False)):
        monkeypatch.setattr(test_provisioning, "pair_commands", functools.partial(pair_commands, digests=digests))
        (tmp_path / name).mkdir()
        res, tmp_dir = _run_windows_command(tmp_path / name, shell, helper, after='; "status $LASTEXITCODE"')
        assert ("HELPER RAN http://127.0.0.1:" in res.stdout) is ran, res.stdout + res.stderr
        if ran:
            assert res.stdout.rstrip().endswith("status 4")  # the helper's own exit code survives
        else:
            assert res.returncode != 0 and "not the one Home Assistant offered" in res.stderr
        assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]  # only the pre-created decoy is left


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_runs_nothing_when_the_download_fails(
    tmp_path: Path, shell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    digests = HelperDigests(py="", ps1="0" * 96)
    monkeypatch.setattr(test_provisioning, "pair_commands", functools.partial(pair_commands, digests=digests))
    res, tmp_dir = _run_windows_command(tmp_path, shell, None)
    assert res.returncode != 0 and res.stdout == ""
    assert "Could not download" in res.stderr
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]


def _self_signed_context(tmp_path: Path) -> ssl.SSLContext:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "not-trusted.test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_file, key_file = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()
        )
    )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert_file, key_file)
    return ctx


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_works_with_a_certificate_windows_does_not_trust(tmp_path: Path, shell: str) -> None:
    # Home Assistant with its own self-signed certificate: irm refused it (UntrustedRoot, C545 run
    # of 2026-12-22), so the one-liner never got as far as the purifier.
    helper = "param([string]$StatusUrl) Write-Output ('HELPER RAN ' + $StatusUrl)"

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = helper.encode("ascii")
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = _self_signed_context(tmp_path).wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            base = f"https://127.0.0.1:{server.server_port}"
            digests = HelperDigests(py="", ps1=hashlib.sha384(helper.encode("ascii")).hexdigest())
            _mac, pinned = pair_commands(base, None, digests)
            _mac, plain = pair_commands(base)
            run = functools.partial(
                subprocess.run,
                input="",
                capture_output=True,
                text=True,
                timeout=90,
                env={**os.environ, "TEMP": str(tmp_path), "TMP": str(tmp_path)},
            )
            refused = run([shell, "-NoProfile", "-Command", plain])
            worked = run([shell, "-NoProfile", "-Command", pinned])
        finally:
            server.shutdown()
    assert refused.returncode != 0 and "HELPER RAN" not in refused.stdout  # what happened before
    assert worked.returncode == 0, worked.stdout + worked.stderr
    assert worked.stdout.strip() == f"HELPER RAN {base}/openix/pair/status"


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_ps1_helper_reads_the_status_from_a_home_assistant_with_a_self_signed_certificate(
    tmp_path: Path, shell: str
) -> None:
    # Invoke-RestMethod refused the certificate and the helper swallowed that, so it never showed
    # "connected", "already paired" or a refusal. pair.py has always skipped the check here: the
    # status holds nothing secret and only decides which message is printed.
    script = render_pair_ps1(**SETTINGS)
    function = re.search(r"^function Get-PairStatus\(.*?^}\n", script, re.S | re.M)
    assert function is not None
    # Looking a missing command up costs about a second (module analysis), on every status request
    # and before the first step: on Linux, without curl.exe, that broke the helper's timing in CI.
    assert "Get-Command" not in function.group(0)

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"active": true, "newly_paired_count": 1, "events": []}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args: object) -> None:
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.socket = _self_signed_context(tmp_path).wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            probe = tmp_path / "probe.ps1"
            probe.write_text(
                function.group(0)
                + f"$st = Get-PairStatus 'https://127.0.0.1:{server.server_port}/openix/pair/status'\n"
                + '"count=$($st.newly_paired_count) active=$($st.active)"\n'
                + "$dead = Get-PairStatus 'https://127.0.0.1:9/openix/pair/status'\n"
                + '"dead=$($null -eq $dead)"\n',
                encoding="ascii",
            )
            res = subprocess.run(
                [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(probe)],
                capture_output=True,
                text=True,
                timeout=90,
            )
        finally:
            server.shutdown()
    assert res.stdout.splitlines() == ["count=1 active=True", "dead=True"], res.stdout + res.stderr
    assert res.returncode == 0  # a failed request must not become the helper's exit status


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_ps1_helper_treats_an_oversized_status_as_unreachable(tmp_path: Path, shell: str) -> None:
    # The status request is not checked, so whoever answers it must not be able to make the
    # helper hold an answer of any size.
    script = render_pair_ps1(**SETTINGS)
    function = re.search(r"^function Get-PairStatus\(.*?^}\n", script, re.S | re.M)
    assert function is not None
    server = test_provisioning._status_server(test_provisioning._oversized)
    try:
        probe = tmp_path / "probe.ps1"
        probe.write_text(
            function.group(0)
            + f"$st = Get-PairStatus 'http://127.0.0.1:{server.server_port}/openix/pair/status'\n"
            + '"none=$($null -eq $st)"\n',
            encoding="ascii",
        )
        res = subprocess.run(
            [shell, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(probe)],
            capture_output=True,
            text=True,
            timeout=90,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert res.stdout.splitlines() == ["none=True"], res.stdout + res.stderr
    assert res.returncode == 0


# Makes System32\curl.exe look absent to the command, for the fallback tests only. Pointing
# SystemRoot elsewhere is not an option: Windows PowerShell 5.1 then fails to start the helper
# ("Loading managed Windows PowerShell failed with error 8009001d") and irm cannot load Winsock.
# A function named Test-Path in the session shadows the cmdlet inside the command's & { } block.
# Every other call is passed on unchanged: Get-FileHash in 5.1 is a script that calls Test-Path too.
_NO_SYSTEM_CURL = (
    "function Test-Path { [CmdletBinding()] param([Parameter(Position=0)][string[]]$Path, "
    "[string[]]$LiteralPath, [Microsoft.PowerShell.Commands.TestPathType]$PathType) "
    "if ($LiteralPath -like '*\\System32\\curl.exe') { return $false }; "
    "Microsoft.PowerShell.Management\\Test-Path @PSBoundParameters }; "
)


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_falls_back_to_irm_without_the_windows_curl_and_still_checks_the_hash(
    tmp_path: Path, shell: str
) -> None:
    helper = "param([string]$StatusUrl) Write-Output ('HELPER RAN ' + $StatusUrl); exit 4"
    (tmp_path / "good").mkdir()
    res, tmp_dir = _run_windows_command(
        tmp_path / "good", shell, helper, before=_NO_SYSTEM_CURL, after='; "status $LASTEXITCODE"', form="pinned"
    )
    assert "HELPER RAN http://127.0.0.1:" in res.stdout, res.stdout + res.stderr
    assert res.stdout.rstrip().endswith("status 4")  # the helper's own exit code survives
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_falling_back_to_irm_runs_nothing_whose_hash_differs(
    tmp_path: Path, shell: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    digests = HelperDigests(py="", ps1="0" * 96)
    monkeypatch.setattr(test_provisioning, "pair_commands", functools.partial(pair_commands, digests=digests))
    res, tmp_dir = _run_windows_command(tmp_path, shell, "Write-Output 'HELPER RAN'", before=_NO_SYSTEM_CURL)
    assert res.returncode != 0 and "HELPER RAN" not in res.stdout
    assert "not the one Home Assistant offered" in res.stderr, res.stderr
    assert _windows_temp_files(tmp_dir) == ["openix_pair.ps1"]


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_uses_the_windows_curl_and_not_one_found_first_on_path(
    tmp_path: Path, shell: str
) -> None:
    # Any program would do as the stand-in; a copy of a signed Windows one is not blocked, and if
    # it ran instead of curl, the download would fail.
    system32 = Path(os.environ["SYSTEMROOT"]) / "System32"
    assert (system32 / "curl.exe").exists()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    shutil.copyfile(system32 / "hostname.exe", bin_dir / "curl.exe")
    helper = "param([string]$StatusUrl) Write-Output ('HELPER RAN ' + $StatusUrl)"
    res, _tmp_dir = _run_windows_command(
        tmp_path, shell, helper, form="pinned", env={"PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}"}
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "HELPER RAN http://127.0.0.1:" in res.stdout


@pytest.mark.parametrize("shell", _WINDOWS_SHELLS)
def test_pinned_windows_command_keeps_the_curl_path_out_of_the_users_session(tmp_path: Path, shell: str) -> None:
    res, _tmp_dir = _run_windows_command(
        tmp_path, shell, "Write-Output 'HELPER RAN'", before="$c='mine'; ", after='; "c=$c"', form="pinned"
    )
    assert res.stdout.splitlines() == ["HELPER RAN", "c=mine"], res.stdout + res.stderr
