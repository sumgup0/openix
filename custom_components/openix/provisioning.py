"""Guided browser pairing assistant & pre-configured zero-dependency script server.

Serves three Home Assistant HTTP views:
- GET /openix/pair         Clean guided setup page with live pairing log & 1-click download
- GET /openix/pair/status  Live JSON pairing timeline and newly connected devices
- GET /openix/pair.py      Self-contained Python 3 pairing script pre-filled with this HA's
                           broker hostname, auth URL, and MQTT port + automatic MAC detection
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
from typing import NamedTuple

from aiohttp import web

from homeassistant.components.http import HomeAssistantView
from homeassistant.core import HomeAssistant

from .auth_server import WINDOW_KEY_LEN
from .const import (
    PAIR_PAGE_PATH,
    PAIR_PS1_PATH,
    PAIR_SCRIPT_PATH,
    PAIR_STATUS_PATH,
)
from .runtime import get_loaded_hub

# Scripts and status must never be served from a browser/proxy cache (they embed live settings).
_NO_STORE = {"Cache-Control": "no-store"}

# Masking for the unauthenticated /openix/pair/status JSON. The hub's pairing log embeds the
# purifier MAC (colon form or bare, also inside Winix device ids) and its LAN address; anyone
# who can reach Home Assistant while the window is open may poll that endpoint, so only the last
# two MAC octets survive (enough to tell two purifiers apart in the log) and addresses are hidden.
# The authenticated config-flow wizard reads the hub snapshot directly and keeps full detail.
_MAC_SEPARATED_RE = re.compile(
    r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])"
)
_MAC_BARE_RE = re.compile(r"(?<![0-9A-Za-z])[0-9A-Fa-f]{12}(?![0-9A-Fa-f])")
# Candidate address tokens; each is confirmed with ipaddress so plain numbers and times stay.
_ADDRESS_TOKEN_RE = re.compile(r"[0-9A-Fa-f:.]*[:.][0-9A-Fa-f:.]*(?:%[0-9A-Za-z_.-]+)?")
_ADDRESS_HIDDEN = "[address hidden]"


def _mask_address_token(match: re.Match[str]) -> str:
    token = match.group(0)
    core = token.rstrip(".:")
    try:
        ipaddress.ip_address(core.split("%", 1)[0])
    except ValueError:
        return token
    return _ADDRESS_HIDDEN + token[len(core) :]


def redact_pairing_text(text: str) -> str:
    """Mask MAC addresses to their last two octets and hide IPv4/IPv6 addresses."""
    text = _MAC_SEPARATED_RE.sub(lambda m: "**:**:**:**:" + m.group(0)[-5:].replace("-", ":"), text)
    text = _MAC_BARE_RE.sub(lambda m: "********" + m.group(0)[-4:], text)
    return _ADDRESS_TOKEN_RE.sub(_mask_address_token, text)


def mac_tail(mac: str) -> str:
    """The last two octets of a full MAC, which the log lines show anyway; "" for anything else."""
    bare = re.sub(r"[:-]", "", mac)
    return bare[-4:].upper() if re.fullmatch(r"[0-9A-Fa-f]{12}", bare) else ""


# Stands in the page's commands until its script puts in the key. The helper rejects it.
_KEY_PLACEHOLDER = "KEY_FROM_HOME_ASSISTANT"


# Asks the helper views for the helper as it was hashed: without the status address, which
# depends on how the request arrives (scheme, Host, a proxy in between).
PINNED_QUERY = "pinned"


class HelperDigests(NamedTuple):
    """SHA-384 (lower-case hex) of each helper as served with `?pinned`."""

    py: str
    ps1: str


def helper_digests(
    *, broker_host: str, auth_url: str, mqtt_port: int, key_required: bool
) -> HelperDigests:
    """What the one-liners must find in the file they downloaded before they run it.

    The commands are shown by the logged-in wizard or the pairing page; the download may cross a
    connection nobody can vouch for (plain http, or https with a self-signed certificate that
    the download tools refuse). With the hash in the command, whoever can alter the download
    can no longer alter what runs. Somebody who can alter the page that shows the command
    still can; that is the same as before.
    """
    return HelperDigests(
        py=_sha384(
            render_pair_script(
                broker_host=broker_host,
                auth_url=auth_url,
                mqtt_port=mqtt_port,
                key_required=key_required,
            )
        ),
        ps1=_sha384(
            render_pair_ps1(
                broker_host=broker_host,
                auth_url=auth_url,
                mqtt_port=mqtt_port,
                key_required=key_required,
            )
        ),
    )


def _sha384(text: str) -> str:
    return hashlib.sha384(text.encode("utf-8")).hexdigest()


_NOT_OFFERED = "The downloaded helper is not the one Home Assistant offered. Nothing was run. Copy the command again."
# Unless the file (argv 1) has the SHA-384 in argv 2, prints _NOT_OFFERED to stderr and exits 1
# (sys.exit with a string). The message comes from the check itself, so any other failure of this
# step (no python3, the macOS stub that offers the developer tools, an unreadable file) shows its
# own error instead. It sits inside a single-quoted shell argument: no quote of either kind in it.
_PY_HASH_CHECK = (
    "import hashlib,sys;"
    'hashlib.sha384(open(sys.argv[1],"rb").read()).hexdigest()==sys.argv[2] '
    f'or sys.exit("{_NOT_OFFERED}")'
)


def pair_commands(
    ha_base: str, window_key: str | None = None, digests: HelperDigests | None = None
) -> tuple[str, str]:
    """One copy-paste command per OS: download the helper to a temp file and run it.

    With `digests` the download skips the certificate check and the file is run only if its
    SHA-384 matches (see `helper_digests`); the status address is then passed as an argument,
    because the pinned helper has none of its own. Without them (no hub to render for) the
    commands rely on the connection, as they always did.

    `window_key` goes only into what the logged-in wizard shows: this module's views answer
    without a login, so neither the page nor the helpers they serve may contain it.

    A temp file (not a pipe) keeps the keyboard free for the helper's questions.
    Returns (mac_linux_command, windows_powershell_command).
    """
    base = ha_base.rstrip("/")
    # The URL is always a single-quoted literal, so nothing in it can end the argument or expand.
    pinned = f"?{PINNED_QUERY}" if digests is not None else ""
    script_url = _sh_single_quoted(f"{base}{PAIR_SCRIPT_PATH}{pinned}")
    ps1_url = _ps_single_quoted(f"{base}{PAIR_PS1_PATH}{pinned}")
    status_url = f"{base}{PAIR_STATUS_PATH}"
    # /tmp is shared: mktemp creates an owner-only file under a name nobody can prepare in advance
    # (the template must end in the X's for macOS), and -I keeps python3 from importing modules
    # that someone else left next to it. The trap removes the file, also after Ctrl-C (INT is named
    # because not every shell runs the EXIT trap then); the subshell keeps it out of the user's
    # shell and returns the status of the step that failed.
    mac_key = f" --window-key {window_key}" if window_key else ""
    if digests is None:
        mac_run = f'curl -fsSL {script_url} -o "$f" && python3 -I "$f"{mac_key}'
    else:
        # -k: the hash vouches for the file, so a self-signed certificate must not stop the
        # download. The check runs only after curl succeeded and prints its own message.
        mac_run = (
            f'curl -fsSLk {script_url} -o "$f" && '
            f"python3 -I -c '{_PY_HASH_CHECK}' \"$f\" {digests.py} && "
            f'python3 -I "$f" --status-url {_sh_single_quoted(status_url)}{mac_key}'
        )
    mac = (
        '(f="$(mktemp "${TMPDIR:-/tmp}/openix_pair.XXXXXX")" && '
        """trap 'rm -f "$f"' EXIT INT && """
        f"{mac_run})"
    )
    # The same for Windows: a random name, and New-Item without -Force fails if it is taken. It must
    # end in .ps1 for -File. Stop makes a failed step end the command instead of running whatever is
    # in the file; & { } keeps that setting and $f out of the user's session. finally also runs
    # after Ctrl-C. The block always sets $? to True, so cmd reports the helper's status once more.
    win_key = f" -WindowKey {window_key}" if window_key else ""
    if digests is None:
        win_get = f"irm '{ps1_url}' -OutFile $f; "
        win_args = win_key
    else:
        # curl.exe (in Windows since 10 1803) and not irm: Windows PowerShell 5.1 has no way to
        # skip the certificate check for one request. The Windows copy by its full path, not
        # whichever curl.exe comes first on PATH. A native program's failure is not an error to
        # PowerShell, hence the explicit throw. Without it (older Windows, Server 2016) irm
        # downloads instead, with its normal certificate check: that works over plain http or
        # with a certificate the computer trusts, and Stop makes its failure end the command.
        # Either way the hash is checked before anything runs. -ne compares without regard to case.
        win_get = (
            '$c="$env:SystemRoot\\System32\\curl.exe"; '
            f"if (Test-Path -LiteralPath $c) {{ & $c -fsSLk -o $f '{ps1_url}'; "
            "if ($LASTEXITCODE) { throw 'Could not download the pairing helper from Home Assistant.' } } "
            f"else {{ irm '{ps1_url}' -OutFile $f }}; "
            f"if ((Get-FileHash -LiteralPath $f -Algorithm SHA384).Hash -ne '{digests.ps1}') "
            f"{{ throw '{_NOT_OFFERED}' }}; "
        )
        win_args = f" -StatusUrl '{_ps_single_quoted(status_url)}'{win_key}"
    win = (
        "& { $ErrorActionPreference='Stop'; "
        '$f="$env:TEMP\\openix_pair.$([guid]::NewGuid()).ps1"; $null=New-Item $f -ItemType File; '
        f"try {{ {win_get}"
        f"powershell -NoProfile -ExecutionPolicy Bypass -File $f{win_args}"
        " } finally { Remove-Item -LiteralPath $f } }; cmd /c exit $LASTEXITCODE"
    )
    return mac, win


def _sh_single_quoted(value: str) -> str:
    """Quote for a POSIX shell: a single-quoted literal, with each ' written as '\\''."""
    return "'" + value.replace("'", "'\\''") + "'"


# The pair page builds its commands from the Host header the visitor sent. A real browser only
# sends a hostname, IPv4 or bracketed IPv6 plus an optional port; anything else (quotes, $, `,
# ;, spaces) has no business in a copy-paste shell command, so the page refuses to render it.
_HOST_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
_SAFE_HOST_RE = re.compile(
    rf"(?:{_HOST_LABEL}(?:\.{_HOST_LABEL})*\.?|\[(?P<ipv6>[0-9A-Fa-f:.]+)\])(?::[0-9]{{1,5}})?"
)


def is_safe_host(host: str) -> bool:
    """True if a Host header is a plain hostname/IPv4/[IPv6] with an optional port."""
    match = _SAFE_HOST_RE.fullmatch(host)
    if match is None:
        return False
    if match.group("ipv6") is not None:
        try:
            ipaddress.IPv6Address(match.group("ipv6"))
        except ValueError:
            return False
    return True


def render_pair_script(
    *,
    broker_host: str,
    auth_url: str,
    mqtt_port: int,
    status_url: str = "",
    key_required: bool = False,
) -> str:
    """Generate a zero-dependency Python 3 SoftAP provisioning script pre-filled for this HA."""
    return f'''#!/usr/bin/env python3
"""Openix Guided Winix C545 Pairer (pre-configured for your Home Assistant).

Zero external dependencies - pure Python 3 standard library.
Works on macOS, Windows, Linux, and Android Termux.

Steps:
  1. Run:  python3 openix_pair.py
  2. Hold the Wi-Fi button on your Winix C545 for 3 seconds, even if its light already blinks.
  3. Join the "WINIX SMART" Wi-Fi network on this computer. The script waits for it.
"""

import argparse
import getpass
import os
import platform
import re
import socket
import struct
import subprocess
import sys
import threading
import time
import json
import ssl
import unicodedata
import urllib.request

DEFAULT_BROKER_HOST = {broker_host!r}
DEFAULT_AUTH_URL = {auth_url!r}
DEFAULT_MQTT_PORT = {int(mqtt_port)}
DEFAULT_STATUS_URL = {status_url!r}
KEY_REQUIRED = {key_required!r}
WINDOW_KEY_LEN = {int(WINDOW_KEY_LEN)}
DEFAULT_CA_URL = "http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem"
HOTSPOT_WAIT_S = 300
CONFIRM_WAIT_S = 90
STATUS_MAX_BYTES = 65536  # bounds what an unchecked answer can make the helper hold
STATUS_DEADLINE_S = 8.0
STATUS_CHUNK_BYTES = 4096

# ---------------------------------------------------------------------------
# Pure-Python AES-128-ECB + PKCS7 (zero external dependencies)
# ---------------------------------------------------------------------------

_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]
MAGIC = b"GEN2"


def _xtime(a):
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a, b):
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _expand_key_128(key):
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(words[r * 4:(r + 1) * 4], []) for r in range(11)]


def _aes_encrypt_block(block, rk):
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[0],s[5],s[10],s[15],s[4],s[9],s[14],s[3],s[8],s[13],s[2],s[7],s[12],s[1],s[6],s[11]]
        if r != 10:
            ns = [0] * 16
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                ns[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                ns[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                ns[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                ns[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
            s = ns
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
    return bytes(s)


def _aes_decrypt_block(block, rk):
    s = [block[i] ^ rk[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        s = [s[0],s[13],s[10],s[7],s[4],s[1],s[14],s[11],s[8],s[5],s[2],s[15],s[12],s[9],s[6],s[3]]
        s = [_INV_SBOX[b] for b in s]
        k = rk[r]
        s = [s[i] ^ k[i] for i in range(16)]
        if r != 0:
            ns = [0] * 16
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                ns[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                ns[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                ns[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                ns[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
            s = ns
    return bytes(s)


def aes_ecb_encrypt_pkcs7(plaintext, key):
    rk = _expand_key_128(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    out = bytearray()
    for i in range(0, len(padded), 16):
        out.extend(_aes_encrypt_block(padded[i:i + 16], rk))
    return bytes(out)


def aes_ecb_decrypt_pkcs7(ciphertext, key):
    if len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError("Invalid AES ciphertext length")
    rk = _expand_key_128(key)
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        out.extend(_aes_decrypt_block(ciphertext[i:i + 16], rk))
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 16 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError("Invalid PKCS7 padding (wrong MAC address?)")
    return bytes(out[:-pad_len])


def normalize_mac(mac_str):
    clean = mac_str.replace(":", "").replace("-", "").replace(" ", "").strip()
    if not re.fullmatch(r"[0-9a-fA-F]{{12}}", clean):
        raise ValueError(f"MAC must be 12 hex characters like 84:72:07:aa:bb:cc, got {{mac_str!r}}")
    return clean


def fmt_mac(clean):
    return ":".join(clean[i:i + 2] for i in range(0, 12, 2)).lower()


def detect_softap_mac(host_ip):
    """Auto-detect purifier MAC address from local ARP table after TCP connect."""
    mac_re = re.compile(r"([0-9a-fA-F]{{1,2}}[:-]){{5}}[0-9a-fA-F]{{1,2}}")
    # Linux /proc/net/arp
    try:
        with open("/proc/net/arp", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 4 and parts[0] == host_ip and parts[3] != "00:00:00:00:00:00":
                    return ":".join(p.zfill(2) for p in parts[3].split(":"))
    except OSError:
        pass
    # macOS / Windows / BSD arp fallback
    cmds = (
        [["arp", "-a", host_ip]]
        if platform.system().lower() == "windows"
        else [["arp", "-n", host_ip], ["ip", "neigh", "show", host_ip]]
    )
    for cmd in cmds:
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL, timeout=3)
            for line in out.splitlines():
                if host_ip in line:
                    m = mac_re.search(line)
                    if m:
                        raw = m.group(0).replace("-", ":")
                        return ":".join(p.zfill(2) for p in raw.split(":"))
        except Exception:
            continue
    return None


def derive_secret_key(r, m):
    return bytes([
        r[0], m[0], m[2], m[4], r[1], m[6], m[8], m[10],
        r[2], m[1], m[3], m[5], r[3], m[7], m[9], m[11],
    ])


def make_header(hi, lo):
    return MAGIC + bytes([hi, lo]) + (b"\\x00" * 10)


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("Purifier closed the connection unexpectedly")
        buf.extend(chunk)
    return bytes(buf)


def recv_packet(sock):
    pkt_len = struct.unpack("<I", recv_exact(sock, 4))[0]
    if pkt_len < 16 or pkt_len > 1048576:
        raise ValueError("Unexpected reply from 192.168.43.1 (is this really the purifier's setup network?)")
    rest = recv_exact(sock, pkt_len)
    if rest[:4] != MAGIC:
        raise ValueError("Unexpected packet from purifier")
    return rest[4:6], rest[16:]


def check_dp0101(plain):
    """Reject garbage from decrypting with the wrong MAC (PKCS7 padding can pass by chance)."""
    if len(plain) < 81:
        raise ValueError("handshake reply too short")
    for lo, hi in ((16, 48), (49, 65), (65, 81)):
        text = plain[lo:hi].split(b"\\x00", 1)[0]
        if any(c < 0x20 or c > 0x7E for c in text):
            raise ValueError("handshake reply is not readable")


def decrypt_response(enc_body, rkey, mac_str, validate=None):
    clean = normalize_mac(mac_str)
    for cand in (clean.lower().encode("ascii"), clean.upper().encode("ascii")):
        try:
            plain = aes_ecb_decrypt_pkcs7(enc_body, derive_secret_key(rkey, cand))
            if validate is not None:
                validate(plain)
            return plain, cand
        except Exception:
            continue
    raise ValueError("Could not decrypt purifier response. Double-check the purifier MAC address.")


def parse_dp0101(plain):
    zstr = lambda b: b.split(b"\\x00", 1)[0].decode("utf-8", errors="replace").strip()
    return {{
        "model": zstr(plain[16:48]),
        "mcu_ver": zstr(plain[49:65]),
        "wifi_ver": zstr(plain[65:81]),
    }}


def parse_dp0301(plain):
    total = struct.unpack_from("<H", plain, 0)[0]
    off = 2
    aps = []
    for _ in range(total):
        if off + 4 > len(plain):
            break
        _, slen = struct.unpack_from("<HH", plain, off)
        off += 4
        ssid = plain[off:off + slen].decode("utf-8", errors="replace")
        off += slen
        bssid = ":".join("%02x" % b for b in plain[off:off + 6])
        off += 6
        rssi = struct.unpack_from("<h", plain, off)[0]
        off += 2
        ch = struct.unpack_from("<H", plain, off)[0]
        off += 2
        sec = plain[off]
        off += 1
        if ssid:
            aps.append({{"ssid": ssid, "bssid": bssid, "rssi": rssi, "channel": ch, "sec": sec}})
    return aps


def _cmd_output(cmd, timeout=3.0):
    """Run a helper command; never raises and never hangs. Returns '' on any problem."""
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=timeout)
        return out.decode("utf-8", errors="replace")
    except Exception:
        return ""


def _usable_ssid(name):
    """Ignore empty, hidden/redacted and setup-hotspot names (newer macOS/Windows hide the name)."""
    name = (name or "").strip()
    low = name.lower()
    if not name or low.startswith("winix smart") or "redacted" in low or low.startswith("you are not"):
        return ""
    if len(name.encode("utf-8")) > 32:
        return ""
    return name


def detect_home_ssid():
    """Best-effort name of the Wi-Fi this computer is on right now. Never raises; '' if unknown."""
    try:
        system = platform.system().lower()
        found = ""
        if system == "windows":
            for line in _cmd_output(["netsh", "wlan", "show", "interfaces"]).splitlines():
                m = re.match(r"^\\s*SSID\\s*:\\s*(.*)$", line)
                if m and _usable_ssid(m.group(1)):
                    found = m.group(1)
                    break
        elif system == "darwin":
            dev = "en0"
            ports = _cmd_output(["networksetup", "-listallhardwareports"])
            m = re.search(r"Hardware Port: (?:Wi-Fi|AirPort)\\s*\\nDevice: (\\S+)", ports)
            if m:
                dev = m.group(1)
            m = re.match(r"Current (?:Wi-Fi|AirPort) Network:\\s*(.+)", _cmd_output(["networksetup", "-getairportnetwork", dev]).strip())
            if m and _usable_ssid(m.group(1)):
                found = m.group(1)
            else:
                for line in _cmd_output(["ipconfig", "getsummary", dev]).splitlines():
                    m = re.match(r"^\\s*SSID\\s*:\\s*(.*)$", line)
                    if m and _usable_ssid(m.group(1)):
                        found = m.group(1)
                        break
        else:
            for line in _cmd_output(["nmcli", "-t", "-f", "active,ssid", "dev", "wifi"]).splitlines():
                if line.startswith("yes:") and _usable_ssid(line[4:].replace("\\\\:", ":")):
                    found = line[4:].replace("\\\\:", ":")
                    break
            if not found:
                out = _cmd_output(["iwgetid", "-r"]).strip()
                if _usable_ssid(out):
                    found = out
        return _usable_ssid(found)
    except Exception:
        return ""


def _read_status(url, deadline, result):
    """The request itself; appends the status to `result` if it arrived whole and in time."""
    try:
        ctx = ssl._create_unverified_context() if url.lower().startswith("https") else None  # status only, nothing secret
        with urllib.request.urlopen(url, timeout=min(4.0, STATUS_DEADLINE_S), context=ctx) as resp:
            body = b""
            while len(body) <= STATUS_MAX_BYTES:
                if time.monotonic() > deadline:
                    return
                chunk = resp.read1(STATUS_CHUNK_BYTES)
                if not chunk:
                    break
                body += chunk
            if len(body) > STATUS_MAX_BYTES:
                return
        data = json.loads(body.decode("utf-8"))
        if isinstance(data, dict) and time.monotonic() <= deadline:
            result.append(data)
    except Exception:
        pass


def fetch_status(url):
    """Read Home Assistant's non-secret pairing status. None if it cannot be reached."""
    # The certificate is not checked here, so whoever answers is not vouched for. The timeout of
    # urlopen counts per socket operation, so headers or a body that drip in could hold it for as
    # long as the sender likes. The request therefore runs in its own thread, and this one waits
    # for it only until the deadline: connecting, the headers and the body are all inside it. The
    # size is capped as well. A thread left behind is a daemon and ends with its next socket error.
    deadline = time.monotonic() + STATUS_DEADLINE_S
    result = []
    worker = threading.Thread(target=_read_status, args=(url, deadline, result), daemon=True)
    worker.start()
    worker.join(STATUS_DEADLINE_S)
    return result[0] if result and not worker.is_alive() else None


def printable(text):
    """Escape control characters for display: whoever broadcasts nearby chooses the Wi-Fi names in the scan."""
    unsafe = ("Cc", "Cf", "Zl", "Zp")  # control, format (bidi), line and paragraph separators
    return "".join(repr(c)[1:-1] if unicodedata.category(c) in unsafe else c for c in text)


def connect_softap(args):
    """Connect to the purifier's setup Wi-Fi, waiting for the user to join it unless --no-wait."""
    patient = not args.no_wait and args.wait_seconds > 0
    deadline = time.monotonic() + (args.wait_seconds if patient else 0)
    announced = False
    last_note = time.monotonic()
    while True:
        try:
            return socket.create_connection((args.host, args.port), timeout=3.0 if patient else 10.0)
        except OSError as err:
            if not patient or time.monotonic() >= deadline:
                print(f"\\n[ERROR] Could not reach purifier at {{args.host}}:{{args.port}} ({{err}}).")
                print("  -> Make sure your computer is joined to the 'WINIX SMART' Wi-Fi network")
                print("     (hold the purifier's Wi-Fi button 3 seconds, even if its light already blinks, then join it).")
                print("  -> If two purifiers are blinking, switch the other one off: only one hotspot can be joined at a time.")
                print("  -> Turn off mobile data / VPN if your computer routes traffic away from Wi-Fi.")
                return None
            if not announced:
                announced = True
                print("      1) Hold the purifier's Wi-Fi button for 3 seconds, even if its light already blinks.")
                print("      2) On this computer, join the Wi-Fi network whose name starts with 'WINIX SMART'.")
                print("      Waiting for it (this continues by itself; press Ctrl-C to cancel)...")
            elif time.monotonic() - last_note >= 30:
                last_note = time.monotonic()
                print("      ...still waiting for the 'WINIX SMART' Wi-Fi network.")
            time.sleep(1.0)


def prompt_manual_network():
    print("\\n      Enter your network details manually (hidden network):")
    while True:
        ssid = input("      Wi-Fi name (SSID): ").rstrip("\\r\\n")
        if ssid and len(ssid.encode("utf-8")) <= 32:
            break
        print("      The name must be 1-32 characters.")
    while True:
        raw = input("      Router MAC address / BSSID (e.g. a1:b2:c3:d4:e5:f6): ").strip()
        try:
            return {{"ssid": ssid, "bssid": fmt_mac(normalize_mac(raw))}}
        except ValueError as err:
            print(f"      {{err}}")


def choose_network(args, unique, home_ssid=None):
    if args.ssid:
        chosen = next((a for a in unique if a["ssid"] == args.ssid), None)
        if args.bssid:
            return {{"ssid": args.ssid, "bssid": fmt_mac(normalize_mac(args.bssid))}}
        if chosen:
            return chosen
        print(f"[ERROR] Wi-Fi network {{args.ssid!r}} was not found in the purifier's 2.4 GHz scan.")
        if unique:
            print("        Networks the purifier can see:", ", ".join(printable(a["ssid"]) for a in unique[:10]))
        print("        -> The purifier only supports 2.4 GHz: make sure your router's 2.4 GHz band is on (not 5 GHz only).")
        print("        -> Hidden network? Re-run with --bssid <router MAC address> to send it anyway.")
        return None
    shown = unique[:15]
    if not shown:
        print("      The purifier found no 2.4 GHz Wi-Fi networks nearby (hidden or 5 GHz only?).")
        return prompt_manual_network()
    default_item = next((a for a in unique if home_ssid and a["ssid"] == home_ssid), None)
    if default_item is not None and default_item not in shown:
        shown.append(default_item)
    print("\\n      Select your home 2.4 GHz Wi-Fi network:")
    for idx, item in enumerate(shown, 1):
        mark = "   <- your current Wi-Fi" if item is default_item else ""
        print(f"        {{idx:2d}}) {{printable(item['ssid'])}}  (ch {{item['channel']}}, {{item['rssi']}} dBm){{mark}}")
    print("         0) My network is not listed (hidden, or 5 GHz only)")
    prompt = f"\\n      Enter number (0-{{len(shown)}})"
    if default_item is not None:
        prompt += f', or press Enter to use "{{printable(default_item["ssid"])}}"'
    while True:
        raw_pick = input(prompt + ": ").strip()
        if raw_pick == "" and default_item is not None:
            return default_item
        if raw_pick == "0":
            return prompt_manual_network()
        if raw_pick.isdigit() and 1 <= int(raw_pick) <= len(shown):
            return shown[int(raw_pick) - 1]
        print(f"      Please enter a number between 0 and {{len(shown)}}.")


def event_key(event):
    return (str(event.get("time")), str(event.get("message")))


def status_events(status):
    events = status.get("events") if status else None
    return [e for e in events if isinstance(e, dict)] if isinstance(events, list) else []


def refusal_of(status, mac, seen):
    """Why Home Assistant last refused this purifier since we started; "" if it did not."""
    tail = "".join(c for c in mac if c.isalnum())[-4:].upper()
    stage = ""
    for event in status_events(status):
        if event.get("mac_tail") == tail and event_key(event) not in seen:
            stage = event.get("stage", "")
    return stage if stage in ("already_paired", "other_purifier", "second_address") else ""


def key_refused_since(status, seen):
    """Whether Home Assistant refused a request for a wrong or missing key since we started.

    Such a request names no purifier, and any device on the network can send one: only a hint.
    """
    return any(e.get("stage") == "window_key" and event_key(e) not in seen for e in status_events(status))


def finish_pairing(args, baseline, mac, seen):
    print("\\n[SUCCESS] Credentials sent!")
    print("  -> The purifier now switches off its setup Wi-Fi. Your computer normally hops back to your")
    print("     home Wi-Fi by itself; if it does not, join your home Wi-Fi again by hand.")
    print("  -> The purifier's Wi-Fi light turns solid within about 20-35 seconds.")
    if not args.status_url or args.confirm_seconds <= 0:
        print("  -> Still blinking after a minute? Keep the Openix pairing window open in Home Assistant")
        print(f"     and make sure your router resolves {{args.broker_host}} to Home Assistant.\\n")
        return
    print(f"\\nChecking with Home Assistant (up to {{args.confirm_seconds}} seconds)...")
    deadline = time.monotonic() + args.confirm_seconds
    reached = False
    window_closed = False
    refusal = ""
    key_refused = False
    try:
        while True:
            status = fetch_status(args.status_url)
            if status is not None:
                reached = True
                key_refused = key_refused or key_refused_since(status, seen)
                try:
                    count = int(status.get("newly_paired_count", 0) or 0)
                except (TypeError, ValueError):
                    count = 0
                if count > (baseline or 0):
                    print("\\n[DONE] Your purifier is connected to Home Assistant.")
                    print("       Go back to the Home Assistant screen to finish.\\n")
                    return
                refusal = refusal_of(status, mac, seen) or refusal
                if refusal in ("already_paired", "other_purifier"):
                    if refusal == "already_paired":
                        print("\\n[NOTE] This purifier is already paired, so Home Assistant did not pair it as a new one.")
                        print("       It is offline now. Do this right away, while it is still asking:")
                        print("       In Home Assistant, choose Re-pair a Purifier (also under Configure) and pick this one.")
                    else:
                        print("\\n[NOTE] The pairing window in Home Assistant is open for a different purifier.")
                        print("       In Home Assistant, open Configure -> Pair a New Purifier if this one is new, or")
                        print("       Re-pair a Purifier if it is already there.")
                    print("       If its light still blinks 2 minutes after that, run this helper again.\\n")
                    return
                if status.get("active") is False:
                    window_closed = True
                    break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(3.0, max(0.0, deadline - time.monotonic())))
    except KeyboardInterrupt:
        print("\\nStopped waiting. Your purifier was set up; check the Home Assistant screen.\\n")
        return
    if not reached:
        print("\\n[NOTE] This computer could not reach Home Assistant to check.")
        print("       Look at the Home Assistant screen: it moves on by itself when the purifier connects.")
    elif window_closed:
        print("\\n[NOTE] The pairing window in Home Assistant has closed before the purifier showed up.")
        print("       In Home Assistant, open Configure -> Pair a New Purifier (or Re-pair a Purifier, if it")
        print("       is already there), then run this helper again.")
    else:
        print("\\n[NOTE] The purifier has not shown up in Home Assistant yet. Check:")
    if refusal == "second_address":
        print("  0. Home Assistant refused this purifier, because a device at another address had already asked for")
        print("     its pairing. Close the pairing screen in Home Assistant, open it again and run this helper again.")
    print("  1. The purifier's Wi-Fi light is solid. If it still blinks, hold the Wi-Fi button 3 seconds and run this helper again.")
    print("  2. This computer is back on your home Wi-Fi, and the Home Assistant pairing screen is still open.")
    print(f"  3. Your router resolves {{args.broker_host}} to Home Assistant's address.\\n")
    if key_refused:
        print("[NOTE] Home Assistant refused a request with a wrong or missing pairing key. If that was this purifier,")
        print("       copy the command from Home Assistant again (the key changes with every pairing window), hold")
        print("       the purifier's Wi-Fi button again and run that command.\\n")


def run(args):
    print("\\n=== Openix Guided Purifier Pairer ===")
    key = args.window_key
    if (KEY_REQUIRED and not key) or (
        key and (len(key) != WINDOW_KEY_LEN or not re.fullmatch("[A-Za-z0-9]+", key))
    ):
        print("[ERROR] The key of this pairing window is missing or incomplete.")
        print("        Copy the whole command from the pairing screen in Home Assistant again and run that.\\n")
        return 2
    auth_url = args.auth_url + "/" + key if key else args.auth_url
    print(f"Target Home Assistant broker: {{args.broker_host}}:{{args.mqtt_port}}")
    print(f"Local setup endpoint:         {{args.auth_url}}\\n")

    # Do this first: right now the computer is still on the home Wi-Fi.
    home_ssid = args.home_ssid if args.home_ssid is not None else detect_home_ssid()
    if home_ssid:
        print(f"Home Wi-Fi detected: {{home_ssid!r}} (offered as the default choice below)\\n")
    baseline = None
    logged_before = set()  # what Home Assistant had logged before we started
    if args.status_url:
        first = fetch_status(args.status_url)
        if first is not None:
            logged_before = set(event_key(e) for e in status_events(first))
            try:
                baseline = int(first.get("newly_paired_count", 0) or 0)
            except (TypeError, ValueError):
                baseline = 0

    print(f"[1/5] Connecting to purifier at {{args.host}}:{{args.port}}...")
    sock = connect_softap(args)
    if sock is None:
        return 1

    try:
        sock.settimeout(20.0)
        mac = args.mac or detect_softap_mac(args.host)
        if mac:
            print(f"[2/5] {{'Using' if args.mac else 'Detected'}} purifier MAC: {{mac}}")
        else:
            print("[2/5] Could not auto-detect the purifier MAC from the ARP table.")
            mac = input("      Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx): ").strip()

        rkey = os.urandom(4)
        hdr1 = make_header(0x00, 0x01)
        body1 = b"\\x01" + rkey
        sock.sendall(struct.pack("<I", len(hdr1) + len(body1)) + hdr1 + body1)
        _, enc1 = recv_packet(sock)
        attempts = 0
        while True:
            try:
                plain1, mac_ascii = decrypt_response(enc1, rkey, mac, check_dp0101)
                break
            except ValueError as err:
                attempts += 1
                if args.mac or attempts >= 3:
                    raise
                print(f"      {{err}}")
                mac = input("      Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx): ").strip()
        info = parse_dp0101(plain1)
        print(f"      Handshake OK -> Model={{info['model'] or 'C545'}} WiFi={{info['wifi_ver']}} MCU={{info['mcu_ver']}}")

        print("[3/5] Sending Home Assistant local endpoints (DP0200)...")
        hdr2 = make_header(0x00, 0x02)
        body2 = bytearray(struct.pack("<H", 4))
        for u in (DEFAULT_CA_URL, "", auth_url, args.broker_host):
            ub = u.encode("utf-8")
            body2.extend(struct.pack("<H", len(ub)) + ub)
        body2.extend(struct.pack("<H", args.mqtt_port))
        body2.append(args.region & 0xFF)
        # The handshake settled which MAC case the purifier keys with. Later replies use
        # that key only: trying the other case again accepts garbage about once in 256
        # replies, because PKCS7 unpadding passes by chance.
        skey = derive_secret_key(rkey, mac_ascii)
        sock.sendall(struct.pack("<I", len(hdr2) + len(body2)) + hdr2 + aes_ecb_encrypt_pkcs7(bytes(body2), skey))
        _, enc2 = recv_packet(sock)
        plain2 = aes_ecb_decrypt_pkcs7(enc2, skey)
        if not plain2 or plain2[0] != 0:
            print(f"[ERROR] Purifier rejected local endpoint configuration (code={{plain2.hex()}}).")
            return 1
        print("      Local endpoints accepted.")

        print("[4/5] Scanning nearby 2.4 GHz Wi-Fi networks...")
        hdr3 = make_header(0x00, 0x03)
        sock.sendall(struct.pack("<I", len(hdr3)) + hdr3)
        _, enc3 = recv_packet(sock)
        plain3 = aes_ecb_decrypt_pkcs7(enc3, skey)
        aps = sorted(parse_dp0301(plain3), key=lambda x: x["rssi"], reverse=True)
        # Keep strongest AP per SSID for clean menu
        unique = []
        seen = set()
        for ap_item in aps:
            if ap_item["ssid"] not in seen:
                seen.add(ap_item["ssid"])
                unique.append(ap_item)

        chosen = choose_network(args, unique, home_ssid)
        if chosen is None:
            return 1
        if len(chosen["ssid"].encode("utf-8")) > 32:
            print("[ERROR] Wi-Fi names are at most 32 bytes long.")
            return 1

        password = args.password
        if password is None:
            password = getpass.getpass(f"      Wi-Fi password for {{chosen['ssid']!r}}: ")

        print(f"[5/5] Sending Wi-Fi credentials for {{chosen['ssid']!r}}...")
        hdr4 = make_header(0x00, 0x04)
        sb = chosen["ssid"].encode("utf-8")
        pb = password.encode("utf-8")
        body4 = struct.pack("<H", len(sb)) + sb + struct.pack("<H", len(pb)) + pb + bytes.fromhex(normalize_mac(chosen["bssid"]))
        sock.sendall(struct.pack("<I", len(hdr4) + len(body4)) + hdr4 + aes_ecb_encrypt_pkcs7(body4, skey))
        _, enc4 = recv_packet(sock)
        plain4 = aes_ecb_decrypt_pkcs7(enc4, skey)
        if not plain4 or plain4[0] != 0:
            print("[ERROR] Purifier rejected Wi-Fi credentials.")
            return 1
    finally:
        sock.close()

    finish_pairing(args, baseline, mac, logged_before)
    return 0


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")  # odd Wi-Fi names must never crash a legacy console
        except Exception:
            pass
    ap = argparse.ArgumentParser(description="Openix Guided Winix C545 Pairer")
    ap.add_argument("--host", default="192.168.43.1")
    ap.add_argument("--port", type=int, default=47000)
    ap.add_argument("--mac", help="Purifier MAC (auto-detected if omitted)")
    ap.add_argument("--broker-host", default=DEFAULT_BROKER_HOST)
    ap.add_argument("--auth-url", default=DEFAULT_AUTH_URL)
    ap.add_argument("--window-key", default="", help="Key of the open pairing window, shown by Home Assistant")
    ap.add_argument("--mqtt-port", type=int, default=DEFAULT_MQTT_PORT)
    ap.add_argument("--region", type=int, default=1, help="1=US/TW, 2=EU")
    ap.add_argument("--ssid", help="Home 2.4 GHz Wi-Fi name (interactive picker if omitted)")
    ap.add_argument("--bssid", help="Router MAC for a hidden --ssid that the purifier cannot see in its scan")
    ap.add_argument("--password", help="Home Wi-Fi password (prompted securely if omitted)")
    ap.add_argument("--home-ssid", help="Name of your home Wi-Fi, offered as the default choice (auto-detected if omitted)")
    ap.add_argument("--no-wait", action="store_true", help="Fail at once if the purifier's setup Wi-Fi is not joined yet")
    ap.add_argument("--wait-seconds", type=int, default=HOTSPOT_WAIT_S, help="How long to wait for the setup Wi-Fi (default 300)")
    ap.add_argument("--status-url", default=DEFAULT_STATUS_URL, help="Home Assistant pairing status address (for the final check)")
    ap.add_argument("--confirm-seconds", type=int, default=CONFIRM_WAIT_S, help="How long to wait for Home Assistant to see the purifier (default 90)")
    args = ap.parse_args()
    try:
        return run(args)
    except KeyboardInterrupt:
        print("\\n[CANCELLED] Stopped before the purifier accepted Wi-Fi credentials.")
        return 130
    except EOFError:
        print("\\n[ERROR] No input was available. Run this in an interactive terminal, or pass --ssid and --password.")
        return 1
    except socket.timeout:
        print("\\n[ERROR] The purifier stopped answering.")
        print("  -> Hold its Wi-Fi button 3 seconds, even if its light already blinks, re-join 'WINIX SMART', and run this helper again.")
        return 1
    except OSError as err:
        print(f"\\n[ERROR] Lost contact with the purifier ({{err}}).")
        print("  -> Stay joined to 'WINIX SMART' until you see [SUCCESS], then run this helper again.")
        return 1
    except ValueError as err:
        print(f"\\n[ERROR] {{err}}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


_PS1_TEMPLATE = r'''# Openix Guided Winix C545 Pairer for Windows (zero installs - built-in PowerShell/.NET)
# Steps:
#   1. Run:  powershell -ExecutionPolicy Bypass -File .\openix_pair.ps1
#   2. Hold the Wi-Fi button on your Winix C545 for 3 seconds, even if its light already blinks.
#   3. Join the "WINIX SMART" Wi-Fi network on this PC. The script waits for it.

param(
    [string]$SoftApHost = "192.168.43.1",
    [int]$SoftApPort = 47000,
    [string]$Mac = "",
    [string]$BrokerHost = '@@BROKER_HOST@@',
    [string]$AuthUrl = '@@AUTH_URL@@',
    [string]$WindowKey = "",
    [int]$MqttPort = @@MQTT_PORT@@,
    [int]$Region = 1,
    [string]$Ssid = "",
    [string]$Bssid = "",
    [string]$Password = "",
    [string]$HomeSsid = "",
    [switch]$NoWait,
    [int]$WaitSeconds = 300,
    [string]$StatusUrl = '@@STATUS_URL@@',
    [int]$ConfirmSeconds = 90
)

$ErrorActionPreference = "Stop"
$KeyRequired = @@KEY_REQUIRED@@
$WindowKeyLen = @@WINDOW_KEY_LEN@@
$DefaultCaUrl = "http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem"
$Magic = [System.Text.Encoding]::ASCII.GetBytes("GEN2")

function Normalize-Mac([string]$m) {
    $clean = ($m -replace "[:\-\s]", "").Trim()
    if ($clean.Length -ne 12 -or $clean -notmatch "^[0-9a-fA-F]{12}$") {
        throw "MAC must be 12 hex characters like 84:72:07:aa:bb:cc (got '$m')"
    }
    return $clean
}

function ConvertTo-BssidBytes([string]$m) {
    $clean = Normalize-Mac $m
    $b = New-Object byte[] 6
    for ($i = 0; $i -lt 6; $i++) { $b[$i] = [Convert]::ToByte($clean.Substring($i * 2, 2), 16) }
    return ,$b
}

function Detect-SoftApMac([string]$ip) {
    try {
        $lines = & arp -a $ip 2>$null
        foreach ($line in $lines) {
            if ($line -match "([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}") {
                return ($Matches[0] -replace "-", ":")
            }
        }
    } catch {}
    return ""
}

function Derive-SecretKey([byte[]]$r, [byte[]]$m) {
    return ,[byte[]]@(
        $r[0], $m[0], $m[2], $m[4],
        $r[1], $m[6], $m[8], $m[10],
        $r[2], $m[1], $m[3], $m[5],
        $r[3], $m[7], $m[9], $m[11]
    )
}

function Invoke-AesEcb([byte[]]$data, [byte[]]$key, [bool]$encrypt) {
    $aes = [System.Security.Cryptography.Aes]::Create()
    $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
    $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aes.KeySize = 128
    $aes.Key = $key
    try {
        $tx = if ($encrypt) { $aes.CreateEncryptor() } else { $aes.CreateDecryptor() }
        try { return ,$tx.TransformFinalBlock($data, 0, $data.Length) }
        finally { $tx.Dispose() }
    } finally {
        $aes.Dispose()
    }
}

function Make-Header([byte]$hi, [byte]$lo) {
    $hdr = New-Object byte[] 16
    [Array]::Copy($Magic, 0, $hdr, 0, 4)
    $hdr[4] = $hi
    $hdr[5] = $lo
    return ,$hdr
}

function Read-Exact($stream, [int]$n) {
    $buf = New-Object byte[] $n
    $off = 0
    while ($off -lt $n) {
        $read = $stream.Read($buf, $off, $n - $off)
        if ($read -le 0) { throw "Purifier closed the connection unexpectedly." }
        $off += $read
    }
    return ,$buf
}

function Recv-Packet($stream) {
    $lenBytes = Read-Exact $stream 4
    $pktLen = [BitConverter]::ToUInt32($lenBytes, 0)
    if ($pktLen -lt 16 -or $pktLen -gt 1048576) {
        throw "Unexpected reply from the setup address (is this really the purifier's setup network?)."
    }
    $rest = Read-Exact $stream ([int]$pktLen)
    if ([System.Text.Encoding]::ASCII.GetString($rest, 0, 4) -ne "GEN2") {
        throw "Unexpected packet magic from purifier."
    }
    $encLen = $rest.Length - 16
    $enc = New-Object byte[] $encLen
    [Array]::Copy($rest, 16, $enc, 0, $encLen)
    return ,$enc
}

# Wrong-MAC decryption can pass PKCS7 padding by chance; real replies hold readable text.
function Test-Handshake([byte[]]$plain) {
    if ($plain.Length -lt 81) { throw "handshake reply too short" }
    foreach ($r in @(@(16, 32), @(49, 16), @(65, 16))) {
        for ($i = 0; $i -lt $r[1]; $i++) {
            $c = $plain[$r[0] + $i]
            if ($c -eq 0) { break }
            if ($c -lt 32 -or $c -gt 126) { throw "handshake reply is not readable" }
        }
    }
}

function Decrypt-Response([byte[]]$enc, [byte[]]$rkey, [string]$macStr, [scriptblock]$validate = $null) {
    $clean = Normalize-Mac $macStr
    foreach ($cand in @($clean.ToLower(), $clean.ToUpper())) {
        $macBytes = [System.Text.Encoding]::ASCII.GetBytes($cand)
        $skey = Derive-SecretKey $rkey $macBytes
        try {
            $plain = Invoke-AesEcb $enc $skey $false
            if ($validate) { & $validate $plain }
            return @{ Plain = $plain; MacBytes = $macBytes; Key = $skey }
        } catch {}
    }
    throw "Could not decrypt purifier response. Double-check the purifier MAC address."
}

function Pack-U16([int]$v) { return ,[BitConverter]::GetBytes([uint16]$v) }
function Pack-U32([int]$v) { return ,[BitConverter]::GetBytes([uint32]$v) }

function Read-ManualNetwork {
    Write-Host "`n      Enter your network details manually (hidden network):"
    while ($true) {
        $s = Read-Host "      Wi-Fi name (SSID)"
        if ($s -and [System.Text.Encoding]::UTF8.GetByteCount($s) -le 32) { break }
        Write-Host "      The name must be 1-32 characters."
    }
    while ($true) {
        $b = Read-Host "      Router MAC address / BSSID (e.g. a1:b2:c3:d4:e5:f6)"
        try {
            return [PSCustomObject]@{ Ssid = $s; BssidBytes = (ConvertTo-BssidBytes $b); Rssi = 0; Channel = 0 }
        } catch {
            Write-Host "      $($_.Exception.Message)"
        }
    }
}

function Invoke-Cmd3s([string]$file, [string]$arguments) {
    # Run a helper command with a 3 second limit. Never throws; returns "" on any problem.
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $file
        $psi.Arguments = $arguments
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $null = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(3000)) {
            try { $p.Kill() } catch {}
            return ""
        }
        if ($outTask.Wait(1000)) { return [string]$outTask.Result }
    } catch {}
    return ""
}

# Ignore empty, hidden/redacted and setup-hotspot names (Windows 11 24H2 can hide the name).
function Get-UsableSsid([string]$name) {
    $name = "$name".Trim()
    if (-not $name) { return "" }
    if ($name -like "winix smart*" -or $name -like "*redacted*") { return "" }
    if ([System.Text.Encoding]::UTF8.GetByteCount($name) -gt 32) { return "" }
    return $name
}

# Escape control, bidi and line-separator characters for display: whoever broadcasts nearby
# chooses the Wi-Fi names in the scan. Only for text shown on screen, never for what is sent.
function Format-Printable([string]$text) {
    return [regex]::Replace($text, '[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]', { param($m) '\u{0:x4}' -f [int][char]$m.Value })
}

# Best-effort name of the Wi-Fi this PC is on right now. Never throws; "" if unknown.
function Get-HomeSsid {
    try {
        foreach ($line in ((Invoke-Cmd3s "netsh" "wlan show interfaces") -split "\r?\n")) {
            if ($line -match '^\s*SSID\s*:\s*(.*)$') {
                $n = Get-UsableSsid $Matches[1]
                if ($n) { return $n }
            }
        }
    } catch {}
    return ""
}

# Home Assistant's non-secret pairing status; $null if it cannot be reached.
# Home Assistant's pairing status, or $null. Without a certificate check, as in pair.py: Home
# Assistant often has a self-signed certificate, the status holds nothing secret, and it only
# decides which message is shown. curl.exe (in Windows since 10 1803) because Windows PowerShell
# 5.1 cannot skip the check for one request; without it, the checked request is all there is.
# Whoever answers is not vouched for, so the time and the size of the answer are both capped.
# Looked for at its fixed place and not with Get-Command: for a command that does not exist,
# Get-Command first analyses every installed module, about a second each time this is called.
function Get-PairStatus([string]$url) {
    try {
        $curl = if ($env:SystemRoot) { Join-Path $env:SystemRoot 'System32\curl.exe' } else { '' }
        if ($curl -and (Test-Path -LiteralPath $curl)) {
            $raw = & $curl -k -s -f --max-time 4 --max-filesize 65536 $url 2>$null
            $failed = $LASTEXITCODE -ne 0
            $global:LASTEXITCODE = 0  # or a failed request would end up as this helper's exit status
            if ($failed) { return $null }
            return (($raw -join [string][char]10) | ConvertFrom-Json)
        }
        return Invoke-RestMethod -Uri $url -TimeoutSec 4 -UseBasicParsing
    } catch { return $null }
}

function Get-PairCount($st) {
    try {
        if ($st -and $st.PSObject.Properties['newly_paired_count']) { return [int]$st.newly_paired_count }
    } catch {}
    return 0
}

# Connect to the purifier's setup Wi-Fi, waiting for the user to join it unless -NoWait.
function Connect-SoftAp {
    $patient = (-not $NoWait) -and ($WaitSeconds -gt 0)
    $deadline = [DateTime]::UtcNow.AddSeconds($(if ($patient) { $WaitSeconds } else { 0 }))
    $announced = $false
    $lastNote = [DateTime]::UtcNow
    while ($true) {
        $c = New-Object System.Net.Sockets.TcpClient
        $why = ""
        try {
            $ar = $c.BeginConnect($SoftApHost, $SoftApPort, $null, $null)
            if ($ar.AsyncWaitHandle.WaitOne($(if ($patient) { 3000 } else { 10000 }), $false)) {
                $c.EndConnect($ar)
                return $c
            }
            $why = "timed out"
        } catch {
            $why = $_.Exception.Message
        }
        $c.Close()
        if ((-not $patient) -or [DateTime]::UtcNow -ge $deadline) {
            Write-Host "`n[ERROR] Could not reach purifier at $SoftApHost`:$SoftApPort ($why)." -ForegroundColor Red
            Write-Host "  -> Make sure this Windows PC is connected to the 'WINIX SMART' Wi-Fi network"
            Write-Host "     (hold the purifier's Wi-Fi button 3 seconds, even if its light already blinks, then join it)."
            Write-Host "  -> If two purifiers are blinking, switch the other one off: only one hotspot can be joined at a time."
            return $null
        }
        if (-not $announced) {
            $announced = $true
            Write-Host "      1) Hold the purifier's Wi-Fi button for 3 seconds, even if its light already blinks."
            Write-Host "      2) On this PC, join the Wi-Fi network whose name starts with 'WINIX SMART'."
            Write-Host "      Waiting for it (this continues by itself; press Ctrl-C to cancel)..."
        } elseif (([DateTime]::UtcNow - $lastNote).TotalSeconds -ge 30) {
            $lastNote = [DateTime]::UtcNow
            Write-Host "      ...still waiting for the 'WINIX SMART' Wi-Fi network."
        }
        Start-Sleep -Seconds 1
    }
}

function Get-PairEvents($st) {
    try {
        if ($st -and $st.PSObject.Properties['events']) { return @($st.events | Where-Object { $_ }) }
    } catch {}
    return @()
}

function Get-EventKey($e) { return "$($e.time) $($e.message)" }

# Why Home Assistant last refused this purifier since we started; "" if it did not.
function Get-PairRefusal($st, [string]$mac, [string[]]$seen) {
    $hex = $mac -replace '[^0-9A-Fa-f]', ''
    if ($hex.Length -lt 4) { return "" }
    $tail = $hex.Substring($hex.Length - 4).ToUpperInvariant()
    $stage = ""
    foreach ($e in (Get-PairEvents $st)) {
        if ($e.PSObject.Properties['mac_tail'] -and $e.mac_tail -eq $tail -and
            ($seen -notcontains (Get-EventKey $e))) { $stage = [string]$e.stage }
    }
    if (@('already_paired', 'other_purifier', 'second_address') -contains $stage) { return $stage }
    return ""
}

# Whether Home Assistant refused a request for a wrong or missing key since we started.
# Such a request names no purifier, and any device on the network can send one: only a hint.
function Test-KeyRefused($st, [string[]]$seen) {
    foreach ($e in (Get-PairEvents $st)) {
        if ($e.PSObject.Properties['stage'] -and [string]$e.stage -eq 'window_key' -and
            ($seen -notcontains (Get-EventKey $e))) { return $true }
    }
    return $false
}

function Finish-Pairing([int]$baseline, [string]$mac, [string[]]$seen) {
    Write-Host "`n[SUCCESS] Credentials sent!" -ForegroundColor Green
    Write-Host "  -> The purifier now switches off its setup Wi-Fi. Your PC normally hops back to your"
    Write-Host "     home Wi-Fi by itself; if it does not, join your home Wi-Fi again by hand."
    Write-Host "  -> The purifier's Wi-Fi light turns solid within about 20-35 seconds."
    if ((-not $StatusUrl) -or $ConfirmSeconds -le 0) {
        Write-Host "  -> Still blinking after a minute? Keep the Openix pairing window open in Home Assistant"
        Write-Host "     and make sure your router resolves $BrokerHost to Home Assistant.`n"
        return
    }
    Write-Host "`nChecking with Home Assistant (up to $ConfirmSeconds seconds)..."
    $deadline = [DateTime]::UtcNow.AddSeconds($ConfirmSeconds)
    $reached = $false
    $closed = $false
    $refusal = ""
    $keyRefused = $false
    while ($true) {
        $st = Get-PairStatus $StatusUrl
        if ($st) {
            $reached = $true
            if (-not $keyRefused) { $keyRefused = Test-KeyRefused $st $seen }
            if ((Get-PairCount $st) -gt $baseline) {
                Write-Host "`n[DONE] Your purifier is connected to Home Assistant." -ForegroundColor Green
                Write-Host "       Go back to the Home Assistant screen to finish.`n"
                return
            }
            $now = Get-PairRefusal $st $mac $seen
            if ($now) { $refusal = $now }
            if ($refusal -eq 'already_paired' -or $refusal -eq 'other_purifier') {
                if ($refusal -eq 'already_paired') {
                    Write-Host "`n[NOTE] This purifier is already paired, so Home Assistant did not pair it as a new one."
                    Write-Host "       It is offline now. Do this right away, while it is still asking:"
                    Write-Host "       In Home Assistant, choose Re-pair a Purifier (also under Configure) and pick this one."
                } else {
                    Write-Host "`n[NOTE] The pairing window in Home Assistant is open for a different purifier."
                    Write-Host "       In Home Assistant, open Configure -> Pair a New Purifier if this one is new, or"
                    Write-Host "       Re-pair a Purifier if it is already there."
                }
                Write-Host "       If its light still blinks 2 minutes after that, run this helper again.`n"
                return
            }
            if ($st.PSObject.Properties['active'] -and $st.active -eq $false) { $closed = $true; break }
        }
        $left = ($deadline - [DateTime]::UtcNow).TotalSeconds
        if ($left -le 0) { break }
        Start-Sleep -Seconds ([int][Math]::Min(3, [Math]::Ceiling($left)))
    }
    if (-not $reached) {
        Write-Host "`n[NOTE] This PC could not reach Home Assistant to check."
        Write-Host "       Look at the Home Assistant screen: it moves on by itself when the purifier connects."
    } elseif ($closed) {
        Write-Host "`n[NOTE] The pairing window in Home Assistant has closed before the purifier showed up."
        Write-Host "       In Home Assistant, open Configure -> Pair a New Purifier (or Re-pair a Purifier, if it"
        Write-Host "       is already there), then run this helper again."
    } else {
        Write-Host "`n[NOTE] The purifier has not shown up in Home Assistant yet. Check:"
    }
    if ($refusal -eq 'second_address') {
        Write-Host "  0. Home Assistant refused this purifier, because a device at another address had already asked for"
        Write-Host "     its pairing. Close the pairing screen in Home Assistant, open it again and run this helper again."
    }
    Write-Host "  1. The purifier's Wi-Fi light is solid. If it still blinks, hold the Wi-Fi button 3 seconds and run this helper again."
    Write-Host "  2. This PC is back on your home Wi-Fi, and the Home Assistant pairing screen is still open."
    Write-Host "  3. Your router resolves $BrokerHost to Home Assistant's address.`n"
    if ($keyRefused) {
        Write-Host "[NOTE] Home Assistant refused a request with a wrong or missing pairing key. If that was this purifier,"
        Write-Host "       copy the command from Home Assistant again (the key changes with every pairing window), hold"
        Write-Host "       the purifier's Wi-Fi button again and run that command.`n"
    }
}

Write-Host "`n=== Openix Guided Purifier Pairer (Windows) ===" -ForegroundColor Cyan
if (($KeyRequired -and -not $WindowKey) -or
    ($WindowKey -and ($WindowKey.Length -ne $WindowKeyLen -or $WindowKey -notmatch '\A[A-Za-z0-9]+\z'))) {
    Write-Host "[ERROR] The key of this pairing window is missing or incomplete."
    Write-Host "        Copy the whole command from the pairing screen in Home Assistant again and run that.`n"
    exit 2
}
$keyedAuthUrl = $AuthUrl
if ($WindowKey) { $keyedAuthUrl = "$AuthUrl/$WindowKey" }
Write-Host "Target Home Assistant broker: $BrokerHost`:$MqttPort"
Write-Host "Local setup endpoint:         $AuthUrl`n"

# Do this first: right now the PC is still on the home Wi-Fi.
$homeName = ""
if ($PSBoundParameters.ContainsKey('HomeSsid')) { $homeName = $HomeSsid } else { $homeName = Get-HomeSsid }
if ($homeName) { Write-Host "Home Wi-Fi detected: '$(Format-Printable $homeName)' (offered as the default choice below)`n" }
$baseline = 0
$loggedBefore = @()  # what Home Assistant had logged before we started
if ($StatusUrl) {
    $first = Get-PairStatus $StatusUrl
    if ($first) {
        $baseline = Get-PairCount $first
        $loggedBefore = @(Get-PairEvents $first | ForEach-Object { Get-EventKey $_ })
    }
}

Write-Host "[1/5] Connecting to purifier at $SoftApHost`:$SoftApPort..."
$client = Connect-SoftAp
if (-not $client) { exit 1 }

try {
    $stream = $client.GetStream()
    $stream.ReadTimeout = 20000
    $stream.WriteTimeout = 20000

    $macGiven = [bool]$Mac
    if (-not $Mac) { $Mac = Detect-SoftApMac $SoftApHost }
    if ($Mac) {
        Write-Host "[2/5] $(if ($macGiven) { 'Using' } else { 'Detected' }) purifier MAC: $Mac"
    } else {
        Write-Host "[2/5] Could not auto-detect the purifier MAC from the ARP table."
        $Mac = (Read-Host "      Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx)").Trim()
    }

    $rkey = New-Object byte[] 4
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($rkey) } finally { $rng.Dispose() }

    # DP0100 -> DP0101
    $hdr1 = Make-Header 0 1
    $body1 = [byte[]]@(1) + $rkey
    $pkt1 = (Pack-U32 ($hdr1.Length + $body1.Length)) + $hdr1 + $body1
    $stream.Write($pkt1, 0, $pkt1.Length)
    $enc1 = Recv-Packet $stream
    $res1 = $null
    $attempts = 0
    while (-not $res1) {
        try {
            $res1 = Decrypt-Response $enc1 $rkey $Mac ${function:Test-Handshake}
        } catch {
            $attempts++
            if ($macGiven -or $attempts -ge 3) { throw }
            Write-Host "      $($_.Exception.Message)"
            $Mac = (Read-Host "      Enter the purifier MAC (e.g. 84:72:07:xx:xx:xx)").Trim()
        }
    }
    # The handshake settled which MAC case the purifier keys with. Later replies use that
    # key only: trying the other case again accepts garbage about once in 256 replies.
    $skey = $res1.Key
    $model = ([System.Text.Encoding]::UTF8.GetString($res1.Plain, 16, 32).Split([char]0)[0]).Trim()
    $wifiVer = ([System.Text.Encoding]::UTF8.GetString($res1.Plain, 65, 16).Split([char]0)[0]).Trim()
    Write-Host "      Handshake OK -> Model=$(if ($model) { $model } else { 'C545' }) WiFi=$wifiVer"

    # DP0200 -> DP0201
    Write-Host "[3/5] Sending Home Assistant local endpoints (DP0200)..."
    $hdr2 = Make-Header 0 2
    $ms2 = New-Object System.IO.MemoryStream
    $b2 = Pack-U16 4; $ms2.Write($b2, 0, 2)
    foreach ($u in @($DefaultCaUrl, "", $keyedAuthUrl, $BrokerHost)) {
        $ub = [System.Text.Encoding]::UTF8.GetBytes($u)
        $ul = Pack-U16 $ub.Length
        $ms2.Write($ul, 0, 2)
        if ($ub.Length -gt 0) { $ms2.Write($ub, 0, $ub.Length) }
    }
    $mp = Pack-U16 $MqttPort; $ms2.Write($mp, 0, 2)
    $ms2.WriteByte([byte]($Region -band 0xFF))
    $plain2Tx = $ms2.ToArray()
    $enc2Tx = Invoke-AesEcb $plain2Tx $skey $true
    $pkt2 = (Pack-U32 ($hdr2.Length + $plain2Tx.Length)) + $hdr2 + $enc2Tx
    $stream.Write($pkt2, 0, $pkt2.Length)
    $enc2Rx = Recv-Packet $stream
    $plain2Rx = Invoke-AesEcb $enc2Rx $skey $false
    if ($plain2Rx.Length -lt 1 -or $plain2Rx[0] -ne 0) {
        throw "Purifier rejected local endpoint configuration."
    }
    Write-Host "      Local endpoints accepted."

    # DP0300 -> DP0301
    Write-Host "[4/5] Scanning nearby 2.4 GHz Wi-Fi networks..."
    $hdr3 = Make-Header 0 3
    $pkt3 = (Pack-U32 $hdr3.Length) + $hdr3
    $stream.Write($pkt3, 0, $pkt3.Length)
    $enc3Rx = Recv-Packet $stream
    $plain3 = Invoke-AesEcb $enc3Rx $skey $false
    $total = [BitConverter]::ToUInt16($plain3, 0)
    $off = 2
    $aps = @()
    for ($i = 0; $i -lt $total; $i++) {
        if ($off + 4 -gt $plain3.Length) { break }
        $slen = [BitConverter]::ToUInt16($plain3, $off + 2)
        $off += 4
        $apSsid = [System.Text.Encoding]::UTF8.GetString($plain3, $off, $slen)
        $off += $slen
        $bssidBytes = New-Object byte[] 6
        [Array]::Copy($plain3, $off, $bssidBytes, 0, 6)
        $off += 6
        $rssi = [BitConverter]::ToInt16($plain3, $off); $off += 2
        $ch = [BitConverter]::ToUInt16($plain3, $off); $off += 2
        $off += 1
        if ($apSsid) {
            $aps += [PSCustomObject]@{ Ssid = $apSsid; BssidBytes = $bssidBytes; Rssi = $rssi; Channel = $ch }
        }
    }
    $unique = @()
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($ap in ($aps | Sort-Object -Property Rssi -Descending)) {
        if ($seen.Add($ap.Ssid)) { $unique += $ap }
    }

    $chosen = $null
    if ($Ssid) {
        if ($Bssid) {
            $chosen = [PSCustomObject]@{ Ssid = $Ssid; BssidBytes = (ConvertTo-BssidBytes $Bssid) }
        } else {
            $chosen = $unique | Where-Object { $_.Ssid -ceq $Ssid } | Select-Object -First 1
        }
        if (-not $chosen) {
            $visible = (@($unique | Select-Object -First 10) | ForEach-Object { Format-Printable $_.Ssid }) -join ", "
            throw ("Wi-Fi network '$(Format-Printable $Ssid)' was not found in the purifier's 2.4 GHz scan. Networks the purifier can see: $visible`n" +
                "  -> The purifier only supports 2.4 GHz: make sure your router's 2.4 GHz band is on (not 5 GHz only).`n" +
                "  -> Hidden network? Re-run with -Bssid <router MAC address> to send it anyway.")
        }
    } else {
        $shown = @($unique | Select-Object -First 15)
        if ($shown.Count -eq 0) {
            Write-Host "      The purifier found no 2.4 GHz Wi-Fi networks nearby (hidden or 5 GHz only?)."
            $chosen = Read-ManualNetwork
        } else {
            $defaultItem = $null
            if ($homeName) { $defaultItem = $unique | Where-Object { $_.Ssid -ceq $homeName } | Select-Object -First 1 }
            if ($defaultItem -and -not ($shown | Where-Object { $_.Ssid -ceq $defaultItem.Ssid })) {
                $shown = @($shown) + @($defaultItem)
            }
            Write-Host "`n      Select your home 2.4 GHz Wi-Fi network:"
            for ($idx = 0; $idx -lt $shown.Count; $idx++) {
                $it = $shown[$idx]
                $mark = if ($defaultItem -and $it.Ssid -ceq $defaultItem.Ssid) { "   <- your current Wi-Fi" } else { "" }
                Write-Host ("        {0,2}) {1}  (ch {2}, {3} dBm){4}" -f ($idx + 1), (Format-Printable $it.Ssid), $it.Channel, $it.Rssi, $mark)
            }
            Write-Host "         0) My network is not listed (hidden, or 5 GHz only)"
            $prompt = "`n      Enter number (0-$($shown.Count))"
            if ($defaultItem) { $prompt += ', or press Enter to use "' + (Format-Printable $defaultItem.Ssid) + '"' }
            while (-not $chosen) {
                $rawPick = (Read-Host $prompt).Trim()
                $num = 0
                if ($rawPick -eq "" -and $defaultItem) {
                    $chosen = $defaultItem
                } elseif ($rawPick -eq "0") {
                    $chosen = Read-ManualNetwork
                } elseif ([int]::TryParse($rawPick, [ref]$num) -and $num -ge 1 -and $num -le $shown.Count) {
                    $chosen = $shown[$num - 1]
                } else {
                    Write-Host "      Please enter a number between 0 and $($shown.Count)."
                }
            }
        }
    }
    if ([System.Text.Encoding]::UTF8.GetByteCount($chosen.Ssid) -gt 32) {
        throw "Wi-Fi names are at most 32 bytes long."
    }

    if (-not $Password) {
        $sec = Read-Host "      Wi-Fi password for '$(Format-Printable $chosen.Ssid)'" -AsSecureString
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
        try { $Password = [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }

    # DP0400 -> DP0401
    Write-Host "[5/5] Sending Wi-Fi credentials for '$(Format-Printable $chosen.Ssid)'..."
    $hdr4 = Make-Header 0 4
    $sb = [System.Text.Encoding]::UTF8.GetBytes($chosen.Ssid)
    $pb = [System.Text.Encoding]::UTF8.GetBytes($Password)
    $plain4Tx = (Pack-U16 $sb.Length) + $sb + (Pack-U16 $pb.Length) + $pb + $chosen.BssidBytes
    $enc4Tx = Invoke-AesEcb $plain4Tx $skey $true
    $pkt4 = (Pack-U32 ($hdr4.Length + $plain4Tx.Length)) + $hdr4 + $enc4Tx
    $stream.Write($pkt4, 0, $pkt4.Length)
    $enc4Rx = Recv-Packet $stream
    $plain4Rx = Invoke-AesEcb $enc4Rx $skey $false
    if ($plain4Rx.Length -lt 1 -or $plain4Rx[0] -ne 0) {
        throw "Purifier rejected Wi-Fi credentials."
    }

} catch {
    Write-Host "`n[ERROR] $($_.Exception.Message)" -ForegroundColor Red
    if ($_.Exception -is [System.IO.IOException]) {
        Write-Host "  -> Hold the purifier's Wi-Fi button 3 seconds, even if its light already blinks, re-join 'WINIX SMART', and run this helper again."
    }
    exit 1
} finally {
    $client.Close()
}

Finish-Pairing $baseline $Mac $loggedBefore
'''


def _ps_single_quoted(value: str) -> str:
    """Escape for a PowerShell single-quoted literal (PowerShell also treats typographic quotes as quotes)."""
    return "".join(c * 2 if c in "'\u2018\u2019\u201a\u201b" else c for c in value)


def render_pair_ps1(
    *,
    broker_host: str,
    auth_url: str,
    mqtt_port: int,
    status_url: str = "",
    key_required: bool = False,
) -> str:
    """Generate a zero-install Windows PowerShell SoftAP pairer using built-in .NET AES & TCP."""
    return (
        _PS1_TEMPLATE.replace("@@BROKER_HOST@@", _ps_single_quoted(broker_host))
        .replace("@@AUTH_URL@@", _ps_single_quoted(auth_url))
        .replace("@@STATUS_URL@@", _ps_single_quoted(status_url))
        .replace("@@MQTT_PORT@@", str(int(mqtt_port)))
        .replace("@@KEY_REQUIRED@@", "$true" if key_required else "$false")
        .replace("@@WINDOW_KEY_LEN@@", str(int(WINDOW_KEY_LEN)))
    )


def _status_url_for(request: web.Request) -> str:
    """The status address a served helper gets: none when it was asked for as hashed."""
    if PINNED_QUERY in request.query:
        return ""
    return f"{request.scheme}://{request.host}{PAIR_STATUS_PATH}"


class OpenixPairPs1View(HomeAssistantView):
    """Serves the zero-install Windows PowerShell pairing script."""

    url = PAIR_PS1_PATH
    name = "openix:pair_ps1"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = get_loaded_hub(hass)
        if hub is None or not hub.cert_store.broker_host:
            return web.Response(
                text="# Openix hub is not configured yet.\n",
                status=503,
                content_type="text/plain",
            )
        if not hub.pairing_active:
            return web.Response(
                text="# Openix pairing window is closed. Open Settings -> Integrations -> Openix -> Configure -> Pair a New Purifier (or Re-pair a Purifier) first.\n",
                status=403,
                content_type="text/plain",
            )
        script = render_pair_ps1(
            broker_host=hub.cert_store.broker_host,
            auth_url=hub.auth_url,
            mqtt_port=hub.mqtt_port,
            status_url=_status_url_for(request),
            key_required=hub.window_key is not None,
        )
        return web.Response(
            text=script,
            content_type="text/plain",
            headers={**_NO_STORE, "Content-Disposition": 'attachment; filename="openix_pair.ps1"'},
        )


class OpenixPairScriptView(HomeAssistantView):
    """Serves the pre-configured zero-dependency Python 3 pairing script."""

    url = PAIR_SCRIPT_PATH
    name = "openix:pair_script"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = get_loaded_hub(hass)
        if hub is None or not hub.cert_store.broker_host:
            return web.Response(
                text="# Openix hub is not configured yet.\n",
                status=503,
                content_type="text/plain",
            )
        if not hub.pairing_active:
            return web.Response(
                text="# Openix pairing window is closed. Open Settings -> Integrations -> Openix -> Configure -> Pair a New Purifier (or Re-pair a Purifier) first.\n",
                status=403,
                content_type="text/plain",
            )
        script = render_pair_script(
            broker_host=hub.cert_store.broker_host,
            auth_url=hub.auth_url,
            mqtt_port=hub.mqtt_port,
            status_url=_status_url_for(request),
            key_required=hub.window_key is not None,
        )
        return web.Response(
            text=script,
            content_type="text/x-python",
            headers={**_NO_STORE, "Content-Disposition": 'attachment; filename="openix_pair.py"'},
        )


class OpenixPairStatusView(HomeAssistantView):
    """Returns live pairing status and timeline for the guided web page.

    Unauthenticated (the page is opened on whatever device is handy), so it returns only
    counts, stages, redacted log lines and the last two octets of a purifier's MAC (its helper
    looks for its own) - never device ids, full MACs or LAN addresses.
    """

    url = PAIR_STATUS_PATH
    name = "openix:pair_status"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = get_loaded_hub(hass)
        if hub is None:
            return web.json_response({"active": False, "error": "Openix hub not running"}, status=503)
        if not hub.pairing_active:
            return web.json_response(
                {"active": False, "remaining_s": 0, "events": [], "connected_count": len(hub.devices)},
                headers=_NO_STORE,
            )
        snap = hub.get_pairing_snapshot()
        return web.json_response(
            {
                "active": snap["active"],
                "remaining_s": snap["remaining_s"],
                "newly_paired_count": len(snap["newly_paired"]),
                "connected_count": len(snap["connected_devices"]),
                "events": [
                    {
                        "time": e["time"],
                        "level": e["level"],
                        "message": redact_pairing_text(str(e["message"])),
                        "stage": (e.get("meta") or {}).get("stage", ""),
                        "mac_tail": mac_tail(str((e.get("meta") or {}).get("mac", ""))),
                    }
                    for e in snap["events"]
                ],
            },
            headers=_NO_STORE,
        )


class OpenixPairPageView(HomeAssistantView):
    """Clean, mobile-friendly guided pairing page with live status updates."""

    url = PAIR_PAGE_PATH
    name = "openix:pair_page"
    requires_auth = False

    async def get(self, request: web.Request) -> web.Response:
        hass: HomeAssistant = request.app["hass"]
        hub = get_loaded_hub(hass)
        if hub is None:
            return web.Response(text="Openix integration is not running.", status=503)
        if not hub.pairing_active:
            return web.Response(
                text="Openix pairing window is closed. In Home Assistant, go to Settings -> Devices & Services -> Openix -> Configure -> Pair a New Purifier (or Re-pair a Purifier) to open a temporary pairing window.",
                status=403,
                content_type="text/plain",
            )

        # Use the address the visitor reached us on, so the copy-paste commands work on their LAN.
        if not is_safe_host(request.host):
            return web.Response(
                text="Openix cannot build the pairing commands from the address this page was opened with. "
                "Open Home Assistant by its usual address (for example http://homeassistant.local:8123) "
                "and go to /openix/pair again.",
                status=400,
                content_type="text/plain",
                headers=_NO_STORE,
            )
        ha_base = f"{request.scheme}://{request.host}"
        # Whether a key is needed is no secret; the key itself is never sent from here
        key_required = bool(hub.get_pairing_snapshot().get("window_key_required"))
        digests = (
            helper_digests(
                broker_host=hub.cert_store.broker_host,
                auth_url=hub.auth_url,
                mqtt_port=hub.mqtt_port,
                key_required=key_required,
            )
            if hub.cert_store.broker_host
            else None
        )
        mac_cmd, win_cmd = pair_commands(
            ha_base, _KEY_PLACEHOLDER if key_required else None, digests
        )
        # Over plain http (Home Assistant's LAN default) this page travels unencrypted. The commands
        # carry the hash of the script they download, but they arrive with the page, so integrity
        # cannot be fixed in-band; pairing must still work there, so say so. Over https the server
        # cannot tell whether the browser trusted the certificate (self-signed is common), and the
        # commands skip the check themselves, so a calmer note says what the browser's warning meant.
        http_warning = (
            '<div id="https-note" class="notice"><strong>Certificate warning?</strong> '
            "If your browser warned about this page's certificate and you continued, that warning was "
            "the only check of this page and of the commands on it, which normally do not check the certificate "
            "themselves. Use them only on a network you trust.</div>"
            if request.scheme == "https"
            else '<div id="http-warning" class="warning"><strong>Unencrypted connection.</strong> '
            "This page was opened over plain http, so it and the commands below arrived over an "
            "unencrypted connection. The commands check the pairing script they download, but anyone "
            "on the same network could have altered this page, and with it the commands, before a "
            "script asks for your Wi-Fi password. Use them only on a network you trust, or open Home "
            "Assistant by its https address and come back to this page.</div>"
        )
        broker_host = html.escape(hub.cert_store.broker_host or "(not configured)")
        mqtt_port = hub.mqtt_port
        auth_url = html.escape(hub.auth_url)

        page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Openix - Pair a Winix C545</title>
<style>
  :root {{
    --bg: #0f1419; --card: #171e26; --border: rgba(255,255,255,0.09); --code: #0b1015;
    --text: #eef2f6; --muted: #8b9bb0; --accent: #38bdf8; --ok: #22c55e; --warn: #f59e0b; --err: #ef4444;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg: #f3f5f8; --card: #ffffff; --border: rgba(15,23,42,0.12); --code: #eef1f5;
      --text: #1b1f27; --muted: #5f6b7a; --accent: #0284c7; --ok: #15803d; --warn: #b45309; --err: #dc2626;
    }}
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background: var(--bg); color: var(--text); line-height: 1.5; padding: 24px 16px; }}
  .wrap {{ max-width: 720px; margin: 0 auto; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 16px; padding: 20px; margin-bottom: 16px; }}
  .warning {{ background: rgba(245,158,11,0.14); border: 1px solid rgba(245,158,11,0.45); border-radius: 12px; padding: 12px 14px; font-size: 13.5px; margin: 12px 0; }}
  .notice {{ background: rgba(56,189,248,0.10); border: 1px solid rgba(56,189,248,0.28); border-radius: 12px; padding: 12px 14px; font-size: 13.5px; margin-top: 12px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; }}
  h2 {{ margin: 0 0 8px; font-size: 16px; }}
  .sub {{ color: var(--muted); font-size: 14px; margin: 0 0 14px; }}
  .pill {{ display: inline-flex; align-items: center; gap: 8px; padding: 6px 12px; border-radius: 999px; font-size: 13px; font-weight: 600; }}
  .pill.active {{ background: rgba(34,197,94,0.16); color: var(--ok); }}
  .pill.idle {{ background: rgba(245,158,11,0.16); color: var(--warn); }}
  .dot {{ width: 8px; height: 8px; border-radius: 50%; background: currentColor; }}
  ol {{ padding-left: 20px; margin: 12px 0; }}
  li {{ margin-bottom: 10px; }}
  code, pre {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px; }}
  pre {{ background: var(--code); border: 1px solid var(--border); border-radius: 10px; padding: 12px; overflow-x: auto; margin: 6px 0 12px; white-space: pre-wrap; word-break: break-all; }}
  .cmd-head {{ display: flex; justify-content: space-between; align-items: center; margin-top: 14px; }}
  button.copy {{ background: var(--accent); color: #ffffff; border: 0; border-radius: 8px; padding: 8px 16px; min-height: 36px; font-weight: 600; cursor: pointer; }}
  .check {{ display: flex; gap: 10px; align-items: center; margin: 8px 0; color: var(--muted); }}
  .check::before {{ content: "\\25CB"; font-size: 18px; }}
  .check.done {{ color: var(--ok); }}
  .check.done::before {{ content: "\\2713"; }}
  .log {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12.5px;
         background: var(--code); border: 1px solid var(--border); border-radius: 10px; padding: 12px;
         max-height: 240px; overflow-y: auto; margin-top: 10px; }}
  .log-row {{ margin: 4px 0; }}
  .log-error {{ color: var(--err); }}
  .log-warning {{ color: var(--warn); }}
  .log-info {{ color: var(--text); }}
  .meta {{ color: var(--muted); font-size: 12px; margin-top: 8px; }}
  summary {{ cursor: pointer; color: var(--muted); font-size: 13px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="card">
    <h1>Pair a Winix C545</h1>
    <p class="sub">Everything stays on your network. No Winix app, no Winix account, no cloud.</p>
    <div id="status-pill" class="pill idle"><span class="dot"></span><span id="status-text">Checking the pairing window...</span></div>
    <div class="notice"><strong>On a phone?</strong> Keep this page open to watch progress, and run the command on a Mac, Windows or Linux computer with Wi-Fi. Nothing to install. A phone browser cannot talk to the purifier's setup Wi-Fi.</div>
  </div>

  <div class="card">
    <h2>1. Copy one command and paste it into a terminal</h2>
    <p class="sub">Do this while your computer is still on your home Wi-Fi. The command waits for you, so you can switch Wi-Fi after it starts.</p>
    <div id="key-missing" class="warning" style="display:none"><strong>This page was opened without the key of the pairing window.</strong> Please copy the command from the pairing screen in Home Assistant, or open the link shown there.</div>
    {http_warning}
    <div id="commands">
    <div class="cmd-head"><strong>Mac or Linux (Terminal)</strong><button class="copy" type="button" onclick="copyCmd('cmd-mac', this)">Copy</button></div>
    <pre id="cmd-mac">{html.escape(mac_cmd)}</pre>
    <div class="cmd-head"><strong>Windows (PowerShell)</strong><button class="copy" type="button" onclick="copyCmd('cmd-win', this)">Copy</button></div>
    <pre id="cmd-win">{html.escape(win_cmd)}</pre>
    </div>
    <h2>2. Follow what the command says</h2>
    <ol>
      <li>Hold the purifier's <strong>Wi-Fi</strong> button for 3 seconds, even if its light already blinks.</li>
      <li>On your computer, join the Wi-Fi network whose name starts with <code>WINIX SMART</code>.</li>
      <li>Pick your home Wi-Fi (press Enter if it is the one offered) and type its password.</li>
    </ol>
  </div>

  <div class="card">
    <h2>Progress</h2>
    <div id="c-cert" class="check">The purifier asked Home Assistant for its certificate</div>
    <div id="c-conn" class="check">The purifier is connected</div>
    <p id="refused-note" class="sub" style="display:none">A purifier that is already paired asked for a new pairing and was refused. If you just ran the helper for it, it is offline now: choose <strong>Re-pair a Purifier</strong> in Home Assistant (also under Configure) right away. If its light still blinks after 2 minutes, run the helper again.</p>
    <p id="done-note" class="sub" style="display:none">All done. Go back to Home Assistant to finish.</p>
    <div id="devices" class="meta"></div>
  </div>

  <div class="card">
    <h2>Stuck?</h2>
    <ul>
      <li>No <code>WINIX SMART</code> network: hold the purifier's Wi-Fi button for 3 seconds, even if its light already blinks.</li>
      <li>The command cannot find the purifier: join the <code>WINIX SMART</code> network first, and turn off any VPN.</li>
      <li>The light keeps blinking after the command says done: check that your router points <code>{broker_host}</code> at Home Assistant.</li>
    </ul>
    <details><summary>Show the technical log</summary><div id="log" class="log">Waiting for events...</div></details>
    <p class="meta">Broker: <code>{broker_host}:{mqtt_port}</code> &middot; Setup address: <code>{auth_url}</code></p>
  </div>
</div>
<script>
// The link in Home Assistant carries the key after #, which browsers do not send to the server.
// Only letters and digits: the command is pasted into a shell.
const keyRequired = {"true" if key_required else "false"};
if (keyRequired) {{
  const found = /^#([A-Za-z0-9]{{{WINDOW_KEY_LEN}}})$/.exec(location.hash);
  if (found) {{
    for (const id of ["cmd-mac", "cmd-win"]) {{
      const el = document.getElementById(id);
      el.textContent = el.textContent.replace("{_KEY_PLACEHOLDER}", found[1]);
    }}
  }} else {{
    document.getElementById("commands").style.display = "none";
    document.getElementById("key-missing").style.display = "block";
  }}
  addEventListener("hashchange", () => location.reload());
}}
function fallbackCopy(text, done) {{
  const ta = document.createElement("textarea");
  ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
  document.body.appendChild(ta); ta.select();
  try {{ document.execCommand("copy"); done(); }} catch (e) {{}}
  document.body.removeChild(ta);
}}
function copyCmd(id, btn) {{
  const text = document.getElementById(id).textContent;
  const done = () => {{ const old = btn.textContent; btn.textContent = "Copied"; setTimeout(() => {{ btn.textContent = old; }}, 1500); }};
  if (navigator.clipboard && window.isSecureContext) {{
    navigator.clipboard.writeText(text).then(done, () => fallbackCopy(text, done));
  }} else {{
    fallbackCopy(text, done);
  }}
}}
function setCheck(id, ok) {{
  document.getElementById(id).className = ok ? "check done" : "check";
}}
async function poll() {{
  try {{
    const r = await fetch("{PAIR_STATUS_PATH}", {{ cache: "no-store" }});
    const d = await r.json();
    const pill = document.getElementById("status-pill");
    const txt = document.getElementById("status-text");
    if (d.active) {{
      pill.className = "pill active";
      txt.textContent = `Pairing window open (${{d.remaining_s}}s left)`;
    }} else {{
      pill.className = "pill idle";
      txt.textContent = "Pairing window closed. In Home Assistant, open Openix, choose Configure, then Pair a new purifier or Re-pair a purifier.";
    }}
    const events = d.events || [];
    const stages = new Set(events.map(e => e.stage));
    const paired = (d.newly_paired_count || 0) > 0;
    setCheck("c-cert", paired || stages.has("cert_issued") || stages.has("token"));
    setCheck("c-conn", paired || stages.has("mqtt_connected"));
    document.getElementById("done-note").style.display = paired ? "block" : "none";
    const refused = !paired && stages.has("already_paired");
    document.getElementById("refused-note").style.display = refused ? "block" : "none";
    const log = document.getElementById("log");
    if (events.length) {{
      log.textContent = "";
      for (const e of events) {{
        const row = document.createElement("div");
        row.className = "log-row log-" + (e.level === "error" || e.level === "warning" ? e.level : "info");
        row.textContent = `[${{e.time}}] ${{e.message}}`;
        log.appendChild(row);
      }}
      log.scrollTop = log.scrollHeight;
    }}
    const devs = document.getElementById("devices");
    if (typeof d.connected_count === "number") {{
      devs.textContent = `Connected purifiers: ${{d.connected_count}}`;
    }}
  }} catch (e) {{}}
}}
poll();
setInterval(poll, 2000);
</script>
</body>
</html>"""
        return web.Response(text=page, content_type="text/html", headers=_NO_STORE)
