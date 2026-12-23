#!/usr/bin/env python3
"""
openix SoftAP Provisioning Tool (Winix GEN2 / DP0100-DP0400)

Zero external dependencies (pure Python 3 stdlib + built-in AES-128-ECB).
Connects to a Winix purifier in Wi-Fi pairing mode (SoftAP `WINIX SMART`,
192.168.43.1:47000) and performs the GEN2 provisioning handshake with
configurable CA URL, Auth API URL, MQTT broker host, and MQTT port.

Usage examples:
  # Self-test AES-128-ECB and packet framing locally:
  python3 softap_provision.py --self-test

  # Handshake + Wi-Fi scan only (does not send DP0200 or Wi-Fi creds):
  python3 softap_provision.py --mac aa:bb:cc:11:22:33 --scan-only

  # Owner-operated MQTT broker (still uses Winix registration; see docs/research.md):
  python3 softap_provision.py \
    --mac aa:bb:cc:11:22:33 \
    --mqtt-host broker.example.com \
    --mqtt-port 8883 \
    --ssid "YourIoTSSID"
"""

import argparse
import getpass
import os
import socket
import struct
import sys

# ---------------------------------------------------------------------------
# Pure-Python AES-128-ECB + PKCS7 (zero external dependencies)
# ---------------------------------------------------------------------------

_SBOX = [
    0x63,
    0x7C,
    0x77,
    0x7B,
    0xF2,
    0x6B,
    0x6F,
    0xC5,
    0x30,
    0x01,
    0x67,
    0x2B,
    0xFE,
    0xD7,
    0xAB,
    0x76,
    0xCA,
    0x82,
    0xC9,
    0x7D,
    0xFA,
    0x59,
    0x47,
    0xF0,
    0xAD,
    0xD4,
    0xA2,
    0xAF,
    0x9C,
    0xA4,
    0x72,
    0xC0,
    0xB7,
    0xFD,
    0x93,
    0x26,
    0x36,
    0x3F,
    0xF7,
    0xCC,
    0x34,
    0xA5,
    0xE5,
    0xF1,
    0x71,
    0xD8,
    0x31,
    0x15,
    0x04,
    0xC7,
    0x23,
    0xC3,
    0x18,
    0x96,
    0x05,
    0x9A,
    0x07,
    0x12,
    0x80,
    0xE2,
    0xEB,
    0x27,
    0xB2,
    0x75,
    0x09,
    0x83,
    0x2C,
    0x1A,
    0x1B,
    0x6E,
    0x5A,
    0xA0,
    0x52,
    0x3B,
    0xD6,
    0xB3,
    0x29,
    0xE3,
    0x2F,
    0x84,
    0x53,
    0xD1,
    0x00,
    0xED,
    0x20,
    0xFC,
    0xB1,
    0x5B,
    0x6A,
    0xCB,
    0xBE,
    0x39,
    0x4A,
    0x4C,
    0x58,
    0xCF,
    0xD0,
    0xEF,
    0xAA,
    0xFB,
    0x43,
    0x4D,
    0x33,
    0x85,
    0x45,
    0xF9,
    0x02,
    0x7F,
    0x50,
    0x3C,
    0x9F,
    0xA8,
    0x51,
    0xA3,
    0x40,
    0x8F,
    0x92,
    0x9D,
    0x38,
    0xF5,
    0xBC,
    0xB6,
    0xDA,
    0x21,
    0x10,
    0xFF,
    0xF3,
    0xD2,
    0xCD,
    0x0C,
    0x13,
    0xEC,
    0x5F,
    0x97,
    0x44,
    0x17,
    0xC4,
    0xA7,
    0x7E,
    0x3D,
    0x64,
    0x5D,
    0x19,
    0x73,
    0x60,
    0x81,
    0x4F,
    0xDC,
    0x22,
    0x2A,
    0x90,
    0x88,
    0x46,
    0xEE,
    0xB8,
    0x14,
    0xDE,
    0x5E,
    0x0B,
    0xDB,
    0xE0,
    0x32,
    0x3A,
    0x0A,
    0x49,
    0x06,
    0x24,
    0x5C,
    0xC2,
    0xD3,
    0xAC,
    0x62,
    0x91,
    0x95,
    0xE4,
    0x79,
    0xE7,
    0xC8,
    0x37,
    0x6D,
    0x8D,
    0xD5,
    0x4E,
    0xA9,
    0x6C,
    0x56,
    0xF4,
    0xEA,
    0x65,
    0x7A,
    0xAE,
    0x08,
    0xBA,
    0x78,
    0x25,
    0x2E,
    0x1C,
    0xA6,
    0xB4,
    0xC6,
    0xE8,
    0xDD,
    0x74,
    0x1F,
    0x4B,
    0xBD,
    0x8B,
    0x8A,
    0x70,
    0x3E,
    0xB5,
    0x66,
    0x48,
    0x03,
    0xF6,
    0x0E,
    0x61,
    0x35,
    0x57,
    0xB9,
    0x86,
    0xC1,
    0x1D,
    0x9E,
    0xE1,
    0xF8,
    0x98,
    0x11,
    0x69,
    0xD9,
    0x8E,
    0x94,
    0x9B,
    0x1E,
    0x87,
    0xE9,
    0xCE,
    0x55,
    0x28,
    0xDF,
    0x8C,
    0xA1,
    0x89,
    0x0D,
    0xBF,
    0xE6,
    0x42,
    0x68,
    0x41,
    0x99,
    0x2D,
    0x0F,
    0xB0,
    0x54,
    0xBB,
    0x16,
]

_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i

_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _expand_key_128(key: bytes) -> list[list[int]]:
    if len(key) != 16:
        raise ValueError(f"AES-128 key must be 16 bytes, got {len(key)}")
    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [[b for word in words[r * 4 : (r + 1) * 4] for b in word] for r in range(11)]


def _aes_encrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0],
            s[5],
            s[10],
            s[15],
            s[4],
            s[9],
            s[14],
            s[3],
            s[8],
            s[13],
            s[2],
            s[7],
            s[12],
            s[1],
            s[6],
            s[11],
        ]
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


def _aes_decrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[10][i] for i in range(16)]
    for r in range(9, -1, -1):
        # InvShiftRows
        s = [
            s[0],
            s[13],
            s[10],
            s[7],
            s[4],
            s[1],
            s[14],
            s[11],
            s[8],
            s[5],
            s[2],
            s[15],
            s[12],
            s[9],
            s[6],
            s[3],
        ]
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


def aes_ecb_encrypt_pkcs7(plaintext: bytes, key: bytes) -> bytes:
    rk = _expand_key_128(key)
    pad_len = 16 - (len(plaintext) % 16)
    padded = plaintext + bytes([pad_len] * pad_len)
    out = bytearray()
    for i in range(0, len(padded), 16):
        out.extend(_aes_encrypt_block(padded[i : i + 16], rk))
    return bytes(out)


def aes_ecb_decrypt_pkcs7(ciphertext: bytes, key: bytes) -> bytes:
    if len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError(f"Invalid AES ciphertext length: {len(ciphertext)}")
    rk = _expand_key_128(key)
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        out.extend(_aes_decrypt_block(ciphertext[i : i + 16], rk))
    pad_len = out[-1]
    if pad_len < 1 or pad_len > 16 or any(b != pad_len for b in out[-pad_len:]):
        raise ValueError(f"Invalid PKCS7 padding (last byte={pad_len})")
    return bytes(out[:-pad_len])


# ---------------------------------------------------------------------------
# Winix GEN2 SoftAP Protocol (SocketIotBuilder + CryptoIotUtils)
# ---------------------------------------------------------------------------

MAGIC = b"GEN2"


def normalize_mac(mac_str: str) -> str:
    clean = mac_str.replace(":", "").replace("-", "").strip()
    if len(clean) != 12:
        raise ValueError(f"MAC/BSSID must be 12 hex characters, got {mac_str!r}")
    bytes.fromhex(clean)  # validate hex
    return clean


def derive_secret_key(random_key: bytes, mac_ascii: bytes) -> bytes:
    """Exact match to CryptoIotUtils::getSecretKey(randomKey[4], deviceMac[12])."""
    if len(random_key) != 4 or len(mac_ascii) != 12:
        raise ValueError("random_key must be 4 bytes and mac_ascii 12 bytes")
    r = random_key
    m = mac_ascii
    return bytes(
        [
            r[0],
            m[0],
            m[2],
            m[4],
            r[1],
            m[6],
            m[8],
            m[10],
            r[2],
            m[1],
            m[3],
            m[5],
            r[3],
            m[7],
            m[9],
            m[11],
        ]
    )


def make_header(dp_hi: int, dp_lo: int) -> bytes:
    return MAGIC + bytes([dp_hi, dp_lo]) + (b"\x00" * 10)


def build_dp0100(random_key: bytes) -> bytes:
    header = make_header(0x00, 0x01)
    body = b"\x01" + random_key
    data_len = struct.pack("<I", len(header) + len(body))
    return data_len + header + body


def build_dp0200(
    random_key: bytes,
    mac_ascii: bytes,
    uri00: str,
    uri01: str,
    uri02: str,
    uri03: str,
    mqtt_port: int = 8883,
    region: int = 1,
) -> bytes:
    header = make_header(0x00, 0x02)
    uris = [u.encode("utf-8") for u in (uri00, uri01, uri02, uri03)]
    body = bytearray()
    body.extend(struct.pack("<H", 4))
    for u in uris:
        body.extend(struct.pack("<H", len(u)))
        body.extend(u)
    body.extend(struct.pack("<H", mqtt_port))
    body.append(region & 0xFF)
    # Note: dataLength in Winix app is header + PLAINTEXT body length!
    data_len = struct.pack("<I", len(header) + len(body))
    key = derive_secret_key(random_key, mac_ascii)
    enc_body = aes_ecb_encrypt_pkcs7(bytes(body), key)
    return data_len + header + enc_body


def build_dp0300() -> bytes:
    header = make_header(0x00, 0x03)
    data_len = struct.pack("<I", len(header))
    return data_len + header


def build_dp0400(
    random_key: bytes,
    mac_ascii: bytes,
    ssid: str,
    password: str,
    bssid_hex: str,
) -> bytes:
    header = make_header(0x00, 0x04)
    ssid_b = ssid.encode("utf-8")
    pass_b = password.encode("utf-8")
    bssid_b = bytes.fromhex(normalize_mac(bssid_hex))
    body = bytearray()
    body.extend(struct.pack("<H", len(ssid_b)))
    body.extend(ssid_b)
    body.extend(struct.pack("<H", len(pass_b)))
    body.extend(pass_b)
    body.extend(bssid_b)
    data_len = struct.pack("<I", len(header) + len(body))
    key = derive_secret_key(random_key, mac_ascii)
    enc_body = aes_ecb_encrypt_pkcs7(bytes(body), key)
    return data_len + header + enc_body


def recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Socket closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def recv_packet(sock: socket.socket) -> tuple[bytes, bytes, bytes]:
    """Read one framed GEN2 packet; returns (dp_type_2b, raw_enc_body, full_packet)."""
    len_bytes = recv_exact(sock, 4)
    pkt_len = struct.unpack("<I", len_bytes)[0]
    if pkt_len < 16 or pkt_len > 1048576:
        raise ValueError(f"Invalid incoming packetLength={pkt_len}")
    rest = recv_exact(sock, pkt_len)
    full = len_bytes + rest
    magic = rest[0:4]
    if magic != MAGIC:
        raise ValueError(f"Bad magic {magic!r}, expected {MAGIC!r}")
    dp_type = rest[4:6]
    enc_body = rest[16:]
    return dp_type, enc_body, full


def decrypt_response(enc_body: bytes, random_key: bytes, mac_str: str) -> tuple[bytes, bytes]:
    """Decrypt response body, auto-detecting lowercase vs uppercase MAC ASCII."""
    clean = normalize_mac(mac_str)
    last_err = None
    for candidate in (clean.lower().encode("ascii"), clean.upper().encode("ascii")):
        key = derive_secret_key(random_key, candidate)
        try:
            plain = aes_ecb_decrypt_pkcs7(enc_body, key)
            return plain, candidate
        except Exception as e:
            last_err = e
    raise ValueError(f"Failed to decrypt response with lower/upper MAC ({last_err})")


def parse_dp0101(plain: bytes) -> dict:
    def zstr(b: bytes) -> str:
        return b.split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()

    return {
        "device_name": zstr(plain[0:16]),
        "model_name": zstr(plain[16:48]),
        "last_status": plain[48] if len(plain) > 48 else None,
        "mcu_ver": zstr(plain[49:65]),
        "wifi_ver": zstr(plain[65:81]),
        "raw_len": len(plain),
    }


def parse_dp0301(plain: bytes) -> dict:
    total = struct.unpack_from("<H", plain, 0)[0]
    off = 2
    aps = []
    for _ in range(total):
        if off + 4 > len(plain):
            break
        ap_idx = struct.unpack_from("<H", plain, off)[0]
        ssid_len = struct.unpack_from("<H", plain, off + 2)[0]
        off += 4
        ssid = plain[off : off + ssid_len].decode("utf-8", errors="replace")
        off += ssid_len
        bssid = plain[off : off + 6].hex(":")
        off += 6
        rssi = struct.unpack_from("<h", plain, off)[0]
        off += 2
        channel = struct.unpack_from("<H", plain, off)[0]
        off += 2
        sec_type = plain[off]
        off += 1
        aps.append(
            {
                "idx": ap_idx,
                "ssid": ssid,
                "bssid": bssid,
                "rssi": rssi,
                "channel": channel,
                "sec_type": sec_type,
            }
        )
    ret_code = plain[off] if off < len(plain) else None
    return {"total": total, "aps": aps, "ret_code": ret_code}


def self_test() -> None:
    # NIST FIPS-197 AES-128 test vector
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    pt = bytes.fromhex("00112233445566778899aabbccddeeff")
    expected_ct = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")
    rk = _expand_key_128(key)
    ct = _aes_encrypt_block(pt, rk)
    assert ct == expected_ct, f"AES encrypt mismatch: {ct.hex()}"
    dec = _aes_decrypt_block(ct, rk)
    assert dec == pt, f"AES decrypt mismatch: {dec.hex()}"

    # Round-trip DP0200 and DP0400 with key derivation
    rkey = bytes.fromhex("11223344")
    mac = b"aabbcc112233"
    skey = derive_secret_key(rkey, mac)
    assert skey == b"\x11abc\x22123\x33abc\x44123", f"Key derivation mismatch: {skey!r}"

    p2 = build_dp0200(
        rkey,
        mac,
        "http://192.168.4.1:18080/ca.pem",
        "",
        "http://192.168.4.1:18080/auth",
        "192.168.4.1",
        18883,
        1,
    )
    assert p2[4:10] == b"GEN2\x00\x02"
    plain2 = aes_ecb_decrypt_pkcs7(p2[20:], skey)
    assert struct.unpack("<I", p2[0:4])[0] == 16 + len(plain2)
    assert b"http://192.168.4.1:18080/ca.pem" in plain2
    assert b"http://192.168.4.1:18080/auth" in plain2
    assert struct.unpack_from("<H", plain2, len(plain2) - 3)[0] == 18883
    assert plain2[-1] == 1

    p4 = build_dp0400(rkey, mac, "TestNet", "TestPass", "aa:bb:cc:dd:ee:ff")
    assert p4[4:10] == b"GEN2\x00\x04"
    plain4 = aes_ecb_decrypt_pkcs7(p4[20:], skey)
    assert struct.unpack("<I", p4[0:4])[0] == 16 + len(plain4)
    assert plain4[-6:] == bytes.fromhex("aabbccddeeff")
    print("[OK] Self-test passed (NIST AES-128, key schedule, DP0200, DP0400).")


def main() -> int:
    ap = argparse.ArgumentParser(description="Winix GEN2 SoftAP Provisioning Tool")
    ap.add_argument("--self-test", action="store_true", help="Run built-in crypto/framing self-test")
    ap.add_argument("--host", default="192.168.43.1", help="SoftAP host (default: 192.168.43.1)")
    ap.add_argument("--port", type=int, default=47000, help="SoftAP TCP port (default: 47000)")
    ap.add_argument("--mac", help="Purifier Wi-Fi MAC / SoftAP BSSID (e.g. aa:bb:cc:11:22:33)")
    ap.add_argument("--ca-url", default="http://winix-iot-dev-repo.s3.amazonaws.com/rootCA/mqtt/AmazonRootCA1.pem")
    ap.add_argument("--uri01", default="")
    ap.add_argument("--auth-url", default="https://us.api.winix-iot.com/auth")
    ap.add_argument("--mqtt-host", default="aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com")
    ap.add_argument("--mqtt-port", type=int, default=8883)
    ap.add_argument("--region", type=int, default=1, help="1=US/TW, 2=EU")
    ap.add_argument("--ssid", help="Target home Wi-Fi SSID (2.4 GHz)")
    ap.add_argument("--password", help="Target home Wi-Fi password (omit to prompt securely)")
    ap.add_argument("--bssid", help="Target AP BSSID (optional; auto-matched from DP0301 scan)")
    ap.add_argument("--scan-only", action="store_true", help="Stop after DP0100 + DP0300 scan")
    ap.add_argument("--timeout", type=float, default=15.0)
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return 0

    if not args.mac:
        print("Error: --mac is required (e.g. aa:bb:cc:11:22:33)", file=sys.stderr)
        return 2

    wifi_password = args.password
    if not args.scan_only and args.ssid and wifi_password is None:
        wifi_password = getpass.getpass(f"Wi-Fi password for {args.ssid!r}: ")

    random_key = os.urandom(4)
    print(f"[*] Connecting to {args.host}:{args.port} (timeout {args.timeout}s)...")
    sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    try:
        # Step 1: DP0100 -> DP0101
        pkt1 = build_dp0100(random_key)
        print(f"[->] Sending DP0100 ({len(pkt1)} bytes)")
        sock.sendall(pkt1)
        dp_type, enc_body, _ = recv_packet(sock)
        print(f"[<-] Received DP {dp_type.hex()} ({len(enc_body)} enc bytes)")
        plain1, mac_ascii = decrypt_response(enc_body, random_key, args.mac)
        info = parse_dp0101(plain1)
        print(f"[OK] Decrypted DP0101 using MAC={mac_ascii.decode()}:")
        for k, v in info.items():
            print(f"     {k}: {v}")

        # Step 2: DP0200 -> DP0201 (unless scan-only)
        if not args.scan_only:
            print("[->] Sending DP0200:")
            print(f"     uri00 (CA):   {args.ca_url}")
            print(f"     uri01:        {args.uri01!r}")
            print(f"     uri02 (Auth): {args.auth_url}")
            print(f"     uri03 (MQTT): {args.mqtt_host}:{args.mqtt_port} (region={args.region})")
            pkt2 = build_dp0200(
                random_key,
                mac_ascii,
                args.ca_url,
                args.uri01,
                args.auth_url,
                args.mqtt_host,
                args.mqtt_port,
                args.region,
            )
            sock.sendall(pkt2)
            dp_type, enc_body, _ = recv_packet(sock)
            plain2 = aes_ecb_decrypt_pkcs7(enc_body, derive_secret_key(random_key, mac_ascii))
            ret2 = plain2[0] if plain2 else None
            print(f"[<-] DP0201 dp={dp_type.hex()} retCode={ret2} raw={plain2.hex()}")
            if ret2 != 0:
                print("[!!] Device rejected DP0200! Aborting before Wi-Fi credentials.")
                return 1

        # Step 3: DP0300 -> DP0301 (Wi-Fi scan)
        pkt3 = build_dp0300()
        print("[->] Sending DP0300 (Wi-Fi scan)...")
        sock.sendall(pkt3)
        dp_type, enc_body, _ = recv_packet(sock)
        plain3 = aes_ecb_decrypt_pkcs7(enc_body, derive_secret_key(random_key, mac_ascii))
        scan = parse_dp0301(plain3)
        print(f"[<-] DP0301 retCode={scan['ret_code']} found {scan['total']} APs:")
        matched_bssid = args.bssid
        best_rssi = -999
        for ap_item in scan["aps"]:
            print(
                f"     ch={ap_item['channel']:2d} rssi={ap_item['rssi']:4d} sec={ap_item['sec_type']} "
                f"bssid={ap_item['bssid']} ssid={ap_item['ssid']!r}"
            )
            wanted = args.ssid and ap_item["ssid"] == args.ssid and not args.bssid
            if wanted and ap_item["rssi"] > best_rssi:
                best_rssi = ap_item["rssi"]
                matched_bssid = ap_item["bssid"]

        if args.scan_only or not args.ssid:
            print("[*] Done (stopped before DP0400).")
            return 0

        if not matched_bssid:
            print(f"[!!] Could not find SSID {args.ssid!r} in scan and no --bssid given.", file=sys.stderr)
            return 1

        # Step 4: DP0400 -> DP0401 (Wi-Fi credentials)
        print(f"[->] Sending DP0400 for SSID={args.ssid!r} BSSID={matched_bssid}...")
        pkt4 = build_dp0400(random_key, mac_ascii, args.ssid, wifi_password, matched_bssid)
        sock.sendall(pkt4)
        dp_type, enc_body, _ = recv_packet(sock)
        plain4 = aes_ecb_decrypt_pkcs7(enc_body, derive_secret_key(random_key, mac_ascii))
        ret4 = plain4[0] if plain4 else None
        print(f"[<-] DP0401 dp={dp_type.hex()} retCode={ret4}")
        if ret4 != 0:
            print("[!!] Wi-Fi setup was not accepted.")
            return 1
        print("[OK] Wi-Fi settings accepted. Broker connection not yet verified.")
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130) from None
    except (OSError, EOFError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None
