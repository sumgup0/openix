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
    words = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [_SBOX[temp[1]] ^ _RCON[i // 4], _SBOX[temp[2]], _SBOX[temp[3]], _SBOX[temp[0]]]
        words.append([words[i - 4][j] ^ temp[j] for j in range(4)])
    return [sum(words[r * 4:(r + 1) * 4], []) for r in range(11)]


def _aes_encrypt_block(block: bytes, rk: list[list[int]]) -> bytes:
    s = [block[i] ^ rk[0][i] for i in range(16)]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major state)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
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
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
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
        out.extend(_aes_encrypt_block(padded[i:i + 16], rk))
    return bytes(out)


def aes_ecb_decrypt_pkcs7(ciphertext: bytes, key: bytes) -> bytes:
    if len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError(f"Invalid AES ciphertext length: {len(ciphertext)}")
    rk = _expand_key_128(key)
    out = bytearray()
    for i in range(0, len(ciphertext), 16):
        out.extend(_aes_decrypt_block(ciphertext[i:i + 16], rk))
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
    return bytes([
        r[0], m[0], m[2], m[4],
        r[1], m[6], m[8], m[10],
        r[2], m[1], m[3], m[5],
        r[3], m[7], m[9], m[11],
    ])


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
        ssid = plain[off:off + ssid_len].decode("utf-8", errors="replace")
        off += ssid_len
        bssid = plain[off:off + 6].hex(":")
        off += 6
        rssi = struct.unpack_from("<h", plain, off)[0]
        off += 2
        channel = struct.unpack_from("<H", plain, off)[0]
        off += 2
        sec_type = plain[off]
        off += 1
        aps.append({
            "idx": ap_idx,
            "ssid": ssid,
            "bssid": bssid,
            "rssi": rssi,
            "channel": channel,
            "sec_type": sec_type,
        })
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
        rkey, mac,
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
                random_key, mac_ascii,
                args.ca_url, args.uri01, args.auth_url, args.mqtt_host,
                args.mqtt_port, args.region,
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
            print(f"     ch={ap_item['channel']:2d} rssi={ap_item['rssi']:4d} sec={ap_item['sec_type']} bssid={ap_item['bssid']} ssid={ap_item['ssid']!r}")
            if args.ssid and ap_item["ssid"] == args.ssid and not args.bssid:
                if ap_item["rssi"] > best_rssi:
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
        raise SystemExit(130)
    except (OSError, EOFError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
