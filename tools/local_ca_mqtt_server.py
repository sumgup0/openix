#!/usr/bin/env python3
"""Minimal local HTTP Root CA + TLS 1.2 MQTT proof server for Winix C545.

Generates a local 2048-bit RSA Root CA (PEM matching AmazonRootCA1.pem format)
and a signed RSA 2048 leaf certificate for *.iot.us-east-1.amazonaws.com /
aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com, serves the Root CA over plain
HTTP, and runs a minimal MQTT 3.1.1 broker over TLS 1.2 supporting the
WFM60-SFP201 RSA cipher suite list.

Usage:
  python3 tools/local_ca_mqtt_server.py \
    --http-port 18080 \
    --mqtt-port 18883
"""

from __future__ import annotations

import argparse
import contextlib
import http.server
import json
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path

DEFAULT_SNI = "aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com"


def ensure_certs(cert_dir: Path, sni: str) -> tuple[Path, Path, Path]:
    """Generate a local RSA 2048 Root CA and signed RSA 2048 server cert."""
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    ca_pem = cert_dir / "ca.pem"
    srv_key = cert_dir / "server.key"
    srv_csr = cert_dir / "server.csr"
    srv_pem = cert_dir / "server.pem"
    ext_cfg = cert_dir / "server.ext"

    if not ca_pem.exists() or not ca_key.exists():
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-sha256",
                "-days",
                "3650",
                "-keyout",
                str(ca_key),
                "-out",
                str(ca_pem),
                "-subj",
                "/C=US/O=Openix/CN=Openix Local Root CA 1",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature,cRLSign,keyCertSign",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    if not srv_pem.exists() or not srv_key.exists():
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                str(srv_key),
                "-out",
                str(srv_csr),
                "-subj",
                "/CN=*.iot.us-east-1.amazonaws.com",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        ext_cfg.write_text(
            "basicConstraints=CA:FALSE\n"
            "keyUsage=critical,digitalSignature,keyEncipherment\n"
            "extendedKeyUsage=serverAuth\n"
            f"subjectAltName=DNS:*.iot.us-east-1.amazonaws.com,DNS:{sni},DNS:iot.us-east-1.amazonaws.com\n",
            encoding="utf-8",
        )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                str(srv_csr),
                "-CA",
                str(ca_pem),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(srv_pem),
                "-days",
                "825",
                "-sha256",
                "-extfile",
                str(ext_cfg),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    return ca_pem, srv_pem, srv_key


def make_http_handler(ca_bytes: bytes):
    class RootCaHandler(http.server.BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            ts = time.strftime("%H:%M:%S")
            host = self.headers.get("Host", "")
            print(f"[{ts}] [HTTP] HEAD {self.path} Host={host!r} from {self.client_address}", flush=True)
            self.send_response(200)
            self.send_header("Content-Type", "binary/octet-stream")
            self.send_header("Content-Length", str(len(ca_bytes)))
            self.send_header("Connection", "close")
            self.end_headers()

        def do_GET(self) -> None:
            ts = time.strftime("%H:%M:%S")
            host = self.headers.get("Host", "")
            print(f"[{ts}] [HTTP] GET {self.path} Host={host!r} from {self.client_address}", flush=True)
            if self.path.endswith(".pem") or "rootca" in self.path.lower() or "amazonrootca" in self.path.lower():
                self.send_response(200)
                self.send_header("Content-Type", "binary/octet-stream")
                self.send_header("Content-Length", str(len(ca_bytes)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(ca_bytes)
                print(f"[{ts}] [HTTP] Served local Root CA ({len(ca_bytes)} bytes)", flush=True)
            else:
                self.send_response(404)
                self.send_header("Content-Length", "0")
                self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    return RootCaHandler


def encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        byte = length % 128
        length //= 128
        if length > 0:
            byte |= 0x80
        out.append(byte)
        if length == 0:
            break
    return bytes(out)


def read_exact(sock: ssl.SSLSocket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)


def read_mqtt_packet(sock: ssl.SSLSocket) -> tuple[int, int, bytes]:
    first = read_exact(sock, 1)[0]
    ptype = (first >> 4) & 0x0F
    flags = first & 0x0F
    mult = 1
    rem_len = 0
    for _ in range(4):
        b = read_exact(sock, 1)[0]
        rem_len += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            break
        mult *= 128
    payload = read_exact(sock, rem_len) if rem_len else b""
    return ptype, flags, payload


def build_mqtt_publish(topic: str, payload: bytes) -> bytes:
    tb = topic.encode("utf-8")
    body = struct.pack("!H", len(tb)) + tb + payload
    return bytes([0x30]) + encode_remaining_length(len(body)) + body


class ActiveClientStore:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.clients: list[ssl.SSLSocket] = []

    def add(self, sock: ssl.SSLSocket) -> None:
        with self.lock:
            self.clients.append(sock)

    def remove(self, sock: ssl.SSLSocket) -> None:
        with self.lock:
            if sock in self.clients:
                self.clients.remove(sock)

    def publish_all(self, topic: str, payload: bytes) -> int:
        pkt = build_mqtt_publish(topic, payload)
        sent = 0
        with self.lock:
            for sock in list(self.clients):
                try:
                    sock.sendall(pkt)
                    sent += 1
                except Exception as exc:
                    print(f"[CMD] send error: {exc}", flush=True)
        return sent


def handle_mqtt_client(
    raw_sock: socket.socket, addr: tuple[str, int], ctx: ssl.SSLContext, store: ActiveClientStore
) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] [MQTT] TCP connect from {addr}", flush=True)
    raw_sock.settimeout(10.0)
    try:
        ssock = ctx.wrap_socket(raw_sock, server_side=True)
    except Exception as exc:
        print(f"[{ts}] [TLS] Handshake failed from {addr}: {type(exc).__name__}: {exc}", flush=True)
        raw_sock.close()
        return

    print(f"[{ts}] [TLS] HANDSHAKE OK from {addr} ver={ssock.version()} cipher={ssock.cipher()}", flush=True)
    store.add(ssock)
    ssock.settimeout(120.0)
    try:
        while True:
            ptype, flags, body = read_mqtt_packet(ssock)
            ts = time.strftime("%H:%M:%S")
            if ptype == 1:  # CONNECT
                pos = 0
                plen = struct.unpack("!H", body[pos : pos + 2])[0]
                proto = body[pos + 2 : pos + 2 + plen].decode("utf-8", "replace")
                pos += 2 + plen
                level, cflags, keepalive = struct.unpack("!BBH", body[pos : pos + 4])
                pos += 4
                cid_len = struct.unpack("!H", body[pos : pos + 2])[0]
                client_id = body[pos + 2 : pos + 2 + cid_len].decode("utf-8", "replace")
                print(
                    f"[{ts}] [MQTT] CONNECT proto={proto} lvl={level} flags=0x{cflags:02x} "
                    f"keepalive={keepalive} client_id={client_id!r}",
                    flush=True,
                )
                ssock.sendall(b"\x20\x02\x00\x00")
                print(f"[{ts}] [MQTT] -> CONNACK (OK)", flush=True)
            elif ptype == 3:  # PUBLISH
                qos = (flags >> 1) & 0x03
                tlen = struct.unpack("!H", body[0:2])[0]
                topic = body[2 : 2 + tlen].decode("utf-8", "replace")
                pos = 2 + tlen
                pid = None
                if qos > 0:
                    pid = struct.unpack("!H", body[pos : pos + 2])[0]
                    pos += 2
                msg = body[pos:]
                text = msg.decode("utf-8", "replace")
                print(f"[{ts}] [MQTT] PUBLISH qos={qos} topic={topic!r} payload={text}", flush=True)
                if qos == 1 and pid is not None:
                    ssock.sendall(struct.pack("!BBH", 0x40, 2, pid))
                    print(f"[{ts}] [MQTT] -> PUBACK pid={pid}", flush=True)
            elif ptype == 8:  # SUBSCRIBE
                pid = struct.unpack("!H", body[0:2])[0]
                pos = 2
                topics = []
                granted = bytearray()
                while pos < len(body):
                    tlen = struct.unpack("!H", body[pos : pos + 2])[0]
                    topic = body[pos + 2 : pos + 2 + tlen].decode("utf-8", "replace")
                    pos += 2 + tlen
                    qos = body[pos]
                    pos += 1
                    topics.append((topic, qos))
                    granted.append(min(qos, 1))
                print(f"[{ts}] [MQTT] SUBSCRIBE pid={pid} topics={topics}", flush=True)
                rem = 2 + len(granted)
                ssock.sendall(bytes([0x90]) + encode_remaining_length(rem) + struct.pack("!H", pid) + bytes(granted))
                print(f"[{ts}] [MQTT] -> SUBACK pid={pid}", flush=True)
            elif ptype == 12:  # PINGREQ
                ssock.sendall(b"\xd0\x00")
                print(f"[{ts}] [MQTT] PINGREQ -> PINGRESP", flush=True)
            elif ptype == 14:  # DISCONNECT
                print(f"[{ts}] [MQTT] DISCONNECT", flush=True)
                break
            else:
                print(
                    f"[{ts}] [MQTT] packet type={ptype} flags=0x{flags:x} len={len(body)} hex={body[:64].hex()}",
                    flush=True,
                )
    except EOFError:
        print(f"[{time.strftime('%H:%M:%S')}] [MQTT] Client {addr} closed connection", flush=True)
    except Exception as exc:
        print(f"[{time.strftime('%H:%M:%S')}] [MQTT] Error from {addr}: {type(exc).__name__}: {exc}", flush=True)
    finally:
        store.remove(ssock)
        with contextlib.suppress(Exception):
            ssock.close()


def command_file_watcher(cmd_file: Path, store: ActiveClientStore) -> None:
    """Optional file-based command trigger: write JSON {"topic":"...","payload":"..."} to send."""
    while True:
        if cmd_file.exists():
            try:
                raw = cmd_file.read_text(encoding="utf-8").strip()
                cmd_file.unlink(missing_ok=True)
                if raw:
                    obj = json.loads(raw)
                    topic = obj["topic"]
                    payload = obj["payload"]
                    if isinstance(payload, (dict, list)):
                        pb = json.dumps(payload, separators=(",", ":")).encode("utf-8")
                    else:
                        pb = str(payload).encode("utf-8")
                    n = store.publish_all(topic, pb)
                    print(
                        f"[CMD] Published to {n} client(s): topic={topic!r} payload={pb.decode('utf-8', 'replace')}",
                        flush=True,
                    )
            except Exception as exc:
                print(f"[CMD] Failed processing {cmd_file}: {exc}", flush=True)
        time.sleep(0.5)


def main() -> None:
    ap = argparse.ArgumentParser(description="Openix minimal local HTTP Root CA + TLS 1.2 MQTT server")
    ap.add_argument("--bind", default="0.0.0.0", help="Bind address (default 0.0.0.0)")
    ap.add_argument("--http-port", type=int, default=18080, help="HTTP port for Root CA download")
    ap.add_argument("--mqtt-port", type=int, default=18883, help="TLS MQTT port")
    ap.add_argument(
        "--cert-dir",
        help="Directory for generated local CA/server certs (default: ~/.openix-lab/ca-mqtt)",
    )
    ap.add_argument("--sni", default=DEFAULT_SNI, help="Expected MQTT SNI hostname")
    ap.add_argument("--cmd-file", help="Optional JSON command file path (default: cmd.json in --cert-dir)")
    ap.add_argument("--duration", type=int, default=0, help="Auto-exit after N seconds (0 = run forever)")
    args = ap.parse_args()

    cert_dir = Path(args.cert_dir) if args.cert_dir else Path.home() / ".openix-lab" / "ca-mqtt"
    cmd_file = Path(args.cmd_file) if args.cmd_file else cert_dir / "cmd.json"

    ca_pem, srv_pem, srv_key = ensure_certs(cert_dir, args.sni)
    ca_bytes = ca_pem.read_bytes()
    print(f"[INIT] Local Root CA: {ca_pem} ({len(ca_bytes)} bytes)", flush=True)
    print(f"[INIT] Server Cert:   {srv_pem}", flush=True)

    http_srv = http.server.ThreadingHTTPServer((args.bind, args.http_port), make_http_handler(ca_bytes))
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()
    print(f"[INIT] HTTP Root CA server listening on {args.bind}:{args.http_port}", flush=True)

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(srv_pem), str(srv_key))
    ctx.sni_callback = lambda _s, name, _c: print(f"[{time.strftime('%H:%M:%S')}] [TLS] SNI={name!r}", flush=True)

    mqtt_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    mqtt_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    mqtt_srv.bind((args.bind, args.mqtt_port))
    mqtt_srv.listen(10)
    mqtt_srv.settimeout(1.0)
    print(f"[INIT] TLS 1.2 MQTT server listening on {args.bind}:{args.mqtt_port}", flush=True)

    store = ActiveClientStore()
    threading.Thread(target=command_file_watcher, args=(cmd_file, store), daemon=True).start()

    deadline = time.time() + args.duration if args.duration > 0 else None
    try:
        while deadline is None or time.time() < deadline:
            try:
                conn, addr = mqtt_srv.accept()
            except socket.timeout:  # noqa: UP041  (not the same as TimeoutError before Python 3.10)
                continue
            threading.Thread(target=handle_mqtt_client, args=(conn, addr, ctx, store), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        http_srv.shutdown()
        mqtt_srv.close()
        print("[EXIT] Servers stopped cleanly.", flush=True)


if __name__ == "__main__":
    main()
