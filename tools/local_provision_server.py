#!/usr/bin/env python3
"""
openix Local Provisioning & MQTT Test Server

Runs four local listeners simultaneously on a host reachable from the purifier:
  - HTTP  :18080  Serves our local Root CA at /ca.pem (or /AmazonRootCA1.pem)
                  AND logs every GET/POST (e.g. /auth*) in full.
  - HTTPS :18443  TLS 1.2 (RSA-2048 signed by our local CA, IP + DNS SANs)
                  logging every HTTPS request/body if the device uses TLS for /auth.
  - MQTTS :18883  TLS 1.2 (RSA-2048 signed by our local CA, CERT_OPTIONAL)
                  minimal MQTT 3.1.1 broker logging CONNECT/SUBSCRIBE/PUBLISH.
  - MQTT  :1883   Plain TCP MQTT 3.1.1 broker logging everything.

Generates an RSA-2048 CA + server cert into --cert-dir on the first run and reuses them.
"""

import argparse
import contextlib
import datetime
import email.utils
import json
import os
import socket
import ssl
import struct
import subprocess
import threading
import time
from pathlib import Path


def ts() -> str:
    return datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]


def log(tag: str, msg: str) -> None:
    print(f"[{ts()}] [{tag}] {msg}", flush=True)


def ensure_certs(cert_dir: str, bind_ip: str, extra_dns: list[str]) -> tuple[str, str, str, str, str]:
    os.makedirs(cert_dir, exist_ok=True)
    ca_key = os.path.join(cert_dir, "ca.key")
    ca_crt = os.path.join(cert_dir, "ca.pem")
    srv_key = os.path.join(cert_dir, "server.key")
    srv_csr = os.path.join(cert_dir, "server.csr")
    srv_crt = os.path.join(cert_dir, "server.pem")
    cli_key = os.path.join(cert_dir, "client.key")
    cli_csr = os.path.join(cert_dir, "client.csr")
    cli_crt = os.path.join(cert_dir, "client.pem")
    ext_cfg = os.path.join(cert_dir, "ext.cnf")
    cli_ext_cfg = os.path.join(cert_dir, "cli_ext.cnf")

    if not (os.path.exists(ca_crt) and os.path.exists(srv_crt) and os.path.exists(srv_key)):
        log("CERT", f"Generating RSA-2048 local CA + server cert for IP:{bind_ip} DNS:{extra_dns}")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                ca_key,
                "-out",
                ca_crt,
                "-days",
                "3650",
                "-subj",
                "/C=US/O=OpenixLocal/CN=Openix Local Root CA",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                srv_key,
                "-out",
                srv_csr,
                "-subj",
                f"/C=US/O=OpenixLocal/CN={bind_ip}",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        san_items = [f"IP:{bind_ip}", f"DNS:{bind_ip}"] + [f"DNS:{d}" for d in extra_dns]
        with open(ext_cfg, "w") as f:
            f.write(
                "basicConstraints=CA:FALSE\n"
                "keyUsage=digitalSignature,keyEncipherment\n"
                "extendedKeyUsage=serverAuth\n"
                f"subjectAltName={','.join(san_items)}\n"
            )

        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                srv_csr,
                "-CA",
                ca_crt,
                "-CAkey",
                ca_key,
                "-CAcreateserial",
                "-out",
                srv_crt,
                "-days",
                "3650",
                "-sha256",
                "-extfile",
                ext_cfg,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    if not (os.path.exists(cli_crt) and os.path.exists(cli_key)):
        log("CERT", "Generating RSA-2048 local device client cert")
        subprocess.run(
            [
                "openssl",
                "req",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-keyout",
                cli_key,
                "-out",
                cli_csr,
                "-subj",
                "/C=US/O=OpenixLocal/CN=openix-device",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(cli_ext_cfg, "w") as f:
            f.write(
                "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=clientAuth\n"
            )
        subprocess.run(
            [
                "openssl",
                "x509",
                "-req",
                "-in",
                cli_csr,
                "-CA",
                ca_crt,
                "-CAkey",
                ca_key,
                "-CAcreateserial",
                "-out",
                cli_crt,
                "-days",
                "3650",
                "-sha256",
                "-extfile",
                cli_ext_cfg,
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    return ca_crt, srv_crt, srv_key, cli_crt, cli_key


def make_tls_ctx(ca_crt: str, srv_crt: str, srv_key: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
    ctx.load_verify_locations(cafile=ca_crt)
    ctx.verify_mode = ssl.CERT_OPTIONAL
    # Winix WFM60-SFP201 mbedTLS offers RSA-only TLS 1.2 ciphers
    ctx.set_ciphers("AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA:AES128-GCM-SHA256:AES256-GCM-SHA384:@SECLEVEL=0")
    return ctx


def _read_http_request(conn: socket.socket) -> tuple[str, str, dict[str, str], bytes]:
    conn.settimeout(5.0)
    buf = bytearray()
    while b"\r\n\r\n" not in buf and len(buf) < 65536:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    sep = buf.find(b"\r\n\r\n")
    if sep < 0:
        return "", "", {}, bytes(buf)
    head_bytes = bytes(buf[:sep])
    body = bytearray(buf[sep + 4 :])
    lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
    parts = lines[0].split(" ") if lines else []
    method = parts[0] if len(parts) >= 1 else ""
    path = parts[1] if len(parts) >= 2 else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    clen = int(headers.get("Content-Length", headers.get("content-length", "0")) or "0")
    while len(body) < clen:
        chunk = conn.recv(min(4096, clen - len(body)))
        if not chunk:
            break
        body.extend(chunk)
    return method, path, headers, bytes(body)


def handle_http_client(
    raw_sock: socket.socket,
    addr,
    ca_bytes: bytes,
    cli_crt_text: str,
    cli_key_text: str,
    tls_ctx: ssl.SSLContext | None,
    tag: str,
):
    conn = raw_sock
    try:
        if tls_ctx is not None:
            conn = tls_ctx.wrap_socket(raw_sock, server_side=True)
            log(tag, f"TLS OK from {addr} cipher={conn.cipher()}")
        method, path, headers, body = _read_http_request(conn)
        if not method:
            log(tag, f"Empty/non-HTTP from {addr} raw={body[:256]!r}")
            return
        log(tag, f"{addr[0]} {method} {path} headers={headers}")
        if body:
            log(tag, f"  body ({len(body)} B): {body[:2048]!r}")

        if path.lower().endswith(".pem") or "rootca" in path.lower():
            ctype = "application/x-pem-file"
            resp_body = ca_bytes
            desc = f"local CA ({len(resp_body)} B)"
        elif "/register/token/" in path:
            payload = {
                "headers": {"resultCode": "S100", "resultMessage": "token is generated"},
                "body": {"token": "openix1234"},
                "statusCode": 200,
            }
            ctype = "application/json"
            resp_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            desc = f"S100 10-char token response ({len(resp_body)} B)"
        else:
            payload = {
                "headers": {"resultCode": "S100", "resultMessage": "Successfully saved"},
                "body": {
                    "certificatePem": cli_crt_text,
                    "privateKey": cli_key_text,
                    "rootCa": ca_bytes.decode("utf-8"),
                },
                "statusCode": 200,
            }
            ctype = "application/json"
            resp_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            desc = f"S100 cert/key response ({len(resp_body)} B)"

        date_hdr = email.utils.formatdate(usegmt=True)
        head = (
            "HTTP/1.1 200 OK\r\n"
            f"Content-Type: {ctype}\r\n"
            f"Content-Length: {len(resp_body)}\r\n"
            "Connection: close\r\n"
            f"Date: {date_hdr}\r\n"
            "X-Amzn-Trace-Id: Root=1-6b1f8ea0-28aa4d3725828b982016f9f4;Parent=5c24c40cf3d7eb12;Sampled=0\r\n"
            "x-amzn-RequestId: df62bf85-0980-42b0-9395-58a1afdf016b\r\n"
            "Access-Control-Allow-Origin: www.naver.com\r\n"
            "x-amz-apigw-id: IXM5FGLsoAMETmg=\r\n"
            "X-Cache: Miss from cloudfront\r\n"
            "Via: 1.1 686d4dd855183cd3ea60da902661dc1e.cloudfront.net (CloudFront)\r\n"
            "X-Amz-Cf-Pop: ATL59-P18\r\n"
            "X-Amz-Cf-Id: PLkTANyVCr6Ole8e2yxG3A0PDWeE3150L1tWUhaUnIiKFX2zZhdSZw==\r\n"
            "\r\n"
        ).encode("ascii")
        # Single sendall() so embedded lwIP HTTP clients receive headers + body together
        # without a split TCP segment or premature piggybacked FIN.
        wire = head if method == "HEAD" else (head + resp_body)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn.sendall(wire)
        log(tag, f"  -> Served {desc} in single write ({len(wire)} B total)")
        time.sleep(0.05)
        with contextlib.suppress(Exception):
            conn.shutdown(socket.SHUT_WR)
        conn.settimeout(0.5)
        try:
            while conn.recv(256):
                pass
        except Exception:
            pass
    except Exception as e:
        log(tag, f"Client {addr} ended: {type(e).__name__}: {e}")
    finally:
        with contextlib.suppress(Exception):
            conn.close()


def serve_http(
    bind_host: str,
    port: int,
    ca_bytes: bytes,
    cli_crt_text: str,
    cli_key_text: str,
    tls_ctx: ssl.SSLContext | None,
    tag: str,
):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, port))
    srv.listen(16)
    log(tag, f"Listening on {bind_host}:{port}")
    while True:
        c, addr = srv.accept()
        threading.Thread(
            target=handle_http_client,
            args=(c, addr, ca_bytes, cli_crt_text, cli_key_text, tls_ctx, tag),
            daemon=True,
        ).start()


def _mqtt_read_varint(sock: socket.socket) -> int:
    mult = 1
    val = 0
    while True:
        b = sock.recv(1)
        if not b:
            raise EOFError("EOF reading MQTT varint")
        byte = b[0]
        val += (byte & 0x7F) * mult
        if (byte & 0x80) == 0:
            return val
        mult *= 128


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("EOF")
        buf.extend(chunk)
    return bytes(buf)


def handle_mqtt_client(raw_sock: socket.socket, addr, tls_ctx: ssl.SSLContext | None, tag: str):
    conn = raw_sock
    try:
        if tls_ctx is not None:
            conn = tls_ctx.wrap_socket(raw_sock, server_side=True)
            log(tag, f"TLS OK from {addr} cipher={conn.cipher()} peercert={bool(conn.getpeercert(binary_form=True))}")
        else:
            log(tag, f"TCP connect from {addr}")

        while True:
            hdr = conn.recv(1)
            if not hdr:
                log(tag, f"Closed by {addr}")
                return
            pkt_type = (hdr[0] >> 4) & 0x0F
            flags = hdr[0] & 0x0F
            rem_len = _mqtt_read_varint(conn)
            payload = _recv_exact(conn, rem_len) if rem_len else b""

            if pkt_type == 1:  # CONNECT
                log(tag, f"CONNECT from {addr} len={rem_len} raw={payload!r}")
                conn.sendall(b"\x20\x02\x00\x00")  # CONNACK accepted
            elif pkt_type == 3:  # PUBLISH
                tlen = struct.unpack_from(">H", payload, 0)[0]
                topic = payload[2 : 2 + tlen].decode("utf-8", errors="replace")
                off = 2 + tlen
                qos = (flags >> 1) & 3
                pkt_id = None
                if qos > 0:
                    pkt_id = struct.unpack_from(">H", payload, off)[0]
                    off += 2
                msg = payload[off:]
                log(tag, f"PUBLISH qos={qos} topic={topic!r} payload={msg!r}")
                if qos == 1 and pkt_id is not None:
                    conn.sendall(struct.pack(">BBH", 0x40, 2, pkt_id))
            elif pkt_type == 8:  # SUBSCRIBE
                pkt_id = struct.unpack_from(">H", payload, 0)[0]
                off = 2
                topics = []
                while off < len(payload):
                    tlen = struct.unpack_from(">H", payload, off)[0]
                    t = payload[off + 2 : off + 2 + tlen].decode("utf-8", errors="replace")
                    qos = payload[off + 2 + tlen]
                    topics.append((t, qos))
                    off += 3 + tlen
                log(tag, f"SUBSCRIBE pkt_id={pkt_id} topics={topics}")
                suback = struct.pack(">BBH", 0x90, 2 + len(topics), pkt_id) + bytes([0] * len(topics))
                conn.sendall(suback)
            elif pkt_type == 12:  # PINGREQ
                log(tag, f"PINGREQ from {addr}")
                conn.sendall(b"\xd0\x00")
            else:
                log(tag, f"PKT type={pkt_type} flags={flags} len={rem_len} raw={payload[:256]!r}")
    except Exception as e:
        log(tag, f"Client {addr} ended: {type(e).__name__}: {e}")
    finally:
        with contextlib.suppress(Exception):
            conn.close()


def serve_mqtt(bind_host: str, port: int, tls_ctx: ssl.SSLContext | None, tag: str):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, port))
    srv.listen(16)
    log(tag, f"Listening on {bind_host}:{port}")
    while True:
        c, addr = srv.accept()
        threading.Thread(target=handle_mqtt_client, args=(c, addr, tls_ctx, tag), daemon=True).start()


def main() -> int:
    ap = argparse.ArgumentParser(description="Openix Local Provisioning + MQTT Test Server")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--ip", required=True, help="IP placed in server cert SAN (e.g. 192.168.4.1)")
    ap.add_argument(
        "--dns", action="append", default=["us.api.winix-iot.com", "aw8th5c7y0s10-ats.iot.us-east-1.amazonaws.com"]
    )
    ap.add_argument("--cert-dir", help="Directory for the generated certs (default: ~/.openix-lab/provision)")
    ap.add_argument("--http-port", type=int, default=18080)
    ap.add_argument("--https-port", type=int, default=18443)
    ap.add_argument("--mqtts-port", type=int, default=18883)
    ap.add_argument("--mqtt-port", type=int, default=1883)
    args = ap.parse_args()

    cert_dir = args.cert_dir or Path.home() / ".openix-lab" / "provision"
    ca_crt, srv_crt, srv_key, cli_crt, cli_key = ensure_certs(cert_dir, args.ip, args.dns)
    ca_bytes = Path(ca_crt).read_bytes()
    cli_crt_text = Path(cli_crt).read_text()
    cli_key_text = Path(cli_key).read_text()
    tls_ctx = make_tls_ctx(ca_crt, srv_crt, srv_key)

    threads = [
        threading.Thread(
            target=serve_http,
            args=(args.bind, args.http_port, ca_bytes, cli_crt_text, cli_key_text, None, "HTTP"),
            daemon=True,
        ),
        threading.Thread(
            target=serve_http,
            args=(args.bind, args.https_port, ca_bytes, cli_crt_text, cli_key_text, tls_ctx, "HTTPS"),
            daemon=True,
        ),
        threading.Thread(target=serve_mqtt, args=(args.bind, args.mqtts_port, tls_ctx, "MQTTS"), daemon=True),
        threading.Thread(target=serve_mqtt, args=(args.bind, args.mqtt_port, None, "MQTT"), daemon=True),
    ]
    for t in threads:
        t.start()

    log("MAIN", "All 4 listeners active. Press Ctrl-C to stop.")
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        log("MAIN", "Stopping.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
