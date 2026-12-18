#!/usr/bin/env python3
"""Research-only SNTP responder that reports a shifted clock (M1 experiment E4b).

Not part of the integration. Answers every NTP client request with the host's time plus
--offset-days, so a purifier whose NTP is pointed here believes the date has moved. Used to
learn whether stock C545 firmware refuses a server certificate it thinks has expired.

  python fake_sntp.py --offset-days 60            # needs UDP 123 free (admin / root)
  python fake_sntp.py --offset-days 60 --port 11123 --self-test
"""

import argparse
import socket
import struct
import time

NTP_EPOCH_OFFSET = 2208988800  # seconds between 1900-01-01 and 1970-01-01


def ntp_timestamp(unix_seconds: float) -> bytes:
    ntp = unix_seconds + NTP_EPOCH_OFFSET
    whole = int(ntp)
    return struct.pack("!II", whole & 0xFFFFFFFF, int((ntp - whole) * 2**32) & 0xFFFFFFFF)


def build_reply(request: bytes, now: float) -> bytes:
    version = (request[0] >> 3) & 0x7 or 4
    header = struct.pack(
        "!BBbb II 4s",
        (version << 3) | 4,  # LI 0, client's version, mode 4 (server)
        1,  # stratum 1
        request[2] if len(request) > 2 else 6,  # echo poll
        -20,  # precision
        0,  # root delay
        0,  # root dispersion
        b"LOCL",
    )
    stamp = ntp_timestamp(now)
    originate = request[40:48] if len(request) >= 48 else b"\x00" * 8
    return header + stamp + originate + stamp + stamp


def serve(bind: str, port: int, offset_s: float) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((bind, port))
    print(f"fake SNTP on {bind}:{port}, clock shifted {offset_s / 86400:+.1f} days. Ctrl+C to stop.")
    while True:
        data, peer = sock.recvfrom(512)
        if len(data) < 48 or (data[0] & 0x7) != 3:  # only answer client-mode requests
            continue
        sock.sendto(build_reply(data, time.time() + offset_s), peer)
        told = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() + offset_s))
        print(f"{time.strftime('%H:%M:%S')} request from {peer[0]} -> told {told} UTC")


def self_test(offset_s: float) -> int:
    request = b"\x23" + b"\x00" * 39 + b"\x11" * 8  # v4 client, transmit stamp 0x11..
    now = 1_800_000_000.0
    reply = build_reply(request, now + offset_s)
    assert len(reply) == 48, len(reply)
    assert reply[0] == 0x24, hex(reply[0])  # v4, mode 4
    assert reply[24:32] == b"\x11" * 8  # originate echoes the client's transmit stamp
    seconds = struct.unpack("!I", reply[40:44])[0] - NTP_EPOCH_OFFSET
    assert seconds == int(now + offset_s), seconds
    print("self-test OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--offset-days", type=float, default=60.0)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=123)
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    offset_s = args.offset_days * 86400
    if args.self_test:
        return self_test(offset_s)
    try:
        serve(args.bind, args.port, offset_s)
    except KeyboardInterrupt:
        print("stopped")
    except OSError as err:
        print(f"Could not open UDP {args.port}: {err}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
