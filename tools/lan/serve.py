"""Run the single-device LAN listener with outbound connections disabled on Linux."""

import ctypes as c
import errno
import os
import sys
from pathlib import Path


def restrict_network():
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.restype = c.c_void_p
    ctx = c.c_void_p(lib.seccomp_init(0x7FFF0000))  # SCMP_ACT_ALLOW
    if not ctx:
        raise SystemExit("Cannot create seccomp filter")
    try:
        for name in (b"connect", b"io_uring_setup"):
            nr = lib.seccomp_syscall_resolve_name(name)
            if nr < 0 or lib.seccomp_rule_add(ctx, 0x50000 | errno.EPERM, nr, 0):
                raise SystemExit(f"Cannot restrict {name.decode()}")
        if lib.seccomp_load(ctx):
            raise SystemExit("Cannot load seccomp filter")
    finally:
        lib.seccomp_release(ctx)


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("Usage: serve.py BIND_IPV4 PURIFIER_IPV4 CERTIFICATE_DIRECTORY")
    restrict_network()
    script = Path(__file__).with_name("broker.mjs")
    os.execvp("node", ["node", str(script), *sys.argv[1:]])
