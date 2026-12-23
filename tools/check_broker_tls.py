#!/usr/bin/env python3
"""Test an owner-operated broker's PEM files offline, without pairing a C545."""

import argparse
import hashlib
import ssl
import subprocess
from pathlib import Path

# SHA-256 of the DER certificate, not of its PEM text. See docs/research.md.
AMAZON_ROOT_CA_1 = "8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e"
# A common subset of the captured ClientHello and OpenSSL TLS 1.2 suites.
CIPHERS = "AES128-SHA256:AES256-SHA256"


def amazon_root() -> bytes:
    for cert in ssl.create_default_context().get_ca_certs(binary_form=True):
        if hashlib.sha256(cert).hexdigest() == AMAZON_ROOT_CA_1:
            return cert
    raise ValueError("Amazon Root CA 1 missing from system trust store; see docs/research.md")


def check(hostname: str, chain: Path, key: Path, root: bytes) -> str:
    usage = subprocess.check_output(
        ["openssl", "x509", "-in", str(chain), "-noout", "-ext", "keyUsage"], text=True
    )
    if "Key Encipherment" not in usage:
        raise ValueError("server certificate lacks Key Encipherment for static RSA")

    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(chain, key)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.load_verify_locations(cadata=root)  # Only this root, not the system bundle.
    client.hostname_checks_common_name = False
    for ctx in (client, server):
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.set_ciphers(CIPHERS)

    # Exchange only TLS handshake records in memory. No DNS, listener or MQTT data.
    to_client, to_server = ssl.MemoryBIO(), ssl.MemoryBIO()
    client_tls = client.wrap_bio(to_client, to_server, server_hostname=hostname)
    server_tls = server.wrap_bio(to_server, to_client, server_side=True)
    peer, other = client_tls, server_tls
    while True:
        try:
            peer.do_handshake()
        except ssl.SSLWantReadError:
            if not (to_client.pending or to_server.pending):
                raise ValueError("stalled TLS handshake") from None
        if client_tls.version() and server_tls.version():
            return client_tls.cipher()[0]
        peer, other = other, peer


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname", help="exact DNS name intended for the purifier")
    parser.add_argument("chain", type=Path, help="server PEM followed by intermediates")
    parser.add_argument("key", type=Path, help="matching private key file (PEM)")
    args = parser.parse_args()
    try:
        cipher = check(args.hostname, args.chain, args.key, amazon_root())
    except (OSError, ValueError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Preflight failed: {exc}\n")
    print(f"Offline TLS 1.2 OK: {cipher}, Amazon Root CA 1. Device acceptance not tested.")


if __name__ == "__main__":
    main()
