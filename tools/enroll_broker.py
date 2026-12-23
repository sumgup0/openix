#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["acme==5.11.0", "cryptography>=44,<49"]
# ///
"""Interactively request an AWS ACME certificate for one owner-controlled broker."""

import argparse
import getpass
import os
import re
import ssl
import subprocess
import sys
import tempfile
import warnings
from datetime import datetime, timedelta
from pathlib import Path

import josepy as jose
from acme import client, errors, messages
from check_broker_tls import amazon_root, check
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric import rsa
from requests import certs
from requests.exceptions import RequestException


def private_key(path: Path) -> rsa.RSAPrivateKey:
    if path.exists():
        return pem.load_pem_private_key(path.read_bytes(), password=None)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with path.open("xb") as out:
        out.write(key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()))
    return key


def enroll(host: str, directory_url: str) -> None:
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        sys.exit("Run in a private interactive terminal, not a pipe or task.")
    warnings.simplefilter("error", getpass.GetPassWarning)  # Never fall back to echo.
    os.umask(0o077)
    # Some uv builds expose only a lazy CA directory, not an enumerable bundle.
    # Use Requests' CA file in that case; amazon_root still pins the DER digest.
    if not ssl.get_default_verify_paths().cafile:
        os.environ.setdefault("SSL_CERT_FILE", certs.where())
    root = amazon_root()
    state = Path.home() / ".local/share/openix" / host / directory_url.split("/")[-2]
    state.mkdir(mode=0o700, parents=True, exist_ok=True)
    if state.is_symlink() or state.stat().st_mode & 0o077:
        sys.exit("Account directory must be private (0700).")
    account = state / "account.key"
    existing = account.exists()
    jwk = jose.JWKRSA(key=private_key(account))
    net = client.ClientNetwork(jwk)
    directory = client.ClientV2.get_directory(directory_url, net)
    acme = client.ClientV2(directory, net)
    if existing:
        try:
            acme.query_registration(messages.RegistrationResource(body=messages.Registration()))
        except messages.Error as exc:
            if exc.code != "accountDoesNotExist":
                raise
    binding = None
    if not net.account:
        kid = getpass.getpass("AWS EAB Key ID (hidden): ").strip()
        mac = getpass.getpass("AWS EAB MAC key (hidden): ").strip()
        if not re.fullmatch(r"[\w-]+", kid, re.ASCII) or not re.fullmatch(r"[\w-]+={0,2}", mac, re.ASCII):
            sys.exit("Invalid input. Copy just the two AWS values, without labels.")
        binding = messages.ExternalAccountBinding.from_data(jwk.public_key(), kid, mac, directory)
        del kid, mac
    terms = directory.meta.terms_of_service
    if terms:
        print(f"Review the AWS terms before agreeing: {terms}")
    print(f"Register if needed and request one RSA 2048 certificate for {host}.")
    print("This name will be publicly logged. No service will be opened.")
    if input("Type ISSUE to agree and continue, or press Enter to cancel: ") != "ISSUE":
        sys.exit("Cancelled. No registration or certificate request sent.")
    if binding:
        print("Registering the local ACME account...")
        acme.new_account(
            messages.NewRegistration.from_data(external_account_binding=binding, terms_of_service_agreed=True)
        )
    print("Requesting certificate from AWS...")
    # Preserve previous keys and the new one even if AWS times out after issuing.
    dest = Path(tempfile.mkdtemp(prefix="order-", dir=state))
    key_file = dest / "server.key"
    key = private_key(key_file)
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([]))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=True)
        .sign(key, hashes.SHA256())
    )
    order = acme.new_order(csr.public_bytes(pem.Encoding.PEM))
    issued = acme.poll_and_finalize(order, datetime.now() + timedelta(seconds=180))
    chain = dest / "fullchain.pem"
    chain.write_text(issued.fullchain_pem, encoding="ascii")
    print(f"Certificate saved in {dest}. Checking compatibility...")
    cipher = check(host, chain, key_file, root)
    print(f"Offline TLS 1.2 OK: {cipher}, Amazon Root CA 1. Device acceptance not tested.")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hostname")
    parser.add_argument("directory", help="AWS ACM ACME endpoint URI ending in /directory")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", args.hostname):
        parser.error("Use one exact lowercase DNS hostname, not a wildcard.")
    if not re.fullmatch(r"https://acm-acme-enroll\.[a-z0-9-]+\.api\.aws/[a-f0-9-]{36}/directory", args.directory):
        parser.error("Expected an AWS ACM ACME endpoint URI.")
    try:
        enroll(args.hostname, args.directory)
    except (messages.Error, errors.IssuanceError) as exc:
        problem = exc.error if isinstance(exc, errors.IssuanceError) else exc
        sys.exit(f"AWS ACME error: {problem.code}. Check the endpoint and role before retrying.")
    except (
        errors.Error,
        RequestException,
        OSError,
        ValueError,
        getpass.GetPassWarning,
        subprocess.CalledProcessError,  # openssl preflight (-ext needs OpenSSL 1.1.1+)
    ) as exc:
        # Server responses and exception details may include enrollment data.
        sys.exit(f"Stopped ({type(exc).__name__}). Check AWS order status before retrying.")


if __name__ == "__main__":
    main()
