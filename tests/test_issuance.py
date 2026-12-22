"""Which device certificate belongs to which purifier: fingerprints, pins and the issuance ledger."""

from __future__ import annotations

import hashlib
import ssl

import pytest
from openix.certs import certificate_fingerprint, mint_purifier_credentials
from openix.issuance import CertificateLedger, CertificatePin

MAC = "AABBCC112233"
OTHER_MAC = "112233445566"
DEV = "AABBCC112233_edge"
NOW = "2026-12-21T10:00:00+00:00"


def fp(name: str) -> str:
    return hashlib.sha384(name.encode()).hexdigest()


def pin_dict(name: str, **changes: object) -> dict[str, object]:
    return {"alg": "sha384", "fp": fp(name), "origin": "paired", "at": NOW, **changes}


# ------------------------------------------------------------------ fingerprint


def test_the_fingerprint_is_the_sha384_of_the_certificate_the_purifier_presents() -> None:
    from openix.certs import _generate_local_device_ca

    ca_cert, ca_key = _generate_local_device_ca()
    first, _ = mint_purifier_credentials(ca_cert, ca_key, MAC)
    second, _ = mint_purifier_credentials(ca_cert, ca_key, MAC)
    der = ssl.PEM_cert_to_DER_cert(first)

    assert certificate_fingerprint(der) == hashlib.sha384(der).hexdigest()
    # Two certificates for the same MAC are told apart: that is the whole point
    assert certificate_fingerprint(ssl.PEM_cert_to_DER_cert(second)) != certificate_fingerprint(der)


# ------------------------------------------------------------------ stored pin


def test_a_pin_survives_being_saved_and_loaded() -> None:
    pin = CertificatePin(fingerprint=fp("a"), origin="paired", at=NOW)
    assert pin.to_dict() == pin_dict("a")
    assert CertificatePin.from_dict(pin.to_dict()) == pin


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "text",
        {},
        pin_dict("a", alg="sha999"),
        pin_dict("a", alg=["sha384"]),
        pin_dict("a", fp="abc"),
        pin_dict("a", fp=fp("a").upper()),
        pin_dict("a", fp=7),
        pin_dict("a", origin="guessed"),
        pin_dict("a", at=None),
    ],
)
def test_a_damaged_or_unknown_pin_is_not_readable(raw: object) -> None:
    assert CertificatePin.from_dict(raw) is None


# ------------------------------------------------------------------ issued certificates


def test_issued_certificates_are_remembered_per_mac_until_the_next_window() -> None:
    ledger = CertificateLedger()
    assert not ledger.was_issued(MAC)
    ledger.record_issued(MAC, fp("a"))
    assert ledger.was_issued(MAC) and not ledger.was_issued(OTHER_MAC)
    ledger.start_window()
    assert not ledger.was_issued(MAC)


def test_only_the_newest_five_unused_certificates_of_a_mac_are_kept() -> None:
    ledger = CertificateLedger()
    for n in range(6):
        ledger.record_issued(MAC, fp(str(n)))
    ledger.load_pin(DEV, pin_dict("old"))
    assert not ledger.bind(DEV, MAC, fp("0"), NOW)  # the oldest one no longer counts as issued
    assert ledger.bind(DEV, MAC, fp("1"), NOW)


# ------------------------------------------------------------------ pinning on connection


def test_the_first_connection_after_pairing_pins_the_issued_certificate() -> None:
    ledger = CertificateLedger()
    ledger.record_issued(MAC, fp("a"))
    assert ledger.pin(DEV) is None
    assert ledger.bind(DEV, MAC, fp("a"), NOW)
    assert ledger.pin(DEV) == CertificatePin(fingerprint=fp("a"), origin="paired", at=NOW)


def test_a_purifier_without_a_pin_adopts_the_certificate_it_connects_with() -> None:
    ledger = CertificateLedger()
    assert ledger.bind(DEV, MAC, fp("a"), NOW)
    assert ledger.pin(DEV) == CertificatePin(fingerprint=fp("a"), origin="adopted", at=NOW)


def test_reconnecting_with_the_pinned_certificate_changes_nothing() -> None:
    ledger = CertificateLedger()
    ledger.bind(DEV, MAC, fp("a"), NOW)
    before = ledger.pin(DEV)
    assert not ledger.bind(DEV, MAC, fp("a"), "2027-01-01T00:00:00+00:00")
    assert ledger.pin(DEV) == before


def test_a_certificate_that_was_not_issued_here_never_replaces_a_pin() -> None:
    ledger = CertificateLedger()
    ledger.bind(DEV, MAC, fp("a"), NOW)
    ledger.record_issued(OTHER_MAC, fp("b"))  # issued, but for another purifier
    assert not ledger.bind(DEV, MAC, fp("b"), NOW)
    assert ledger.pin(DEV).fingerprint == fp("a")


def test_issuing_alone_leaves_the_pin_and_connecting_replaces_it() -> None:
    ledger = CertificateLedger()
    ledger.bind(DEV, MAC, fp("old"), NOW)
    ledger.record_issued(MAC, fp("new"))
    assert ledger.pin(DEV).fingerprint == fp("old")
    assert ledger.bind(DEV, MAC, fp("new"), NOW)
    assert ledger.pin(DEV) == CertificatePin(fingerprint=fp("new"), origin="paired", at=NOW)


def test_once_one_issued_certificate_has_connected_the_others_no_longer_count() -> None:
    ledger = CertificateLedger()
    ledger.record_issued(MAC, fp("a"))
    ledger.record_issued(MAC, fp("b"))
    ledger.bind(DEV, MAC, fp("b"), NOW)
    assert not ledger.bind(DEV, MAC, fp("a"), NOW)
    assert ledger.pin(DEV).fingerprint == fp("b")
    assert ledger.was_issued(MAC)


# ------------------------------------------------------------------ loading and saving


def test_loaded_pins_are_saved_back_unchanged() -> None:
    ledger = CertificateLedger()
    assert ledger.load_pin(DEV, pin_dict("a", origin="adopted"))
    assert ledger.saved_pin(DEV) == pin_dict("a", origin="adopted")
    assert ledger.saved_pin("unknown") is None


def test_an_unreadable_pin_is_kept_as_it_is_and_never_replaced_by_adoption() -> None:
    ledger = CertificateLedger()
    raw = pin_dict("a", alg="sha999")
    assert not ledger.load_pin(DEV, raw)
    assert ledger.pin(DEV) is None
    assert not ledger.bind(DEV, MAC, fp("b"), NOW)
    assert ledger.saved_pin(DEV) == raw


def test_pairing_again_replaces_an_unreadable_pin() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, "damaged")
    ledger.record_issued(MAC, fp("b"))
    assert ledger.bind(DEV, MAC, fp("b"), NOW)
    assert ledger.saved_pin(DEV) == pin_dict("b")


def test_forgetting_a_purifier_drops_its_pin_and_its_issued_certificates() -> None:
    ledger = CertificateLedger()
    ledger.record_issued(MAC, fp("a"))
    ledger.record_issued(OTHER_MAC, fp("b"))
    ledger.bind(DEV, MAC, fp("a"), NOW)
    ledger.load_pin("damaged", "damaged")
    ledger.forget(DEV, MAC)
    ledger.forget("damaged", "")
    assert ledger.pin(DEV) is None and ledger.saved_pin(DEV) is None
    assert ledger.saved_pin("damaged") is None
    assert not ledger.was_issued(MAC) and ledger.was_issued(OTHER_MAC)
