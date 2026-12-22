"""Which device certificate belongs to which purifier: fingerprints, pins and the issuance ledger."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import ssl

import pytest
from openix.certs import certificate_fingerprint, mint_purifier_credentials
from openix.issuance import OFFER_LIFETIME_S, CertificateLedger, CertificatePin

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


# ------------------------------------------------------------------ pairing a known purifier again


def next_fps(ledger: CertificateLedger) -> list[str]:
    return [entry["fp"] for entry in ledger.saved_next(DEV)]


def test_a_certificate_offered_to_a_known_purifier_becomes_its_pin_when_it_connects() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.add_next(DEV, fp("a"), NOW)
    ledger.add_next(DEV, fp("b"), NOW)
    assert ledger.pin(DEV).fingerprint == fp("old")
    assert next_fps(ledger) == [fp("a"), fp("b")]

    assert ledger.bind(DEV, MAC, fp("a"), NOW)
    assert ledger.saved_pin(DEV) == pin_dict("a")
    assert ledger.saved_next(DEV) == []


def test_only_the_newest_five_offered_certificates_are_kept() -> None:
    ledger = CertificateLedger()
    for n in range(6):
        ledger.add_next(DEV, fp(str(n)), NOW)
    assert next_fps(ledger) == [fp(str(n)) for n in range(1, 6)]


def test_offered_certificates_survive_saving_and_a_new_window() -> None:
    ledger = CertificateLedger()
    ledger.add_next(DEV, fp("a"), NOW)
    restarted = CertificateLedger()
    restarted.load_pin(DEV, pin_dict("old"))
    restarted.load_next(DEV, ledger.saved_next(DEV))
    restarted.start_window()
    assert restarted.bind(DEV, MAC, fp("a"), NOW)
    assert restarted.pin(DEV).fingerprint == fp("a")
    assert restarted.paired_now(DEV, MAC)


@pytest.mark.parametrize("raw", [None, "text", 7, {"alg": "sha384"}, ["damaged", pin_dict("a", fp="zz")]])
def test_damaged_offered_certificates_are_dropped(raw: object) -> None:
    ledger = CertificateLedger()
    ledger.load_next(DEV, raw)
    assert ledger.saved_next(DEV) == []


def test_unused_certificates_are_dropped_together_with_their_issue_record() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, pin_dict("old"))
    assert not ledger.drop_unused(DEV, MAC)
    ledger.record_issued(MAC, fp("a"))
    ledger.add_next(DEV, fp("a"), NOW)
    assert ledger.drop_unused(DEV, MAC)
    assert ledger.saved_next(DEV) == []
    assert not ledger.bind(DEV, MAC, fp("a"), NOW)
    assert ledger.pin(DEV).fingerprint == fp("old")


def test_nothing_is_dropped_while_it_is_unknown_which_certificate_the_purifier_uses() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, "damaged")
    ledger.add_next(DEV, fp("a"), NOW)
    assert not ledger.drop_unused(DEV, MAC)
    assert next_fps(ledger) == [fp("a")]


def test_a_purifier_counts_as_paired_now_only_with_a_certificate_from_this_window() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.record_issued(MAC, fp("new"))
    ledger.bind(DEV, MAC, fp("old"), NOW)
    assert not ledger.paired_now(DEV, MAC)
    ledger.bind(DEV, MAC, fp("new"), NOW)
    assert ledger.paired_now(DEV, MAC)
    ledger.start_window()
    assert not ledger.paired_now(DEV, MAC)


def test_forgetting_a_purifier_drops_the_certificates_offered_to_it() -> None:
    ledger = CertificateLedger()
    ledger.add_next(DEV, fp("a"), NOW)
    ledger.forget(DEV, MAC)
    assert ledger.saved_next(DEV) == []


# ------------------------------------------------------------------ how long an offer lasts


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 12, 22, 10, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, **delta: float) -> None:
        self.now += timedelta(**delta)


def test_an_offer_lasts_ten_minutes() -> None:
    assert OFFER_LIFETIME_S == 600


def test_an_offer_is_accepted_only_within_its_lifetime_of_being_issued() -> None:
    clock = Clock()
    ledger = CertificateLedger(clock=clock)
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.add_next(DEV, fp("new"), NOW)
    clock.advance(seconds=OFFER_LIFETIME_S - 1)
    assert ledger.accepts(DEV, MAC, fp("new"))
    clock.advance(seconds=2)
    assert not ledger.accepts(DEV, MAC, fp("new"))
    assert not ledger.bind(DEV, MAC, fp("new"), NOW)
    assert ledger.pin(DEV).fingerprint == fp("old") and ledger.saved_next(DEV) == []


def test_the_lifetime_also_holds_for_a_certificate_issued_in_the_window_for_that_purifier() -> None:
    clock = Clock()
    ledger = CertificateLedger(clock=clock)
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.start_window(DEV)
    ledger.record_issued(MAC, fp("new"))
    ledger.add_next(DEV, fp("new"), NOW)
    clock.advance(seconds=OFFER_LIFETIME_S + 1)
    assert not ledger.accepts(DEV, MAC, fp("new"))


def test_a_saved_offer_keeps_its_issue_time_and_still_reads_as_a_pin() -> None:
    clock = Clock()
    ledger = CertificateLedger(clock=clock)
    ledger.add_next(DEV, fp("a"), NOW)
    (saved,) = ledger.saved_next(DEV)
    assert saved == {**pin_dict("a"), "issued": "2026-12-22T10:00:00+00:00"}
    # An older release reads offers as pins and ignores the extra field
    assert CertificatePin.from_dict(saved) == CertificatePin(fingerprint=fp("a"), origin="paired", at=NOW)

    clock.advance(seconds=OFFER_LIFETIME_S - 1)
    restarted = CertificateLedger(clock=clock)
    restarted.load_pin(DEV, pin_dict("old"))
    restarted.load_next(DEV, [saved])
    assert restarted.accepts(DEV, MAC, fp("a"))
    clock.advance(seconds=2)
    assert not restarted.accepts(DEV, MAC, fp("a"))


def test_an_expired_stored_offer_is_dropped_at_load() -> None:
    clock = Clock()
    ledger = CertificateLedger(clock=clock)
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.load_next(DEV, [pin_dict("a", issued="2026-12-22T09:49:59+00:00")])
    assert ledger.saved_next(DEV) == [] and not ledger.accepts(DEV, MAC, fp("a"))


@pytest.mark.parametrize("issued", [None, "not a time", 7, "2026-12-22T10:30:00+00:00"])
def test_a_stored_offer_without_a_usable_issue_time_counts_as_issued_when_it_was_loaded(
    issued: object,
) -> None:
    # Also one from the future: the clock may have been wrong when it was saved
    clock = Clock()
    raw = pin_dict("a") if issued is None else pin_dict("a", issued=issued)
    ledger = CertificateLedger(clock=clock)
    ledger.load_pin(DEV, pin_dict("old"))
    ledger.load_next(DEV, [raw])
    clock.advance(seconds=OFFER_LIFETIME_S - 1)
    assert ledger.accepts(DEV, MAC, fp("a"))
    assert ledger.saved_next(DEV)[0]["issued"] == "2026-12-22T10:00:00+00:00"
    clock.advance(seconds=2)
    assert not ledger.accepts(DEV, MAC, fp("a"))


def test_expired_offers_are_dropped_when_a_new_window_opens() -> None:
    clock = Clock()
    ledger = CertificateLedger(clock=clock)
    ledger.add_next(DEV, fp("old offer"), NOW)
    clock.advance(seconds=OFFER_LIFETIME_S + 1)
    ledger.add_next("AABBCC112233_other", fp("fresh offer"), NOW)
    assert ledger.start_window()
    assert ledger.saved_next(DEV) == [] and DEV not in ledger._next
    assert [entry["fp"] for entry in ledger.saved_next("AABBCC112233_other")] == [fp("fresh offer")]
    assert not ledger.start_window()  # nothing left to drop


# ------------------------------------------------------------------ who asked first


def test_the_first_address_keeps_the_mac_until_a_new_window_or_removal() -> None:
    ledger = CertificateLedger()
    assert ledger.claimed_by(MAC) is None
    ledger.claim(MAC, "10.0.0.5")
    ledger.claim(MAC, "10.0.0.6")
    assert ledger.claimed_by(MAC) == "10.0.0.5"
    ledger.forget(DEV, MAC)
    assert ledger.claimed_by(MAC) is None
    ledger.claim(MAC, "10.0.0.6")
    ledger.start_window()
    assert ledger.claimed_by(MAC) is None


# ------------------------------------------------------------------ which certificate is accepted


def test_a_known_purifier_is_accepted_only_with_its_pin_or_a_certificate_offered_to_it() -> None:
    ledger = CertificateLedger()
    ledger.load_pin(DEV, pin_dict("old"))
    assert ledger.accepts(DEV, MAC, fp("old"))
    assert not ledger.accepts(DEV, MAC, fp("new"))
    ledger.add_next(DEV, fp("new"), NOW)
    assert ledger.accepts(DEV, MAC, fp("old")) and ledger.accepts(DEV, MAC, fp("new"))
    ledger.bind(DEV, MAC, fp("new"), NOW)
    assert ledger.accepts(DEV, MAC, fp("new")) and not ledger.accepts(DEV, MAC, fp("old"))


def test_a_purifier_without_a_record_accepts_one_but_an_unreadable_record_accepts_none() -> None:
    ledger = CertificateLedger()
    assert ledger.accepts(DEV, MAC, fp("any"))
    ledger.load_pin(DEV, "damaged")
    assert not ledger.accepts(DEV, MAC, fp("any"))
    ledger.record_issued(MAC, fp("new"))
    assert ledger.accepts(DEV, MAC, fp("new"))


def test_a_certificate_from_a_re_pair_window_counts_only_for_the_id_the_window_is_for() -> None:
    # A purifier paired twice under an older version has two ids with the same MAC
    stale, in_use = "AABBCC112233_STALE00001", "AABBCC112233_INUSE00001"
    ledger = CertificateLedger()
    ledger.load_pin(stale, pin_dict("stale"))
    ledger.load_pin(in_use, pin_dict("in use"))
    ledger.start_window(in_use)
    ledger.record_issued(MAC, fp("new"))
    ledger.add_next(in_use, fp("new"), NOW)
    assert not ledger.accepts(stale, MAC, fp("new"))
    assert not ledger.bind(stale, MAC, fp("new"), NOW)
    assert ledger.pin(stale).fingerprint == fp("stale")
    assert ledger.accepts(in_use, MAC, fp("new"))


def test_a_certificate_that_could_not_be_read_is_never_accepted() -> None:
    assert not CertificateLedger().accepts(DEV, MAC, "")


def test_asking_whether_a_certificate_is_accepted_changes_nothing() -> None:
    ledger = CertificateLedger()
    ledger.accepts(DEV, MAC, fp("first"))
    assert ledger.pin(DEV) is None and ledger.accepts(DEV, MAC, fp("second"))
