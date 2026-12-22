"""Which device certificate belongs to which purifier.

Every certificate the Local Device CA signs stays valid for 25 years and names only a MAC, so
two certificates for the same purifier look alike to TLS. The ledger tells them apart by
fingerprint: it remembers what was issued in the current pairing window, which certificate
each purifier connected with (its pin), and which ones were offered to a known purifier that is
being paired again. It says which certificate a purifier may use; the hub and the broker act on it.

No Home Assistant imports and no I/O. MACs are passed as bare upper-case hex.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal, cast

from .certs import FINGERPRINT_ALG

# Algorithm id -> shape of its fingerprint. To change algorithm: add the new one here, accept
# both, and rewrite a pin when its purifier next connects (only then is the certificate at hand).
_FINGERPRINT_SHAPES = {"sha384": re.compile(r"[0-9a-f]{96}")}

# A purifier whose reply got lost may ask again, and may be holding any of the earlier
# certificates, so several stay usable until one connects. Bounded because any device on the
# network can ask.
MAX_ISSUED_PER_MAC = 5

PinOrigin = Literal["paired", "adopted"]


@dataclass(frozen=True)
class CertificatePin:
    """The certificate one purifier connects with.

    `origin` is "paired" when it was issued in a pairing window this hub saw, "adopted" when it
    was simply the first one seen for a purifier paired before pins were recorded.
    """

    fingerprint: str
    origin: PinOrigin
    at: str
    alg: str = FINGERPRINT_ALG

    def to_dict(self) -> dict[str, str]:
        return {"alg": self.alg, "fp": self.fingerprint, "origin": self.origin, "at": self.at}

    @classmethod
    def from_dict(cls, raw: object) -> CertificatePin | None:
        """Read a stored pin, or None when it is damaged or uses an algorithm we do not accept."""
        if not isinstance(raw, dict):
            return None
        alg, fingerprint, origin, at = (raw.get(key) for key in ("alg", "fp", "origin", "at"))
        shape = _FINGERPRINT_SHAPES.get(alg) if isinstance(alg, str) else None
        if (
            shape is None
            or not isinstance(fingerprint, str)
            or shape.fullmatch(fingerprint) is None
            or origin not in ("paired", "adopted")
            or not isinstance(at, str)
        ):
            return None
        return cls(fingerprint=fingerprint, origin=cast(PinOrigin, origin), at=at, alg=cast(str, alg))


class CertificateLedger:
    """Certificates issued in the current pairing window, and the pin of every purifier."""

    def __init__(self) -> None:
        self._issued: dict[str, list[str]] = {}  # MAC -> fingerprints, newest last
        self._pins: dict[str, CertificatePin] = {}  # device id -> pin
        self._unreadable: dict[str, Any] = {}  # device id -> stored value we could not read
        # Device id -> certificates offered while pairing it again, newest last. Unlike `_issued`
        # these are saved: the purifier may already use one when Home Assistant restarts.
        self._next: dict[str, list[CertificatePin]] = {}
        self._claims: dict[str, str] = {}  # MAC -> address that got a certificate for it first

    def start_window(self) -> None:
        """A fresh pairing window: what earlier ones issued no longer counts.

        Closing a window does not call this, so a purifier that connects a moment after its
        window closed is still recognised as re-paired.
        """
        self._issued.clear()
        self._claims.clear()

    def claim(self, mac: str, address: str) -> None:
        """This address is about to get a certificate for this MAC. The first one keeps it."""
        self._claims.setdefault(mac, address)

    def claimed_by(self, mac: str) -> str | None:
        return self._claims.get(mac)

    def record_issued(self, mac: str, fingerprint: str) -> None:
        self._issued[mac] = [*self._issued.get(mac, []), fingerprint][-MAX_ISSUED_PER_MAC:]

    def was_issued(self, mac: str) -> bool:
        return mac in self._issued

    def issued_now(self, mac: str, fingerprint: str) -> bool:
        """Whether this very certificate was issued in the current window."""
        return fingerprint in self._issued.get(mac, ())

    def _is_new_for(self, device_id: str, mac: str, fingerprint: str) -> bool:
        """Issued for this purifier and not used yet, so it may replace the pin."""
        offered = any(pin.fingerprint == fingerprint for pin in self._next.get(device_id, ()))
        return offered or self.issued_now(mac, fingerprint)

    def accepts(self, device_id: str, mac: str, fingerprint: str) -> bool:
        """Whether a known purifier may connect with this certificate. Changes nothing.

        Without a pin (saved before pins were recorded) the first certificate is accepted. That
        is not so for a pin that cannot be read: it may have been a different one.
        """
        if not fingerprint:
            return False
        if self._is_new_for(device_id, mac, fingerprint):
            return True
        if device_id in self._unreadable:
            return False
        pin = self._pins.get(device_id)
        return pin is None or pin.fingerprint == fingerprint

    def bind(self, device_id: str, mac: str, fingerprint: str, now: str) -> bool:
        """Note that a purifier connected with this certificate; True when its pin changed."""
        if self._is_new_for(device_id, mac, fingerprint):
            # It took this one, so the other certificates issued to it are spare copies
            self._issued[mac] = [fingerprint]
            self._next.pop(device_id, None)
            origin: PinOrigin = "paired"
        elif device_id in self._pins or device_id in self._unreadable:
            return False
        else:
            origin = "adopted"
        current = self._pins.get(device_id)
        if current is not None and current.fingerprint == fingerprint:
            return False
        self._unreadable.pop(device_id, None)
        self._pins[device_id] = CertificatePin(fingerprint=fingerprint, origin=origin, at=now)
        return True

    def paired_now(self, device_id: str, mac: str) -> bool:
        """Whether this purifier has connected with a certificate from the current window."""
        pin = self._pins.get(device_id)
        return pin is not None and self.issued_now(mac, pin.fingerprint)

    def add_next(self, device_id: str, fingerprint: str, now: str) -> None:
        """A certificate is about to be offered to a purifier that already has one."""
        pin = CertificatePin(fingerprint=fingerprint, origin="paired", at=now)
        self._next[device_id] = [*self._next.get(device_id, []), pin][-MAX_ISSUED_PER_MAC:]

    def drop_unused(self, device_id: str, mac: str) -> bool:
        """The purifier still uses its pinned certificate, so it never took a newer one.

        True when there was something to drop. Without this a certificate that someone else
        fetched during an abandoned attempt would stay good for taking over the purifier.
        """
        if device_id not in self._pins or device_id not in self._next:
            return False
        del self._next[device_id]
        self._issued.pop(mac, None)
        return True

    def load_next(self, device_id: str, raw: Any) -> None:
        """Take over stored offers. A damaged one is dropped: at worst, pair the purifier again."""
        pins = [CertificatePin.from_dict(entry) for entry in raw] if isinstance(raw, list) else []
        readable = [pin for pin in pins if pin is not None]
        if readable:
            self._next[device_id] = readable[-MAX_ISSUED_PER_MAC:]

    def saved_next(self, device_id: str) -> list[dict[str, str]]:
        return [pin.to_dict() for pin in self._next.get(device_id, ())]

    def pin(self, device_id: str) -> CertificatePin | None:
        return self._pins.get(device_id)

    def load_pin(self, device_id: str, raw: Any) -> bool:
        """Take over a stored pin; False when it cannot be read.

        An unreadable one is kept as it is. It must not look like "no pin", or the next
        certificate to connect would be adopted in its place.
        """
        pin = CertificatePin.from_dict(raw)
        if pin is None:
            self._unreadable[device_id] = raw
            return False
        self._pins[device_id] = pin
        return True

    def saved_pin(self, device_id: str) -> Any | None:
        """What to store for this purifier, or None when it has no pin."""
        pin = self._pins.get(device_id)
        return pin.to_dict() if pin is not None else self._unreadable.get(device_id)

    def forget(self, device_id: str, mac: str) -> None:
        self._pins.pop(device_id, None)
        self._unreadable.pop(device_id, None)
        self._next.pop(device_id, None)
        self._issued.pop(mac, None)
        self._claims.pop(mac, None)
