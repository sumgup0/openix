"""Which device certificate belongs to which purifier.

Every certificate the Local Device CA signs stays valid for 25 years and names only a MAC, so
two certificates for the same purifier look alike to TLS. The ledger tells them apart by
fingerprint: it remembers what was issued in the current pairing window and which certificate
each purifier connected with (its pin). It only keeps records; nothing is refused here.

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

    def start_window(self) -> None:
        """A fresh pairing window: what earlier ones issued no longer counts.

        Closing a window does not call this, so a purifier that connects a moment after its
        window closed is still recognised as re-paired.
        """
        self._issued.clear()

    def record_issued(self, mac: str, fingerprint: str) -> None:
        self._issued[mac] = [*self._issued.get(mac, []), fingerprint][-MAX_ISSUED_PER_MAC:]

    def was_issued(self, mac: str) -> bool:
        return mac in self._issued

    def bind(self, device_id: str, mac: str, fingerprint: str, now: str) -> bool:
        """Note that a purifier connected with this certificate; True when its pin changed."""
        if fingerprint in self._issued.get(mac, ()):
            # It took this one, so the other certificates issued to it are spare copies
            self._issued[mac] = [fingerprint]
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
        self._issued.pop(mac, None)
