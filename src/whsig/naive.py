"""How webhook verification usually goes wrong. Used by tests and benches to show each attack works
against the naive version and fails against `core.Verifier`. Do not use."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json


class NaiveVerifier:
    """Typical first attempt: HMAC of the re-serialised JSON body only, compared with ==.

    * signs the body only → no timestamp → a captured request can be replayed forever
    * verifies json.dumps(json.loads(body)) → the signed bytes are not the received bytes
    * early-exit comparison → leaks how many leading bytes matched (timing)
    * one secret → rotation means downtime
    """

    def __init__(self, secret: bytes):
        self.secret = secret

    def expected(self, body: bytes) -> bytes:
        canonical = json.dumps(json.loads(body), separators=(",", ":"), sort_keys=True).encode()
        return hmac.new(self.secret, canonical, hashlib.sha256).digest()

    def verify(self, signature_b64: str, body: bytes) -> bool:
        return slow_equals(self.expected(body), base64.b64decode(signature_b64))


def slow_equals(a: bytes, b: bytes) -> bool:
    """Byte-by-byte comparison that returns at the first mismatch, like a hand-rolled check."""
    if len(a) != len(b):
        return False
    for x, y in zip(a, b, strict=True):  # noqa: SIM110 - the explicit early exit IS the bug being demonstrated
        if x != y:
            return False
    return True
