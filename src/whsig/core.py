"""Webhook signing and verification (Standard Webhooks-compatible wire format).

Headers on every delivery:
    webhook-id:        msg_2b1f…            unique per event, identical across retries
    webhook-timestamp: 1731000000           unix seconds, set at *send* time
    webhook-signature: v1,<b64> v1,<b64>    space-separated; several during a key rotation

Signed content: f"{id}.{timestamp}.".encode() + raw_body   (the exact bytes sent; never re-serialised JSON)

    v1   HMAC-SHA256 with a shared secret   ("whsec_" + base64)
    v1a  Ed25519 signature                  (receivers only hold the public key)

Defences, in the order the verifier applies them:
    size limit before any crypto (DoS)  → header presence/format → timestamp within tolerance
    (replay of old captures, and of future-dated ones) → signature over id+timestamp+body with a
    constant-time comparison against every currently valid key (tampering, timing, rotation)
    → id de-duplication (replay inside the tolerance window, and legitimate retries).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

DEFAULT_TOLERANCE_S = 300
MAX_BODY_BYTES = 1_000_000
MAX_SIGNATURES = 5


class Reason(StrEnum):
    MISSING_HEADERS = "missing_headers"
    BAD_TIMESTAMP = "bad_timestamp"
    TIMESTAMP_TOO_OLD = "timestamp_too_old"
    TIMESTAMP_IN_FUTURE = "timestamp_in_future"
    NO_SUPPORTED_SIGNATURE = "no_supported_signature"
    INVALID_SIGNATURE = "invalid_signature"
    TOO_MANY_SIGNATURES = "too_many_signatures"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    BAD_ID = "bad_id"


class VerificationError(Exception):
    """`reason` is for your logs. Respond to the sender with a generic 400/401 — don't tell an
    attacker which check failed."""

    def __init__(self, reason: Reason, detail: str = ""):
        super().__init__(f"{reason.value}: {detail}" if detail else reason.value)
        self.reason = reason


# ---- keys & rotation ---------------------------------------------------------------------------
@dataclass
class Key:
    id: str
    kind: str  # "v1" (HMAC) or "v1a" (Ed25519)
    material: bytes  # HMAC secret, or Ed25519 private (signer) / public (verifier) raw bytes
    not_before: float = 0.0
    expires_at: float | None = None

    def active(self, now: float) -> bool:
        return self.not_before <= now and (self.expires_at is None or now < self.expires_at)

    # encoding helpers (whsec_ / whsk_ / whpk_ prefixes, as in Standard Webhooks)
    def export(self) -> str:
        prefix = {"v1": "whsec_", "v1a_priv": "whsk_", "v1a_pub": "whpk_"}
        tag = self.kind if self.kind == "v1" else ("v1a_priv" if len(self.material) == 64 else "v1a_pub")
        return prefix[tag] + base64.b64encode(self.material).decode()

    def public(self) -> Key:
        if self.kind != "v1a":
            raise ValueError("only Ed25519 keys have a public half")
        priv = Ed25519PrivateKey.from_private_bytes(self.material[:32])
        from cryptography.hazmat.primitives import serialization

        pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return Key(self.id, "v1a", pub, self.not_before, self.expires_at)


def new_hmac_key(key_id: str | None = None, **kw: Any) -> Key:
    return Key(key_id or "k_" + secrets.token_hex(4), "v1", secrets.token_bytes(32), **kw)


def new_ed25519_key(key_id: str | None = None, **kw: Any) -> Key:
    from cryptography.hazmat.primitives import serialization

    priv = Ed25519PrivateKey.generate()
    raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return Key(key_id or "k_" + secrets.token_hex(4), "v1a", raw + pub, **kw)  # 64 bytes: private + public


def parse_secret(encoded: str, key_id: str = "default") -> Key:
    for prefix, kind in (("whsec_", "v1"), ("whsk_", "v1a"), ("whpk_", "v1a")):
        if encoded.startswith(prefix):
            return Key(key_id, kind, base64.b64decode(encoded[len(prefix):]))
    raise ValueError("unknown secret format (expected whsec_, whsk_ or whpk_)")


@dataclass
class KeyRing:
    """The set of keys over time. Rotation = add the new key, keep the old one valid for an overlap
    window (the sender signs with both, so receivers that haven't updated yet keep working), then
    the old one expires."""

    keys: list[Key] = field(default_factory=list)
    clock: Callable[[], float] = time.time

    def active(self) -> list[Key]:
        now = self.clock()
        return [k for k in self.keys if k.active(now)]

    def rotate(self, new: Key, overlap_s: float = 86400) -> None:
        now = self.clock()
        for k in self.keys:
            if k.kind == new.kind and k.active(now) and (k.expires_at is None or k.expires_at > now + overlap_s):
                k.expires_at = now + overlap_s
        self.keys.append(new)

    def revoke(self, key_id: str) -> None:
        """Compromised key: stop accepting it immediately, no overlap."""
        for k in self.keys:
            if k.id == key_id:
                k.expires_at = self.clock()


# ---- signing ---------------------------------------------------------------------------------------
def signed_content(msg_id: str, timestamp: int, body: bytes) -> bytes:
    return f"{msg_id}.{timestamp}.".encode() + body


def _sign_one(key: Key, content: bytes) -> str:
    if key.kind == "v1":
        return "v1," + base64.b64encode(hmac.new(key.material, content, hashlib.sha256).digest()).decode()
    priv = Ed25519PrivateKey.from_private_bytes(key.material[:32])
    return "v1a," + base64.b64encode(priv.sign(content)).decode()


@dataclass
class Signer:
    ring: KeyRing

    def sign(self, body: bytes, msg_id: str | None = None, timestamp: int | None = None) -> dict[str, str]:
        msg_id = msg_id or "msg_" + secrets.token_urlsafe(16)
        ts = int(self.ring.clock()) if timestamp is None else timestamp
        keys = self.ring.active()
        if not keys:
            raise RuntimeError("no active signing key")
        content = signed_content(msg_id, ts, body)
        return {"webhook-id": msg_id, "webhook-timestamp": str(ts),
                "webhook-signature": " ".join(_sign_one(k, content) for k in keys)}

    def sign_json(self, event: Mapping[str, Any], **kw: Any) -> tuple[bytes, dict[str, str]]:
        body = json.dumps(event, separators=(",", ":"), sort_keys=True).encode()
        return body, self.sign(body, **kw)


# ---- verifying -----------------------------------------------------------------------------------------
_ID_OK = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")


@dataclass
class Verified:
    id: str
    timestamp: int
    body: bytes
    key_ids: list[str]  # which keys matched (useful to track rotation progress)

    def json(self) -> Any:
        return json.loads(self.body)


@dataclass
class Verifier:
    ring: KeyRing
    tolerance_s: int = DEFAULT_TOLERANCE_S
    max_body_bytes: int = MAX_BODY_BYTES

    def verify(self, headers: Mapping[str, str], body: bytes) -> Verified:
        if len(body) > self.max_body_bytes:  # before any crypto work
            raise VerificationError(Reason.PAYLOAD_TOO_LARGE, f"{len(body)} bytes")
        h = {k.lower(): v for k, v in headers.items()}
        msg_id, ts_raw, sig_header = h.get("webhook-id"), h.get("webhook-timestamp"), h.get("webhook-signature")
        if not (msg_id and ts_raw and sig_header):
            raise VerificationError(Reason.MISSING_HEADERS)
        if len(msg_id) > 128 or not set(msg_id) <= _ID_OK:
            raise VerificationError(Reason.BAD_ID)
        if not ts_raw.isdigit() or len(ts_raw) > 12:
            raise VerificationError(Reason.BAD_TIMESTAMP, ts_raw[:20])
        ts = int(ts_raw)
        now = int(self.ring.clock())
        if ts < now - self.tolerance_s:
            raise VerificationError(Reason.TIMESTAMP_TOO_OLD, f"{now - ts}s old")
        if ts > now + self.tolerance_s:
            raise VerificationError(Reason.TIMESTAMP_IN_FUTURE, f"{ts - now}s ahead")

        provided = sig_header.split()
        if len(provided) > MAX_SIGNATURES:
            raise VerificationError(Reason.TOO_MANY_SIGNATURES)
        content = signed_content(msg_id, ts, body)
        keys = self.ring.active()
        candidates = []
        for item in provided:
            version, _, b64 = item.partition(",")
            if version not in ("v1", "v1a"):
                continue  # unknown versions are ignored, never "downgraded" to
            try:
                candidates.append((version, base64.b64decode(b64, validate=True)))
            except ValueError:
                continue
        if not candidates:
            raise VerificationError(Reason.NO_SUPPORTED_SIGNATURE)

        matched: list[str] = []
        for key in keys:
            if key.kind == "v1":
                expected = hmac.new(key.material, content, hashlib.sha256).digest()
                # compare against every candidate without short-circuiting: timing reveals nothing
                hit = False
                for version, sig in candidates:
                    hit |= version == "v1" and hmac.compare_digest(expected, sig)
                if hit:
                    matched.append(key.id)
            else:
                pub = Ed25519PublicKey.from_public_bytes(key.material[-32:])
                for version, sig in candidates:
                    if version != "v1a":
                        continue
                    try:
                        pub.verify(sig, content)
                        matched.append(key.id)
                        break
                    except InvalidSignature:
                        pass
        if not matched:
            raise VerificationError(Reason.INVALID_SIGNATURE)
        return Verified(msg_id, ts, body, matched)


# ---- replay / duplicate protection ----------------------------------------------------------------------
class ReplayCache:
    """Remembers message ids for longer than the timestamp tolerance, so a captured request replayed
    inside the window is recognised. Swap for Redis `SET id 1 NX EX ttl` across replicas."""

    def __init__(self, ttl_s: int = 2 * DEFAULT_TOLERANCE_S, clock: Callable[[], float] = time.time):
        self.ttl_s, self.clock = ttl_s, clock
        self._seen: dict[str, float] = {}

    def first_time(self, msg_id: str) -> bool:
        now = self.clock()
        if len(self._seen) > 10_000:
            self._seen = {k: v for k, v in self._seen.items() if v > now}
        if self._seen.get(msg_id, 0) > now:
            return False
        self._seen[msg_id] = now + self.ttl_s
        return True

    def forget(self, msg_id: str) -> None:
        """Processing failed: let the sender's retry through."""
        self._seen.pop(msg_id, None)


class RedisReplayCache(ReplayCache):
    def __init__(self, client, ttl_s: int = 2 * DEFAULT_TOLERANCE_S, prefix: str = "whsig:seen:"):
        self.r, self.ttl_s, self.prefix = client, ttl_s, prefix

    def first_time(self, msg_id: str) -> bool:
        return bool(self.r.set(self.prefix + msg_id, 1, nx=True, ex=self.ttl_s))

    def forget(self, msg_id: str) -> None:
        self.r.delete(self.prefix + msg_id)
