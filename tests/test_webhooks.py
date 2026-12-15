import base64
import json

import fakeredis
import httpx
import pytest
from fastapi.testclient import TestClient

from whsig.core import (
    KeyRing,
    Reason,
    RedisReplayCache,
    ReplayCache,
    Signer,
    VerificationError,
    Verifier,
    new_ed25519_key,
    new_hmac_key,
    parse_secret,
)
from whsig.http import deliver, receiver_app
from whsig.naive import NaiveVerifier

T0 = 1_731_000_000


class Clock:
    def __init__(self, t=T0):
        self.t = float(t)

    def __call__(self):
        return self.t


@pytest.fixture
def setup():
    clock = Clock()
    key = new_hmac_key("k1")
    sender = KeyRing([key], clock=clock)
    receiver = KeyRing([parse_secret(key.export(), "k1")], clock=clock)
    return Signer(sender), Verifier(receiver), clock, sender, receiver


def reason(verifier, headers, body):
    with pytest.raises(VerificationError) as exc:
        verifier.verify(headers, body)
    return exc.value.reason


EVENT = {"type": "invoice.paid", "amount": 4200, "currency": "usd"}


# ---- happy path ------------------------------------------------------------------------------------
def test_round_trip(setup):
    signer, verifier, *_ = setup
    body, headers = signer.sign_json(EVENT)
    v = verifier.verify(headers, body)
    assert v.json() == EVENT and v.key_ids == ["k1"] and headers["webhook-signature"].startswith("v1,")


def test_header_names_are_case_insensitive(setup):
    signer, verifier, *_ = setup
    body, headers = signer.sign_json(EVENT)
    assert verifier.verify({k.upper(): v for k, v in headers.items()}, body)


# ---- tampering ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("mutate", [
    lambda b, h: (b.replace(b"4200", b"9999"), h),                                   # body
    lambda b, h: (b + b" ", h),                                                       # one byte
    lambda b, h: (b, {**h, "webhook-timestamp": str(int(h["webhook-timestamp"]) + 1)}),  # timestamp
    lambda b, h: (b, {**h, "webhook-id": "msg_other"}),                               # id (would dodge dedupe)
    lambda b, h: (b, {**h, "webhook-signature": "v1," + base64.b64encode(b"\0" * 32).decode()}),
])
def test_tampering_is_detected(setup, mutate):
    signer, verifier, *_ = setup
    body, headers = signer.sign_json(EVENT)
    assert reason(verifier, *reversed(mutate(body, headers))) == Reason.INVALID_SIGNATURE


def test_wrong_secret(setup):
    _, verifier, clock, *_ = setup
    attacker = Signer(KeyRing([new_hmac_key("evil")], clock=clock))
    body, headers = attacker.sign_json(EVENT)
    assert reason(verifier, headers, body) == Reason.INVALID_SIGNATURE


def test_naive_verifier_accepts_different_bytes_than_signed():
    """Verifying re-serialised JSON: the naive check passes for bytes that were never signed."""
    secret = b"s" * 32
    naive = NaiveVerifier(secret)
    signed = json.dumps({"a": 1, "b": 2}).encode()
    sig = base64.b64encode(naive.expected(signed)).decode()
    sneaky = b'{"b": 2, "a": 1, "a": 1}'  # different bytes (duplicate key!) that re-serialise identically
    assert naive.verify(sig, sneaky)


@pytest.mark.parametrize(("headers", "why"), [
    ({}, Reason.MISSING_HEADERS),
    ({"webhook-id": "m", "webhook-timestamp": "1x", "webhook-signature": "v1,AA=="}, Reason.BAD_TIMESTAMP),
    ({"webhook-id": "m/../x", "webhook-timestamp": str(T0), "webhook-signature": "v1,AA=="}, Reason.BAD_ID),
    ({"webhook-id": "m", "webhook-timestamp": str(T0), "webhook-signature": "v0,AA== sha1=abc"}, Reason.NO_SUPPORTED_SIGNATURE),
    ({"webhook-id": "m", "webhook-timestamp": str(T0), "webhook-signature": " ".join(["v1,AA=="] * 6)}, Reason.TOO_MANY_SIGNATURES),
])
def test_malformed_headers(setup, headers, why):
    assert reason(setup[1], headers, b"{}") == why


def test_size_limit_before_crypto(setup):
    signer, verifier, *_ = setup
    big = b'{"x":"' + b"a" * 2_000_000 + b'"}'
    assert reason(verifier, signer.sign(big), big) == Reason.PAYLOAD_TOO_LARGE


# ---- replay -------------------------------------------------------------------------------------------
def test_old_capture_is_rejected(setup):
    signer, verifier, clock, *_ = setup
    body, headers = signer.sign_json(EVENT)
    clock.t += 301
    assert reason(verifier, headers, body) == Reason.TIMESTAMP_TOO_OLD


def test_future_dated_is_rejected(setup):
    signer, verifier, clock, *_ = setup
    body, headers = signer.sign_json(EVENT, timestamp=int(clock.t) + 3600)  # pre-signed to replay later
    assert reason(verifier, headers, body) == Reason.TIMESTAMP_IN_FUTURE


def test_small_clock_skew_tolerated(setup):
    signer, verifier, clock, *_ = setup
    body, headers = signer.sign_json(EVENT, timestamp=int(clock.t) + 30)
    assert verifier.verify(headers, body)


@pytest.mark.parametrize("cache_kind", ["memory", "redis"])
def test_replay_inside_window_is_deduplicated(setup, cache_kind):
    signer, verifier, clock, *_ = setup
    cache = ReplayCache(clock=clock) if cache_kind == "memory" else RedisReplayCache(fakeredis.FakeRedis())
    body, headers = signer.sign_json(EVENT)
    v = verifier.verify(headers, body)
    assert cache.first_time(v.id)
    assert not cache.first_time(verifier.verify(headers, body).id)  # valid signature, still a replay
    cache.forget(v.id)
    assert cache.first_time(v.id)


# ---- rotation ------------------------------------------------------------------------------------------
def test_rotation_without_downtime(setup):
    signer, verifier, clock, sender_ring, receiver_ring = setup
    new = new_hmac_key("k2")
    sender_ring.rotate(new, overlap_s=3600)
    body, headers = signer.sign_json(EVENT)
    assert len(headers["webhook-signature"].split()) == 2  # both keys sign during the overlap
    assert verifier.verify(headers, body).key_ids == ["k1"]  # receiver not updated yet: still works
    receiver_ring.rotate(parse_secret(new.export(), "k2"), overlap_s=3600)
    assert verifier.verify(headers, body).key_ids == ["k1", "k2"]
    clock.t += 3601  # overlap over: only k2 signs and only k2 verifies
    body, headers = signer.sign_json(EVENT)
    assert len(headers["webhook-signature"].split()) == 1
    assert verifier.verify(headers, body).key_ids == ["k2"]


def test_revoked_key_stops_verifying_immediately(setup):
    signer, verifier, _, _, receiver_ring = setup
    body, headers = signer.sign_json(EVENT)
    receiver_ring.revoke("k1")
    assert reason(verifier, headers, body) == Reason.INVALID_SIGNATURE


def test_ed25519_receiver_holds_only_public_key():
    clock = Clock()
    priv = new_ed25519_key("ed1")
    signer = Signer(KeyRing([priv], clock=clock))
    pub = priv.public()
    assert pub.export().startswith("whpk_") and priv.export().startswith("whsk_")
    verifier = Verifier(KeyRing([parse_secret(pub.export(), "ed1")], clock=clock))
    body, headers = signer.sign_json(EVENT)
    assert headers["webhook-signature"].startswith("v1a,") and verifier.verify(headers, body).key_ids == ["ed1"]
    assert reason(verifier, headers, body.replace(b"4200", b"1")) == Reason.INVALID_SIGNATURE


def test_mixed_hmac_and_ed25519_migration():
    clock = Clock()
    h, e = new_hmac_key("h"), new_ed25519_key("e")
    signer = Signer(KeyRing([h, e], clock=clock))
    old_receiver = Verifier(KeyRing([parse_secret(h.export(), "h")], clock=clock))
    new_receiver = Verifier(KeyRing([e.public()], clock=clock))
    body, headers = signer.sign_json(EVENT)
    assert old_receiver.verify(headers, body).key_ids == ["h"]
    assert new_receiver.verify(headers, body).key_ids == ["e"]


# ---- end to end: sender retries → receiver over HTTP ---------------------------------------------------------
def test_delivery_retries_are_signed_fresh_and_deduplicated(setup):
    signer, verifier, clock, *_ = setup
    processed, fail_first = [], {"n": 1}

    def handler(event):
        if fail_first["n"]:
            fail_first["n"] -= 1
            raise RuntimeError("db down")
        processed.append(event)

    app = receiver_app(verifier, handler, ReplayCache(clock=clock))
    client = TestClient(app)

    def tick(_):
        clock.t += 400  # retries happen later than the tolerance window: must be re-signed

    res = deliver(client, "/webhooks", EVENT, signer, sleep=tick)
    assert res.delivered and [a.status for a in res.attempts] == [500, 200]
    assert processed == [EVENT]
    # an attacker replays the last delivery: deduplicated, not processed twice
    body, headers = signer.sign_json(EVENT, msg_id=res.msg_id)
    r = client.post("/webhooks", content=body, headers=headers)
    assert r.json()["status"] == "duplicate" and processed == [EVENT]


def test_receiver_rejects_with_generic_error(setup):
    _, verifier, *_ = setup
    client = TestClient(receiver_app(verifier, lambda e: None))
    r = client.post("/webhooks", content=b"{}", headers={"webhook-id": "m", "webhook-timestamp": str(T0),
                                                         "webhook-signature": "v1,AAAA"})
    assert r.status_code == 401 and r.json() == {"error": "invalid webhook"}
    assert client.app.state.rejections == {"invalid_signature": 1}


def test_sender_stops_on_permanent_rejection(setup):
    signer, *_ = setup
    transport = httpx.MockTransport(lambda req: httpx.Response(401))
    res = deliver(httpx.Client(transport=transport, base_url="http://x"), "/hook", EVENT, signer, sleep=lambda s: None)
    assert not res.delivered and len(res.attempts) == 1
