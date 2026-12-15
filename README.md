# Webhook Signing & Verification

A webhook signer and verifier that holds up against four attacks:

- **payload tampering**
- **replay**
- **timing side channels**
- **gaps during secret rotation**

It uses the Standard Webhooks wire format, with HMAC-SHA256 (`v1`) and Ed25519 (`v1a`) signatures.
It also includes a sender with retries and a FastAPI receiver.

## Overview

A webhook receiver has to decide whether a POST really came from the sender, and whether it is a
new event or an old capture sent again. A typical first implementation signs only the body, compares
the MAC with `==`, and has one secret that can't be rotated without downtime. Each of those choices
is exploitable, and the code here fixes each one. The attacks table below shows the naive
behaviour next to this implementation.

## Features

- **Standard Webhooks headers:** `webhook-id`, `webhook-timestamp` and `webhook-signature`, with
  space-separated signatures.
- **Two signature schemes:** HMAC-SHA256 (`v1`) with a shared secret, and Ed25519 (`v1a`) where
  receivers hold only the public key.
- **Signed raw bytes:** the signed content is `id.timestamp.` followed by the exact body bytes.
- **Replay protection:** a timestamp tolerance of 5 minutes, and de-duplication of message ids in
  memory or in Redis.
- **Key rotation:** a `KeyRing` with an overlap window, and immediate revocation.
- **Sender with retries:** the same `webhook-id` on every attempt, re-signed with a fresh timestamp.
- **Receiver:** a FastAPI app (`receiver_app`) that answers `POST /webhooks`.

```text
webhook-id:        msg_2b1f…          same id on every retry → receivers de-duplicate
webhook-timestamp: 1731000000         set at send time → old captures expire
webhook-signature: v1,<b64> v1,<b64>  one per active key → rotation without downtime

signed content = "{id}.{timestamp}." + raw body bytes
```

## How it works

```mermaid
sequenceDiagram
    participant S as Sender
    participant R as Receiver
    S->>R: POST body + id, timestamp, signatures (all active keys)
    Note over R: 1 size limit (before any crypto)<br/>2 headers present / well-formed<br/>3 |now − timestamp| ≤ 5 min<br/>4 HMAC over id.ts.body, constant-time, every valid key<br/>5 id never seen before?
    alt bad signature / too old / malformed
      R-->>S: 401 "invalid webhook" (reason only in receiver logs)
    else replayed or retried id
      R-->>S: 200 duplicate (not processed again)
    else handler fails
      R-->>S: 500, id forgotten → the retry is processed
      S->>R: retry: same id, fresh timestamp + signatures
    end
```

The verifier applies its checks in this order: size limit, header presence and format, timestamp
tolerance in both directions, signature over the raw bytes against every valid key, and finally id
de-duplication.

### Rotation without downtime

1. `ring.rotate(new_key, overlap_s=86400)`: the sender now signs every message with **both** keys.
2. Receivers add the new key whenever they're ready. Old receivers verify with the old signature,
   updated receivers with either one. `Verified.key_ids` shows which keys matched, so you can watch
   the rollout.
3. After the overlap the old key expires, and only the new key signs and verifies.
4. A leaked key: `ring.revoke(id)` stops accepting it immediately.

Ed25519 (`v1a`) lets receivers hold **only the public key** (`whpk_…`), so a compromised receiver
can't forge webhooks. A sender can sign with HMAC and Ed25519 at the same time to migrate
receivers gradually (tested).

### Retries and idempotency

- The sender keeps the same `webhook-id` on every retry, but re-signs each attempt with a fresh
  timestamp. A retry after a 10-minute backoff still passes the tolerance check.
- It retries on network errors, 5xx, 408 and 429, with exponential backoff. It stops on any
  other 4xx.
- The receiver answers `200 duplicate` for an id it has already processed, so the sender stops
  retrying.
- If the receiver's handler fails, it *forgets* the id and returns 500, so the next retry is
  processed.

## The attacks, and what stops each one

| Attack | Naive verifier | This verifier |
|---|---|---|
| Change the body, one byte, the id or the timestamp | Body-only HMAC: changing the id or timestamp isn't detected | The signature covers `id.timestamp.body`: `invalid_signature` |
| Send different bytes that re-serialise to the same JSON | **accepted.** The naive verifier checks `json.dumps(json.loads(body))`, and a duplicate-key body passes (tested). | The raw bytes are verified |
| Replay a capture from yesterday | **accepted forever** | `timestamp_too_old` (tolerance 5 min) |
| Pre-sign with a future timestamp | – | `timestamp_in_future` |
| Replay within the 5-minute window | **processed twice** | Id de-duplication (memory, or Redis `SET NX EX`): `200 duplicate`, no side effect |
| Timing attack on the comparison | **recovers the MAC byte by byte** (below) | `hmac.compare_digest` against every candidate, no early exit |
| Downgrade (`v0,…`, `sha1=…`) | – | Unknown versions are ignored, never accepted: `no_supported_signature` |
| A 2 MB body or 1,000 signatures, to burn CPU | – | Size limit (and a check of `Content-Length`) before any HMAC; at most 5 signatures |
| Secret rotation | One secret: rotating means downtime | A `KeyRing` with an overlap, and immediate `revoke()` for a compromised key |

## Results

### The timing attack, measured

`bench/timing_attack.py` plays the attacker. It sends 256 candidate values for the next byte,
times verification, and keeps the slowest candidate. To beat measurement noise it uses batched
timings, interleaved rounds and a re-measured top 8. For each byte the attacker gets right, an
early-exit comparison runs one loop iteration further, about 25–30 ns here.

| Comparison | Correct MAC bytes recovered (of 3), 3 trials |
|---|---|
| early-exit byte loop | **3, 3, 3** |
| `hmac.compare_digest` | 0, 0, 0 |

Random guessing gets each byte with probability 1/256. The attack runs in-process, with no
network jitter. Over a network it needs far more samples, but it is the same leak. The bench is
not a CI test: timing on shared runners is too noisy to assert on. I tried a test version, and
inside pytest it was flaky, so I removed it.

## Usage

```python
from whsig.core import KeyRing, Signer, Verifier, new_hmac_key, parse_secret
from whsig.http import receiver_app

key = new_hmac_key("k1"); print(key.export())          # whsec_…  → share with the receiver
body, headers = Signer(KeyRing([key])).sign_json({"type": "invoice.paid", "amount": 4200})

verifier = Verifier(KeyRing([parse_secret("whsec_…", "k1")]))
app = receiver_app(verifier, handler=lambda event: print(event))   # FastAPI, POST /webhooks
```

`Signer.sign_json` returns the serialised body and the headers to send with it. `deliver()` in
`whsig.http` sends a signed event to a URL with retries.

## Project structure

```
src/whsig/
  __init__.py   Package overview: wire format, signed content, order of verifier checks
  core.py       Keys and rotation, Signer, Verifier, ReplayCache and RedisReplayCache
  http.py       deliver(): sender with retries; receiver_app(): FastAPI receiver
  naive.py      The naive verifier that the attacks are demonstrated against (not for use)
bench/
  timing_attack.py   Byte-by-byte timing attack against an early-exit and a constant-time comparison
tests/
  test_webhooks.py   Tampering, malformed input, replay, rotation, Ed25519, retries and the receiver
pyproject.toml                 Package metadata, dependencies, ruff and pytest settings
.github/workflows/ci.yml       Lint and tests on push and pull request
```

## Tech stack

- **Python 3.11+** (`requires-python` in `pyproject.toml`)
- **cryptography**: Ed25519 signing and verification (runtime dependency)
- **hmac**, **hashlib** and **secrets** from the standard library: HMAC-SHA256, constant-time
  comparison and key generation
- **httpx**: the sender (runtime dependency)
- **FastAPI**: the receiver (runtime dependency)
- **pytest**, **ruff** and **fakeredis** (Redis cache tests) in the `dev` extra
- **GitHub Actions**: ruff and pytest on Python 3.12

`RedisReplayCache` works with any client that offers redis-py style `set(..., nx=True, ex=...)` and
`delete`. Redis itself is not a declared dependency.

## Getting started

Requires Python 3.11 or newer.

```bash
pip install -e ".[dev]"
pytest                                     # 27 tests
python bench/timing_attack.py --bytes 3    # the timing table
```

Usage is shown in the section above.

## Testing

`pytest` runs 27 tests:

- **Tampering:** 5 tampering variants; the wrong secret.
- **The naive verifier's flaw:** it accepts bytes that were never signed.
- **Malformed input:** missing headers, a bad timestamp, a bad id, a version downgrade, too many
  signatures, an oversized body.
- **Replay:** an old capture, a future-dated message, tolerated clock skew, de-duplication with
  both the in-memory and the Redis cache.
- **Keys:** rotation through the overlap; revocation; an Ed25519 receiver holding only the public
  key; mixed HMAC/Ed25519 migration.
- **End to end:** a delivery whose handler fails once is retried, re-signed and processed exactly
  once, and a later replay is deduplicated.
- **Sender and receiver behaviour:** the generic 401 with the reason kept in logs; the sender
  stops on a permanent rejection.

## Limitations

- **De-duplication is per process by default.** `ReplayCache` is in memory. Replicas that share
  a receiver need a shared store, such as `RedisReplayCache`.
- **Keys are held in memory.** `KeyRing` is a plain in-process object. Loading and storing secrets
  is left to the application.
- **The timing measurement is in-process.** It shows the leak in a controlled setting. It is not
  a CI test, and it does not measure a networked deployment.
- **`naive.py` is for demonstration only.** It exists to show each attack; do not use it to verify
  webhooks.

## License

MIT, as declared in `pyproject.toml`. The repository has no separate LICENSE file.
