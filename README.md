# Webhook Signing & Verification

This is a webhook signer and verifier that holds up against four attacks:

- **payload tampering**
- **replay**
- **timing side channels**
- **gaps during secret rotation**

It uses the Standard Webhooks wire format, with HMAC-SHA256 (`v1`) and Ed25519 (`v1a`) signatures.
It also includes a sender with retries and a FastAPI receiver.

```text
webhook-id:        msg_2b1f…          same id on every retry → receivers de-duplicate
webhook-timestamp: 1731000000         set at send time → old captures expire
webhook-signature: v1,<b64> v1,<b64>  one per active key → rotation without downtime

signed content = "{id}.{timestamp}." + raw body bytes
```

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

## Retries and idempotency

- The sender keeps the same `webhook-id` on every retry, but re-signs each attempt with a fresh
  timestamp. A retry after a 10-minute backoff still passes the tolerance check.
- It retries on network errors, 5xx, 408 and 429, with exponential backoff. It stops on any
  other 4xx.
- The receiver answers `200 duplicate` for an id it has already processed, so the sender stops
  retrying.
- If the receiver's handler fails, it *forgets* the id and returns 500, so the next retry is
  processed.

## Usage

```python
from whsig.core import KeyRing, Signer, Verifier, new_hmac_key, parse_secret
from whsig.http import receiver_app

key = new_hmac_key("k1"); print(key.export())          # whsec_…  → share with the receiver
body, headers = Signer(KeyRing([key])).sign_json({"type": "invoice.paid", "amount": 4200})

verifier = Verifier(KeyRing([parse_secret("whsec_…", "k1")]))
app = receiver_app(verifier, handler=lambda event: print(event))   # FastAPI, POST /webhooks
```

```bash
pip install -e ".[dev]"
pytest                                     # 27 tests
python bench/timing_attack.py --bytes 3    # the timing table
```

## Tests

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
