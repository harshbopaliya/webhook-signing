"""Recover an HMAC byte-by-byte from comparison timing, then show compare_digest stops it.

The attacker controls the signature they send and measures how long verification takes. An
early-exit comparison runs one loop iteration further for every correct leading byte, so the
right byte value is the slowest. We take the *minimum* of many timings per candidate (robust to
scheduler noise) and pick the slowest candidate.

    python bench/timing_attack.py --bytes 3
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import random
import statistics
import time

from whsig.naive import slow_equals


def recover(oracle, n_bytes: int, samples: int, length: int = 32) -> bytes:
    known = b""
    for _ in range(n_bytes):
        guesses = {c: known + bytes([c]) + b"\x00" * (length - len(known) - 1) for c in range(256)}
        timings = dict.fromkeys(guesses, 1 << 62)
        order = list(guesses)
        for _ in range(samples):  # interleave candidates so CPU frequency drift hits all of them equally
            random.shuffle(order)
            for c in order:
                timings[c] = min(timings[c], _time(oracle, guesses[c]))
        # round 2: re-measure the 8 slowest with many more samples, to shake out noisy outliers
        finalists = sorted(timings, key=timings.get, reverse=True)[:8]
        final = dict.fromkeys(finalists, 1 << 62)
        for _ in range(samples * 6):
            random.shuffle(finalists)
            for c in finalists:
                final[c] = min(final[c], _time(oracle, guesses[c]))
        known += bytes([max(final, key=final.get)])
    return known


BATCH = 30  # time a batch of calls: Windows' clock ticks (~100 ns) are coarser than one loop iteration


def _time(oracle, guess: bytes) -> int:
    t0 = time.perf_counter_ns()
    for _ in range(BATCH):
        oracle(guess)
    return time.perf_counter_ns() - t0


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bytes", type=int, default=3)
    ap.add_argument("--samples", type=int, default=300)
    ap.add_argument("--trials", type=int, default=3)
    args = ap.parse_args()
    results = {"early-exit compare": [], "hmac.compare_digest": []}
    for _ in range(args.trials):
        secret_mac = hmac.new(os.urandom(32), b"payload", hashlib.sha256).digest()
        target = secret_mac[: args.bytes]
        for name, oracle in (("early-exit compare", lambda g, m=secret_mac: slow_equals(m, g)),
                             ("hmac.compare_digest", lambda g, m=secret_mac: hmac.compare_digest(m, g))):
            got = recover(oracle, args.bytes, args.samples)
            correct = sum(a == b for a, b in zip(got, target, strict=True))
            results[name].append(correct)
    print(f"| comparison | correct bytes recovered (of {args.bytes}), {args.trials} trials | mean |")
    print("|---|---|---|")
    for name, rs in results.items():
        print(f"| {name} | {rs} | {statistics.mean(rs):.1f} |")
    print("\n(random guessing recovers each byte with p = 1/256)")


if __name__ == "__main__":
    main()
