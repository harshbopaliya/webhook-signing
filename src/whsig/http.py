"""Sender (delivery with retries) and receiver (FastAPI) built on the core signer/verifier."""

from __future__ import annotations

import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .core import ReplayCache, Signer, VerificationError, Verifier

log = logging.getLogger("whsig")


# ---- sender ----------------------------------------------------------------------------------------
@dataclass
class Attempt:
    n: int
    status: int | None
    error: str | None = None


@dataclass
class DeliveryResult:
    msg_id: str
    delivered: bool
    attempts: list[Attempt] = field(default_factory=list)


def deliver(client: httpx.Client, url: str, event: dict[str, Any], signer: Signer, *, max_attempts: int = 5,
            base_delay_s: float = 1.0, sleep: Callable[[float], None] = time.sleep) -> DeliveryResult:
    """Every retry keeps the same `webhook-id` (so the receiver can de-duplicate) but is re-signed with
    a fresh timestamp (so it stays inside the receiver's tolerance window)."""
    body, headers = signer.sign_json(event)
    msg_id = headers["webhook-id"]
    result = DeliveryResult(msg_id, False)
    for n in range(1, max_attempts + 1):
        if n > 1:
            headers = signer.sign(body, msg_id=msg_id)
        try:
            r = client.post(url, content=body, headers={**headers, "content-type": "application/json"}, timeout=10)
            result.attempts.append(Attempt(n, r.status_code))
            if 200 <= r.status_code < 300:
                result.delivered = True
                return result
            if 400 <= r.status_code < 500 and r.status_code not in (408, 429):
                return result  # the receiver rejected it: retrying the same bytes won't help
        except httpx.HTTPError as exc:
            result.attempts.append(Attempt(n, None, type(exc).__name__))
        if n < max_attempts:
            sleep(base_delay_s * 2 ** (n - 1) * random.uniform(0.8, 1.2))
    return result


# ---- receiver --------------------------------------------------------------------------------------
def receiver_app(verifier: Verifier, handler: Callable[[dict[str, Any]], None],
                 cache: ReplayCache | None = None) -> FastAPI:
    cache = cache or ReplayCache(clock=verifier.ring.clock)
    app = FastAPI(title="webhook receiver")
    app.state.rejections = {}

    @app.post("/webhooks")
    async def webhooks(request: Request) -> JSONResponse:
        declared = int(request.headers.get("content-length") or 0)
        if declared > verifier.max_body_bytes:  # refuse before reading a huge body into memory
            return JSONResponse({"error": "payload too large"}, status_code=413)
        body = await request.body()  # raw bytes: never verify a re-serialised JSON object
        try:
            event = verifier.verify(request.headers, body)
        except VerificationError as exc:
            app.state.rejections[exc.reason.value] = app.state.rejections.get(exc.reason.value, 0) + 1
            log.warning("rejected webhook: %s", exc)
            return JSONResponse({"error": "invalid webhook"}, status_code=401)  # generic on purpose
        if not cache.first_time(event.id):
            return JSONResponse({"status": "duplicate", "id": event.id})  # 2xx: the sender stops retrying
        try:
            handler(event.json())
        except Exception:
            cache.forget(event.id)  # let the sender's retry be processed
            log.exception("handler failed for %s", event.id)
            return JSONResponse({"error": "processing failed"}, status_code=500)
        return JSONResponse({"status": "ok", "id": event.id, "keys": event.key_ids})

    return app
