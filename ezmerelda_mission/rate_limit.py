"""Ezmerelda rate cap — reference implementation.

Mirrors rate_limit_worker.js (Cloudflare). The cap that protects the
model bill: per-client token bucket + per-client daily cap + global
daily cap, all checked BEFORE the model is called. Client identity is
hashed with a deployment salt; raw IPs are never stored or logged.
"""
from __future__ import annotations

import hashlib
import threading
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class RateCapConfig:
    burst: int = 10                 # immediate messages per client
    refill_per_minute: float = 10.0
    per_client_daily: int = 200
    global_daily: int = 5_000       # hard ceiling on model calls/day
    max_input_chars: int = 1_000    # matches ask.js cap
    max_history_messages: int = 10


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    reason: str
    retry_after_seconds: int = 0
    remaining_burst: int = 0


class RateCap:
    def __init__(self, config: RateCapConfig = RateCapConfig(),
                 salt: bytes = b"", clock=time.monotonic):
        if not salt:
            raise ValueError("A deployment salt is required to hash client ids")
        self.config = config
        self.salt = salt
        self.clock = clock
        self._lock = threading.Lock()
        self._buckets: dict[str, list] = {}   # key -> [tokens, last_refill]
        self._client_day: dict[tuple[str, int], int] = {}
        self._global_day: dict[int, int] = {}
        self.cost_log: list[dict] = []

    def _key(self, client_id: str) -> str:
        return hashlib.sha256(self.salt + client_id.encode()).hexdigest()[:32]

    def check(self, client_id: str, input_chars: int = 0,
              history_messages: int = 0) -> RateDecision:
        cfg = self.config
        if input_chars > cfg.max_input_chars:
            return RateDecision(False, "input_too_long")
        if history_messages > cfg.max_history_messages:
            return RateDecision(False, "history_too_long")
        now = self.clock()
        day = int(time.time() // 86_400)
        key = self._key(client_id)
        with self._lock:
            if self._global_day.get(day, 0) >= cfg.global_daily:
                return RateDecision(False, "global_daily_cap", retry_after_seconds=3600)
            if self._client_day.get((key, day), 0) >= cfg.per_client_daily:
                return RateDecision(False, "client_daily_cap", retry_after_seconds=3600)
            tokens, last = self._buckets.get(key, [float(cfg.burst), now])
            tokens = min(float(cfg.burst),
                         tokens + (now - last) * cfg.refill_per_minute / 60.0)
            if tokens < 1.0:
                retry = int((1.0 - tokens) * 60.0 / cfg.refill_per_minute) + 1
                self._buckets[key] = [tokens, now]
                return RateDecision(False, "burst_rate_cap", retry_after_seconds=retry)
            self._buckets[key] = [tokens - 1.0, now]
            self._client_day[(key, day)] = self._client_day.get((key, day), 0) + 1
            self._global_day[day] = self._global_day.get(day, 0) + 1
            self.cost_log.append(
                {"day": day, "client": key, "input_chars": input_chars})
            return RateDecision(True, "ok", remaining_burst=int(tokens - 1.0))
