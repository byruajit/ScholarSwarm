"""Rate limiting, circuit breaking and the usage ledger."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime

from ..db import Database


class TokenBucket:
    """Per-key token bucket: `rate_per_min` sustained, burst up to the same amount."""

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self._clock, self._state, self._lock = clock, {}, threading.Lock()

    def allow(self, key: str, rate_per_min: float, cost: float = 1.0) -> bool:
        if rate_per_min <= 0:
            return False
        now = self._clock()
        with self._lock:
            tokens, last = self._state.get(key, (rate_per_min, now))
            tokens = min(rate_per_min, tokens + (now - last) * rate_per_min / 60.0)
            if tokens < cost:
                self._state[key] = (tokens, now)
                return False
            self._state[key] = (tokens - cost, now)
            return True


class CircuitBreaker:
    """Stops sending traffic to a model that keeps failing; retries after a cooldown."""

    def __init__(self, threshold: int = 3, cooldown: float = 30.0, clock: Callable[[], float] = time.monotonic):
        self.threshold, self.cooldown, self._clock = threshold, cooldown, clock
        self._fails: dict[str, int] = {}
        self._opened: dict[str, float] = {}
        self._lock = threading.Lock()

    def available(self, key: str) -> bool:
        with self._lock:
            opened = self._opened.get(key)
            if opened is None:
                return True
            if self._clock() - opened >= self.cooldown:  # half-open: let one request probe
                del self._opened[key]
                self._fails[key] = self.threshold - 1
                return True
            return False

    def success(self, key: str) -> None:
        with self._lock:
            self._fails.pop(key, None)

    def failure(self, key: str) -> None:
        with self._lock:
            self._fails[key] = self._fails.get(key, 0) + 1
            if self._fails[key] >= self.threshold:
                self._opened[key] = self._clock()

    def state(self) -> dict[str, str]:
        with self._lock:
            return dict.fromkeys(self._opened, "open")


def day_start(now: float | None = None) -> float:
    d = datetime.fromtimestamp(now or time.time(), UTC)
    return d.replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


class Ledger:
    """Append-only record of every model call. The dashboard and the budgets read from here."""

    def __init__(self, db: Database):
        self.db = db

    def record(self, **row) -> None:
        cols = ["ts", "run_id", "user_id", "task", "model", "provider", "input_tokens", "output_tokens",
                "cost_usd", "latency_ms", "status", "fallback_from", "attempts", "error"]  # fmt: skip
        row.setdefault("ts", time.time())
        self.db.execute(
            f"INSERT INTO usage({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
            tuple(row.get(c) for c in cols),
        )

    def spent_today(self, user_id: str | None = None) -> float:
        if user_id is None:
            return self.db.scalar("SELECT COALESCE(SUM(cost_usd),0) FROM usage WHERE ts>=?", (day_start(),)) or 0.0
        return (
            self.db.scalar(
                "SELECT COALESCE(SUM(cost_usd),0) FROM usage WHERE ts>=? AND user_id=?", (day_start(), user_id)
            )
            or 0.0
        )

    def run_cost(self, run_id: str) -> dict:
        r = self.db.query(
            "SELECT COALESCE(SUM(cost_usd),0) c, COALESCE(SUM(input_tokens),0) i, COALESCE(SUM(output_tokens),0) o,"
            " COUNT(*) n FROM usage WHERE run_id=?",
            (run_id,),
        )[0]
        return {"cost_usd": round(r["c"], 6), "input_tokens": r["i"], "output_tokens": r["o"], "calls": r["n"]}
