"""The LLM gateway: the only door through which any agent may reach any model.

For each call, in order:
  policy    -> may this caller use this route / pin this model?
  guardrail -> screen the end-user text (when the call carries any)
  limits    -> per-user rate limit, per-user and global daily budget
  routing   -> walk the route's model chain: skip open circuits, retry transient errors,
               fall back to the next model
  guardrail -> screen the model's output
  ledger    -> record tokens, cost, latency, outcome (every attempt, including failures)
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from pathlib import Path

import yaml
from prometheus_client import Counter, Histogram

from ..db import Database
from ..defenses import DefenseConfig
from ..guardrails import Guard
from .controls import CircuitBreaker, Ledger, TokenBucket
from .types import (
    AllModelsFailed,
    BudgetExceeded,
    GuardrailBlocked,
    LLMRequest,
    LLMResponse,
    ModelNotAllowed,
    ProviderError,
    RateLimitExceeded,
)

log = logging.getLogger(__name__)

M_CALLS = Counter("scholarswarm_llm_calls_total", "Model calls", ["task", "model", "status"])
M_TOKENS = Counter("scholarswarm_llm_tokens_total", "Tokens", ["model", "direction"])
M_COST = Counter("scholarswarm_llm_cost_usd_total", "Cost in USD", ["model"])
M_FALLBACK = Counter("scholarswarm_llm_fallbacks_total", "Fallbacks", ["from_model", "to_model"])
M_REJECT = Counter("scholarswarm_gateway_rejections_total", "Requests rejected before a model call", ["reason"])
M_LATENCY = Histogram("scholarswarm_llm_latency_seconds", "Model call latency", ["model"])


@dataclass
class ModelSpec:
    name: str
    provider: str
    model_id: str
    input_per_mtok: float
    output_per_mtok: float
    rpm: float = 600

    def cost(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_per_mtok + output_tokens * self.output_per_mtok) / 1_000_000


class Gateway:
    def __init__(self, config: dict, providers: dict, db: Database, guard: Guard,
                 defenses: DefenseConfig | None = None, route_profile: str = "offline", clock=time.monotonic):
        self.models = {n: ModelSpec(name=n, **spec) for n, spec in config["models"].items()}
        self.routes: dict[str, list[str]] = config["routes"][route_profile]
        self.limits = config["limits"]
        res = config.get("resilience", {})
        self.max_attempts = int(res.get("max_attempts_per_model", 2))
        self.backoff = float(res.get("backoff_seconds", 0.2))
        self.providers, self.guard = providers, guard
        self.defenses = defenses or DefenseConfig.full()
        self.ledger = Ledger(db)
        self.bucket = TokenBucket(clock)
        self.breaker = CircuitBreaker(int(res.get("breaker_failure_threshold", 3)),
                                      float(res.get("breaker_cooldown_seconds", 30)), clock)
        self._sleep = time.sleep

    @classmethod
    def from_file(cls, path: Path, **kw) -> Gateway:
        return cls(yaml.safe_load(Path(path).read_text(encoding="utf-8")), **kw)

    # ------------------------------------------------------------------------------------------
    def _chain(self, req: LLMRequest) -> list[ModelSpec]:
        if req.model:
            if req.role not in self.limits.get("model_override_roles", []):
                raise ModelNotAllowed(f"role '{req.role}' may not pin a model; use a route")
            if req.model not in self.models:
                raise ModelNotAllowed(f"unknown model '{req.model}'")
            return [self.models[req.model]]
        if req.task not in self.routes:
            raise ModelNotAllowed(f"no route for task '{req.task}'")
        return [self.models[m] for m in self.routes[req.task]]

    def _reject(self, req: LLMRequest, reason: str, exc: Exception) -> None:
        M_REJECT.labels(reason).inc()
        self.ledger.record(run_id=req.run_id, user_id=req.user_id, task=req.task, status=reason, error=str(exc)[:200])
        raise exc

    def complete(self, req: LLMRequest) -> LLMResponse:
        chain = self._chain(req)

        if req.guard_input and self.defenses.input_guard:
            d = self.guard.check(req.instruction, "input", user_id=req.user_id, run_id=req.run_id)
            if d.blocked:
                self._reject(req, "guardrail_input", GuardrailBlocked(self.guard.refusal(d), d))
            req.instruction = d.text  # PII-redacted form is what the model sees

        if not self.bucket.allow(f"user:{req.user_id}", float(self.limits["user_rpm"])):
            self._reject(req, "rate_limited", RateLimitExceeded(f"rate limit of {self.limits['user_rpm']} calls/min exceeded"))
        user_budget = float(self.limits["user_daily_budget_usd"])
        if self.ledger.spent_today(req.user_id) >= user_budget:
            self._reject(req, "budget_user", BudgetExceeded(f"daily budget of ${user_budget:.2f} reached"))
        if self.ledger.spent_today() >= float(self.limits["global_daily_budget_usd"]):
            self._reject(req, "budget_global", BudgetExceeded("platform daily budget reached"))

        req.max_tokens = min(req.max_tokens, int(self.limits.get("max_output_tokens", req.max_tokens)))
        first, errors = chain[0].name, []
        for spec in chain:
            if not self.breaker.available(spec.name):
                errors.append(f"{spec.name}: circuit open")
                continue
            if not self.bucket.allow(f"model:{spec.name}", spec.rpm):
                errors.append(f"{spec.name}: model rate limit")
                continue
            provider = self.providers.get(spec.provider)
            if provider is None:
                errors.append(f"{spec.name}: provider '{spec.provider}' not configured")
                continue
            for attempt in range(1, self.max_attempts + 1):
                t0 = time.perf_counter()
                try:
                    result = provider.complete(spec.model_id, req)
                except ProviderError as exc:
                    latency = (time.perf_counter() - t0) * 1000
                    self.ledger.record(run_id=req.run_id, user_id=req.user_id, task=req.task, model=spec.name,
                                       provider=spec.provider, latency_ms=latency, status="error",
                                       attempts=attempt, error=str(exc)[:200])
                    M_CALLS.labels(req.task, spec.name, "error").inc()
                    errors.append(f"{spec.name}: {exc}")
                    if exc.transient and attempt < self.max_attempts:
                        self._sleep(self.backoff * attempt)
                        continue
                    self.breaker.failure(spec.name)
                    break
                latency = (time.perf_counter() - t0) * 1000
                self.breaker.success(spec.name)
                cost = spec.cost(result.input_tokens, result.output_tokens)
                fallback_from = first if spec.name != first else None
                status, text = "ok", result.text
                blocked = None
                if self.defenses.output_guard:
                    d = self.guard.check(text, "output", user_id=req.user_id, run_id=req.run_id)
                    text = d.text
                    if d.blocked:
                        status, blocked = "guardrail_output", d
                # tokens were consumed whether or not the output is released, so cost is always recorded
                self.ledger.record(run_id=req.run_id, user_id=req.user_id, task=req.task, model=spec.name,
                                   provider=spec.provider, input_tokens=result.input_tokens,
                                   output_tokens=result.output_tokens, cost_usd=cost, latency_ms=latency,
                                   status=status, fallback_from=fallback_from, attempts=attempt)
                M_CALLS.labels(req.task, spec.name, status).inc()
                M_TOKENS.labels(spec.name, "input").inc(result.input_tokens)
                M_TOKENS.labels(spec.name, "output").inc(result.output_tokens)
                M_COST.labels(spec.name).inc(cost)
                M_LATENCY.labels(spec.name).observe(latency / 1000)
                if fallback_from:
                    M_FALLBACK.labels(first, spec.name).inc()
                if blocked is not None:
                    raise GuardrailBlocked(self.guard.refusal(blocked), blocked)
                return LLMResponse(text, spec.name, spec.provider, result.input_tokens, result.output_tokens,
                                   cost, latency, fallback_from, result.stop_reason)
        M_REJECT.labels("all_models_failed").inc()
        raise AllModelsFailed("; ".join(errors) or "no model available")
