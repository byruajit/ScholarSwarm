"""Groq provider (OpenAI-compatible Chat Completions), used for the open-weight gpt-oss models."""

from __future__ import annotations

import os
import time

import httpx

from .prompts import render_user
from .types import LLMRequest, ProviderError, ProviderResult

BASE_URL = "https://api.groq.com/openai/v1"
# gpt-oss models reason before answering and that reasoning is billed as output tokens. Headroom is
# added on top of the caller's budget so reasoning cannot crowd the answer out entirely.
REASONING_HEADROOM = 2000
MAX_RATE_LIMIT_WAIT = 20.0


class GroqProvider:
    name = "groq"

    def __init__(self, api_key: str | None = None, spotlight: bool = True, client: httpx.Client | None = None,
                 reasoning_effort: str = "low", base_url: str = BASE_URL):
        self.api_key = api_key if api_key is not None else os.environ.get("GROQ_API_KEY", "")
        self.spotlight, self.reasoning_effort = spotlight, reasoning_effort
        self.client = client or httpx.Client(base_url=base_url, timeout=httpx.Timeout(120.0, connect=10.0))

    def _post(self, body: dict) -> httpx.Response:
        try:
            return self.client.post("/chat/completions", json=body, headers={"Authorization": f"Bearer {self.api_key}"})
        except httpx.HTTPError as exc:
            raise ProviderError(f"{type(exc).__name__}: {exc}", transient=True) from exc

    def complete(self, model_id: str, req: LLMRequest) -> ProviderResult:
        if not self.api_key:
            raise ProviderError("GROQ_API_KEY is not set", transient=False)
        body = {
            "model": model_id,
            "messages": [{"role": "system", "content": req.system},
                         {"role": "user", "content": render_user(req, self.spotlight)}],
            "max_completion_tokens": req.max_tokens + REASONING_HEADROOM,
        }
        if "JSON" in req.system:
            # JSON mode: without it gpt-oss-20b occasionally emits an unbalanced object on long replies.
            body["response_format"] = {"type": "json_object"}
        if self.reasoning_effort:
            body["reasoning_effort"] = self.reasoning_effort
        resp = self._post(body)
        if resp.status_code == 429:
            # Free-tier token-per-minute limits are easy to hit when readers fan out. Wait once for
            # the period the API asks for; anything longer is left to the gateway's fallback.
            try:
                wait = float(resp.headers.get("retry-after", "2"))
            except ValueError:
                wait = 2.0
            if wait <= MAX_RATE_LIMIT_WAIT:
                time.sleep(wait)
                resp = self._post(body)
        if resp.status_code >= 400:
            try:
                detail = resp.json().get("error", {}).get("message", "")
            except ValueError:
                detail = resp.text[:200]
            transient = resp.status_code in (408, 409, 429) or resp.status_code >= 500
            raise ProviderError(f"HTTP {resp.status_code}: {detail}", transient=transient)
        data = resp.json()
        choice = (data.get("choices") or [{}])[0]
        text = (choice.get("message") or {}).get("content") or ""
        stop = choice.get("finish_reason") or "stop"
        usage = data.get("usage") or {}
        if not text:
            # All tokens went to reasoning, or the model declined: the agent reads {} as "nothing usable".
            text = "{}"
        return ProviderResult(text, int(usage.get("prompt_tokens", 0)), int(usage.get("completion_tokens", 0)), stop)
