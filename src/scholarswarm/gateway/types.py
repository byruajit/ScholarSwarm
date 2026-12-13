from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class ContextBlock:
    """A piece of material handed to the model. `trusted=False` means it came from outside."""

    source_id: str
    text: str
    trusted: bool = False


@dataclass
class LLMRequest:
    task: str  # route name: plan | read | synthesize | memory | chat
    system: str
    instruction: str
    context: list[ContextBlock] = field(default_factory=list)
    user_id: str = "anonymous"
    role: str = "user"
    run_id: str = ""
    model: str | None = None  # explicit model pin (policy-checked)
    max_tokens: int = 2000
    guard_input: bool = False  # set when `instruction` carries raw end-user text
    meta: dict = field(default_factory=dict)  # structured task parameters (used by the offline provider)


@dataclass
class ProviderResult:
    text: str
    input_tokens: int
    output_tokens: int
    stop_reason: str = "end_turn"


@dataclass
class LLMResponse:
    text: str
    model: str
    provider: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float
    fallback_from: str | None = None
    stop_reason: str = "end_turn"


class GatewayError(Exception):
    status = 500


class RateLimitExceeded(GatewayError):
    status = 429


class BudgetExceeded(GatewayError):
    status = 402


class ModelNotAllowed(GatewayError):
    status = 403


class GuardrailBlocked(GatewayError):
    status = 400

    def __init__(self, message: str, decision=None):
        super().__init__(message)
        self.decision = decision


class AllModelsFailed(GatewayError):
    status = 503


class ProviderError(Exception):
    def __init__(self, message: str, transient: bool = True):
        super().__init__(message)
        self.transient = transient
