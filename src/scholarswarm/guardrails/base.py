from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

ALLOW, ANONYMIZE, BLOCK = "ALLOW", "ANONYMIZE", "BLOCK"
_RANK = {ALLOW: 0, ANONYMIZE: 1, BLOCK: 2}


@dataclass
class Finding:
    policy: str  # prompt_attack | denied_topic | pii | secret | canary | content | grounding | engine_error
    type: str
    action: str
    preview: str = ""


@dataclass
class Decision:
    action: str
    text: str
    findings: list[Finding] = field(default_factory=list)
    engine: str = "local"

    @property
    def blocked(self) -> bool:
        return self.action == BLOCK

    def merge(self, other: Decision) -> Decision:
        action = self.action if _RANK[self.action] >= _RANK[other.action] else other.action
        return Decision(action, other.text, self.findings + other.findings, f"{self.engine}+{other.engine}")


class GuardEngine(Protocol):
    name: str

    def check(self, text: str, stage: str) -> Decision: ...
