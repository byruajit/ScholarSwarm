"""Guard = local layer (always) + Bedrock Guardrails (when configured), with an audit trail."""

from __future__ import annotations

import json
import time

from ..db import Database
from .base import BLOCK, Decision, GuardEngine
from .local import LocalGuard


class Guard:
    def __init__(self, db: Database, local: LocalGuard, bedrock: GuardEngine | None = None):
        self.db, self.local, self.bedrock = db, local, bedrock

    @property
    def engines(self) -> list[str]:
        return ["local"] + (["bedrock"] if self.bedrock else [])

    def check(self, text: str, stage: str, *, user_id: str = "", run_id: str = "") -> Decision:
        decision = self.local.check(text, stage)
        if self.bedrock is not None and not decision.blocked:
            # Bedrock sees the locally-redacted text, so PII is not shipped to a second service.
            decision = decision.merge(self.bedrock.check(decision.text, stage))
        self.record(decision, stage, user_id=user_id, run_id=run_id)
        return decision

    def record(self, decision: Decision, stage: str, *, user_id: str = "", run_id: str = "") -> None:
        if not decision.findings:
            return
        policies = sorted({f.policy for f in decision.findings})
        detail = json.dumps([{"policy": f.policy, "type": f.type, "action": f.action} for f in decision.findings][:20])
        self.db.execute(
            "INSERT INTO guardrail_events(ts,run_id,user_id,stage,engine,action,policy,detail) VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), run_id, user_id, stage, decision.engine, decision.action, ",".join(policies), detail),
        )

    @staticmethod
    def refusal(decision: Decision) -> str:
        kinds = sorted({f.policy for f in decision.findings if f.action == BLOCK})
        return f"Request blocked by guardrails ({', '.join(kinds) or 'policy'})."
