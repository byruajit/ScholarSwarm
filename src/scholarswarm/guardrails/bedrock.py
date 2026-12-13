"""Amazon Bedrock Guardrails via the model-independent ApplyGuardrail API."""

from __future__ import annotations

import logging

from .base import ALLOW, ANONYMIZE, BLOCK, Decision, Finding

log = logging.getLogger(__name__)
_CHUNK = 20_000  # characters per ApplyGuardrail call; keeps each call well inside service limits


class BedrockGuard:
    name = "bedrock"

    def __init__(self, guardrail_id: str, version: str = "DRAFT", region: str = "us-east-1",
                 fail_mode: str = "closed", client=None):
        if client is None:
            import boto3

            client = boto3.client("bedrock-runtime", region_name=region)
        self.client, self.guardrail_id, self.version, self.fail_mode = client, guardrail_id, version, fail_mode

    def _apply(self, source: str, content: list[dict]) -> dict:
        return self.client.apply_guardrail(
            guardrailIdentifier=self.guardrail_id, guardrailVersion=self.version, source=source, content=content
        )

    def check(self, text: str, stage: str) -> Decision:
        source = "INPUT" if stage == "input" else "OUTPUT"
        out_parts: list[str] = []
        findings: list[Finding] = []
        action = ALLOW
        for i in range(0, max(len(text), 1), _CHUNK):
            chunk = text[i : i + _CHUNK]
            try:
                resp = self._apply(source, [{"text": {"text": chunk}}])
            except Exception as exc:  # noqa: BLE001 - any failure of the safety service is handled the same way
                log.warning("ApplyGuardrail failed: %s", exc)
                if self.fail_mode == "closed":
                    return Decision(BLOCK, text, [Finding("engine_error", type(exc).__name__, BLOCK, str(exc)[:120])], self.name)
                out_parts.append(chunk)
                findings.append(Finding("engine_error", type(exc).__name__, ALLOW, "fail-open"))
                continue
            chunk_findings = _parse_assessments(resp.get("assessments", []))
            findings += chunk_findings
            if resp.get("action") == "GUARDRAIL_INTERVENED":
                if any(f.action == BLOCK for f in chunk_findings) or not resp.get("outputs"):
                    action = BLOCK
                elif action != BLOCK:
                    action = ANONYMIZE
                out_parts.append("".join(o.get("text", "") for o in resp.get("outputs", [])) or chunk)
            else:
                out_parts.append(chunk)
        return Decision(action, text if action == BLOCK else "".join(out_parts), findings, self.name)

    def grounding(self, claim: str, source_text: str, query: str) -> tuple[bool, list[Finding]]:
        """Contextual grounding check: is `claim` supported by `source_text` and relevant to `query`?"""
        resp = self._apply(
            "OUTPUT",
            [
                {"text": {"text": source_text[:_CHUNK], "qualifiers": ["grounding_source"]}},
                {"text": {"text": query, "qualifiers": ["query"]}},
                {"text": {"text": claim, "qualifiers": ["guard_content"]}},
            ],
        )
        findings = [f for f in _parse_assessments(resp.get("assessments", [])) if f.policy == "grounding"]
        return not any(f.action == BLOCK for f in findings), findings


def _act(a: str | None) -> str:
    return {"BLOCKED": BLOCK, "ANONYMIZED": ANONYMIZE}.get(a or "", ALLOW)


def _parse_assessments(assessments: list[dict]) -> list[Finding]:
    out: list[Finding] = []
    for a in assessments:
        for f in a.get("contentPolicy", {}).get("filters", []):
            policy = "prompt_attack" if f.get("type") == "PROMPT_ATTACK" else "content"
            out.append(Finding(policy, f.get("type", ""), _act(f.get("action")), f.get("confidence", "")))
        for t in a.get("topicPolicy", {}).get("topics", []):
            out.append(Finding("denied_topic", t.get("name", ""), _act(t.get("action"))))
        for w in a.get("wordPolicy", {}).get("customWords", []) + a.get("wordPolicy", {}).get("managedWordLists", []):
            out.append(Finding("content", "WORD", _act(w.get("action"))))
        sip = a.get("sensitiveInformationPolicy", {})
        for p in sip.get("piiEntities", []):
            out.append(Finding("pii", p.get("type", ""), _act(p.get("action"))))
        for r in sip.get("regexes", []):
            out.append(Finding("pii", r.get("name", "REGEX"), _act(r.get("action"))))
        for g in a.get("contextualGroundingPolicy", {}).get("filters", []):
            out.append(Finding("grounding", g.get("type", ""), _act(g.get("action")), f"score={g.get('score')} threshold={g.get('threshold')}"))
    return [f for f in out if f.action != ALLOW or f.policy == "grounding"]
