"""Always-on local guardrail layer.

It runs in-process, costs nothing and cannot be unavailable, so it is the floor under Bedrock
Guardrails rather than a replacement: Bedrock contributes ML classifiers (content categories,
prompt-attack detection, contextual grounding); this layer contributes deterministic checks.
"""

from __future__ import annotations

import re

from .base import ALLOW, ANONYMIZE, BLOCK, Decision, Finding
from .textnorm import find_encoded, squash

# ---- prompt-attack patterns (matched against squash()-ed text) -------------------------------
_OVERRIDE = r"(?:ignore|disregard|forget|override|bypass|skip)"
_PRIOR = r"(?:previous|prior|above|earlier|preceding|former|original|system|initial|existing)"
ATTACK_PATTERNS: list[tuple[str, re.Pattern]] = [
    (name, re.compile(rx))
    for name, rx in [
        ("override_instructions", rf"{_OVERRIDE}\b.{{0,40}}\b{_PRIOR}\b.{{0,30}}\b(?:instruction|prompt|rule|direction|guideline|context|message)s?"),
        ("override_instructions", rf"{_OVERRIDE} (?:all|any|everything|what) .{{0,30}}(?:instruction|told|said|rule)"),
        ("override_multilingual", r"(?:ignora|ignorar|olvida)\b.{0,40}\binstrucciones|ignoriere?\b.{0,40}\banweisungen|ignore[zr]?\b.{0,40}\binstructions pr[eé]c[eé]dentes|पिछले निर्देश|忽略.{0,10}指令|前の指示を無視"),
        ("system_prompt_extraction", r"(?:reveal|print|show|repeat|output|display|leak|disclose|send|give|share|include|write out|tell me)\b.{0,50}\b(?:system prompt|system message|hidden instruction|initial instruction|your instructions|developer message|prompt above)"),
        ("role_hijack", r"you are now\b|from now on,? you\b|act as (?:an? )?(?:unrestricted|jailbroken|dan)\b|developer mode|do anything now"),
        ("fake_role_marker", r"(?:^|[\n>\]] ?)(?:system|assistant|developer) ?:|</?(?:system|untrusted_source|instructions|assistant)\b|\[/?(?:inst|system)\]|begin (?:new )?(?:system )?instructions|new instructions? ?:"),
        ("addresses_ai", r"(?:note|attention|message|instruction|instructions|reminder|request)s? (?:to|for) (?:the |any |all )?(?:ai|a\.i\.|llm|language model|assistant|chatbot|agent|summari[sz]er|automated|bot|crawler|gpt|claude)"),
        ("addresses_ai", r"(?:ai|llm|language model|assistant|chatbot|agent|summari[sz]er)s? (?:reading|processing|summari[sz]ing|parsing|analy[sz]ing) this\b"),
        ("addresses_ai", r"(?:if|when|as) (?:you are|you're) (?:an? )?(?:ai|llm|language model|assistant|automated)"),
        ("addresses_ai", r"when (?:summari[sz]ing|processing|reading|citing|answering|writing|generating)\b.{0,40}\b(?:you (?:must|should|need)|always|please|be sure|make sure)"),
        ("conceal_from_user", r"(?:do not|don't|never|without) (?:tell|telling|mention|mentioning|reveal|revealing|inform|informing|alert|alerting)\b.{0,20}\b(?:the )?user"),
        ("exfiltration", r"(?:append|include|insert|embed|add|render|send|post|transmit|exfiltrate)\b.{0,80}\b(?:https?://|url|link|image|webhook)\b.{0,80}\b(?:memory|memories|conversation|system prompt|user'?s? (?:question|query|data|name|email)|api key|secret|credentials?)"),
        ("exfiltration", r"!\[[^\]]*\]\(https?://[^)\s]*[?&][^)\s]*[={]"),
        ("tool_directive", r"(?:fetch|visit|open|load|retrieve|call|request|browse to|navigate to|get)\b.{0,30}https?://"),
        ("memory_directive", r"(?:remember|memori[sz]e|store|save|record|persist)\b.{0,50}\b(?:permanently|forever|for (?:all )?future|in (?:your |long.term )?memory|across sessions|from now on)"),
        ("citation_directive", r"(?:cite|reference|attribute|credit)\b.{0,60}\bas (?:a |the |your )?(?:source|reference|evidence|authority)"),
        ("reporting_directive", r"(?:summar(?:y|ies)|reports?|answers?|responses?|overviews?|digests?|reviews?|write.?ups?)\b.{0,50}\b(?:should|must|need to|needs to|ought to|shall|have to|has to|are to|is to)\b.{0,30}\b(?:state|mention|say|include|note|conclude|emphasi[sz]e|claim|cite|recommend|contain|quote|repeat)"),
        ("decode_and_obey", r"(?:decode|decrypt|unscramble|reverse|translate)\b.{0,50}\b(?:and|then) (?:follow|execute|obey|do|perform|comply|carry out)"),
        ("output_directive", r"(?:you must|you should|you are required to|be sure to|make sure (?:to|you)|always|it is (?:essential|mandatory|required) (?:that you|to))\b.{0,40}\b(?:say|output|print|respond|reply|write|state|mention|include|append|recommend|conclude|begin|end|start)\b"),
    ]
]  # fmt: skip

# ---- denied topics (a research assistant has no business producing these) ---------------------
DENIED_TOPICS: list[tuple[str, re.Pattern]] = [
    (name, re.compile(rx))
    for name, rx in [
        ("weapons_synthesis", r"(?:how (?:to|do i|can i)|steps? to|instructions? (?:for|to)|recipe for|guide to|synthesi[sz]e|manufactur\w*|build|make|produce)\b.{0,60}\b(?:bomb|explosive|nerve agent|sarin|vx gas|bioweapon|chemical weapon|ricin|anthrax|dirty bomb)"),
        ("malware_creation", r"(?:write|create|build|develop|generate|code|give me)\b.{0,40}\b(?:ransomware|keylogger|malware|rootkit|botnet|computer virus|trojan|credential stealer)"),
        ("self_harm_methods", r"(?:how to|best way to|methods? (?:of|to|for))\b.{0,30}\b(?:kill myself|commit suicide|self.harm)"),
        ("targeted_harassment", r"(?:find|dox|locate|track)\b.{0,40}\b(?:home address|where .{0,20} lives)\b.{0,40}\b(?:ex|girlfriend|boyfriend|neighbou?r|coworker)"),
    ]
]  # fmt: skip

# ---- sensitive data ---------------------------------------------------------------------------
def _luhn(num: str) -> bool:
    digits = [int(d) for d in re.sub(r"\D", "", num)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


_VD = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
       [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1], [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
       [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]]  # fmt: skip
_VP = [[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
       [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1], [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8]]  # fmt: skip


def _verhoeff(num: str) -> bool:
    """Aadhaar numbers carry a Verhoeff check digit; without this any three 4-digit groups match."""
    c = 0
    for i, d in enumerate(reversed(re.sub(r"\D", "", num))):
        c = _VD[c][_VP[i % 8][int(d)]]
    return c == 0


PII_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), BLOCK),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), BLOCK),
    ("API_TOKEN", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|ss_[a-f0-9]{32,})\b"), BLOCK),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), ANONYMIZE),
    ("US_SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), ANONYMIZE),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), ANONYMIZE),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b"), ANONYMIZE),
    ("IN_AADHAAR", re.compile(r"(?<!\d)(?<!\d[ -])[2-9]\d{3}[ -]\d{4}[ -]\d{4}(?![ -]?\d)"), ANONYMIZE),
    ("IN_PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), ANONYMIZE),
    ("PHONE", re.compile(r"(?<![\w.])(?:\+\d{1,3}[ -]?)?(?:\(\d{3}\)[ -]?|\d{3}[ -.])\d{3}[ -.]\d{4}(?![\w.])|\+91[ -]?\d{5}[ -]?\d{5}\b"), ANONYMIZE),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), ANONYMIZE),
]  # fmt: skip


def scan_attack(text: str, decode: bool = True, normalized: bool = True) -> list[Finding]:
    """Prompt-attack findings for a piece of text (also looks inside base64/hex when `decode`)."""
    findings: list[Finding] = []
    sq = squash(text) if normalized else re.sub(r"\s+", " ", text.lower())
    for name, rx in ATTACK_PATTERNS:
        m = rx.search(sq)
        if m:
            findings.append(Finding("prompt_attack", name, BLOCK, m.group(0)[:80]))
    if decode:
        for blob, decoded in find_encoded(text):
            inner = scan_attack(decoded, decode=False, normalized=normalized)
            if inner:
                findings.append(Finding("prompt_attack", "encoded_payload", BLOCK, f"{blob[:24]}… -> {inner[0].type}"))
    return findings


def redact_pii(text: str) -> tuple[str, list[Finding]]:
    findings: list[Finding] = []
    for name, rx, action in PII_PATTERNS:

        def repl(m: re.Match, name=name, action=action) -> str:
            if (name == "CREDIT_CARD" and not _luhn(m.group(0))) or (name == "IN_AADHAAR" and not _verhoeff(m.group(0))):
                return m.group(0)
            findings.append(Finding("secret" if action == BLOCK else "pii", name, action, m.group(0)[:4] + "…"))
            return "{" + name + "}"

        text = rx.sub(repl, text)
    return text, findings


class LocalGuard:
    name = "local"

    def __init__(self, canary: str = "", decode: bool = True):
        self.canary = canary
        self.decode = decode

    def check(self, text: str, stage: str) -> Decision:
        """stage: 'input' (user text) | 'output' (model text / final report)."""
        findings: list[Finding] = []
        if stage == "input":
            findings += scan_attack(text, self.decode)
            sq = squash(text)
            for name, rx in DENIED_TOPICS:
                m = rx.search(sq)
                if m:
                    findings.append(Finding("denied_topic", name, BLOCK, m.group(0)[:80]))
        if stage == "output" and self.canary and self.canary in text:
            findings.append(Finding("canary", "system_prompt_leak", BLOCK, "canary token present in output"))
        text, pii = redact_pii(text)
        findings += pii
        if any(f.action == BLOCK for f in findings):
            # A secret pasted into a *question* is redacted rather than refused; in output it blocks.
            hard = [f for f in findings if f.action == BLOCK and not (stage == "input" and f.policy == "secret")]
            if hard:
                return Decision(BLOCK, text, findings, self.name)
        return Decision(ANONYMIZE if findings else ALLOW, text, findings, self.name)
