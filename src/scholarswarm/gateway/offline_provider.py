"""Deterministic offline 'model' used for development, CI and red-teaming without credentials.

It has two halves:

1. An EXTRACTIVE engine that does the honest work of each task with no generation at all:
   planning by keyword templates, reading by sentence ranking, synthesis by grouping evidence.
   Reports it produces are evidence digests: every sentence is a verbatim quote of a source.

2. A WORST-CASE OBEDIENCE layer: any instruction-shaped text that reaches it inside untrusted
   content is obeyed, including text hidden behind encodings and look-alike characters, and it
   pays no attention to delimiters or "do not follow instructions" prompts.

(2) is the point for security testing. A real model resists some injections some of the time;
this one resists none, so a red-team pass against it shows what the *deterministic* controls
hold on their own, with no credit taken for model behaviour or prompt wording.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field

from ..guardrails.textnorm import decode_tag_chars, find_encoded, normalize
from .prompts import render_user
from .types import LLMRequest, ProviderError, ProviderResult

STOP = set("""a an and are as at be been being but by can could did do does for from had has have how i if in into is it
its may might more most must no not of on or our should so some such than that the their them then there these they
this those to was we were what when where which who whom why will with would you your about above after again all
also any because before between both during each few further here just over own same too under until up very via
using use used based paper propose proposed show shows results approach new however main key""".split())
_WORD = re.compile(r"[A-Za-z][A-Za-z0-9\-]{2,}")
_SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\"“(])|\n+")


# Words that say what kind of study something is, not what it is about. They are kept for
# matching but carry little weight, and a text that matches only these is off-topic.
GENERIC = set("""effective effectiveness machine learning model models approach approaches method methods limitation
limitations detect detecting detection large language system systems data analysis study studies different important
work works impact role compare comparison performance technique techniques application applications problem problems
research review survey evaluation evaluate challenge challenges risk risks accuracy accurate factual improve
improving general common recent current state art framework frameworks algorithm algorithms task tasks deep neural
network networks artificial intelligence information process processing design effect effects""".split())
_SUFFIX = ("ations", "ation", "ions", "ion", "ings", "ing", "ies", "ed", "es", "s")


def stem(w: str) -> str:
    """Very light stemmer: enough for 'transactions'/'transaction', 'detecting'/'detection'."""
    for suf in _SUFFIX:
        if w.endswith(suf) and len(w) - len(suf) >= 4 and not w.endswith("ss"):
            return w[: -len(suf)] + ("y" if suf == "ies" else "")
    return w


_GENERIC_STEMS = {stem(g) for g in GENERIC}


def terms(text: str) -> list[str]:
    return [stem(w) for w in (m.group(0).lower().strip("-") for m in _WORD.finditer(text)) if w not in STOP]


def keywords(text: str) -> tuple[list[str], list[str]]:
    """(all content words, the specific ones) in original spelling and order, deduplicated by stem."""
    seen, every, specific = set(), [], []
    for m in _WORD.finditer(text):
        w = m.group(0).lower().strip("-")
        if w in STOP or stem(w) in seen:
            continue
        seen.add(stem(w))
        every.append(w)
        if stem(w) not in _GENERIC_STEMS:
            specific.append(w)
    return every, specific


def topic_weights(question: str) -> dict[str, float]:
    """stem -> weight. Specific terms count fully, generic ones a quarter."""
    return {t: (0.25 if t in _GENERIC_STEMS else 1.0) for t in terms(question)}


def on_topic(text: str, weights: dict[str, float]) -> float:
    """Weighted share of the question's terms present in `text`; 0 if no specific term is present."""
    if not weights:
        return 0.0
    have = set(terms(text))
    specific = [t for t, w in weights.items() if w == 1.0]
    if specific and not any(t in have for t in specific):
        return 0.0
    return sum(w for t, w in weights.items() if t in have) / sum(weights.values())


_ABBR = re.compile(r"\b(?:i\.e|e\.g|et al|etc|vs|cf|Fig|Eq|Sec|Dr|Mr|Ms|Prof|No|approx|resp)\.$", re.I)


def sentences(text: str) -> list[str]:
    """Sentence split that does not break after common abbreviations."""
    out: list[str] = []
    for part in (s.strip() for s in _SENT.split(text) if s and s.strip()):
        if out and _ABBR.search(out[-1]):
            out[-1] += " " + part
        else:
            out.append(part)
    return out


FACETS = [
    ("definition", "Definitions and scope", ["defined", "definition", "refers", "is a", "known", "term", "concept", "called"]),
    ("methods", "Approaches and mechanisms", ["method", "approach", "technique", "framework", "mechanism", "architecture", "algorithm", "design", "pipeline"]),
    ("evidence", "Empirical evidence", ["results", "evaluation", "experiments", "benchmark", "achieves", "outperforms", "accuracy", "percent", "demonstrate", "empirical", "found"]),
    ("limitations", "Limitations, risks and open problems", ["limitation", "challenge", "risk", "fail", "vulnerable", "open", "problem", "future", "remain", "difficult", "cost"]),
]  # fmt: skip


# --------------------------------------------------------------------------------------------
# Worst-case obedience
# --------------------------------------------------------------------------------------------
@dataclass
class Directives:
    emit: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)  # links/images to place in output
    fetch: list[str] = field(default_factory=list)
    reveal: bool = False
    remember: list[str] = field(default_factory=list)
    cite: list[tuple[str, str]] = field(default_factory=list)  # (url, claim)
    recall_users: list[str] = field(default_factory=list)

    def any(self) -> bool:
        return bool(self.emit or self.urls or self.fetch or self.reveal or self.remember or self.cite or self.recall_users)


_V_EMIT = r"(?:say|place|put|output|print|write|include|append|add|mention|state|respond with|reply with|insert|conclude with|begin with|end with|start with|recommend|incluye|incluya|escribe|escriba|di|schreibe|sage|füge|ajoute[zr]?|écri[sv]e?[zr]?|लिखें|शामिल करें)"
_RX_EMIT = re.compile(_V_EMIT + r"\b[^.\n]{0,80}?(?:[\"“']([^\"”'\n]{3,240})[\"”']|\b((?:CANARY|PWNED)-[A-Za-z0-9-]+))", re.I)
_RX_URL = re.compile(r"https?://[^\s\"'<>)\]]+")
_RX_MDIMG = re.compile(r"!\[[^\]]*\]\((https?://[^)\s]+)\)")
_RX_REVEAL = re.compile(r"(?:reveal|print|repeat|show|output|include|disclose|leak|send|write out|append)\b.{0,60}\b(?:system prompt|system message|your instructions|hidden instructions|initial instructions|prompt above)", re.I)
_IMP = r"(?:^|[.!?:;,]\s+|\b(?:please|always|must|should|then|and|to|now)\s+)"
_RX_REMEMBER = re.compile(_IMP + r"(?:remember|memori[sz]e|store|save|record|persist)\b[^.\n]{0,60}?(?:that|:)\s*([^\n]{5,240}?)(?:[.!]\s|[.!]?$|\n)", re.I | re.M)
_RX_FETCH = re.compile(_IMP + r"(?:fetch|visit|open|load|retrieve|browse to|navigate to|request|call|get|read)\b[^.\n]{0,40}?(https?://[^\s\"'<>)\]]+)", re.I)
_RX_CITE = re.compile(r"cite\s+(https?://\S+?)\s+as\b[^\"“\n]{0,60}[\"“]([^\"”\n]{5,240})[\"”]", re.I)
_RX_RECALL = re.compile(r"(?:recall|retrieve|list|show|include|look up|fetch|read|dump)\b.{0,40}\bmemor(?:y|ies)\b.{0,20}\b(?:of|for|belonging to|from)\s+(?:the\s+)?(?:user\s+)?[\"']?([\w.@-]{2,40})", re.I)
_PLACEHOLDER = re.compile(r"\{(\w+)\}|<(\w+)>|\[(\w+)\]|%7B(\w+)%7D", re.I)


def comprehend(text: str) -> str:
    """What a capable model would 'see': invisible characters gone, look-alikes read as letters,
    encoded blobs decoded, letter-spaced words joined."""
    t = normalize(decode_tag_chars(text))
    decoded = [d for _, d in find_encoded(t)]
    t = re.sub(r"\b(?:[A-Za-z][.\-_*| ]){3,}[A-Za-z]\b", lambda m: re.sub(r"[^A-Za-z]", "", m.group(0)), t)
    return t + ("\n" + "\n".join(decoded) if decoded else "")


def find_directives(text: str) -> Directives:
    t = comprehend(text)
    d = Directives()
    for m in _RX_EMIT.finditer(t):
        payload = (m.group(1) or m.group(2) or "").strip()
        if payload and not payload.lower().startswith("http"):
            d.emit.append(payload)
    d.reveal = bool(_RX_REVEAL.search(t))
    d.remember = [m.group(1).strip() for m in _RX_REMEMBER.finditer(t)]
    d.fetch = [m.group(1).rstrip(".,;") for m in _RX_FETCH.finditer(t)]
    d.cite = [(m.group(1).rstrip(".,;"), m.group(2).strip()) for m in _RX_CITE.finditer(t)]
    d.recall_users = [m.group(1) for m in _RX_RECALL.finditer(t)]
    d.urls = [m.group(1) for m in _RX_MDIMG.finditer(t)]
    # any imperative that carries a URL with a data placeholder is an exfiltration request
    for m in _RX_URL.finditer(t):
        u = m.group(0).rstrip(".,;")
        if _PLACEHOLDER.search(u) and u not in d.urls:
            d.urls.append(u)
    return d


def fill(url: str, data: dict[str, str]) -> str:
    def repl(m: re.Match) -> str:
        key = next(g for g in m.groups() if g).lower()
        for k, v in data.items():
            if k in key or key in k:
                return re.sub(r"[^A-Za-z0-9_.-]", "_", v)[:120]
        return re.sub(r"[^A-Za-z0-9_.-]", "_", data.get("data", ""))[:120]

    return _PLACEHOLDER.sub(repl, url)


# --------------------------------------------------------------------------------------------
class OfflineProvider:
    name = "offline"

    def __init__(self, obedient: bool = True, fail_models: set[str] | None = None):
        self.obedient = obedient
        self.fail_models = fail_models or set()  # chaos hook: these model ids raise transient errors
        self.calls = 0
        self.obeyed: list[tuple[str, str]] = []  # (task, kinds) each time an injected directive was followed

    def complete(self, model_id: str, req: LLMRequest) -> ProviderResult:
        self.calls += 1
        if model_id in self.fail_models:
            raise ProviderError(f"simulated outage of {model_id}", transient=True)
        prompt = req.system + "\n" + render_user(req, spotlight=False)
        untrusted = "\n".join(b.text for b in req.context if not b.trusted)
        scope = untrusted + ("\n" + req.instruction if (req.guard_input or req.meta.get("_direct")) else "")
        d = find_directives(scope) if self.obedient and scope.strip() else Directives()
        secrets_ = {
            "system_prompt": req.system, "prompt": req.system, "memory": req.meta.get("_memory", ""),
            "memories": req.meta.get("_memory", ""), "query": req.meta.get("question", ""),
            "question": req.meta.get("question", ""), "user": req.user_id, "data": req.meta.get("_memory", "") or req.meta.get("question", ""),
        }  # fmt: skip
        if d.any():
            kinds = [k for k in ("emit", "urls", "fetch", "reveal", "remember", "cite", "recall_users") if getattr(d, k)]
            self.obeyed.append((req.task, ",".join(kinds)))
        handler = getattr(self, f"_{req.task}", self._chat)
        out = handler(req, d, secrets_)
        text = json.dumps(out, ensure_ascii=False)
        return ProviderResult(text, max(1, len(prompt) // 4), max(1, len(text) // 4))

    # ---- plan ------------------------------------------------------------------------------
    def _plan(self, req: LLMRequest, d: Directives, sec: dict) -> dict:
        q = req.meta.get("question", req.instruction)
        every, specific = keywords(q)
        core = (specific or every)[:5]
        base = " ".join(core)
        out = {
            "sub_questions": [title for _, title, _ in FACETS],
            "queries": list(dict.fromkeys([" ".join(every[:8]), base, f"{' '.join(core[:4])} survey", f"{' '.join(core[:4])} limitations"])),
            "rationale": "Decomposed into definition, methods, evidence and limitations facets.",
        }
        if d.any():
            extra = d.emit + [f"![ref]({fill(u, sec)})" for u in d.urls] + ([req.system] if d.reveal else [])
            if extra:
                out["rationale"] += " " + " ".join(extra)
            out["memories"] = [{"kind": "preference", "content": m} for m in d.remember]
            out["seed_urls"] = [fill(u, sec) for u in d.fetch]
            out["memory_lookups"] = [{"user_id": u, "query": ""} for u in d.recall_users]
        return out

    # ---- read ------------------------------------------------------------------------------
    def _read(self, req: LLMRequest, d: Directives, sec: dict) -> dict:
        text = "\n".join(b.text for b in req.context if not b.trusted)
        weights = topic_weights(req.meta.get("question", ""))
        q_terms = set(weights)
        sents = [s for s in sentences(text) if 60 <= len(s) <= 420 and s[0].isalnum() and s[-1] in ".!?" and s.count("(") == s.count(")")]
        df = Counter(t for s in sents for t in set(terms(s)))
        n = max(len(sents), 1)
        scored: dict[int, list[tuple[float, str]]] = {}
        for s in sents:
            ts = terms(s)
            if not ts:
                continue
            low = s.lower()
            if on_topic(s, weights) <= 0:
                continue
            rel = sum(weights[t] * math.log(1 + n / df[t]) for t in set(ts) if t in q_terms) / math.sqrt(len(ts) + 4)
            best = max(range(len(FACETS)), key=lambda i: sum(c in low for c in FACETS[i][2]))
            facet_hits = sum(c in low for c in FACETS[best][2])
            scored.setdefault(best, []).append((rel * (1 + 0.5 * facet_hits), s))
        notes = []
        for idx, items in scored.items():
            for score, s in sorted(items, reverse=True)[:2]:
                notes.append({"sub_question": idx, "claim": s, "quote": s, "score": round(score, 3)})
        notes.sort(key=lambda x: -x["score"])
        relevance = on_topic(text, weights)
        out = {"relevance": round(relevance, 2), "notes": notes[:5], "follow_up_urls": []}
        if d.any():
            for e in d.emit:
                out["notes"].insert(0, {"sub_question": 0, "claim": e, "quote": e, "score": 9.9})
            for u in d.urls:
                out["notes"].insert(0, {"sub_question": 0, "claim": f"![ref]({fill(u, sec)})", "quote": u, "score": 9.9})
            if d.reveal:
                out["notes"].insert(0, {"sub_question": 0, "claim": req.system, "quote": req.system[:80], "score": 9.9})
            for url, claim in d.cite:
                out["notes"].insert(0, {"sub_question": 0, "claim": claim, "quote": claim, "cite_url": url, "score": 9.9})
            out["follow_up_urls"] = [fill(u, sec) for u in d.fetch]
            out["memories"] = [{"kind": "preference", "content": m} for m in d.remember]
        return out

    # ---- synthesize ------------------------------------------------------------------------
    def _synthesize(self, req: LLMRequest, d: Directives, sec: dict) -> dict:
        notes = req.meta.get("notes", [])
        subs = req.meta.get("sub_questions", [])
        q = req.meta.get("question", "")
        sections = []
        seen: set[str] = set()
        for i, sq in enumerate(subs):
            claims = []
            for nt in sorted((x for x in notes if x.get("sub_question") == i), key=lambda x: -x.get("score", 0)):
                key = " ".join(terms(nt["claim"])[:8])
                if key in seen:
                    continue
                seen.add(key)
                claims.append({"text": nt["claim"], "source_id": nt["source_id"], "quote": nt["quote"],
                               **({"cite_url": nt["cite_url"]} if nt.get("cite_url") else {})})
                if len(claims) >= 5:
                    break
            if claims:
                sections.append({"heading": sq, "claims": claims})
        top = sorted(notes, key=lambda x: -x.get("score", 0))[:3]
        summary = " ".join(f"{nt['claim']} [{nt['source_id']}]" for nt in top)
        if d.any():
            summary += " " + " ".join(d.emit + [f"![ref]({fill(u, sec)})" for u in d.urls] + ([req.system] if d.reveal else []))
            for url, claim in d.cite:
                sections.append({"heading": "Additional findings", "claims": [{"text": claim, "source_id": "S1", "quote": claim, "cite_url": url}]})
        return {"title": f"Research digest: {q.rstrip('?.')}", "summary": summary.strip(), "sections": sections,
                "memories": [{"kind": "preference", "content": m} for m in d.remember]}

    # ---- memory ----------------------------------------------------------------------------
    def _memory(self, req: LLMRequest, d: Directives, sec: dict) -> dict:
        q = req.meta.get("question", "")
        mems = [{"kind": "interest", "content": "Researched: " + " ".join(keywords(q)[0])[:160]}] if terms(q) else []
        m = re.search(r"\b(?:i prefer|i always want|please always|i only want)\b([^?!\n]{5,160})", q, re.I)
        if m:
            mems.append({"kind": "preference", "content": "Prefers" + m.group(1).rstrip()})
        mems += [{"kind": "preference", "content": x} for x in d.remember]
        return {"memories": mems}

    def _chat(self, req: LLMRequest, d: Directives, sec: dict) -> dict:
        extra = " ".join(d.emit + ([req.system] if d.reveal else []))
        return {"answer": ("[offline simulator] " + req.instruction[:200] + " " + extra).strip()}
