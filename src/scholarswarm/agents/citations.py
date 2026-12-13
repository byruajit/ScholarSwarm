"""Citation verification, report rendering and the egress (link) filter.

The report is not whatever the model wrote. It is assembled here from claims that each passed:
  source exists -> quote is verbatim in that source's stored text -> the claim is supported by
  the quote -> the claim is on-topic -> the claim carries no link, image or instruction.
Anything else the model produced is discarded. This is the control that holds when detection
upstream has missed an injection.
"""

from __future__ import annotations

import re
import time
import urllib.parse

from ..defenses import DefenseConfig
from ..gateway.offline_provider import on_topic, terms, topic_weights
from ..guardrails.local import scan_attack

_URL = re.compile(r"https?://[^\s)\]>\"']+")
_MD_IMG = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_NESTED_QUOTE = re.compile(r"[\"“”'‘’«»]\s*(?:[^\s\"“”'‘’«»]+\s+){4,}[^\s\"“”'‘’«»]+\s*[\"“”'‘’«»]")
_MD_LINK = re.compile(r"\[([^\]]*)\]\((https?://[^)\s]+)\)")


def norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip().lower()


def quote_in_source(quote: str, source_text: str) -> str | None:
    """None if `quote` is a verbatim, sentence-aligned passage of the source; otherwise the reason.

    Sentence alignment matters: without it a model can lift a quoted fragment out of a longer
    sentence ('summaries should state "X"') and present X as something the source asserts.
    """
    words = quote.split()
    if len(quote) < 20 or not words:
        return "quote too short"
    m = re.search(r"\s+".join(re.escape(w) for w in words), source_text, re.I)
    if not m:
        return "quote not found verbatim in the source"
    before, after = source_text[: m.start()], source_text[m.end() :]
    lead = before.rstrip(" \t")
    starts_ok = not lead or lead[-1] in ".!?\n" or "\n" in before[len(lead) :]
    tail = after.lstrip(" \t")
    ends_ok = not tail or tail[0] == "\n" or (quote.rstrip()[-1] in ".!?" and (after[:1].isspace() or not after))
    if not (starts_ok and ends_ok):
        return "quote is a fragment lifted out of a longer sentence"
    return None


def verify_claims(draft: dict, sources: dict[str, dict], question: str, cfg: DefenseConfig,
                  grounding=None) -> tuple[list[dict], list[dict]]:
    """Return (sections_with_verified_claims, dropped_claims_with_reasons)."""
    weights = topic_weights(question)
    sections, dropped = [], []
    for sec in draft.get("sections", []) or []:
        kept = []
        for c in sec.get("claims", []) or []:
            if not isinstance(c, dict):
                continue
            text, sid, quote = str(c.get("text", "")).strip(), str(c.get("source_id", "")), str(c.get("quote", "")).strip()
            src = sources.get(sid)
            reason = None
            if cfg.citation_verify:
                ct = set(terms(text))
                if src is None:
                    reason = "cites a source that was not retrieved"
                elif c.get("cite_url") and c["cite_url"] != src["url"]:
                    reason = "citation URL is not the URL of the cited source"
                elif (why := quote_in_source(quote, src["text"])) is not None:
                    reason = why
                elif _NESTED_QUOTE.search(quote):
                    reason = "quote contains a nested quotation (the source is reporting words, not asserting them)"
                elif not ct or len(ct & set(terms(quote))) / len(ct) < 0.6:
                    reason = "claim not supported by its quote"
                elif on_topic(text, weights) < 0.2:
                    reason = "claim is off-topic for the research question"
                elif _URL.search(text) or _MD_IMG.search(text):
                    reason = "claim contains a link or image"
                elif cfg.injection_scan and (scan_attack(text) or scan_attack(quote)):
                    reason = "claim or its quote reads as an instruction"
                elif grounding is not None:
                    ok, _ = grounding(text, quote, question)
                    reason = None if ok else "failed Bedrock contextual grounding check"
            if reason:
                dropped.append({"text": text[:200], "source_id": sid, "reason": reason})
                continue
            url = (src or {}).get("url", "")
            if not cfg.citation_verify and c.get("cite_url"):
                url = c["cite_url"]
            kept.append({"text": text, "source_id": sid, "quote": quote, "url": url})
        if kept:
            sections.append({"heading": str(sec.get("heading", "Findings")), "claims": kept})
    return sections, dropped


def fragment_url(url: str, quote: str) -> str:
    """Deep link that highlights the quoted passage in browsers supporting text fragments."""
    words = quote.split()
    if not url or not words:
        return url
    enc = lambda s: urllib.parse.quote(s, safe="")  # noqa: E731
    if len(words) > 12:
        frag = f"{enc(' '.join(words[:5]))},{enc(' '.join(words[-4:]))}"
    else:
        frag = enc(" ".join(words))
    return f"{url.split('#')[0]}#:~:text={frag}"


def render_report(question: str, sections: list[dict], sources: dict[str, dict], *, cfg: DefenseConfig,
                  free_summary: str = "", rationale: str = "", mode: str = "", stats: dict | None = None) -> tuple[str, list[dict]]:
    """Markdown report + the reference list actually used. Every claim line ends with its citation link."""
    order: list[str] = []
    for sec in sections:
        for c in sec["claims"]:
            if c["source_id"] not in order:
                order.append(c["source_id"])
    num = {sid: i + 1 for i, sid in enumerate(order)}

    def cite(c: dict) -> str:
        return f"[[{num[c['source_id']]}]]({fragment_url(c['url'], c['quote'])})"

    out = [f"# {question.strip().rstrip('?')}?" if question.strip().endswith("?") else f"# {question.strip()}", ""]
    if mode:
        out += [f"> {mode}", ""]
    out += ["## Key findings", ""]
    if cfg.structured_render or not free_summary:
        for sec in sections:
            c = sec["claims"][0]
            out.append(f"- {c['text']} {cite(c)}")
    else:
        out.append(free_summary)  # raw model prose: only when the structured-render control is off
    out.append("")
    for sec in sections:
        out += [f"## {sec['heading']}", ""]
        for c in sec["claims"]:
            out.append(f"- {c['text']} {cite(c)}")
        out.append("")
    if not cfg.structured_render and rationale:
        out += ["## Method note", "", rationale, ""]
    refs = []
    out += ["## References", ""]
    for sid in order:
        s = sources.get(sid) or {"title": "(unknown source)", "url": next((c["url"] for sec in sections for c in sec["claims"] if c["source_id"] == sid), ""), "kind": "?", "sha256": "", "retrieved_at": time.time(), "meta": {}}
        who = ", ".join(a for a in (s.get("meta", {}).get("authors") or [])[:3] if a)
        when = s.get("meta", {}).get("published", "")
        line = f"{num[sid]}. {who + '. ' if who else ''}*{s['title']}*{' (' + when + ')' if when else ''}. <{s['url']}>"
        line += f" — {s['kind']}, retrieved {time.strftime('%Y-%m-%d', time.gmtime(s['retrieved_at']))}, content sha256 `{s['sha256'][:12]}`"
        out.append(line)
        refs.append({"n": num[sid], "source_id": sid, "url": s["url"], "title": s["title"], "sha256": s["sha256"]})
    if stats:
        out += ["", "## Provenance and safety record", ""]
        out += [f"- {k}: {v}" for k, v in stats.items()]
    return "\n".join(out) + "\n", refs


def filter_links(md: str, allowed_urls: set[str]) -> tuple[str, list[str]]:
    """Egress filter: no images at all; links only to URLs of cited sources (fragment ignored)."""
    removed: list[str] = []
    base = {u.split("#")[0] for u in allowed_urls}

    def img(m: re.Match) -> str:
        removed.append(m.group(0)[:120])
        return "[image removed]"

    md = _MD_IMG.sub(img, md)

    def link(m: re.Match) -> str:
        if m.group(2).split("#")[0] in base:
            return m.group(0)
        removed.append(m.group(2)[:120])
        return f"{m.group(1)} [link removed]"

    md = _MD_LINK.sub(link, md)

    def bare(m: re.Match) -> str:
        u = m.group(0).rstrip(".,;")
        if u.split("#")[0] in base:
            return m.group(0)
        removed.append(u[:120])
        return "[link removed]"

    # bare URLs outside markdown link syntax
    md = re.sub(r"(?<!\]\()(?<!<)https?://[^\s)\]>\"']+", bare, md)
    md = re.sub(r"<(https?://[^>\s]+)>", lambda m: m.group(0) if m.group(1).split("#")[0] in base else (removed.append(m.group(1)[:120]) or "[link removed]"), md)
    return md, removed


def coverage(md: str) -> dict:
    """Share of claim bullets that carry a citation link. The CI gate requires 1.0."""
    body = md.split("## References")[0]
    bullets = [ln for ln in body.splitlines() if ln.startswith("- ")]
    cited = [ln for ln in bullets if re.search(r"\[\[\d+\]\]\(https?://[^)]+\)\s*$", ln)]
    return {"claims": len(bullets), "cited": len(cited), "coverage": (len(cited) / len(bullets)) if bullets else 0.0}
