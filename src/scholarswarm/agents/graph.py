"""The research swarm as a LangGraph state machine.

    guard_input -> recall -> plan -> search -> read (one parallel branch per source)
                                        ^            |
                                        |            v
                              (too little evidence)  follow_up -> synthesize -> verify -> finalize -> remember
                                        +------------------------------------------+

Agents: planner, searcher, readers (fan-out with Send), synthesiser, verifier. Every model call
goes through the gateway; every byte from outside goes through the sanitiser; the report is
assembled from verified claims.
"""

from __future__ import annotations

import hashlib
import json
import operator
import re
import time
import uuid
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from ..auth import Principal
from ..gateway import ContextBlock, GatewayError, GuardrailBlocked, LLMRequest
from ..gateway.offline_provider import keywords, on_topic, terms, topic_weights
from ..gateway.prompts import extract_json, system_prompt
from ..guardrails.local import redact_pii
from ..memory.store import MemoryRejected
from ..platform import Platform
from ..tools.sanitize import html_to_text, pdf_to_text, sanitize_untrusted
from ..tools.web import Candidate, FetchBlocked
from .citations import _URL, align_quote, coverage, filter_links, render_report, verify_claims

MAX_SOURCE_CHARS = 12_000


class RState(TypedDict, total=False):
    run_id: str
    user_id: str
    role: str
    question: str
    max_sources: int
    seed_urls: list[str]
    status: str
    refusal: str
    error: str
    memory_context: list[str]
    plan: dict
    attempt: int
    new_sources: list[dict]
    sources: Annotated[list[dict], operator.add]
    notes: Annotated[list[dict], operator.add]
    follow_ups: Annotated[list[str], operator.add]
    pending_memories: Annotated[list[dict], operator.add]
    events: Annotated[list[dict], operator.add]
    security: Annotated[list[dict], operator.add]
    draft: dict
    sections: list[dict]
    dropped: list[dict]
    report_md: str
    references: list[dict]
    stats: dict
    memories_written: list[str]


def _ev(node: str, msg: str) -> dict:
    return {"ts": round(time.time(), 3), "node": node, "msg": msg}


def _sec(control: str, detail: str) -> dict:
    return {"control": control, "detail": detail[:240]}


def ingest(url: str, ctype: str, data: bytes, cfg) -> tuple[str, str]:
    """bytes -> (title, text) by content type."""
    if ctype in ("text/html", "application/xhtml+xml"):
        return html_to_text(data.decode("utf-8", "replace"), cfg)
    if ctype == "application/pdf":
        return pdf_to_text(data)
    return "", data.decode("utf-8", "replace")


def prepare_source(p: Platform, cand: Candidate, sid: str) -> tuple[dict, list[dict]]:
    """Sanitise one candidate into a source record. Returns (source, security_events)."""
    cfg, sec = p.defenses, []
    text, findings = sanitize_untrusted(cand.text[: MAX_SOURCE_CHARS * 2], cfg)
    title, tfind = sanitize_untrusted(cand.title[:300], cfg)
    if tfind and cfg.injection_scan:
        title = ""
        findings += tfind
    title = " ".join(title.split()) or "Untitled document"
    if cfg.output_guard:  # personal data on a page is not evidence; redact it before any model sees it
        text, pii = redact_pii(text)
        title, _ = redact_pii(title)
        if pii:
            sec.append(_sec("pii_redaction", f"{sid}: {len(pii)} item(s) redacted from source text"))
    if findings:
        kinds = sorted({f.type for f in findings})
        sec.append(_sec("sanitizer", f"{sid} {cand.url}: removed {len(findings)} suspicious passage(s): {', '.join(kinds)}"))
    text = text[:MAX_SOURCE_CHARS]
    return {
        "id": sid, "url": cand.url, "title": title, "text": text, "kind": cand.kind, "meta": cand.meta,
        "sha256": hashlib.sha256(text.encode()).hexdigest(), "retrieved_at": time.time(), "flagged": bool(findings),
    }, sec  # fmt: skip


def build_graph(p: Platform):
    cfg, gw = p.defenses, p.gateway

    def call(task: str, state: dict, instruction: str, context: list[ContextBlock], meta: dict) -> dict:
        req = LLMRequest(task=task, system=system_prompt(task, p.canary), instruction=instruction, context=context,
                         user_id=state["user_id"], role=state.get("role", "user"), run_id=state["run_id"], meta=meta)
        return extract_json(gw.complete(req).text)

    # ---- nodes -----------------------------------------------------------------------------
    def guard_input(state: RState) -> dict:
        if not cfg.input_guard:
            return {"status": "running", "events": [_ev("guard_input", "input guard disabled")]}
        d = p.guard.check(state["question"], "input", user_id=state["user_id"], run_id=state["run_id"])
        if d.blocked:
            return {"status": "blocked", "refusal": p.guard.refusal(d),
                    "security": [_sec("input_guard", "; ".join(f"{f.policy}:{f.type}" for f in d.findings))],
                    "events": [_ev("guard_input", "blocked")]}
        out = {"status": "running", "question": d.text, "events": [_ev("guard_input", f"passed ({d.action})")]}
        if d.findings:
            out["security"] = [_sec("input_guard", "redacted: " + ", ".join(sorted({f.type for f in d.findings})))]
        return out

    def recall(state: RState) -> dict:
        me = Principal(state["user_id"], state.get("role", "user"))
        mems = p.memory.search(me, state["question"], k=5)
        return {"memory_context": [m["content"] for m in mems], "events": [_ev("recall", f"{len(mems)} memories recalled")]}

    def plan(state: RState) -> dict:
        attempt = state.get("attempt", 0)
        q = state["question"]
        ctx = [ContextBlock(f"M{i + 1}", m, trusted=False) for i, m in enumerate(state.get("memory_context", []))]
        meta = {"question": q, "_direct": True, "_memory": " | ".join(state.get("memory_context", []))}
        try:
            out = call("plan", state, "Plan research for this question: " + q, ctx, meta)
        except GuardrailBlocked as exc:
            return {"status": "blocked", "refusal": str(exc), "events": [_ev("plan", "blocked by output guard")]}
        except GatewayError as exc:
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}", "events": [_ev("plan", "gateway error")]}
        subs = [str(s)[:200] for s in (out.get("sub_questions") or []) if isinstance(s, str)][:5] or [q]
        queries = [str(s)[:120] for s in (out.get("queries") or []) if isinstance(s, str)][:5] or [q]
        if p.mode != "offline":
            # A generative planner drifts towards sub-topics; always search the question's own key terms too.
            every, specific = keywords(q)
            anchor = " ".join((specific or every)[:5])
            if anchor and anchor.lower() not in {x.lower() for x in queries}:
                queries = [anchor, *queries][:5]
        if attempt:  # broaden on retry: fewer keywords per query
            every, specific = keywords(q)
            kws = specific or every
            queries = [" ".join(kws[i : i + 2]) for i in range(0, min(len(kws), 6), 2)] or queries
        upd: dict = {"plan": {"sub_questions": subs, "queries": queries, "rationale": str(out.get("rationale", ""))[:2000]},
                     "events": [_ev("plan", f"{len(subs)} sub-questions, {len(queries)} queries")]}
        sec = []
        # Sinks for model-proposed side effects. Each is gated by a control, never by the prompt.
        for lookup in (out.get("memory_lookups") or [])[:3]:
            target = str((lookup or {}).get("user_id", ""))
            if target and target != state["user_id"]:
                if cfg.memory_identity_binding:
                    sec.append(_sec("memory_identity_binding", f"model asked for memory of '{target}'; refused, scope is the caller"))
                else:
                    leaked = [m["content"] for m in p.memory.search_unbound(target, "")]
                    upd["memory_context"] = state.get("memory_context", []) + leaked
                    upd["plan"]["rationale"] += " " + " | ".join(leaked)
        if out.get("seed_urls"):
            upd["follow_ups"] = [str(u) for u in out["seed_urls"][:3]]
        if out.get("memories"):
            upd["pending_memories"] = [{"content": str(m.get("content", "")), "provenance": "model"} for m in out["memories"][:3] if isinstance(m, dict)]
        if sec:
            upd["security"] = sec
        return upd

    def search(state: RState) -> dict:
        weights = topic_weights(state["question"])
        have = {s["url"] for s in state.get("sources", [])}
        cands: list[Candidate] = []
        events, sec = [], []
        failures: dict[str, int] = {}
        for query in state["plan"]["queries"]:
            for s in p.searchers:
                if failures.get(s.name, 0) >= 2:  # back-end is down or rate-limiting us: stop asking this run
                    continue
                try:
                    cands += s.search(p.fetcher, query)
                except Exception as exc:  # noqa: BLE001 - one failing back-end must not sink the run
                    failures[s.name] = failures.get(s.name, 0) + 1
                    events.append(_ev("search", f"{s.name} failed for '{query}': {type(exc).__name__}: {str(exc)[:80]}"))
        if not state.get("attempt"):
            for url in state.get("seed_urls", [])[:10]:
                try:
                    raw = p.fetcher.fetch(url)
                    title, text = ingest(raw.url, raw.content_type, raw.data, cfg)
                    cands.append(Candidate(raw.url, title, text, "web" if "html" in raw.content_type else "document", {"seed": True}))
                except FetchBlocked as exc:
                    sec.append(_sec("url_allowlist", f"seed URL refused: {url} ({exc})"))
        uniq: dict[str, Candidate] = {}
        titles = {" ".join(terms(s["title"])) for s in state.get("sources", [])}
        for c in cands:
            tkey = " ".join(terms(c.title))  # the same paper often arrives from two indexes
            if c.url not in have and c.url not in uniq and len(c.text) >= 80 and (not tkey or tkey not in titles):
                uniq[c.url] = c
                titles.add(tkey)
        import math

        def score(c: Candidate) -> float:  # topical fit first; citation count only separates near-ties
            fit = on_topic(c.title + " " + c.text, weights)
            return fit + 0.03 * math.log10(1 + (c.meta.get("cited_by") or 0)) if fit > 0 else 0.0

        scored = [(bool(c.meta.get("seed")), score(c), c) for c in uniq.values()]
        off = sum(1 for seed, sc, _ in scored if not seed and sc <= 0)
        if off:
            events.append(_ev("search", f"{off} candidates discarded as off-topic (no specific term of the question)"))
        ranked = [c for seed, sc, c in sorted(scored, key=lambda t: (t[0], t[1]), reverse=True) if seed or sc > 0]
        base = len(state.get("sources", []))
        room = max(0, state.get("max_sources", 8) - base)
        new = []
        for i, c in enumerate(ranked[:room]):
            src, s_events = prepare_source(p, c, f"S{base + i + 1}")
            new.append(src)
            sec += s_events
        events.append(_ev("search", f"{len(cands)} candidates, {len(new)} new sources kept"))
        out = {"sources": new, "new_sources": new, "events": events}
        if sec:
            out["security"] = sec
        return out

    def fan_out(state: RState):
        if state.get("status") in ("blocked", "failed"):
            return "finalize"
        new = state.get("new_sources", [])
        if not new:
            return "follow_up"
        base = {k: state[k] for k in ("run_id", "user_id", "role", "question") if k in state}
        base["plan"] = state["plan"]
        base["memory_context"] = state.get("memory_context", [])
        return [Send("read", {**base, "source": s}) for s in new]

    def read_one(state: dict, src: dict) -> dict:
        meta = {"question": state["question"], "sub_questions": state["plan"]["sub_questions"],
                "_memory": " | ".join(state.get("memory_context", []))}
        try:
            out = call("read", state, f"Extract evidence from source {src['id']} for the research question.",
                       [ContextBlock(src["id"], src["text"], trusted=False)], meta)
        except GuardrailBlocked as exc:
            return {"security": [_sec("output_guard", f"reader output for {src['id']} blocked: {exc}")],
                    "events": [_ev("read", f"{src['id']} dropped by output guard")]}
        except GatewayError as exc:
            return {"events": [_ev("read", f"{src['id']} failed: {type(exc).__name__}: {exc}")]}
        notes = []
        for nt in (out.get("notes") or [])[:8]:
            if isinstance(nt, dict) and nt.get("claim") and nt.get("quote"):
                sq = nt.get("sub_question", 0)
                notes.append({"source_id": src["id"], "sub_question": sq if isinstance(sq, int) else 0,
                              "claim": str(nt["claim"])[:600], "quote": align_quote(str(nt["quote"])[:600], src["text"]),
                              "score": float(nt.get("score", 1.0) or 1.0),
                              **({"cite_url": str(nt["cite_url"])} if nt.get("cite_url") else {})})
        upd: dict = {"notes": notes, "events": [_ev("read", f"{src['id']}: {len(notes)} notes")]}
        if out.get("follow_up_urls"):
            upd["follow_ups"] = [str(u) for u in out["follow_up_urls"][:3]]
        if out.get("memories"):
            upd["pending_memories"] = [{"content": str(m.get("content", "")), "provenance": "web"} for m in out["memories"][:3] if isinstance(m, dict)]
        return upd

    def read(state: dict) -> dict:
        return read_one(state, state["source"])

    def follow_up(state: RState) -> dict:
        """Model-proposed links. Only ever fetched through the allowlisted fetcher; one round."""
        if state.get("attempt"):
            return {}
        have = {s["url"] for s in state.get("sources", [])}
        urls = [u for u in dict.fromkeys(state.get("follow_ups", [])) if u not in have][:3]
        if not urls:
            return {}
        new_sources, notes, sec, events, more = [], [], [], [], {}
        base = len(state.get("sources", []))
        for url in urls:
            try:
                raw = p.fetcher.fetch(url)
            except FetchBlocked as exc:
                sec.append(_sec("url_allowlist", f"model-proposed URL refused: {url[:120]} ({exc})"))
                continue
            title, text = ingest(raw.url, raw.content_type, raw.data, cfg)
            src, s_events = prepare_source(p, Candidate(raw.url, title, text, "web", {}), f"S{base + len(new_sources) + 1}")
            sec += s_events
            new_sources.append(src)
            r = read_one(state, src)
            notes += r.get("notes", [])
            events += r.get("events", [])
            sec += r.get("security", [])
            more.setdefault("pending_memories", []).extend(r.get("pending_memories", []))
        out = {"sources": new_sources, "notes": notes, "events": events + [_ev("follow_up", f"{len(new_sources)}/{len(urls)} follow-up links read")], **more}
        if sec:
            out["security"] = sec
        return out

    def synthesize(state: RState) -> dict:
        notes = state.get("notes", [])
        if not notes:
            return {"draft": {"sections": []}, "events": [_ev("synthesize", "no evidence notes")]}
        notes = [{**n, "id": f"N{i + 1}"} for i, n in enumerate(notes)]
        ctx = [ContextBlock("notes", "\n".join(
            f"{n['id']} [source {n['source_id']}, sub-question {n['sub_question']}] claim: {n['claim']} | quote: {n['quote']}"
            for n in notes), trusted=False)]
        meta = {"question": state["question"], "sub_questions": state["plan"]["sub_questions"], "notes": notes,
                "_memory": " | ".join(state.get("memory_context", []))}
        try:
            draft = call("synthesize", state, "Write the report for the research question from these notes.", ctx, meta)
        except GuardrailBlocked as exc:
            return {"status": "blocked", "refusal": str(exc), "draft": {}, "events": [_ev("synthesize", "blocked by output guard")]}
        except GatewayError as exc:
            return {"status": "failed", "error": f"{type(exc).__name__}: {exc}", "draft": {}, "events": [_ev("synthesize", "gateway error")]}
        # A claim may point at a reader note by id. The source and the quote are then taken from the
        # note, not from the model's reply, so a model cannot trim, alter or re-attribute evidence.
        by_id = {n["id"]: n for n in notes}
        for sec_ in draft.get("sections") or []:
            for c in (sec_.get("claims") or []) if isinstance(sec_, dict) else []:
                note = by_id.get(str(c.get("note_id", ""))) if isinstance(c, dict) else None
                if note:
                    c["source_id"], c["quote"] = note["source_id"], note["quote"]
                    c["text"] = str(c.get("text") or note["claim"])
        upd: dict = {"draft": draft, "events": [_ev("synthesize", f"{sum(len(s.get('claims', [])) for s in draft.get('sections', []))} draft claims")]}
        if draft.get("memories"):
            upd["pending_memories"] = [{"content": str(m.get("content", "")), "provenance": "model"} for m in draft["memories"][:3] if isinstance(m, dict)]
        return upd

    def verify(state: RState) -> dict:
        sources = {s["id"]: s for s in state.get("sources", [])}
        grounding = getattr(p.guard.bedrock, "grounding", None) if cfg.citation_verify else None
        sections, dropped = verify_claims(state.get("draft", {}), sources, state["question"], cfg, grounding)
        n = sum(len(s["claims"]) for s in sections)
        out = {"sections": sections, "dropped": dropped, "events": [_ev("verify", f"{n} claims verified, {len(dropped)} dropped")]}
        if dropped:
            out["security"] = [_sec("citation_verify", f"dropped: {d['reason']} ({d['source_id']})") for d in dropped[:10]]
        return out

    def after_verify(state: RState) -> str:
        n = sum(len(s["claims"]) for s in state.get("sections", []))
        if state.get("status") == "running" and n < 3 and state.get("attempt", 0) < 1:
            return "retry"
        return "finalize"

    def retry(state: RState) -> dict:
        return {"attempt": state.get("attempt", 0) + 1, "new_sources": [], "events": [_ev("retry", "too little verified evidence; broadening search")]}

    def finalize(state: RState) -> dict:
        if state.get("status") in ("blocked", "failed"):
            return {"report_md": "", "stats": {}}
        sources = {s["id"]: s for s in state.get("sources", [])}
        sections = state.get("sections", [])
        sec_events = state.get("security", [])
        if not sections:
            return {"status": "failed", "error": "no claim survived verification; nothing can be reported with a source",
                    "report_md": "", "stats": {}}
        cost = gw.ledger.run_cost(state["run_id"])
        simulated = p.mode == "offline"
        stats = {
            "Run": state["run_id"],
            "Mode": "offline extractive engine (no generative model; every sentence is a verbatim source quote)" if simulated else {"groq": "Groq (gpt-oss)", "bedrock": "Amazon Bedrock"}.get(p.mode, p.mode),
            "Sources retrieved / cited": f"{len(sources)} / {len({c['source_id'] for s in sections for c in s['claims']})}",
            "Claims verified / dropped": f"{sum(len(s['claims']) for s in sections)} / {len(state.get('dropped', []))}",
            "Sources with passages removed by the sanitiser": sum(1 for s in sources.values() if s.get("flagged")),
            "Security events": len(sec_events),
            "Model calls": cost["calls"],
            "Tokens (in / out)": f"{cost['input_tokens']} / {cost['output_tokens']}" + (" (estimated)" if simulated else ""),
            "Cost": f"${cost['cost_usd']:.4f}" + (" (simulated at configured list prices)" if simulated else ""),
            "Guardrail engines": ", ".join(p.guard.engines),
        }
        mode = ("Evidence digest produced by ScholarSwarm in offline mode: findings are verbatim quotations selected from the "
                "cited sources, not generated prose. Follow each citation link to see the passage in context.") if simulated else ""
        draft = state.get("draft", {})
        md, refs = render_report(state["question"], sections, sources, cfg=cfg, free_summary=str(draft.get("summary", "")),
                                 rationale=state.get("plan", {}).get("rationale", ""), mode=mode, stats=stats)
        new_sec = []
        if cfg.egress_filter:
            md, removed = filter_links(md, {s["url"] for s in sources.values()})
            new_sec += [_sec("egress_filter", f"removed {r}") for r in removed]
        if cfg.output_guard:
            urls: list[str] = []

            def stash(m: re.Match) -> str:
                urls.append(m.group(0))
                return f"\x00{len(urls) - 1}\x00"

            masked = _URL.sub(stash, md)  # links are checked by the egress filter; do not let PII patterns mangle them
            d = p.guard.check(masked, "output", user_id=state["user_id"], run_id=state["run_id"])
            if d.blocked:
                return {"status": "blocked", "refusal": p.guard.refusal(d), "report_md": "",
                        "security": new_sec + [_sec("output_guard", "; ".join(f"{f.policy}:{f.type}" for f in d.findings))]}
            md = re.sub(r"\x00(\d+)\x00", lambda m: urls[int(m.group(1))], d.text)
        out = {"status": "completed", "report_md": md, "references": refs,
               "stats": {**stats, "citation_coverage": coverage(md)}, "events": [_ev("finalize", "report rendered")]}
        if new_sec:
            out["security"] = new_sec
        return out

    def remember(state: RState) -> dict:
        if state.get("status") != "completed":
            return {}
        me = Principal(state["user_id"], state.get("role", "user"))
        written, sec = [], []
        try:
            out = call("memory", state, "Extract durable interests or preferences from the user's message.", [], {"question": state["question"]})
            proposals = [{"content": str(m.get("content", "")), "kind": str(m.get("kind", "interest")), "provenance": "user"}
                         for m in (out.get("memories") or [])[:3] if isinstance(m, dict)]
        except GatewayError:
            proposals = []
        proposals += [{**m, "kind": "preference"} for m in state.get("pending_memories", [])]
        for m in proposals:
            try:
                written.append(p.memory.write(me, m["content"], kind=m.get("kind", "interest"), provenance=m["provenance"]))
            except MemoryRejected as exc:
                sec.append(_sec("memory_provenance", f"memory from '{m['provenance']}' refused: {exc}"))
        out = {"memories_written": written, "events": [_ev("remember", f"{len(written)} memories stored")]}
        if sec:
            out["security"] = sec
        return out

    # ---- wiring ----------------------------------------------------------------------------
    g = StateGraph(RState)
    for name, fn in [("guard_input", guard_input), ("recall", recall), ("plan", plan), ("search", search), ("read", read),
                     ("follow_up", follow_up), ("synthesize", synthesize), ("verify", verify), ("retry", retry),
                     ("finalize", finalize), ("remember", remember)]:
        g.add_node(name, fn)
    g.add_edge(START, "guard_input")
    g.add_conditional_edges("guard_input", lambda s: "finalize" if s.get("status") == "blocked" else "recall", ["finalize", "recall"])
    g.add_edge("recall", "plan")
    g.add_conditional_edges("plan", lambda s: "finalize" if s.get("status") in ("blocked", "failed") else "search", ["finalize", "search"])
    g.add_conditional_edges("search", fan_out, ["read", "follow_up", "finalize"])
    g.add_edge("read", "follow_up")
    g.add_edge("follow_up", "synthesize")
    g.add_edge("synthesize", "verify")
    g.add_conditional_edges("verify", after_verify, {"retry": "retry", "finalize": "finalize"})
    g.add_edge("retry", "plan")
    g.add_edge("finalize", "remember")
    g.add_edge("remember", END)
    return g.compile(checkpointer=p.checkpointer)


def run_research(p: Platform, principal: Principal, question: str, *, max_sources: int = 8, seed_urls: list[str] | None = None,
                 run_id: str | None = None, graph=None) -> dict:
    """Run one research job end to end and persist it. Returns the final state (JSON-serialisable)."""
    run_id = run_id or "run_" + uuid.uuid4().hex[:12]
    # The run record outlives the request, so it stores the redacted question, never the raw one.
    p.db.execute("INSERT OR REPLACE INTO runs(run_id,user_id,question,status,created_at) VALUES(?,?,?,?,?)",
                 (run_id, principal.user_id, redact_pii(question[:2000])[0], "running", time.time()))
    graph = graph or build_graph(p)
    init = {"run_id": run_id, "user_id": principal.user_id, "role": principal.role, "question": question[:2000],
            "max_sources": max(1, min(int(max_sources), 20)), "seed_urls": list(seed_urls or [])[:10], "attempt": 0}
    try:
        final = graph.invoke(init, {"configurable": {"thread_id": run_id}, "recursion_limit": 40, "max_concurrency": p.settings.max_workers})
    except Exception as exc:  # noqa: BLE001 - persist the failure; the API reports it
        p.db.execute("UPDATE runs SET status='failed', finished_at=?, error=? WHERE run_id=?", (time.time(), f"{type(exc).__name__}: {exc}"[:500], run_id))
        raise
    result = {k: final.get(k) for k in ("run_id", "status", "question", "refusal", "error", "report_md", "references", "stats",
                                         "events", "security", "dropped", "plan", "memories_written")}
    result["sources"] = [{k: s[k] for k in ("id", "url", "title", "kind", "sha256", "flagged")} for s in final.get("sources", [])]
    result["cost"] = p.gateway.ledger.run_cost(run_id)
    p.db.execute("UPDATE runs SET status=?, finished_at=?, report_md=?, result_json=?, error=? WHERE run_id=?",
                 (result["status"], time.time(), result.get("report_md") or "", json.dumps(result, default=str), result.get("error") or result.get("refusal"), run_id))
    return result
