"""HTTP API: research jobs, memory, the gateway as a service, usage and the admin dashboard."""

from __future__ import annotations

import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from pydantic import BaseModel, Field

from .. import __version__
from ..agents.graph import build_graph, run_research
from ..auth import Principal
from ..gateway import GatewayError, LLMRequest
from ..gateway.prompts import extract_json, system_prompt
from ..guardrails.local import redact_pii
from ..memory.store import MemoryAccessDenied, MemoryRejected
from ..platform import Platform, build_platform
from ..usage import dashboard_data

DASHBOARD_HTML = Path(__file__).resolve().parents[1] / "dashboard" / "dashboard.html"


class ResearchIn(BaseModel):
    question: str = Field(min_length=8, max_length=2000)
    max_sources: int = Field(default=8, ge=1, le=20)
    seed_urls: list[str] = Field(default_factory=list, max_length=10)


class MemoryIn(BaseModel):
    content: str = Field(min_length=3, max_length=500)
    kind: str = "preference"
    namespace: str = Field(default="default", pattern=r"^[a-z0-9_-]{1,40}$")


class GrantIn(BaseModel):
    namespace: str = Field(default="default", pattern=r"^[a-z0-9_-]{1,40}$")
    grantee_id: str = Field(min_length=1, max_length=80)


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=8000)
    model: str | None = None


class KeyIn(BaseModel):
    user_id: str = Field(min_length=1, max_length=80, pattern=r"^[\w.@-]+$")
    role: str = "user"


def create_app(platform: Platform | None = None) -> FastAPI:
    p = platform or build_platform()
    if p.settings.admin_key:
        p.auth.create_key("admin", "admin", key=p.settings.admin_key)
    graph = build_graph(p)
    pool = ThreadPoolExecutor(max_workers=p.settings.max_workers, thread_name_prefix="research")
    app = FastAPI(title="ScholarSwarm", version=__version__, docs_url="/docs", redoc_url=None)
    app.state.platform = p

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    def principal(authorization: str = Header(default="")) -> Principal:
        scheme, _, key = authorization.partition(" ")
        who = p.auth.verify(key.strip()) if scheme.lower() == "bearer" and key else None
        if who is None:
            raise HTTPException(401, "missing or invalid API key", headers={"WWW-Authenticate": "Bearer"})
        return who

    def admin(who: Principal = Depends(principal)) -> Principal:
        if not who.is_admin:
            raise HTTPException(403, "admin role required")
        return who

    @app.exception_handler(GatewayError)
    async def gateway_error(_: Request, exc: GatewayError):
        return JSONResponse({"error": type(exc).__name__, "detail": str(exc)}, status_code=exc.status)

    # ---- ops -------------------------------------------------------------------------------
    @app.get("/healthz")
    def healthz():
        return {"status": "ok", "version": __version__}

    @app.get("/readyz")
    def readyz():
        p.db.scalar("SELECT 1")
        return {"status": "ready", "provider": p.mode, "guardrail_engines": p.guard.engines,
                "open_circuits": p.gateway.breaker.state()}

    @app.get("/metrics")
    def metrics(_: Principal = Depends(admin)):
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    # ---- research --------------------------------------------------------------------------
    def _job(who: Principal, body: ResearchIn, run_id: str) -> None:
        try:
            run_research(p, who, body.question, max_sources=body.max_sources, seed_urls=body.seed_urls, run_id=run_id, graph=graph)
        except Exception:  # noqa: BLE001, S110 - run_research has already persisted the failure
            pass

    @app.post("/v1/research", status_code=202)
    def start_research(body: ResearchIn, who: Principal = Depends(principal)):
        active = p.db.scalar("SELECT COUNT(*) FROM runs WHERE user_id=? AND status='running' AND created_at>?", (who.user_id, time.time() - 900))
        if active >= 3:
            raise HTTPException(429, "too many research jobs in progress for this user")
        run_id = "run_" + uuid.uuid4().hex[:12]
        p.db.execute("INSERT INTO runs(run_id,user_id,question,status,created_at) VALUES(?,?,?,?,?)",
                     (run_id, who.user_id, redact_pii(body.question)[0], "running", time.time()))
        pool.submit(_job, who, body, run_id)
        return {"run_id": run_id, "status": "running", "poll": f"/v1/research/{run_id}"}

    def _run(run_id: str, who: Principal):
        rows = p.db.query("SELECT * FROM runs WHERE run_id=?", (run_id,))
        # 404 (not 403) for someone else's run: do not confirm that an id exists
        if not rows or (rows[0]["user_id"] != who.user_id and not who.is_admin):
            raise HTTPException(404, "run not found")
        return rows[0]

    @app.get("/v1/research")
    def list_research(who: Principal = Depends(principal)):
        rows = p.db.query("SELECT run_id,question,status,created_at,finished_at FROM runs WHERE user_id=? ORDER BY created_at DESC LIMIT 50", (who.user_id,))
        return {"runs": [dict(r) for r in rows]}

    @app.get("/v1/research/{run_id}")
    def get_research(run_id: str, who: Principal = Depends(principal)):
        r = _run(run_id, who)
        out = {"run_id": r["run_id"], "status": r["status"], "question": r["question"], "created_at": r["created_at"],
               "finished_at": r["finished_at"], "error": r["error"]}
        if r["result_json"]:
            out["result"] = json.loads(r["result_json"])
        return out

    @app.get("/v1/research/{run_id}/report.md")
    def get_report(run_id: str, who: Principal = Depends(principal)):
        r = _run(run_id, who)
        if not r["report_md"]:
            raise HTTPException(409, f"no report (status: {r['status']})")
        return PlainTextResponse(r["report_md"], media_type="text/markdown; charset=utf-8")

    # ---- memory ----------------------------------------------------------------------------
    @app.get("/v1/memory")
    def memory_list(namespace: str = "default", owner_id: str | None = None, who: Principal = Depends(principal)):
        try:
            return {"memories": p.memory.list(who, owner_id=owner_id, namespace=namespace)}
        except MemoryAccessDenied:
            raise HTTPException(404, "not found") from None

    @app.post("/v1/memory", status_code=201)
    def memory_write(body: MemoryIn, who: Principal = Depends(principal)):
        try:
            return {"id": p.memory.write(who, body.content, kind=body.kind, namespace=body.namespace, provenance="user")}
        except MemoryRejected as exc:
            raise HTTPException(422, str(exc)) from None

    @app.delete("/v1/memory/{memory_id}")
    def memory_delete(memory_id: str, who: Principal = Depends(principal)):
        if not p.memory.delete(who, memory_id):
            raise HTTPException(404, "not found")
        return {"deleted": memory_id}

    @app.delete("/v1/memory")
    def memory_forget(who: Principal = Depends(principal)):
        return {"deleted": p.memory.forget_user(who)}

    @app.get("/v1/memory/export")
    def memory_export(who: Principal = Depends(principal)):
        return {"user_id": who.user_id, "memories": p.memory.export(who)}

    @app.post("/v1/memory/grants", status_code=201)
    def memory_grant(body: GrantIn, who: Principal = Depends(principal)):
        p.memory.grant(who, body.namespace, body.grantee_id)
        return {"granted": body.grantee_id, "namespace": body.namespace}

    @app.delete("/v1/memory/grants")
    def memory_revoke(body: GrantIn, who: Principal = Depends(principal)):
        p.memory.revoke(who, body.namespace, body.grantee_id)
        return {"revoked": body.grantee_id, "namespace": body.namespace}

    # ---- gateway as a service --------------------------------------------------------------
    @app.post("/v1/gateway/chat")
    def gateway_chat(body: ChatIn, who: Principal = Depends(principal)):
        req = LLMRequest(task="chat", system=system_prompt("chat", p.canary), instruction=body.message, user_id=who.user_id,
                         role=who.role, model=body.model, guard_input=True, run_id="chat_" + uuid.uuid4().hex[:8])
        resp = p.gateway.complete(req)
        return {"answer": extract_json(resp.text).get("answer", resp.text), "model": resp.model, "fallback_from": resp.fallback_from,
                "usage": {"input_tokens": resp.input_tokens, "output_tokens": resp.output_tokens, "cost_usd": round(resp.cost_usd, 6)}}

    # ---- usage & admin ---------------------------------------------------------------------
    @app.get("/v1/usage/me")
    def usage_me(who: Principal = Depends(principal)):
        budget = float(p.gateway.limits["user_daily_budget_usd"])
        spent = p.gateway.ledger.spent_today(who.user_id)
        return {"user_id": who.user_id, "spent_today_usd": round(spent, 6), "daily_budget_usd": budget,
                "remaining_usd": round(max(0.0, budget - spent), 6)}

    @app.get("/v1/admin/dashboard-data")
    def admin_dashboard_data(days: int = 14, _: Principal = Depends(admin)):
        return dashboard_data(p, days=max(1, min(days, 90)))

    @app.post("/v1/admin/keys", status_code=201)
    def admin_create_key(body: KeyIn, _: Principal = Depends(admin)):
        try:
            return {"user_id": body.user_id, "role": body.role, "api_key": p.auth.create_key(body.user_id, body.role)}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None

    @app.delete("/v1/admin/users/{user_id}")
    def admin_offboard(user_id: str, who: Principal = Depends(admin)):
        return {"keys_revoked": p.auth.revoke_user(user_id), "memories_deleted": p.memory.forget_user(who, user_id)}

    @app.get("/dashboard", response_class=HTMLResponse)
    def dashboard():
        # The page is a static shell with no data in it; it asks for an admin key and calls the API.
        html = DASHBOARD_HTML.read_text(encoding="utf-8").replace("/*__DATA__*/null", "null")
        return HTMLResponse(html, headers={"Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"})

    return app
