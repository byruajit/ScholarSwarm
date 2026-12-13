"""Aggregations over the usage ledger and guardrail events for the cost-and-usage dashboard."""

from __future__ import annotations

import time
from datetime import UTC, datetime

from .gateway.controls import day_start
from .platform import Platform


def _pct(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    values = sorted(values)
    return values[min(len(values) - 1, int(round(q * (len(values) - 1))))]


def dashboard_data(p: Platform, days: int = 14) -> dict:
    db, since = p.db, day_start() - (days - 1) * 86400
    ok = "status IN ('ok','guardrail_output')"
    tot = db.query(f"SELECT COALESCE(SUM(cost_usd),0) c, COALESCE(SUM(input_tokens),0) i, COALESCE(SUM(output_tokens),0) o,"
                   f" COUNT(*) n, COUNT(DISTINCT user_id) u, COUNT(DISTINCT run_id) r FROM usage WHERE ts>=? AND {ok}", (since,))[0]
    by_day_model: dict[str, dict[str, float]] = {}
    for r in db.query(f"SELECT date(ts,'unixepoch') d, model, SUM(cost_usd) c FROM usage WHERE ts>=? AND {ok} GROUP BY d, model", (since,)):
        by_day_model.setdefault(r["d"], {})[r["model"]] = round(r["c"], 6)
    day_list = [datetime.fromtimestamp(since + i * 86400, UTC).strftime("%Y-%m-%d") for i in range(days)]
    by_model = [dict(r) for r in db.query(
        f"SELECT model, COUNT(*) calls, SUM(input_tokens) input_tokens, SUM(output_tokens) output_tokens, ROUND(SUM(cost_usd),6) cost_usd,"
        f" ROUND(AVG(latency_ms),1) avg_latency_ms FROM usage WHERE ts>=? AND {ok} GROUP BY model ORDER BY cost_usd DESC", (since,))]
    for m in by_model:
        lat = [r[0] for r in db.query(f"SELECT latency_ms FROM usage WHERE ts>=? AND {ok} AND model=?", (since, m["model"]))]
        m["p50_latency_ms"], m["p95_latency_ms"] = round(_pct(lat, 0.5), 1), round(_pct(lat, 0.95), 1)
    by_task = [dict(r) for r in db.query(
        f"SELECT task, COUNT(*) calls, SUM(input_tokens) input_tokens, SUM(output_tokens) output_tokens, ROUND(SUM(cost_usd),6) cost_usd"
        f" FROM usage WHERE ts>=? AND {ok} GROUP BY task ORDER BY cost_usd DESC", (since,))]
    budget = float(p.gateway.limits["user_daily_budget_usd"])
    by_user = []
    for r in db.query(f"SELECT user_id, COUNT(*) calls, COUNT(DISTINCT run_id) runs, ROUND(SUM(cost_usd),6) cost_usd FROM usage"
                      f" WHERE ts>=? AND {ok} GROUP BY user_id ORDER BY cost_usd DESC LIMIT 25", (since,)):
        today = p.gateway.ledger.spent_today(r["user_id"])
        by_user.append({**dict(r), "spent_today_usd": round(today, 6), "daily_budget_usd": budget,
                        "budget_used_pct": round(100 * today / budget, 1) if budget else 0})
    outcomes = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM usage WHERE ts>=? GROUP BY status", (since,))}
    fallbacks = [dict(r) for r in db.query(
        "SELECT fallback_from, model fallback_to, COUNT(*) n FROM usage WHERE ts>=? AND fallback_from IS NOT NULL GROUP BY fallback_from, model", (since,))]
    guard = [dict(r) for r in db.query(
        "SELECT stage, action, policy, COUNT(*) n FROM guardrail_events WHERE ts>=? GROUP BY stage, action, policy ORDER BY n DESC", (since,))]
    runs = [dict(r) for r in db.query(
        "SELECT r.run_id, r.user_id, r.status, r.created_at, ROUND(COALESCE(r.finished_at,r.created_at)-r.created_at,1) seconds,"
        " substr(r.question,1,90) question, COALESCE((SELECT ROUND(SUM(cost_usd),6) FROM usage u WHERE u.run_id=r.run_id),0) cost_usd,"
        " COALESCE((SELECT COUNT(*) FROM usage u WHERE u.run_id=r.run_id),0) calls"
        " FROM runs r WHERE r.created_at>=? ORDER BY r.created_at DESC LIMIT 20", (since,))]
    run_status = {r["status"]: r["n"] for r in db.query("SELECT status, COUNT(*) n FROM runs WHERE created_at>=? GROUP BY status", (since,))}
    return {
        "generated_at": time.time(), "days": days, "provider": p.mode, "simulated_cost": p.mode == "offline",
        "guardrail_engines": p.guard.engines,
        "totals": {"cost_usd": round(tot["c"], 6), "input_tokens": tot["i"], "output_tokens": tot["o"], "calls": tot["n"],
                   "users": tot["u"], "runs": tot["r"], "cost_per_run_usd": round(tot["c"] / tot["r"], 6) if tot["r"] else 0,
                   "spent_today_usd": round(p.gateway.ledger.spent_today(), 6),
                   "global_daily_budget_usd": float(p.gateway.limits["global_daily_budget_usd"])},
        "day_list": day_list, "cost_by_day_model": by_day_model, "by_model": by_model, "by_task": by_task, "by_user": by_user,
        "outcomes": outcomes, "fallbacks": fallbacks, "guardrail_events": guard, "runs": runs, "run_status": run_status,
        "open_circuits": p.gateway.breaker.state(),
    }
