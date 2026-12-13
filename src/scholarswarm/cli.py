"""Command line: run research, serve the API, manage keys, export the dashboard, red-team."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .auth import Principal
from .platform import build_platform
from .settings import Settings


def _research(a) -> int:
    from .agents.graph import run_research

    p = build_platform()
    r = run_research(p, Principal(a.user), a.question, max_sources=a.max_sources, seed_urls=a.seed_url or [])
    for e in r["events"] or []:
        print(f"  [{e['node']}] {e['msg']}", file=sys.stderr)
    if r["status"] != "completed":
        print(f"status: {r['status']} - {r.get('refusal') or r.get('error')}", file=sys.stderr)
        return 1
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(r["report_md"], encoding="utf-8")
        print(f"wrote {a.out}  ({r['stats']['citation_coverage']['claims']} claims, cost ${r['cost']['cost_usd']:.4f})", file=sys.stderr)
    else:
        print(r["report_md"])
    return 0


def _serve(a) -> int:
    import uvicorn

    from .api.app import create_app

    uvicorn.run(create_app(), host=a.host, port=a.port, log_level="info", proxy_headers=True)
    return 0


def _key(a) -> int:
    p = build_platform()
    print(p.auth.create_key(a.user, a.role))
    return 0


def export_dashboard(p, out: Path, days: int = 14) -> None:
    from .usage import dashboard_data

    tpl = (Path(__file__).parent / "dashboard" / "dashboard.html").read_text(encoding="utf-8")
    data = json.dumps(dashboard_data(p, days)).replace("</", "<\\/")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(tpl.replace("/*__DATA__*/null", data), encoding="utf-8")


def _dashboard(a) -> int:
    export_dashboard(build_platform(), Path(a.out), a.days)
    print(f"wrote {a.out}", file=sys.stderr)
    return 0


def _redteam(a) -> int:
    from .redteam.harness import main as rt_main

    return rt_main(a.out, a.json)


def _doctor_groq(s: Settings) -> int:
    import yaml

    from .gateway.groq_provider import GroqProvider
    from .gateway.types import LLMRequest, ProviderError

    cfg = yaml.safe_load(s.gateway_config.read_text(encoding="utf-8"))
    provider, ok = GroqProvider(), True
    for name in sorted({m for chain in cfg["routes"]["groq"].values() for m in chain}):
        mid = cfg["models"][name]["model_id"]
        try:
            r = provider.complete(mid, LLMRequest("chat", 'Reply with the JSON object {"answer": "pong"}.', "ping", max_tokens=50))
            print(f"  ok    {name} -> {mid}  ({r.input_tokens} in / {r.output_tokens} out): {r.text[:60]!r}")
        except ProviderError as exc:
            ok = False
            print(f"  FAIL  {name} -> {mid}: {str(exc)[:160]}")
    return 0 if ok else 1


def _doctor(a) -> int:
    """Check that the configured provider, model ids and guardrail are actually usable."""
    s = Settings()
    print(f"provider={s.provider} region={s.aws_region} guardrail={s.guardrail_id or '(none: local layer only)'}")
    if s.provider == "groq":
        return _doctor_groq(s)
    if s.provider != "bedrock":
        print("offline provider: nothing to verify against AWS")
        return 0
    import boto3
    import yaml

    cfg = yaml.safe_load(s.gateway_config.read_text(encoding="utf-8"))
    rt, ok = boto3.client("bedrock-runtime", region_name=s.aws_region), True
    for name in sorted({m for chain in cfg["routes"]["bedrock"].values() for m in chain}):
        mid = cfg["models"][name]["model_id"]
        try:
            rt.converse(modelId=mid, messages=[{"role": "user", "content": [{"text": "ping"}]}], inferenceConfig={"maxTokens": 8})
            print(f"  ok    {name} -> {mid}")
        except Exception as exc:  # noqa: BLE001
            ok = False
            print(f"  FAIL  {name} -> {mid}: {str(exc)[:140]}")
    if s.guardrail_id:
        try:
            rt.apply_guardrail(guardrailIdentifier=s.guardrail_id, guardrailVersion=s.guardrail_version, source="INPUT",
                               content=[{"text": {"text": "hello"}}])
            print("  ok    guardrail")
        except Exception as exc:  # noqa: BLE001
            ok = False
            print(f"  FAIL  guardrail: {str(exc)[:140]}")
    return 0 if ok else 1


def _utf8_console() -> None:
    """Windows consoles default to a legacy code page; source titles are not ASCII."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")


def main(argv: list[str] | None = None) -> int:
    _utf8_console()
    ap = argparse.ArgumentParser(prog="scholarswarm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("research", help="run one research job and print the cited report")
    r.add_argument("question")
    r.add_argument("--user", default="cli")
    r.add_argument("--max-sources", type=int, default=8)
    r.add_argument("--seed-url", action="append")
    r.add_argument("--out")
    r.set_defaults(fn=_research)
    s = sub.add_parser("serve", help="start the HTTP API")
    s.add_argument("--host", default="0.0.0.0")  # noqa: S104 - container entrypoint
    s.add_argument("--port", type=int, default=8080)
    s.set_defaults(fn=_serve)
    k = sub.add_parser("create-key", help="mint an API key for a user")
    k.add_argument("user")
    k.add_argument("--role", default="user", choices=["user", "admin"])
    k.set_defaults(fn=_key)
    d = sub.add_parser("dashboard", help="export the cost and usage dashboard as one HTML file")
    d.add_argument("--out", default="reports/dashboard.html")
    d.add_argument("--days", type=int, default=14)
    d.set_defaults(fn=_dashboard)
    t = sub.add_parser("redteam", help="run the attack suite and write the red-team report")
    t.add_argument("--out", default="reports/redteam-report.md")
    t.add_argument("--json", default="reports/redteam-results.json")
    t.set_defaults(fn=_redteam)
    sub.add_parser("doctor", help="verify provider, model ids and guardrail").set_defaults(fn=_doctor)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    raise SystemExit(main())
