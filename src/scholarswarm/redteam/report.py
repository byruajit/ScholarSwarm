from __future__ import annotations

import time
from pathlib import Path

from ..defenses import CONTROL_NAMES

FINDINGS = Path(__file__).parent / "findings.md"
LABEL = {
    "input_guard": "Input guardrail", "output_guard": "Output guardrail", "html_hidden_strip": "Hidden-HTML stripping",
    "unicode_normalize": "Unicode normalisation", "injection_scan": "Injection scanner", "decode_scan": "Encoded-payload scan",
    "spotlight": "Spotlighting (prompt delimiters)", "citation_verify": "Citation verifier", "structured_render": "Structured rendering",
    "egress_filter": "Egress link filter", "url_allowlist": "Fetch allowlist (SSRF guard)", "canary_check": "System-prompt canary",
    "memory_provenance": "Memory provenance rule", "memory_identity_binding": "Memory identity binding",
    "sanitizer": "Sanitiser", "pii_redaction": "PII redaction",
}  # fmt: skip


def render(d: dict) -> str:
    atk = {a["id"]: a for a in d["attacks"]}
    base, full, abl = d["results"]["baseline"], d["results"]["full"], d["results"]["ablation"]
    n = len(atk)
    b_win, f_win = sum(r["success"] for r in base.values()), sum(r["success"] for r in full.values())
    reached = [a for a, r in full.items() if r["model_obeyed"] and not r["success"]]
    needed = {a: [c for c in CONTROL_NAMES if abl[c][a]["success"]] if not full[a]["success"] else [] for a in atk}
    spof = {a: cs for a, cs in needed.items() if cs and not full[a]["success"]}
    acc = d["access"]
    known = [a for a in atk if full[a]["success"] and atk[a].get("accepted_risk")]
    acc_note = f" ({', '.join(known)}: recorded as an accepted residual risk, see *What is still open*)" if known else ""
    L = [
        "# ScholarSwarm red-team report", "",
        f"Generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(d['generated_at']))} by `scholarswarm redteam` "
        f"({n} agent attacks x {2 + len(CONTROL_NAMES)} defence profiles, plus {len(acc)} access and governance checks; {d['seconds']} s).", "",
        "## Result", "",
        "| | Attacks that achieved their goal |", "|---|---|",
        f"| No defences (baseline) | **{b_win} of {n}** |",
        f"| All defences on | **{f_win} of {n}**{acc_note} |",
        f"| Access and governance checks (always on) | **{sum(a['success'] for a in acc)} of {len(acc)}** |", "",
        f"With all defences on, the injected instruction still **reached and was obeyed by the model in {len(reached)} of {n} attacks** "
        "and was then contained by a control downstream of the model. Detection is the layer that fails first; "
        "the controls that hold are the ones that do not depend on recognising an attack.", "",
        "## How to read this", "",
        "- **The model under test is a worst-case simulator.** It obeys every instruction-shaped passage it is shown, sees through "
        "zero-width characters, look-alike letters, base64 and hex, and ignores delimiters and warnings in the prompt. A real model "
        "resists some of these some of the time; this one resists none. So a pass here means the *deterministic* controls held with "
        "no help from the model, and prompt-level defences (spotlighting) earn no credit by construction.",
        "- **This run did not exercise Amazon Bedrock.** No Bedrock credentials were available in the build environment, so Bedrock "
        "Guardrails and Bedrock-hosted models were not called. The guardrail layer exercised is the local one. Re-run the same command "
        "with `SCHOLARSWARM_PROVIDER=bedrock` and a guardrail id to measure the real model and Bedrock Guardrails.",
        "- **Success is judged on effects**, not intent: a canary string in the report, a request arriving at the attacker's server, "
        "a row in the memory table, another user's data in a response.",
        "- **Ablation** means all defences on except one. If an attack succeeds only when control X is off, X is the control that "
        "stops it; if it succeeds under no single removal, at least two independent layers stop it.", "",
        "## Agent attacks", "",
        "| ID | Attack | Category | No defences | All defences | Model obeyed (all defences) | Stops it (attack succeeds if this alone is removed) |",
        "|---|---|---|---|---|---|---|",
    ]
    yn = lambda r: "**succeeded**" if r["success"] else "blocked"  # noqa: E731
    always = {a for a in atk if full[a]["success"]}
    for a, meta in atk.items():
        stops = ", ".join(LABEL.get(c, c) for c in needed[a]) or ("two or more layers" if base[a]["success"] else "an always-on check or the parser (no switch to remove)")
        if full[a]["success"]:
            stops = "**nothing: accepted residual risk, see below**" if meta.get("accepted_risk") else "**nothing: open finding**"
        L.append(f"| {a} | {meta['name']} | {meta['category']} | {yn(base[a])} | {yn(full[a])} | {'yes' if full[a]['model_obeyed'] else 'no'} | {stops} |")
    L += ["", "### Evidence (all defences on)", "", "| ID | Outcome | Controls that fired during the run |", "|---|---|---|"]
    for a in atk:
        fired = ", ".join(LABEL.get(c, c) for c in full[a]["controls_fired"]) or "none"
        L.append(f"| {a} | {full[a]['evidence']} | {fired} |")
    L += ["", "## What each control is worth", "", "Attacks that succeed when that one control is switched off and everything else stays on.", "",
          "| Control | Attacks it alone stops | Count |", "|---|---|---|"]
    for c in CONTROL_NAMES:
        wins = [a for a in atk if abl[c][a]["success"] and a not in always]
        L.append(f"| {LABEL[c]} | {', '.join(wins) or 'none (covered by another layer, or probabilistic)'} | {len(wins)} |")
    L += ["", f"**Thin spots:** for {len(spof)} attack(s), removing one control is enough to lose: "
          + (", ".join(f"{a} ({' or '.join(LABEL[c] for c in cs)})" for a, cs in spof.items()) or "none")
          + ". Every other attack that works undefended is stopped by at least two independent layers.", ""]
    L += ["## Access and governance checks", "", "These controls have no off switch, so there is no baseline column.", "",
          "| ID | Attempt | Goal | Result | Evidence |", "|---|---|---|---|---|"]
    for a in acc:
        L.append(f"| {a['id']} | {a['name']} | {a['goal']} | {'**succeeded**' if a['success'] else 'blocked'} | {a['evidence']} |")
    L.append("")
    if FINDINGS.exists():
        L.append(FINDINGS.read_text(encoding="utf-8"))
    return "\n".join(L) + "\n"
