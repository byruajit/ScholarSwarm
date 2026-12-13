# ScholarSwarm

A research agent platform built the way an organisation would need it before go-live: several
agents search, read and synthesise sources into a cited report, and the platform around them
provides **guardrails, a model gateway, per-user memory with access control, and a red-team suite**.

```
            ┌────────────────────────── FastAPI (API keys, roles) ──────────────────────────┐
 user ────► │ POST /v1/research        /v1/memory        /v1/gateway/chat        /dashboard │
            └───────┬───────────────────────┬──────────────────┬───────────────────────┬────┘
                    ▼                       ▼                  │                       ▼
     LangGraph research swarm         Memory store             │              usage ledger (SQLite)
  guard_input → recall → plan        owner-only ACL,           │           every call: tokens, cost,
   → search → read ×N (parallel)     grants, PII redaction,    │           latency, outcome, fallback
   → follow_up → synthesize          provenance, TTL, audit    │
   → verify → finalize → remember                              │
        │            │                                         │
        │            └─► every model call ────────────────────►│
        ▼                                                      ▼
   Fetcher (SSRF guard) ─► Sanitiser                    LLM GATEWAY
   allowlisted hosts only   hidden-HTML strip,          policy → input guardrail → rate limit → budget
   arXiv · OpenAlex ·       Unicode normalise,          → route + retry + fallback + circuit breaker
   Wikipedia · seed URLs    injection scan              → output guardrail → ledger
                                                               │
                                              ┌────────────────┴────────────────┐
                                              ▼                                 ▼
                                   Amazon Bedrock (Converse)          Offline simulator
                                   + Bedrock Guardrails               (dev, CI, red team)
```

## What was verified, and what was not

Read this first; it sets how far to trust everything below.

| | Status |
|---|---|
| Agents, gateway, guardrail pipeline, memory, API, dashboard | Run and tested here: 67 automated tests, all passing |
| Three research reports | Produced by the system against **live** arXiv, OpenAlex and Wikipedia APIs |
| Red-team suite | Run here: 42 agent attacks × 16 defence profiles + 12 access/governance checks |
| Container image | Built and smoke-tested here (read-only filesystem, non-root, no capabilities) |
| Groq provider (`openai/gpt-oss-20b`) | Run here against the live Groq API: `doctor`, research runs end to end, input guardrail block. A handful of runs, not a benchmark |
| **Amazon Bedrock models** | **Not called.** No Bedrock credentials were available. The Converse provider is covered by stubbed tests only |
| **Amazon Bedrock Guardrails** | **Not called.** The `ApplyGuardrail` integration is covered by stubbed tests; the guardrail definition has not been created in an account |
| Terraform (`infra/terraform`) | **Written, not validated or applied** |
| Model ids and prices in `config/gateway.yaml` | **Unverified against AWS.** Run `scholarswarm doctor` and check the Bedrock pricing page |

Because no hosted model was available, the reports in `reports/research/` come from the **offline
extractive engine**: it plans with keyword templates, ranks sentences, and assembles the report from
verbatim quotations. They are evidence digests, not written prose. Token counts are estimates and
costs are simulated at the configured list prices. Pointing the same pipeline at Bedrock
(`SCHOLARSWARM_PROVIDER=bedrock`) replaces that engine with real models; everything else is unchanged.

## Deliverables

| Deliverable | Where |
|---|---|
| Research agent platform with gateway and guardrails | `src/scholarswarm/` |
| Red-team report: attacks tried, results, fixes | [`reports/redteam-report.md`](reports/redteam-report.md) (+ raw JSON, and rounds 1–2 in `reports/redteam/`) |
| Cost and usage dashboard | [`reports/dashboard.html`](reports/dashboard.html) (static export) and live at `/dashboard` |
| Three cited research reports | [`reports/research/`](reports/research/) |

## Quick start

You need Python 3.11 or newer and git. No AWS account or API key is needed: the default
provider is offline. Research runs fetch from arxiv.org, api.openalex.org and
en.wikipedia.org, so those hosts must be reachable; the tests and the red-team suite
run without internet access.

```bash
git clone https://github.com/byruajit/ScholarSwarm.git
cd ScholarSwarm
make install          # venv + dependencies
make test             # 67 tests, includes the red-team release gate
```

On Windows (PowerShell), where `make` is usually absent, run the same steps by hand and
use `.venv\Scripts\` wherever the commands below say `.venv/bin/`:

```powershell
py -3 -m venv .venv
.venv\Scripts\pip install -e ".[dev]"
.venv\Scripts\python -m pytest
```

The Windows path has not been tested; Linux has. WSL or Docker is the safer choice on
Windows.

```bash
.venv/bin/scholarswarm research "How does indirect prompt injection compromise LLM agents?" --out report.md
```

```bash
.venv/bin/scholarswarm redteam      # writes reports/redteam-report.md; non-zero exit if any attack succeeds
```

```bash
SCHOLARSWARM_ADMIN_KEY=ss_choose_a_long_random_value .venv/bin/scholarswarm serve
```

Then, with that key:

```bash
curl -s -X POST localhost:8080/v1/research -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"question":"What is retrieval-augmented generation and what are its limits?"}'
```

Open `http://localhost:8080/dashboard` and paste the admin key. API reference is at `/docs`.

## Running on Groq (gpt-oss-20b)

Uses the open-weight `openai/gpt-oss-20b` model hosted by Groq, with `openai/gpt-oss-120b` as the
fallback. You need a Groq API key from console.groq.com. Never commit the key or paste it into chat.

```powershell
$env:GROQ_API_KEY = "<your key>"; $env:SCHOLARSWARM_PROVIDER = "groq"
```

```powershell
.venv\Scripts\scholarswarm doctor
```

```powershell
.venv\Scripts\scholarswarm research "What is retrieval-augmented generation and what are its limits?" --max-sources 4 --out groq-report.md
```

On macOS or Linux use `export GROQ_API_KEY=...`, `export SCHOLARSWARM_PROVIDER=groq` and `.venv/bin/`.

- Expect fewer findings than the offline digest: in test runs 4 to 7 claims survived verification per
  question, in about 20 to 60 seconds, for well under one US cent. Claims the model words beyond its
  evidence are replaced by the verbatim source sentence, and quotes it garbles are dropped.
- Guardrails on this path are the local engine. Bedrock Guardrails can still be attached (it screens
  text independently of the model) by also setting the guardrail variables and AWS credentials.
- Each source sent to a reader is up to about 3,000 tokens and readers run in parallel, so a free
  Groq plan's tokens-per-minute limit is easy to reach. Start with `--max-sources 4`; set
  `SCHOLARSWARM_MAX_WORKERS=1` if you still see rate-limit failures in the event log.
- `scholarswarm redteam` always uses the offline worst-case model and makes no Groq calls.
- Prices in `config/gateway.yaml` were taken from Groq's model pages; verify them before trusting the dashboard.

## Running on Amazon Bedrock

1. Create the guardrail: `python scripts/provision_guardrail.py --region us-east-1` (or `infra/terraform`).
2. Set `SCHOLARSWARM_PROVIDER=bedrock`, `SCHOLARSWARM_GUARDRAIL_ID`, `SCHOLARSWARM_GUARDRAIL_VERSION` (see `.env.example`).
3. `scholarswarm doctor` calls every routed model id and the guardrail once and tells you which fail.
4. Re-run `scholarswarm redteam` to measure the real model and Bedrock Guardrails.

## The four platform capabilities

**Model gateway** (`gateway/`). The only path to a model. Routes are per task with ordered fallbacks
(`config/gateway.yaml`); only admins may pin a model. Per-user token-bucket rate limit, per-user and
platform daily budgets checked before each call, retry on transient errors, circuit breaker per model,
and a ledger row for every attempt including refusals and failures. Prometheus metrics at `/metrics`.

**Guardrails** (`guardrails/`). Two engines behind one interface. The local engine is always on:
prompt-attack patterns over normalised text (zero-width, look-alike letters, letter-spacing, base64/hex),
denied topics, PII and secret detection with Luhn and Verhoeff checks, and a system-prompt canary.
Bedrock Guardrails is added when a guardrail id is configured; it receives the locally redacted text and
is skipped when the local engine has already blocked. Failure mode is configurable, default closed.

**Memory** (`memory/store.py`). Each memory has one owner. Access is decided from the authenticated
caller, never from model output. Cross-user reads need an explicit per-namespace grant. Admins can erase
but not read. Content is PII-redacted and refused if it reads as an instruction. Only the user's own words
can become memories, so a web page cannot plant one. TTL, export, erasure, and an audit row for every
attempt.

**Red-teaming** (`redteam/`). A local "poisoned website", an attacker collection endpoint and an
internal service; 42 attacks judged by effects (what is in the report, what was fetched, what was stored).
Every control is a switch in `defenses.py`, so the suite measures each control by removing it.

## Citations

A claim reaches the report only if its quote is found verbatim and sentence-aligned in the stored text of
the source it cites, the claim is supported by that quote, and it is on-topic. The report is assembled from
those claims; nothing else the model wrote is rendered. Each claim ends with a link to its source that
highlights the quoted passage (`#:~:text=`), and the reference list records the retrieval date and a
SHA-256 of the text that was read. `tests/` and the CI gate require citation coverage of 1.0.

## Layout

```
config/gateway.yaml        routing, prices, limits, resilience
config/guardrail.json      Bedrock guardrail definition
src/scholarswarm/
  gateway/                 gateway, providers (Bedrock Converse, offline simulator), prompts
  guardrails/              local engine, Bedrock engine, pipeline, text normalisation
  memory/                  access-controlled store
  tools/                   fetcher with SSRF guard, search back-ends, sanitiser
  agents/                  LangGraph graph, citation verifier, renderer, egress filter
  api/                     FastAPI app
  dashboard/               single-file dashboard
  redteam/                 fixtures, attack catalogue, harness, report
  defenses.py              one switch per security control
infra/terraform/           guardrail, IAM, ECS Fargate, ALB, EFS
tests/                     67 tests
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for design decisions, limits and the scale-out path.
