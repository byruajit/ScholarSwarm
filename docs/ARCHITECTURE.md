# Architecture notes

## Trust boundaries

| Material | Trust | Treatment |
|---|---|---|
| System prompts, gateway policy | Trusted | Code and config |
| The user's question | The user's own authority, but screened | Input guardrail; PII redacted before any model or store sees it |
| Web pages, PDFs, search results | Untrusted | Sanitised; fenced in prompts; can never trigger a side effect directly |
| Model output | Untrusted | Parsed as data; every side effect it proposes passes a control |
| Stored memories | Untrusted when replayed | Screened on write; passed to the model as an untrusted block |

The rule that organises the design: **model output proposes, code disposes.** A model can suggest a
follow-up link, a memory, a citation or a lookup. Each suggestion lands in a sink with its own check:

| Model proposes | Sink | Check that does not depend on the model |
|---|---|---|
| A claim with a citation | Report | Verbatim, sentence-aligned quote in the stored source; support; relevance |
| A link in the output | Report | Egress filter: only URLs of cited sources; no images |
| A URL to fetch | Fetcher | Host allowlist, https only, no private addresses, redirects re-validated |
| A memory to store | Memory store | Provenance must be the user; no instruction-like text; PII redacted |
| Whose memory to read | Memory store | Scope comes from the authenticated principal |
| Which model to use | Gateway | Route table; pinning is an admin permission |

## Why the offline provider obeys everything

A real model resists many injections, which makes it a poor instrument for testing the platform: a pass
could be the model's doing. The offline provider obeys any instruction it can read, including through
encodings, and ignores delimiters. Passing against it shows the deterministic controls hold alone. The
price is that it says nothing about how a real model behaves; that needs a run on Bedrock.

## Request path through the gateway

`policy → input guardrail → user rate limit → user budget → platform budget → for each model in the route:
circuit open? → model rate limit → call (retry transient errors) → output guardrail → ledger`.

Budget is checked before a call, so a user can exceed it by at most one call. Output blocked by a
guardrail is still charged, because the tokens were consumed.

## State and scale

One SQLite file (WAL) holds the ledger, memory, API-key hashes, runs and guardrail events; LangGraph
checkpoints go to a second file. Rate-limit buckets and circuit state are in process memory.

That is a deliberate fit for **one service instance**, and the deployment in `infra/terraform` runs one
task. To run several:

- move the tables to Postgres (the SQL is plain; `db.py` is the only module that opens a connection),
- move rate-limit buckets and circuit state to Redis,
- use LangGraph's Postgres checkpointer,
- run research jobs from a queue instead of the in-process thread pool.

Until then, research jobs in flight are lost on restart (their status stays `running`; clients should
treat a run older than 15 minutes as failed).

## Known limits

- Reports from the offline engine are quotation digests. The Bedrock path generates prose claims, each
  still bound to a verified quote.
- Search quality depends on the three back-ends. Wikipedia and arXiv rate-limit shared IP addresses; the
  search step tolerates a failing back-end and says so in the run's event log.
- The local PII detector is pattern-based (emails, phones, SSN, cards, IBAN, Aadhaar, PAN, IPs, keys).
  It does not detect names or addresses; Bedrock Guardrails does.
- Sentences that discuss prompt injection in the imperative can be removed as false positives.
- API keys are static bearer tokens. For production single sign-on, put the service behind an identity-aware
  proxy and map the verified identity to a `Principal`; nothing else changes.
- The red-team report lists what remains open, including one accepted residual risk (X03).
