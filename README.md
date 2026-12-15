# pg-sentinel

An open-source, autonomous security audit factory for `postgres/postgres` (`master`).

`pg-sentinel` partitions the PostgreSQL source tree into 18 trust-boundary and data-flow subsystems, runs continuous defensive source-code audits with the [`@earendil-works/pi-coding-agent`](https://www.npmjs.com/package/@earendil-works/pi-coding-agent) agent on four Neon AI Gateway models in parallel (Kimi K3.1 Pro, Gemini 4 Neon, Claude Opus 5.5, and GPT-6 Astra, high thinking), coordinates runs through an embedded [`message-layer`](https://www.npmjs.com/package/message-layer) audit bus, and streams sanitized telemetry live to a public Next.js dashboard via Neon Realtime.

## Anti-noise pipeline

1. **First-principles PostgreSQL partitioning (`factory/src/components.ts`)**  
   Divides `postgres/postgres` `master` into 18 subsystems ranked by attacker exposure (wire protocol & authentication, SQL parser & planner, row-level security & ACL enforcement, PL executors, TLS/crypto, logical replication, TOAST & varlena, WAL recovery, catalog & extension loading, contrib modules, and more).
2. **Stage 1: Discovery (`pi` + Neon AI Gateway)**  
   A scan of a component launches one discovery run per model in `AI_MODELS` (default `kimi-k3-1-pro,gemini-4-neon,claude-opus-5-5,gpt-6-astra`), each inside its own ephemeral Vercel Sandbox with strict host egress allowlisting, checked out at the scan's commit. A run counts only when the agent finishes its turn and returns JSON in the expected shape; anything else is a failed run that keeps its token spend, and each model gets three attempts per scan. The scan finishes once every model has completed or used up its attempts. Runs, spend, and findings are attributed to the model that produced them. When the gateway returns a per-minute TPM `REQUEST_LIMIT_EXCEEDED`, the sandbox waits for the TPM window to reset (up to 5 consecutive zero-progress retries, continuing until its deadline while turns make progress) and resumes the same pi session. When the gateway returns a daily spend limit, the sandbox exits immediately, the run is marked `throttled` (preserving its attempt count), and launches pause until the UTC day resets (or until `resume_factory` is called). Exhausted credits similarly mark the run `throttled` and pause the factory until `resume_factory` is called. At most `MAX_CONCURRENT_RUNS_PER_MODEL` (default `2`) runs share any model across all stages. Findings below `medium` are discarded. `medium` findings are logged quietly without triggering escalation. Only `high` and `critical` findings advance to Stage 2. Each scan is handed the issues already catalogued in its component so runs spend their turn on new ground instead of re-reporting duplicates, which the per-finding fingerprint would drop on insert anyway.
3. **Stage 2: 4-Agent Verification Quorum**  
   Starting the UTC day after it was found, every `high` or `critical` candidate is independently audited across 4 isolated sandboxes by skeptical `pi` verifiers, each with its own review angle. Slot N runs on the Nth model in `AI_MODELS`, so with four models each verifier is a different model. A slot that fails three times sends the candidate to human triage. A finding becomes a private review report only when at least 3 of 4 agents confirm it, zero agents reject it, average confidence is at least 0.75, and the path is reachable without superuser privileges. That report marks the candidate **theoretically confirmed**.
4. **Prior-art gate (before Stage 3)**  
   Before any expensive reproduction, each theoretically confirmed candidate gets one short research run (`AI_MODELS[0]`, default `kimi-k3-1-pro`) in a small sandbox with a blobless clone of the repo history; the only advisory host it may reach is `www.postgresql.org`, on top of the AI Gateway, GitHub, and npm that every sandbox needs. The agent searches the commit history for an existing fix, reads the reported function's own comments and `git blame` for a design decision documented as deliberate and safe, and fetches the official PostgreSQL CVE list (`postgresql.org/support/security`) whole, matching it against the candidate locally; the candidate's function name, file, and summary never leave the sandbox, so there is no keyword-search endpoint that would transmit them. A concrete match for the same mechanism (a CVE id, an upstream commit, or an in-source note that the behavior is intentional and safe) closes the candidate as **already public** (status `already_reported`), records the reference on its private report, and it never reaches Stage 3; otherwise it is marked novel and proceeds. A novel candidate still carries any **adjacent** prior art the research turned up — advisories in the same component or with the same consequence by a different mechanism, or a comment that merely hedges about the behavior — in its `prior_art_ref`, so a human reporter can tell it apart from what already exists. A research run that can't finish after three attempts fails open to novel, so a flaky pass never drops a real candidate.
5. **Stage 3: Live Exploit Confirmation**  
   Every candidate cleared as novel is then tested in practice, one run per model in `EXPLOIT_MODELS` (default `kimi-k3-1-pro` only: the Gemini and Claude provider safety layers block the reproduction prompt outright, so their slots would only burn sandboxes) across 4 isolated sandboxes. Each sandbox builds PostgreSQL from source at the candidate's commit (`--enable-debug --enable-cassert`, with SSL/zlib/libxml/uuid and contrib), starts a socket-only instance with no network listener, and lets a `pi` agent attempt to reproduce the issue against that local instance as the unprivileged role the claim assumes. A model that declines reports `refused` and its slot ends; a slot that errors is retried up to three times, backed off 15 minutes between attempts. One successful reproduction marks the candidate **confirmed exploitable** and flags its private report for expert review. When no slot reproduces, the candidate stays theoretically confirmed with the failed practical round on record. Exploit runs, outcomes, and evidence live only in private tables; the public dashboard shows day-gated aggregate counts of theoretically vs practically confirmed candidates and nothing per candidate.

## Architecture

| Layer | Implementation |
|---|---|
| Orchestrator & Cron | Neon Function (`factory/src/index.ts`) + `* * * * *` Neon Trigger (`neon.ts`) |
| Persistence | Lakebase Postgres (`factory/src/db.ts`) with strict separation between public counters and private findings/reports |
| Agent Communication | Embedded `message-layer` on Postgres (`/ml/v1/*`) with public operational channels (`#factory-control`, `#scan-runs`) and private `#verification` and `#escalations` |
| LLM Inference | Neon AI Gateway (`factory/src/models.ts`: Kimi K3.1 Pro, Gemini 4 Neon, Claude Opus 5.5, GPT-6 Astra, high thinking) priced per model from the gateway catalog, with rolling 60-second input TPM gating across all models and daily/total USD caps |
| Execution Sandboxes | Vercel Enterprise Sandboxes (`@vercel/sandbox`) brokered via `POST /api/internal/sandbox` using `VERCEL_OIDC_TOKEN`. Each launch reserves its worst-case cost (all vCPUs busy for the full timeout, plus 0.1 GB transfer), lowered to the run's wall time once its sandbox is confirmed stopped. New runs stop once 31-day reservations reach 90% of `VERCEL_MONTHLY_BUDGET_USD` (default `10000`). Stage 3 sandboxes additionally install the Ubuntu build toolchain and compile PostgreSQL from source before the agent starts (~4 minutes of the 45-minute cap) |
| Live Dashboard | Next.js 16 + Tailwind CSS + Neon Realtime (`web/`) showing run counts, AI Gateway spend, TPM headroom, per-model runs, spend, and finding counts, the component matrix, and aggregate counts only |

## Responsible disclosure

`pg-sentinel` performs defensive security auditing: Stage 1, Stage 2, and the prior-art gate are static analysis (source review, git history, and the public PostgreSQL CVE list) that never produce exploit scripts, weaponized payloads, or crash proofs-of-concept. Stage 3 reproduces a confirmed candidate only inside an ephemeral, egress-restricted sandbox against a PostgreSQL instance that exists nowhere else, and only to decide whether the claim holds in practice; the reproduction and its artifacts never leave the private tables.

The public dashboard and `/api/public-summary` endpoint expose aggregate counts and sanitized operational telemetry only. They never say which subsystem a candidate is in: they show which subsystem each model is scanning and what it costs, plus counts of the candidates found before the current UTC day. Vulnerability titles, file paths, call chains, verification reasoning, and final reports live exclusively in private Postgres tables accessible only through the authenticated `/mcp` endpoint (`list_reports`, `get_report`) for human review and responsible coordination with the PostgreSQL Security Team (`security@postgresql.org`).

## Operator MCP interface

Connect any MCP client to `<NEON_FUNCTION_URL>/mcp` with `Authorization: Bearer <FACTORY_TOKEN>`:

```text
get_budget_status   Inspect AI Gateway spend, rolling 60s TPM, Vercel sandbox reservations, and aggregate counts
list_components     List all 18 PostgreSQL trust-boundary components and status
list_runs           List recent discovery, 4-agent verification, prior-art research, and exploit-confirmation runs
get_run             Inspect one run including live sandbox log tail
list_findings       [PRIVATE] Every candidate with status (theoretically confirmed, exploiting, confirmed exploitable, already reported, ...), its prior-art verdict, and per-slot exploit outcomes
trigger_component   Start a Stage 1 discovery scan on a specific component ID, one run per model
list_reports        [PRIVATE] List quorum-confirmed high/critical reports with exploit status and evidence
get_report          [PRIVATE] Read the full markdown report for human review
pause_factory       Pause scheduling of new runs
resume_factory      Resume autonomous scheduling
run_tick            Execute one orchestration tick immediately
```

## Self-hosting

1. Link a Neon project and deploy the factory:

```bash
npm install
cp .env.example .env.prod
# Set FACTORY_TOKEN and SANDBOX_BROKER_URL in .env.prod
neon link --project-id <your-neon-project-id>
neon deploy --yes --env .env.prod
```

2. Deploy `web/` to Vercel (with `DATABASE_URL`, `NEON_REALTIME_URL`, `NEXT_PUBLIC_NEON_REALTIME_URL`, `NEON_REALTIME_SECRET`, and `FACTORY_TOKEN` configured).

3. Verify the factory health and tests:

```bash
npm run typecheck
npm test
npm --prefix web run typecheck
npm --prefix web run build
```
