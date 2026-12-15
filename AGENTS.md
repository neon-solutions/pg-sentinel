# AGENTS.md — pg-sentinel

## Repository layout

- `neon.ts` — Neon project declaration (Lakebase Postgres, Neon AI Gateway, Neon Realtime, `factory` Neon Function, `* * * * *` cron Trigger).
- `factory/` — Neon Function orchestrator (`src/index.ts`, `src/pipeline.ts`, `src/budget.ts`, `src/components.ts`, `src/db.ts`, `src/messaging.ts`, `src/sandbox.ts`, `src/pi-run.ts`, `src/models.ts`, `src/scan-plan.ts`, `src/prompts.ts`, `src/mcp.ts`) and Vitest suite (`tests/`). Pipeline stages: discovery (Stage 1), verification quorum (Stage 2), prior-art research against public CVEs and the fix history (gate before Stage 3), live exploit confirmation in a source-built sandbox (Stage 3). Discovery scans are also fed the component's already-catalogued findings so they don't rediscover known issues.
- `web/` — Next.js 16 dashboard using `@neon/realtime` + `@neon/realtime-react`, plus the authenticated Vercel Sandbox OIDC broker (`src/app/api/internal/sandbox/route.ts`).

## Hard invariants

1. **Responsible disclosure:** `web/` and `/api/public-summary` must NEVER query or expose `findings`, `verification_votes`, `security_reports`, `audit_runs.error` (it holds model output), or the private `#escalations` channel. Public views read only `factory_settings`, `pg_components`, `audit_runs`, `public_findings_ledger`, `token_ledger`, and `factory_feed`. Public data must also never tie a candidate to a subsystem: public queries of `audit_runs` cover the discovery stage only, a subsystem never shows as `verifying`, `public_findings_ledger` has no `component_id`, verification and public finding counts include only candidates found before the current UTC day (`FOUND_BEFORE_TODAY` in `factory/src/db.ts`), and the `#verification` channel isn't mirrored to `factory_feed`. The same rules bind Stage 3 and the prior-art gate: `exploit_results`, `audit_runs` with stage `exploitation` or `prior_art`, and `findings.prior_art`/`prior_art_ref` never appear in public queries (every public `audit_runs` query filters `stage = 'discovery'`), exploitation and prior-art events post only to the private `#verification` and `#escalations` channels, and the public counts bucket `exploiting`/`confirmed_exploitable` candidates into the theoretically confirmed count so no bucket flickers when a round starts. The one public prior-art signal is the day-gated `already_reported` count in `public_findings_ledger`, which carries no subsystem.
2. **Defensive auditing only:** Discovery and verification prompts in `factory/src/prompts.ts` must strictly prohibit exploit script generation, weaponized payloads, and crash PoCs. The Stage 3 prompt (`buildExploitPrompt`) is the one exception, and it confines reproduction to the sandbox-local PostgreSQL instance it builds at the candidate's commit: socket-only, `listen_addresses=''`, ephemeral, with host egress allowlisting. Exploit methods and evidence live only in `exploit_results` and `security_reports.exploit_evidence`, both private.
3. **AI Gateway TPM and spend caps:** Never bypass `evaluateLaunchGate()` in `factory/src/budget.ts`; every launch path (cron tick and `trigger_component`) goes through it. Verified Neon AI Gateway per-model input limit is 600,000 TPM; keep the launch ceiling safely below that cap and bound per-model concurrency with `MAX_CONCURRENT_RUNS_PER_MODEL` (default `2`). Daily spend limit and low-credit errors from the gateway are marked `throttled` rather than `failed`, halt new launches (`gateway_limited_until` / auto-pause), and do not burn `MAX_RUN_ATTEMPTS`. Every `createRun` records `sandbox_cost_ceiling_usd` from `sandboxCostCeilingUsd()` before the sandbox starts, so the Vercel budget gate counts launches that fail midway. The sandbox broker rejects shapes above 4 vCPUs or 45 minutes; raising `DISCOVERY_SANDBOX`, `VERIFICATION_SANDBOX`, or `EXPLOIT_SANDBOX` past that needs a matching broker change.
4. **No secrets in logs or git:** Never commit `.neon`, `.env*`, `.vercel`, or lockfile entries pointing at private npm proxies.

## Verification commands

```bash
npm run typecheck && npm test
npm --prefix web run typecheck && npm --prefix web run build
```
