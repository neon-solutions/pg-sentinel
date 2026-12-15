import { attachDatabasePool } from "@neon/functions";
import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { PG_COMPONENTS, type PostgresComponent } from "./components.ts";
import type { ScanRun } from "./scan-plan.ts";
import { getEnv } from "./env.ts";
import { MODELS } from "./models.ts";

let sharedPool: Pool | undefined;
let schemaReady: Promise<void> | undefined;

export function getPool(): Pool {
  if (!sharedPool) {
    const env = getEnv();
    sharedPool = new Pool({
      connectionString: env.DATABASE_URL,
      max: 5,
      connectionTimeoutMillis: 10_000,
      query_timeout: 15_000,
    });
    attachDatabasePool(sharedPool);
  }
  return sharedPool;
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS factory_settings (
  id integer PRIMARY KEY CHECK (id = 1),
  paused boolean NOT NULL DEFAULT false,
  target_repo text NOT NULL DEFAULT 'postgres/postgres',
  target_branch text NOT NULL DEFAULT 'master',
  last_commit_sha text,
  model text NOT NULL DEFAULT 'gemini-4-neon',
  thinking_level text NOT NULL DEFAULT 'high',
  daily_budget_usd numeric(12,4) NOT NULL DEFAULT 500,
  total_budget_usd numeric(12,4) NOT NULL DEFAULT 50000,
  tpm_input_ceiling integer NOT NULL DEFAULT 450000,
  last_tick_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS pg_components (
  id text PRIMARY KEY,
  name text NOT NULL,
  layer text NOT NULL,
  priority integer NOT NULL,
  paths jsonb NOT NULL DEFAULT '[]',
  trust_boundary text NOT NULL,
  status text NOT NULL DEFAULT 'queued',
  last_commit_sha text,
  last_scanned_at timestamptz,
  runs_count integer NOT NULL DEFAULT 0,
  spend_usd numeric(12,4) NOT NULL DEFAULT 0,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS audit_runs (
  id text PRIMARY KEY,
  component_id text NOT NULL REFERENCES pg_components(id),
  finding_id text,
  stage text NOT NULL,
  engine text NOT NULL,
  verifier_slot integer,
  model text NOT NULL,
  thinking_level text NOT NULL,
  commit_sha text NOT NULL,
  status text NOT NULL DEFAULT 'running',
  sandbox_id text,
  sandbox_provider text NOT NULL DEFAULT 'vercel',
  input_tokens bigint NOT NULL DEFAULT 0,
  output_tokens bigint NOT NULL DEFAULT 0,
  cached_input_tokens bigint NOT NULL DEFAULT 0,
  cost_usd numeric(12,4) NOT NULL DEFAULT 0,
  findings_raw_count integer NOT NULL DEFAULT 0,
  findings_major_count integer NOT NULL DEFAULT 0,
  findings_medium_count integer NOT NULL DEFAULT 0,
  findings_discarded_count integer NOT NULL DEFAULT 0,
  summary text,
  error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz
);

ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS sandbox_cost_ceiling_usd numeric(10,4) NOT NULL DEFAULT 0;
ALTER TABLE audit_runs ADD COLUMN IF NOT EXISTS completing_at timestamptz;
UPDATE audit_runs SET completing_at = now() WHERE status = 'completing' AND completing_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_audit_runs_status ON audit_runs (status, created_at);
CREATE INDEX IF NOT EXISTS idx_audit_runs_component ON audit_runs (component_id, created_at DESC);
-- Serves the per-candidate NOT EXISTS / failed-attempt counts the verification, prior-art, and exploit
-- schedulers run every tick, which otherwise scan the whole append-only audit_runs table.
CREATE INDEX IF NOT EXISTS idx_audit_runs_finding_stage_status ON audit_runs (finding_id, stage, status)
  WHERE finding_id IS NOT NULL;

-- Private findings table: NEVER queried by the public dashboard or Realtime.
CREATE TABLE IF NOT EXISTS findings (
  id text PRIMARY KEY,
  component_id text NOT NULL REFERENCES pg_components(id),
  discovery_run_id text NOT NULL REFERENCES audit_runs(id),
  commit_sha text NOT NULL,
  fingerprint text NOT NULL UNIQUE,
  severity text NOT NULL,
  status text NOT NULL,
  quorum_confirmed integer NOT NULL DEFAULT 0,
  quorum_rejected integer NOT NULL DEFAULT 0,
  quorum_total integer NOT NULL DEFAULT 0,
  title text NOT NULL,
  file_path text NOT NULL,
  symbol_name text,
  summary text NOT NULL,
  call_chain text,
  recommended_fix text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Serves listComponentKnownFindings (newest catalogued findings per component) as findings grows.
CREATE INDEX IF NOT EXISTS idx_findings_component_created ON findings (component_id, created_at DESC);

-- Public disclosure-safe projection: holds ONLY counts/status metadata (zero paths, titles, or descriptions).
CREATE TABLE IF NOT EXISTS public_findings_ledger (
  id text PRIMARY KEY,
  severity text NOT NULL,
  status text NOT NULL,
  quorum_confirmed integer NOT NULL DEFAULT 0,
  quorum_rejected integer NOT NULL DEFAULT 0,
  quorum_total integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS verification_votes (
  id text PRIMARY KEY,
  finding_id text NOT NULL REFERENCES findings(id),
  run_id text NOT NULL REFERENCES audit_runs(id),
  slot integer NOT NULL,
  engine text NOT NULL,
  verdict text NOT NULL,
  severity text NOT NULL,
  confidence numeric(4,3) NOT NULL,
  superuser_only boolean NOT NULL DEFAULT false,
  reachable boolean NOT NULL DEFAULT true,
  reasoning text NOT NULL,
  verified_call_chain text,
  recommended_fix text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (finding_id, slot)
);

-- Private confirmed security reports awaiting human review and responsible disclosure.
CREATE TABLE IF NOT EXISTS security_reports (
  id text PRIMARY KEY,
  finding_id text NOT NULL UNIQUE REFERENCES findings(id),
  component_id text NOT NULL REFERENCES pg_components(id),
  commit_sha text NOT NULL,
  severity text NOT NULL,
  review_status text NOT NULL DEFAULT 'ready_for_review',
  quorum_summary text NOT NULL,
  report_markdown text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Private Stage 3 outcomes: one row per exploitation slot. NEVER queried by the public dashboard.
CREATE TABLE IF NOT EXISTS exploit_results (
  id text PRIMARY KEY,
  finding_id text NOT NULL REFERENCES findings(id),
  run_id text NOT NULL REFERENCES audit_runs(id),
  slot integer NOT NULL,
  outcome text NOT NULL,
  method text NOT NULL,
  evidence text NOT NULL,
  notes text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (finding_id, slot)
);

-- Two overlapping ticks can't launch the same exploit slot; the second insert fails instead of spending a sandbox.
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_runs_active_exploit ON audit_runs (finding_id, verifier_slot)
  WHERE stage = 'exploitation' AND status IN ('running', 'completing');

ALTER TABLE exploit_results ADD COLUMN IF NOT EXISTS notes text;
ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS exploit_status text NOT NULL DEFAULT 'pending';
ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS exploit_evidence text;
ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS exploited_at timestamptz;

CREATE TABLE IF NOT EXISTS token_ledger (
  id text PRIMARY KEY,
  run_id text REFERENCES audit_runs(id),
  model text NOT NULL,
  input_tokens bigint NOT NULL DEFAULT 0,
  output_tokens bigint NOT NULL DEFAULT 0,
  cached_input_tokens bigint NOT NULL DEFAULT 0,
  cost_usd numeric(12,4) NOT NULL DEFAULT 0,
  recorded_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_token_ledger_recorded_at ON token_ledger (recorded_at DESC);

-- Public operational event feed mirrored from non-private message-layer channels.
CREATE TABLE IF NOT EXISTS factory_feed (
  id text PRIMARY KEY,
  channel text NOT NULL,
  actor text NOT NULL,
  kind text NOT NULL,
  body text NOT NULL,
  ml_message_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_factory_feed_created_at ON factory_feed (created_at DESC);

ALTER TABLE factory_settings ADD COLUMN IF NOT EXISTS models jsonb NOT NULL DEFAULT '[]';
ALTER TABLE factory_settings ADD COLUMN IF NOT EXISTS gateway_limited_until timestamptz;
ALTER TABLE pg_components ADD COLUMN IF NOT EXISTS scan_commit_sha text;
ALTER TABLE pg_components ADD COLUMN IF NOT EXISTS scan_started_at timestamptz;
-- Scans started before per-model scans have no start time to collect their runs by.
UPDATE pg_components SET status = 'queued' WHERE status = 'scanning' AND scan_started_at IS NULL;
ALTER TABLE public_findings_ledger ADD COLUMN IF NOT EXISTS model text;
-- Overlapping ticks can pick the same pending model; the second insert fails instead of launching a duplicate.
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_runs_active_discovery ON audit_runs (component_id, model)
  WHERE stage = 'discovery' AND status IN ('running', 'completing');

-- Removes the candidate-to-subsystem link from public tables. Verification run ids start with ver_.
ALTER TABLE public_findings_ledger DROP COLUMN IF EXISTS component_id;
DELETE FROM factory_feed
WHERE channel = '#verification' OR left(body, 5) = '[ver_' OR (kind = 'run_failed' AND body LIKE '%Verification slot%');
UPDATE factory_feed
SET body = regexp_replace(body, ': [0-9]+ major[+] queued for 4-agent verification, [0-9]+ medium logged, [0-9]+ below-medium discarded[.]', '.')
WHERE kind = 'discovery_completed' AND body LIKE '%major+ queued%';

-- Prior-art gate: a confirmed candidate is researched against public CVEs and the fix history before
-- the expensive Stage 3 build. 'pending' until researched, then 'novel' (proceeds) or 'known' (closed).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS prior_art text NOT NULL DEFAULT 'pending';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS prior_art_ref text;
ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS prior_art text NOT NULL DEFAULT 'pending';
ALTER TABLE security_reports ADD COLUMN IF NOT EXISTS prior_art_ref text;

-- One prior-art research run per candidate at a time.
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_runs_active_prior_art ON audit_runs (finding_id)
  WHERE stage = 'prior_art' AND status IN ('running', 'completing');
`;

export async function ensureSchema(): Promise<void> {
  if (!schemaReady) {
    schemaReady = (async () => {
      const pool = getPool();
      const env = getEnv();
      await pool.query(SCHEMA_SQL);
      await pool.query(
        `INSERT INTO factory_settings (
           id, paused, target_repo, target_branch, thinking_level,
           daily_budget_usd, total_budget_usd, tpm_input_ceiling
         )
         VALUES (1, false, $1, $2, $3, $4, $5, $6)
         ON CONFLICT (id) DO UPDATE SET daily_budget_usd = EXCLUDED.daily_budget_usd`,
        [
          env.TARGET_REPO,
          env.TARGET_BRANCH,
          env.AI_THINKING_LEVEL,
          env.DAILY_BUDGET_USD,
          env.TOTAL_BUDGET_USD,
          env.TPM_INPUT_CEILING,
        ],
      );
      // The public dashboard labels models from this copy of the configured list.
      const models = env.AI_MODELS.map((id) => ({
        id,
        label: MODELS[id].label,
        lab: MODELS[id].lab,
        open_weights: MODELS[id].openWeights,
      }));
      await pool.query(`UPDATE factory_settings SET models = $1::jsonb WHERE id = 1`, [JSON.stringify(models)]);
      for (const component of PG_COMPONENTS) {
        await upsertComponent(pool, component);
      }
    })().catch((error) => {
      schemaReady = undefined;
      throw error;
    });
  }
  await schemaReady;
}

async function upsertComponent(pool: Pool, c: PostgresComponent): Promise<void> {
  await pool.query(
    `INSERT INTO pg_components (id, name, layer, priority, paths, trust_boundary)
     VALUES ($1, $2, $3, $4, $5::jsonb, $6)
     ON CONFLICT (id) DO UPDATE SET
       name = EXCLUDED.name,
       layer = EXCLUDED.layer,
       priority = EXCLUDED.priority,
       paths = EXCLUDED.paths,
       trust_boundary = EXCLUDED.trust_boundary`,
    [c.id, c.name, c.layer, c.priority, JSON.stringify(c.paths), c.trustBoundary],
  );
}

export interface FactorySettingsRow {
  id: number;
  paused: boolean;
  target_repo: string;
  target_branch: string;
  last_commit_sha: string | null;
  model: string;
  thinking_level: string;
  daily_budget_usd: string;
  total_budget_usd: string;
  tpm_input_ceiling: number;
  gateway_limited_until: Date | null;
  last_tick_at: Date | null;
  updated_at: Date;
}

export interface ComponentRow {
  id: string;
  name: string;
  layer: string;
  priority: number;
  paths: string[];
  trust_boundary: string;
  status: string;
  last_commit_sha: string | null;
  last_scanned_at: Date | null;
  runs_count: number;
  spend_usd: string;
  scan_commit_sha: string | null;
  scan_started_at: Date | null;
  updated_at: Date;
}

export interface AuditRunRow {
  id: string;
  component_id: string;
  finding_id: string | null;
  stage: "discovery" | "verification" | "prior_art" | "exploitation";
  engine: "deepsec" | "pi";
  verifier_slot: number | null;
  model: string;
  thinking_level: string;
  commit_sha: string;
  status: "running" | "completing" | "completed" | "failed" | "throttled";
  sandbox_id: string | null;
  sandbox_provider: string;
  input_tokens: string;
  output_tokens: string;
  cached_input_tokens: string;
  cost_usd: string;
  findings_raw_count: number;
  findings_major_count: number;
  findings_medium_count: number;
  findings_discarded_count: number;
  summary: string | null;
  error: string | null;
  created_at: Date;
  completing_at: Date | null;
  finished_at: Date | null;
}

export interface FindingRow {
  id: string;
  component_id: string;
  discovery_run_id: string;
  commit_sha: string;
  fingerprint: string;
  severity: string;
  status: string;
  quorum_confirmed: number;
  quorum_rejected: number;
  quorum_total: number;
  title: string;
  file_path: string;
  symbol_name: string | null;
  summary: string;
  call_chain: string | null;
  recommended_fix: string | null;
  prior_art: string;
  prior_art_ref: string | null;
  created_at: Date;
  updated_at: Date;
}

export interface SecurityReportRow {
  id: string;
  finding_id: string;
  component_id: string;
  commit_sha: string;
  severity: string;
  review_status: string;
  quorum_summary: string;
  report_markdown: string;
  exploit_status: string;
  exploit_evidence: string | null;
  exploited_at: Date | null;
  prior_art: string;
  prior_art_ref: string | null;
  created_at: Date;
  updated_at: Date;
}

export interface ExploitResultRow {
  id: string;
  finding_id: string;
  run_id: string;
  slot: number;
  outcome: "exploited" | "not_reproduced" | "refused" | "inconclusive";
  method: string;
  evidence: string;
  notes: string | null;
  created_at: Date;
}

export async function getSettings(): Promise<FactorySettingsRow> {
  await ensureSchema();
  const { rows } = await getPool().query<FactorySettingsRow>(
    `SELECT * FROM factory_settings WHERE id = 1`,
  );
  if (!rows[0]) throw new Error("factory_settings row missing");
  return rows[0];
}

export async function touchTick(commitSha: string | null): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `UPDATE factory_settings
     SET last_tick_at = now(),
         last_commit_sha = COALESCE($1, last_commit_sha),
         updated_at = now()
     WHERE id = 1`,
    [commitSha],
  );
}

export async function setPaused(paused: boolean): Promise<FactorySettingsRow> {
  await ensureSchema();
  const { rows } = await getPool().query<FactorySettingsRow>(
    `UPDATE factory_settings
     SET paused = $1,
         gateway_limited_until = CASE WHEN $1 THEN gateway_limited_until ELSE NULL END,
         updated_at = now()
     WHERE id = 1
     RETURNING *`,
    [paused],
  );
  return rows[0]!;
}

export async function pauseFactoryIfRunning(): Promise<boolean> {
  await ensureSchema();
  const { rows } = await getPool().query<{ id: number }>(
    `UPDATE factory_settings SET paused = true, updated_at = now() WHERE id = 1 AND paused = false RETURNING id`,
  );
  return rows.length === 1;
}

// Advances the stored reset timestamp only while it is still in the future (and at most 1 day out),
// so stale errors processed past midnight never emit a retroactive pause notice and a skewed sandbox
// clock cannot lock out future days.
export async function markGatewayDailyLimitHit(until: Date): Promise<Date | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<{ gateway_limited_until: Date }>(
    `UPDATE factory_settings
     SET gateway_limited_until = $1, updated_at = now()
     WHERE id = 1
       AND $1 > now()
       AND $1 <= now() + interval '1 day'
       AND (gateway_limited_until IS NULL OR gateway_limited_until < $1)
     RETURNING gateway_limited_until`,
    [until],
  );
  return rows[0]?.gateway_limited_until;
}

export async function listComponents(): Promise<ComponentRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<ComponentRow>(
    `SELECT * FROM pg_components ORDER BY priority ASC, id ASC`,
  );
  return rows;
}

export async function pickNextComponentForScan(commitSha: string): Promise<ComponentRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<ComponentRow>(
    `SELECT * FROM pg_components
     WHERE status NOT IN ('scanning', 'paused')
       AND (last_commit_sha IS NULL OR last_commit_sha <> $1)
     ORDER BY priority ASC, last_scanned_at ASC NULLS FIRST, id ASC
     LIMIT 1`,
    [commitSha],
  );
  return rows[0];
}

export async function getComponent(componentId: string): Promise<ComponentRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<ComponentRow>(`SELECT * FROM pg_components WHERE id = $1`, [componentId]);
  return rows[0];
}

// Returns undefined when the component is already scanning.
export async function startComponentScan(componentId: string, commitSha: string): Promise<ComponentRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<ComponentRow>(
    `UPDATE pg_components
     SET status = 'scanning', scan_commit_sha = $2, scan_started_at = date_trunc('milliseconds', now()), updated_at = now()
     WHERE id = $1 AND status <> 'scanning'
     RETURNING *`,
    [componentId, commitSha],
  );
  return rows[0];
}

export async function listScanningComponents(): Promise<ComponentRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<ComponentRow>(
    `SELECT * FROM pg_components WHERE status = 'scanning' ORDER BY scan_started_at ASC`,
  );
  return rows;
}

export async function listScanRuns(componentId: string): Promise<ScanRun[]> {
  await ensureSchema();
  const { rows } = await getPool().query<{ model: string; status: ScanRun["status"]; had_sandbox: boolean }>(
    `SELECT r.model, r.status, r.sandbox_id IS NOT NULL AS had_sandbox
     FROM audit_runs r JOIN pg_components c ON c.id = r.component_id
     WHERE r.component_id = $1 AND r.stage = 'discovery' AND r.created_at >= c.scan_started_at`,
    [componentId],
  );
  return rows.map((r) => ({ model: r.model, status: r.status, hadSandbox: r.had_sandbox }));
}

const STATUS_FROM_FINDINGS = `CASE WHEN EXISTS (
  SELECT 1 FROM findings f WHERE f.component_id = pg_components.id AND f.status = 'verifying'
) THEN 'verifying' ELSE 'completed' END`;

// Matching the start time keeps a stale decision about a finished scan from closing a newer one.
// The start is stored at millisecond precision so it survives the round trip through a JS Date.
export async function finishComponentScan(
  componentId: string,
  scanStartedAt: Date,
  outcome: "scanned" | "failed",
): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `UPDATE pg_components
     SET status = CASE WHEN $3 = 'failed' THEN 'failed' ELSE ${STATUS_FROM_FINDINGS} END,
         last_commit_sha = scan_commit_sha,
         last_scanned_at = CASE WHEN $3 = 'scanned' THEN now() ELSE last_scanned_at END,
         updated_at = now()
     WHERE id = $1 AND status = 'scanning' AND scan_started_at = $2`,
    [componentId, scanStartedAt, outcome],
  );
}

// A scan in progress owns the status until it finishes, and a failed scan keeps it until the next one.
export async function refreshComponentStatus(componentId: string): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `UPDATE pg_components SET status = ${STATUS_FROM_FINDINGS}, updated_at = now()
     WHERE id = $1 AND status NOT IN ('scanning', 'failed')`,
    [componentId],
  );
}

export async function addComponentSpend(
  componentId: string,
  costUsd: number,
  opts: { completedRun: boolean },
): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `UPDATE pg_components
     SET spend_usd = spend_usd + $2, runs_count = runs_count + CASE WHEN $3 THEN 1 ELSE 0 END, updated_at = now()
     WHERE id = $1`,
    [componentId, costUsd, opts.completedRun],
  );
}

export async function activeRuns(): Promise<AuditRunRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<AuditRunRow>(
    `SELECT * FROM audit_runs WHERE status IN ('running', 'completing') ORDER BY created_at ASC`,
  );
  return rows;
}

export async function recentRuns(limit = 30): Promise<AuditRunRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<AuditRunRow>(
    `SELECT * FROM audit_runs ORDER BY created_at DESC LIMIT $1`,
    [limit],
  );
  return rows;
}

export async function getRun(id: string): Promise<AuditRunRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<AuditRunRow>(
    `SELECT * FROM audit_runs WHERE id = $1`,
    [id],
  );
  return rows[0];
}

export async function createRun(input: {
  id: string;
  componentId: string;
  findingId?: string;
  stage: "discovery" | "verification" | "prior_art" | "exploitation";
  engine: "deepsec" | "pi";
  verifierSlot?: number;
  model: string;
  thinkingLevel: string;
  commitSha: string;
  summary: string;
  sandboxCostCeilingUsd: number;
}): Promise<AuditRunRow> {
  await ensureSchema();
  const { rows } = await getPool().query<AuditRunRow>(
    `INSERT INTO audit_runs (
       id, component_id, finding_id, stage, engine, verifier_slot,
       model, thinking_level, commit_sha, status, summary, sandbox_cost_ceiling_usd
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'running', $10, $11)
     RETURNING *`,
    [
      input.id,
      input.componentId,
      input.findingId ?? null,
      input.stage,
      input.engine,
      input.verifierSlot ?? null,
      input.model,
      input.thinkingLevel,
      input.commitSha,
      input.summary,
      input.sandboxCostCeilingUsd,
    ],
  );
  return rows[0]!;
}

export async function settleSandboxCost(runId: string, costUsd: number): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `UPDATE audit_runs SET sandbox_cost_ceiling_usd = LEAST(sandbox_cost_ceiling_usd, $2) WHERE id = $1`,
    [runId, costUsd],
  );
}

export async function attachSandbox(runId: string, sandboxId: string): Promise<void> {
  await ensureSchema();
  await getPool().query(`UPDATE audit_runs SET sandbox_id = $2 WHERE id = $1`, [runId, sandboxId]);
}

export async function claimRunForCompletion(runId: string): Promise<boolean> {
  await ensureSchema();
  const { rows } = await getPool().query(
    `UPDATE audit_runs SET status = 'completing', completing_at = now() WHERE id = $1 AND status = 'running' RETURNING id`,
    [runId],
  );
  return rows.length === 1;
}

export async function countFailedVerificationRuns(findingId: string, slot: number): Promise<number> {
  await ensureSchema();
  const { rows } = await getPool().query<{ n: string }>(
    `SELECT COUNT(*) AS n FROM audit_runs
     WHERE finding_id = $1 AND verifier_slot = $2 AND stage = 'verification' AND status = 'failed'
       AND sandbox_id IS NOT NULL`,
    [findingId, slot],
  );
  return Number(rows[0]!.n);
}

export async function finishRun(input: {
  runId: string;
  status: "completed" | "failed" | "throttled";
  inputTokens: number;
  outputTokens: number;
  cachedInputTokens: number;
  costUsd: number;
  findingsRawCount?: number;
  findingsMajorCount?: number;
  findingsMediumCount?: number;
  findingsDiscardedCount?: number;
  summary: string;
  error?: string;
}): Promise<void> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `UPDATE audit_runs
     SET status = $2,
         input_tokens = $3,
         output_tokens = $4,
         cached_input_tokens = $5,
         cost_usd = $6,
         findings_raw_count = $7,
         findings_major_count = $8,
         findings_medium_count = $9,
         findings_discarded_count = $10,
         summary = $11,
         error = $12,
         finished_at = now()
     WHERE id = $1`,
    [
      input.runId,
      input.status,
      input.inputTokens,
      input.outputTokens,
      input.cachedInputTokens,
      input.costUsd,
      input.findingsRawCount ?? 0,
      input.findingsMajorCount ?? 0,
      input.findingsMediumCount ?? 0,
      input.findingsDiscardedCount ?? 0,
      input.summary,
      input.error ?? null,
    ],
  );

  if (input.inputTokens > 0 || input.outputTokens > 0 || input.costUsd > 0) {
    const run = await getRun(input.runId);
    if (!run) throw new Error(`Run ${input.runId} disappeared before its tokens were recorded`);
    await pool.query(
      `INSERT INTO token_ledger (id, run_id, model, input_tokens, output_tokens, cached_input_tokens, cost_usd)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        `tok_${randomUUID().slice(0, 12)}`,
        input.runId,
        run.model,
        input.inputTokens,
        input.outputTokens,
        input.cachedInputTokens,
        input.costUsd,
      ],
    );
  }
}

export async function getBudgetMetrics(): Promise<{
  rollingInputTpm: number;
  rollingOutputTpm: number;
  dailySpendUsd: number;
  totalSpendUsd: number;
  totalInputTokens: number;
  totalOutputTokens: number;
  vercelReserved31dUsd: number;
}> {
  await ensureSchema();
  const { rows } = await getPool().query<{
    rolling_input: string;
    rolling_output: string;
    daily_spend: string;
    total_spend: string;
    total_input: string;
    total_output: string;
    vercel_reserved: string;
  }>(`
    SELECT
      COALESCE(SUM(input_tokens) FILTER (WHERE recorded_at >= now() - interval '60 seconds'), 0) AS rolling_input,
      COALESCE(SUM(output_tokens) FILTER (WHERE recorded_at >= now() - interval '60 seconds'), 0) AS rolling_output,
      COALESCE(SUM(cost_usd) FILTER (WHERE recorded_at >= date_trunc('day', now())), 0) AS daily_spend,
      COALESCE(SUM(cost_usd), 0) AS total_spend,
      COALESCE(SUM(input_tokens), 0) AS total_input,
      COALESCE(SUM(output_tokens), 0) AS total_output,
      (
        SELECT COALESCE(SUM(sandbox_cost_ceiling_usd), 0)
        FROM audit_runs
        WHERE created_at >= now() - interval '31 days'
      ) AS vercel_reserved
    FROM token_ledger
  `);
  const row = rows[0]!;
  return {
    rollingInputTpm: Number(row.rolling_input),
    rollingOutputTpm: Number(row.rolling_output),
    dailySpendUsd: Number(row.daily_spend),
    totalSpendUsd: Number(row.total_spend),
    totalInputTokens: Number(row.total_input),
    totalOutputTokens: Number(row.total_output),
    vercelReserved31dUsd: Number(row.vercel_reserved),
  };
}

export async function recordDiscoveryFinding(input: {
  componentId: string;
  discoveryRunId: string;
  model: string;
  commitSha: string;
  fingerprint: string;
  severity: "critical" | "high" | "medium";
  status: "verifying" | "logged_medium";
  title: string;
  filePath: string;
  symbolName: string | null;
  summary: string;
  callChain: string | null;
  recommendedFix: string | null;
}): Promise<{ id: string; inserted: boolean }> {
  await ensureSchema();
  const pool = getPool();
  const id = `fnd_${randomUUID().slice(0, 12)}`;
  const { rows } = await pool.query<{ id: string }>(
    `INSERT INTO findings (
       id, component_id, discovery_run_id, commit_sha, fingerprint,
       severity, status, title, file_path, symbol_name, summary, call_chain, recommended_fix
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     ON CONFLICT (fingerprint) DO NOTHING
     RETURNING id`,
    [
      id,
      input.componentId,
      input.discoveryRunId,
      input.commitSha,
      input.fingerprint,
      input.severity,
      input.status,
      input.title,
      input.filePath,
      input.symbolName,
      input.summary,
      input.callChain,
      input.recommendedFix,
    ],
  );
  if (!rows[0]) {
    const existing = await pool.query<{ id: string }>(
      `SELECT id FROM findings WHERE fingerprint = $1`,
      [input.fingerprint],
    );
    return { id: existing.rows[0]!.id, inserted: false };
  }

  // Mirror ONLY non-sensitive count/status metadata into the public disclosure-safe table.
  await pool.query(
    `INSERT INTO public_findings_ledger (id, model, severity, status)
     VALUES ($1, $2, $3, $4)
     ON CONFLICT (id) DO NOTHING`,
    [id, input.model, input.severity, input.status],
  );
  return { id, inserted: true };
}

export interface KnownFindingDigest {
  severity: string;
  status: string;
  title: string;
  file_path: string;
  symbol_name: string | null;
}

// Feeds a scan the issues already catalogued in its component so the discovery agent spends its turn
// on new ground instead of re-reporting what the fingerprint would only drop on insert anyway.
export async function listComponentKnownFindings(
  componentId: string,
  limit = 120,
): Promise<KnownFindingDigest[]> {
  await ensureSchema();
  const { rows } = await getPool().query<KnownFindingDigest>(
    `SELECT severity, status, title, file_path, symbol_name
     FROM findings WHERE component_id = $1
     ORDER BY created_at DESC LIMIT $2`,
    [componentId, limit],
  );
  return rows;
}

// Verification and the public counts both wait for the next UTC day. Verification launched right after a
// discovery run, or a count that moved when it finished, would show which subsystem the candidate is in:
// verification spend and the discovery runs it holds back are public.
const FOUND_BEFORE_TODAY = "created_at < date_trunc('day', now())";

// The prior-art research pass runs once per confirmed candidate, before any Stage 3 build, and gates it.
export async function nextPendingPriorArtFinding(): Promise<FindingRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<FindingRow>(
    `SELECT * FROM findings f
     WHERE f.status = 'confirmed_report' AND f.prior_art = 'pending' AND ${FOUND_BEFORE_TODAY}
       AND NOT EXISTS (
         SELECT 1 FROM audit_runs r
         WHERE r.finding_id = f.id AND r.stage = 'prior_art'
           AND r.status IN ('running', 'completing', 'completed')
       )
     ORDER BY f.updated_at ASC
     LIMIT 1`,
  );
  return rows[0];
}

export async function countFailedPriorArtRuns(findingId: string): Promise<number> {
  await ensureSchema();
  const { rows } = await getPool().query<{ n: string }>(
    `SELECT COUNT(*) AS n FROM audit_runs
     WHERE finding_id = $1 AND stage = 'prior_art' AND status = 'failed'`,
    [findingId],
  );
  return Number(rows[0]!.n);
}

// A novel candidate keeps its confirmed_report status and becomes eligible for Stage 3; the reference,
// when the research pass found one, rides along on both the finding and its report for the reviewer.
export async function setFindingPriorArt(input: {
  findingId: string;
  priorArt: "novel" | "known";
  reference: string | null;
}): Promise<void> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `UPDATE findings SET prior_art = $2, prior_art_ref = COALESCE($3, prior_art_ref), updated_at = now() WHERE id = $1`,
    [input.findingId, input.priorArt, input.reference],
  );
  await pool.query(
    `UPDATE security_reports SET prior_art = $2, prior_art_ref = COALESCE($3, prior_art_ref), updated_at = now() WHERE finding_id = $1`,
    [input.findingId, input.priorArt, input.reference],
  );
}

// A candidate that matches a public CVE or an upstream fix is closed as done and never reaches Stage 3.
export async function closeFindingAsAlreadyReported(input: {
  findingId: string;
  reference: string | null;
}): Promise<void> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `UPDATE findings SET status = 'already_reported', prior_art = 'known',
       prior_art_ref = COALESCE($2, prior_art_ref), updated_at = now() WHERE id = $1`,
    [input.findingId, input.reference],
  );
  await pool.query(
    `UPDATE public_findings_ledger SET status = 'already_reported', updated_at = now() WHERE id = $1`,
    [input.findingId],
  );
  await pool.query(
    `UPDATE security_reports SET review_status = 'already_reported', prior_art = 'known',
       prior_art_ref = COALESCE($2, prior_art_ref), updated_at = now() WHERE finding_id = $1`,
    [input.findingId, input.reference],
  );
}

export async function nextPendingVerificationSlot(
  allowedSlots: ReadonlySet<1 | 2 | 3 | 4>,
): Promise<{ finding: FindingRow; slot: 1 | 2 | 3 | 4 } | undefined> {
  if (allowedSlots.size === 0) return undefined;
  await ensureSchema();
  const pool = getPool();
  const { rows: verifying } = await pool.query<FindingRow>(
    `SELECT * FROM findings WHERE status = 'verifying' AND ${FOUND_BEFORE_TODAY} ORDER BY created_at ASC`,
  );
  for (const finding of verifying) {
    const { rows: existing } = await pool.query<{ verifier_slot: number }>(
      `SELECT verifier_slot FROM audit_runs
       WHERE finding_id = $1 AND stage = 'verification' AND status IN ('running', 'completing', 'completed')`,
      [finding.id],
    );
    const taken = new Set(existing.map((r) => r.verifier_slot));
    for (const slot of [1, 2, 3, 4] as const) {
      if (!allowedSlots.has(slot)) continue;
      if (!taken.has(slot)) return { finding, slot };
    }
  }
  return undefined;
}

// A failed exploit slot (launch or run) sits this long before its next attempt.
const EXPLOIT_RETRY_BACKOFF_MS = 15 * 60_000;

export async function listExploitingFindings(): Promise<FindingRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<FindingRow>(
    `SELECT * FROM findings WHERE status = 'exploiting' ORDER BY updated_at ASC`,
  );
  return rows;
}

export async function countFailedExploitRuns(findingId: string, slot: number): Promise<number> {
  await ensureSchema();
  const { rows } = await getPool().query<{ n: string }>(
    `SELECT COUNT(*) AS n FROM audit_runs
     WHERE finding_id = $1 AND verifier_slot = $2 AND stage = 'exploitation' AND status = 'failed'
       AND sandbox_id IS NOT NULL`,
    [findingId, slot],
  );
  return Number(rows[0]!.n);
}

// Theoretically confirmed candidates wait a UTC day like verification did: exploitation spend is public
// in aggregate, and starting right after discovery would point at the candidate's subsystem through timing.
export async function nextPendingExploitSlot(
  maxAttempts: number,
  allowedSlots: ReadonlySet<1 | 2 | 3 | 4>,
): Promise<{ finding: FindingRow; slot: 1 | 2 | 3 | 4 } | undefined> {
  if (allowedSlots.size === 0) return undefined;
  await ensureSchema();
  const pool = getPool();
  const { rows: exploiting } = await pool.query<FindingRow>(
    `SELECT * FROM findings WHERE status = 'exploiting' ORDER BY updated_at ASC`,
  );
  for (const finding of exploiting) {
    const { rows: existing } = await pool.query<{
      verifier_slot: number;
      status: string;
      had_sandbox: boolean;
      created_at: Date;
    }>(
      `SELECT verifier_slot, status, sandbox_id IS NOT NULL AS had_sandbox, created_at FROM audit_runs
       WHERE finding_id = $1 AND stage = 'exploitation'`,
      [finding.id],
    );
    // A slot that burned through its attempts is done, not free: relaunching it would starve the other slots.
    const taken = new Set(
      existing
        .filter((r) => r.status === "running" || r.status === "completing" || r.status === "completed")
        .map((r) => r.verifier_slot),
    );
    const failedBySlot = new Map<number, number>();
    const lastFailureBySlot = new Map<number, number>();
    for (const r of existing.filter((r) => r.status === "failed")) {
      lastFailureBySlot.set(
        r.verifier_slot,
        Math.max(lastFailureBySlot.get(r.verifier_slot) ?? 0, r.created_at.getTime()),
      );
      if (r.had_sandbox) failedBySlot.set(r.verifier_slot, (failedBySlot.get(r.verifier_slot) ?? 0) + 1);
    }
    for (const slot of [1, 2, 3, 4] as const) {
      if (!allowedSlots.has(slot)) continue;
      if (taken.has(slot)) continue;
      if ((failedBySlot.get(slot) ?? 0) >= maxAttempts) continue;
      // A launch that fails deterministically would otherwise be retried every tick.
      const lastFailure = lastFailureBySlot.get(slot);
      if (lastFailure !== undefined && Date.now() - lastFailure < EXPLOIT_RETRY_BACKOFF_MS) continue;
      return { finding, slot };
    }
  }
  const [firstSlot] = [...allowedSlots].sort((a, b) => a - b);
  // No exploitation runs yet: the first launch flips the candidate, atomically so overlapping ticks
  // can't schedule it twice.
  const { rows: fresh } = await pool.query<FindingRow>(
    `UPDATE findings
     SET status = 'exploiting', updated_at = now()
     WHERE id = (
       SELECT f.id FROM findings f
       WHERE f.status = 'confirmed_report' AND f.prior_art = 'novel' AND ${FOUND_BEFORE_TODAY}
         AND NOT EXISTS (SELECT 1 FROM audit_runs r WHERE r.finding_id = f.id AND r.stage = 'exploitation')
       ORDER BY f.updated_at ASC
       LIMIT 1
     )
       AND status = 'confirmed_report'
     RETURNING *`,
  );
  const finding = fresh[0];
  if (!finding) return undefined;
  await pool.query(
    `UPDATE public_findings_ledger SET status = 'exploiting', updated_at = now() WHERE id = $1`,
    [finding.id],
  );
  return { finding, slot: firstSlot! };
}

export async function recordExploitResult(input: {
  findingId: string;
  runId: string;
  slot: number;
  outcome: "exploited" | "not_reproduced" | "refused" | "inconclusive";
  method: string;
  evidence: string;
  notes: string | null;
}): Promise<ExploitResultRow[]> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `INSERT INTO exploit_results (id, finding_id, run_id, slot, outcome, method, evidence, notes)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
     ON CONFLICT (finding_id, slot) DO UPDATE SET
       run_id = EXCLUDED.run_id,
       outcome = EXCLUDED.outcome,
       method = EXCLUDED.method,
       evidence = EXCLUDED.evidence,
       notes = EXCLUDED.notes`,
    [
      `exp_r_${randomUUID().slice(0, 12)}`,
      input.findingId,
      input.runId,
      input.slot,
      input.outcome,
      input.method,
      input.evidence,
      input.notes,
    ],
  );
  return getExploitResults(input.findingId);
}

export async function getExploitResults(findingId: string): Promise<ExploitResultRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<ExploitResultRow>(
    `SELECT * FROM exploit_results WHERE finding_id = $1 ORDER BY slot ASC`,
    [findingId],
  );
  return rows;
}

export async function updateReportExploitStatus(input: {
  findingId: string;
  status: "attempting" | "confirmed" | "not_reproduced";
  evidence?: string;
}): Promise<void> {
  await ensureSchema();
  // A late launch of a round that already closed must not move confirmed/not_reproduced back to attempting.
  await getPool().query(
    `UPDATE security_reports
     SET exploit_status = $2,
         exploit_evidence = COALESCE($3, exploit_evidence),
         exploited_at = CASE WHEN $2 = 'confirmed' THEN now() ELSE exploited_at END,
         updated_at = now()
     WHERE finding_id = $1 AND ($2 <> 'attempting' OR exploit_status = 'pending')`,
    [input.findingId, input.status, input.evidence ?? null],
  );
}

// The exploit agent works from the chain the quorum actually confirmed, not the discovery claim.
export async function getVerifiedCallChain(findingId: string): Promise<string | null> {
  await ensureSchema();
  const { rows } = await getPool().query<{ verified_call_chain: string }>(
    `SELECT verified_call_chain FROM verification_votes
     WHERE finding_id = $1 AND verdict = 'confirmed' AND verified_call_chain IS NOT NULL
     ORDER BY confidence DESC
     LIMIT 1`,
    [findingId],
  );
  return rows[0]?.verified_call_chain ?? null;
}

export async function recordVerificationVote(input: {
  findingId: string;
  runId: string;
  slot: number;
  verdict: "confirmed" | "rejected" | "uncertain";
  severity: string;
  confidence: number;
  superuserOnly: boolean;
  reachable: boolean;
  reasoning: string;
  verifiedCallChain: string | null;
  recommendedFix: string | null;
}): Promise<
  Array<{
    slot: number;
    model: string;
    verdict: "confirmed" | "rejected" | "uncertain";
    severity: string;
    confidence: number;
    superuser_only: boolean;
    reachable: boolean;
    reasoning: string;
    verified_call_chain: string | null;
    recommended_fix: string | null;
  }>
> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `INSERT INTO verification_votes (
       id, finding_id, run_id, slot, engine, verdict, severity, confidence,
       superuser_only, reachable, reasoning, verified_call_chain, recommended_fix
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
     ON CONFLICT (finding_id, slot) DO UPDATE SET
       run_id = EXCLUDED.run_id,
       verdict = EXCLUDED.verdict,
       severity = EXCLUDED.severity,
       confidence = EXCLUDED.confidence,
       superuser_only = EXCLUDED.superuser_only,
       reachable = EXCLUDED.reachable,
       reasoning = EXCLUDED.reasoning,
       verified_call_chain = EXCLUDED.verified_call_chain,
       recommended_fix = EXCLUDED.recommended_fix`,
    [
      `vote_${randomUUID().slice(0, 12)}`,
      input.findingId,
      input.runId,
      input.slot,
      "pi",
      input.verdict,
      input.severity,
      input.confidence,
      input.superuserOnly,
      input.reachable,
      input.reasoning,
      input.verifiedCallChain,
      input.recommendedFix,
    ],
  );
  const { rows } = await pool.query<{
    slot: number;
    model: string;
    verdict: "confirmed" | "rejected" | "uncertain";
    severity: string;
    confidence: string;
    superuser_only: boolean;
    reachable: boolean;
    reasoning: string;
    verified_call_chain: string | null;
    recommended_fix: string | null;
  }>(
    `SELECT v.*, r.model FROM verification_votes v JOIN audit_runs r ON r.id = v.run_id
     WHERE v.finding_id = $1 ORDER BY v.slot ASC`,
    [input.findingId],
  );

  const confirmedCount = rows.filter(
    (r) => r.verdict === "confirmed" && !r.superuser_only && r.reachable,
  ).length;
  const rejectedCount = rows.filter(
    (r) => r.verdict === "rejected" || r.superuser_only || !r.reachable,
  ).length;

  await pool.query(
    `UPDATE findings
     SET quorum_confirmed = $2, quorum_rejected = $3, quorum_total = $4, updated_at = now()
     WHERE id = $1`,
    [input.findingId, confirmedCount, rejectedCount, rows.length],
  );
  await pool.query(
    `UPDATE public_findings_ledger
     SET quorum_confirmed = $2, quorum_rejected = $3, quorum_total = $4, updated_at = now()
     WHERE id = $1`,
    [input.findingId, confirmedCount, rejectedCount, rows.length],
  );

  return rows.map((r) => ({ ...r, confidence: Number(r.confidence) }));
}

export async function finalizeFindingStatus(
  findingId: string,
  status: "confirmed_report" | "rejected" | "needs_triage" | "exploiting" | "confirmed_exploitable",
  finalSeverity: string,
): Promise<void> {
  await ensureSchema();
  const pool = getPool();
  await pool.query(
    `UPDATE findings SET status = $2, severity = $3, updated_at = now() WHERE id = $1`,
    [findingId, status, finalSeverity],
  );
  await pool.query(
    `UPDATE public_findings_ledger SET status = $2, severity = $3, updated_at = now() WHERE id = $1`,
    [findingId, status, finalSeverity],
  );
}

export async function createSecurityReport(input: {
  findingId: string;
  componentId: string;
  commitSha: string;
  severity: string;
  quorumSummary: string;
  reportMarkdown: string;
}): Promise<SecurityReportRow> {
  await ensureSchema();
  const id = `rpt_${randomUUID().slice(0, 12)}`;
  const { rows } = await getPool().query<SecurityReportRow>(
    `INSERT INTO security_reports (
       id, finding_id, component_id, commit_sha, severity, quorum_summary, report_markdown
     )
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     ON CONFLICT (finding_id) DO UPDATE SET
       severity = EXCLUDED.severity,
       quorum_summary = EXCLUDED.quorum_summary,
       report_markdown = EXCLUDED.report_markdown,
       updated_at = now()
     RETURNING *`,
    [
      id,
      input.findingId,
      input.componentId,
      input.commitSha,
      input.severity,
      input.quorumSummary,
      input.reportMarkdown,
    ],
  );
  return rows[0]!;
}

export async function getFindingById(id: string): Promise<FindingRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<FindingRow>(`SELECT * FROM findings WHERE id = $1`, [id]);
  return rows[0];
}

// Private per-candidate view for the MCP reviewer: where each candidate sits between
// theoretically confirmed (quorum) and practically confirmed (sandbox reproduction).
export async function listFindings(limit = 50): Promise<
  Array<FindingRow & { exploit_results: ExploitResultRow[] }>
> {
  await ensureSchema();
  const pool = getPool();
  const { rows: findings } = await pool.query<FindingRow>(
    `SELECT * FROM findings ORDER BY updated_at DESC LIMIT $1`,
    [limit],
  );
  if (findings.length === 0) return [];
  const { rows: results } = await pool.query<ExploitResultRow>(
    `SELECT * FROM exploit_results WHERE finding_id = ANY($1) ORDER BY slot ASC`,
    [findings.map((f) => f.id)],
  );
  return findings.map((f) => ({
    ...f,
    exploit_results: results.filter((r) => r.finding_id === f.id),
  }));
}

export async function listReports(limit = 50): Promise<SecurityReportRow[]> {
  await ensureSchema();
  const { rows } = await getPool().query<SecurityReportRow>(
    `SELECT * FROM security_reports ORDER BY created_at DESC LIMIT $1`,
    [limit],
  );
  return rows;
}

export async function getReport(id: string): Promise<SecurityReportRow | undefined> {
  await ensureSchema();
  const { rows } = await getPool().query<SecurityReportRow>(
    `SELECT * FROM security_reports WHERE id = $1`,
    [id],
  );
  return rows[0];
}

export async function appendPublicFeed(input: {
  channel: string;
  actor: string;
  kind: string;
  body: string;
  mlMessageId?: string;
}): Promise<void> {
  await ensureSchema();
  await getPool().query(
    `INSERT INTO factory_feed (id, channel, actor, kind, body, ml_message_id)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [
      `evt_${randomUUID().slice(0, 12)}`,
      input.channel,
      input.actor,
      input.kind,
      input.body,
      input.mlMessageId ?? null,
    ],
  );
}

export async function getPublicSummary(): Promise<{
  settings: {
    paused: boolean;
    targetRepo: string;
    targetBranch: string;
    lastCommitSha: string | null;
    models: string[];
    thinkingLevel: string;
    dailyBudgetUsd: number;
    totalBudgetUsd: number;
    tpmInputCeiling: number;
    vercelMonthlyBudgetUsd: number;
    gatewayLimitedUntil: Date | null;
    lastTickAt: Date | null;
  };
  budget: Awaited<ReturnType<typeof getBudgetMetrics>>;
  counts: {
    runningRuns: number;
    discoveryRuns: number;
    confirmedReports: number;
    confirmedExploitable: number;
    verifyingCandidates: number;
    mediumLogged: number;
    alreadyReported: number;
    filteredNoise: number;
  };
}> {
  await ensureSchema();
  const pool = getPool();
  const [settings, budget, runAgg, findingAgg] = await Promise.all([
    getSettings(),
    getBudgetMetrics(),
    // Live verification activity right after a discovery run would point at that run's subsystem.
    pool.query<{
      running: string;
      discovery: string;
      discarded: string;
    }>(`
      SELECT
        COUNT(*) FILTER (WHERE status IN ('running', 'completing')) AS running,
        COUNT(*) AS discovery,
        COALESCE(SUM(findings_discarded_count), 0) AS discarded
      FROM audit_runs
      WHERE stage = 'discovery'
    `),
    pool.query<{
      confirmed: string;
      exploitable: string;
      verifying: string;
      medium_logged: string;
      already_reported: string;
      rejected: string;
    }>(`
      SELECT
        COUNT(*) FILTER (WHERE status IN ('confirmed_report', 'exploiting', 'confirmed_exploitable')) AS confirmed,
        COUNT(*) FILTER (WHERE status = 'confirmed_exploitable') AS exploitable,
        COUNT(*) FILTER (WHERE status = 'verifying') AS verifying,
        COUNT(*) FILTER (WHERE status = 'logged_medium') AS medium_logged,
        COUNT(*) FILTER (WHERE status = 'already_reported') AS already_reported,
        COUNT(*) FILTER (WHERE status IN ('rejected', 'needs_triage')) AS rejected
      FROM public_findings_ledger
      WHERE ${FOUND_BEFORE_TODAY}
    `),
  ]);

  const r = runAgg.rows[0]!;
  const f = findingAgg.rows[0]!;

  return {
    settings: {
      paused: settings.paused,
      targetRepo: settings.target_repo,
      targetBranch: settings.target_branch,
      lastCommitSha: settings.last_commit_sha,
      models: getEnv().AI_MODELS,
      thinkingLevel: settings.thinking_level,
      dailyBudgetUsd: Number(settings.daily_budget_usd),
      totalBudgetUsd: Number(settings.total_budget_usd),
      tpmInputCeiling: settings.tpm_input_ceiling,
      vercelMonthlyBudgetUsd: getEnv().VERCEL_MONTHLY_BUDGET_USD,
      gatewayLimitedUntil: settings.gateway_limited_until,
      lastTickAt: settings.last_tick_at,
    },
    budget,
    counts: {
      runningRuns: Number(r.running),
      discoveryRuns: Number(r.discovery),
      confirmedReports: Number(f.confirmed),
      confirmedExploitable: Number(f.exploitable),
      verifyingCandidates: Number(f.verifying),
      mediumLogged: Number(f.medium_logged),
      alreadyReported: Number(f.already_reported),
      filteredNoise: Number(r.discarded) + Number(f.rejected),
    },
  };
}
