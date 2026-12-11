import { createRealtime, rawSql } from "@neon/realtime/server";
import type { SealedLiveQuery } from "@neon/realtime/client";
import { Pool } from "pg";

export interface PublicSettingsRow {
  id: number;
  paused: boolean;
  target_repo: string;
  target_branch: string;
  last_commit_sha: string | null;
  model: string;
  thinking_level: string;
  daily_budget_usd: number;
  total_budget_usd: number;
  tpm_input_ceiling: number;
  last_tick_at: string | null;
}

export interface PublicComponentRow {
  id: string;
  name: string;
  priority: number;
  trust_boundary: string;
  status: string;
  last_commit_sha: string | null;
  last_scanned_at: string | null;
  runs_count: number;
  total_spend_usd: number;
}

export interface PublicRunRow {
  id: string;
  component_id: string;
  stage: "discovery" | "verification";
  engine: "deepsec" | "pi";
  verifier_slot: number | null;
  status: "queued" | "running" | "completed" | "failed" | "cancelled";
  model: string;
  thinking_level: string;
  commit_sha: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  findings_major_count: number;
  findings_medium_count: number;
  findings_discarded_count: number;
  summary: string | null;
  created_at: string;
  finished_at: string | null;
}

export interface PublicLedgerRow {
  id: string;
  component_id: string;
  severity: string;
  status: string;
  created_at: string;
  updated_at: string;
}

export interface PublicFeedRow {
  id: string;
  channel: string;
  actor: string;
  kind: string;
  body: string;
  created_at: string;
}

export interface PublicTokenBucketRow {
  id: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  recorded_at: string;
}

export interface SealedDashboardQueries {
  settings: SealedLiveQuery<PublicSettingsRow>;
  components: SealedLiveQuery<PublicComponentRow>;
  runs: SealedLiveQuery<PublicRunRow>;
  ledger: SealedLiveQuery<PublicLedgerRow>;
  tokens: SealedLiveQuery<PublicTokenBucketRow>;
  feed: SealedLiveQuery<PublicFeedRow>;
}

export interface InitialDashboardData {
  settings: PublicSettingsRow[];
  components: PublicComponentRow[];
  runs: PublicRunRow[];
  ledger: PublicLedgerRow[];
  tokens: PublicTokenBucketRow[];
  feed: PublicFeedRow[];
}

// Disclosure-safe SQL queries ONLY. Private tables (findings, verification_votes,
// security_reports) are never referenced anywhere in the web application.
const SQL_SETTINGS = `
  SELECT id, paused, target_repo, target_branch, last_commit_sha,
         model, thinking_level,
         daily_budget_usd::float8 AS daily_budget_usd,
         total_budget_usd::float8 AS total_budget_usd,
         tpm_input_ceiling, last_tick_at::text AS last_tick_at
  FROM factory_settings
  WHERE id = 1
`;

const SQL_COMPONENTS = `
  SELECT id, name, priority, trust_boundary, status, last_commit_sha,
         last_scanned_at::text AS last_scanned_at,
         runs_count, spend_usd::float8 AS total_spend_usd
  FROM pg_components
  ORDER BY priority ASC, id ASC
`;

const SQL_RUNS = `
  SELECT id, component_id, stage, engine, verifier_slot, status, model,
         thinking_level, commit_sha,
         input_tokens::float8 AS input_tokens,
         output_tokens::float8 AS output_tokens,
         cost_usd::float8 AS cost_usd,
         findings_major_count, findings_medium_count, findings_discarded_count,
         summary, created_at::text AS created_at, finished_at::text AS finished_at
  FROM audit_runs
  ORDER BY created_at DESC
  LIMIT 40
`;

const SQL_LEDGER = `
  SELECT id, component_id, severity, status,
         created_at::text AS created_at, updated_at::text AS updated_at
  FROM public_findings_ledger
  ORDER BY updated_at DESC
  LIMIT 500
`;

const SQL_TOKENS = `
  SELECT id,
         input_tokens::float8 AS input_tokens,
         output_tokens::float8 AS output_tokens,
         cost_usd::float8 AS cost_usd,
         recorded_at::text AS recorded_at
  FROM token_ledger
  ORDER BY recorded_at DESC
  LIMIT 2000
`;

const SQL_FEED = `
  SELECT id, channel, actor, kind, body, created_at::text AS created_at
  FROM factory_feed
  ORDER BY created_at DESC
  LIMIT 35
`;

let pool: Pool | undefined;
function getPool(): Pool | null {
  if (!process.env.DATABASE_URL) return null;
  if (!pool) {
    pool = new Pool({
      connectionString: process.env.DATABASE_URL,
      max: 4,
      idleTimeoutMillis: 15_000,
    });
  }
  return pool;
}

export async function sealDashboardQueries(): Promise<SealedDashboardQueries | null> {
  const secret = process.env.NEON_REALTIME_SECRET;
  if (!secret) return null;

  const realtime = createRealtime({ secret, db: "neondb" });
  const [settings, components, runs, ledger, tokens, feed] = await Promise.all([
    realtime.seal({ query: rawSql<PublicSettingsRow>(SQL_SETTINGS, []) }),
    realtime.seal({ query: rawSql<PublicComponentRow>(SQL_COMPONENTS, []) }),
    realtime.seal({ query: rawSql<PublicRunRow>(SQL_RUNS, []) }),
    realtime.seal({ query: rawSql<PublicLedgerRow>(SQL_LEDGER, []) }),
    realtime.seal({ query: rawSql<PublicTokenBucketRow>(SQL_TOKENS, []) }),
    realtime.seal({ query: rawSql<PublicFeedRow>(SQL_FEED, []) }),
  ]);

  return { settings, components, runs, ledger, tokens, feed };
}

export async function fetchInitialDashboardData(): Promise<InitialDashboardData> {
  const db = getPool();
  if (!db) {
    return { settings: [], components: [], runs: [], ledger: [], tokens: [], feed: [] };
  }
  try {
    const [settings, components, runs, ledger, tokens, feed] = await Promise.all([
      db.query<PublicSettingsRow>(SQL_SETTINGS),
      db.query<PublicComponentRow>(SQL_COMPONENTS),
      db.query<PublicRunRow>(SQL_RUNS),
      db.query<PublicLedgerRow>(SQL_LEDGER),
      db.query<PublicTokenBucketRow>(SQL_TOKENS),
      db.query<PublicFeedRow>(SQL_FEED),
    ]);
    return {
      settings: settings.rows,
      components: components.rows,
      runs: runs.rows,
      ledger: ledger.rows,
      tokens: tokens.rows,
      feed: feed.rows,
    };
  } catch (error) {
    console.error("[dashboard] SSR query failed (schema may still be initializing):", error);
    return { settings: [], components: [], runs: [], ledger: [], tokens: [], feed: [] };
  }
}
