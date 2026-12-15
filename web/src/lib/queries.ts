import { createRealtime, rawSql } from "@neon/realtime/server";
import type { SealedLiveQuery } from "@neon/realtime/client";
import { Pool } from "pg";

export interface PublicSettingsRow {
  id: number;
  paused: boolean;
  target_repo: string;
  target_branch: string;
  last_commit_sha: string | null;
  daily_budget_usd: number;
  total_budget_usd: number;
  tpm_input_ceiling: number;
  last_tick_at: string | null;
  gateway_limited_until: string | null;
  total_spend_usd: number;
  completed_runs: number;
  active_runs: number;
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
  engine: "deepsec" | "pi";
  status: "queued" | "running" | "completing" | "completed" | "failed" | "throttled" | "cancelled";
  model: string;
  thinking_level: string;
  commit_sha: string;
  input_tokens: number;
  output_tokens: number;
  cost_usd: number;
  created_at: string;
  finished_at: string | null;
}

export interface PublicFindingCountsRow {
  id: number;
  confirmed: number;
  exploited: number;
  verifying: number;
  medium: number;
  already_reported: number;
}

export interface PublicModelRow {
  model: string;
  label: string;
  lab: string;
  open_weights: boolean;
  runs: number;
  active_runs: number;
  tokens: number;
  cost_usd: number;
  candidates: number;
  confirmed: number;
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
  models: SealedLiveQuery<PublicModelRow>;
  runs: SealedLiveQuery<PublicRunRow>;
  findingCounts: SealedLiveQuery<PublicFindingCountsRow>;
  tokens: SealedLiveQuery<PublicTokenBucketRow>;
  feed: SealedLiveQuery<PublicFeedRow>;
}

export interface InitialDashboardData {
  settings: PublicSettingsRow[];
  components: PublicComponentRow[];
  models: PublicModelRow[];
  runs: PublicRunRow[];
  findingCounts: PublicFindingCountsRow[];
  tokens: PublicTokenBucketRow[];
  feed: PublicFeedRow[];
}

// Disclosure-safe SQL queries ONLY. Private tables (findings, verification_votes,
// security_reports) are never referenced anywhere in the web application.
//
// Run-level data covers discovery only, because a verification run follows a candidate. Finding counts
// include only candidates found before the current UTC day, so a count can't move when a discovery run
// finishes. Realtime rejects now() in live queries, so the day start is a parameter, renewed on every reseal.
const PUBLIC_FINDINGS_AS_OF_TODAY = "created_at < $1::timestamptz";

function startOfUtcDay(): string {
  const day = new Date();
  day.setUTCHours(0, 0, 0, 0);
  return day.toISOString();
}

const SQL_SETTINGS = `
  SELECT s.id, s.paused, s.target_repo, s.target_branch, s.last_commit_sha,
         s.daily_budget_usd::float8 AS daily_budget_usd,
         s.total_budget_usd::float8 AS total_budget_usd,
         s.tpm_input_ceiling, s.last_tick_at::text AS last_tick_at,
         s.gateway_limited_until::text AS gateway_limited_until,
         a.total_spend_usd::float8 AS total_spend_usd,
         a.completed_runs::int AS completed_runs,
         a.active_runs::int AS active_runs
  FROM factory_settings s
  CROSS JOIN (
    SELECT COALESCE(SUM(cost_usd), 0) AS total_spend_usd,
           COUNT(*) FILTER (WHERE stage = 'discovery' AND status = 'completed') AS completed_runs,
           COUNT(*) FILTER (WHERE stage = 'discovery' AND status IN ('running', 'completing')) AS active_runs
    FROM audit_runs
  ) a
  WHERE s.id = 1
`;

const SQL_COMPONENTS = `
  SELECT c.id, c.name, c.priority, c.trust_boundary,
         CASE WHEN c.status = 'verifying' THEN 'completed' ELSE c.status END AS status,
         c.last_commit_sha, c.last_scanned_at::text AS last_scanned_at,
         COALESCE(r.runs_count, 0)::int AS runs_count,
         COALESCE(r.spend_usd, 0)::float8 AS total_spend_usd
  FROM pg_components c
  LEFT JOIN (
    SELECT component_id,
           COUNT(*) FILTER (WHERE status = 'completed') AS runs_count,
           SUM(cost_usd) AS spend_usd
    FROM audit_runs
    WHERE stage = 'discovery'
    GROUP BY component_id
  ) r ON r.component_id = c.id
  ORDER BY c.priority ASC, c.id ASC
`;

const SQL_MODELS = `
  SELECT e.m->>'id' AS model,
         e.m->>'label' AS label,
         e.m->>'lab' AS lab,
         (e.m->>'open_weights')::boolean AS open_weights,
         COALESCE(r.runs, 0)::int AS runs,
         COALESCE(r.active_runs, 0)::int AS active_runs,
         COALESCE(r.tokens, 0)::float8 AS tokens,
         COALESCE(r.cost_usd, 0)::float8 AS cost_usd,
         COALESCE(f.candidates, 0)::int AS candidates,
         COALESCE(f.confirmed, 0)::int AS confirmed
  FROM factory_settings s
  CROSS JOIN LATERAL jsonb_array_elements(s.models) WITH ORDINALITY AS e(m, ord)
  LEFT JOIN (
    SELECT model,
           COUNT(*) FILTER (WHERE stage = 'discovery' AND status = 'completed') AS runs,
           COUNT(*) FILTER (WHERE stage = 'discovery' AND status IN ('running', 'completing')) AS active_runs,
           SUM(input_tokens + output_tokens) AS tokens,
           SUM(cost_usd) AS cost_usd
    FROM audit_runs
    GROUP BY model
  ) r ON r.model = e.m->>'id'
  LEFT JOIN (
    SELECT model,
           COUNT(*) FILTER (WHERE status <> 'logged_medium') AS candidates,
           COUNT(*) FILTER (WHERE status IN ('confirmed_report', 'exploiting', 'confirmed_exploitable')) AS confirmed
    FROM public_findings_ledger
    WHERE ${PUBLIC_FINDINGS_AS_OF_TODAY}
    GROUP BY model
  ) f ON f.model = e.m->>'id'
  WHERE s.id = 1
  ORDER BY e.ord
`;

const SQL_RUNS = `
  SELECT id, component_id, engine, status, model, thinking_level, commit_sha,
         input_tokens::float8 AS input_tokens,
         output_tokens::float8 AS output_tokens,
         cost_usd::float8 AS cost_usd,
         created_at::text AS created_at, finished_at::text AS finished_at
  FROM audit_runs
  WHERE stage = 'discovery'
  ORDER BY created_at DESC
  LIMIT 40
`;

// Buckets stay monotonic within the day gate: a candidate that passed the quorum counts as
// theoretically confirmed through the whole exploitation round, and the practical count only
// ever rises when a reproduction lands.
const SQL_FINDING_COUNTS = `
  SELECT 1 AS id,
         COUNT(*) FILTER (WHERE status IN ('confirmed_report', 'exploiting', 'confirmed_exploitable'))::int AS confirmed,
         COUNT(*) FILTER (WHERE status = 'confirmed_exploitable')::int AS exploited,
         COUNT(*) FILTER (WHERE status = 'verifying')::int AS verifying,
         COUNT(*) FILTER (WHERE status = 'logged_medium')::int AS medium,
         COUNT(*) FILTER (WHERE status = 'already_reported')::int AS already_reported
  FROM public_findings_ledger
  WHERE ${PUBLIC_FINDINGS_AS_OF_TODAY}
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
  const dayStart = startOfUtcDay();
  const [settings, components, models, runs, findingCounts, tokens, feed] = await Promise.all([
    realtime.seal({ query: rawSql<PublicSettingsRow>(SQL_SETTINGS, []) }),
    realtime.seal({ query: rawSql<PublicComponentRow>(SQL_COMPONENTS, []) }),
    realtime.seal({ query: rawSql<PublicModelRow>(SQL_MODELS, [dayStart]) }),
    realtime.seal({ query: rawSql<PublicRunRow>(SQL_RUNS, []) }),
    realtime.seal({ query: rawSql<PublicFindingCountsRow>(SQL_FINDING_COUNTS, [dayStart]) }),
    realtime.seal({ query: rawSql<PublicTokenBucketRow>(SQL_TOKENS, []) }),
    realtime.seal({ query: rawSql<PublicFeedRow>(SQL_FEED, []) }),
  ]);

  return { settings, components, models, runs, findingCounts, tokens, feed };
}

export async function fetchInitialDashboardData(): Promise<InitialDashboardData> {
  const db = getPool();
  if (!db) {
    return { settings: [], components: [], models: [], runs: [], findingCounts: [], tokens: [], feed: [] };
  }
  const dayStart = startOfUtcDay();
  try {
    const [settings, components, models, runs, findingCounts, tokens, feed] = await Promise.all([
      db.query<PublicSettingsRow>(SQL_SETTINGS),
      db.query<PublicComponentRow>(SQL_COMPONENTS),
      db.query<PublicModelRow>(SQL_MODELS, [dayStart]),
      db.query<PublicRunRow>(SQL_RUNS),
      db.query<PublicFindingCountsRow>(SQL_FINDING_COUNTS, [dayStart]),
      db.query<PublicTokenBucketRow>(SQL_TOKENS),
      db.query<PublicFeedRow>(SQL_FEED),
    ]);
    return {
      settings: settings.rows,
      components: components.rows,
      models: models.rows,
      runs: runs.rows,
      findingCounts: findingCounts.rows,
      tokens: tokens.rows,
      feed: feed.rows,
    };
  } catch (error) {
    console.error("[dashboard] SSR query failed (schema may still be initializing):", error);
    return { settings: [], components: [], models: [], runs: [], findingCounts: [], tokens: [], feed: [] };
  }
}
