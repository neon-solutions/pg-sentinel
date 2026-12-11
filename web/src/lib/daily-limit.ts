import type { PublicRunRow, PublicSettingsRow, PublicTokenBucketRow } from "./queries";

export interface DailyLimitState {
  pausedForDay: boolean;
  resumesAtIso: string | null;
}

// Postgres timestamptz::text uses a space separator and short offset ("2026-12-12 00:00:00+00"),
// which Safari rejects in Date.parse; normalize to ISO 8601 before parsing.
export function parseTimestampMs(value: string | null | undefined): number {
  if (!value) return Number.NaN;
  const trimmed = value.trim();
  const normalized = trimmed
    .replace(/^(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}(?:\.\d+)?)/, "$1T$2")
    .replace(/([+-]\d{2})$/, "$1:00");
  return Date.parse(normalized);
}

export function utcDayStartMs(nowMs: number): number {
  const day = new Date(nowMs);
  day.setUTCHours(0, 0, 0, 0);
  return day.getTime();
}

// Anchors SSR and initial hydration to the server render timestamp, then advances with every live
// Realtime tick from Postgres so the daily-limit UI clears at 00:00 UTC without a page reload.
export function resolveReferenceNowMs(renderedAtMs: number, lastTickAt: string | null | undefined): number {
  const tickMs = parseTimestampMs(lastTickAt);
  return Number.isFinite(tickMs) ? Math.max(renderedAtMs, tickMs) : renderedAtMs;
}

export function computeDailySpendUsd(
  tokens: readonly Pick<PublicTokenBucketRow, "cost_usd" | "recorded_at">[],
  nowMs: number,
): number {
  const start = utcDayStartMs(nowMs);
  let sum = 0;
  for (const token of tokens) {
    const recordedMs = parseTimestampMs(token.recorded_at);
    if (Number.isFinite(recordedMs) && recordedMs >= start) {
      sum += Number(token.cost_usd || 0);
    }
  }
  return sum;
}

export function computeDailyLimitState(input: {
  settings: Pick<PublicSettingsRow, "paused" | "daily_budget_usd" | "gateway_limited_until"> | undefined;
  dailySpendUsd: number;
  nowMs: number;
}): DailyLimitState {
  const { settings, dailySpendUsd, nowMs } = input;
  if (!settings || settings.paused) {
    return { pausedForDay: false, resumesAtIso: null };
  }

  const untilMs = parseTimestampMs(settings.gateway_limited_until);
  if (Number.isFinite(untilMs) && untilMs > nowMs) {
    return { pausedForDay: true, resumesAtIso: new Date(untilMs).toISOString() };
  }

  const dailyBudgetUsd = Number(settings.daily_budget_usd);
  if (Number.isFinite(dailyBudgetUsd) && dailyBudgetUsd > 0 && dailySpendUsd >= dailyBudgetUsd) {
    const nextMidnight = new Date(nowMs);
    nextMidnight.setUTCHours(24, 0, 0, 0);
    return { pausedForDay: true, resumesAtIso: nextMidnight.toISOString() };
  }

  return { pausedForDay: false, resumesAtIso: null };
}

export function resolveComponentDisplayStatus(
  status: string,
  context: { pausedForDay: boolean; activeRuns: number },
): string {
  if (context.pausedForDay && context.activeRuns === 0 && status === "scanning") {
    return "scheduled_tomorrow";
  }
  return status;
}

export function resolveRunDisplayStatus(
  run: Pick<PublicRunRow, "status" | "created_at" | "finished_at">,
  context: { pausedForDay: boolean; nowMs: number },
): string {
  if (run.status !== "throttled") return run.status;
  if (!context.pausedForDay) return "throttled";
  const eventMs = parseTimestampMs(run.finished_at ?? run.created_at);
  if (Number.isFinite(eventMs) && eventMs >= utcDayStartMs(context.nowMs)) {
    return "scheduled_tomorrow";
  }
  return "throttled";
}
