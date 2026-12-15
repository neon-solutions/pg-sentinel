// Verified Neon AI Gateway limits for org-fancy-term-96490259:
// - Verified org per-model default: 600,000 input TPM + 600,000 output TPM
// - Org aggregate default: 1,200,000 TPM (aligned with Databricks FMAPI workspace cap)
export const VERIFIED_MODEL_TPM_LIMIT = 600_000;
export const VERIFIED_ORG_TPM_LIMIT = 1_200_000;

// Vercel Sandbox list rates for iad1 (vercel.com/docs/vercel-sandbox/pricing, checked 2026-12-10).
// Each vCPU comes with 2 GB of provisioned memory.
export const VERCEL_SANDBOX_PRICING = {
  activeCpuPerVcpuHourUsd: 0.128,
  memoryPerGbHourUsd: 0.0212,
  memoryGbPerVcpu: 2,
  creationUsd: 0.6 / 1_000_000,
  dataTransferPerGbUsd: 0.15,
} as const;

const DATA_TRANSFER_ALLOWANCE_GB = 0.1;

export const VERCEL_BUDGET_STOP_RATIO = 0.9;

export interface SandboxShape {
  readonly vcpus: number;
  readonly timeoutMs: number;
}

// Worst case for one sandbox: 100% CPU on every vCPU for the whole duration.
export function sandboxCostCeilingUsd(input: { vcpus: number; durationMs: number }): number {
  const p = VERCEL_SANDBOX_PRICING;
  const hours = input.durationMs / 3_600_000;
  const perVcpuHour = p.activeCpuPerVcpuHourUsd + p.memoryGbPerVcpu * p.memoryPerGbHourUsd;
  const cost =
    hours * input.vcpus * perVcpuHour +
    p.creationUsd +
    DATA_TRANSFER_ALLOWANCE_GB * p.dataTransferPerGbUsd;
  return Math.ceil(cost * 10_000) / 10_000;
}

export interface LaunchGateInput {
  readonly paused: boolean;
  readonly runningCount: number;
  readonly maxConcurrentRuns: number;
  readonly rollingInputTpm: number;
  readonly tpmInputCeiling: number;
  readonly dailySpendUsd: number;
  readonly dailyBudgetUsd: number;
  readonly totalSpendUsd: number;
  readonly totalBudgetUsd: number;
  readonly vercelReserved31dUsd: number;
  readonly vercelMonthlyBudgetUsd: number;
  readonly gatewayLimitedUntil: Date | null;
  readonly now?: Date;
}

// Verified against live Neon AI Gateway 429 Retry-After headers: daily spend limits reset at 00:00 UTC.
export function nextUtcMidnight(at: Date): Date {
  return new Date(Date.UTC(at.getUTCFullYear(), at.getUTCMonth(), at.getUTCDate() + 1));
}

export type LaunchGateDecision =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly reason: string };

export function evaluateLaunchGate(input: LaunchGateInput): LaunchGateDecision {
  if (input.paused) {
    return { allowed: false, reason: "factory_paused" };
  }
  if (input.totalSpendUsd >= input.totalBudgetUsd) {
    return {
      allowed: false,
      reason: `total_budget_reached ($${input.totalSpendUsd.toFixed(2)} >= $${input.totalBudgetUsd.toFixed(2)})`,
    };
  }
  const vercelStopUsd = input.vercelMonthlyBudgetUsd * VERCEL_BUDGET_STOP_RATIO;
  if (input.vercelReserved31dUsd >= vercelStopUsd) {
    return {
      allowed: false,
      reason: `vercel_budget_reached ($${input.vercelReserved31dUsd.toFixed(2)} reserved in 31 days >= $${vercelStopUsd.toFixed(2)}, ${VERCEL_BUDGET_STOP_RATIO * 100}% of $${input.vercelMonthlyBudgetUsd.toFixed(2)})`,
    };
  }
  if (input.dailySpendUsd >= input.dailyBudgetUsd) {
    return {
      allowed: false,
      reason: `daily_budget_reached ($${input.dailySpendUsd.toFixed(2)} >= $${input.dailyBudgetUsd.toFixed(2)})`,
    };
  }
  const nowMs = (input.now ?? new Date()).getTime();
  if (input.gatewayLimitedUntil && input.gatewayLimitedUntil.getTime() > nowMs) {
    return {
      allowed: false,
      reason: `ai_gateway_daily_limit_reached (until ${input.gatewayLimitedUntil.toISOString()})`,
    };
  }
  if (input.runningCount >= input.maxConcurrentRuns) {
    return {
      allowed: false,
      reason: `concurrency_limit (${input.runningCount}/${input.maxConcurrentRuns})`,
    };
  }
  if (input.rollingInputTpm >= input.tpmInputCeiling) {
    return {
      allowed: false,
      reason: `tpm_throttle (${input.rollingInputTpm}/${input.tpmInputCeiling} input TPM)`,
    };
  }
  return { allowed: true };
}

export type ExploitOutcome = "exploited" | "not_reproduced" | "refused" | "inconclusive";

export interface ExploitSlotState {
  readonly slot: number;
  // Set when a run finished with a verdict; absent while the slot is unlaunched or only failed so far.
  readonly outcome?: ExploitOutcome;
  // True once the slot burned through its failed-attempt cap without a verdict.
  readonly exhausted: boolean;
}

export interface ExploitSummary {
  readonly status: "pending" | "confirmed" | "not_reproduced";
  readonly exploitedSlot?: number;
  readonly summary: string;
}

// One successful reproduction is enough to call a candidate practically confirmed; everything short of
// that keeps the slot open until it returns a verdict or exhausts its attempts.
export function summarizeExploitSlots(slots: readonly ExploitSlotState[]): ExploitSummary {
  const exploited = slots.filter((s) => s.outcome === "exploited").map((s) => s.slot);
  if (exploited.length > 0) {
    const slot = Math.min(...exploited);
    return {
      status: "confirmed",
      exploitedSlot: slot,
      summary: `Reproduced in a live sandbox by exploit slot ${slot}.`,
    };
  }
  const open = slots.some((s) => s.outcome === undefined && !s.exhausted);
  if (open) {
    return { status: "pending", summary: "Exploitation attempts still running or scheduled." };
  }
  const tally = (outcome: ExploitOutcome) => slots.filter((s) => s.outcome === outcome).length;
  const failed = slots.filter((s) => s.exhausted && s.outcome === undefined).length;
  return {
    status: "not_reproduced",
    summary:
      `No slot reproduced the issue (${tally("not_reproduced")} not reproduced, ` +
      `${tally("refused")} refused, ${tally("inconclusive")} inconclusive, ${failed} exhausted).`,
  };
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type DiscoveryAction = "verify" | "log_medium" | "discard";

export function classifyDiscoverySeverity(severity: string): DiscoveryAction {
  const normalized = severity.trim().toLowerCase();
  if (normalized === "critical" || normalized === "high") return "verify";
  if (normalized === "medium") return "log_medium";
  return "discard";
}

export type VerificationVerdictValue = "confirmed" | "rejected" | "uncertain";

export interface VerificationVote {
  readonly slot: number;
  readonly verdict: VerificationVerdictValue;
  readonly severity: Severity;
  readonly confidence: number;
  readonly superuserOnly: boolean;
  readonly reachable: boolean;
}

export interface QuorumResult {
  readonly status: "confirmed_report" | "rejected" | "needs_triage";
  readonly confirmedCount: number;
  readonly rejectedCount: number;
  readonly uncertainCount: number;
  readonly avgConfidence: number;
  readonly finalSeverity: Severity;
  readonly summary: string;
}

export function evaluateQuorum(votes: readonly VerificationVote[]): QuorumResult {
  const total = votes.length;
  const confirmed = votes.filter((v) => v.verdict === "confirmed" && !v.superuserOnly && v.reachable);
  const rejected = votes.filter((v) => v.verdict === "rejected" || v.superuserOnly || !v.reachable);
  const uncertain = votes.filter(
    (v) => v.verdict === "uncertain" && !v.superuserOnly && v.reachable,
  );

  const avgConfidence =
    total === 0
      ? 0
      : Math.round((votes.reduce((sum, v) => sum + v.confidence, 0) / total) * 100) / 100;

  const criticalVotes = confirmed.filter((v) => v.severity === "critical").length;
  const highOrAboveVotes = confirmed.filter(
    (v) => v.severity === "critical" || v.severity === "high",
  ).length;
  const finalSeverity: Severity =
    criticalVotes >= 2 ? "critical" : highOrAboveVotes >= 2 ? "high" : "medium";

  // High bar for anti-noise: require >= 3 of 4 independent confirmations,
  // zero disqualifying rejections, average confidence >= 0.75, and severity >= high.
  if (
    total >= 4 &&
    confirmed.length >= 3 &&
    rejected.length === 0 &&
    avgConfidence >= 0.75 &&
    (finalSeverity === "critical" || finalSeverity === "high")
  ) {
    return {
      status: "confirmed_report",
      confirmedCount: confirmed.length,
      rejectedCount: rejected.length,
      uncertainCount: uncertain.length,
      avgConfidence,
      finalSeverity,
      summary: `Confirmed by ${confirmed.length}/${total} independent auditors (avg confidence ${avgConfidence}).`,
    };
  }

  if (rejected.length >= 2 || (total >= 4 && confirmed.length <= 1)) {
    return {
      status: "rejected",
      confirmedCount: confirmed.length,
      rejectedCount: rejected.length,
      uncertainCount: uncertain.length,
      avgConfidence,
      finalSeverity,
      summary: `Filtered out as noise (${confirmed.length} confirmed, ${rejected.length} rejected, ${uncertain.length} uncertain).`,
    };
  }

  return {
    status: "needs_triage",
    confirmedCount: confirmed.length,
    rejectedCount: rejected.length,
    uncertainCount: uncertain.length,
    avgConfidence,
    finalSeverity,
    summary: `Mixed quorum (${confirmed.length}/${total} confirmed, ${rejected.length} rejected); held out of high-priority reports.`,
  };
}

// Adjacent prior-art references come straight from a model, so trim them, bound each so one runaway
// entry can't bloat the stored field, drop blanks and duplicates, and keep at most a handful in order.
export const MAX_PRIOR_ART_REFS = 5;
export const MAX_PRIOR_ART_REF_LEN = 200;

export function normalizePriorArtRefs(refs: readonly string[] | undefined): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of refs ?? []) {
    const ref = raw.trim().slice(0, MAX_PRIOR_ART_REF_LEN);
    if (ref.length === 0 || seen.has(ref)) continue;
    seen.add(ref);
    out.push(ref);
    if (out.length === MAX_PRIOR_ART_REFS) break;
  }
  return out;
}
