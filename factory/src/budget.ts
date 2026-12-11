// Verified Neon AI Gateway limits for org-fancy-term-96490259:
// - Verified org per-model default: 600,000 input TPM + 600,000 output TPM
// - Org aggregate default: 1,200,000 TPM (aligned with Databricks FMAPI workspace cap)
export const VERIFIED_MODEL_TPM_LIMIT = 600_000;
export const VERIFIED_ORG_TPM_LIMIT = 1_200_000;

// Gemini 4 Neon / Argon family rates ($ per 1M tokens)
export const MODEL_PRICING_PER_M_TOKENS = {
  inputUsd: 4.0,
  outputUsd: 20.0,
  cachedInputUsd: 0.2,
} as const;

export function estimateUsdCost(
  inputTokens: number,
  outputTokens: number,
  cachedInputTokens = 0,
): number {
  const billableInput = Math.max(0, inputTokens - cachedInputTokens);
  const cost =
    (billableInput * MODEL_PRICING_PER_M_TOKENS.inputUsd +
      cachedInputTokens * MODEL_PRICING_PER_M_TOKENS.cachedInputUsd +
      outputTokens * MODEL_PRICING_PER_M_TOKENS.outputUsd) /
    1_000_000;
  return Math.round(cost * 10_000) / 10_000;
}

// Vercel Sandbox list rates for iad1 (vercel.com/docs/vercel-sandbox/pricing, checked 2026-12-10).
// Each vCPU comes with 2 GB of provisioned memory.
export const VERCEL_SANDBOX_PRICING = {
  activeCpuPerVcpuHourUsd: 0.128,
  memoryPerGbHourUsd: 0.0212,
  memoryGbPerVcpu: 2,
  creationUsd: 0.6 / 1_000_000,
  dataTransferPerGbUsd: 0.15,
} as const;

// Billed outbound transfer has been under 1 MB per run; 0.1 GB keeps the ceiling an upper bound.
const DATA_TRANSFER_ALLOWANCE_GB = 0.1;

export const VERCEL_BUDGET_STOP_RATIO = 0.9;

export interface SandboxShape {
  readonly vcpus: number;
  readonly timeoutMs: number;
}

// Worst case for one sandbox: 100% CPU on every vCPU for the full timeout. Billed spend
// stays below this because the sandbox cannot outlive its timeout and mostly waits on the model.
export function sandboxCostCeilingUsd(shape: SandboxShape): number {
  const p = VERCEL_SANDBOX_PRICING;
  const hours = shape.timeoutMs / 3_600_000;
  const perVcpuHour = p.activeCpuPerVcpuHourUsd + p.memoryGbPerVcpu * p.memoryPerGbHourUsd;
  const cost =
    hours * shape.vcpus * perVcpuHour +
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
  readonly engine: "deepsec" | "pi";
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
