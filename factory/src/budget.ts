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
