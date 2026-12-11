import type { ModelId } from "./models.ts";

export interface ScanRun {
  readonly model: string;
  readonly status: "running" | "completing" | "completed" | "failed" | "throttled";
  // Launch failures never reached a sandbox and don't count toward the attempt cap.
  readonly hadSandbox: boolean;
}

export interface ScanPlan {
  readonly pending: readonly ModelId[];
  readonly completed: readonly ModelId[];
  readonly exhausted: readonly ModelId[];
  readonly activeRuns: number;
}

// The discovery runs of one scan: one per configured model, retried until it completes or fails `maxAttempts` times.
export function planScan(models: readonly ModelId[], runs: readonly ScanRun[], maxAttempts: number): ScanPlan {
  const isActive = (r: ScanRun) => r.status === "running" || r.status === "completing";
  const pending: ModelId[] = [];
  const completed: ModelId[] = [];
  const exhausted: ModelId[] = [];
  for (const model of models) {
    const own = runs.filter((r) => r.model === model);
    if (own.some(isActive)) continue;
    if (own.some((r) => r.status === "completed")) completed.push(model);
    else if (own.filter((r) => r.status === "failed" && r.hadSandbox).length >= maxAttempts) exhausted.push(model);
    else pending.push(model);
  }
  return { pending, completed, exhausted, activeRuns: runs.filter(isActive).length };
}

export function isScanDone(plan: ScanPlan): boolean {
  return plan.pending.length === 0 && plan.activeRuns === 0;
}
