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

export type DiscoveryChoice =
  | { readonly kind: "resume"; readonly componentId: string; readonly model: ModelId }
  | { readonly kind: "start_new"; readonly model: ModelId };

// Prefers models still owed by an in-progress scan, while keeping each model within its per-model cap
// and bounding how many components stay scanning at once when one model lags.
export function pickNextDiscovery(input: {
  models: readonly ModelId[];
  scanning: ReadonlyArray<{ readonly componentId: string; readonly runs: readonly ScanRun[] }>;
  activeByModel: ReadonlyMap<string, number>;
  maxPerModel: number;
  maxAttempts: number;
}): DiscoveryChoice | undefined {
  const hasCapacity = (model: ModelId) => (input.activeByModel.get(model) ?? 0) < input.maxPerModel;
  for (const scan of input.scanning) {
    const plan = planScan(input.models, scan.runs, input.maxAttempts);
    const model = plan.pending.find(hasCapacity);
    if (model) return { kind: "resume", componentId: scan.componentId, model };
  }
  // Cap concurrent in-progress scans to 2x per-model concurrency so faster models stay busy without
  // queueing every component behind one slower model.
  if (input.scanning.length >= input.maxPerModel * 2) return undefined;
  const model = input.models.find(hasCapacity);
  return model ? { kind: "start_new", model } : undefined;
}
