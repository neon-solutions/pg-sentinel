import { describe, expect, it } from "vitest";
import {
  classifyDiscoverySeverity,
  estimateUsdCost,
  evaluateLaunchGate,
  evaluateQuorum,
  sandboxCostCeilingUsd,
} from "../src/budget.ts";
import { PG_COMPONENTS, buildComponentInfoMarkdown, getComponentById } from "../src/components.ts";

describe("budget & TPM gating", () => {
  it("blocks launches when paused, over TPM ceiling, over daily/total budget, or at concurrency limit", () => {
    const base = {
      paused: false,
      runningCount: 1,
      maxConcurrentRuns: 4,
      rollingInputTpm: 120_000,
      tpmInputCeiling: 480_000,
      dailySpendUsd: 50,
      dailyBudgetUsd: 1_500,
      totalSpendUsd: 500,
      totalBudgetUsd: 48_000,
      vercelReserved31dUsd: 100,
      vercelMonthlyBudgetUsd: 10_000,
    };

    expect(evaluateLaunchGate(base)).toEqual({ allowed: true });
    expect(evaluateLaunchGate({ ...base, paused: true }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, runningCount: 4 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, rollingInputTpm: 480_000 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, dailySpendUsd: 1_500 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, totalSpendUsd: 48_000 }).allowed).toBe(false);
  });

  it("stops new launches once 31-day Vercel sandbox reservations reach 90% of the monthly budget", () => {
    const base = {
      paused: false,
      runningCount: 0,
      maxConcurrentRuns: 4,
      rollingInputTpm: 0,
      tpmInputCeiling: 480_000,
      dailySpendUsd: 0,
      dailyBudgetUsd: 1_500,
      totalSpendUsd: 0,
      totalBudgetUsd: 48_000,
      vercelMonthlyBudgetUsd: 10_000,
    };

    expect(evaluateLaunchGate({ ...base, vercelReserved31dUsd: 8_999.99 })).toEqual({ allowed: true });
    const blocked = evaluateLaunchGate({ ...base, vercelReserved31dUsd: 9_000 });
    expect(blocked.allowed).toBe(false);
    expect(!blocked.allowed && blocked.reason).toMatch(/^vercel_budget_reached/);
  });

  it("prices a sandbox at full CPU for its whole timeout plus a transfer allowance", () => {
    // 4 vCPU x 0.75 h x ($0.128 CPU + 2 GB x $0.0212) = $0.5112, + $0.015 transfer + $0.0000006 creation
    expect(sandboxCostCeilingUsd({ vcpus: 4, timeoutMs: 45 * 60_000 })).toBe(0.5263);
  });

  it("estimates USD spend accurately with cached input discount", () => {
    // 1M input (500k cached, 500k uncached) + 100k output
    // uncached = 0.5 * $4 = $2.00; cached = 0.5 * $0.20 = $0.10; output = 0.1 * $20 = $2.00 => $4.10
    expect(estimateUsdCost(1_000_000, 100_000, 500_000)).toBeCloseTo(4.1, 6);
  });

  it("routes critical/high to verification, medium to quiet log, and discards low/info", () => {
    expect(classifyDiscoverySeverity("critical")).toBe("verify");
    expect(classifyDiscoverySeverity("high")).toBe("verify");
    expect(classifyDiscoverySeverity("medium")).toBe("log_medium");
    expect(classifyDiscoverySeverity("low")).toBe("discard");
    expect(classifyDiscoverySeverity("info")).toBe("discard");
  });

  it("requires >= 3/4 confirmed, 0 hard rejections, reachable, and non-superuser for confirmed_report", () => {
    const strongQuorum = evaluateQuorum([
      { slot: 1, engine: "deepsec", verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: false, reachable: true },
      { slot: 2, engine: "deepsec", verdict: "confirmed", severity: "critical", confidence: 0.85, superuserOnly: false, reachable: true },
      { slot: 3, engine: "pi", verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, engine: "pi", verdict: "uncertain", severity: "medium", confidence: 0.5, superuserOnly: false, reachable: true },
    ]);
    expect(strongQuorum.status).toBe("confirmed_report");
    expect(strongQuorum.finalSeverity).toBe("high");

    const singleRejectBlocks = evaluateQuorum([
      { slot: 1, engine: "deepsec", verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: false, reachable: true },
      { slot: 2, engine: "deepsec", verdict: "confirmed", severity: "high", confidence: 0.85, superuserOnly: false, reachable: true },
      { slot: 3, engine: "pi", verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, engine: "pi", verdict: "rejected", severity: "low", confidence: 0.92, superuserOnly: false, reachable: false },
    ]);
    expect(singleRejectBlocks.status).toBe("needs_triage");

    const superuserDowngraded = evaluateQuorum([
      { slot: 1, engine: "deepsec", verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: true, reachable: true },
      { slot: 2, engine: "deepsec", verdict: "confirmed", severity: "high", confidence: 0.85, superuserOnly: true, reachable: true },
      { slot: 3, engine: "pi", verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, engine: "pi", verdict: "confirmed", severity: "high", confidence: 0.8, superuserOnly: false, reachable: true },
    ]);
    expect(superuserDowngraded.status).toBe("rejected");
  });
});

describe("PostgreSQL trust-boundary partition", () => {
  it("defines 18 unique components with valid src/ or contrib/ paths", () => {
    expect(PG_COMPONENTS).toHaveLength(18);
    const ids = new Set(PG_COMPONENTS.map((c) => c.id));
    expect(ids.size).toBe(18);
    for (const c of PG_COMPONENTS) {
      expect(c.paths.length).toBeGreaterThan(0);
      expect(c.paths.every((p) => p.startsWith("src/") || p.startsWith("contrib/"))).toBe(true);
      expect(getComponentById(c.id)?.name).toBe(c.name);
    }
    const info = buildComponentInfoMarkdown(PG_COMPONENTS[0]!, "deadbeef");
    expect(info).toContain("deadbeef");
    expect(info).toContain("src/backend/libpq");
  });
});
