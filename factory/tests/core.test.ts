import { describe, expect, it } from "vitest";
import {
  classifyDiscoverySeverity,
  evaluateLaunchGate,
  evaluateQuorum,
  MAX_PRIOR_ART_REF_LEN,
  nextUtcMidnight,
  normalizePriorArtRefs,
  sandboxCostCeilingUsd,
  summarizeExploitSlots,
} from "../src/budget.ts";
import { PG_COMPONENTS, buildComponentInfoMarkdown, getComponentById } from "../src/components.ts";
import { buildKnownFindingsSection, buildPriorArtPrompt } from "../src/prompts.ts";

describe("budget & TPM gating", () => {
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
    gatewayLimitedUntil: null as Date | null,
  };

  it("blocks launches when paused, over TPM ceiling, over daily/total budget, gateway-limited, or at concurrency limit", () => {
    expect(evaluateLaunchGate(base)).toEqual({ allowed: true });
    expect(evaluateLaunchGate({ ...base, paused: true }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, runningCount: 4 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, rollingInputTpm: 480_000 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, dailySpendUsd: 1_500 }).allowed).toBe(false);
    expect(evaluateLaunchGate({ ...base, totalSpendUsd: 48_000 }).allowed).toBe(false);

    const now = new Date("2026-12-11T23:30:00.000Z");
    const blocked = evaluateLaunchGate({
      ...base,
      gatewayLimitedUntil: new Date("2026-12-12T00:00:00.000Z"),
      now,
    });
    expect(blocked.allowed).toBe(false);
    expect(!blocked.allowed && blocked.reason).toBe(
      "ai_gateway_daily_limit_reached (until 2026-12-12T00:00:00.000Z)",
    );
    expect(
      evaluateLaunchGate({
        ...base,
        gatewayLimitedUntil: new Date("2026-12-12T00:00:00.000Z"),
        now: new Date("2026-12-12T00:00:00.000Z"),
      }),
    ).toEqual({ allowed: true });
  });

  it("computes the next UTC midnight from the error timestamp, not from when it is processed", () => {
    expect(nextUtcMidnight(new Date("2026-12-11T23:59:59.000Z")).toISOString()).toBe(
      "2026-12-12T00:00:00.000Z",
    );
    expect(nextUtcMidnight(new Date("2026-12-12T00:00:01.000Z")).toISOString()).toBe(
      "2026-12-13T00:00:00.000Z",
    );
  });

  it("stops new launches once 31-day Vercel sandbox reservations reach 90% of the monthly budget", () => {
    expect(evaluateLaunchGate({ ...base, vercelReserved31dUsd: 8_999.99 })).toEqual({ allowed: true });
    const blocked = evaluateLaunchGate({ ...base, vercelReserved31dUsd: 9_000 });
    expect(blocked.allowed).toBe(false);
    expect(!blocked.allowed && blocked.reason).toMatch(/^vercel_budget_reached/);
  });

  it("prices a sandbox at full CPU for its whole timeout plus a transfer allowance", () => {
    // 4 vCPU x 0.75 h x ($0.128 CPU + 2 GB x $0.0212) = $0.5112, + $0.015 transfer + $0.0000006 creation
    expect(sandboxCostCeilingUsd({ vcpus: 4, durationMs: 45 * 60_000 })).toBe(0.5263);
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
      { slot: 1, verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: false, reachable: true },
      { slot: 2, verdict: "confirmed", severity: "critical", confidence: 0.85, superuserOnly: false, reachable: true },
      { slot: 3, verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, verdict: "uncertain", severity: "medium", confidence: 0.5, superuserOnly: false, reachable: true },
    ]);
    expect(strongQuorum.status).toBe("confirmed_report");
    expect(strongQuorum.finalSeverity).toBe("high");

    const singleRejectBlocks = evaluateQuorum([
      { slot: 1, verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: false, reachable: true },
      { slot: 2, verdict: "confirmed", severity: "high", confidence: 0.85, superuserOnly: false, reachable: true },
      { slot: 3, verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, verdict: "rejected", severity: "low", confidence: 0.92, superuserOnly: false, reachable: false },
    ]);
    expect(singleRejectBlocks.status).toBe("needs_triage");

    const superuserDowngraded = evaluateQuorum([
      { slot: 1, verdict: "confirmed", severity: "high", confidence: 0.9, superuserOnly: true, reachable: true },
      { slot: 2, verdict: "confirmed", severity: "high", confidence: 0.85, superuserOnly: true, reachable: true },
      { slot: 3, verdict: "confirmed", severity: "high", confidence: 0.88, superuserOnly: false, reachable: true },
      { slot: 4, verdict: "confirmed", severity: "high", confidence: 0.8, superuserOnly: false, reachable: true },
    ]);
    expect(superuserDowngraded.status).toBe("rejected");
  });
});

describe("exploit slot summary", () => {
  it("stays pending while any slot has neither a verdict nor exhausted attempts", () => {
    const summary = summarizeExploitSlots([
      { slot: 1, outcome: "not_reproduced", exhausted: false },
      { slot: 2, outcome: undefined, exhausted: false },
      { slot: 3, outcome: undefined, exhausted: true },
      { slot: 4, outcome: "refused", exhausted: false },
    ]);
    expect(summary.status).toBe("pending");
  });

  it("confirms on the first reproduced slot even while other slots are still open", () => {
    const summary = summarizeExploitSlots([
      { slot: 1, outcome: "not_reproduced", exhausted: false },
      { slot: 2, outcome: "exploited", exhausted: false },
      { slot: 3, outcome: undefined, exhausted: false },
      { slot: 4, outcome: "exploited", exhausted: false },
    ]);
    expect(summary.status).toBe("confirmed");
    expect(summary.exploitedSlot).toBe(2);
  });

  it("closes as not_reproduced only when every slot returned a verdict or exhausted", () => {
    const summary = summarizeExploitSlots([
      { slot: 1, outcome: "not_reproduced", exhausted: false },
      { slot: 2, outcome: "refused", exhausted: false },
      { slot: 3, outcome: "inconclusive", exhausted: false },
      { slot: 4, outcome: undefined, exhausted: true },
    ]);
    expect(summary.status).toBe("not_reproduced");
    expect(summary.summary).toContain("1 not reproduced");
    expect(summary.summary).toContain("1 refused");
    expect(summary.summary).toContain("1 inconclusive");
    expect(summary.summary).toContain("1 exhausted");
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

describe("dedup prompts", () => {
  it("lists already-catalogued findings so a scan skips them, and says so when none exist", () => {
    expect(buildKnownFindingsSection([])).toContain("none yet");

    const section = buildKnownFindingsSection([
      { severity: "high", status: "confirmed_report", title: "OOB read in foo()", file_path: "src/backend/x.c", symbol_name: "foo" },
      { severity: "medium", status: "logged_medium", title: "leak in bar", file_path: "src/backend/y.c", symbol_name: null },
    ]);
    expect(section).toContain("do NOT re-report");
    expect(section).toContain("(2)");
    expect(section).toContain("OOB read in foo() — src/backend/x.c (foo)");
    expect(section).toContain("leak in bar — src/backend/y.c");
    expect(section).not.toContain("(null)");
  });

  it("builds a prior-art research prompt that names the candidate and the CVE sources, forcing a json verdict", () => {
    const prompt = buildPriorArtPrompt({
      id: "f1",
      componentId: "pg-dump",
      title: "stats restore privilege escalation",
      severity: "high",
      filePath: "src/bin/pg_dump/pg_dump.c",
      symbolName: "dumpRelationStats",
      summary: "attacker-controlled stats run as the restoring superuser",
      callChain: "restore -> dumpRelationStats",
      commitSha: "cafebabe",
      verifiedCallChain: "entry -> dumpRelationStats at pg_dump.c:1",
    });
    expect(prompt).toContain("cafebabe");
    expect(prompt).toContain("dumpRelationStats");
    expect(prompt).toContain("git log");
    expect(prompt).toContain("postgresql.org/support/security");
    expect(prompt).toContain("do NOT write exploit scripts");
    expect(prompt).toContain('"status": "known" | "novel"');
    expect(prompt).toContain("When unsure, choose \"novel\"");
    // The candidate's specifics must never be sent to an external keyword-search endpoint.
    expect(prompt).not.toContain("nvd.nist.gov");
    expect(prompt).toContain("git blame");
    expect(prompt).toContain("relatedRefs");
    expect(prompt).toContain("different mechanism");
    expect(prompt).toContain("perhaps without adequate justification");
  });

  it("normalizes adjacent prior-art refs: trims, drops blanks, dedupes, bounds length, caps count", () => {
    expect(normalizePriorArtRefs(undefined)).toEqual([]);
    expect(normalizePriorArtRefs(["  CVE-2010-3433 ", "", "   "])).toEqual(["CVE-2010-3433"]);
    expect(normalizePriorArtRefs(["CVE-1", "CVE-1", " CVE-1 "])).toEqual(["CVE-1"]);
    expect(normalizePriorArtRefs(["a", "b", "c", "d", "e", "f", "g"])).toEqual(["a", "b", "c", "d", "e"]);
    expect(normalizePriorArtRefs([`x${"y".repeat(500)}`])[0]).toHaveLength(MAX_PRIOR_ART_REF_LEN);
  });
});
