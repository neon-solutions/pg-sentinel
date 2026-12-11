import { describe, expect, it } from "vitest";
import { buildPiModelsJson, MODEL_IDS, piModelRef, runCostUsd } from "../src/models.ts";
import { isScanDone, pickNextDiscovery, planScan, type ScanRun } from "../src/scan-plan.ts";

describe("runCostUsd", () => {
  it("prices uncached input, cache reads, cache writes, and output at the model's rates", () => {
    // Claude Opus 5.5: 100k uncached x $4 + 400k cache read x $0.20 + 20k cache write x $5 + 10k output x $20
    const calls = [{ input: 100_000, output: 10_000, cacheRead: 400_000, cacheWrite: 20_000 }];
    expect(runCostUsd("claude-opus-5-5", calls)).toBeCloseTo(0.4 + 0.08 + 0.1 + 0.2, 4);
  });

  it("bills a GPT-6 Astra request above 272k prompt tokens at the long-context rates", () => {
    const short = { input: 2_000, output: 1_000, cacheRead: 270_000, cacheWrite: 0 };
    const long = { input: 2_000, output: 1_000, cacheRead: 271_000, cacheWrite: 0 };
    // 272k prompt: 2k x $10 + 270k x $1 + 1k x $50
    expect(runCostUsd("gpt-6-astra", [short])).toBeCloseTo(0.02 + 0.27 + 0.05, 4);
    // 273k prompt: 2k x $20 + 271k x $2 + 1k x $75
    expect(runCostUsd("gpt-6-astra", [long])).toBeCloseTo(0.04 + 0.542 + 0.075, 4);
  });
});

describe("pi models.json", () => {
  it("defines exactly the provider that each model reference names", () => {
    for (const id of MODEL_IDS) {
      const [provider, model] = piModelRef(id).split("/");
      const config = JSON.parse(buildPiModelsJson("https://gateway.example", id));
      expect(Object.keys(config.providers)).toEqual([provider]);
      expect(config.providers[provider!].models.map((m: { id: string }) => m.id)).toEqual([model]);
    }
  });
});

describe("planScan", () => {
  const models = ["kimi-k3-1-pro", "gemini-4-neon", "claude-opus-5-5"] as const;
  const run = (model: string, status: ScanRun["status"], hadSandbox = true): ScanRun => ({ model, status, hadSandbox });

  it("launches every model of a new scan", () => {
    const plan = planScan(models, [], 3);
    expect(plan.pending).toEqual(models);
    expect(isScanDone(plan)).toBe(false);
  });

  it("retries a failed model until it fails in a sandbox the maximum number of times", () => {
    const runs = [
      run("kimi-k3-1-pro", "completed"),
      run("gemini-4-neon", "failed"),
      run("gemini-4-neon", "failed", false),
      run("claude-opus-5-5", "failed"),
      run("claude-opus-5-5", "failed"),
      run("claude-opus-5-5", "failed"),
    ];
    const plan = planScan(models, runs, 3);
    expect(plan).toEqual({
      pending: ["gemini-4-neon"],
      completed: ["kimi-k3-1-pro"],
      exhausted: ["claude-opus-5-5"],
      activeRuns: 0,
    });
  });

  it("does not count throttled runs toward the attempt cap", () => {
    const runs = [
      run("kimi-k3-1-pro", "throttled"),
      run("kimi-k3-1-pro", "throttled"),
      run("kimi-k3-1-pro", "throttled"),
      run("kimi-k3-1-pro", "throttled"),
    ];
    const plan = planScan(models, runs, 3);
    expect(plan.pending).toContain("kimi-k3-1-pro");
    expect(plan.exhausted).toEqual([]);
  });

  it("is done only when no model is pending and no run is active, including runs of removed models", () => {
    const finished = [run("kimi-k3-1-pro", "completed"), run("gemini-4-neon", "completed"), run("claude-opus-5-5", "completed")];
    expect(isScanDone(planScan(models, finished, 3))).toBe(true);
    expect(isScanDone(planScan(models, [...finished, run("gpt-6-astra", "running")], 3))).toBe(false);
  });
});

describe("pickNextDiscovery", () => {
  const models = ["kimi-k3-1-pro", "gemini-4-neon", "claude-opus-5-5"] as const;
  const run = (model: string, status: ScanRun["status"]): ScanRun => ({ model, status, hadSandbox: true });

  it("skips a model already at the per-model cap and starts a free model instead", () => {
    const choice = pickNextDiscovery({
      models,
      scanning: [
        {
          componentId: "comp-a",
          runs: [run("kimi-k3-1-pro", "completed"), run("claude-opus-5-5", "completed"), run("gemini-4-neon", "failed")],
        },
      ],
      activeByModel: new Map([["gemini-4-neon", 2]]),
      maxPerModel: 2,
      maxAttempts: 3,
    });
    expect(choice).toEqual({ kind: "start_new", model: "kimi-k3-1-pro" });
  });

  it("stops starting new scans once scanning components reach the cap", () => {
    const waitingOnGemini = (componentId: string) => ({
      componentId,
      runs: [run("kimi-k3-1-pro", "completed"), run("claude-opus-5-5", "completed"), run("gemini-4-neon", "failed")],
    });
    const choice = pickNextDiscovery({
      models,
      scanning: [waitingOnGemini("a"), waitingOnGemini("b"), waitingOnGemini("c"), waitingOnGemini("d")],
      activeByModel: new Map([["gemini-4-neon", 2]]),
      maxPerModel: 2,
      maxAttempts: 3,
    });
    expect(choice).toBeUndefined();
  });

  it("resumes an existing scan's pending model when it has capacity", () => {
    const choice = pickNextDiscovery({
      models,
      scanning: [{ componentId: "comp-a", runs: [run("kimi-k3-1-pro", "completed")] }],
      activeByModel: new Map([
        ["kimi-k3-1-pro", 2],
        ["gemini-4-neon", 1],
      ]),
      maxPerModel: 2,
      maxAttempts: 3,
    });
    expect(choice).toEqual({ kind: "resume", componentId: "comp-a", model: "gemini-4-neon" });
  });
});
