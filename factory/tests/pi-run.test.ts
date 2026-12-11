import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { classifyGatewayLimit, PI_EXTRACT_PATH, piRunCommands, piSandboxFiles, readPiRun } from "../src/pi-run.ts";

const dir = mkdtempSync(join(tmpdir(), "pi-run-"));
const extractor = join(dir, "pi-extract.cjs");
writeFileSync(extractor, piSandboxFiles()[PI_EXTRACT_PATH]!);
afterAll(() => rmSync(dir, { recursive: true, force: true }));

function assistantEnd(message: Record<string, unknown>): string {
  return JSON.stringify({ type: "message_end", message: { role: "assistant", content: [], ...message } });
}

function eventsFile(name: string, lines: string[]): string {
  const path = join(dir, name);
  writeFileSync(path, lines.join("\n") + "\n");
  return path;
}

const gatewayRateLimit = assistantEnd({
  stopReason: "error",
  usage: { input: 1200, output: 10, cacheRead: 0, cacheWrite: 0 },
  errorMessage:
    '{"error_code":"REQUEST_LIMIT_EXCEEDED","message":"You\'ve exceeded your AI Gateway input token limit for model \\"databricks-gemini-4-neon\\" (600000 input tokens per minute)."}',
});
const gatewayDailyLimitJson = assistantEnd({
  stopReason: "error",
  usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  errorMessage:
    '429: {"error_code":"REQUEST_LIMIT_EXCEEDED","message":"You\'ve reached your AI Gateway daily spend limit. You can retry after it resets, or ask Neon support to raise it"}',
});
const gatewayDailyLimitAnthropic = assistantEnd({
  stopReason: "error",
  usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  errorMessage:
    "429 You've reached your AI Gateway daily spend limit. You can retry after it resets, or ask Neon support to raise it: https://console.neon.tech/app/projects?modal=support",
});
const gatewayCreditsExhausted = assistantEnd({
  stopReason: "error",
  usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
  errorMessage:
    '429: {"error_code":"REQUEST_LIMIT_EXCEEDED","unavailable_reason":"credits_required","message":"AI Gateway credit balance is below the required minimum"}',
});
const toolTurn = assistantEnd({
  stopReason: "toolUse",
  usage: { input: 17906, output: 87, cacheRead: 0, cacheWrite: 2000 },
});
const finalAnswer = assistantEnd({
  stopReason: "stop",
  usage: { input: 136, output: 35, cacheRead: 17920, cacheWrite: 0 },
  content: [{ type: "text", text: 'Done.\n{"findings":[{"title":"Missing bounds check","severity":"high"}]}' }],
});

const outputSchema = z.object({
  findings: z.array(z.object({ title: z.string(), severity: z.enum(["high", "medium", "low"]) })),
});

function summarize(...files: string[]): string {
  return execFileSync("node", [extractor, "summarize", ...files], { encoding: "utf8" });
}

describe("pi run extractor", () => {
  it("distinguishes productive TPM rate limits (exit 0), zero-progress TPM limits (exit 2), and non-retryable limits (exit 1)", () => {
    const productive = eventsFile("productive.jsonl", [JSON.stringify({ type: "session" }), toolTurn, gatewayRateLimit]);
    const idleSingle = eventsFile("idle-single.jsonl", [JSON.stringify({ type: "session" }), gatewayRateLimit]);
    const idleInternalRetries = eventsFile("idle-retries.jsonl", [gatewayRateLimit, gatewayRateLimit]);
    const dailyJson = eventsFile("daily-json.jsonl", [gatewayDailyLimitJson]);
    const dailyAnthropic = eventsFile("daily-anthropic.jsonl", [gatewayDailyLimitAnthropic]);
    const credits = eventsFile("credits.jsonl", [gatewayCreditsExhausted]);
    const finished = eventsFile("finished.jsonl", [toolTurn, finalAnswer]);

    expect(spawnSync("node", [extractor, "rate-limited", productive]).status).toBe(0);
    expect(spawnSync("node", [extractor, "rate-limited", idleSingle]).status).toBe(2);
    expect(spawnSync("node", [extractor, "rate-limited", idleInternalRetries]).status).toBe(2);
    expect(spawnSync("node", [extractor, "rate-limited", dailyJson]).status).toBe(1);
    expect(spawnSync("node", [extractor, "rate-limited", dailyAnthropic]).status).toBe(1);
    expect(spawnSync("node", [extractor, "rate-limited", credits]).status).toBe(1);
    expect(spawnSync("node", [extractor, "rate-limited", finished]).status).toBe(1);
  });

  it("classifies daily spend limits and exhausted credits across provider error formats, ignoring TPM limits", () => {
    expect(classifyGatewayLimit('429: {"error_code":"REQUEST_LIMIT_EXCEEDED","message":"You\'ve reached your AI Gateway daily spend limit."}')).toBe("daily_spend");
    expect(classifyGatewayLimit("429 You've reached your AI Gateway daily spend limit. You can retry after it resets")).toBe("daily_spend");
    expect(classifyGatewayLimit('{"error_code":"REQUEST_LIMIT_EXCEEDED","unavailable_reason":"credits_required","message":"AI Gateway credit balance is below the required minimum"}')).toBe("credits_exhausted");
    expect(classifyGatewayLimit('{"error_code":"REQUEST_LIMIT_EXCEEDED","message":"You\'ve exceeded your AI Gateway input token limit (600000 input tokens per minute)."}')).toBeUndefined();
    expect(classifyGatewayLimit('{"error_code":"REQUEST_LIMIT_EXCEEDED","message":"You\'ve exceeded your AI Gateway account input token limit (1200000 input tokens per minute across all models)."}')).toBeUndefined();
  });

  it("runs piRunCommands under set -euo pipefail: stops immediately on daily limit, caps idle retries, and continues productive retries", () => {
    const runScenario = (name: string, responses: string[]) => {
      const caseDir = join(dir, name);
      const binDir = join(caseDir, "bin");
      const outDir = join(caseDir, "out");
      const sessDir = join(caseDir, "sess");
      mkdirSync(binDir, { recursive: true });
      mkdirSync(outDir, { recursive: true });
      mkdirSync(sessDir, { recursive: true });
      writeFileSync(join(caseDir, "prompt.md"), "audit");
      writeFileSync(join(caseDir, "responses.json"), JSON.stringify(responses));
      const fakePi = join(binDir, "pi");
      writeFileSync(
        fakePi,
        `#!/usr/bin/env node
const fs = require("fs");
const idxFile = ${JSON.stringify(join(caseDir, "idx"))};
const responses = JSON.parse(fs.readFileSync(${JSON.stringify(join(caseDir, "responses.json"))}, "utf8"));
const i = fs.existsSync(idxFile) ? Number(fs.readFileSync(idxFile, "utf8")) : 0;
fs.writeFileSync(idxFile, String(i + 1));
process.stdout.write((responses[i] ?? responses.at(-1)) + "\\n");
`,
      );
      chmodSync(fakePi, 0o755);
      const script = `#!/usr/bin/env bash
set -euo pipefail
DEADLINE=$(( $(date +%s) + 60 ))
export PATH="${binDir}:$PATH"
${piRunCommands({
  modelRef: "neon-gemini/gemini-4-neon",
  thinking: "high",
  promptFile: join(caseDir, "prompt.md"),
  extractPath: extractor,
  outDir,
  sessionDir: sessDir,
  waitSeconds: 0,
  jitterSeconds: 0,
})}`;
      const res = spawnSync("bash", ["-c", script], { encoding: "utf8" });
      expect(res.status, res.stderr).toBe(0);
      return JSON.parse(readFileSync(join(outDir, "result.json"), "utf8")) as { attempts: number; finishedAt: string };
    };

    // Daily spend limit: exits after attempt 1 without sleeping or retrying.
    const daily = runScenario("daily", [gatewayDailyLimitJson]);
    expect(daily.attempts).toBe(1);
    expect(Number.isNaN(Date.parse(daily.finishedAt))).toBe(false);

    // Zero-progress TPM limit (including internal pi error retries): stops after 1 + 5 idle resumes = 6 attempts.
    const idle = runScenario("idle", [
      `${gatewayRateLimit}\n${gatewayRateLimit}`,
      gatewayRateLimit,
      gatewayRateLimit,
      gatewayRateLimit,
      gatewayRateLimit,
      gatewayRateLimit,
      gatewayRateLimit,
    ]);
    expect(idle.attempts).toBe(6);

    // Productive TPM rate limits: resets idle counter on each turn and finishes beyond 6 attempts.
    const productive = runScenario("productive", [
      `${toolTurn}\n${gatewayRateLimit}`,
      `${toolTurn}\n${gatewayRateLimit}`,
      `${toolTurn}\n${gatewayRateLimit}`,
      `${toolTurn}\n${gatewayRateLimit}`,
      `${toolTurn}\n${gatewayRateLimit}`,
      `${toolTurn}\n${gatewayRateLimit}`,
      finalAnswer,
    ]);
    expect(productive.attempts).toBe(7);
    const parsed = readPiRun(readFileSync(join(dir, "productive", "out", "result.json"), "utf8"), outputSchema);
    expect(parsed.ok).toBe(true);
  });

  it("sums usage across resumed attempts and counts every prompt token as input", () => {
    const outcome = readPiRun(
      summarize(eventsFile("a1.jsonl", [gatewayRateLimit]), eventsFile("a2.jsonl", [toolTurn, finalAnswer])),
      outputSchema,
    );
    expect(outcome).toEqual({
      ok: true,
      usage: {
        inputTokens: 1200 + 17906 + 2000 + 136 + 17920,
        outputTokens: 10 + 87 + 35,
        cacheReadTokens: 17920,
        cacheWriteTokens: 2000,
        calls: [
          { input: 1200, output: 10, cacheRead: 0, cacheWrite: 0 },
          { input: 17906, output: 87, cacheRead: 0, cacheWrite: 2000 },
          { input: 136, output: 35, cacheRead: 17920, cacheWrite: 0 },
        ],
      },
      output: { findings: [{ title: "Missing bounds check", severity: "high" }] },
    });
  });
});

describe("readPiRun", () => {
  it("finds the JSON object after prose that contains braces", () => {
    const text = 'The guard `if (len > MAX) { ereport(...); }` holds.\n{"findings":[{"title":"Overflow","severity":"medium"}]}';
    const message = assistantEnd({ stopReason: "stop", content: [{ type: "text", text }] });
    const outcome = readPiRun(summarize(eventsFile("braces.jsonl", [message])), outputSchema);
    expect(outcome.ok && outcome.output).toEqual({ findings: [{ title: "Overflow", severity: "medium" }] });
  });

  it("fails a run whose last turn ended in an error, keeping its usage", () => {
    const outcome = readPiRun(summarize(eventsFile("err.jsonl", [toolTurn, gatewayRateLimit])), outputSchema);
    expect(outcome.ok).toBe(false);
    expect(!outcome.ok && outcome.error).toMatch(/stopReason "error" after 1 attempt\(s\): .*REQUEST_LIMIT_EXCEEDED/);
    expect(outcome.usage.outputTokens).toBe(97);
  });

  it("fails a truncated result instead of accepting a nested object from it", () => {
    const text = '{"findings":[{"title":"Overflow","severity":"high"}';
    const message = assistantEnd({ stopReason: "stop", content: [{ type: "text", text }] });
    const outcome = readPiRun(summarize(eventsFile("truncated.jsonl", [message])), outputSchema);
    expect(!outcome.ok && outcome.error).toMatch(/^pi's final JSON does not match the expected shape/);
  });

  it("fails a run with no assistant message, no JSON, or JSON of the wrong shape", () => {
    const empty = readPiRun(summarize(eventsFile("empty.jsonl", ["not json"])), outputSchema);
    expect(!empty.ok && empty.error).toBe("pi produced no assistant message (1 unparsable output lines).");

    const prose = assistantEnd({ stopReason: "stop", content: [{ type: "text", text: "No issues found." }] });
    const noJson = readPiRun(summarize(eventsFile("prose.jsonl", [prose])), outputSchema);
    expect(!noJson.ok && noJson.error).toMatch(/^pi's final message contains no parsable JSON object; it ends with: No issues found\.$/);

    const wrong = assistantEnd({ stopReason: "stop", content: [{ type: "text", text: '{"findings":"none"}' }] });
    const wrongShape = readPiRun(summarize(eventsFile("wrong.jsonl", [wrong])), outputSchema);
    expect(!wrongShape.ok && wrongShape.error).toMatch(/^pi's final JSON does not match the expected shape/);
  });

  it("sets gatewayLimit only from structured API errors, never from model prose", () => {
    const proseCredits = assistantEnd({
      stopReason: "stop",
      content: [{ type: "text", text: "The code warns when the credit balance is below zero or hits a daily spend limit." }],
    });
    const proseOutcome = readPiRun(summarize(eventsFile("prose-credits.jsonl", [proseCredits])), outputSchema);
    expect(proseOutcome.ok).toBe(false);
    expect(!proseOutcome.ok && proseOutcome.gatewayLimit).toBeUndefined();

    const apiDaily = readPiRun(summarize(eventsFile("api-daily.jsonl", [gatewayDailyLimitJson])), outputSchema);
    expect(!apiDaily.ok && apiDaily.gatewayLimit).toBe("daily_spend");

    const apiCredits = readPiRun(summarize(eventsFile("api-credits.jsonl", [gatewayCreditsExhausted])), outputSchema);
    expect(!apiCredits.ok && apiCredits.gatewayLimit).toBe("credits_exhausted");

    const apiTpm = readPiRun(summarize(eventsFile("api-tpm.jsonl", [gatewayRateLimit])), outputSchema);
    expect(!apiTpm.ok && apiTpm.gatewayLimit).toBeUndefined();
  });
});
