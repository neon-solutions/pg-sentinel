import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { z } from "zod";
import { PI_EXTRACT_PATH, piSandboxFiles, readPiRun } from "../src/pi-run.ts";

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
  it("treats the AI Gateway REQUEST_LIMIT_EXCEEDED error as a rate limit to resume from", () => {
    const limited = eventsFile("limited.jsonl", [JSON.stringify({ type: "session" }), gatewayRateLimit]);
    const finished = eventsFile("finished.jsonl", [toolTurn, finalAnswer]);
    expect(spawnSync("node", [extractor, "rate-limited", limited]).status).toBe(0);
    expect(spawnSync("node", [extractor, "rate-limited", finished]).status).toBe(1);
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
});
