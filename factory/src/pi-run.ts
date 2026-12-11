import { z } from "zod";

export const PI_PACKAGE = "@earendil-works/pi-coding-agent@1.8.0";

const MAX_IDLE_RATE_LIMIT_RESUMES = 5;
// AI Gateway TPM windows reset on the minute.
const RATE_LIMIT_WAIT_SECONDS = 65;
const RATE_LIMIT_JITTER_SECONDS = 20;

const DAILY_SPEND_LIMIT_PATTERN = /daily spend limit/i;
const CREDITS_EXHAUSTED_PATTERN = /credit balance is below|credits_required/i;

// pi retries 429s on its own only when the body names a rate limit or the status code;
// the AI Gateway's REQUEST_LIMIT_EXCEEDED body names neither, so pi ends the turn with an error.
const RATE_LIMIT_PATTERN = /REQUEST_LIMIT_EXCEEDED|rate.?limit|too many requests|\b429\b/i;

export type GatewayLimitKind = "daily_spend" | "credits_exhausted";

export function classifyGatewayLimit(error: string): GatewayLimitKind | undefined {
  if (DAILY_SPEND_LIMIT_PATTERN.test(error)) return "daily_spend";
  if (CREDITS_EXHAUSTED_PATTERN.test(error)) return "credits_exhausted";
  return undefined;
}

const CONTINUE_PROMPT =
  "Continue the task from where you stopped. Finish with only the JSON object the original instructions require.";

const EXTRACT_JS = `const fs = require("fs");
const [mode, ...files] = process.argv.slice(2);
const messages = [];
let unparsedLines = 0;
for (const file of files) {
  for (const line of fs.readFileSync(file, "utf8").split("\\n")) {
    if (!line.trim()) continue;
    let event;
    try {
      event = JSON.parse(line);
    } catch {
      unparsedLines += 1;
      continue;
    }
    if (event.type !== "message_end" || event.message?.role !== "assistant") continue;
    const m = event.message;
    const u = m.usage ?? {};
    messages.push({
      stopReason: String(m.stopReason ?? "unknown"),
      usage: [u.input ?? 0, u.output ?? 0, u.cacheRead ?? 0, u.cacheWrite ?? 0],
      text: (m.content ?? []).filter((c) => c.type === "text").map((c) => c.text).join("\\n"),
      error: m.errorMessage ? String(m.errorMessage).slice(0, 2000) : undefined,
    });
  }
}
const last = messages.at(-1);
if (mode === "rate-limited") {
  const err = last?.error ?? "";
  const retryable =
    last?.stopReason === "error" &&
    ${RATE_LIMIT_PATTERN.toString()}.test(err) &&
    !${DAILY_SPEND_LIMIT_PATTERN.toString()}.test(err) &&
    !${CREDITS_EXHAUSTED_PATTERN.toString()}.test(err);
  if (!retryable) process.exit(1);
  // Count only non-error turns as progress: pi appends a stopReason:"error" message on each internal retry.
  const madeProgress = messages.some((m) => m.stopReason !== "error");
  process.exit(madeProgress ? 0 : 2);
}
process.stdout.write(JSON.stringify({
  attempts: files.length,
  unparsedLines,
  finishedAt: new Date().toISOString(),
  finalText: last?.text ?? "",
  messages: messages.map(({ text, ...rest }) => rest),
}));
`;

export const PI_EXTRACT_PATH = "/tmp/config/pi-extract.cjs";

export function piSandboxFiles(): Record<string, string> {
  return { [PI_EXTRACT_PATH]: EXTRACT_JS };
}

// Bash that runs pi against a prompt file and writes the run summary to /tmp/out/result.json.
// Expects `pi` on PATH, the checkout under audit as the working directory, and $DEADLINE
// (epoch seconds) before which the summary must be written.
export function piRunCommands(input: {
  modelRef: string;
  thinking: string;
  promptFile: string;
  extractPath?: string;
  outDir?: string;
  sessionDir?: string;
  waitSeconds?: number;
  jitterSeconds?: number;
}): string {
  const extractPath = input.extractPath ?? PI_EXTRACT_PATH;
  const outDir = input.outDir ?? "/tmp/out";
  const sessionDir = input.sessionDir ?? "/tmp/pi-sessions";
  const waitBase = input.waitSeconds ?? RATE_LIMIT_WAIT_SECONDS;
  const jitter = input.jitterSeconds ?? RATE_LIMIT_JITTER_SECONDS;
  const maxWait = waitBase + (jitter > 0 ? jitter - 1 : 0);
  const waitExpr = jitter > 0 ? `$(( ${waitBase} + (RANDOM % ${jitter}) ))` : `${waitBase}`;

  return `PI_ARGS=(--print --mode json --no-mcp --session-dir "${sessionDir}" --session-id audit --thinking "${input.thinking}" --model "${input.modelRef}")
# A killed pi keeps the message_end events it already wrote, so its usage is still summarized.
run_pi() {
  local left=$(( DEADLINE - $(date +%s) ))
  [ "$left" -gt 1 ] || left=1
  timeout --kill-after=10 "$left" pi "\${PI_ARGS[@]}" "$1" > "$2" 2>> "${outDir}/pi-stderr.log" \\
    || echo "[pg-sentinel] pi exited with code $?"
}
attempt=1
idle_resumes=0
run_pi @"${input.promptFile}" "${outDir}/pi-1.jsonl"
while [ $(( $(date +%s) + ${maxWait} )) -lt "$DEADLINE" ]; do
  rc=0
  node "${extractPath}" rate-limited "${outDir}/pi-$attempt.jsonl" || rc=$?
  if [ "$rc" -eq 0 ]; then
    idle_resumes=0
  elif [ "$rc" -eq 2 ]; then
    idle_resumes=$((idle_resumes + 1))
    [ "$idle_resumes" -le ${MAX_IDLE_RATE_LIMIT_RESUMES} ] || break
  else
    break
  fi
  wait_s=${waitExpr}
  echo "[pg-sentinel] AI Gateway rate limit on attempt $attempt; resuming the pi session in \${wait_s}s"
  sleep "$wait_s"
  attempt=$((attempt + 1))
  run_pi "${CONTINUE_PROMPT}" "${outDir}/pi-$attempt.jsonl"
done
tail -n 20 "${outDir}/pi-stderr.log" || true
node "${extractPath}" summarize $(seq -f "${outDir}/pi-%g.jsonl" 1 "$attempt") > "${outDir}/result.json"
`;
}

const piRunSummarySchema = z.object({
  attempts: z.number().int().positive(),
  unparsedLines: z.number().int().nonnegative(),
  finishedAt: z.string().datetime().optional(),
  finalText: z.string(),
  messages: z.array(
    z.object({
      stopReason: z.string(),
      usage: z.tuple([z.number(), z.number(), z.number(), z.number()]),
      error: z.string().optional(),
    }),
  ),
});

// One model request, as pi reports it: `input` excludes cached prompt tokens.
export interface PiCallUsage {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number;
  readonly cacheWrite: number;
}

export interface PiUsage {
  // Every prompt token, cached or not.
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly calls: readonly PiCallUsage[];
}

export const NO_USAGE: PiUsage = {
  inputTokens: 0,
  outputTokens: 0,
  cacheReadTokens: 0,
  cacheWriteTokens: 0,
  calls: [],
};

export type PiRunOutcome<T> =
  | { readonly ok: true; readonly usage: PiUsage; readonly output: T }
  | {
      readonly ok: false;
      readonly usage: PiUsage;
      readonly error: string;
      readonly gatewayLimit?: GatewayLimitKind;
      readonly finishedAt?: Date;
    };

// Prose before the object can contain braces too, so each opening brace is tried in turn.
function parseTrailingJsonObject(text: string): unknown {
  const end = text.lastIndexOf("}");
  for (let start = text.indexOf("{"); start !== -1 && start < end; start = text.indexOf("{", start + 1)) {
    try {
      return JSON.parse(text.slice(start, end + 1));
    } catch {
      // This brace starts prose, not the object.
    }
  }
  return undefined;
}

export function readPiRun<T>(resultJson: string, outputSchema: z.ZodType<T>): PiRunOutcome<T> {
  const summary = piRunSummarySchema.parse(JSON.parse(resultJson));

  const calls = summary.messages.map(({ usage: [input, output, cacheRead, cacheWrite] }) => ({
    input,
    output,
    cacheRead,
    cacheWrite,
  }));
  const sum = (key: keyof PiCallUsage) => calls.reduce((total, call) => total + call[key], 0);
  const usage: PiUsage = {
    inputTokens: sum("input") + sum("cacheRead") + sum("cacheWrite"),
    outputTokens: sum("output"),
    cacheReadTokens: sum("cacheRead"),
    cacheWriteTokens: sum("cacheWrite"),
    calls,
  };
  const finishedAt = summary.finishedAt ? new Date(summary.finishedAt) : undefined;
  const fail = (error: string, gatewayLimit?: GatewayLimitKind): PiRunOutcome<T> => ({
    ok: false,
    usage,
    error,
    ...(gatewayLimit && { gatewayLimit }),
    ...(finishedAt && { finishedAt }),
  });

  const last = summary.messages.at(-1);
  if (!last) {
    return fail(`pi produced no assistant message (${summary.unparsedLines} unparsable output lines).`);
  }
  if (last.stopReason !== "stop") {
    // Classify only structured API errors so model prose in finalText can never trip a factory-wide halt.
    const gatewayLimit = last.stopReason === "error" ? classifyGatewayLimit(last.error ?? "") : undefined;
    return fail(
      `pi ended with stopReason "${last.stopReason}" after ${summary.attempts} attempt(s): ${last.error ?? "no error message"}`,
      gatewayLimit,
    );
  }

  const json = parseTrailingJsonObject(summary.finalText);
  if (json === undefined) {
    return fail(`pi's final message contains no parsable JSON object; it ends with: ${summary.finalText.slice(-500)}`);
  }
  const parsed = outputSchema.safeParse(json);
  if (!parsed.success) {
    return fail(`pi's final JSON does not match the expected shape: ${z.prettifyError(parsed.error)}`);
  }
  return { ok: true, usage, output: parsed.data };
}
