import type { PostgresComponent } from "./components.ts";
import { buildComponentInfoMarkdown } from "./components.ts";
import type { SandboxShape } from "./budget.ts";
import { getEnv } from "./env.ts";
import { PI_PACKAGE, piRunCommands, piSandboxFiles } from "./pi-run.ts";
import {
  buildDiscoveryPromptAppend,
  buildVerificationPrompt,
  type CandidateFindingContext,
} from "./prompts.ts";

export interface SandboxStartRequest {
  readonly runId: string;
  readonly files: Record<string, string>;
  readonly script: string;
  readonly env: Record<string, string>;
  readonly allowedHosts: string[];
  readonly timeoutMs: number;
  readonly vcpus: number;
}

export interface SandboxPollResult {
  readonly done: boolean;
  readonly exitCode?: number;
  readonly resultJson?: string;
  readonly logTail: string;
}

export const DISCOVERY_SANDBOX: SandboxShape = { vcpus: 4, timeoutMs: 45 * 60_000 };
export const VERIFICATION_SANDBOX: SandboxShape = { vcpus: 4, timeoutMs: 25 * 60_000 };

interface BrokerPayload {
  action: "start" | "poll" | "stop" | "log";
  sandboxId?: string;
  request?: SandboxStartRequest;
}

function maskSecrets(text: string): string {
  const env = getEnv();
  let masked = text.replaceAll(env.NEON_AI_GATEWAY_TOKEN, "***");
  masked = masked.replaceAll(env.FACTORY_TOKEN, "***");
  if (env.VERCEL_TOKEN) masked = masked.replaceAll(env.VERCEL_TOKEN, "***");
  return masked;
}

async function callSandboxBroker<T>(payload: BrokerPayload): Promise<T> {
  const env = getEnv();
  if (!env.SANDBOX_BROKER_URL) {
    throw new Error(
      "SANDBOX_BROKER_URL is not configured. Point SANDBOX_BROKER_URL at the Vercel Enterprise /api/internal/sandbox endpoint.",
    );
  }
  const response = await fetch(env.SANDBOX_BROKER_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${env.FACTORY_TOKEN}`,
    },
    body: JSON.stringify(payload),
  });
  if (!response.ok) {
    const body = await response.text().catch(() => "");
    throw new Error(`Sandbox broker HTTP ${response.status}: ${body.slice(0, 400)}`);
  }
  return (await response.json()) as T;
}

function buildPiModelsJson(gatewayBaseUrl: string, modelId: string): string {
  // Verified live on Neon AI Gateway:
  // - Native /gemini/v1beta accepts thinkingConfig.thinkingLevel = "HIGH" with Authorization: Bearer.
  // - Unified /v1/chat/completions works when reasoning_effort is omitted.
  return JSON.stringify(
    {
      providers: {
        neon: {
          baseUrl: `${gatewayBaseUrl}/gemini/v1beta`,
          api: "google-generative-ai",
          apiKey: "$NEON_AI_GATEWAY_TOKEN",
          headers: {
            Authorization: "Bearer $NEON_AI_GATEWAY_TOKEN",
          },
          models: [
            {
              id: modelId,
              reasoning: true,
              input: ["text"],
              contextWindow: 1_000_000,
              maxTokens: 65_536,
            },
          ],
        },
        "neon-openai": {
          baseUrl: `${gatewayBaseUrl}/v1`,
          api: "openai-completions",
          apiKey: "$NEON_AI_GATEWAY_TOKEN",
          models: [
            {
              id: modelId,
              reasoning: true,
              input: ["text"],
              contextWindow: 1_000_000,
              maxTokens: 65_536,
              compat: {
                supportsReasoningEffort: false,
                supportsDeveloperRole: false,
              },
            },
          ],
        },
      },
    },
    null,
    2,
  );
}

// Fetch by SHA so a missing commit fails the run.
function checkoutCommands(repo: string, commitSha: string, depth: number): string {
  return `git init --quiet /tmp/postgres
cd /tmp/postgres
git remote add origin "https://github.com/${repo}.git"
git fetch --quiet --depth ${depth} origin "${commitSha}"
git checkout --quiet FETCH_HEAD`;
}

function sandboxScript(input: {
  label: string;
  repo: string;
  commitSha: string;
  depth: number;
  modelRef: string;
  thinking: string;
  promptFile: string;
  timeoutMs: number;
}): string {
  return `#!/usr/bin/env bash
set -euo pipefail
# Leaves time to summarize before the factory gives up on the run.
DEADLINE=$(( $(date +%s) + ${Math.floor(input.timeoutMs / 1000) - 180} ))
mkdir -p /tmp/out ~/.pi/agent
exec > /tmp/out/run.log 2>&1
trap 'code=$?; echo "$code" > /tmp/out/status.tmp && mv /tmp/out/status.tmp /tmp/out/status' EXIT

cp /tmp/config/models.json ~/.pi/agent/models.json
export PI_CODING_AGENT_DIR="$HOME/.pi/agent"

echo "[pg-sentinel] Installing ${PI_PACKAGE}"
npm install --no-audit --no-fund --prefix /tmp/tools ${PI_PACKAGE} >/tmp/out/npm-install.log 2>&1
export PATH="/tmp/tools/node_modules/.bin:$PATH"

echo "[pg-sentinel] Checking out ${input.repo} @ ${input.commitSha}"
${checkoutCommands(input.repo, input.commitSha, input.depth)}

echo "[pg-sentinel] ${input.label} with pi (${input.modelRef}, thinking=${input.thinking})"
${piRunCommands({ modelRef: input.modelRef, thinking: input.thinking, promptFile: input.promptFile })}`;
}

const SANDBOX_ALLOWED_HOSTS = ["github.com", "objects.githubusercontent.com", "registry.npmjs.org"];

export async function startDiscoverySandbox(input: {
  runId: string;
  component: PostgresComponent;
  commitSha: string;
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;
  const discoveryPrompt = `${buildComponentInfoMarkdown(input.component, input.commitSha)}
${buildDiscoveryPromptAppend(input.component)}

Target repository: ${env.TARGET_REPO} @ ${input.commitSha} (checked out in the current directory)
Target component: ${input.component.name} (${input.component.id})
Scoped paths to audit: ${input.component.paths.join(", ")}

Instructions:
1. Read the C source files in the scoped paths above. Focus strictly on the trust boundary: ${input.component.trustBoundary}
2. Focus areas:
${input.component.focusAreas.map((f) => `   - ${f}`).join("\n")}
3. For each genuinely suspicious issue, verify the full call chain from untrusted input to sink in the actual C files. Discard false positives, superuser-only bugs, and low-impact nits.
4. Output ONLY a single JSON object (no markdown fences) matching this exact schema. If nothing qualifies, output {"findings": [], "notes": "..."}.
{
  "findings": [
    {
      "title": "Short technical title",
      "severity": "critical" | "high" | "medium" | "low",
      "filePath": "src/backend/...",
      "symbolName": "function_name",
      "summary": "Root cause and attacker-reachable precondition chain",
      "callChain": "entry_fn -> ... -> vulnerable_fn",
      "recommendedFix": "Defensive C patch description"
    }
  ],
  "notes": "Brief summary of files reviewed"
}`;

  const response = await callSandboxBroker<{ sandboxId: string }>({
    action: "start",
    request: {
      runId: input.runId,
      files: {
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, env.AI_MODEL),
        "/tmp/config/discovery-prompt.md": discoveryPrompt,
        ...piSandboxFiles(),
      },
      script: sandboxScript({
        label: `Auditing ${input.component.id}`,
        repo: env.TARGET_REPO,
        commitSha: input.commitSha,
        depth: 1,
        modelRef: `neon/${env.AI_MODEL}`,
        thinking: env.AI_THINKING_LEVEL,
        promptFile: "/tmp/config/discovery-prompt.md",
        timeoutMs: DISCOVERY_SANDBOX.timeoutMs,
      }),
      env: {
        NEON_AI_GATEWAY_TOKEN: env.NEON_AI_GATEWAY_TOKEN,
        NEON_AI_GATEWAY_BASE_URL: env.NEON_AI_GATEWAY_BASE_URL,
      },
      allowedHosts: [gatewayHost, ...SANDBOX_ALLOWED_HOSTS],
      ...DISCOVERY_SANDBOX,
    },
  });

  return response.sandboxId;
}

export async function startVerificationSandbox(input: {
  runId: string;
  finding: CandidateFindingContext;
  slot: 1 | 2 | 3 | 4;
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;

  const response = await callSandboxBroker<{ sandboxId: string }>({
    action: "start",
    request: {
      runId: input.runId,
      files: {
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, env.AI_MODEL),
        "/tmp/config/verify-prompt.md": buildVerificationPrompt(input.finding, input.slot),
        ...piSandboxFiles(),
      },
      script: sandboxScript({
        label: `Verifying slot ${input.slot}`,
        repo: env.TARGET_REPO,
        commitSha: input.finding.commitSha,
        // The call-chain verifier checks recent history for an existing fix.
        depth: 25,
        modelRef: `neon/${env.AI_MODEL}`,
        thinking: env.AI_THINKING_LEVEL,
        promptFile: "/tmp/config/verify-prompt.md",
        timeoutMs: VERIFICATION_SANDBOX.timeoutMs,
      }),
      env: {
        NEON_AI_GATEWAY_TOKEN: env.NEON_AI_GATEWAY_TOKEN,
        NEON_AI_GATEWAY_BASE_URL: env.NEON_AI_GATEWAY_BASE_URL,
      },
      allowedHosts: [gatewayHost, ...SANDBOX_ALLOWED_HOSTS],
      ...VERIFICATION_SANDBOX,
    },
  });

  return response.sandboxId;
}

export async function pollSandbox(sandboxId: string): Promise<SandboxPollResult> {
  const res = await callSandboxBroker<SandboxPollResult>({
    action: "poll",
    sandboxId,
  });
  return {
    ...res,
    logTail: maskSecrets(res.logTail ?? ""),
  };
}

export async function readSandboxLog(sandboxId: string): Promise<string> {
  const res = await callSandboxBroker<{ logTail: string }>({
    action: "log",
    sandboxId,
  });
  return maskSecrets(res.logTail ?? "");
}

export async function stopSandbox(sandboxId: string): Promise<boolean> {
  try {
    const res = await callSandboxBroker<{ stopped: boolean }>({ action: "stop", sandboxId });
    return res.stopped === true;
  } catch (error) {
    console.error(`[sandbox] failed to stop ${sandboxId}:`, error);
    return false;
  }
}
