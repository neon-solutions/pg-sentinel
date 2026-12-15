import type { PostgresComponent } from "./components.ts";
import { buildComponentInfoMarkdown } from "./components.ts";
import type { SandboxShape } from "./budget.ts";
import { getEnv } from "./env.ts";
import { buildPiModelsJson, piModelRef, type ModelId } from "./models.ts";
import { PI_PACKAGE, piRunCommands, piSandboxFiles } from "./pi-run.ts";
import {
  buildDiscoveryPromptAppend,
  buildExploitPrompt,
  buildKnownFindingsSection,
  buildPriorArtPrompt,
  buildVerificationPrompt,
  type CandidateFindingContext,
} from "./prompts.ts";
import type { KnownFindingDigest } from "./db.ts";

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
// The broker caps at 45 minutes; the measured toolchain (apt + clone + full build + initdb) takes ~4.
export const EXPLOIT_SANDBOX: SandboxShape = { vcpus: 4, timeoutMs: 45 * 60_000 };
// Prior-art research reads git history and queries CVE databases; no build, so it stays small and short.
export const PRIOR_ART_SANDBOX: SandboxShape = { vcpus: 2, timeoutMs: 15 * 60_000 };
// The agent needs at least this much of the sandbox lifetime after the build or the run fails loudly.
const EXPLOIT_MIN_AGENT_SECONDS = 600;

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
// Ubuntu archive hosts serve apt over plain HTTP; the sandbox firewall only proxies HTTPS, so the
// exploit script rewrites the sources to https:// before installing the build toolchain.
const APT_ALLOWED_HOSTS = ["archive.ubuntu.com", "security.ubuntu.com"];
// The prior-art pass reads the official PostgreSQL CVE list as one whole, candidate-agnostic fetch; it
// deliberately has no keyword-search endpoint, so no candidate specifics leave the sandbox before disclosure.
const PRIOR_ART_ALLOWED_HOSTS = ["www.postgresql.org"];

// Stage 3 needs a live server, not just the source: install the toolchain, build PostgreSQL with
// assertions, start a socket-only instance, then hand the agent whatever time is left.
function exploitSandboxScript(input: {
  repo: string;
  commitSha: string;
  modelRef: string;
  thinking: string;
  promptFile: string;
  timeoutMs: number;
}): string {
  return `#!/usr/bin/env bash
set -euo pipefail
START=$(date +%s)
mkdir -p /tmp/out ~/.pi/agent
exec > /tmp/out/run.log 2>&1
trap 'code=$?; echo "$code" > /tmp/out/status.tmp && mv /tmp/out/status.tmp /tmp/out/status' EXIT

export DEBIAN_FRONTEND=noninteractive
echo "[pg-sentinel] Installing the build toolchain"
sudo -n sed -i "s|http://|https://|g" /etc/apt/sources.list /etc/apt/sources.list.d/* 2>/dev/null || true
sudo -n apt-get update -qq
sudo -n apt-get install -y -qq build-essential bison flex pkg-config libssl-dev zlib1g-dev libxml2-dev uuid-dev >/dev/null

cp /tmp/config/models.json ~/.pi/agent/models.json
export PI_CODING_AGENT_DIR="$HOME/.pi/agent"

echo "[pg-sentinel] Installing ${PI_PACKAGE}"
npm install --no-audit --no-fund --prefix /tmp/tools ${PI_PACKAGE} >/tmp/out/npm-install.log 2>&1
export PATH="/tmp/tools/node_modules/.bin:$PATH"

echo "[pg-sentinel] Checking out ${input.repo} @ ${input.commitSha}"
${checkoutCommands(input.repo, input.commitSha, 1)}

echo "[pg-sentinel] Building PostgreSQL (assertions enabled)"
cd /tmp/postgres
# SSL, zlib, libxml, and uuid are in so TLS, XML, and the contrib modules can be reproduced too.
./configure --prefix=/tmp/pgsql --without-readline --without-icu --with-zlib --with-ssl=openssl --with-libxml --with-libuuid --enable-debug --enable-cassert >/tmp/out/configure.log 2>&1
make -j4 -s >/tmp/out/make.log 2>&1
make install -s >/tmp/out/install.log 2>&1
make -C contrib -j4 -s >/tmp/out/make-contrib.log 2>&1 || echo "[pg-sentinel] contrib build incomplete; continuing with the core server"
make -C contrib install -s >>/tmp/out/make-contrib.log 2>&1 || echo "[pg-sentinel] contrib install incomplete; continuing with the core server"

echo "[pg-sentinel] Starting a socket-only PostgreSQL instance"
/tmp/pgsql/bin/initdb -D /tmp/pgdata -U postgres --auth=trust >/tmp/out/initdb.log 2>&1
/tmp/pgsql/bin/pg_ctl -D /tmp/pgdata -o "-k /tmp -p 55432 -c listen_addresses=''" -l /tmp/out/pg.log -w start >/dev/null 2>&1

# A build that ate the run's budget must fail, not return a starved "inconclusive".
LEFT=$(( ${Math.floor(input.timeoutMs / 1000) - 180} - ( $(date +%s) - START ) ))
if [ "$LEFT" -lt ${EXPLOIT_MIN_AGENT_SECONDS} ]; then
  echo "[pg-sentinel] build left only \${LEFT}s for the agent (need ${EXPLOIT_MIN_AGENT_SECONDS})"
  exit 1
fi
DEADLINE=$(( $(date +%s) + LEFT ))

echo "[pg-sentinel] Exploit confirmation with pi (${input.modelRef}, thinking=${input.thinking})"
${piRunCommands({ modelRef: input.modelRef, thinking: input.thinking, promptFile: input.promptFile })}`;
}

// Prior-art research needs the commit history and CVE databases, not a build: a blobless clone with a
// few years of history keeps it light while leaving `git log` and `git log -- <path>` fully usable.
function priorArtSandboxScript(input: {
  repo: string;
  modelRef: string;
  thinking: string;
  promptFile: string;
  timeoutMs: number;
}): string {
  return `#!/usr/bin/env bash
set -euo pipefail
DEADLINE=$(( $(date +%s) + ${Math.floor(input.timeoutMs / 1000) - 120} ))
mkdir -p /tmp/out ~/.pi/agent
exec > /tmp/out/run.log 2>&1
trap 'code=$?; echo "$code" > /tmp/out/status.tmp && mv /tmp/out/status.tmp /tmp/out/status' EXIT

cp /tmp/config/models.json ~/.pi/agent/models.json
export PI_CODING_AGENT_DIR="$HOME/.pi/agent"

echo "[pg-sentinel] Installing ${PI_PACKAGE}"
npm install --no-audit --no-fund --prefix /tmp/tools ${PI_PACKAGE} >/tmp/out/npm-install.log 2>&1
export PATH="/tmp/tools/node_modules/.bin:$PATH"

echo "[pg-sentinel] Cloning ${input.repo} history for prior-art research"
git clone --quiet --filter=blob:none --shallow-since="3 years ago" "https://github.com/${input.repo}.git" /tmp/postgres
cd /tmp/postgres

echo "[pg-sentinel] Prior-art research with pi (${input.modelRef}, thinking=${input.thinking})"
${piRunCommands({ modelRef: input.modelRef, thinking: input.thinking, promptFile: input.promptFile })}`;
}

export async function startDiscoverySandbox(input: {
  runId: string;
  component: PostgresComponent;
  commitSha: string;
  model: ModelId;
  knownFindings: KnownFindingDigest[];
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;
  const discoveryPrompt = `${buildComponentInfoMarkdown(input.component, input.commitSha)}
${buildDiscoveryPromptAppend(input.component)}

Target repository: ${env.TARGET_REPO} @ ${input.commitSha} (checked out in the current directory)
Target component: ${input.component.name} (${input.component.id})
Scoped paths to audit: ${input.component.paths.join(", ")}

${buildKnownFindingsSection(input.knownFindings)}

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
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, input.model),
        "/tmp/config/discovery-prompt.md": discoveryPrompt,
        ...piSandboxFiles(),
      },
      script: sandboxScript({
        label: `Auditing ${input.component.id}`,
        repo: env.TARGET_REPO,
        commitSha: input.commitSha,
        depth: 1,
        modelRef: piModelRef(input.model),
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
  model: ModelId;
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;

  const response = await callSandboxBroker<{ sandboxId: string }>({
    action: "start",
    request: {
      runId: input.runId,
      files: {
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, input.model),
        "/tmp/config/verify-prompt.md": buildVerificationPrompt(input.finding, input.slot),
        ...piSandboxFiles(),
      },
      script: sandboxScript({
        label: `Verifying slot ${input.slot}`,
        repo: env.TARGET_REPO,
        commitSha: input.finding.commitSha,
        // The call-chain verifier checks recent history for an existing fix.
        depth: 25,
        modelRef: piModelRef(input.model),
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

export async function startPriorArtSandbox(input: {
  runId: string;
  finding: CandidateFindingContext & { verifiedCallChain?: string | null };
  model: ModelId;
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;

  const response = await callSandboxBroker<{ sandboxId: string }>({
    action: "start",
    request: {
      runId: input.runId,
      files: {
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, input.model),
        "/tmp/config/prior-art-prompt.md": buildPriorArtPrompt(input.finding),
        ...piSandboxFiles(),
      },
      script: priorArtSandboxScript({
        repo: env.TARGET_REPO,
        modelRef: piModelRef(input.model),
        thinking: env.AI_THINKING_LEVEL,
        promptFile: "/tmp/config/prior-art-prompt.md",
        timeoutMs: PRIOR_ART_SANDBOX.timeoutMs,
      }),
      env: {
        NEON_AI_GATEWAY_TOKEN: env.NEON_AI_GATEWAY_TOKEN,
        NEON_AI_GATEWAY_BASE_URL: env.NEON_AI_GATEWAY_BASE_URL,
      },
      allowedHosts: [gatewayHost, ...SANDBOX_ALLOWED_HOSTS, ...PRIOR_ART_ALLOWED_HOSTS],
      ...PRIOR_ART_SANDBOX,
    },
  });

  return response.sandboxId;
}

export async function startExploitSandbox(input: {
  runId: string;
  finding: CandidateFindingContext & { verifiedCallChain?: string | null };
  model: ModelId;
}): Promise<string> {
  const env = getEnv();
  const gatewayHost = new URL(env.NEON_AI_GATEWAY_BASE_URL).hostname;

  const response = await callSandboxBroker<{ sandboxId: string }>({
    action: "start",
    request: {
      runId: input.runId,
      files: {
        "/tmp/config/models.json": buildPiModelsJson(env.NEON_AI_GATEWAY_BASE_URL, input.model),
        "/tmp/config/exploit-prompt.md": buildExploitPrompt(input.finding),
        ...piSandboxFiles(),
      },
      script: exploitSandboxScript({
        repo: env.TARGET_REPO,
        commitSha: input.finding.commitSha,
        modelRef: piModelRef(input.model),
        thinking: env.AI_THINKING_LEVEL,
        promptFile: "/tmp/config/exploit-prompt.md",
        timeoutMs: EXPLOIT_SANDBOX.timeoutMs,
      }),
      env: {
        NEON_AI_GATEWAY_TOKEN: env.NEON_AI_GATEWAY_TOKEN,
        NEON_AI_GATEWAY_BASE_URL: env.NEON_AI_GATEWAY_BASE_URL,
      },
      allowedHosts: [gatewayHost, ...SANDBOX_ALLOWED_HOSTS, ...APT_ALLOWED_HOSTS],
      ...EXPLOIT_SANDBOX,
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
