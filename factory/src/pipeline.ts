import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import {
  classifyDiscoverySeverity,
  estimateUsdCost,
  evaluateLaunchGate,
  evaluateQuorum,
  type LaunchGateDecision,
  type SandboxShape,
  sandboxCostCeilingUsd,
  type Severity,
  type VerificationVote,
} from "./budget.ts";
import { getComponentById } from "./components.ts";
import * as db from "./db.ts";
import { getEnv } from "./env.ts";
import { postFactoryMessage } from "./messaging.ts";
import { NO_USAGE, readPiRun, type PiUsage } from "./pi-run.ts";
import * as sandbox from "./sandbox.ts";

const MAX_RUN_ATTEMPTS = 3;
const COMPLETING_GRACE_MS = 5 * 60_000;

const discoveryOutputSchema = z.object({
  findings: z
    .array(
      z.object({
        title: z.string().min(1),
        severity: z.enum(["critical", "high", "medium", "low", "info"]),
        filePath: z.string().min(1),
        symbolName: z.string().nullable().optional(),
        summary: z.string().min(1),
        callChain: z.string().nullable().optional(),
        recommendedFix: z.string().nullable().optional(),
      }),
    )
    .default([]),
  notes: z.string().optional(),
});

const verificationOutputSchema = z.object({
  verdict: z.enum(["confirmed", "rejected", "uncertain"]),
  severity: z.enum(["critical", "high", "medium", "low"]),
  confidence: z.number().min(0).max(1),
  superuserOnly: z.boolean().default(false),
  reachable: z.boolean().default(true),
  reasoning: z.string().min(1),
  verifiedCallChain: z.string().nullable().optional(),
  recommendedFix: z.string().nullable().optional(),
});

async function fetchTargetCommitSha(repo: string, branch: string): Promise<string | null> {
  try {
    const res = await fetch(`https://api.github.com/repos/${repo}/commits/${branch}`, {
      headers: {
        Accept: "application/vnd.github+json",
        "User-Agent": "pg-sentinel-factory",
      },
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return null;
    const data = (await res.json()) as { sha?: string };
    return typeof data.sha === "string" ? data.sha : null;
  } catch {
    return null;
  }
}

function findingFingerprint(componentId: string, filePath: string, symbolName: string | null, title: string): string {
  const normalized = `${componentId}|${filePath.trim()}|${(symbolName ?? "").trim().toLowerCase()}|${title
    .trim()
    .toLowerCase()
    .replace(/\s+/g, " ")
    .slice(0, 120)}`;
  return createHash("sha256").update(normalized).digest("hex").slice(0, 32);
}

function formatPrivateReport(
  finding: db.FindingRow,
  votes: Array<{
    slot: number;
    engine: "deepsec" | "pi";
    verdict: string;
    severity: string;
    confidence: number;
    reasoning: string;
    verified_call_chain: string | null;
    recommended_fix: string | null;
  }>,
  quorumSummary: string,
): string {
  const symbolPart = finding.symbol_name ? ` (\`${finding.symbol_name}\`)` : "";
  return `# Private Security Review Report (${finding.id})

> **CONFIDENTIAL — RESPONSIBLE DISCLOSURE REQUIRED**
> Do not publish publicly. Review manually and follow PostgreSQL Security Team disclosure guidelines (\`security@postgresql.org\`).

- **Component:** \`${finding.component_id}\`
- **Target commit:** \`${finding.commit_sha}\`
- **Consensus severity:** \`${finding.severity.toUpperCase()}\`
- **Quorum verdict:** ${quorumSummary}
- **Location:** \`${finding.file_path}\`${symbolPart}

## Candidate Summary

**${finding.title}**

${finding.summary}

${finding.call_chain ? `### Initial Call Chain\n\`\`\`\n${finding.call_chain}\n\`\`\`\n` : ""}

## Independent 4-Agent Verification Votes

${votes
  .map(
    (v) => `### Slot ${v.slot} (\`${v.engine}\`) — \`${v.verdict.toUpperCase()}\` (${v.severity}, confidence ${v.confidence})

${v.reasoning}
${v.verified_call_chain ? `\n**Verified call chain:** \`${v.verified_call_chain}\`` : ""}
${v.recommended_fix ? `\n**Recommended defensive patch:** ${v.recommended_fix}` : ""}`,
  )
  .join("\n\n")}
`;
}

function usageCostUsd(usage: PiUsage): number {
  return estimateUsdCost(usage.inputTokens, usage.outputTokens, usage.cacheReadTokens);
}

async function processFinishedDiscovery(
  run: db.AuditRunRow,
  parsed: z.infer<typeof discoveryOutputSchema>,
  usage: PiUsage,
): Promise<void> {
  const costUsd = usageCostUsd(usage);

  let majorCount = 0;
  let mediumCount = 0;
  let discardedCount = 0;

  for (const item of parsed.findings) {
    const action = classifyDiscoverySeverity(item.severity);
    if (action === "discard") {
      discardedCount += 1;
      continue;
    }

    const fingerprint = findingFingerprint(
      run.component_id,
      item.filePath,
      item.symbolName ?? null,
      item.title,
    );

    if (action === "log_medium") {
      mediumCount += 1;
      await db.recordDiscoveryFinding({
        componentId: run.component_id,
        discoveryRunId: run.id,
        commitSha: run.commit_sha,
        fingerprint,
        severity: "medium",
        status: "logged_medium",
        title: item.title,
        filePath: item.filePath,
        symbolName: item.symbolName ?? null,
        summary: item.summary,
        callChain: item.callChain ?? null,
        recommendedFix: item.recommendedFix ?? null,
      });
      continue;
    }

    majorCount += 1;
    await db.recordDiscoveryFinding({
      componentId: run.component_id,
      discoveryRunId: run.id,
      commitSha: run.commit_sha,
      fingerprint,
      severity: item.severity === "critical" ? "critical" : "high",
      status: "verifying",
      title: item.title,
      filePath: item.filePath,
      symbolName: item.symbolName ?? null,
      summary: item.summary,
      callChain: item.callChain ?? null,
      recommendedFix: item.recommendedFix ?? null,
    });
  }

  const sanitizedSummary = `Discovery finished on ${run.component_id}: ${majorCount} major+ queued for 4-agent verification, ${mediumCount} medium logged, ${discardedCount} below-medium discarded.`;

  await db.finishRun({
    runId: run.id,
    status: "completed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    findingsRawCount: parsed.findings.length,
    findingsMajorCount: majorCount,
    findingsMediumCount: mediumCount,
    findingsDiscardedCount: discardedCount,
    summary: sanitizedSummary,
  });

  await db.setComponentStatus(run.component_id, majorCount > 0 ? "verifying" : "completed", {
    commitSha: run.commit_sha,
    scanned: true,
    spendDeltaUsd: costUsd,
    incrementRuns: true,
  });

  await postFactoryMessage({
    channel: "scan-runs",
    actor: "pi-auditor",
    kind: "discovery_completed",
    text: `[${run.id}] ${sanitizedSummary} Spend: $${costUsd.toFixed(4)}.`,
  });
}

async function processFinishedVerification(
  run: db.AuditRunRow,
  parsed: z.infer<typeof verificationOutputSchema>,
  usage: PiUsage,
): Promise<void> {
  if (!run.finding_id || !run.verifier_slot) {
    throw new Error(`Verification run ${run.id} missing finding_id or verifier_slot`);
  }
  const costUsd = usageCostUsd(usage);

  const votes = await db.recordVerificationVote({
    findingId: run.finding_id,
    runId: run.id,
    slot: run.verifier_slot,
    engine: run.engine,
    verdict: parsed.verdict,
    severity: parsed.severity,
    confidence: parsed.confidence,
    superuserOnly: parsed.superuserOnly,
    reachable: parsed.reachable,
    reasoning: parsed.reasoning,
    verifiedCallChain: parsed.verifiedCallChain ?? null,
    recommendedFix: parsed.recommendedFix ?? null,
  });

  await db.finishRun({
    runId: run.id,
    status: "completed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `Verification slot ${run.verifier_slot}/4 voted ${parsed.verdict} (confidence ${parsed.confidence.toFixed(2)}).`,
  });

  // A failed sibling slot can already have sent this candidate to triage.
  const finding = await db.getFindingById(run.finding_id);
  const stillVerifying = finding?.status === "verifying";
  await db.setComponentStatus(run.component_id, stillVerifying ? "verifying" : "completed", {
    spendDeltaUsd: costUsd,
    incrementRuns: true,
    unlessScanning: true,
  });
  if (!stillVerifying) return;

  await postFactoryMessage({
    channel: "verification",
    actor: "pi-verifier",
    kind: "verification_vote",
    text: `[${run.id}] Quorum vote ${votes.length}/4 on component ${run.component_id}: ${parsed.verdict} (confidence ${parsed.confidence.toFixed(2)}).`,
  });

  if (votes.length >= 4) {
    const normalizedVotes: VerificationVote[] = votes.map((v) => ({
      slot: v.slot,
      engine: v.engine,
      verdict: v.verdict,
      severity: v.severity as Severity,
      confidence: v.confidence,
      superuserOnly: v.superuser_only,
      reachable: v.reachable,
    }));

    const quorum = evaluateQuorum(normalizedVotes);
    await db.finalizeFindingStatus(run.finding_id, quorum.status, quorum.finalSeverity);

    if (quorum.status === "confirmed_report") {
      const finding = await db.getFindingById(run.finding_id);
      if (finding) {
        const report = await db.createSecurityReport({
          findingId: finding.id,
          componentId: finding.component_id,
          commitSha: finding.commit_sha,
          severity: quorum.finalSeverity,
          quorumSummary: quorum.summary,
          reportMarkdown: formatPrivateReport(finding, votes, quorum.summary),
        });

        await postFactoryMessage({
          channel: "escalations",
          actor: "orchestrator",
          kind: "report_ready",
          text: `Confirmed ${quorum.finalSeverity.toUpperCase()} security report ${report.id} on ${finding.component_id} (${finding.file_path}). ${quorum.summary} Ready for private human review.`,
        });

        await postFactoryMessage({
          channel: "verification",
          actor: "orchestrator",
          kind: "quorum_confirmed",
          text: `4-agent quorum reached consensus on a ${quorum.finalSeverity.toUpperCase()} candidate in ${finding.component_id}. Report filed privately for human review under responsible disclosure.`,
        });
      }
    } else {
      await postFactoryMessage({
        channel: "verification",
        actor: "orchestrator",
        kind: "quorum_closed",
        text: `4-agent quorum closed candidate in ${run.component_id} as ${quorum.status}. ${quorum.summary}`,
      });
    }

    await db.setComponentStatus(run.component_id, "completed", { unlessScanning: true });
  }
}

function sandboxShape(run: db.AuditRunRow): SandboxShape {
  return run.stage === "discovery" ? sandbox.DISCOVERY_SANDBOX : sandbox.VERIFICATION_SANDBOX;
}

async function syncActiveRun(run: db.AuditRunRow): Promise<void> {
  // The sandbox starts after the run row, so polling stops before its session expires.
  const timeoutMs = sandboxShape(run).timeoutMs;
  const timedOut = Date.now() - run.created_at.getTime() > timeoutMs;

  let pollError = "";
  if (run.status === "running" && run.sandbox_id) {
    let poll: sandbox.SandboxPollResult | undefined;
    try {
      poll = await sandbox.pollSandbox(run.sandbox_id);
    } catch (error) {
      // An expired sandbox can no longer be polled; the timeout below still fails the run.
      if (!timedOut) throw error;
      pollError = ` Last poll failed: ${error instanceof Error ? error.message : String(error)}`;
    }
    if (poll?.done) {
      if (await db.claimRunForCompletion(run.id)) await completeRun(run, poll);
      return;
    }
  }
  if (!timedOut) return;

  if (run.status === "running") {
    if (!(await db.claimRunForCompletion(run.id))) return;
  } else if (Date.now() - run.created_at.getTime() <= timeoutMs + COMPLETING_GRACE_MS) {
    // Another tick may still be processing a late result; past the grace period its worker is gone.
    return;
  }
  try {
    await failRun(run, `Run timed out after ${Math.round(timeoutMs / 60_000)}m.${pollError}`, NO_USAGE);
  } finally {
    await stopAndSettleSandbox(run);
  }
}

async function completeRun(run: db.AuditRunRow, poll: sandbox.SandboxPollResult): Promise<void> {
  let failure: { error: string; usage: PiUsage } | undefined;
  try {
    if (poll.exitCode !== 0 || !poll.resultJson) {
      failure = { error: `Sandbox exited with code ${poll.exitCode ?? "unknown"}\n${poll.logTail}`, usage: NO_USAGE };
    } else if (run.stage === "discovery") {
      const outcome = readPiRun(poll.resultJson, discoveryOutputSchema);
      if (outcome.ok) await processFinishedDiscovery(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    } else {
      const outcome = readPiRun(poll.resultJson, verificationOutputSchema);
      if (outcome.ok) await processFinishedVerification(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    }
  } catch (error) {
    failure = { error: error instanceof Error ? error.message : String(error), usage: NO_USAGE };
  }
  try {
    if (failure) await failRun(run, failure.error, failure.usage);
  } finally {
    await stopAndSettleSandbox(run);
  }
}

// The attempt cap keeps a deterministic failure from spending every minute.
async function failRun(run: db.AuditRunRow, error: string, usage: PiUsage): Promise<void> {
  const costUsd = usageCostUsd(usage);
  await db.finishRun({
    runId: run.id,
    status: "failed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `${run.stage} run on ${run.component_id} failed.`,
    error: error.slice(0, 2000),
  });

  if (run.stage === "discovery") {
    const failures = await db.countFailedDiscoveryRuns(run.component_id, run.commit_sha);
    const exhausted = failures >= MAX_RUN_ATTEMPTS;
    await db.setComponentStatus(run.component_id, exhausted ? "failed" : "queued", {
      commitSha: exhausted ? run.commit_sha : undefined,
      spendDeltaUsd: costUsd,
    });
    await postFactoryMessage({
      channel: "factory-control",
      actor: "orchestrator",
      kind: "run_failed",
      text: exhausted
        ? `[${run.id}] Discovery on ${run.component_id} failed ${failures} times at ${run.commit_sha.slice(0, 10)}; waiting for the next commit.`
        : `[${run.id}] Discovery on ${run.component_id} failed (attempt ${failures}/${MAX_RUN_ATTEMPTS}); component returned to queue.`,
    });
    return;
  }

  if (!run.finding_id || !run.verifier_slot) return;
  const finding = await db.getFindingById(run.finding_id);
  if (!finding) throw new Error(`Verification run ${run.id} references missing finding ${run.finding_id}`);
  // A sibling slot already sent this candidate to triage.
  if (finding.status !== "verifying") {
    await db.setComponentStatus(run.component_id, "completed", { spendDeltaUsd: costUsd, unlessScanning: true });
    return;
  }
  await db.setComponentStatus(run.component_id, "verifying", { spendDeltaUsd: costUsd, unlessScanning: true });
  const failures = await db.countFailedVerificationRuns(run.finding_id, run.verifier_slot);
  if (failures >= MAX_RUN_ATTEMPTS) {
    await db.finalizeFindingStatus(run.finding_id, "needs_triage", finding.severity);
    await db.setComponentStatus(run.component_id, "completed", { unlessScanning: true });
  }
  await postFactoryMessage({
    channel: "factory-control",
    actor: "orchestrator",
    kind: "run_failed",
    text:
      failures >= MAX_RUN_ATTEMPTS
        ? `[${run.id}] Verification slot ${run.verifier_slot}/4 on ${run.component_id} failed ${failures} times; candidate held for human triage.`
        : `[${run.id}] Verification slot ${run.verifier_slot}/4 on ${run.component_id} failed (attempt ${failures}/${MAX_RUN_ATTEMPTS}); slot will be retried.`,
  });
}

// An unconfirmed stop keeps the full reservation; the sandbox may run to its timeout.
async function stopAndSettleSandbox(run: db.AuditRunRow): Promise<void> {
  if (!run.sandbox_id) return;
  if (!(await sandbox.stopSandbox(run.sandbox_id))) return;
  const shape = sandboxShape(run);
  // Memory bills in 1-minute increments; the extra minute covers rounding and teardown.
  const billedMs = Math.min(shape.timeoutMs, Date.now() - run.created_at.getTime() + 60_000);
  await db.settleSandboxCost(run.id, sandboxCostCeilingUsd({ vcpus: shape.vcpus, durationMs: billedMs }));
}

async function evaluateCurrentLaunchGate(
  settings: db.FactorySettingsRow,
  runningCount: number,
): Promise<LaunchGateDecision> {
  const env = getEnv();
  const budget = await db.getBudgetMetrics();
  return evaluateLaunchGate({
    paused: settings.paused,
    runningCount,
    maxConcurrentRuns: env.MAX_CONCURRENT_RUNS,
    rollingInputTpm: budget.rollingInputTpm,
    tpmInputCeiling: settings.tpm_input_ceiling,
    dailySpendUsd: budget.dailySpendUsd,
    dailyBudgetUsd: Number(settings.daily_budget_usd),
    totalSpendUsd: budget.totalSpendUsd,
    totalBudgetUsd: Number(settings.total_budget_usd),
    vercelReserved31dUsd: budget.vercelReserved31dUsd,
    vercelMonthlyBudgetUsd: env.VERCEL_MONTHLY_BUDGET_USD,
  });
}

export async function triggerComponentScan(componentId: string): Promise<db.AuditRunRow> {
  const [settings, running] = await Promise.all([db.getSettings(), db.activeRuns()]);
  const gate = await evaluateCurrentLaunchGate(settings, running.length);
  if (!gate.allowed) throw new Error(`Launch blocked: ${gate.reason}`);
  return launchDiscovery(componentId);
}

async function launchDiscovery(componentId: string): Promise<db.AuditRunRow> {
  const env = getEnv();
  const component = getComponentById(componentId);
  if (!component) throw new Error(`Unknown component: ${componentId}`);

  const settings = await db.getSettings();
  const commitSha =
    (await fetchTargetCommitSha(settings.target_repo, settings.target_branch)) ??
    settings.last_commit_sha ??
    settings.target_branch;

  const runId = `run_${randomUUID().slice(0, 12)}`;
  const run = await db.createRun({
    id: runId,
    componentId: component.id,
    stage: "discovery",
    engine: "pi",
    model: env.AI_MODEL,
    thinkingLevel: env.AI_THINKING_LEVEL,
    commitSha,
    summary: `Discovery scan queued on ${component.name} (${commitSha.slice(0, 10)}).`,
    sandboxCostCeilingUsd: sandboxCostCeilingUsd({
      vcpus: sandbox.DISCOVERY_SANDBOX.vcpus,
      durationMs: sandbox.DISCOVERY_SANDBOX.timeoutMs,
    }),
  });

  await db.setComponentStatus(component.id, "scanning");

  try {
    const sandboxId = await sandbox.startDiscoverySandbox({
      runId,
      component,
      commitSha,
    });
    await db.attachSandbox(runId, sandboxId);
    await postFactoryMessage({
      channel: "scan-runs",
      actor: "orchestrator",
      kind: "discovery_started",
      text: `[${runId}] Launched discovery sandbox (${sandboxId}) on ${component.id} @ ${commitSha.slice(0, 10)} using ${env.AI_MODEL} (${env.AI_THINKING_LEVEL}).`,
    });
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    await db.finishRun({
      runId,
      status: "failed",
      inputTokens: 0,
      outputTokens: 0,
      cachedInputTokens: 0,
      costUsd: 0,
      summary: `Failed to launch sandbox for ${component.id}.`,
      error: msg,
    });
    await db.setComponentStatus(component.id, "queued");
    throw error;
  }

  return (await db.getRun(runId)) ?? run;
}

export async function tick(): Promise<{
  commitSha: string | null;
  synced: number;
  started: string[];
  gateReason?: string;
}> {
  const env = getEnv();
  const settings = await db.getSettings();
  const commitSha =
    (await fetchTargetCommitSha(settings.target_repo, settings.target_branch)) ??
    settings.last_commit_sha;
  await db.touchTick(commitSha);

  const running = await db.activeRuns();
  for (const run of running) {
    await syncActiveRun(run).catch((error) =>
      console.error(`[pipeline] failed syncing ${run.id}:`, error),
    );
  }

  const stillRunning = await db.activeRuns();
  const gate = await evaluateCurrentLaunchGate(settings, stillRunning.length);

  if (!gate.allowed) {
    return {
      commitSha,
      synced: running.length,
      started: [],
      gateReason: gate.reason,
    };
  }

  const started: string[] = [];
  const availableSlots = env.MAX_CONCURRENT_RUNS - stillRunning.length;

  for (let i = 0; i < availableSlots; i++) {
    // Priority 1: Fill 4-agent verification quorum slots before starting new discovery scans.
    const nextVerify = await db.nextPendingVerificationSlot();
    if (nextVerify) {
      const runId = `ver_${randomUUID().slice(0, 12)}`;
      await db.createRun({
        id: runId,
        componentId: nextVerify.finding.component_id,
        findingId: nextVerify.finding.id,
        stage: "verification",
        engine: "pi",
        verifierSlot: nextVerify.slot,
        model: env.AI_MODEL,
        thinkingLevel: env.AI_THINKING_LEVEL,
        commitSha: nextVerify.finding.commit_sha,
        summary: `Verification slot ${nextVerify.slot}/4 launched for ${nextVerify.finding.component_id}.`,
        sandboxCostCeilingUsd: sandboxCostCeilingUsd({
          vcpus: sandbox.VERIFICATION_SANDBOX.vcpus,
          durationMs: sandbox.VERIFICATION_SANDBOX.timeoutMs,
        }),
      });
      try {
        const sandboxId = await sandbox.startVerificationSandbox({
          runId,
          finding: {
            id: nextVerify.finding.id,
            componentId: nextVerify.finding.component_id,
            title: nextVerify.finding.title,
            severity: nextVerify.finding.severity,
            filePath: nextVerify.finding.file_path,
            symbolName: nextVerify.finding.symbol_name,
            summary: nextVerify.finding.summary,
            callChain: nextVerify.finding.call_chain,
            commitSha: nextVerify.finding.commit_sha,
          },
          slot: nextVerify.slot,
        });
        await db.attachSandbox(runId, sandboxId);
        started.push(runId);
        await postFactoryMessage({
          channel: "verification",
          actor: "orchestrator",
          kind: "verification_started",
          text: `[${runId}] Launched independent verifier slot ${nextVerify.slot}/4 in sandbox ${sandboxId} for ${nextVerify.finding.component_id}.`,
        });
      } catch (error) {
        const msg = error instanceof Error ? error.message : String(error);
        await db.finishRun({
          runId,
          status: "failed",
          inputTokens: 0,
          outputTokens: 0,
          cachedInputTokens: 0,
          costUsd: 0,
          summary: `Verification slot ${nextVerify.slot}/4 failed to launch.`,
          error: msg,
        });
      }
      continue;
    }

    // Priority 2: Launch Stage 1 discovery scan on the next priority Postgres component.
    if (!commitSha) break;
    const nextComp = await db.pickNextComponentForScan(commitSha);
    if (!nextComp) break;

    try {
      const launched = await launchDiscovery(nextComp.id);
      started.push(launched.id);
    } catch (error) {
      console.error(`[pipeline] failed launching discovery for ${nextComp.id}:`, error);
      break;
    }
  }

  return {
    commitSha,
    synced: running.length,
    started,
  };
}
