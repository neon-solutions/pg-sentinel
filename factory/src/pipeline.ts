import { createHash, randomUUID } from "node:crypto";
import { z } from "zod";
import {
  classifyDiscoverySeverity,
  evaluateLaunchGate,
  evaluateQuorum,
  type LaunchGateDecision,
  nextUtcMidnight,
  type SandboxShape,
  sandboxCostCeilingUsd,
  type Severity,
  summarizeExploitSlots,
  type VerificationVote,
} from "./budget.ts";
import { getComponentById } from "./components.ts";
import * as db from "./db.ts";
import { getEnv } from "./env.ts";
import { postFactoryMessage } from "./messaging.ts";
import { isModelId, modelLabel, runCostUsd, type ModelId } from "./models.ts";
import { NO_USAGE, readPiRun, type GatewayLimitKind, type PiUsage } from "./pi-run.ts";
import * as sandbox from "./sandbox.ts";
import { isScanDone, pickNextDiscovery, planScan } from "./scan-plan.ts";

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
    ),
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

const exploitOutputSchema = z.object({
  outcome: z.enum(["exploited", "not_reproduced", "refused", "inconclusive"]),
  method: z.string().min(1),
  evidence: z.string().min(1),
  notes: z.string().optional(),
});

const priorArtOutputSchema = z.object({
  status: z.enum(["known", "novel"]),
  reference: z.string().nullable().optional(),
  relatedRefs: z.array(z.string()).optional(),
  reasoning: z.string().min(1),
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
  discoveredBy: string,
  votes: Array<{
    slot: number;
    model: string;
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
- **Discovered by:** ${modelLabel(discoveredBy)}

## Candidate Summary

**${finding.title}**

${finding.summary}

${finding.call_chain ? `### Initial Call Chain\n\`\`\`\n${finding.call_chain}\n\`\`\`\n` : ""}

## Independent 4-Agent Verification Votes

${votes
  .map(
    (v) => `### Slot ${v.slot}, ${modelLabel(v.model)} — \`${v.verdict.toUpperCase()}\` (${v.severity}, confidence ${v.confidence})

${v.reasoning}
${v.verified_call_chain ? `\n**Verified call chain:** \`${v.verified_call_chain}\`` : ""}
${v.recommended_fix ? `\n**Recommended defensive patch:** ${v.recommended_fix}` : ""}`,
  )
  .join("\n\n")}
`;
}

function runModel(run: db.AuditRunRow): ModelId {
  if (!isModelId(run.model)) throw new Error(`Run ${run.id} uses unknown model ${run.model}`);
  return run.model;
}

function usageCostUsd(run: db.AuditRunRow, usage: PiUsage): number {
  return usage.calls.length === 0 ? 0 : runCostUsd(runModel(run), usage.calls);
}

function verifierModel(slot: number): ModelId {
  const models = getEnv().AI_MODELS;
  return models[(slot - 1) % models.length]!;
}

function exploitModel(slot: number): ModelId {
  const models = getEnv().EXPLOIT_MODELS;
  return models[(slot - 1) % models.length]!;
}

async function processFinishedDiscovery(
  run: db.AuditRunRow,
  parsed: z.infer<typeof discoveryOutputSchema>,
  usage: PiUsage,
): Promise<void> {
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);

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
        model: run.model,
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
      model: run.model,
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

  const sanitizedSummary = `${label} finished discovery on ${run.component_id}: ${majorCount} major+ queued for 4-agent verification, ${mediumCount} medium logged, ${discardedCount} below-medium discarded.`;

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

  await db.addComponentSpend(run.component_id, costUsd, { completedRun: true });

  await postFactoryMessage({
    channel: "scan-runs",
    actor: "pi-auditor",
    kind: "discovery_completed",
    text: `[${run.id}] ${sanitizedSummary} Spend: $${costUsd.toFixed(4)}.`,
    publicFeedText: `[${run.id}] ${label} finished discovery on ${run.component_id}. Spend: $${costUsd.toFixed(4)}.`,
  });
  await settleScan(run.component_id);
}

async function settleScan(componentId: string): Promise<void> {
  const component = await db.getComponent(componentId);
  if (component?.status !== "scanning") return;
  if (!component.scan_started_at) throw new Error(`${componentId} is scanning without a scan start time`);
  const plan = planScan(getEnv().AI_MODELS, await db.listScanRuns(componentId), MAX_RUN_ATTEMPTS);
  if (!isScanDone(plan)) return;
  await db.finishComponentScan(componentId, component.scan_started_at, plan.completed.length > 0 ? "scanned" : "failed");
  if (plan.exhausted.length === 0) return;
  await postFactoryMessage({
    channel: "factory-control",
    actor: "orchestrator",
    kind: "run_failed",
    text: `Discovery on ${componentId} at ${component.scan_commit_sha?.slice(0, 10)} gave up on ${plan.exhausted.map(modelLabel).join(", ")} after ${MAX_RUN_ATTEMPTS} failed attempts each.`,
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
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);

  const votes = await db.recordVerificationVote({
    findingId: run.finding_id,
    runId: run.id,
    slot: run.verifier_slot,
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
    summary: `Verification slot ${run.verifier_slot}/4 (${label}) voted ${parsed.verdict} (confidence ${parsed.confidence.toFixed(2)}).`,
  });

  await db.addComponentSpend(run.component_id, costUsd, { completedRun: true });
  // A failed sibling slot can already have sent this candidate to triage.
  const finding = await db.getFindingById(run.finding_id);
  if (finding?.status !== "verifying") {
    await db.refreshComponentStatus(run.component_id);
    return;
  }

  await postFactoryMessage({
    channel: "verification",
    actor: "pi-verifier",
    kind: "verification_vote",
    text: `[${run.id}] Quorum vote ${votes.length}/4 on component ${run.component_id} from ${label}: ${parsed.verdict} (confidence ${parsed.confidence.toFixed(2)}).`,
  });

  if (votes.length >= 4) {
    const normalizedVotes: VerificationVote[] = votes.map((v) => ({
      slot: v.slot,
      verdict: v.verdict,
      severity: v.severity as Severity,
      confidence: v.confidence,
      superuserOnly: v.superuser_only,
      reachable: v.reachable,
    }));

    const quorum = evaluateQuorum(normalizedVotes);
    await db.finalizeFindingStatus(run.finding_id, quorum.status, quorum.finalSeverity);

    if (quorum.status === "confirmed_report") {
      const discovery = await db.getRun(finding.discovery_run_id);
      if (!discovery) throw new Error(`Finding ${finding.id} references missing run ${finding.discovery_run_id}`);
      const finalized = { ...finding, severity: quorum.finalSeverity };
      const report = await db.createSecurityReport({
        findingId: finding.id,
        componentId: finding.component_id,
        commitSha: finding.commit_sha,
        severity: quorum.finalSeverity,
        quorumSummary: quorum.summary,
        reportMarkdown: formatPrivateReport(finalized, discovery.model, votes, quorum.summary),
      });

      await postFactoryMessage({
        channel: "escalations",
        actor: "orchestrator",
        kind: "report_ready",
        text: `Confirmed ${quorum.finalSeverity.toUpperCase()} security report ${report.id} on ${finding.component_id} (${finding.file_path}), discovered by ${modelLabel(discovery.model)}. ${quorum.summary} Ready for private human review.`,
      });

      await postFactoryMessage({
        channel: "verification",
        actor: "orchestrator",
        kind: "quorum_confirmed",
        text: `4-agent quorum reached consensus on a ${quorum.finalSeverity.toUpperCase()} candidate in ${finding.component_id}. Report filed privately for human review under responsible disclosure.`,
      });
    } else {
      await postFactoryMessage({
        channel: "verification",
        actor: "orchestrator",
        kind: "quorum_closed",
        text: `4-agent quorum closed candidate in ${run.component_id} as ${quorum.status}. ${quorum.summary}`,
      });
    }
  }
  await db.refreshComponentStatus(run.component_id);
}

async function processFinishedExploit(
  run: db.AuditRunRow,
  parsed: z.infer<typeof exploitOutputSchema>,
  usage: PiUsage,
): Promise<void> {
  if (!run.finding_id || !run.verifier_slot) {
    throw new Error(`Exploitation run ${run.id} missing finding_id or slot`);
  }
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);

  await db.recordExploitResult({
    findingId: run.finding_id,
    runId: run.id,
    slot: run.verifier_slot,
    outcome: parsed.outcome,
    method: parsed.method,
    evidence: parsed.evidence,
    notes: parsed.notes ?? null,
  });

  await db.finishRun({
    runId: run.id,
    status: "completed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `Exploit slot ${run.verifier_slot}/4 (${label}): ${parsed.outcome}.`,
  });

  await db.addComponentSpend(run.component_id, costUsd, { completedRun: true });

  const finding = await db.getFindingById(run.finding_id);
  if (!finding) throw new Error(`Exploitation run ${run.id} references missing finding ${run.finding_id}`);

  await postFactoryMessage({
    channel: "verification",
    actor: "pi-exploiter",
    kind: "exploit_result",
    text: `[${run.id}] Exploit slot ${run.verifier_slot}/4 (${label}) on ${run.component_id}: ${parsed.outcome}.`,
  });

  await settleExploitation(finding.id);
}

// Closes the exploitation round when one slot reproduced the issue or every slot is done trying.
// The row is re-read so a caller holding a stale copy can't finalize a round a sibling already closed.
async function settleExploitation(findingId: string): Promise<void> {
  const finding = await db.getFindingById(findingId);
  if (!finding || finding.status !== "exploiting") return;
  const results = await db.getExploitResults(finding.id);
  const slots = await Promise.all(
    ([1, 2, 3, 4] as const).map(async (slot) => ({
      slot,
      outcome: results.find((r) => r.slot === slot)?.outcome,
      exhausted: (await db.countFailedExploitRuns(finding.id, slot)) >= MAX_RUN_ATTEMPTS,
    })),
  );
  const summary = summarizeExploitSlots(slots);
  if (summary.status === "pending") return;

  if (summary.status === "confirmed") {
    await db.finalizeFindingStatus(finding.id, "confirmed_exploitable", finding.severity);
    const evidence = results
      .filter((r) => r.outcome === "exploited")
      .map(
        (r) =>
          `Slot ${r.slot}:\nMethod: ${r.method}\nEvidence: ${r.evidence}` +
          (r.notes ? `\nReviewer notes: ${r.notes}` : ""),
      )
      .join("\n\n")
      .slice(0, 8000);
    await db.updateReportExploitStatus({ findingId: finding.id, status: "confirmed", evidence });
    await postFactoryMessage({
      channel: "escalations",
      actor: "orchestrator",
      kind: "exploit_confirmed",
      text: `Exploit slot ${summary.exploitedSlot} reproduced candidate ${finding.id} (${finding.component_id}) in a live sandbox. The report is now CONFIRMED EXPLOITABLE and ready for expert review.`,
    });
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "exploit_confirmed",
      text: `Candidate ${finding.id} on ${finding.component_id} was reproduced in a live sandbox (slot ${summary.exploitedSlot}).`,
    });
  } else {
    // Not reproducing in the sandbox doesn't overturn the static quorum; the candidate stays
    // theoretically confirmed with the failed practical round on its record.
    await db.finalizeFindingStatus(finding.id, "confirmed_report", finding.severity);
    await db.updateReportExploitStatus({ findingId: finding.id, status: "not_reproduced" });
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "exploit_not_reproduced",
      text: `Exploitation round closed for candidate ${finding.id} on ${finding.component_id}: ${summary.summary} It stays theoretically confirmed.`,
    });
  }
  await db.refreshComponentStatus(finding.component_id);
}

// Research a confirmed candidate against public CVEs and the fix history before any Stage 3 build.
// "known" closes it as a duplicate; "novel" clears it for reproduction.
async function processFinishedPriorArt(
  run: db.AuditRunRow,
  parsed: z.infer<typeof priorArtOutputSchema>,
  usage: PiUsage,
): Promise<void> {
  if (!run.finding_id) throw new Error(`Prior-art run ${run.id} missing finding_id`);
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);
  // "known" without a concrete reference can't be deduped responsibly, so it falls through to novel.
  const reference = parsed.reference?.trim() ? parsed.reference.trim() : null;
  // Adjacent prior art (same component or consequence, different mechanism) doesn't close the candidate,
  // but it is what a human reporter needs to tell it apart from what already exists, so we keep it on a
  // novel candidate instead of discarding it. Cap it so one chatty run can't bloat prior_art_ref.
  const relatedRefs = [
    ...new Set((parsed.relatedRefs ?? []).map((r) => r.trim()).filter((r) => r.length > 0)),
  ].slice(0, 5);
  const relatedText = relatedRefs.length ? ` Adjacent prior art: ${relatedRefs.join(", ")}.` : "";

  // The reasoning is the reviewer's only audit trail for the verdict; the run row is private (public
  // queries read discovery-stage runs only), so it is safe to keep it here where get_run/list_runs surface it.
  await db.finishRun({
    runId: run.id,
    status: "completed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `Prior-art research (${label}) on ${run.component_id}: ${parsed.status}${reference ? ` (${reference})` : ""}.${relatedText} ${parsed.reasoning.slice(0, 1500)}`,
  });
  await db.addComponentSpend(run.component_id, costUsd, { completedRun: true });

  const finding = await db.getFindingById(run.finding_id);
  if (!finding) throw new Error(`Prior-art run ${run.id} references missing finding ${run.finding_id}`);
  // A fail-open path or an overlapping run may already have moved this candidate off pending.
  if (finding.status !== "confirmed_report" || finding.prior_art !== "pending") {
    await db.refreshComponentStatus(run.component_id);
    return;
  }

  if (parsed.status === "known" && reference) {
    await db.closeFindingAsAlreadyReported({ findingId: finding.id, reference });
    await postFactoryMessage({
      channel: "escalations",
      actor: "orchestrator",
      kind: "prior_art_known",
      text: `Candidate ${finding.id} on ${finding.component_id} (${finding.file_path}) matches prior art (${reference}); closed as already reported before reproduction. ${parsed.reasoning.slice(0, 400)}`,
    });
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "prior_art_known",
      text: `Prior-art research closed candidate ${finding.id} on ${finding.component_id}: already reported (${reference}).`,
    });
  } else {
    // A known candidate's prior_art_ref is the matching CVE/commit; a novel one carries the closest
    // adjacent advisories (if any) so the human reporter can distinguish it, rather than nothing.
    const novelRef = relatedRefs.length ? relatedRefs.join(", ") : null;
    await db.setFindingPriorArt({ findingId: finding.id, priorArt: "novel", reference: novelRef });
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "prior_art_novel",
      text: `Prior-art research (${label}) found no public report for candidate ${finding.id} on ${finding.component_id}; cleared for reproduction.${relatedText}`,
    });
  }
  await db.refreshComponentStatus(run.component_id);
}

// A prior-art pass that can't finish must not block the candidate forever: after the attempt cap it is
// treated as novel and sent to reproduction, which is the safe default (a redundant build, never a drop).
async function failOpenPriorArt(findingId: string, componentId: string): Promise<void> {
  await db.setFindingPriorArt({ findingId, priorArt: "novel", reference: null });
  await db.refreshComponentStatus(componentId);
}

function sandboxShape(run: db.AuditRunRow): SandboxShape {
  if (run.stage === "discovery") return sandbox.DISCOVERY_SANDBOX;
  if (run.stage === "verification") return sandbox.VERIFICATION_SANDBOX;
  if (run.stage === "prior_art") return sandbox.PRIOR_ART_SANDBOX;
  return sandbox.EXPLOIT_SANDBOX;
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
  } else if (Date.now() - (run.completing_at ?? run.created_at).getTime() <= COMPLETING_GRACE_MS) {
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
  let failure:
    | { error: string; usage: PiUsage; gatewayLimit?: GatewayLimitKind; finishedAt?: Date }
    | undefined;
  try {
    if (poll.exitCode !== 0 || !poll.resultJson) {
      failure = { error: `Sandbox exited with code ${poll.exitCode ?? "unknown"}\n${poll.logTail}`, usage: NO_USAGE };
    } else if (run.stage === "discovery") {
      const outcome = readPiRun(poll.resultJson, discoveryOutputSchema);
      if (outcome.ok) await processFinishedDiscovery(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    } else if (run.stage === "verification") {
      const outcome = readPiRun(poll.resultJson, verificationOutputSchema);
      if (outcome.ok) await processFinishedVerification(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    } else if (run.stage === "prior_art") {
      const outcome = readPiRun(poll.resultJson, priorArtOutputSchema);
      if (outcome.ok) await processFinishedPriorArt(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    } else {
      const outcome = readPiRun(poll.resultJson, exploitOutputSchema);
      if (outcome.ok) await processFinishedExploit(run, outcome.output, outcome.usage);
      else failure = { ...outcome, error: `${outcome.error}\n${poll.logTail}` };
    }
  } catch (error) {
    failure = { error: error instanceof Error ? error.message : String(error), usage: NO_USAGE };
  }
  try {
    if (failure) {
      if (failure.gatewayLimit) {
        const occurredAt = new Date(Math.min((failure.finishedAt ?? run.created_at).getTime(), Date.now()));
        await throttleRun(run, failure.gatewayLimit, failure.error, failure.usage, occurredAt);
      } else {
        await failRun(run, failure.error, failure.usage);
      }
    }
  } finally {
    await stopAndSettleSandbox(run);
  }
}

// Account-level AI Gateway limits are not run defects: keep the run out of the attempt counter
// and halt new launches until the limit clears.
async function throttleRun(
  run: db.AuditRunRow,
  limit: GatewayLimitKind,
  error: string,
  usage: PiUsage,
  occurredAt: Date,
): Promise<void> {
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);
  await db.finishRun({
    runId: run.id,
    status: "throttled",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `${label} ${run.stage} run on ${run.component_id} throttled (${limit}).`,
    error: error.slice(0, 2000),
  });
  await db.addComponentSpend(run.component_id, costUsd, { completedRun: false });

  let stillPausedForDay = false;
  if (limit === "daily_spend") {
    const resetAt = nextUtcMidnight(occurredAt);
    stillPausedForDay = resetAt.getTime() > Date.now();
    if (stillPausedForDay) {
      const until = await db.markGatewayDailyLimitHit(resetAt);
      if (until) {
        await postFactoryMessage({
          channel: "factory-control",
          actor: "orchestrator",
          kind: "gateway_daily_limit",
          text: `Daily AI Gateway budget reached; pausing new launches until 00:00 UTC (${until.toISOString().slice(0, 10)}).`,
        });
      }
    }
  } else if (await db.pauseFactoryIfRunning()) {
    await postFactoryMessage({
      channel: "factory-control",
      actor: "orchestrator",
      kind: "gateway_credits_exhausted",
      text: "AI Gateway credit balance is below the required minimum; factory paused until credits are replenished and resume_factory is called.",
    });
  }

  const channel = run.stage === "discovery" ? "factory-control" : "verification";
  const reasonText =
    limit === "daily_spend"
      ? stillPausedForDay
        ? "paused for the daily limit; scheduled for tomorrow."
        : "paused by yesterday's daily limit; queued to retry."
      : "paused until AI Gateway credits are replenished.";
  await postFactoryMessage({
    channel,
    actor: "orchestrator",
    kind: "run_throttled",
    text: `[${run.id}] ${label} ${run.stage} on ${run.component_id} ${reasonText}`,
  });
}

// The attempt cap keeps a deterministic failure from spending every minute.
async function failRun(run: db.AuditRunRow, error: string, usage: PiUsage): Promise<void> {
  const costUsd = usageCostUsd(run, usage);
  const label = modelLabel(run.model);
  await db.finishRun({
    runId: run.id,
    status: "failed",
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cachedInputTokens: usage.cacheReadTokens,
    costUsd,
    summary: `${label} ${run.stage} run on ${run.component_id} failed.`,
    error: error.slice(0, 2000),
  });
  await db.addComponentSpend(run.component_id, costUsd, { completedRun: false });

  if (run.stage === "discovery") {
    await postFactoryMessage({
      channel: "factory-control",
      actor: "orchestrator",
      kind: "run_failed",
      text: `[${run.id}] ${label} discovery on ${run.component_id} failed; it is retried until ${MAX_RUN_ATTEMPTS} attempts fail.`,
    });
    await settleScan(run.component_id);
    return;
  }

  if (run.stage === "prior_art") {
    if (!run.finding_id) return;
    const finding = await db.getFindingById(run.finding_id);
    if (!finding) throw new Error(`Prior-art run ${run.id} references missing finding ${run.finding_id}`);
    if (finding.status !== "confirmed_report" || finding.prior_art !== "pending") {
      await db.refreshComponentStatus(run.component_id);
      return;
    }
    const failures = await db.countFailedPriorArtRuns(run.finding_id);
    const exhausted = failures >= MAX_RUN_ATTEMPTS;
    if (exhausted) await failOpenPriorArt(finding.id, run.component_id);
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "run_failed",
      text: exhausted
        ? `[${run.id}] Prior-art research (${label}) on ${run.component_id} failed ${failures} times; candidate treated as novel and sent to reproduction.`
        : `[${run.id}] Prior-art research (${label}) on ${run.component_id} failed (attempt ${failures}/${MAX_RUN_ATTEMPTS}); it will be retried.`,
    });
    return;
  }

  if (run.stage === "exploitation") {
    if (!run.finding_id || !run.verifier_slot) return;
    const finding = await db.getFindingById(run.finding_id);
    if (!finding) throw new Error(`Exploitation run ${run.id} references missing finding ${run.finding_id}`);
    const failures = await db.countFailedExploitRuns(run.finding_id, run.verifier_slot);
    const exhausted = failures >= MAX_RUN_ATTEMPTS;
    // An exhausted slot can be the last thing the round was waiting for; settle before posting.
    await settleExploitation(finding.id);
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "run_failed",
      text: exhausted
        ? `[${run.id}] Exploit slot ${run.verifier_slot}/4 (${label}) on ${run.component_id} failed ${failures} times; slot skipped.`
        : `[${run.id}] Exploit slot ${run.verifier_slot}/4 (${label}) on ${run.component_id} failed (attempt ${failures}/${MAX_RUN_ATTEMPTS}); slot will be retried.`,
    });
    return;
  }

  if (!run.finding_id || !run.verifier_slot) return;
  const finding = await db.getFindingById(run.finding_id);
  if (!finding) throw new Error(`Verification run ${run.id} references missing finding ${run.finding_id}`);
  // A sibling slot already sent this candidate to triage.
  if (finding.status !== "verifying") {
    await db.refreshComponentStatus(run.component_id);
    return;
  }
  const failures = await db.countFailedVerificationRuns(run.finding_id, run.verifier_slot);
  const exhausted = failures >= MAX_RUN_ATTEMPTS;
  if (exhausted) {
    await db.finalizeFindingStatus(run.finding_id, "needs_triage", finding.severity);
    await db.refreshComponentStatus(run.component_id);
  }
  await postFactoryMessage({
    channel: "verification",
    actor: "orchestrator",
    kind: "run_failed",
    text: exhausted
      ? `[${run.id}] Verification slot ${run.verifier_slot}/4 (${label}) on ${run.component_id} failed ${failures} times; candidate held for human triage.`
      : `[${run.id}] Verification slot ${run.verifier_slot}/4 (${label}) on ${run.component_id} failed (attempt ${failures}/${MAX_RUN_ATTEMPTS}); slot will be retried.`,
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
    gatewayLimitedUntil: settings.gateway_limited_until,
  });
}

// The tick launches the scan's runs, so manual triggers and the cron share one scheduler.
export async function triggerComponentScan(
  componentId: string,
): Promise<{
  componentId: string;
  commitSha: string;
  models: readonly ModelId[];
  started: string[];
  gateReason?: string;
}> {
  const [settings, running] = await Promise.all([db.getSettings(), db.activeRuns()]);
  const gate = await evaluateCurrentLaunchGate(settings, running.length);
  if (!gate.allowed) throw new Error(`Launch blocked: ${gate.reason}`);
  if (!getComponentById(componentId)) throw new Error(`Unknown component: ${componentId}`);

  const commitSha =
    (await fetchTargetCommitSha(settings.target_repo, settings.target_branch)) ??
    settings.last_commit_sha ??
    settings.target_branch;
  if (!(await db.startComponentScan(componentId, commitSha))) throw new Error(`${componentId} is already scanning`);
  const { started, gateReason } = await tick();
  return { componentId, commitSha, models: getEnv().AI_MODELS, started, gateReason };
}

async function launchDiscovery(component: db.ComponentRow, model: ModelId): Promise<db.AuditRunRow> {
  const env = getEnv();
  const definition = getComponentById(component.id);
  if (!definition) throw new Error(`Unknown component: ${component.id}`);
  const commitSha = component.scan_commit_sha;
  if (!commitSha) throw new Error(`${component.id} has no scan commit`);
  const label = modelLabel(model);

  const runId = `run_${randomUUID().slice(0, 12)}`;
  const run = await db.createRun({
    id: runId,
    componentId: component.id,
    stage: "discovery",
    engine: "pi",
    model,
    thinkingLevel: env.AI_THINKING_LEVEL,
    commitSha,
    summary: `${label} discovery queued on ${definition.name} (${commitSha.slice(0, 10)}).`,
    sandboxCostCeilingUsd: sandboxCostCeilingUsd({
      vcpus: sandbox.DISCOVERY_SANDBOX.vcpus,
      durationMs: sandbox.DISCOVERY_SANDBOX.timeoutMs,
    }),
  });

  try {
    const knownFindings = await db.listComponentKnownFindings(component.id);
    const sandboxId = await sandbox.startDiscoverySandbox({
      runId,
      component: definition,
      commitSha,
      model,
      knownFindings,
    });
    await db.attachSandbox(runId, sandboxId);
    await postFactoryMessage({
      channel: "scan-runs",
      actor: "orchestrator",
      kind: "discovery_started",
      text: `[${runId}] Launched ${label} discovery sandbox (${sandboxId}) on ${component.id} @ ${commitSha.slice(0, 10)}.`,
    });
  } catch (error) {
    await db.finishRun({
      runId,
      status: "failed",
      inputTokens: 0,
      outputTokens: 0,
      cachedInputTokens: 0,
      costUsd: 0,
      summary: `Failed to launch the ${label} sandbox for ${component.id}.`,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }

  return (await db.getRun(runId)) ?? run;
}

async function launchVerification(finding: db.FindingRow, slot: 1 | 2 | 3 | 4): Promise<string> {
  const env = getEnv();
  const model = verifierModel(slot);
  const label = modelLabel(model);
  const runId = `ver_${randomUUID().slice(0, 12)}`;
  await db.createRun({
    id: runId,
    componentId: finding.component_id,
    findingId: finding.id,
    stage: "verification",
    engine: "pi",
    verifierSlot: slot,
    model,
    thinkingLevel: env.AI_THINKING_LEVEL,
    commitSha: finding.commit_sha,
    summary: `Verification slot ${slot}/4 (${label}) launched for ${finding.component_id}.`,
    sandboxCostCeilingUsd: sandboxCostCeilingUsd({
      vcpus: sandbox.VERIFICATION_SANDBOX.vcpus,
      durationMs: sandbox.VERIFICATION_SANDBOX.timeoutMs,
    }),
  });
  try {
    const sandboxId = await sandbox.startVerificationSandbox({
      runId,
      finding: {
        id: finding.id,
        componentId: finding.component_id,
        title: finding.title,
        severity: finding.severity,
        filePath: finding.file_path,
        symbolName: finding.symbol_name,
        summary: finding.summary,
        callChain: finding.call_chain,
        commitSha: finding.commit_sha,
      },
      slot,
      model,
    });
    await db.attachSandbox(runId, sandboxId);
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "verification_started",
      text: `[${runId}] Launched ${label} as independent verifier slot ${slot}/4 in sandbox ${sandboxId} for ${finding.component_id}.`,
    });
  } catch (error) {
    await db.finishRun({
      runId,
      status: "failed",
      inputTokens: 0,
      outputTokens: 0,
      cachedInputTokens: 0,
      costUsd: 0,
      summary: `Verification slot ${slot}/4 (${label}) failed to launch.`,
      error: error instanceof Error ? error.message : String(error),
    });
    throw error;
  }
  return runId;
}

type PriorArtLaunch =
  | { readonly status: "launched"; readonly runId: string }
  | { readonly status: "duplicate" }
  | { readonly status: "failed" };

// A failed launch never rethrows: one broken prior-art run can't starve discovery by aborting the tick.
async function launchPriorArt(finding: db.FindingRow, model: ModelId): Promise<PriorArtLaunch> {
  const env = getEnv();
  const label = modelLabel(model);
  const runId = `pra_${randomUUID().slice(0, 12)}`;
  const startedAtMs = Date.now();
  let runCreated = false;
  let sandboxId: string | undefined;
  try {
    await db.createRun({
      id: runId,
      componentId: finding.component_id,
      findingId: finding.id,
      stage: "prior_art",
      engine: "pi",
      model,
      thinkingLevel: env.AI_THINKING_LEVEL,
      commitSha: finding.commit_sha,
      summary: `Prior-art research (${label}) launched for ${finding.component_id}.`,
      sandboxCostCeilingUsd: sandboxCostCeilingUsd({
        vcpus: sandbox.PRIOR_ART_SANDBOX.vcpus,
        durationMs: sandbox.PRIOR_ART_SANDBOX.timeoutMs,
      }),
    });
    runCreated = true;
    const verifiedCallChain = await db.getVerifiedCallChain(finding.id);
    sandboxId = await sandbox.startPriorArtSandbox({
      runId,
      finding: {
        id: finding.id,
        componentId: finding.component_id,
        title: finding.title,
        severity: finding.severity,
        filePath: finding.file_path,
        symbolName: finding.symbol_name,
        summary: finding.summary,
        callChain: finding.call_chain,
        verifiedCallChain,
        commitSha: finding.commit_sha,
      },
      model,
    });
    await db.attachSandbox(runId, sandboxId);
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "prior_art_started",
      text: `[${runId}] Launched ${label} prior-art research in sandbox ${sandboxId} for candidate ${finding.id} on ${finding.component_id}.`,
    });
    return { status: "launched", runId };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // A unique-index conflict means an overlapping tick already owns this candidate's research.
    const duplicate = message.includes("idx_audit_runs_active_prior_art");
    if (sandboxId) await sandbox.stopSandbox(sandboxId);
    if (runCreated) {
      await db.settleSandboxCost(
        runId,
        sandboxId
          ? sandboxCostCeilingUsd({
              vcpus: sandbox.PRIOR_ART_SANDBOX.vcpus,
              durationMs: Date.now() - startedAtMs + 60_000,
            })
          : 0,
      );
      await db.finishRun({
        runId,
        status: "failed",
        inputTokens: 0,
        outputTokens: 0,
        cachedInputTokens: 0,
        costUsd: 0,
        summary: `Prior-art research (${label}) failed to launch.`,
        error: message,
      });
    }
    if (duplicate) return { status: "duplicate" };
    console.error(`[pipeline] prior-art launch failed for ${finding.id}:`, error);
    // A counted launch failure past the cap would otherwise spin; fall open to novel so it proceeds.
    if ((await db.countFailedPriorArtRuns(finding.id)) >= MAX_RUN_ATTEMPTS) {
      await failOpenPriorArt(finding.id, finding.component_id);
    }
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "run_failed",
      text: `[${runId}] Prior-art research (${label}) on ${finding.component_id} failed to launch: ${message.slice(0, 400)}`,
    });
    return { status: "failed" };
  }
}

type ExploitLaunch =
  | { readonly status: "launched"; readonly runId: string }
  | { readonly status: "duplicate" }
  | { readonly status: "failed" };

// A failed launch never rethrows: one broken slot can't starve discovery by aborting the tick loop.
async function launchExploitation(finding: db.FindingRow, slot: 1 | 2 | 3 | 4): Promise<ExploitLaunch> {
  const env = getEnv();
  const model = exploitModel(slot);
  const label = modelLabel(model);
  const runId = `exp_${randomUUID().slice(0, 12)}`;
  const startedAtMs = Date.now();
  let runCreated = false;
  let sandboxId: string | undefined;
  try {
    await db.createRun({
      id: runId,
      componentId: finding.component_id,
      findingId: finding.id,
      stage: "exploitation",
      engine: "pi",
      verifierSlot: slot,
      model,
      thinkingLevel: env.AI_THINKING_LEVEL,
      commitSha: finding.commit_sha,
      summary: `Exploit slot ${slot}/4 (${label}) launched for ${finding.component_id}.`,
      sandboxCostCeilingUsd: sandboxCostCeilingUsd({
        vcpus: sandbox.EXPLOIT_SANDBOX.vcpus,
        durationMs: sandbox.EXPLOIT_SANDBOX.timeoutMs,
      }),
    });
    runCreated = true;
    const verifiedCallChain = await db.getVerifiedCallChain(finding.id);
    sandboxId = await sandbox.startExploitSandbox({
      runId,
      finding: {
        id: finding.id,
        componentId: finding.component_id,
        title: finding.title,
        severity: finding.severity,
        filePath: finding.file_path,
        symbolName: finding.symbol_name,
        summary: finding.summary,
        callChain: finding.call_chain,
        verifiedCallChain,
        commitSha: finding.commit_sha,
      },
      model,
    });
    await db.attachSandbox(runId, sandboxId);
    await db.updateReportExploitStatus({ findingId: finding.id, status: "attempting" });
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "exploit_started",
      text: `[${runId}] Launched ${label} as exploit slot ${slot}/4 in sandbox ${sandboxId} for ${finding.component_id}.`,
    });
    return { status: "launched", runId };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    // A unique-index conflict means an overlapping tick already owns this slot; nothing to settle.
    const duplicate = message.includes("idx_audit_runs_active_exploit");
    if (sandboxId) await sandbox.stopSandbox(sandboxId);
    if (runCreated) {
      // The reservation only stands while a sandbox can actually burn it.
      await db.settleSandboxCost(
        runId,
        sandboxId
          ? sandboxCostCeilingUsd({
              vcpus: sandbox.EXPLOIT_SANDBOX.vcpus,
              durationMs: Date.now() - startedAtMs + 60_000,
            })
          : 0,
      );
      await db.finishRun({
        runId,
        status: "failed",
        inputTokens: 0,
        outputTokens: 0,
        cachedInputTokens: 0,
        costUsd: 0,
        summary: `Exploit slot ${slot}/4 (${label}) failed to launch.`,
        error: message,
      });
    }
    if (duplicate) return { status: "duplicate" };
    console.error(`[pipeline] exploit slot ${slot} launch failed for ${finding.id}:`, error);
    // A counted launch failure can be the last thing the round was waiting for; settle before posting.
    await settleExploitation(finding.id);
    await postFactoryMessage({
      channel: "verification",
      actor: "orchestrator",
      kind: "run_failed",
      text: `[${runId}] Exploit slot ${slot}/4 (${label}) on ${finding.component_id} failed to launch: ${message.slice(0, 400)}`,
    });
    return { status: "failed" };
  }
}

// Models still owed a run by a scan in progress come before starting a new scan.
async function nextDiscovery(
  headSha: string | null,
  activeByModel: ReadonlyMap<string, number>,
  maxPerModel: number,
): Promise<{ component: db.ComponentRow; model: ModelId } | undefined> {
  const models = getEnv().AI_MODELS;
  const scanningComponents = await db.listScanningComponents();
  const scanning = await Promise.all(
    scanningComponents.map(async (component) => ({
      componentId: component.id,
      runs: await db.listScanRuns(component.id),
    })),
  );
  const choice = pickNextDiscovery({
    models,
    scanning,
    activeByModel,
    maxPerModel,
    maxAttempts: MAX_RUN_ATTEMPTS,
  });
  if (!choice) return undefined;
  if (choice.kind === "resume") {
    const component = scanningComponents.find((c) => c.id === choice.componentId);
    return component ? { component, model: choice.model } : undefined;
  }
  if (!headSha) return undefined;
  const next = await db.pickNextComponentForScan(headSha);
  const component = next && (await db.startComponentScan(next.id, headSha));
  return component ? { component, model: choice.model } : undefined;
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
  // A scan whose last run ended in an earlier, interrupted tick still needs finishing.
  for (const component of await db.listScanningComponents()) {
    await settleScan(component.id);
  }

  const stillRunning = await db.activeRuns();
  // A settle that crashed mid-round leaves the candidate exploiting with no active run to close it.
  const activeFindingIds = new Set(
    stillRunning.filter((r) => r.finding_id).map((r) => r.finding_id),
  );
  for (const finding of await db.listExploitingFindings()) {
    if (activeFindingIds.has(finding.id)) continue;
    await settleExploitation(finding.id).catch((error) =>
      console.error(`[pipeline] failed settling exploitation for ${finding.id}:`, error),
    );
  }

  // Re-read settings because syncing completed runs above may have recorded a gateway limit or auto-pause.
  const currentSettings = await db.getSettings();
  const gate = await evaluateCurrentLaunchGate(currentSettings, stillRunning.length);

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
  const activeByModel = new Map<string, number>();
  for (const run of stillRunning) {
    activeByModel.set(run.model, (activeByModel.get(run.model) ?? 0) + 1);
  }
  const recordModelLaunch = (model: ModelId) => {
    activeByModel.set(model, (activeByModel.get(model) ?? 0) + 1);
  };

  try {
    for (let i = 0; i < availableSlots; i++) {
      const modelsInPlay = [...new Set([...env.AI_MODELS, ...env.EXPLOIT_MODELS])];
      if (modelsInPlay.every((m) => (activeByModel.get(m) ?? 0) >= env.MAX_CONCURRENT_RUNS_PER_MODEL)) {
        break;
      }
      const underCap = (model: ModelId) =>
        (activeByModel.get(model) ?? 0) < env.MAX_CONCURRENT_RUNS_PER_MODEL;
      const allowedVerifySlots = new Set(
        ([1, 2, 3, 4] as const).filter((slot) => underCap(verifierModel(slot))),
      );
      const nextVerify = await db.nextPendingVerificationSlot(allowedVerifySlots);
      if (nextVerify) {
        started.push(await launchVerification(nextVerify.finding, nextVerify.slot));
        recordModelLaunch(verifierModel(nextVerify.slot));
        continue;
      }
      // A confirmed candidate is researched against public prior art before the expensive Stage 3 build.
      const priorArtModel = env.AI_MODELS[0]!;
      if (underCap(priorArtModel)) {
        const nextPriorArt = await db.nextPendingPriorArtFinding();
        if (nextPriorArt) {
          const launch = await launchPriorArt(nextPriorArt, priorArtModel);
          if (launch.status === "failed") break;
          if (launch.status === "launched") {
            started.push(launch.runId);
            recordModelLaunch(priorArtModel);
          }
          continue;
        }
      }
      const allowedExploitSlots = new Set(
        ([1, 2, 3, 4] as const).filter((slot) => underCap(exploitModel(slot))),
      );
      const nextExploit = await db.nextPendingExploitSlot(MAX_RUN_ATTEMPTS, allowedExploitSlots);
      if (nextExploit) {
        const launch = await launchExploitation(nextExploit.finding, nextExploit.slot);
        // A failed slot is still free, so retrying inside this tick would spin on it. The next tick retries.
        if (launch.status === "failed") break;
        if (launch.status === "launched") {
          started.push(launch.runId);
          recordModelLaunch(exploitModel(nextExploit.slot));
        }
        continue;
      }
      const next = await nextDiscovery(commitSha, activeByModel, env.MAX_CONCURRENT_RUNS_PER_MODEL);
      if (!next) break;
      started.push((await launchDiscovery(next.component, next.model)).id);
      recordModelLaunch(next.model);
    }
  } catch (error) {
    // A broker failure is likely to repeat for every launch in this tick; the next tick retries.
    console.error("[pipeline] launch failed:", error);
  }

  return {
    commitSha,
    synced: running.length,
    started,
  };
}
