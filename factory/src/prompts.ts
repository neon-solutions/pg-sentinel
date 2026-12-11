import type { PostgresComponent } from "./components.ts";

export interface CandidateFindingContext {
  readonly id: string;
  readonly componentId: string;
  readonly title: string;
  readonly severity: string;
  readonly filePath: string;
  readonly symbolName: string | null;
  readonly summary: string;
  readonly callChain: string | null;
  readonly commitSha: string;
}

export function buildDiscoveryPromptAppend(component: PostgresComponent): string {
  return `You are conducting a defensive source-code security audit of PostgreSQL's "${component.name}" component (${component.paths.join(", ")}).

Strict anti-noise rules:
- Only report vulnerabilities with a concrete, verified C source call chain from untrusted input (unauthenticated network client, authenticated non-superuser SQL role, or untrusted remote server for client libraries) to the vulnerable sink.
- Immediately discard superuser-only issues, build/test-only code, theoretical defects prevented by caller checks, and style/lint issues.
- Rate severity strictly:
  - critical: pre-auth RCE / memory corruption, auth bypass, or non-superuser to superuser privilege escalation
  - high: authenticated non-superuser memory corruption / OOB read-write / UAF, RLS/ACL bypass, cross-tenant data disclosure, or pg_dump SQL/meta-command injection
  - medium: non-superuser DoS / assertion crash without memory corruption, limited info leak, or constrained edge-case bug
  - low: hardening opportunities without clear attacker impact
- Defensive analysis only: do NOT write exploit scripts, weaponized payloads, or crash PoCs. Describe the root cause, call chain, and recommended defensive C patch.`;
}

export function buildVerificationPrompt(
  finding: CandidateFindingContext,
  slot: 1 | 2 | 3 | 4,
  engine: "deepsec" | "pi",
): string {
  const roleAngle: Record<1 | 2 | 3 | 4, string> = {
    1: "Revalidation Auditor #1 (Call-Chain & Git-History Verification): Trace every caller from the network/SQL entry point down to the reported line and check git history to confirm this issue is not already mitigated or patched.",
    2: "Revalidation Auditor #2 (PostgreSQL Threat-Model Skeptic): Assume the finding is a false positive until proven otherwise. Verify whether superuser privileges, non-default configuration, or an earlier guard blocks reachability.",
    3: "Independent Skeptic Auditor #3 (Data-Flow & Bounds Audit): Independently read the exact C source files, structs, macros, and memory-context lifetimes around the reported sink. Verify whether attacker-controlled data actually reaches the defect with unconstrained values.",
    4: "Independent Skeptic Auditor #4 (Privilege & Invariant Audit): Independently verify ACL checks, SECURITY_RESTRICTED_OPERATION guards, Assert() vs runtime ereport() behavior, and whether the claimed severity matches PostgreSQL Security Team criteria.",
  };

  return `You are ${roleAngle[slot]} (engine: ${engine}).

You are independently verifying a candidate security finding on \`postgres/postgres\` \`master\` (commit \`${finding.commitSha}\`).
Do NOT trust the candidate summary blindly. Read the actual C source files in the repository from scratch and try to DISPROVE it first.

Candidate under review:
- Component: ${finding.componentId}
- Claimed title: ${finding.title}
- Claimed severity: ${finding.severity}
- File: ${finding.filePath}${finding.symbolName ? ` (${finding.symbolName})` : ""}
- Claimed summary: ${finding.summary}
${finding.callChain ? `- Claimed call chain: ${finding.callChain}` : ""}

Rules:
- Source-code analysis ONLY. Never produce exploit scripts, weaponized payloads, or crash PoC inputs.
- If the bug requires SUPERUSER, set "superuserOnly": true and "verdict": "rejected".
- If an earlier validation, length check, ACL check, or caller invariant prevents the bug, set "reachable": false and "verdict": "rejected".
- Output ONLY a single JSON object matching this exact schema (no markdown fences, no trailing commentary):
{
  "verdict": "confirmed" | "rejected" | "uncertain",
  "severity": "critical" | "high" | "medium" | "low",
  "confidence": 0.0,
  "superuserOnly": false,
  "reachable": true,
  "reasoning": "Concise technical evidence citing exact file paths, functions, and line numbers.",
  "verifiedCallChain": "entry_fn() -> ... -> sink_fn() at path:line",
  "recommendedFix": "Concrete defensive C patch strategy."
}`;
}
