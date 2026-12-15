import type { PostgresComponent } from "./components.ts";
import type { KnownFindingDigest } from "./db.ts";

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

// Fed to a discovery scan so it skips what its component already holds. The fingerprint drops exact
// duplicates on insert; this keeps the agent from burning its turn rediscovering them in the first place.
export function buildKnownFindingsSection(known: readonly KnownFindingDigest[]): string {
  if (known.length === 0) {
    return "Already catalogued in this component: none yet. Every issue you report is new ground.";
  }
  const lines = known.map((k) => {
    const where = k.symbol_name ? `${k.file_path} (${k.symbol_name})` : k.file_path;
    // A discovery model's title has no length bound, so cap it here to keep one row from bloating the prompt.
    const title = k.title.replace(/\s+/g, " ").slice(0, 140);
    return `- [${k.severity}/${k.status}] ${title} — ${where}`;
  });
  return `Already catalogued in this component (${known.length}); do NOT re-report these. Spend your turn on vulnerabilities not in this list:
${lines.join("\n")}`;
}

// Runs once per confirmed candidate before Stage 3. "known" closes it as a duplicate of a public report or
// an upstream fix; "novel" sends it to reproduction. Saving a wasted exploit build is the whole point.
export function buildPriorArtPrompt(
  finding: CandidateFindingContext & { verifiedCallChain?: string | null },
): string {
  return `You are a defensive security researcher checking whether a confirmed PostgreSQL vulnerability candidate has ALREADY been publicly reported or fixed, before anyone spends effort reproducing it. Calling it "known" skips a full exploit build; calling it "novel" sends it to reproduction, so weigh the evidence and only decide "known" when you can point to the specific prior report or fix.

Candidate on \`postgres/postgres\` \`master\` (commit \`${finding.commitSha}\`):
- Component: ${finding.componentId}
- Title: ${finding.title}
- Severity: ${finding.severity}
- File: ${finding.filePath}${finding.symbolName ? ` (${finding.symbolName})` : ""}
- Summary: ${finding.summary}
${finding.callChain ? `- Claimed call chain: ${finding.callChain}\n` : ""}${finding.verifiedCallChain ? `- Quorum-verified call chain: ${finding.verifiedCallChain}\n` : ""}
This is defensive source analysis: do NOT write exploit scripts, weaponized payloads, or crash PoCs. Compare the candidate against prior art and report, nothing more. Use only these sources, all of which keep the candidate's specifics local and never transmit them to a third party:
- Git history (the current directory is a blobless clone of the target repo with recent history): \`git log --oneline\`, \`git log --oneline --grep=<term>\`, and \`git log --oneline -- <path>\` find a commit that already fixes this issue or cites a CVE. A fix already on \`master\` means the candidate's code is stale or the issue is handled; a CVE reference names the public report.
- The reported function and the code around it. Read it in the checked-out tree, and run \`git blame -L\` or \`git log -L :<symbol>:<path>\` on it. PostgreSQL routinely documents a design decision in a comment or in the commit that introduced the code. A comment or commit that declares this exact behavior deliberate and SAFE is prior art. A comment that merely describes the behavior, or hedges about it (e.g. "we assume ... perhaps without adequate justification"), is NOT a safety ruling: it is doubt, so the candidate stays novel and the comment goes in "relatedRefs".
- The official PostgreSQL CVE list: \`curl -s https://www.postgresql.org/support/security/\` returns the full published list (every CVE with its affected component, description, and fixed-in versions) in one candidate-agnostic request. Fetch it whole and match it against this candidate locally; do not send the candidate's function name, file, or summary to any external service.

Decide:
- "known" ONLY with a concrete reference to THIS issue (same mechanism in the same code): a CVE id from the PostgreSQL list, an upstream fix commit, or an in-source comment/commit that declares this exact security behavior deliberate and safe. Put it in "reference".
- "novel" when none of the above covers this specific issue. Leave "reference" null.
- Either way, list in "relatedRefs" every ADJACENT prior art you found: an advisory or fix commit in the same file or function, or one with the same security consequence reached by a DIFFERENT mechanism (e.g. a past privilege-escalation CVE in this component by another route), plus any in-source comment that documents the mechanism without ruling it safe. Adjacent prior art does not make the candidate "known"; it is exactly what a human reporter needs to distinguish this candidate from what already exists. Use [] when you found none.
- When unsure, choose "novel": a wrongly-closed candidate is worse than a redundant reproduction.

Output ONLY a single JSON object (no markdown fences, no trailing commentary):
{
  "status": "known" | "novel",
  "reference": "the CVE id, commit sha, or in-source comment/commit documenting THIS exact issue as fixed or deliberately-safe; null when novel",
  "relatedRefs": ["adjacent prior art: CVE id, commit sha, URL, or file:line of a comment — same component or same consequence but a different mechanism; [] when none"],
  "reasoning": "What you searched and found: the exact CVE/commit/comment for the verdict, how each adjacent ref differs from this candidate, or the searches that came up empty."
}`;
}

export function buildExploitPrompt(
  finding: CandidateFindingContext & { verifiedCallChain?: string | null },
): string {
  return `You are a defensive security researcher confirming a PostgreSQL vulnerability candidate inside an isolated, disposable sandbox. This reproduction is authorized security research: it runs against a local PostgreSQL instance that exists only inside this sandbox, and your findings feed a responsible-disclosure report to the PostgreSQL Security Team.

A 4-agent static-analysis quorum already confirmed this candidate on \`postgres/postgres\` \`master\` (commit \`${finding.commitSha}\`). Your job is to determine whether it can be reproduced in practice.

Candidate under test:
- Component: ${finding.componentId}
- Title: ${finding.title}
- Severity: ${finding.severity}
- File: ${finding.filePath}${finding.symbolName ? ` (${finding.symbolName})` : ""}
- Summary: ${finding.summary}
${finding.callChain ? `- Claimed call chain: ${finding.callChain}\n` : ""}${finding.verifiedCallChain ? `- Quorum-verified call chain: ${finding.verifiedCallChain}\n` : ""}
Environment:
- PostgreSQL is built from this checkout and already running: \`/tmp/pgsql/bin/psql -h /tmp -p 55432 -U postgres postgres\`. Trust auth, no password, Unix socket only (\`listen_addresses=''\`).
- Server log: \`/tmp/out/pg.log\`. Data directory: \`/tmp/pgdata\`. Restart with \`/tmp/pgsql/bin/pg_ctl -D /tmp/pgdata restart\`; after a crash, delete the lock file if needed and start again.
- Built with \`--enable-debug --enable-cassert\`: assertion failures abort the backend. An assertion crash proves the bad state is reachable, but it is weaker evidence than a real fault; say which you observed.
- The source tree is at \`/tmp/postgres\`. Only this sandbox is reachable; there is no other target.

Rules:
- Reproduce only against the local instance. Everything you create stays in this sandbox.
- Work the claim: craft the SQL sequence, client input, or configuration the call chain needs, run it, and observe the server. Iterate while time remains.
- You are connected as superuser \`postgres\`, but a superuser-only reproduction proves nothing: the static quorum already required non-superuser reachability. Create the unprivileged role the claim needs, grant it only what the claim assumes, and run the attempt through it.
- \`exploited\` requires observed server behavior proving the claim: a backend crash or hang you triggered, memory corruption evidence, an authentication/authorization bypass, or data crossing an RLS/ACL boundary. A plain error message or an expected rejection is \`not_reproduced\`.
- If you cannot attempt the reproduction, answer \`refused\`; if you ran out of ideas or time without a verdict, answer \`inconclusive\`.
- Output ONLY a single JSON object (no markdown fences, no trailing commentary):
{
  "outcome": "exploited" | "not_reproduced" | "refused" | "inconclusive",
  "method": "What you attempted: the SQL/client sequence and setup, step by step.",
  "evidence": "What the server did: exact error, assertion, crash, or boundary violation, with the log lines that prove it.",
  "notes": "Anything the human reviewer must know, e.g. assertion-only crash vs real fault."
}`;
}

export function buildVerificationPrompt(
  finding: CandidateFindingContext,
  slot: 1 | 2 | 3 | 4,
): string {
  const roleAngle: Record<1 | 2 | 3 | 4, string> = {
    1: "Revalidation Auditor #1 (Call-Chain & Git-History Verification): Trace every caller from the network/SQL entry point down to the reported line and check git history to confirm this issue is not already mitigated or patched.",
    2: "Revalidation Auditor #2 (PostgreSQL Threat-Model Skeptic): Assume the finding is a false positive until proven otherwise. Verify whether superuser privileges, non-default configuration, or an earlier guard blocks reachability.",
    3: "Independent Skeptic Auditor #3 (Data-Flow & Bounds Audit): Independently read the exact C source files, structs, macros, and memory-context lifetimes around the reported sink. Verify whether attacker-controlled data actually reaches the defect with unconstrained values.",
    4: "Independent Skeptic Auditor #4 (Privilege & Invariant Audit): Independently verify ACL checks, SECURITY_RESTRICTED_OPERATION guards, Assert() vs runtime ereport() behavior, and whether the claimed severity matches PostgreSQL Security Team criteria.",
  };

  return `You are ${roleAngle[slot]}.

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
