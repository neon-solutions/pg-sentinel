"use client";

import {
  createRealtimeClient,
  type SealedLiveQuery,
} from "@neon/realtime/client";
import { RealtimeProvider, useLiveQuery } from "@neon/realtime-react";
import {
  Activity,
  Cpu,
  Database,
  GitBranch,
  Lock,
  MessageSquare,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { useCallback, useMemo } from "react";
import type {
  InitialDashboardData,
  PublicComponentRow,
  PublicFeedRow,
  PublicLedgerRow,
  PublicRunRow,
  PublicSettingsRow,
  PublicTokenBucketRow,
  SealedDashboardQueries,
} from "@/lib/queries";

interface Props {
  realtimeUrl: string | null;
  sealed: SealedDashboardQueries | null;
  initial: InitialDashboardData;
}

function formatUsd(value: number): string {
  if (value >= 1000) return `$${value.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  if (value >= 1) return `$${value.toFixed(2)}`;
  return `$${value.toFixed(4)}`;
}

function formatTokens(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(2)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return String(n);
}

function formatRelative(iso: string | null): string {
  if (!iso) return "never";
  const deltaSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (deltaSec < 60) return `${deltaSec}s ago`;
  if (deltaSec < 3600) return `${Math.floor(deltaSec / 60)}m ago`;
  if (deltaSec < 86_400) return `${Math.floor(deltaSec / 3600)}h ago`;
  return `${Math.floor(deltaSec / 86_400)}d ago`;
}

function statusPillClasses(status: string): string {
  switch (status) {
    case "running":
    case "scanning":
      return "bg-[#00e599]/15 text-[#00e599] border-[#00e599]/35";
    case "verifying":
      return "bg-amber-400/15 text-amber-300 border-amber-400/35";
    case "completed":
      return "bg-sky-400/15 text-sky-300 border-sky-400/30";
    case "failed":
      return "bg-rose-500/15 text-rose-300 border-rose-500/35";
    case "queued":
      return "bg-white/5 text-[#98a2b3] border-white/15";
    default:
      return "bg-white/5 text-[#667085] border-white/10";
  }
}

function DashboardView({
  settings,
  components,
  runs,
  ledger,
  tokens,
  feed,
  realtimeStatus,
}: {
  settings: PublicSettingsRow | undefined;
  components: readonly PublicComponentRow[];
  runs: readonly PublicRunRow[];
  ledger: readonly PublicLedgerRow[];
  tokens: readonly PublicTokenBucketRow[];
  feed: readonly PublicFeedRow[];
  realtimeStatus: string;
}) {
  const now = Date.now();
  const dayStart = new Date();
  dayStart.setUTCHours(0, 0, 0, 0);

  const totalSpendUsd = useMemo(
    () => tokens.reduce((acc, row) => acc + Number(row.cost_usd || 0), 0),
    [tokens],
  );
  const dailySpendUsd = useMemo(
    () =>
      tokens
        .filter((row) => new Date(row.recorded_at).getTime() >= dayStart.getTime())
        .reduce((acc, row) => acc + Number(row.cost_usd || 0), 0),
    [tokens, dayStart],
  );
  const rollingInputTpm = useMemo(
    () =>
      tokens
        .filter((row) => now - new Date(row.recorded_at).getTime() <= 60_000)
        .reduce((acc, row) => acc + Number(row.input_tokens || 0), 0),
    [tokens, now],
  );

  const runningRuns = runs.filter((r) => r.status === "running" || r.status === "queued");
  const discoveryCount = runs.filter((r) => r.stage === "discovery").length;
  const verificationCount = runs.filter((r) => r.stage === "verification").length;
  const completedComponents = components.filter((c) => c.status === "completed").length;

  const confirmedCount = ledger.filter((f) => f.status === "confirmed_report").length;
  const verifyingCount = ledger.filter((f) => f.status === "verifying").length;
  const mediumLoggedCount = ledger.filter((f) => f.status === "logged_medium").length;
  const rejectedNoiseCount = ledger.filter((f) => f.status === "rejected").length;
  const totalBudgetUsd = Number(settings?.total_budget_usd ?? 50_000);
  const dailyBudgetUsd = Number(settings?.daily_budget_usd ?? 1_500);
  const tpmCeiling = Number(settings?.tpm_input_ceiling ?? 480_000);
  const spendPercent = Math.min(100, (totalSpendUsd / Math.max(1, totalBudgetUsd)) * 100);
  const tpmPercent = Math.min(100, (rollingInputTpm / Math.max(1, tpmCeiling)) * 100);

  const isLive = realtimeStatus === "ready" || realtimeStatus === "live" || realtimeStatus === "connected";

  return (
    <div className="min-h-screen">
      {/* Top Bar */}
      <header className="sticky top-0 z-30 border-b border-[#1d222e] bg-[#090a0d]/85 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-4 px-5 py-3.5 sm:px-8">
          <div className="flex items-center gap-3.5">
            <img src="/neon-logomark.svg" alt="Neon" className="h-7 w-7" />
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-base font-semibold tracking-tight text-white">
                pg-sentinel
              </span>
              <span className="hidden rounded-full border border-[#1d222e] bg-[#0f1117] px-2.5 py-0.5 font-mono text-xs text-[#98a2b3] sm:inline-flex">
                PostgreSQL Security Factory
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <div className="inline-flex items-center gap-2 rounded-full border border-[#1d222e] bg-[#0f1117] px-3 py-1.5 font-mono text-[#c5cedb]">
              <GitBranch className="h-3.5 w-3.5 text-[#00e599]" />
              <span>{settings?.target_repo ?? "postgres/postgres"}</span>
              <span className="text-[#667085]">@</span>
              <span className="text-[#00e599]">
                {settings?.last_commit_sha ? settings.last_commit_sha.slice(0, 10) : "master"}
              </span>
            </div>

            <div
              className={`inline-flex items-center gap-2 rounded-full border px-3 py-1.5 font-mono ${
                isLive
                  ? "border-[#00e599]/35 bg-[#00e599]/10 text-[#00e599]"
                  : "border-[#2a3242] bg-[#0f1117] text-[#98a2b3]"
              }`}
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  isLive ? "bg-[#00e599] live-pulse" : "bg-amber-400"
                }`}
              />
              <span>{isLive ? "Neon Realtime live" : `Sync: ${realtimeStatus}`}</span>
            </div>

            <a
              href="https://github.com/neon-solutions/pg-sentinel"
              target="_blank"
              rel="noreferrer"
              className="rounded-full border border-[#2a3242] bg-[#141821] px-3 py-1.5 font-mono text-[#e4e7ec] transition-colors hover:border-[#00e599]/60 hover:text-[#00e599]"
            >
              GitHub
            </a>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl space-y-8 px-5 py-8 sm:px-8">
        {/* Title & Disclosure Banner */}
        <section className="flex flex-col justify-between gap-5 border-b border-[#1d222e] pb-7 lg:flex-row lg:items-end">
          <div className="max-w-3xl space-y-2.5">
            <h1 className="text-2xl font-semibold tracking-tight text-white sm:text-3xl">
              Continuous security auditing for PostgreSQL master
            </h1>
            <p className="text-sm leading-relaxed text-[#98a2b3]">
              An autonomous software factory running on Neon Functions, Lakebase Postgres, Neon AI
              Gateway (<span className="font-mono text-[#e4e7ec]">gemini-4-neon</span> high
              thinking), and Vercel Enterprise Sandboxes. Every major discovery from{" "}
              <span className="font-mono text-[#e4e7ec]">deepsec</span> must clear a 4-agent
              verification quorum before reaching private human review.
            </p>
          </div>

          <div className="flex items-start gap-3 rounded-xl border border-[#00e599]/25 bg-[#00e599]/[0.05] px-4 py-3 text-xs text-[#c5cedb] lg:max-w-sm">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00e599]" />
            <p className="leading-relaxed">
              <strong className="font-medium text-white">Responsible disclosure active.</strong>{" "}
              This public dashboard displays aggregate counts only. Candidate details, file paths,
              and verification reports remain private until reviewed and coordinated with the
              PostgreSQL Security Team.
            </p>
          </div>
        </section>

        {/* 4 Hero KPI Cards */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {/* Card 1: Runs */}
          <div className="rounded-xl border border-[#1d222e] bg-[#0f1117] p-5">
            <div className="flex items-center justify-between text-xs text-[#98a2b3]">
              <span>Total audit runs</span>
              <Activity className="h-4 w-4 text-[#00e599]" />
            </div>
            <div className="mt-3 flex items-baseline gap-2.5">
              <span className="font-mono text-3xl font-semibold text-white">{runs.length}</span>
              <span className="rounded-full border border-[#00e599]/30 bg-[#00e599]/10 px-2 py-0.5 font-mono text-xs text-[#00e599]">
                {runningRuns.length} active
              </span>
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-[#1d222e] pt-3 font-mono text-xs text-[#98a2b3]">
              <span>Stage 1: {discoveryCount}</span>
              <span>Stage 2 quorum: {verificationCount}</span>
            </div>
          </div>

          {/* Card 2: AI Gateway Spend & TPM */}
          <div className="rounded-xl border border-[#1d222e] bg-[#0f1117] p-5">
            <div className="flex items-center justify-between text-xs text-[#98a2b3]">
              <span>AI Gateway spend</span>
              <Sparkles className="h-4 w-4 text-[#00e599]" />
            </div>
            <div className="mt-3 flex items-baseline gap-2">
              <span className="font-mono text-3xl font-semibold text-white">
                {formatUsd(totalSpendUsd)}
              </span>
              <span className="font-mono text-xs text-[#667085]">
                / ${totalBudgetUsd.toLocaleString("en-US")}
              </span>
            </div>
            <div className="mt-3 space-y-2 border-t border-[#1d222e] pt-3">
              <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1d222e]">
                <div
                  className="h-full rounded-full bg-[#00e599] transition-all"
                  style={{ width: `${Math.max(spendPercent, totalSpendUsd > 0 ? 1 : 0)}%` }}
                />
              </div>
              <div className="flex items-center justify-between font-mono text-[11px] text-[#98a2b3]">
                <span>Today: {formatUsd(dailySpendUsd)} / ${dailyBudgetUsd}</span>
                <span>TPM: {formatTokens(rollingInputTpm)} / {formatTokens(tpmCeiling)}</span>
              </div>
            </div>
          </div>

          {/* Card 3: Component Coverage */}
          <div className="rounded-xl border border-[#1d222e] bg-[#0f1117] p-5">
            <div className="flex items-center justify-between text-xs text-[#98a2b3]">
              <span>Trust boundaries covered</span>
              <Database className="h-4 w-4 text-sky-400" />
            </div>
            <div className="mt-3 flex items-baseline gap-2">
              <span className="font-mono text-3xl font-semibold text-white">
                {completedComponents}
              </span>
              <span className="font-mono text-sm text-[#667085]">
                / {components.length || 18} subsystems
              </span>
            </div>
            <div className="mt-3 flex items-center justify-between border-t border-[#1d222e] pt-3 font-mono text-xs text-[#98a2b3]">
              <span>Status: {settings?.paused ? "Paused" : "Autonomous"}</span>
              <span>Tick: {formatRelative(settings?.last_tick_at ?? null)}</span>
            </div>
          </div>

          {/* Card 4: Potential Vulnerabilities (Counts Only) */}
          <div className="rounded-xl border border-[#1d222e] bg-[#0f1117] p-5">
            <div className="flex items-center justify-between text-xs text-[#98a2b3]">
              <span>Potential findings (counts only)</span>
              <ShieldAlert className="h-4 w-4 text-rose-400" />
            </div>
            <div className="mt-3 flex items-baseline gap-2.5">
              <span className="font-mono text-3xl font-semibold text-white">
                {confirmedCount}
              </span>
              <span className="text-xs text-[#98a2b3]">confirmed for review</span>
            </div>
            <div className="mt-3 grid grid-cols-3 gap-1.5 border-t border-[#1d222e] pt-3 font-mono text-[11px]">
              <div className="text-amber-300">{verifyingCount} verifying</div>
              <div className="text-[#98a2b3]">{mediumLoggedCount} medium</div>
              <div className="text-[#667085]">{rejectedNoiseCount} filtered</div>
            </div>
          </div>
        </section>

        {/* TPM Headroom Bar */}
        <section className="rounded-xl border border-[#1d222e] bg-[#0f1117] px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5 text-xs text-[#c5cedb]">
              <Cpu className="h-4 w-4 text-[#00e599]" />
              <span>
                Neon AI Gateway verified tier headroom (600k input TPM model cap, 480k soft launch
                ceiling)
              </span>
            </div>
            <span className="font-mono text-xs text-[#00e599]">
              {formatTokens(rollingInputTpm)} / {formatTokens(tpmCeiling)} rolling 60s input tokens (
              {tpmPercent.toFixed(1)}%)
            </span>
          </div>
          <div className="mt-2.5 h-1.5 w-full overflow-hidden rounded-full bg-[#1d222e]">
            <div
              className={`h-full rounded-full transition-all ${
                tpmPercent > 85 ? "bg-rose-400" : tpmPercent > 60 ? "bg-amber-400" : "bg-[#00e599]"
              }`}
              style={{ width: `${Math.max(tpmPercent, rollingInputTpm > 0 ? 1.5 : 0)}%` }}
            />
          </div>
        </section>

        {/* 18-Component PostgreSQL Trust-Boundary Matrix */}
        <section className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-lg font-semibold text-white">
                PostgreSQL trust-boundary partition
              </h2>
              <p className="text-xs text-[#98a2b3]">
                First-principles decomposition of postgres/postgres master into 18 auditable
                subsystems ordered by attacker exposure.
              </p>
            </div>
            <span className="font-mono text-xs text-[#98a2b3]">
              Live rows from <span className="text-[#00e599]">pg_components</span>
            </span>
          </div>

          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {components.map((comp) => (
              <div
                key={comp.id}
                className="flex flex-col justify-between rounded-xl border border-[#1d222e] bg-[#0f1117] p-4 transition-colors hover:border-[#2a3242]"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-[#667085]">
                      P{comp.priority} · {comp.id}
                    </span>
                    <span
                      className={`inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 font-mono text-[11px] ${statusPillClasses(
                        comp.status,
                      )}`}
                    >
                      {(comp.status === "scanning" || comp.status === "verifying") && (
                        <span className="h-1.5 w-1.5 rounded-full bg-current live-pulse" />
                      )}
                      {comp.status}
                    </span>
                  </div>
                  <h3 className="text-sm font-medium text-white">{comp.name}</h3>
                  <p className="line-clamp-2 text-xs leading-relaxed text-[#98a2b3]">
                    {comp.trust_boundary}
                  </p>
                </div>

                <div className="mt-3.5 flex items-center justify-between border-t border-[#1d222e] pt-2.5 font-mono text-[11px] text-[#667085]">
                  <span>{comp.runs_count} runs</span>
                  <span>{formatUsd(Number(comp.total_spend_usd || 0))}</span>
                  <span>{formatRelative(comp.last_scanned_at)}</span>
                </div>
              </div>
            ))}
          </div>
        </section>

        {/* Live Runs + Message-Layer Feed */}
        <section className="grid gap-6 lg:grid-cols-12">
          {/* Left: Audit Runs */}
          <div className="space-y-3 lg:col-span-7">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-[#00e599]" />
                <h2 className="text-base font-semibold text-white">Live audit runs</h2>
              </div>
              <span className="font-mono text-xs text-[#667085]">
                Vercel Enterprise Sandboxes
              </span>
            </div>

            <div className="overflow-hidden rounded-xl border border-[#1d222e] bg-[#0f1117]">
              {runs.length === 0 ? (
                <div className="px-5 py-12 text-center text-sm text-[#98a2b3]">
                  Factory is standing by for the next scheduled discovery tick on{" "}
                  <span className="font-mono text-white">postgres/postgres@master</span>.
                </div>
              ) : (
                <div className="divide-y divide-[#1d222e]">
                  {runs.map((run) => (
                    <div key={run.id} className="space-y-1.5 px-4 py-3.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span
                            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] ${statusPillClasses(
                              run.status,
                            )}`}
                          >
                            {run.status === "running" && (
                              <span className="h-1.5 w-1.5 rounded-full bg-current live-pulse" />
                            )}
                            {run.status}
                          </span>
                          <span className="font-mono text-xs font-medium text-white">
                            {run.component_id}
                          </span>
                          <span className="rounded bg-[#141821] px-1.5 py-0.5 font-mono text-[11px] text-[#98a2b3]">
                            {run.stage === "discovery"
                              ? `stage 1 · ${run.engine}`
                              : `stage 2 · slot ${run.verifier_slot}/4 (${run.engine})`}
                          </span>
                        </div>

                        <div className="flex items-center gap-3 font-mono text-[11px] text-[#98a2b3]">
                          <span>{formatTokens(run.input_tokens + run.output_tokens)} tok</span>
                          <span className="text-[#00e599]">{formatUsd(Number(run.cost_usd || 0))}</span>
                          <span className="text-[#667085]">{formatRelative(run.created_at)}</span>
                        </div>
                      </div>

                      {run.summary && (
                        <p className="text-xs leading-relaxed text-[#98a2b3]">{run.summary}</p>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>

          {/* Right: Sanitized message-layer Bus */}
          <div className="space-y-3 lg:col-span-5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <MessageSquare className="h-4 w-4 text-sky-400" />
                <h2 className="text-base font-semibold text-white">
                  message-layer event bus
                </h2>
              </div>
              <span className="font-mono text-xs text-[#667085]">public channels only</span>
            </div>

            <div className="overflow-hidden rounded-xl border border-[#1d222e] bg-[#0f1117]">
              {feed.length === 0 ? (
                <div className="px-5 py-12 text-center text-sm text-[#98a2b3]">
                  No public channel messages yet. Orchestrator, deepsec, and verification agents
                  stream operational telemetry here.
                </div>
              ) : (
                <div className="max-h-[540px] divide-y divide-[#1d222e] overflow-y-auto">
                  {feed.map((msg) => (
                    <div key={msg.id} className="space-y-1 px-4 py-3">
                      <div className="flex items-center justify-between font-mono text-[11px]">
                        <div className="flex items-center gap-2">
                          <span className="text-[#00e599]">{msg.channel}</span>
                          <span className="text-[#98a2b3]">{msg.actor}</span>
                        </div>
                        <span className="text-[#667085]">{formatRelative(msg.created_at)}</span>
                      </div>
                      <p className="text-xs leading-relaxed text-[#d0d5dd]">{msg.body}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </section>

        {/* Architecture & Responsible Disclosure Footer */}
        <footer className="flex flex-col justify-between gap-4 border-t border-[#1d222e] pt-6 text-xs text-[#667085] sm:flex-row sm:items-center">
          <div className="flex items-center gap-3">
            <img src="/neon-logo.svg" alt="Neon" className="h-5 opacity-90" />
            <span>
              Powered by Neon Functions, Lakebase Postgres, Neon AI Gateway, Neon Realtime, and
              Vercel Sandboxes.
            </span>
          </div>
          <div className="flex items-center gap-2 font-mono text-[#98a2b3]">
            <ShieldCheck className="h-4 w-4 text-[#00e599]" />
            <span>4-agent verification quorum · zero public exploit disclosure</span>
          </div>
        </footer>
      </main>
    </div>
  );
}

function LiveDashboardInner({
  sealed,
  initial,
}: {
  sealed: SealedDashboardQueries;
  initial: InitialDashboardData;
}) {
  const refreshAll = useCallback(async (): Promise<SealedDashboardQueries> => {
    const res = await fetch("/api/realtime/seal", { method: "POST" });
    if (!res.ok) throw new Error(`Failed refreshing sealed queries (${res.status})`);
    return (await res.json()) as SealedDashboardQueries;
  }, []);

  const refreshKey = useCallback(
    <K extends keyof SealedDashboardQueries>(key: K) =>
      async (): Promise<SealedDashboardQueries[K]> => {
        const all = await refreshAll();
        return all[key];
      },
    [refreshAll],
  );

  const settingsQuery = useLiveQuery(sealed.settings, {
    refreshQuery: refreshKey("settings"),
  });
  const componentsQuery = useLiveQuery(sealed.components, {
    refreshQuery: refreshKey("components"),
  });
  const runsQuery = useLiveQuery(sealed.runs, {
    refreshQuery: refreshKey("runs"),
  });
  const ledgerQuery = useLiveQuery(sealed.ledger, {
    refreshQuery: refreshKey("ledger"),
  });
  const tokensQuery = useLiveQuery(sealed.tokens, {
    refreshQuery: refreshKey("tokens"),
  });
  const feedQuery = useLiveQuery(sealed.feed, {
    refreshQuery: refreshKey("feed"),
  });

  const realtimeStatus =
    runsQuery.status === "live" || componentsQuery.status === "live"
      ? "live"
      : runsQuery.status;

  return (
    <DashboardView
      settings={(settingsQuery.data ?? initial.settings)[0]}
      components={componentsQuery.data ?? initial.components}
      runs={runsQuery.data ?? initial.runs}
      ledger={ledgerQuery.data ?? initial.ledger}
      tokens={tokensQuery.data ?? initial.tokens}
      feed={feedQuery.data ?? initial.feed}
      realtimeStatus={realtimeStatus}
    />
  );
}

export function RealtimeDashboard({ realtimeUrl, sealed, initial }: Props) {
  const client = useMemo(
    () => (realtimeUrl ? createRealtimeClient({ url: realtimeUrl }) : null),
    [realtimeUrl],
  );

  if (!client || !sealed) {
    return (
      <DashboardView
        settings={initial.settings[0]}
        components={initial.components}
        runs={initial.runs}
        ledger={initial.ledger}
        tokens={initial.tokens}
        feed={initial.feed}
        realtimeStatus="ssr-snapshot"
      />
    );
  }

  return (
    <RealtimeProvider client={client}>
      <LiveDashboardInner sealed={sealed} initial={initial} />
    </RealtimeProvider>
  );
}
