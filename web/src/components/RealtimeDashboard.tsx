"use client";

import { createRealtimeClient } from "@neon/realtime/client";
import { RealtimeProvider, useLiveQuery } from "@neon/realtime-react";
import { useCallback, useMemo } from "react";
import {
  computeDailyLimitState,
  computeDailySpendUsd,
  parseTimestampMs,
  resolveComponentDisplayStatus,
  resolveReferenceNowMs,
  resolveRunDisplayStatus,
  type DailyLimitState,
} from "@/lib/daily-limit";
import type {
  InitialDashboardData,
  PublicComponentRow,
  PublicFeedRow,
  PublicFindingCountsRow,
  PublicModelRow,
  PublicRunRow,
  PublicSettingsRow,
  PublicTokenBucketRow,
  SealedDashboardQueries,
} from "@/lib/queries";

interface Props {
  realtimeUrl: string | null;
  sealed: SealedDashboardQueries | null;
  initial: InitialDashboardData;
  renderedAtMs: number;
}

const REPO_URL = "https://github.com/neon-solutions/pg-sentinel";

function formatUsd(value: number): string {
  if (value === 0) return "$0";
  if (value < 0.01) return "<$0.01";
  return `$${value.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${Math.round(n / 1_000)}k`;
  return String(n);
}

function formatRelative(iso: string | null): string {
  if (!iso) return "—";
  const ts = parseTimestampMs(iso);
  if (!Number.isFinite(ts)) return "—";
  const deltaSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (deltaSec < 60) return `${deltaSec}s ago`;
  if (deltaSec < 3600) return `${Math.floor(deltaSec / 60)}m ago`;
  if (deltaSec < 86_400) return `${Math.floor(deltaSec / 3600)}h ago`;
  return `${Math.floor(deltaSec / 86_400)}d ago`;
}

const STATUS_STYLES: Record<string, { label: string; dot: string; text: string }> = {
  running: { label: "Running", dot: "bg-neon", text: "text-ink" },
  completing: { label: "Finishing", dot: "bg-neon", text: "text-ink" },
  scanning: { label: "Scanning", dot: "bg-neon", text: "text-ink" },
  completed: { label: "Done", dot: "bg-ink-3", text: "text-ink-2" },
  failed: { label: "Failed", dot: "bg-red-400", text: "text-red-300" },
  throttled: { label: "Deferred", dot: "border border-ink-3", text: "text-ink-3" },
  scheduled_tomorrow: { label: "Scheduled tomorrow", dot: "border border-ink-3", text: "text-ink-3" },
  cancelled: { label: "Cancelled", dot: "bg-ink-3", text: "text-ink-3" },
  queued: { label: "Queued", dot: "border border-ink-3", text: "text-ink-3" },
  paused: { label: "Paused", dot: "bg-ink-3", text: "text-ink-3" },
};

function Status({ value }: { value: string }) {
  const style = STATUS_STYLES[value] ?? { label: value, dot: "bg-line", text: "text-ink-3" };
  return (
    <span className={`inline-flex items-center gap-2 sm:whitespace-nowrap ${style.text}`}>
      <span className={`size-1.5 shrink-0 rounded-full ${style.dot}`} />
      {style.label}
    </span>
  );
}

function RelativeTime({ iso }: { iso: string | null }) {
  return <span suppressHydrationWarning>{formatRelative(iso)}</span>;
}

function Header({ live }: { live: boolean }) {
  return (
    <header className="border-b border-line">
      <div className="mx-auto flex h-14 max-w-6xl items-center justify-between px-5 sm:px-8">
        <div className="flex items-center gap-2.5">
          <img src="/neon-logomark.svg" alt="" className="size-5" />
          <span className="text-sm font-medium">pg-sentinel</span>
        </div>
        <div className="flex items-center gap-6 text-sm text-ink-2">
          <span className="inline-flex items-center gap-2">
            <span className={`size-1.5 rounded-full ${live ? "bg-neon" : "bg-ink-3"}`} />
            {live ? "Live" : "Snapshot"}
          </span>
          <a href={REPO_URL} target="_blank" rel="noreferrer" className="transition-colors hover:text-ink">
            GitHub
          </a>
        </div>
      </div>
    </header>
  );
}

function MetaLine({
  settings,
  latestRun,
  dailyLimit,
}: {
  settings: PublicSettingsRow;
  latestRun: PublicRunRow | undefined;
  dailyLimit: DailyLimitState;
}) {
  const dailyBudgetLabel = Number(settings.daily_budget_usd).toLocaleString("en-US");
  const parts = [
    `${settings.target_repo}@${settings.last_commit_sha?.slice(0, 7) ?? settings.target_branch}`,
    latestRun && `${latestRun.thinking_level} thinking`,
    settings.paused && "paused",
    !settings.paused && dailyLimit.pausedForDay && `$${dailyBudgetLabel}/day limit reached · resumes 00:00 UTC`,
  ].filter(Boolean);

  return (
    <p className="font-mono text-xs text-ink-3">
      {parts.join(" · ")} · last tick <RelativeTime iso={settings.last_tick_at} />
    </p>
  );
}

function joinLabels(labels: readonly string[]): string {
  if (labels.length <= 2) return labels.join(" and ");
  return `${labels.slice(0, -1).join(", ")}, and ${labels.at(-1)}`;
}

function Hero({
  settings,
  latestRun,
  models,
  dailyLimit,
}: {
  settings: PublicSettingsRow | undefined;
  latestRun: PublicRunRow | undefined;
  models: readonly PublicModelRow[];
  dailyLimit: DailyLimitState;
}) {
  const verifiersPerModel = models.length >= 4;
  return (
    <section className="space-y-5 pt-14 pb-10 sm:pt-20">
      <h1 className="max-w-3xl text-3xl font-semibold tracking-tight text-balance sm:text-4xl">
        Continuous security auditing for PostgreSQL
      </h1>
      <p className="max-w-2xl text-base leading-relaxed text-ink-2">
        pg-sentinel audits the PostgreSQL master branch one subsystem at a time
        {models.length > 1
          ? `, with ${joinLabels(models.map((m) => m.label))} scanning each subsystem in parallel.`
          : " with an AI coding agent."}{" "}
        A high or critical finding reaches human review only after at least three of four independent
        verifiers{verifiersPerModel ? ", each on a different model," : ""} confirm it and none reject it.
      </p>
      <p className="max-w-2xl text-sm leading-relaxed text-ink-3">
        Findings stay private until a maintainer reviews them and reports them to the PostgreSQL
        Security Team. This page shows counts only.
      </p>
      {settings && <MetaLine settings={settings} latestRun={latestRun} dailyLimit={dailyLimit} />}
    </section>
  );
}

function Stat({
  label,
  value,
  detail,
  className = "",
}: {
  label: string;
  value: string;
  detail: string;
  className?: string;
}) {
  return (
    <div className={`bg-canvas py-6 pr-4 max-lg:even:pl-4 lg:px-6 lg:first:pl-0 ${className}`}>
      <div className="text-sm text-ink-3">{label}</div>
      <div className="mt-2 text-2xl font-medium tracking-tight tabular-nums">{value}</div>
      <div className="mt-1 text-xs text-ink-3 tabular-nums">{detail}</div>
    </div>
  );
}

function Stats({
  settings,
  components,
  findingCounts,
  tokens,
  dailySpend,
  dailyLimit,
  nowMs,
}: {
  settings: PublicSettingsRow | undefined;
  components: readonly PublicComponentRow[];
  findingCounts: PublicFindingCountsRow | undefined;
  tokens: readonly PublicTokenBucketRow[];
  dailySpend: number;
  dailyLimit: DailyLimitState;
  nowMs: number;
}) {
  const completedRuns = settings?.completed_runs ?? 0;
  const totalSpend = Number(settings?.total_spend_usd || 0);
  const activeRuns = settings?.active_runs ?? 0;
  const inputTpm = tokens
    .filter((t) => nowMs - parseTimestampMs(t.recorded_at) <= 60_000)
    .reduce((sum, t) => sum + Number(t.input_tokens || 0), 0);
  const scanned = components.filter((c) => c.last_scanned_at).length;
  const inProgress = components.filter((c) => c.status === "scanning").length;
  const confirmed = findingCounts?.confirmed ?? 0;
  const exploited = findingCounts?.exploited ?? 0;
  const verifying = findingCounts?.verifying ?? 0;
  const medium = findingCounts?.medium ?? 0;

  return (
    <section className="grid grid-cols-2 gap-px border-y border-line bg-line lg:grid-cols-6">
      <Stat
        label="Completed runs"
        value={String(completedRuns)}
        detail={activeRuns === 0 && dailyLimit.pausedForDay ? "Paused until 00:00 UTC" : `${activeRuns} running now`}
      />
      <Stat
        label="AI Gateway spend"
        value={formatUsd(totalSpend)}
        detail={
          settings
            ? `${formatUsd(dailySpend)} today of $${Number(settings.total_budget_usd).toLocaleString("en-US")}`
            : `${formatUsd(dailySpend)} today`
        }
      />
      <Stat
        label="Input tokens / min"
        value={formatCompact(inputTpm)}
        detail={settings ? `limit ${formatCompact(Number(settings.tpm_input_ceiling))}` : ""}
      />
      <Stat
        label="Subsystems scanned"
        value={`${scanned} / ${components.length}`}
        detail={
          activeRuns === 0 && dailyLimit.pausedForDay && inProgress > 0
            ? `${inProgress} scheduled tomorrow`
            : `${inProgress} in progress`
        }
      />
      <Stat
        label="Confirmed findings"
        value={String(confirmed)}
        detail={`${verifying} in verification · ${medium} medium`}
      />
      <Stat
        label="Reproduced in sandbox"
        value={String(exploited)}
        detail="of the confirmed"
      />
    </section>
  );
}

function SectionHeading({ title, meta }: { title: string; meta?: string }) {
  return (
    <div className="mb-3 flex items-baseline justify-between gap-4">
      <h2 className="text-sm font-medium">{title}</h2>
      {meta && <span className="text-xs text-ink-3">{meta}</span>}
    </div>
  );
}

const TH = "py-2.5 text-left text-xs font-normal text-ink-3";
const TD = "py-3 align-middle";

function ModelsTable({ models }: { models: readonly PublicModelRow[] }) {
  if (models.length === 0) return null;
  return (
    <section>
      <SectionHeading title="Models" meta="Every subsystem is scanned by each model" />
      <table className="w-full text-sm">
        <thead className="border-b border-line">
          <tr>
            <th className={TH}>Model</th>
            <th className={`${TH} w-20 text-right`}>Runs</th>
            <th className={`${TH} hidden w-24 text-right sm:table-cell`}>Tokens</th>
            <th className={`${TH} hidden w-24 text-right sm:table-cell`}>Spend</th>
            <th className={`${TH} w-24 text-right`}>Candidates</th>
            <th className={`${TH} w-24 text-right`}>Confirmed</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {models.map((m) => (
            <tr key={m.model}>
              <td className={`${TD} whitespace-nowrap pr-4`}>
                {m.label}
                <span className="ml-2 hidden text-ink-3 sm:inline">
                  {m.lab}
                  {m.open_weights && ", open weights"}
                </span>
              </td>
              <td className={`${TD} text-right text-ink-2 tabular-nums`}>
                {m.runs}
                {m.active_runs > 0 && <span className="text-ink-3"> ({m.active_runs} live)</span>}
              </td>
              <td className={`${TD} hidden text-right text-ink-2 tabular-nums sm:table-cell`}>
                {formatCompact(Number(m.tokens || 0))}
              </td>
              <td className={`${TD} hidden text-right text-ink-2 tabular-nums sm:table-cell`}>
                {formatUsd(Number(m.cost_usd || 0))}
              </td>
              <td className={`${TD} text-right text-ink-2 tabular-nums`}>{m.candidates}</td>
              <td className={`${TD} text-right tabular-nums`}>{m.confirmed}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function ComponentsTable({
  components,
  pausedForDay,
  activeRuns,
}: {
  components: readonly PublicComponentRow[];
  pausedForDay: boolean;
  activeRuns: number;
}) {
  return (
    <section>
      <SectionHeading title="Subsystems" meta="Ordered by attacker exposure" />
      <table className="w-full text-sm">
        <thead className="border-b border-line">
          <tr>
            <th className={`${TH} hidden w-12 sm:table-cell`}>Tier</th>
            <th className={TH}>Subsystem</th>
            <th className={`${TH} w-28 sm:w-44`}>Status</th>
            <th className={`${TH} hidden w-20 text-right sm:table-cell`}>Runs</th>
            <th className={`${TH} hidden w-24 text-right sm:table-cell`}>Spend</th>
            <th className={`${TH} w-20 text-right sm:w-24`}>Last scan</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-line">
          {components.map((c) => (
            <tr key={c.id}>
              <td className={`${TD} hidden font-mono text-xs text-ink-3 sm:table-cell`}>P{c.priority}</td>
              <td className={`${TD} pr-4`} title={c.trust_boundary}>
                {c.name}
              </td>
              <td className={`${TD} pr-3`}>
                <Status value={resolveComponentDisplayStatus(c.status, { pausedForDay, activeRuns })} />
              </td>
              <td className={`${TD} hidden text-right text-ink-2 tabular-nums sm:table-cell`}>{c.runs_count}</td>
              <td className={`${TD} hidden text-right text-ink-2 tabular-nums sm:table-cell`}>
                {formatUsd(Number(c.total_spend_usd || 0))}
              </td>
              <td className={`${TD} text-right text-ink-3 tabular-nums`}>
                <RelativeTime iso={c.last_scanned_at} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}

function RunsTable({
  runs,
  componentNames,
  modelLabels,
  pausedForDay,
  nowMs,
}: {
  runs: readonly PublicRunRow[];
  componentNames: ReadonlyMap<string, string>;
  modelLabels: ReadonlyMap<string, string>;
  pausedForDay: boolean;
  nowMs: number;
}) {
  const visible = runs.slice(0, 15);
  return (
    <section>
      <SectionHeading title="Recent runs" />
      {visible.length === 0 ? (
        <p className="border-t border-line py-6 text-sm text-ink-3">No runs yet.</p>
      ) : (
        <table className="w-full text-sm">
          <thead className="border-b border-line">
            <tr>
              <th className={TH}>Subsystem</th>
              <th className={TH}>Model</th>
              <th className={`${TH} w-24 sm:w-40`}>Status</th>
              <th className={`${TH} hidden w-20 text-right sm:table-cell`}>Tokens</th>
              <th className={`${TH} w-16 text-right sm:w-20`}>Started</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-line">
            {visible.map((run) => (
              <tr key={run.id}>
                <td className={`${TD} pr-3 sm:pr-4`}>{componentNames.get(run.component_id) ?? run.component_id}</td>
                <td className={`${TD} pr-3 text-ink-2 sm:whitespace-nowrap sm:pr-4`}>
                  {modelLabels.get(run.model) ?? run.model}
                </td>
                <td className={`${TD} pr-2 sm:pr-3`}>
                  <Status value={resolveRunDisplayStatus(run, { pausedForDay, nowMs })} />
                </td>
                <td className={`${TD} hidden text-right text-ink-2 tabular-nums sm:table-cell`}>
                  {formatCompact(Number(run.input_tokens || 0) + Number(run.output_tokens || 0))}
                </td>
                <td className={`${TD} text-right text-ink-3 tabular-nums`}>
                  <RelativeTime iso={run.created_at} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  );
}

// The commit is already in the hero meta line; sandbox names mean nothing to visitors.
function cleanFeedBody(body: string): string {
  return body
    .replace(/^\[[^\]]+\]\s*/, "")
    .replace(/\s*(?:\(|in sandbox )pgs-[\w-]+\)?/g, "")
    .replace(/\s*@ [0-9a-f]{7,40}(?: using \S+ \(\w+\))?/g, "");
}

function Activity({ feed }: { feed: readonly PublicFeedRow[] }) {
  const visible = feed.slice(0, 12);
  return (
    <section>
      <SectionHeading title="Activity" />
      {visible.length === 0 ? (
        <p className="border-t border-line py-6 text-sm text-ink-3">No activity yet.</p>
      ) : (
        <ul className="divide-y divide-line border-t border-line">
          {visible.map((msg) => (
            <li key={msg.id} className="flex gap-4 py-3 text-sm">
              <span className="w-16 shrink-0 text-ink-3 tabular-nums">
                <RelativeTime iso={msg.created_at} />
              </span>
              <span className="min-w-0 break-words text-ink-2">{cleanFeedBody(msg.body)}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Footer() {
  return (
    <footer className="mt-20 border-t border-line">
      <div className="mx-auto flex max-w-6xl flex-col gap-3 px-5 py-8 text-xs text-ink-3 sm:flex-row sm:items-center sm:justify-between sm:px-8">
        <div className="flex items-center gap-3">
          <img src="/neon-logo.svg" alt="Neon" className="h-4 opacity-80" />
          <span>Runs on Neon Functions, Lakebase Postgres, AI Gateway, and Realtime, with Vercel Sandboxes.</span>
        </div>
        <a href={REPO_URL} target="_blank" rel="noreferrer" className="transition-colors hover:text-ink">
          MIT licensed source
        </a>
      </div>
    </footer>
  );
}

function DashboardView({
  settings,
  components,
  models,
  runs,
  findingCounts,
  tokens,
  feed,
  live,
  renderedAtMs,
}: {
  settings: PublicSettingsRow | undefined;
  components: readonly PublicComponentRow[];
  models: readonly PublicModelRow[];
  runs: readonly PublicRunRow[];
  findingCounts: PublicFindingCountsRow | undefined;
  tokens: readonly PublicTokenBucketRow[];
  feed: readonly PublicFeedRow[];
  live: boolean;
  renderedAtMs: number;
}) {
  const componentNames = useMemo(() => new Map(components.map((c) => [c.id, c.name])), [components]);
  const modelLabels = useMemo(() => new Map(models.map((m) => [m.model, m.label])), [models]);
  const referenceNowMs = resolveReferenceNowMs(renderedAtMs, settings?.last_tick_at);
  const dailySpend = computeDailySpendUsd(tokens, referenceNowMs);
  const dailyLimit = computeDailyLimitState({ settings, dailySpendUsd: dailySpend, nowMs: referenceNowMs });
  const activeRuns = settings?.active_runs ?? 0;

  return (
    <div className="min-h-screen">
      <Header live={live} />
      <main className="mx-auto max-w-6xl px-5 sm:px-8">
        <Hero settings={settings} latestRun={runs[0]} models={models} dailyLimit={dailyLimit} />
        <Stats
          settings={settings}
          components={components}
          findingCounts={findingCounts}
          tokens={tokens}
          dailySpend={dailySpend}
          dailyLimit={dailyLimit}
          nowMs={referenceNowMs}
        />
        <div className="mt-14 space-y-14">
          <ModelsTable models={models} />
          <ComponentsTable
            components={components}
            pausedForDay={dailyLimit.pausedForDay}
            activeRuns={activeRuns}
          />
          <div className="grid gap-14 lg:grid-cols-12 lg:gap-10">
            <div className="lg:col-span-7">
              <RunsTable
                runs={runs}
                componentNames={componentNames}
                modelLabels={modelLabels}
                pausedForDay={dailyLimit.pausedForDay}
                nowMs={referenceNowMs}
              />
            </div>
            <div className="lg:col-span-5">
              <Activity feed={feed} />
            </div>
          </div>
        </div>
      </main>
      <Footer />
    </div>
  );
}

function LiveDashboardInner({
  sealed,
  initial,
  renderedAtMs,
}: {
  sealed: SealedDashboardQueries;
  initial: InitialDashboardData;
  renderedAtMs: number;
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
  const modelsQuery = useLiveQuery(sealed.models, {
    refreshQuery: refreshKey("models"),
  });
  const runsQuery = useLiveQuery(sealed.runs, {
    refreshQuery: refreshKey("runs"),
  });
  const findingCountsQuery = useLiveQuery(sealed.findingCounts, {
    refreshQuery: refreshKey("findingCounts"),
  });
  const tokensQuery = useLiveQuery(sealed.tokens, {
    refreshQuery: refreshKey("tokens"),
  });
  const feedQuery = useLiveQuery(sealed.feed, {
    refreshQuery: refreshKey("feed"),
  });

  return (
    <DashboardView
      settings={(settingsQuery.data ?? initial.settings)[0]}
      components={componentsQuery.data ?? initial.components}
      models={modelsQuery.data ?? initial.models}
      runs={runsQuery.data ?? initial.runs}
      findingCounts={(findingCountsQuery.data ?? initial.findingCounts)[0]}
      tokens={tokensQuery.data ?? initial.tokens}
      feed={feedQuery.data ?? initial.feed}
      live={runsQuery.status === "live" || componentsQuery.status === "live"}
      renderedAtMs={renderedAtMs}
    />
  );
}

export function RealtimeDashboard({ realtimeUrl, sealed, initial, renderedAtMs }: Props) {
  const client = useMemo(
    () => (realtimeUrl ? createRealtimeClient({ url: realtimeUrl }) : null),
    [realtimeUrl],
  );

  if (!client || !sealed) {
    return (
      <DashboardView
        settings={initial.settings[0]}
        components={initial.components}
        models={initial.models}
        runs={initial.runs}
        findingCounts={initial.findingCounts[0]}
        tokens={initial.tokens}
        feed={initial.feed}
        live={false}
        renderedAtMs={renderedAtMs}
      />
    );
  }

  return (
    <RealtimeProvider client={client}>
      <LiveDashboardInner sealed={sealed} initial={initial} renderedAtMs={renderedAtMs} />
    </RealtimeProvider>
  );
}
