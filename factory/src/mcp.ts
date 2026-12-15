import { McpServer, createMcpHandler } from "@modelcontextprotocol/server";
import { z } from "zod";
import * as db from "./db.ts";
import { postFactoryMessage } from "./messaging.ts";
import { tick, triggerComponentScan } from "./pipeline.ts";
import { readSandboxLog } from "./sandbox.ts";

const json = (payload: unknown) => ({
  content: [{ type: "text" as const, text: JSON.stringify(payload, null, 2) }],
});

function buildServer(): McpServer {
  const mcp = new McpServer({ name: "pg-sentinel", version: "0.1.0" });

  mcp.registerTool(
    "get_budget_status",
    {
      description:
        "Inspect AI Gateway spend, rolling 60s TPM rate, 31-day Vercel sandbox cost reservations against VERCEL_MONTHLY_BUDGET_USD, factory settings, and aggregate run/finding counts.",
      inputSchema: z.object({}),
    },
    async () => json(await db.getPublicSummary()),
  );

  mcp.registerTool(
    "list_components",
    {
      description:
        "List all 18 PostgreSQL master trust-boundary components, their priority, status, runs count, and spend.",
      inputSchema: z.object({}),
    },
    async () => json(await db.listComponents()),
  );

  mcp.registerTool(
    "list_findings",
    {
      description:
        "PRIVATE: List every candidate with its severity, status (verifying, theoretically confirmed, exploiting, confirmed exploitable, already reported, rejected, triage), quorum counts, and per-slot exploit outcomes. A confirmed candidate is researched against public CVEs and the fix history before reproduction; prior_art records that verdict (pending, novel, known). prior_art_ref holds the matching CVE or fix commit for a known one, or, for a novel one, adjacent prior art (CVE ids, fix commits, or file:line comments in the same component or with the same consequence by a different mechanism; comma-separated, up to 5). prior_art_ref is null both for a novel candidate whose research found nothing adjacent and for one failed open after the attempt cap; only the latter has all its prior_art runs in list_runs failed.",
      inputSchema: z.object({
        limit: z.number().int().min(1).max(100).default(25),
      }),
    },
    async ({ limit }) => json(await db.listFindings(limit)),
  );

  mcp.registerTool(
    "list_runs",
    {
      description: "List recent discovery, 4-agent verification, prior-art research, and exploit-confirmation runs.",
      inputSchema: z.object({
        limit: z.number().int().min(1).max(100).default(25),
      }),
    },
    async ({ limit }) => json(await db.recentRuns(limit)),
  );

  mcp.registerTool(
    "get_run",
    {
      description: "Inspect a single audit run, including the tail of its live sandbox log if running.",
      inputSchema: z.object({ id: z.string().min(1) }),
    },
    async ({ id }) => {
      const run = await db.getRun(id);
      if (!run) return { ...json({ error: `No run ${id}` }), isError: true };
      const log =
        run.status === "running" && run.sandbox_id
          ? await readSandboxLog(run.sandbox_id).catch(() => "")
          : undefined;
      return json({ ...run, log });
    },
  );

  mcp.registerTool(
    "trigger_component",
    {
      description:
        "Manually start a Stage 1 discovery scan on a specific Postgres component, with one run per configured model, and run one factory tick. Returns the run ids that tick started; later ticks launch the scan's remaining runs as slots free up.",
      inputSchema: z.object({ componentId: z.string().min(1) }),
    },
    async ({ componentId }) => json(await triggerComponentScan(componentId)),
  );

  mcp.registerTool(
    "list_reports",
    {
      description:
        "PRIVATE: List high/critical security reports that passed the 4-agent verification quorum. review_status is ready_for_review, or already_reported when prior-art research matched a public CVE or upstream fix. prior_art holds the verdict; prior_art_ref holds the matching CVE or fix commit when already_reported, or adjacent prior art (comma-separated) when novel. Each carries its exploit_status (pending, attempting, confirmed, not_reproduced) and, once reproduced, the exploit evidence.",
      inputSchema: z.object({
        limit: z.number().int().min(1).max(100).default(25),
      }),
    },
    async ({ limit }) => json(await db.listReports(limit)),
  );

  mcp.registerTool(
    "get_report",
    {
      description:
        "PRIVATE: Read the full markdown report for a security report. Most await human review and responsible disclosure; one with review_status already_reported was closed because prior-art research matched a public CVE or upstream fix (see prior_art_ref). For a report awaiting review, prior_art_ref may list adjacent prior art (comma-separated) that the disclosure should distinguish this finding from.",
      inputSchema: z.object({ id: z.string().min(1) }),
    },
    async ({ id }) => {
      const report = await db.getReport(id);
      if (!report) return { ...json({ error: `No report ${id}` }), isError: true };
      return json(report);
    },
  );

  mcp.registerTool(
    "pause_factory",
    {
      description: "Pause scheduling of new discovery and verification runs (running sandboxes finish cleanly).",
      inputSchema: z.object({}),
    },
    async () => {
      const settings = await db.setPaused(true);
      await postFactoryMessage({
        channel: "factory-control",
        actor: "reviewer",
        kind: "factory_paused",
        text: "Factory scheduling paused via MCP.",
      });
      return json(settings);
    },
  );

  mcp.registerTool(
    "resume_factory",
    {
      description: "Resume scheduling of discovery, verification, and exploitation runs and clear any AI Gateway daily-limit cooldown.",
      inputSchema: z.object({}),
    },
    async () => {
      const settings = await db.setPaused(false);
      await postFactoryMessage({
        channel: "factory-control",
        actor: "reviewer",
        kind: "factory_resumed",
        text: "Factory scheduling resumed via MCP.",
      });
      return json(settings);
    },
  );

  mcp.registerTool(
    "run_tick",
    {
      description: "Manually trigger one factory orchestration tick immediately.",
      inputSchema: z.object({}),
    },
    async () => json(await tick()),
  );

  return mcp;
}

export const mcpHandler = createMcpHandler(buildServer, {
  onerror: (error) => console.error("[mcp]", error),
});
