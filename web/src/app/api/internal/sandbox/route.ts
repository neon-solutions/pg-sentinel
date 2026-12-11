import { Sandbox } from "@vercel/sandbox";
import { timingSafeEqual } from "node:crypto";
import { NextResponse } from "next/server";

export const runtime = "nodejs";
export const maxDuration = 60;

const MAX_VCPUS = 4;
const MAX_TIMEOUT_MS = 45 * 60_000;

function isAuthorized(request: Request): boolean {
  const expectedToken = process.env.FACTORY_TOKEN;
  if (!expectedToken) return false;
  const presented = Buffer.from(request.headers.get("authorization") ?? "");
  const expected = Buffer.from(`Bearer ${expectedToken}`);
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}

interface StartPayload {
  runId: string;
  files: Record<string, string>;
  script: string;
  env: Record<string, string>;
  allowedHosts: string[];
  timeoutMs: number;
  vcpus: number;
}

interface BrokerBody {
  action: "start" | "poll" | "log" | "stop";
  sandboxId?: string;
  request?: StartPayload;
}

export async function POST(request: Request): Promise<Response> {
  if (!isAuthorized(request)) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }

  try {
    const body = (await request.json()) as BrokerBody;

    if (body.action === "start") {
      if (!body.request) {
        return NextResponse.json({ error: "Missing start request" }, { status: 400 });
      }
      const req = body.request;
      // The factory's Vercel budget reservations assume at most this shape.
      if (
        !(Number.isInteger(req.vcpus) && req.vcpus >= 2 && req.vcpus <= MAX_VCPUS) ||
        !(req.timeoutMs >= 5 * 60_000 && req.timeoutMs <= MAX_TIMEOUT_MS)
      ) {
        return NextResponse.json(
          { error: `vcpus must be 2-${MAX_VCPUS} and timeoutMs 300000-${MAX_TIMEOUT_MS}` },
          { status: 400 },
        );
      }
      const sandbox = await Sandbox.create({
        name: `pgs-${req.runId.replace(/[^a-zA-Z0-9-]/g, "-").slice(0, 48)}`,
        resources: { vcpus: req.vcpus },
        timeout: req.timeoutMs,
        // Persistent sandboxes snapshot on every stop (billed storage) and resume on the next SDK call.
        persistent: false,
        env: req.env,
        networkPolicy: req.allowedHosts.length > 0 ? { allow: req.allowedHosts } : undefined,
      });

      await sandbox.runCommand({
        cmd: "mkdir",
        args: ["-p", "/tmp/config", "/tmp/out"],
      });

      const files = [
        ...Object.entries(req.files).map(([path, content]) => ({
          path,
          content: Buffer.from(content, "utf8"),
        })),
        {
          path: "/tmp/run.sh",
          content: Buffer.from(req.script, "utf8"),
        },
      ];
      await sandbox.writeFiles(files);
      await sandbox.runCommand({
        cmd: "bash",
        args: ["/tmp/run.sh"],
        detached: true,
      });

      return NextResponse.json({ sandboxId: sandbox.name });
    }

    if (!body.sandboxId) {
      return NextResponse.json({ error: "Missing sandboxId" }, { status: 400 });
    }

    const sandbox = await Sandbox.get({ name: body.sandboxId });

    if (body.action === "stop") {
      await sandbox.stop();
      return NextResponse.json({ stopped: true });
    }

    if (body.action === "log") {
      const res = await sandbox.runCommand({
        cmd: "bash",
        args: ["-lc", "tail -n 100 /tmp/out/run.log 2>/dev/null || true"],
      });
      return NextResponse.json({ logTail: await res.stdout() });
    }

    if (body.action === "poll") {
      const statusCmd = await sandbox.runCommand({
        cmd: "bash",
        args: ["-lc", "if [ -f /tmp/out/status ]; then cat /tmp/out/status; else echo RUNNING; fi"],
      });
      const statusText = (await statusCmd.stdout()).trim();
      const logCmd = await sandbox.runCommand({
        cmd: "bash",
        args: ["-lc", "tail -n 60 /tmp/out/run.log 2>/dev/null || true"],
      });
      const logTail = await logCmd.stdout();

      if (statusText === "RUNNING" || statusText === "") {
        return NextResponse.json({ done: false, logTail });
      }

      const exitCode = Number.parseInt(statusText, 10);
      const resultCmd = await sandbox.runCommand({
        cmd: "bash",
        args: ["-lc", "cat /tmp/out/result.json 2>/dev/null || true"],
      });
      const resultJson = (await resultCmd.stdout()).trim() || undefined;

      return NextResponse.json({
        done: true,
        exitCode: Number.isFinite(exitCode) ? exitCode : 1,
        resultJson,
        logTail,
      });
    }

    return NextResponse.json({ error: "Unknown action" }, { status: 400 });
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error("[sandbox-broker]", error);
    return NextResponse.json({ error: message }, { status: 500 });
  }
}
