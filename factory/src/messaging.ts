import { randomUUID } from "node:crypto";
import { MessageLayer, createApp, type Principal } from "message-layer";
import { createPostgresDatabase } from "message-layer/storage/postgres";
import { appendPublicFeed } from "./db.ts";
import { getEnv } from "./env.ts";

export type FactoryChannelName =
  | "factory-control"
  | "scan-runs"
  | "verification"
  | "escalations";

export type FactoryActorName =
  | "orchestrator"
  | "pi-auditor"
  | "pi-verifier"
  | "pi-exploiter"
  | "reviewer";

interface MessagingContext {
  readonly service: MessageLayer;
  readonly app: ReturnType<typeof createApp>;
  readonly orgId: string;
  readonly actors: Record<FactoryActorName, string>;
  readonly channels: Record<FactoryChannelName, string>;
}

const ADMIN_SCOPES = [
  "channel:create",
  "channel:admin",
  "message:append",
  "message:read",
  "grant:create",
  "audit:read",
];

let ctxPromise: Promise<MessagingContext> | undefined;

async function initMessaging(): Promise<MessagingContext> {
  const env = getEnv();
  const db = await createPostgresDatabase(env.DATABASE_URL);
  const service = new MessageLayer(db);
  const app = createApp(service);

  // Ensure a single deterministic metadata table maps friendly names to message-layer IDs.
  await db.query(`
    CREATE TABLE IF NOT EXISTS pg_sentinel_ml_bootstrap (
      key text PRIMARY KEY,
      value text NOT NULL
    )
  `);

  const readKey = async (key: string): Promise<string | undefined> => {
    const res = await db.query<{ value: string }>(
      `SELECT value FROM pg_sentinel_ml_bootstrap WHERE key = $1`,
      [key],
    );
    return res.rows[0]?.value;
  };

  const saveKey = async (key: string, value: string): Promise<void> => {
    await db.query(
      `INSERT INTO pg_sentinel_ml_bootstrap (key, value) VALUES ($1, $2)
       ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`,
      [key, value],
    );
  };

  let orgId = await readKey("org_id");
  if (!orgId) {
    orgId = await service.createOrg("pg-sentinel");
    await saveKey("org_id", orgId);
  }

  const ensureActor = async (
    name: FactoryActorName,
    type: "agent" | "app" | "human",
    displayName: string,
  ): Promise<string> => {
    const key = `actor:${name}`;
    let actorId = await readKey(key);
    if (!actorId) {
      actorId = await service.createActor(orgId!, type, displayName);
      await saveKey(key, actorId);
    }
    return actorId;
  };

  const actors: Record<FactoryActorName, string> = {
    orchestrator: await ensureActor("orchestrator", "app", "pg-sentinel Orchestrator"),
    "pi-auditor": await ensureActor("pi-auditor", "agent", "Pi Discovery Agent"),
    "pi-verifier": await ensureActor("pi-verifier", "agent", "Pi Verification Agent"),
    "pi-exploiter": await ensureActor("pi-exploiter", "agent", "Pi Exploit Confirmation Agent"),
    reviewer: await ensureActor("reviewer", "human", "Security Reviewer"),
  };

  const orchestratorPrincipal: Principal = {
    actorId: actors.orchestrator,
    orgId,
    scopes: ADMIN_SCOPES,
    provider: "pg-sentinel",
  };

  const ensureChannel = async (
    name: FactoryChannelName,
    visibility: "public" | "private",
  ): Promise<string> => {
    const key = `channel:${name}`;
    let channelId = await readKey(key);
    if (!channelId) {
      channelId = await service.createChannel(orchestratorPrincipal, name, visibility);
      await saveKey(key, channelId);
      if (visibility === "private") {
        await service.addChannelMember(orchestratorPrincipal, channelId, actors.reviewer, "owner");
      }
    }
    return channelId;
  };

  const channels: Record<FactoryChannelName, string> = {
    "factory-control": await ensureChannel("factory-control", "public"),
    "scan-runs": await ensureChannel("scan-runs", "public"),
    verification: await ensureChannel("verification", "public"),
    escalations: await ensureChannel("escalations", "private"),
  };

  return { service, app, orgId, actors, channels };
}

export function getMessaging(): Promise<MessagingContext> {
  if (!ctxPromise) {
    ctxPromise = initMessaging().catch((error) => {
      ctxPromise = undefined;
      throw error;
    });
  }
  return ctxPromise;
}

export async function postFactoryMessage(input: {
  channel: FactoryChannelName;
  actor: FactoryActorName;
  kind: string;
  text: string;
  publicFeedText?: string;
}): Promise<string | undefined> {
  const ctx = await getMessaging();
  const principal: Principal = {
    actorId: ctx.actors[input.actor],
    orgId: ctx.orgId,
    scopes: ADMIN_SCOPES,
    provider: "pg-sentinel",
  };

  const result = await ctx.service.appendMessage(principal, {
    streamId: ctx.channels[input.channel],
    streamType: "channel",
    parts: [{ type: "text", payload: { text: input.text } }],
    idempotencyKey: `pgs_${randomUUID()}`,
  });

  const messageId = "messageId" in result ? result.messageId : undefined;

  // Verification messages name the subsystem a candidate is in, so only scan and control events go public.
  if (input.channel !== "escalations" && input.channel !== "verification") {
    await appendPublicFeed({
      channel: `#${input.channel}`,
      actor: input.actor,
      kind: input.kind,
      body: input.publicFeedText ?? input.text,
      mlMessageId: messageId,
    });
  }

  return messageId;
}

export async function handleMessageLayerRequest(request: Request): Promise<Response> {
  const ctx = await getMessaging();
  const url = new URL(request.url);
  const strippedPath = url.pathname.replace(/^\/ml/, "") || "/";
  const rewrittenUrl = new URL(strippedPath + url.search, url.origin);
  const forwarded = new Request(rewrittenUrl, {
    method: request.method,
    headers: request.headers,
    body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
  });
  return ctx.app.fetch(forwarded);
}
