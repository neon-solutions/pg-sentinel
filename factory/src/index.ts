import { parseTriggerDelivery } from "@neon/functions/triggers";
import { timingSafeEqual } from "node:crypto";
import * as db from "./db.ts";
import { getEnv } from "./env.ts";
import { mcpHandler } from "./mcp.ts";
import { getMessaging, handleMessageLayerRequest } from "./messaging.ts";
import { tick } from "./pipeline.ts";

function isAuthorized(request: Request): boolean {
  const env = getEnv();
  const presented = Buffer.from(request.headers.get("authorization") ?? "");
  const expected = Buffer.from(`Bearer ${env.FACTORY_TOKEN}`);
  return presented.length === expected.length && timingSafeEqual(presented, expected);
}

export default {
  async fetch(request: Request): Promise<Response> {
    const { pathname } = new URL(request.url);

    if (pathname === "/health" && request.method === "GET") {
      await db.ensureSchema();
      await getMessaging();
      return Response.json({
        ok: true,
        service: "pg-sentinel-factory",
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === "/api/public-summary" && request.method === "GET") {
      const summary = await db.getPublicSummary();
      return Response.json(summary, {
        headers: { "Cache-Control": "no-store" },
      });
    }

    if (pathname === "/tick" && request.method === "POST") {
      const delivery = await parseTriggerDelivery(request);
      if (!delivery.ok && !isAuthorized(request)) {
        return Response.json({ error: delivery.error }, { status: 400 });
      }
      return Response.json(await tick());
    }

    if (pathname === "/mcp") {
      if (!isAuthorized(request)) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      return mcpHandler.fetch(request);
    }

    if (pathname === "/ml" || pathname.startsWith("/ml/")) {
      if (!isAuthorized(request)) {
        return Response.json({ error: "Unauthorized" }, { status: 401 });
      }
      return handleMessageLayerRequest(request);
    }

    return new Response(
      "pg-sentinel factory. Endpoints: GET /health, GET /api/public-summary, POST /tick, POST /mcp, /ml/v1/*.",
      { status: 404 },
    );
  },
};
