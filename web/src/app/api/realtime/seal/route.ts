import { NextResponse } from "next/server";
import { sealDashboardQueries } from "@/lib/queries";

export const runtime = "nodejs";

export async function POST(): Promise<Response> {
  const sealed = await sealDashboardQueries();
  if (!sealed) {
    return NextResponse.json(
      { error: "NEON_REALTIME_SECRET is not configured" },
      { status: 503 },
    );
  }
  return NextResponse.json(sealed, {
    headers: { "Cache-Control": "no-store" },
  });
}
