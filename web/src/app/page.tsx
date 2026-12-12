import { RealtimeDashboard } from "@/components/RealtimeDashboard";
import { fetchInitialDashboardData, sealDashboardQueries } from "@/lib/queries";

export const dynamic = "force-dynamic";

export default async function HomePage() {
  const [initial, sealed] = await Promise.all([
    fetchInitialDashboardData(),
    sealDashboardQueries(),
  ]);

  const realtimeUrl =
    process.env.NEXT_PUBLIC_NEON_REALTIME_URL ?? process.env.NEON_REALTIME_URL ?? null;

  return (
    <RealtimeDashboard
      realtimeUrl={realtimeUrl}
      sealed={sealed}
      initial={initial}
      renderedAtMs={Date.now()}
    />
  );
}
