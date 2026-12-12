import { describe, expect, it } from "vitest";
import {
  isPausedForDay,
  resolveComponentDisplayStatus,
  resolveRunDisplayStatus,
} from "./daily-limit";

describe("isPausedForDay", () => {
  it("pauses when gateway_limited_until is in the future (Postgres text format)", () => {
    expect(
      isPausedForDay({
        settings: {
          paused: false,
          daily_budget_usd: 500,
          gateway_limited_until: "2026-12-12 00:00:00+00",
        },
        dailySpendUsd: 494.66,
        nowMs: Date.parse("2026-12-11T23:50:00Z"),
      }),
    ).toBe(true);
  });

  it("resumes once reference time reaches gateway_limited_until", () => {
    expect(
      isPausedForDay({
        settings: {
          paused: false,
          daily_budget_usd: 500,
          gateway_limited_until: "2026-12-12 00:00:00+00",
        },
        dailySpendUsd: 0,
        nowMs: Date.parse("2026-12-12T00:00:00Z"),
      }),
    ).toBe(false);
  });

  it("pauses when local daily spend reaches daily_budget_usd", () => {
    expect(
      isPausedForDay({
        settings: {
          paused: false,
          daily_budget_usd: 500,
          gateway_limited_until: null,
        },
        dailySpendUsd: 500,
        nowMs: Date.parse("2026-12-11T19:00:00Z"),
      }),
    ).toBe(true);
  });

  it("defers to manual pause when credits are exhausted", () => {
    expect(
      isPausedForDay({
        settings: {
          paused: true,
          daily_budget_usd: 500,
          gateway_limited_until: "2026-12-12 00:00:00+00",
        },
        dailySpendUsd: 500,
        nowMs: Date.parse("2026-12-11T23:00:00Z"),
      }),
    ).toBe(false);
  });
});

describe("resolveComponentDisplayStatus", () => {
  it("marks scanning subsystems scheduled_tomorrow only while daily-paused with zero active runs", () => {
    expect(resolveComponentDisplayStatus("scanning", { pausedForDay: true, activeRuns: 0 })).toBe(
      "scheduled_tomorrow",
    );
    expect(resolveComponentDisplayStatus("scanning", { pausedForDay: true, activeRuns: 1 })).toBe(
      "scanning",
    );
    expect(resolveComponentDisplayStatus("scanning", { pausedForDay: false, activeRuns: 0 })).toBe(
      "scanning",
    );
    expect(resolveComponentDisplayStatus("queued", { pausedForDay: true, activeRuns: 0 })).toBe(
      "queued",
    );
  });
});

describe("resolveRunDisplayStatus", () => {
  const nowMs = Date.parse("2026-12-11T23:50:00Z");

  it("labels today's throttled runs scheduled_tomorrow only while paused for the day", () => {
    expect(
      resolveRunDisplayStatus(
        {
          status: "throttled",
          created_at: "2026-12-11 23:31:00+00",
          finished_at: "2026-12-11 23:36:00+00",
        },
        { pausedForDay: true, nowMs },
      ),
    ).toBe("scheduled_tomorrow");
    expect(
      resolveRunDisplayStatus(
        {
          status: "throttled",
          created_at: "2026-12-11 23:31:00+00",
          finished_at: "2026-12-11 23:36:00+00",
        },
        { pausedForDay: false, nowMs: Date.parse("2026-12-12T00:01:00Z") },
      ),
    ).toBe("throttled");
  });

  it("keeps throttled runs from earlier UTC days as deferred", () => {
    expect(
      resolveRunDisplayStatus(
        {
          status: "throttled",
          created_at: "2026-12-10 23:31:00+00",
          finished_at: "2026-12-10 23:36:00+00",
        },
        { pausedForDay: true, nowMs },
      ),
    ).toBe("throttled");
  });
});
