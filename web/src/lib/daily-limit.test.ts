import { describe, expect, it } from "vitest";
import {
  computeDailyLimitState,
  computeDailySpendUsd,
  parseTimestampMs,
  resolveComponentDisplayStatus,
  resolveReferenceNowMs,
  resolveRunDisplayStatus,
} from "./daily-limit";

describe("parseTimestampMs", () => {
  it("parses ISO 8601 and Postgres timestamptz::text values identically", () => {
    const iso = parseTimestampMs("2026-12-12T00:00:00Z");
    const pgShort = parseTimestampMs("2026-12-12 00:00:00+00");
    const pgFrac = parseTimestampMs("2026-12-12 00:00:00.000+00");
    expect(pgShort).toBe(iso);
    expect(pgFrac).toBe(iso);
    expect(Number.isNaN(parseTimestampMs(null))).toBe(true);
  });
});

describe("resolveReferenceNowMs", () => {
  it("advances with newer Realtime tick timestamps while preserving SSR determinism", () => {
    const rendered = Date.parse("2026-12-11T23:58:00Z");
    expect(resolveReferenceNowMs(rendered, "2026-12-11 23:57:00+00")).toBe(rendered);
    expect(resolveReferenceNowMs(rendered, "2026-12-12 00:01:00+00")).toBe(
      Date.parse("2026-12-12T00:01:00Z"),
    );
    expect(resolveReferenceNowMs(rendered, null)).toBe(rendered);
  });
});

describe("computeDailySpendUsd", () => {
  it("sums only token buckets recorded on the current UTC day", () => {
    const nowMs = Date.parse("2026-12-11T23:45:00Z");
    const spend = computeDailySpendUsd(
      [
        { cost_usd: 120, recorded_at: "2026-12-10 23:59:59+00" },
        { cost_usd: 200.5, recorded_at: "2026-12-11 00:00:00+00" },
        { cost_usd: 294.16, recorded_at: "2026-12-11 17:42:00+00" },
      ],
      nowMs,
    );
    expect(spend).toBeCloseTo(494.66, 2);
  });
});

describe("computeDailyLimitState", () => {
  it("pauses when gateway_limited_until is in the future", () => {
    const state = computeDailyLimitState({
      settings: {
        paused: false,
        daily_budget_usd: 500,
        gateway_limited_until: "2026-12-12T00:00:00Z",
      },
      dailySpendUsd: 494.66,
      nowMs: Date.parse("2026-12-11T23:50:00Z"),
    });
    expect(state).toEqual({
      pausedForDay: true,
      resumesAtIso: "2026-12-12T00:00:00.000Z",
    });
  });

  it("resumes automatically once reference time passes gateway_limited_until", () => {
    const state = computeDailyLimitState({
      settings: {
        paused: false,
        daily_budget_usd: 500,
        gateway_limited_until: "2026-12-12T00:00:00Z",
      },
      dailySpendUsd: 0,
      nowMs: Date.parse("2026-12-12T00:00:00Z"),
    });
    expect(state).toEqual({ pausedForDay: false, resumesAtIso: null });
  });

  it("pauses when local daily spend reaches daily_budget_usd", () => {
    const state = computeDailyLimitState({
      settings: {
        paused: false,
        daily_budget_usd: 500,
        gateway_limited_until: null,
      },
      dailySpendUsd: 500,
      nowMs: Date.parse("2026-12-11T19:00:00Z"),
    });
    expect(state).toEqual({
      pausedForDay: true,
      resumesAtIso: "2026-12-12T00:00:00.000Z",
    });
  });

  it("does not report daily pause when manually paused (e.g. credits exhausted)", () => {
    const state = computeDailyLimitState({
      settings: {
        paused: true,
        daily_budget_usd: 500,
        gateway_limited_until: "2026-12-12T00:00:00Z",
      },
      dailySpendUsd: 500,
      nowMs: Date.parse("2026-12-11T23:00:00Z"),
    });
    expect(state).toEqual({ pausedForDay: false, resumesAtIso: null });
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

  it("leaves non-throttled statuses unchanged", () => {
    expect(
      resolveRunDisplayStatus(
        {
          status: "completed",
          created_at: "2026-12-11 23:00:00+00",
          finished_at: "2026-12-11 23:10:00+00",
        },
        { pausedForDay: true, nowMs },
      ),
    ).toBe("completed");
  });
});
