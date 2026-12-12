import { z } from "zod";
import { MODEL_IDS } from "./models.ts";

const modelListSchema = z
  .string()
  .transform((value) => value.split(",").map((id) => id.trim()).filter(Boolean))
  .pipe(
    z
      .array(z.enum(MODEL_IDS))
      .min(1)
      .refine((ids) => new Set(ids).size === ids.length, "AI_MODELS lists a model more than once"),
  );

const envSchema = z.object({
  DATABASE_URL: z.string().min(1),
  DATABASE_URL_UNPOOLED: z.string().min(1).optional(),
  NEON_AI_GATEWAY_BASE_URL: z.string().url(),
  NEON_AI_GATEWAY_TOKEN: z.string().min(1),
  FACTORY_TOKEN: z.string().min(16),
  SANDBOX_BROKER_URL: z.string().url().optional(),
  VERCEL_TOKEN: z.string().min(1).optional(),
  VERCEL_TEAM_ID: z.string().min(1).optional(),
  VERCEL_PROJECT_ID: z.string().min(1).optional(),
  TARGET_REPO: z
    .string()
    .regex(/^[\w.-]+\/[\w.-]+$/, "TARGET_REPO must be owner/repo")
    .default("postgres/postgres"),
  TARGET_BRANCH: z.string().min(1).default("master"),
  AI_MODELS: modelListSchema.default([...MODEL_IDS]),
  // Gemini and Claude provider safety layers block the Stage 3 reproduction prompt every time, so
  // exploitation defaults to the one model that completes it. Add others here if that changes.
  EXPLOIT_MODELS: modelListSchema.default(["kimi-k3-1-pro"]),
  AI_THINKING_LEVEL: z.enum(["minimal", "low", "medium", "high", "xhigh"]).default("high"),
  MAX_CONCURRENT_RUNS: z.coerce.number().int().min(1).max(8).default(8),
  MAX_CONCURRENT_RUNS_PER_MODEL: z.coerce.number().int().min(1).max(8).default(2),
  TPM_INPUT_CEILING: z.coerce.number().int().min(50_000).max(1_200_000).default(450_000),
  DAILY_BUDGET_USD: z.coerce.number().positive().default(500),
  TOTAL_BUDGET_USD: z.coerce.number().positive().default(50_000),
  VERCEL_MONTHLY_BUDGET_USD: z.coerce.number().positive().default(10_000),
});

export type FactoryEnv = z.infer<typeof envSchema>;

let cachedEnv: FactoryEnv | undefined;

export function getEnv(): FactoryEnv {
  cachedEnv ??= envSchema.parse(process.env);
  return cachedEnv;
}
