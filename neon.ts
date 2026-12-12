import { defineConfig } from "@neon/config/v1";

export default defineConfig({
  aiGateway: true,
  preview: {
    realtime: {
      allowedOrigins: [
        "http://localhost:3000",
        "https://pg-sentinel-wheat.vercel.app",
        "https://pg-sentinel-neondatabase-demos.vercel.app",
        "https://pg-sentinel.vercel.app",
      ],
    },
  },
  functions: {
    factory: {
      name: "pg-sentinel factory",
      source: "factory/src/index.ts",
      env: {
        FACTORY_TOKEN: { value: process.env.FACTORY_TOKEN, required: true },
        SANDBOX_BROKER_URL: { value: process.env.SANDBOX_BROKER_URL, required: true },
        TARGET_REPO: { value: process.env.TARGET_REPO ?? "postgres/postgres", required: true },
        TARGET_BRANCH: { value: process.env.TARGET_BRANCH ?? "master", required: true },
        AI_MODELS: {
          value: process.env.AI_MODELS ?? "kimi-k3-1-pro,gemini-4-neon,claude-opus-5-5,gpt-6-astra",
          required: true,
        },
        EXPLOIT_MODELS: { value: process.env.EXPLOIT_MODELS ?? "kimi-k3-1-pro", required: true },
        AI_THINKING_LEVEL: { value: process.env.AI_THINKING_LEVEL ?? "high", required: true },
        MAX_CONCURRENT_RUNS: { value: process.env.MAX_CONCURRENT_RUNS ?? "8", required: true },
        MAX_CONCURRENT_RUNS_PER_MODEL: {
          value: process.env.MAX_CONCURRENT_RUNS_PER_MODEL ?? "2",
          required: true,
        },
        TPM_INPUT_CEILING: { value: process.env.TPM_INPUT_CEILING ?? "450000", required: true },
        DAILY_BUDGET_USD: { value: process.env.DAILY_BUDGET_USD ?? "500", required: true },
        TOTAL_BUDGET_USD: { value: process.env.TOTAL_BUDGET_USD ?? "50000", required: true },
        VERCEL_MONTHLY_BUDGET_USD: {
          value: process.env.VERCEL_MONTHLY_BUDGET_USD ?? "10000",
          required: true,
        },
      },
    },
  },
  triggers: {
    tick: {
      type: "schedule",
      function: "factory",
      cron: "* * * * *",
      functionPath: "/tick",
    },
  },
});
