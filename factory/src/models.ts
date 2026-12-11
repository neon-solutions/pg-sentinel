import type { PiCallUsage } from "./pi-run.ts";

export const MODEL_IDS = ["kimi-k3-1-pro", "gemini-4-neon", "claude-opus-5-5", "gpt-6-astra"] as const;
export type ModelId = (typeof MODEL_IDS)[number];

// $ per 1M tokens.
interface ModelPricing {
  readonly input: number;
  readonly output: number;
  readonly cacheRead: number;
  readonly cacheWrite: number;
}

interface ModelSpec {
  readonly label: string;
  readonly lab: string;
  readonly openWeights: boolean;
  readonly provider: {
    readonly name: string;
    readonly api: "openai-completions" | "openai-responses" | "anthropic-messages" | "google-generative-ai";
    readonly path: string;
    readonly bearerHeader: boolean;
  };
  readonly maxTokens: number;
  readonly compat?: Readonly<Record<string, boolean>>;
  readonly pricing: ModelPricing;
  // Every token of a request whose prompt exceeds `aboveTokens` bills at these rates.
  readonly longContext?: { readonly aboveTokens: number; readonly pricing: ModelPricing };
}

// Prices from neon.com/models.json (checked 2026-12-10). The catalog lists no cache-write price for
// Kimi or Gemini, and pi reports no cache writes for them; any would bill as uncached input.
export const MODELS: Record<ModelId, ModelSpec> = {
  "kimi-k3-1-pro": {
    label: "Kimi K3.1 Pro",
    lab: "Moonshot AI",
    openWeights: true,
    provider: { name: "neon-chat", api: "openai-completions", path: "/v1", bearerHeader: false },
    maxTokens: 65_536,
    compat: { supportsDeveloperRole: false },
    pricing: { input: 2, output: 10, cacheRead: 0.2, cacheWrite: 2 },
  },
  "gemini-4-neon": {
    label: "Gemini 4 Neon",
    lab: "Google",
    openWeights: false,
    provider: { name: "neon-gemini", api: "google-generative-ai", path: "/gemini/v1beta", bearerHeader: true },
    maxTokens: 65_536,
    pricing: { input: 3, output: 15, cacheRead: 0.15, cacheWrite: 3 },
  },
  "claude-opus-5-5": {
    label: "Claude Opus 5.5",
    lab: "Anthropic",
    openWeights: false,
    provider: { name: "neon-anthropic", api: "anthropic-messages", path: "/anthropic", bearerHeader: true },
    maxTokens: 64_000,
    // The gateway rejects `thinking.type: enabled` for this model.
    compat: { forceAdaptiveThinking: true, supportsTemperature: false },
    pricing: { input: 4, output: 20, cacheRead: 0.2, cacheWrite: 5 },
  },
  "gpt-6-astra": {
    label: "GPT-6 Astra",
    lab: "OpenAI",
    openWeights: false,
    provider: { name: "neon-openai", api: "openai-responses", path: "/openai/v1", bearerHeader: false },
    maxTokens: 65_536,
    pricing: { input: 10, output: 50, cacheRead: 1, cacheWrite: 12.5 },
    longContext: { aboveTokens: 272_000, pricing: { input: 20, output: 75, cacheRead: 2, cacheWrite: 25 } },
  },
};

export function isModelId(value: string): value is ModelId {
  return MODEL_IDS.some((id) => id === value);
}

export function modelLabel(id: string): string {
  return isModelId(id) ? MODELS[id].label : id;
}

export function piModelRef(id: ModelId): string {
  return `${MODELS[id].provider.name}/${id}`;
}

export function buildPiModelsJson(gatewayBaseUrl: string, id: ModelId): string {
  const { provider, maxTokens, compat } = MODELS[id];
  return JSON.stringify(
    {
      providers: {
        [provider.name]: {
          baseUrl: `${gatewayBaseUrl}${provider.path}`,
          api: provider.api,
          apiKey: "$NEON_AI_GATEWAY_TOKEN",
          ...(provider.bearerHeader && { headers: { Authorization: "Bearer $NEON_AI_GATEWAY_TOKEN" } }),
          models: [
            {
              id,
              reasoning: true,
              input: ["text"],
              contextWindow: 1_000_000,
              maxTokens,
              ...(compat && { compat }),
            },
          ],
        },
      },
    },
    null,
    2,
  );
}

function callCostUsd(spec: ModelSpec, call: PiCallUsage): number {
  const promptTokens = call.input + call.cacheRead + call.cacheWrite;
  const p =
    spec.longContext && promptTokens > spec.longContext.aboveTokens ? spec.longContext.pricing : spec.pricing;
  return (
    (call.input * p.input + call.output * p.output + call.cacheRead * p.cacheRead + call.cacheWrite * p.cacheWrite) /
    1_000_000
  );
}

export function runCostUsd(id: ModelId, calls: readonly PiCallUsage[]): number {
  const spec = MODELS[id];
  const cost = calls.reduce((sum, call) => sum + callCostUsd(spec, call), 0);
  return Math.round(cost * 10_000) / 10_000;
}
