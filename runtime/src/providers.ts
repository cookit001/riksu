import type { BudgetGuard } from "./budget.js";
import { RiksuError, formatFetchError } from "./errors.js";
import {
  MAX_HTTP_ERROR_RESPONSE_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  createRequestTimeoutController,
  readBoundedResponseText,
} from "./http.js";
import {
  MockLlmProvider,
  type LlmProvider,
  type LlmRequest,
  type LlmResponse,
  type MockLlmProviderOptions,
} from "./llm.js";
import {
  CascadeLlmProvider,
  type CascadeOptions,
  type CascadeTier,
  type CascadeTierKind,
} from "./cascade.js";
import { safeJsonParse, scrubSecretStrings } from "./security.js";

export interface ModelPricing {
  inputPer1M: number;
  outputPer1M: number;
}

export const DEFAULT_MAX_OUTPUT_TOKENS = 1024;
export const MIN_JSON_OUTPUT_TOKENS = 32;
export const CONSERVATIVE_FRONTIER_FALLBACK_PRICING: ModelPricing = {
  inputPer1M: 3.0,
  outputPer1M: 15.0,
};
export const ZERO_LOCAL_PRICING: ModelPricing = {
  inputPer1M: 0,
  outputPer1M: 0,
};

export const MODEL_PRICING_USD_PER_1M: Record<string, ModelPricing> = Object.assign(
  Object.create(null) as Record<string, ModelPricing>,
  {
    "gemini-3.5-flash-lite": { inputPer1M: 0.1, outputPer1M: 0.4 },
    "gemini-2.5-flash": { inputPer1M: 0.15, outputPer1M: 0.6 },
    "gemini-2.5-pro": { inputPer1M: 1.25, outputPer1M: 10.0 },
    "gemini-2.0-flash": { inputPer1M: 0.1, outputPer1M: 0.4 },
    "gpt-4o-mini": { inputPer1M: 0.15, outputPer1M: 0.6 },
    "gpt-4o": { inputPer1M: 2.5, outputPer1M: 10.0 },
    "gpt-4.1-mini": { inputPer1M: 0.4, outputPer1M: 1.6 },
    "gpt-4.1": { inputPer1M: 2.0, outputPer1M: 8.0 },
    "o3-mini": { inputPer1M: 1.1, outputPer1M: 4.4 },
    "claude-3-5-haiku": { inputPer1M: 0.8, outputPer1M: 4.0 },
    "claude-3-5-sonnet": { inputPer1M: 3.0, outputPer1M: 15.0 },
    "claude-sonnet-4-5": { inputPer1M: 3.0, outputPer1M: 15.0 },
    "claude-opus-4": { inputPer1M: 15.0, outputPer1M: 75.0 },
  },
);

export interface ProviderHttpErrorOptions {
  status?: number;
  retryable: boolean;
  provider: string;
  model: string;
  cause?: unknown;
}

export class ProviderHttpError extends RiksuError {
  readonly status?: number;
  readonly retryable: boolean;
  readonly provider: string;
  readonly model: string;

  constructor(message: string, options: ProviderHttpErrorOptions) {
    super("PROVIDER_HTTP_ERROR", message, options.cause);
    this.status = options.status;
    this.retryable = options.retryable;
    this.provider = options.provider;
    this.model = options.model;
  }
}

/**
 * Resolves model pricing in USD per 1M tokens.
 * Only explicit `local`/Ollama providers default to `$0`; unknown models fall back
 * to conservative frontier pricing (`$3.00/$15.00` per 1M) so pre-flight budget checks never under-estimate.
 */
export function resolveModelPricing(
  model: string,
  tier?: CascadeTierKind | string,
  override?: ModelPricing,
): ModelPricing {
  if (override) {
    return override;
  }
  if (tier === "local") {
    return ZERO_LOCAL_PRICING;
  }
  const normalized = model.trim().toLowerCase();
  const exact = Object.prototype.hasOwnProperty.call(MODEL_PRICING_USD_PER_1M, normalized)
    ? MODEL_PRICING_USD_PER_1M[normalized]
    : undefined;
  if (exact) {
    return exact;
  }
  for (const [prefix, pricing] of Object.entries(MODEL_PRICING_USD_PER_1M)) {
    if (normalized.startsWith(prefix)) {
      return pricing;
    }
  }
  return CONSERVATIVE_FRONTIER_FALLBACK_PRICING;
}

/**
 * Conservative upper-bound token estimate using UTF-8 byte length (`ceil(bytes / 2)`),
 * safely bounding dense punctuation, code, and multi-byte non-ASCII payloads.
 */
export function estimateConservativeInputTokens(text: string): number {
  if (!text) {
    return 0;
  }
  return Math.ceil(Buffer.byteLength(text, "utf8") / 2);
}

function clampTokenCount(value: unknown): number | undefined {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    return undefined;
  }
  return Math.max(0, value);
}

export function calculateActualCostUsd(
  pricing: ModelPricing,
  promptTokens: number,
  completionTokens: number,
): number {
  const safePrompt = Number.isFinite(promptTokens) ? Math.max(0, promptTokens) : 0;
  const safeCompletion = Number.isFinite(completionTokens) ? Math.max(0, completionTokens) : 0;
  const cost =
    (safePrompt * pricing.inputPer1M + safeCompletion * pricing.outputPer1M) / 1_000_000;
  return Math.round(cost * 1e10) / 1e10;
}

export interface UpperBoundBudgetPlan {
  estimatedUpperBoundUsd: number;
  maxOutputTokens: number;
  pricing: ModelPricing;
}

export function planUpperBoundBudgetCall(options: {
  model: string;
  tier?: CascadeTierKind | string;
  prompt: string;
  systemPrompt?: string;
  budget?: BudgetGuard;
  requestedMaxOutputTokens?: number;
  pricingOverride?: ModelPricing;
}): UpperBoundBudgetPlan {
  const pricing = resolveModelPricing(options.model, options.tier, options.pricingOverride);
  const combinedInput = options.systemPrompt
    ? `${options.systemPrompt}\n${options.prompt}`
    : options.prompt;
  const inputTokens = estimateConservativeInputTokens(combinedInput);
  const inputCostUsd = (inputTokens * pricing.inputPer1M) / 1_000_000;
  const requestedOut = options.requestedMaxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS;

  let effectiveMaxOutputTokens = requestedOut;
  if (options.budget && pricing.outputPer1M > 0) {
    const remainingCost = options.budget.snapshot().remainingCost;
    const availForOutput = remainingCost - inputCostUsd;
    const affordableOutTokens =
      availForOutput > 0
        ? Math.floor((availForOutput * 1_000_000) / pricing.outputPer1M)
        : 0;
    if (affordableOutTokens < MIN_JSON_OUTPUT_TOKENS) {
      effectiveMaxOutputTokens = MIN_JSON_OUTPUT_TOKENS;
    } else {
      effectiveMaxOutputTokens = Math.min(requestedOut, affordableOutTokens);
    }
  }

  const estimatedUpperBoundUsd =
    Math.round(
      (inputCostUsd + (effectiveMaxOutputTokens * pricing.outputPer1M) / 1_000_000) * 1e10,
    ) / 1e10;

  return {
    estimatedUpperBoundUsd,
    maxOutputTokens: effectiveMaxOutputTokens,
    pricing,
  };
}

export interface BackoffFetchOptions {
  provider: string;
  model: string;
  timeoutMs?: number;
  httpRetries?: number;
  baseDelayMs?: number;
  maxDelayMs?: number;
  redactedSecrets?: readonly string[];
}

const SENSITIVE_QUERY_PARAM_RE =
  /([?&](?:key|api_key|apikey|token|access_token)=)[^&\s"']+/gi;

function scrubProviderText(text: string, secrets?: readonly string[]): string {
  return scrubSecretStrings(text, secrets).replace(SENSITIVE_QUERY_PARAM_RE, "$1[REDACTED]");
}

function isRetryableStatus(status: number): boolean {
  return status === 429 || status === 408 || (status >= 500 && status <= 599);
}

function parseRetryAfterMs(headerVal: string | null): number | null {
  if (!headerVal) {
    return null;
  }
  const seconds = Number(headerVal);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.round(seconds * 1000);
  }
  const dateMs = Date.parse(headerVal);
  if (Number.isFinite(dateMs)) {
    return Math.max(0, dateMs - Date.now());
  }
  return null;
}

function sleep(ms: number): Promise<void> {
  if (ms <= 0) {
    return Promise.resolve();
  }
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Executes a `fetch` JSON request with `AbortSignal.timeout` and bounded exponential backoff + jitter
 * on HTTP 429 / 5xx and transient network/timeout errors.
 * Set `httpRetries: 0` when running inside `CascadeLlmProvider` to prevent retry multiplication.
 */
export async function fetchJsonWithBackoff(
  url: string,
  init: RequestInit,
  options: BackoffFetchOptions,
): Promise<Record<string, unknown>> {
  const timeoutMs = options.timeoutMs ?? 30_000;
  const httpRetries = options.httpRetries ?? 2;
  const baseDelayMs = options.baseDelayMs ?? 150;
  const maxDelayMs = options.maxDelayMs ?? 3000;

  let lastError: ProviderHttpError | undefined;

  for (let attempt = 0; attempt <= httpRetries; attempt += 1) {
    try {
      const { controller, cleanup } = createRequestTimeoutController(
        timeoutMs,
        init.signal ?? undefined,
      );
      let response: Response;
      let bodyText: string;
      try {
        response = await fetch(url, {
          ...init,
          redirect: "error",
          signal: controller.signal,
        });
        const maxBytes = response.ok ? MAX_HTTP_RESPONSE_BYTES : MAX_HTTP_ERROR_RESPONSE_BYTES;
        bodyText = await readBoundedResponseText(response, maxBytes, controller);
      } finally {
        cleanup();
      }
      if (!response.ok) {
        const retryable = isRetryableStatus(response.status);
        const safeBody = scrubProviderText(bodyText.slice(0, 300), options.redactedSecrets);
        const err = new ProviderHttpError(
          `${options.provider} (${options.model}) returned HTTP ${response.status}: ${safeBody}`,
          {
            status: response.status,
            retryable,
            provider: options.provider,
            model: options.model,
          },
        );
        if (!retryable || attempt >= httpRetries) {
          throw err;
        }
        lastError = err;
        const retryAfterMs = parseRetryAfterMs(response.headers.get("retry-after"));
        const expDelay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
        const jitter = Math.floor(Math.random() * Math.max(10, Math.floor(expDelay * 0.25)));
        await sleep(retryAfterMs !== null ? Math.min(maxDelayMs, retryAfterMs) : expDelay + jitter);
        continue;
      }

      let parsed: unknown;
      try {
        parsed = safeJsonParse(bodyText);
      } catch (parseErr) {
        throw new ProviderHttpError(
          `${options.provider} (${options.model}) returned non-JSON response body`,
          {
            status: response.status,
            retryable: false,
            provider: options.provider,
            model: options.model,
            cause: parseErr,
          },
        );
      }
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
        throw new ProviderHttpError(
          `${options.provider} (${options.model}) returned non-object JSON response`,
          {
            status: response.status,
            retryable: false,
            provider: options.provider,
            model: options.model,
          },
        );
      }
      return parsed as Record<string, unknown>;
    } catch (err) {
      if (err instanceof ProviderHttpError) {
        if (!err.retryable || attempt >= httpRetries) {
          throw err;
        }
        lastError = err;
      } else if (err instanceof RiksuError && err.code === "RESPONSE_TOO_LARGE") {
        throw new ProviderHttpError(
          `${options.provider} (${options.model}) response rejected: ${scrubProviderText(err.message, options.redactedSecrets)}`,
          {
            retryable: false,
            provider: options.provider,
            model: options.model,
            cause: err,
          },
        );
      } else {
        const msg = scrubProviderText(formatFetchError(err), options.redactedSecrets);
        const isRedirect = msg.toLowerCase().includes("redirect");
        const wrapped = new ProviderHttpError(
          `${options.provider} (${options.model}) request failed: ${msg}`,
          {
            retryable: !isRedirect,
            provider: options.provider,
            model: options.model,
            cause: err,
          },
        );
        if (!wrapped.retryable || attempt >= httpRetries) {
          throw wrapped;
        }
        lastError = wrapped;
      }

      const expDelay = Math.min(maxDelayMs, baseDelayMs * 2 ** attempt);
      const jitter = Math.floor(Math.random() * Math.max(10, Math.floor(expDelay * 0.25)));
      await sleep(expDelay + jitter);
    }
  }

  throw (
    lastError ??
    new ProviderHttpError(`${options.provider} (${options.model}) exhausted retries`, {
      retryable: true,
      provider: options.provider,
      model: options.model,
    })
  );
}

export interface HttpProviderOptions {
  model?: string;
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  httpRetries?: number;
  pricing?: ModelPricing;
}

function nonEmptyEnv(name: string): string | undefined {
  const raw = process.env[name];
  if (typeof raw !== "string") {
    return undefined;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

export function normalizeOllamaBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    return "http://127.0.0.1:11434";
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `http://${trimmed}`;
  return withScheme.replace(/\/+$/, "");
}

export class OllamaProvider implements LlmProvider {
  readonly name = "ollama";
  readonly model: string;
  readonly baseUrl: string;
  readonly timeoutMs: number;
  readonly httpRetries: number;
  readonly pricing: ModelPricing;
  private readonly pricingOverride?: ModelPricing;

  constructor(options: HttpProviderOptions = {}) {
    this.model = options.model ?? "llama3.2";
    const rawBase =
      options.baseUrl ??
      nonEmptyEnv("OLLAMA_HOST") ??
      nonEmptyEnv("OLLAMA_BASE_URL") ??
      "http://127.0.0.1:11434";
    this.baseUrl = normalizeOllamaBaseUrl(rawBase);
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.httpRetries = options.httpRetries ?? 2;
    this.pricingOverride = options.pricing;
    this.pricing = options.pricing ?? ZERO_LOCAL_PRICING;
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    const model = request.model || this.model;
    const pricing = resolveModelPricing(model, "local", this.pricingOverride);
    const messages: Array<{ role: string; content: string }> = [];
    if (request.systemPrompt) {
      messages.push({ role: "system", content: request.systemPrompt });
    }
    messages.push({ role: "user", content: request.prompt });

    const payload: Record<string, unknown> = {
      model,
      messages,
      stream: false,
      format: "json",
    };
    if (request.maxOutputTokens !== undefined) {
      payload.options = { num_predict: request.maxOutputTokens };
    }

    const json = await fetchJsonWithBackoff(
      `${this.baseUrl}/api/chat`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      },
      {
        provider: this.name,
        model,
        timeoutMs: this.timeoutMs,
        httpRetries: this.httpRetries,
      },
    );

    const msgObj = json.message as { content?: unknown } | undefined;
    const content =
      typeof msgObj?.content === "string"
        ? msgObj.content
        : typeof json.response === "string"
          ? json.response
          : "";
    const promptTokens = clampTokenCount(json.prompt_eval_count) ?? 0;
    const completionTokens = clampTokenCount(json.eval_count) ?? 0;

    return {
      content,
      costUsd: calculateActualCostUsd(pricing, promptTokens, completionTokens),
      model,
      usage: { promptTokens, completionTokens },
    };
  }
}

export class OpenAiProvider implements LlmProvider {
  readonly name = "openai";
  readonly model: string;
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly timeoutMs: number;
  readonly httpRetries: number;
  readonly pricing: ModelPricing;
  private readonly pricingOverride?: ModelPricing;

  constructor(options: HttpProviderOptions = {}) {
    this.model = options.model ?? "gpt-4o-mini";
    this.baseUrl = (options.baseUrl ?? process.env.OPENAI_BASE_URL ?? "https://api.openai.com/v1").replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? process.env.OPENAI_API_KEY;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.httpRetries = options.httpRetries ?? 2;
    this.pricingOverride = options.pricing;
    this.pricing = resolveModelPricing(this.model, "cloud", options.pricing);
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    const model = request.model || this.model;
    const pricing = resolveModelPricing(model, "cloud", this.pricingOverride);
    const messages: Array<{ role: string; content: string }> = [];
    if (request.systemPrompt) {
      messages.push({ role: "system", content: request.systemPrompt });
    }
    messages.push({ role: "user", content: request.prompt });

    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.apiKey) {
      headers.authorization = `Bearer ${this.apiKey}`;
    }

    const payload: Record<string, unknown> = {
      model,
      messages,
      response_format: { type: "json_object" },
    };
    if (request.maxOutputTokens !== undefined) {
      payload.max_tokens = request.maxOutputTokens;
    }

    const json = await fetchJsonWithBackoff(
      `${this.baseUrl}/chat/completions`,
      {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      },
      {
        provider: this.name,
        model,
        timeoutMs: this.timeoutMs,
        httpRetries: this.httpRetries,
        redactedSecrets: this.apiKey ? [this.apiKey] : undefined,
      },
    );

    const choices = Array.isArray(json.choices) ? json.choices : [];
    const first = choices[0] as { message?: { content?: unknown } } | undefined;
    const content = typeof first?.message?.content === "string" ? first.message.content : "";
    const usageObj = json.usage as { prompt_tokens?: unknown; completion_tokens?: unknown } | undefined;
    const promptTokens =
      clampTokenCount(usageObj?.prompt_tokens) ??
      estimateConservativeInputTokens(request.prompt);
    const completionTokens =
      clampTokenCount(usageObj?.completion_tokens) ??
      estimateConservativeInputTokens(content);

    return {
      content,
      costUsd: calculateActualCostUsd(pricing, promptTokens, completionTokens),
      model,
      usage: { promptTokens, completionTokens },
    };
  }
}

export class GeminiProvider implements LlmProvider {
  readonly name = "gemini";
  readonly model: string;
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly timeoutMs: number;
  readonly httpRetries: number;
  readonly pricing: ModelPricing;
  private readonly pricingOverride?: ModelPricing;

  constructor(options: HttpProviderOptions = {}) {
    this.model = options.model ?? "gemini-3.5-flash-lite";
    this.baseUrl = (
      options.baseUrl ??
      process.env.GEMINI_BASE_URL ??
      "https://generativelanguage.googleapis.com/v1beta"
    ).replace(/\/+$/, "");
    this.apiKey = options.apiKey ?? process.env.GEMINI_API_KEY;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.httpRetries = options.httpRetries ?? 2;
    this.pricingOverride = options.pricing;
    this.pricing = resolveModelPricing(this.model, "cloud", options.pricing);
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    const model = request.model || this.model;
    const pricing = resolveModelPricing(model, "cloud", this.pricingOverride);
    const url = `${this.baseUrl}/models/${encodeURIComponent(model)}:generateContent`;

    const headers: Record<string, string> = { "content-type": "application/json" };
    if (this.apiKey) {
      headers["x-goog-api-key"] = this.apiKey;
    }

    const generationConfig: Record<string, unknown> = {
      responseMimeType: "application/json",
    };
    if (request.maxOutputTokens !== undefined) {
      generationConfig.maxOutputTokens = request.maxOutputTokens;
    }

    const payload: Record<string, unknown> = {
      contents: [{ role: "user", parts: [{ text: request.prompt }] }],
      generationConfig,
    };
    if (request.systemPrompt) {
      payload.systemInstruction = { parts: [{ text: request.systemPrompt }] };
    }

    const json = await fetchJsonWithBackoff(
      url,
      {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      },
      {
        provider: this.name,
        model,
        timeoutMs: this.timeoutMs,
        httpRetries: this.httpRetries,
        redactedSecrets: this.apiKey ? [this.apiKey] : undefined,
      },
    );

    const candidates = Array.isArray(json.candidates) ? json.candidates : [];
    const firstCand = candidates[0] as { content?: { parts?: Array<{ text?: unknown }> } } | undefined;
    const parts = firstCand?.content?.parts ?? [];
    const content = typeof parts[0]?.text === "string" ? parts[0].text : "";
    const meta = json.usageMetadata as
      | {
          promptTokenCount?: unknown;
          candidatesTokenCount?: unknown;
          thoughtsTokenCount?: unknown;
        }
      | undefined;
    const promptTokens =
      clampTokenCount(meta?.promptTokenCount) ??
      estimateConservativeInputTokens(request.prompt);
    const candTokens = clampTokenCount(meta?.candidatesTokenCount);
    const thoughtTokens = clampTokenCount(meta?.thoughtsTokenCount);
    const completionTokens =
      candTokens !== undefined || thoughtTokens !== undefined
        ? (candTokens ?? 0) + (thoughtTokens ?? 0)
        : estimateConservativeInputTokens(content);

    return {
      content,
      costUsd: calculateActualCostUsd(pricing, promptTokens, completionTokens),
      model,
      usage: { promptTokens, completionTokens },
    };
  }
}

export class AnthropicProvider implements LlmProvider {
  readonly name = "anthropic";
  readonly model: string;
  readonly baseUrl: string;
  readonly apiKey?: string;
  readonly timeoutMs: number;
  readonly httpRetries: number;
  readonly pricing: ModelPricing;
  private readonly pricingOverride?: ModelPricing;

  constructor(options: HttpProviderOptions = {}) {
    this.model = options.model ?? "claude-sonnet-4-5";
    this.baseUrl = (options.baseUrl ?? process.env.ANTHROPIC_BASE_URL ?? "https://api.anthropic.com/v1").replace(
      /\/+$/,
      "",
    );
    this.apiKey = options.apiKey ?? process.env.ANTHROPIC_API_KEY;
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.httpRetries = options.httpRetries ?? 2;
    this.pricingOverride = options.pricing;
    this.pricing = resolveModelPricing(this.model, "frontier", options.pricing);
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    const model = request.model || this.model;
    const pricing = resolveModelPricing(model, "frontier", this.pricingOverride);
    const headers: Record<string, string> = {
      "content-type": "application/json",
      "anthropic-version": "2023-06-01",
    };
    if (this.apiKey) {
      headers["x-api-key"] = this.apiKey;
    }

    const payload: Record<string, unknown> = {
      model,
      max_tokens: request.maxOutputTokens ?? DEFAULT_MAX_OUTPUT_TOKENS,
      messages: [{ role: "user", content: request.prompt }],
    };
    if (request.systemPrompt) {
      payload.system = request.systemPrompt;
    }

    const json = await fetchJsonWithBackoff(
      `${this.baseUrl}/messages`,
      {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
      },
      {
        provider: this.name,
        model,
        timeoutMs: this.timeoutMs,
        httpRetries: this.httpRetries,
        redactedSecrets: this.apiKey ? [this.apiKey] : undefined,
      },
    );

    const contentBlocks = Array.isArray(json.content) ? json.content : [];
    const firstBlock = contentBlocks[0] as { text?: unknown } | undefined;
    const content = typeof firstBlock?.text === "string" ? firstBlock.text : "";
    const usageObj = json.usage as { input_tokens?: unknown; output_tokens?: unknown } | undefined;
    const promptTokens =
      clampTokenCount(usageObj?.input_tokens) ??
      estimateConservativeInputTokens(request.prompt);
    const completionTokens =
      clampTokenCount(usageObj?.output_tokens) ??
      estimateConservativeInputTokens(content);

    return {
      content,
      costUsd: calculateActualCostUsd(pricing, promptTokens, completionTokens),
      model,
      usage: { promptTokens, completionTokens },
    };
  }
}

export function autoForTier(
  tier: CascadeTierKind,
  model: string,
  options: Omit<HttpProviderOptions, "model"> = {},
): LlmProvider {
  const lower = model.trim().toLowerCase();
  if (tier === "local") {
    return new OllamaProvider({ ...options, model, pricing: options.pricing ?? ZERO_LOCAL_PRICING });
  }
  if (lower.startsWith("claude")) {
    return new AnthropicProvider({ ...options, model });
  }
  if (lower.startsWith("gemini")) {
    return new GeminiProvider({ ...options, model });
  }
  return new OpenAiProvider({ ...options, model });
}

export function autoProvider(options: HttpProviderOptions = {}): LlmProvider {
  const rawModel = options.model?.trim() ?? "";
  const lower = rawModel.toLowerCase();
  const isGenericAlias =
    rawModel.length === 0 || lower === "fast" || lower === "balanced" || lower === "default";

  if (isGenericAlias) {
    const alias = lower || "default";
    if (nonEmptyEnv("GEMINI_API_KEY")) {
      return new GeminiProvider({
        ...options,
        model: alias === "balanced" ? "gemini-2.5-pro" : "gemini-3.5-flash-lite",
      });
    }
    if (nonEmptyEnv("OPENAI_API_KEY")) {
      return new OpenAiProvider({
        ...options,
        model: alias === "balanced" ? "gpt-4o" : "gpt-4o-mini",
      });
    }
    if (nonEmptyEnv("ANTHROPIC_API_KEY")) {
      return new AnthropicProvider({
        ...options,
        model: alias === "balanced" ? "claude-sonnet-4-5" : "claude-3-5-haiku",
      });
    }
    if (options.baseUrl || nonEmptyEnv("OLLAMA_HOST") || nonEmptyEnv("OLLAMA_BASE_URL")) {
      return new OllamaProvider({
        ...options,
        model: "llama3.2",
      });
    }
    throw new RiksuError(
      "NO_PROVIDER_CONFIGURED",
      "No LLM provider configured. Set GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or OLLAMA_HOST/OLLAMA_BASE_URL.",
    );
  }

  if (lower.startsWith("gemini-") || lower === "gemini") {
    if (!options.apiKey && !nonEmptyEnv("GEMINI_API_KEY")) {
      throw new RiksuError(
        "MISSING_PROVIDER_KEY",
        `Model "${rawModel}" requires GEMINI_API_KEY to be set.`,
      );
    }
    return new GeminiProvider({ ...options, model: rawModel });
  }

  if (lower.startsWith("gpt-") || /^o[134]/.test(lower)) {
    if (!options.apiKey && !nonEmptyEnv("OPENAI_API_KEY")) {
      throw new RiksuError(
        "MISSING_PROVIDER_KEY",
        `Model "${rawModel}" requires OPENAI_API_KEY to be set.`,
      );
    }
    return new OpenAiProvider({ ...options, model: rawModel });
  }

  if (lower.startsWith("claude-") || lower === "claude") {
    if (!options.apiKey && !nonEmptyEnv("ANTHROPIC_API_KEY")) {
      throw new RiksuError(
        "MISSING_PROVIDER_KEY",
        `Model "${rawModel}" requires ANTHROPIC_API_KEY to be set.`,
      );
    }
    return new AnthropicProvider({ ...options, model: rawModel });
  }

  if (!options.baseUrl && !nonEmptyEnv("OLLAMA_HOST") && !nonEmptyEnv("OLLAMA_BASE_URL")) {
    throw new RiksuError(
      "MISSING_PROVIDER_KEY",
      `Model "${rawModel}" requires OLLAMA_HOST or OLLAMA_BASE_URL to be set.`,
    );
  }
  return new OllamaProvider({ ...options, model: rawModel });
}

export const providers = {
  ollama: (options?: HttpProviderOptions) => new OllamaProvider(options),
  openai: (options?: HttpProviderOptions) => new OpenAiProvider(options),
  gemini: (options?: HttpProviderOptions) => new GeminiProvider(options),
  anthropic: (options?: HttpProviderOptions) => new AnthropicProvider(options),
  mock: (options?: MockLlmProviderOptions) => new MockLlmProvider(options),
  auto: autoProvider,
  autoForTier,
  cascade: (tiers: CascadeTier[], options?: CascadeOptions) => new CascadeLlmProvider(tiers, options),
};
