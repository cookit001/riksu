import { z } from "zod";
import type { BudgetGuard, BudgetSnapshot } from "./budget.js";

export interface LlmRequest {
  prompt: string;
  model: string;
  systemPrompt?: string;
  attempt: number;
  previousErrors?: string[];
  schema?: z.ZodTypeAny;
  maxOutputTokens?: number;
}

export interface LlmResponse {
  content: string;
  costUsd: number;
  tier?: string;
  model?: string;
  escalatedFrom?: string[];
  usage?: {
    promptTokens: number;
    completionTokens: number;
  };
}

export interface LlmProvider {
  readonly name: string;
  complete(request: LlmRequest): Promise<LlmResponse>;
}

export interface CascadeExecutionOptions<T> {
  prompt: string;
  schema: z.ZodType<T, z.ZodTypeDef, any>;
  systemPrompt?: string;
  budget?: BudgetGuard;
  maxRetriesPerTier?: number;
  maxOutputTokens?: number;
  label?: string;
}

export interface CascadeExecutionResult<T> {
  data: T;
  rawContent: string;
  tier: string;
  model: string;
  costUsd: number;
  escalatedFrom: string[];
}

export type CascadeTraceObserver = (event: {
  model: string;
  tier: string;
  escalatedFrom: string[];
  prompt: string;
  systemPrompt?: string;
  response: string;
  costUsd: number;
  budgetAfter?: BudgetSnapshot;
}) => void;

export interface CascadeCapableProvider extends LlmProvider {
  executeWithValidation<T>(options: CascadeExecutionOptions<T>): Promise<CascadeExecutionResult<T>>;
  bindBudget?(budget: BudgetGuard): void;
  setTraceObserver?(observer: CascadeTraceObserver | undefined): void;
}

/** Structural type guard so wrapped/proxied cascade providers work reliably without relying solely on `instanceof`. */
export function isCascadeLlmProvider(llm: LlmProvider): llm is CascadeCapableProvider {
  return (
    typeof llm === "object" &&
    llm !== null &&
    typeof (llm as Partial<CascadeCapableProvider>).executeWithValidation === "function"
  );
}

export type MockLlmResponder =
  | string
  | Record<string, unknown>
  | ((request: LlmRequest) => string | Record<string, unknown> | Promise<string | Record<string, unknown>>);

export interface MockLlmProviderOptions {
  responses?: MockLlmResponder[];
  costPerCall?: number;
  defaultResponse?: MockLlmResponder;
}

interface PromptRule {
  matcher: string | RegExp | ((request: LlmRequest) => boolean);
  responder: MockLlmResponder;
}

/**
 * Recursively synthesizes a deterministic valid value matching a Zod v3 schema.
 * Used as the zero-config fallback for `MockLlmProvider` and stub `McpClient` calls.
 */
export function synthesizeFromSchema(schema: z.ZodTypeAny, fieldHint?: string): unknown {
  if (schema instanceof z.ZodDefault) {
    return schema._def.defaultValue();
  }
  if (schema instanceof z.ZodOptional) {
    return synthesizeFromSchema(schema.unwrap(), fieldHint);
  }
  if (schema instanceof z.ZodNullable) {
    return synthesizeFromSchema(schema.unwrap(), fieldHint);
  }
  if (schema instanceof z.ZodEffects) {
    return synthesizeFromSchema(schema.innerType(), fieldHint);
  }
  if (schema instanceof z.ZodCatch) {
    return synthesizeFromSchema(schema._def.innerType, fieldHint);
  }
  if (schema instanceof z.ZodReadonly) {
    return synthesizeFromSchema(schema._def.innerType, fieldHint);
  }
  if (schema instanceof z.ZodObject) {
    const shape = schema.shape as Record<string, z.ZodTypeAny>;
    const result: Record<string, unknown> = {};
    for (const [key, fieldSchema] of Object.entries(shape)) {
      result[key] = synthesizeFromSchema(fieldSchema, key);
    }
    return result;
  }
  if (schema instanceof z.ZodString) {
    const base = fieldHint ? `mock_${fieldHint}` : "mock_string";
    const checks = schema._def.checks;
    for (const check of checks) {
      if (check.kind === "email") return "mock@example.com";
      if (check.kind === "url") return "https://example.com";
      if (check.kind === "uuid") return "00000000-0000-4000-8000-000000000000";
      if (check.kind === "min" && base.length < check.value) {
        return base.padEnd(check.value, "_");
      }
    }
    return base;
  }
  if (schema instanceof z.ZodNumber) {
    let value = 0;
    for (const check of schema._def.checks) {
      if (check.kind === "min") {
        value = check.inclusive ? Math.max(value, check.value) : Math.max(value, check.value + 1);
      }
    }
    return value;
  }
  if (schema instanceof z.ZodBoolean) {
    return false;
  }
  if (schema instanceof z.ZodLiteral) {
    return schema.value;
  }
  if (schema instanceof z.ZodEnum) {
    const options = schema.options as readonly string[];
    return options[0] ?? "";
  }
  if (schema instanceof z.ZodNativeEnum) {
    const values = Object.values(schema.enum as Record<string, string | number>);
    return values[0] ?? "";
  }
  if (schema instanceof z.ZodArray) {
    return [synthesizeFromSchema(schema.element, fieldHint)];
  }
  if (schema instanceof z.ZodRecord) {
    return { key: synthesizeFromSchema(schema.valueSchema, fieldHint) };
  }
  if (schema instanceof z.ZodTuple) {
    const items = schema.items as readonly z.ZodTypeAny[];
    return items.map((item, idx) => synthesizeFromSchema(item, `${fieldHint ?? "item"}_${idx}`));
  }
  if (schema instanceof z.ZodUnion) {
    const options = schema.options as readonly z.ZodTypeAny[];
    const first = options[0];
    return first ? synthesizeFromSchema(first, fieldHint) : null;
  }
  if (schema instanceof z.ZodDiscriminatedUnion) {
    const options = Array.from(schema.optionsMap.values()) as z.ZodTypeAny[];
    const first = options[0];
    return first ? synthesizeFromSchema(first, fieldHint) : null;
  }
  if (schema instanceof z.ZodDate) {
    return new Date("2026-01-01T00:00:00.000Z");
  }
  if (schema instanceof z.ZodNull) {
    return null;
  }
  return {};
}

async function resolveResponder(responder: MockLlmResponder, request: LlmRequest): Promise<string> {
  const raw = typeof responder === "function" ? await responder(request) : responder;
  return typeof raw === "string" ? raw : JSON.stringify(raw);
}

function matchesRule(rule: PromptRule, request: LlmRequest): boolean {
  if (typeof rule.matcher === "string") {
    return request.prompt.includes(rule.matcher);
  }
  if (rule.matcher instanceof RegExp) {
    return rule.matcher.test(request.prompt);
  }
  return rule.matcher(request);
}

/**
 * Deterministic mock LLM runner supporting FIFO scripted responses, prompt matchers,
 * and automatic Zod-schema-driven JSON synthesis.
 */
export class MockLlmProvider implements LlmProvider {
  readonly name = "mock";
  readonly calls: LlmRequest[] = [];
  private readonly costPerCall: number;
  private readonly responseQueue: MockLlmResponder[];
  private readonly rules: PromptRule[] = [];
  private readonly defaultResponse?: MockLlmResponder;

  constructor(options: MockLlmProviderOptions = {}) {
    this.costPerCall = options.costPerCall ?? 0.001;
    this.responseQueue = [...(options.responses ?? [])];
    this.defaultResponse = options.defaultResponse;
  }

  /** Appends one or more scripted FIFO responses (strings, JSON objects, or functions). */
  enqueue(...responses: MockLlmResponder[]): this {
    this.responseQueue.push(...responses);
    return this;
  }

  /** Registers a predicate/pattern responder used when the FIFO queue is empty. */
  onPrompt(
    matcher: string | RegExp | ((request: LlmRequest) => boolean),
    responder: MockLlmResponder,
  ): this {
    this.rules.push({ matcher, responder });
    return this;
  }

  /** Clears recorded calls, queued responses, and prompt matchers. */
  clear(): void {
    this.calls.length = 0;
    this.responseQueue.length = 0;
    this.rules.length = 0;
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    this.calls.push({
      ...request,
      previousErrors: request.previousErrors ? [...request.previousErrors] : undefined,
    });

    let content: string;
    const queued = this.responseQueue.shift();
    if (queued !== undefined) {
      content = await resolveResponder(queued, request);
    } else {
      const matched = this.rules.find((rule) => matchesRule(rule, request));
      if (matched) {
        content = await resolveResponder(matched.responder, request);
      } else if (this.defaultResponse !== undefined) {
        content = await resolveResponder(this.defaultResponse, request);
      } else if (request.schema) {
        content = JSON.stringify(synthesizeFromSchema(request.schema));
      } else {
        content = "{}";
      }
    }

    return {
      content,
      costUsd: this.costPerCall,
      usage: {
        promptTokens: Math.ceil(request.prompt.length / 4),
        completionTokens: Math.ceil(content.length / 4),
      },
    };
  }
}
