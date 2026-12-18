import { z } from "zod";
import type { BudgetGuard, BudgetSnapshot } from "./budget.js";

export interface LlmRequest {
  prompt: string;
  model: string;
  systemPrompt?: string;
  attempt: number;
  previousErrors?: string[];
  schema?: z.ZodType;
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
  schema: z.ZodType<T>;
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

function getZodDef(schema: unknown): Record<string, any> | undefined {
  if (typeof schema !== "object" || schema === null) {
    return undefined;
  }
  const anySchema = schema as Record<string, any>;
  return (anySchema._zod?.def ?? anySchema.def ?? anySchema._def) as
    | Record<string, any>
    | undefined;
}

/**
 * Recursively synthesizes a deterministic valid value matching a Zod schema.
 * Supports Zod v4 (`_zod.def` / `.def` / `.type`) and legacy Zod v3 shapes for dual-ESM resilience.
 * Used as the zero-config fallback for `MockLlmProvider` and stub `McpClient` calls.
 */
export function synthesizeFromSchema(schema: z.ZodType, fieldHint?: string): unknown {
  const anySchema = schema as unknown as Record<string, any>;
  const def = getZodDef(anySchema);
  const defType =
    typeof def?.type === "string"
      ? def.type
      : typeof anySchema?.type === "string"
        ? anySchema.type
        : undefined;
  const typeName = typeof def?.typeName === "string" ? def.typeName : undefined;

  if (
    schema instanceof z.ZodDefault ||
    schema instanceof z.ZodPrefault ||
    defType === "default" ||
    defType === "prefault" ||
    typeName === "ZodDefault"
  ) {
    if (def && "defaultValue" in def) {
      return typeof def.defaultValue === "function" ? def.defaultValue() : def.defaultValue;
    }
    return undefined;
  }
  if (
    schema instanceof z.ZodOptional ||
    defType === "optional" ||
    defType === "exact_optional" ||
    typeName === "ZodOptional"
  ) {
    const inner = typeof anySchema.unwrap === "function" ? anySchema.unwrap() : def?.innerType;
    return inner ? synthesizeFromSchema(inner, fieldHint) : undefined;
  }
  if (defType === "nonoptional") {
    const inner = typeof anySchema.unwrap === "function" ? anySchema.unwrap() : def?.innerType;
    return inner ? synthesizeFromSchema(inner, fieldHint) : {};
  }
  if (schema instanceof z.ZodNullable || defType === "nullable" || typeName === "ZodNullable") {
    const inner = typeof anySchema.unwrap === "function" ? anySchema.unwrap() : def?.innerType;
    return inner ? synthesizeFromSchema(inner, fieldHint) : null;
  }
  if (schema instanceof z.ZodPipe || defType === "pipe" || typeName === "ZodEffects") {
    const inSchema = def?.in;
    const inner =
      inSchema !== undefined && getZodDef(inSchema)?.type === "transform"
        ? def?.out
        : (inSchema ??
          (typeof anySchema.innerType === "function" ? anySchema.innerType() : def?.schema));
    return inner ? synthesizeFromSchema(inner, fieldHint) : {};
  }
  if (schema instanceof z.ZodCatch || defType === "catch" || typeName === "ZodCatch") {
    const inner = typeof anySchema.unwrap === "function" ? anySchema.unwrap() : def?.innerType;
    return inner ? synthesizeFromSchema(inner, fieldHint) : {};
  }
  if (schema instanceof z.ZodReadonly || defType === "readonly" || typeName === "ZodReadonly") {
    const inner = typeof anySchema.unwrap === "function" ? anySchema.unwrap() : def?.innerType;
    return inner ? synthesizeFromSchema(inner, fieldHint) : {};
  }
  if (schema instanceof z.ZodObject || defType === "object" || typeName === "ZodObject") {
    const rawShape =
      typeof anySchema.shape === "object" && anySchema.shape !== null
        ? (anySchema.shape as Record<string, z.ZodType>)
        : typeof def?.shape === "function"
          ? (def.shape() as Record<string, z.ZodType>)
          : typeof def?.shape === "object" && def.shape !== null
            ? (def.shape as Record<string, z.ZodType>)
            : {};
    const result: Record<string, unknown> = {};
    for (const [key, fieldSchema] of Object.entries(rawShape)) {
      result[key] = synthesizeFromSchema(fieldSchema, key);
    }
    return result;
  }
  if (schema instanceof z.ZodString || defType === "string" || typeName === "ZodString") {
    if (def?.format === "email") return "mock@example.com";
    if (def?.format === "url") return "https://example.com";
    if (def?.format === "uuid") return "00000000-0000-4000-8000-000000000000";
    const base = fieldHint ? `mock_${fieldHint}` : "mock_string";
    let minLen = 0;
    const checks = Array.isArray(def?.checks) ? def.checks : [];
    for (const check of checks) {
      const cdef = getZodDef(check) ?? check;
      if (cdef?.format === "email" || cdef?.kind === "email") return "mock@example.com";
      if (cdef?.format === "url" || cdef?.kind === "url") return "https://example.com";
      if (cdef?.format === "uuid" || cdef?.kind === "uuid") {
        return "00000000-0000-4000-8000-000000000000";
      }
      if (cdef?.check === "min_length" && typeof cdef?.minimum === "number") {
        minLen = Math.max(minLen, cdef.minimum);
      } else if (cdef?.kind === "min" && typeof cdef?.value === "number") {
        minLen = Math.max(minLen, cdef.value);
      }
    }
    return base.length < minLen ? base.padEnd(minLen, "_") : base;
  }
  if (schema instanceof z.ZodNumber || defType === "number" || typeName === "ZodNumber") {
    let value = 0;
    const checks = Array.isArray(def?.checks) ? def.checks : [];
    for (const check of checks) {
      const cdef = getZodDef(check) ?? check;
      if (
        (cdef?.check === "greater_than" && typeof cdef?.value === "number") ||
        (cdef?.kind === "min" && typeof cdef?.value === "number")
      ) {
        value = cdef.inclusive ? Math.max(value, cdef.value) : Math.max(value, cdef.value + 1);
      }
    }
    return value;
  }
  if (schema instanceof z.ZodBoolean || defType === "boolean" || typeName === "ZodBoolean") {
    return false;
  }
  if (schema instanceof z.ZodLiteral || defType === "literal" || typeName === "ZodLiteral") {
    if (Array.isArray(def?.values) && def.values.length > 0) {
      return def.values[0];
    }
    if (anySchema.values instanceof Set && anySchema.values.size > 0) {
      return anySchema.values.values().next().value;
    }
    if (def && "value" in def) {
      return def.value;
    }
    return "value" in anySchema ? anySchema.value : undefined;
  }
  if (
    schema instanceof z.ZodEnum ||
    defType === "enum" ||
    typeName === "ZodEnum" ||
    typeName === "ZodNativeEnum"
  ) {
    if (Array.isArray(anySchema.options)) {
      return anySchema.options[0] ?? "";
    }
    if (def?.entries && typeof def.entries === "object") {
      return Object.values(def.entries as Record<string, string | number>)[0] ?? "";
    }
    if (Array.isArray(def?.values)) {
      return def.values[0] ?? "";
    }
    const enumObj =
      (anySchema.enum as Record<string, string | number> | undefined) ??
      (def?.values as Record<string, string | number> | undefined) ??
      {};
    return Object.values(enumObj)[0] ?? "";
  }
  if (schema instanceof z.ZodArray || defType === "array" || typeName === "ZodArray") {
    const element = (anySchema.element ??
      def?.element ??
      (typeof def?.type === "object" && def.type !== null ? def.type : undefined)) as
      | z.ZodType
      | undefined;
    return element ? [synthesizeFromSchema(element, fieldHint)] : [];
  }
  if (schema instanceof z.ZodRecord || defType === "record" || typeName === "ZodRecord") {
    const valueSchema = (anySchema.valueType ?? anySchema.valueSchema ?? def?.valueType) as
      | z.ZodType
      | undefined;
    return valueSchema ? { key: synthesizeFromSchema(valueSchema, fieldHint) } : {};
  }
  if (schema instanceof z.ZodTuple || defType === "tuple" || typeName === "ZodTuple") {
    const items = Array.isArray(anySchema.items)
      ? (anySchema.items as readonly z.ZodType[])
      : Array.isArray(def?.items)
        ? (def.items as readonly z.ZodType[])
        : [];
    return items.map((item, idx) => synthesizeFromSchema(item, `${fieldHint ?? "item"}_${idx}`));
  }
  if (
    schema instanceof z.ZodUnion ||
    schema instanceof z.ZodDiscriminatedUnion ||
    defType === "union" ||
    typeName === "ZodUnion" ||
    typeName === "ZodDiscriminatedUnion"
  ) {
    const options = Array.isArray(anySchema.options)
      ? (anySchema.options as readonly z.ZodType[])
      : Array.isArray(def?.options)
        ? (def.options as readonly z.ZodType[])
        : [];
    if (options.length > 0 && options[0]) {
      return synthesizeFromSchema(options[0], fieldHint);
    }
    const map = anySchema.optionsMap ?? def?.optionsMap;
    const mapOptions = map instanceof Map ? Array.from(map.values()) : [];
    const first = mapOptions[0] as z.ZodType | undefined;
    return first ? synthesizeFromSchema(first, fieldHint) : null;
  }
  if (schema instanceof z.ZodDate || defType === "date" || typeName === "ZodDate") {
    return new Date("2026-01-01T00:00:00.000Z");
  }
  if (schema instanceof z.ZodNull || defType === "null" || typeName === "ZodNull") {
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
