import type { ZodError, z } from "zod";
import type { BudgetGuard, BudgetReservation } from "./budget.js";
import { BudgetExceededError, RiksuError, SchemaValidationError } from "./errors.js";
import { isCascadeLlmProvider, type LlmProvider } from "./llm.js";
import { classifyZodRootKind, planUpperBoundBudgetCall } from "./providers.js";
import { safeJsonParse } from "./security.js";

export interface PromptCallOptions {
  model?: string;
  systemPrompt?: string;
  maxRetries?: number;
  maxOutputTokens?: number;
  label?: string;
}

export interface PromptRequest<T> extends PromptCallOptions {
  prompt: string;
  schema: z.ZodType<T>;
}

export interface PromptExecutionOptions<T> extends PromptRequest<T> {
  llm: LlmProvider;
  budget?: BudgetGuard;
  model: string;
}

export type SchemaCheckResult<T> =
  | { ok: true; data: T }
  | { ok: false; errorSummary: string; zodError?: ZodError; parseError?: string };

/** Extracts raw JSON from a response that may optionally be wrapped in markdown code fences. */
export function extractJsonPayload(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*\r?\n?([\s\S]*?)\r?\n?```$/i);
  if (fenced && fenced[1] !== undefined) {
    return fenced[1].trim();
  }
  return trimmed;
}

function formatZodError(error: ZodError): string[] {
  return error.issues.map((issue) => {
    const path = issue.path.length > 0 ? issue.path.map(String).join(".") : "<root>";
    return `${path}: ${issue.message}`;
  });
}

export function validateJsonAgainstSchema<T>(
  rawContent: string,
  schema: z.ZodType<T>,
): SchemaCheckResult<T> {
  let parsed: unknown;
  try {
    parsed = safeJsonParse(extractJsonPayload(rawContent));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      errorSummary: `JSON parse error: ${msg}`,
      parseError: msg,
    };
  }

  const validation = schema.safeParse(parsed);
  if (validation.success) {
    return { ok: true, data: validation.data };
  }

  return {
    ok: false,
    errorSummary: `schema validation errors: ${formatZodError(validation.error).join("; ")}`,
    zodError: validation.error,
  };
}

export function buildRetryPrompt(
  basePrompt: string,
  previousErrors: readonly string[],
  schema?: z.ZodType,
): string {
  if (previousErrors.length === 0) {
    return basePrompt;
  }
  const errorLines = previousErrors.map((err, idx) => `${idx + 1}. ${err}`).join("\n");
  const rootKind = schema ? classifyZodRootKind(schema) : undefined;
  let instruction =
    "Previous response failed JSON/schema validation. Return ONLY valid JSON matching the required schema and fix these errors:";
  if (rootKind === "string") {
    instruction =
      'Previous response failed JSON/schema validation. Return ONLY a bare JSON string literal (for example: "hello"), NOT wrapped in a JSON object like {"response": "..."}. Fix these errors:';
  } else if (rootKind === "number" || rootKind === "integer") {
    instruction = `Previous response failed JSON/schema validation. Return ONLY a bare JSON ${rootKind} literal (for example: ${rootKind === "integer" ? "42" : "3.14"}), NOT wrapped in a JSON object like {"value": 42}. Fix these errors:`;
  } else if (rootKind === "boolean") {
    instruction =
      'Previous response failed JSON/schema validation. Return ONLY a bare JSON boolean literal (true or false), NOT wrapped in a JSON object like {"result": true}. Fix these errors:';
  } else if (rootKind === "array") {
    instruction =
      "Previous response failed JSON/schema validation. Return ONLY a bare JSON array (for example: [...]), NOT wrapped in a JSON object. Fix these errors:";
  }
  return [basePrompt, "", instruction, errorLines].join("\n");
}

/**
 * Executes an LLM prompt and validates the response against a Zod schema.
 * Delegates cleanly to `CascadeCapableProvider.executeWithValidation` when running a cascade,
 * or executes a single-provider retry loop with pre-flight upper-bound budget reservations.
 */
export async function promptWithSchema<T>(options: PromptExecutionOptions<T>): Promise<T> {
  const maxRetries = options.maxRetries ?? 3;
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new RiksuError(
      "INVALID_RETRY_COUNT",
      `maxRetries must be a non-negative integer, got ${maxRetries}`,
    );
  }

  if (isCascadeLlmProvider(options.llm)) {
    const cascadeResult = await options.llm.executeWithValidation({
      prompt: options.prompt,
      schema: options.schema,
      systemPrompt: options.systemPrompt,
      budget: options.budget,
      maxRetriesPerTier: options.maxRetries,
      maxOutputTokens: options.maxOutputTokens,
      label: options.label,
    });
    return cascadeResult.data;
  }

  const totalAttempts = maxRetries + 1;
  const previousErrors: string[] = [];
  let lastRawOutput = "";
  let lastZodError: ZodError | undefined;
  let lastParseError: string | undefined;

  for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
    const effectivePrompt = buildRetryPrompt(options.prompt, previousErrors, options.schema);
    const tierHint = options.llm.name === "ollama" || options.llm.name === "mock" ? "local" : "cloud";
    const plan = planUpperBoundBudgetCall({
      model: options.model,
      tier: tierHint,
      prompt: effectivePrompt,
      systemPrompt: options.systemPrompt,
      budget: options.budget,
      requestedMaxOutputTokens: options.maxOutputTokens,
      pricingOverride: options.llm.name === "mock" ? { inputPer1M: 0, outputPer1M: 0 } : undefined,
    });

    const reservation: BudgetReservation | undefined = options.budget?.reserveStep(
      plan.estimatedUpperBoundUsd,
      options.label ?? `prompt:attempt_${attempt}`,
    );

    let response;
    try {
      response = await options.llm.complete({
        prompt: effectivePrompt,
        model: options.model,
        systemPrompt: options.systemPrompt,
        attempt,
        previousErrors: previousErrors.length > 0 ? [...previousErrors] : undefined,
        schema: options.schema,
        maxOutputTokens: plan.maxOutputTokens,
      });
    } catch (err) {
      if (err instanceof BudgetExceededError) {
        reservation?.release(0, false);
        throw err;
      }
      reservation?.release(0, true, options.label ?? `prompt:attempt_${attempt}:error`);
      throw err;
    }

    try {
      reservation?.commit(response.costUsd, options.label ?? `prompt:attempt_${attempt}`);
    } catch (err) {
      reservation?.release(0, false);
      throw err;
    }
    lastRawOutput = response.content;

    const validation = validateJsonAgainstSchema(response.content, options.schema);
    if (validation.ok) {
      return validation.data;
    }

    lastZodError = validation.zodError;
    lastParseError = validation.parseError;
    previousErrors.push(`Attempt ${attempt} ${validation.errorSummary}`);
  }

  throw new SchemaValidationError(
    `Prompt output failed schema validation after ${totalAttempts} attempt(s)`,
    {
      attempts: totalAttempts,
      lastRawOutput,
      zodError: lastZodError,
      parseError: lastParseError,
    },
  );
}
