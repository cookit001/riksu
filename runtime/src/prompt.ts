import type { ZodError, z } from "zod";
import type { BudgetGuard } from "./budget.js";
import { RiksuError, SchemaValidationError } from "./errors.js";
import type { LlmProvider } from "./llm.js";

export interface PromptCallOptions {
  model?: string;
  systemPrompt?: string;
  maxRetries?: number;
  label?: string;
}

export interface PromptRequest<T> extends PromptCallOptions {
  prompt: string;
  schema: z.ZodType<T, z.ZodTypeDef, any>;
}

export interface PromptExecutionOptions<T> extends PromptRequest<T> {
  llm: LlmProvider;
  budget?: BudgetGuard;
  model: string;
}

/** Extracts raw JSON from a response that may optionally be wrapped in markdown code fences. */
function extractJsonPayload(raw: string): string {
  const trimmed = raw.trim();
  const fenced = trimmed.match(/^```(?:json)?\s*\r?\n?([\s\S]*?)\r?\n?```$/i);
  if (fenced && fenced[1] !== undefined) {
    return fenced[1].trim();
  }
  return trimmed;
}

function formatZodError(error: ZodError): string[] {
  return error.issues.map((issue) => {
    const path = issue.path.length > 0 ? issue.path.join(".") : "<root>";
    return `${path}: ${issue.message}`;
  });
}

function buildRetryPrompt(basePrompt: string, previousErrors: readonly string[]): string {
  if (previousErrors.length === 0) {
    return basePrompt;
  }
  const errorLines = previousErrors.map((err, idx) => `${idx + 1}. ${err}`).join("\n");
  return [
    basePrompt,
    "",
    "Previous response failed JSON/schema validation. Return ONLY valid JSON matching the required schema and fix these errors:",
    errorLines,
  ].join("\n");
}

/**
 * Executes an LLM prompt and validates the response against a Zod schema,
 * retrying automatically up to `maxRetries` times and metering every attempt in `BudgetGuard`.
 */
export async function promptWithSchema<T>(options: PromptExecutionOptions<T>): Promise<T> {
  const maxRetries = options.maxRetries ?? 3;
  if (!Number.isInteger(maxRetries) || maxRetries < 0) {
    throw new RiksuError("INVALID_RETRY_COUNT", `maxRetries must be a non-negative integer, got ${maxRetries}`);
  }

  const totalAttempts = maxRetries + 1;
  const previousErrors: string[] = [];
  let lastRawOutput = "";
  let lastZodError: ZodError | undefined;
  let lastParseError: string | undefined;

  for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
    // Pre-flight check so exhausted budgets fail before dispatching another LLM call.
    options.budget?.check(0, 1);

    const effectivePrompt = buildRetryPrompt(options.prompt, previousErrors);
    const response = await options.llm.complete({
      prompt: effectivePrompt,
      model: options.model,
      systemPrompt: options.systemPrompt,
      attempt,
      previousErrors: previousErrors.length > 0 ? [...previousErrors] : undefined,
      schema: options.schema,
    });

    // Meter every attempt (including retries) in BudgetGuard.
    options.budget?.recordStep(response.costUsd, options.label ?? `prompt:attempt_${attempt}`);
    lastRawOutput = response.content;

    let parsed: unknown;
    try {
      parsed = JSON.parse(extractJsonPayload(response.content));
      lastParseError = undefined;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      lastParseError = msg;
      lastZodError = undefined;
      previousErrors.push(`Attempt ${attempt} JSON parse error: ${msg}`);
      continue;
    }

    const validation = options.schema.safeParse(parsed);
    if (validation.success) {
      return validation.data;
    }

    lastZodError = validation.error;
    previousErrors.push(`Attempt ${attempt} schema validation errors: ${formatZodError(validation.error).join("; ")}`);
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
