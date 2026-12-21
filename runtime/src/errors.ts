import type { ZodError } from "zod";
import type { ApprovalCheckpoint } from "./approval.js";
import type { RiskTier } from "./mcp.js";

/** Base error class for all runtime failures in `riksu/runtime`. */
export class RiksuError extends Error {
  readonly code: string;

  constructor(code: string, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = new.target.name;
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}

/** Thrown when an operation would exceed an agent's configured cost or step limit. */
export class BudgetExceededError extends RiksuError {
  readonly kind: "cost" | "steps";
  readonly current: number;
  readonly limit: number;

  constructor(kind: "cost" | "steps", current: number, limit: number, message?: string) {
    const code = kind === "cost" ? "BUDGET_COST_EXCEEDED" : "BUDGET_STEPS_EXCEEDED";
    const defaultMessage =
      kind === "cost"
        ? `Budget cost limit exceeded: ${current} > ${limit} USD`
        : `Budget step limit exceeded: ${current} > ${limit} steps`;
    super(code, message ?? defaultMessage);
    this.kind = kind;
    this.current = current;
    this.limit = limit;
  }
}

export interface SchemaValidationErrorOptions {
  attempts: number;
  lastRawOutput: string;
  zodError?: ZodError;
  parseError?: string;
}

/** Thrown when an LLM prompt response fails JSON parsing or Zod validation after all retries. */
export class SchemaValidationError extends RiksuError {
  readonly attempts: number;
  readonly lastRawOutput: string;
  readonly zodError?: ZodError;
  readonly parseError?: string;

  constructor(message: string, options: SchemaValidationErrorOptions) {
    super("SCHEMA_VALIDATION_FAILED", message, options.zodError ?? options.parseError);
    this.attempts = options.attempts;
    this.lastRawOutput = options.lastRawOutput;
    this.zodError = options.zodError;
    this.parseError = options.parseError;
  }
}

/** Thrown when `require_human` pauses execution and persists a pending checkpoint. */
export class ApprovalPendingError extends RiksuError {
  readonly checkpoint: ApprovalCheckpoint;

  constructor(checkpoint: ApprovalCheckpoint, message?: string) {
    super(
      "APPROVAL_PENDING",
      message ?? `Execution paused for human approval (checkpoint: ${checkpoint.id}): ${checkpoint.prompt}`,
    );
    this.checkpoint = checkpoint;
  }
}

/** Thrown when a human reviewer rejects a `require_human` checkpoint. */
export class ApprovalRejectedError extends RiksuError {
  readonly checkpoint: ApprovalCheckpoint;

  constructor(checkpoint: ApprovalCheckpoint, message?: string) {
    super(
      "APPROVAL_REJECTED",
      message ??
        `Human approval rejected (checkpoint: ${checkpoint.id})${
          checkpoint.resolutionReason ? `: ${checkpoint.resolutionReason}` : ""
        }`,
    );
    this.checkpoint = checkpoint;
  }
}

export type McpToolErrorCode =
  | "MCP_TOOL_NOT_ALLOWED"
  | "MCP_LOCKFILE_MISMATCH"
  | "MCP_INPUT_VALIDATION_FAILED"
  | "MCP_TOOL_EXECUTION_FAILED"
  | "MCP_OUTPUT_VALIDATION_FAILED"
  | "UNTRUSTED_ARG_IN_PRIVILEGED_SINK"
  | "SECRET_EXFILTRATION_BLOCKED";

export interface McpToolErrorOptions {
  serverUrl: string;
  toolName: string;
  riskTier?: RiskTier;
  cause?: unknown;
}

/** Thrown when an MCP tool invocation violates allow-list rules, schemas, or handler execution. */
export class McpToolError extends RiksuError {
  readonly serverUrl: string;
  readonly toolName: string;
  readonly riskTier?: RiskTier;

  constructor(code: McpToolErrorCode, message: string, options: McpToolErrorOptions) {
    super(code, message, options.cause);
    this.serverUrl = options.serverUrl;
    this.toolName = options.toolName;
    this.riskTier = options.riskTier;
  }
}

/**
 * Formats network/`fetch` errors by walking `err.cause` (and `AggregateError.errors`)
 * so callers see root causes like `ECONNREFUSED` or `ETIMEDOUT` instead of bare `"fetch failed"`.
 */
export function formatFetchError(err: unknown): string {
  const parts: string[] = [];
  const seen = new Set<unknown>();
  let current: unknown = err;

  while (current !== undefined && current !== null && !seen.has(current)) {
    seen.add(current);
    if (current instanceof Error) {
      const rec = current as Error & { code?: unknown; errno?: unknown; errors?: unknown[] };
      const code = typeof rec.code === "string" && rec.code.length > 0 ? rec.code : undefined;
      let msg = rec.message?.trim() ?? "";
      if (!msg && Array.isArray(rec.errors) && rec.errors.length > 0) {
        const sub = rec.errors[0];
        if (sub instanceof Error) {
          const subCode = typeof (sub as { code?: unknown }).code === "string"
            ? String((sub as { code?: unknown }).code)
            : undefined;
          const subMsg = sub.message?.trim() ?? "";
          msg = subCode && subMsg ? `${subCode}: ${subMsg}` : (subCode ?? subMsg);
        }
      }
      const label = code && msg && !msg.includes(code)
        ? `${code}: ${msg}`
        : (msg || code || current.name);
      if (label && !parts.includes(label)) {
        parts.push(label);
      }
      current = rec.cause;
    } else if (typeof current === "object") {
      const rec = current as { code?: unknown; message?: unknown; cause?: unknown };
      const code = typeof rec.code === "string" ? rec.code : undefined;
      const msg = typeof rec.message === "string" ? rec.message.trim() : "";
      const label = code && msg ? `${code}: ${msg}` : (msg || code);
      if (label && !parts.includes(label)) {
        parts.push(label);
      }
      current = rec.cause;
    } else {
      const str = String(current).trim();
      if (str && !parts.includes(str)) {
        parts.push(str);
      }
      break;
    }
  }

  return parts.length > 0 ? parts.join(" -> ") : "Unknown network error";
}
