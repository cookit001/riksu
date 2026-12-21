export type RiksuBuilderErrorCode =
  | "INVALID_IDENTIFIER"
  | "INVALID_NUMBER"
  | "INVALID_STRING"
  | "INVALID_CONSTRAINT"
  | "INVALID_ENUM"
  | "INVALID_MCP_URL"
  | "INVALID_ROUTE"
  | "INVALID_PROMPT"
  | "INVALID_ARGUMENT"
  | "CALL_ALREADY_CONSUMED"
  | "CALL_CROSS_BLOCK_CONSUME"
  | "CALL_CONSUMED_OUT_OF_ORDER"
  | "INACTIVE_BLOCK_CONTEXT"
  | "INVALID_PROGRAM_NAME"
  | "RIKSU_BINARY_NOT_FOUND"
  | "RIKSU_EXECUTION_FAILED";

/**
 * Thrown when declarative builder validation, call-tracking, or compiler invocation fails.
 * Intentionally standalone (no `riksu/runtime` or Node imports) so `"riksu/builder"` stays pure zero-I/O ESM.
 */
export class RiksuBuilderError extends Error {
  readonly code: RiksuBuilderErrorCode;

  constructor(code: RiksuBuilderErrorCode, message: string, cause?: unknown) {
    super(message, cause !== undefined ? { cause } : undefined);
    this.name = new.target.name;
    this.code = code;
    Object.setPrototypeOf(this, new.target.prototype);
  }
}
