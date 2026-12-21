import { RiksuBuilderError } from "./errors.js";

const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PROGRAM_NAME_RE = /^[A-Za-z0-9_-]+$/;

/** Keywords reserved by `compiler/src/lexer/mod.rs`. */
export const RIKSU_KEYWORDS: ReadonlySet<string> = new Set([
  "tool",
  "from",
  "mcp",
  "fn",
  "schema",
  "agent",
  "uses",
  "budget",
  "let",
  "if",
  "else",
  "return",
  "prompt",
  "require_human",
  "true",
  "false",
]);

export const BUILTIN_VALIDATORS: ReadonlySet<string> = new Set([
  "strip_tags",
  "non_empty_text",
  "alphanumeric_id",
  "reject_homoglyphs",
  "positive_int",
  "non_negative_int",
  "finite_float",
]);

export function isBidiControlCodePoint(code: number): boolean {
  return (
    (code >= 0x202a && code <= 0x202e) ||
    (code >= 0x2066 && code <= 0x2069) ||
    code === 0x200e ||
    code === 0x200f ||
    code === 0x061c
  );
}

export function assertValidString(value: unknown, label: string): string {
  if (typeof value !== "string") {
    throw new RiksuBuilderError("INVALID_STRING", `${label} must be a string`);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0) {
      throw new RiksuBuilderError(
        "INVALID_STRING",
        `${label} must not contain NUL (U+0000) characters`,
      );
    }
    if (isBidiControlCodePoint(code)) {
      throw new RiksuBuilderError(
        "INVALID_STRING",
        `${label} contains forbidden Unicode bidirectional control character U+${code
          .toString(16)
          .toUpperCase()
          .padStart(4, "0")}`,
      );
    }
  }
  return value;
}

export function assertValidIdentifier(name: unknown, label: string): string {
  if (typeof name !== "string" || !IDENT_RE.test(name)) {
    throw new RiksuBuilderError(
      "INVALID_IDENTIFIER",
      `${label} must match /^[A-Za-z_][A-Za-z0-9_]*$/, got ${JSON.stringify(name)}`,
    );
  }
  if (RIKSU_KEYWORDS.has(name)) {
    throw new RiksuBuilderError(
      "INVALID_IDENTIFIER",
      `${label} cannot be a reserved Riksu keyword: "${name}"`,
    );
  }
  return name;
}

export function assertValidProgramName(name: unknown): string {
  if (typeof name !== "string" || !PROGRAM_NAME_RE.test(name)) {
    throw new RiksuBuilderError(
      "INVALID_PROGRAM_NAME",
      `Program name must match /^[A-Za-z0-9_-]+$/, got ${JSON.stringify(name)}`,
    );
  }
  return name;
}

export function assertFiniteNumber(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    throw new RiksuBuilderError(
      "INVALID_NUMBER",
      `${label} must be a finite number, got ${String(value)}`,
    );
  }
  return value;
}

export function assertSafeInteger(value: unknown, label: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value)) {
    throw new RiksuBuilderError(
      "INVALID_NUMBER",
      `${label} must be a safe integer, got ${String(value)}`,
    );
  }
  return value;
}

export function assertValidMcpUrl(url: unknown): string {
  const clean = assertValidString(url, "MCP endpoint URL");
  if (clean.trim().length === 0) {
    throw new RiksuBuilderError("INVALID_MCP_URL", "MCP endpoint URL must not be empty");
  }
  return clean;
}

export function assertValidEnumVariants(variants: readonly unknown[]): readonly string[] {
  if (!Array.isArray(variants) || variants.length === 0) {
    throw new RiksuBuilderError("INVALID_ENUM", "r.enum(...) must declare at least one variant");
  }
  const out: string[] = [];
  for (let i = 0; i < variants.length; i += 1) {
    out.push(assertValidString(variants[i], `r.enum variant at index ${i}`));
  }
  return out;
}

export function assertValidRouteTier(tier: unknown): "local" | "cloud" | "frontier" {
  if (tier !== "local" && tier !== "cloud" && tier !== "frontier") {
    throw new RiksuBuilderError(
      "INVALID_ROUTE",
      `Invalid route tier ${JSON.stringify(tier)}; expected "local", "cloud", or "frontier"`,
    );
  }
  return tier;
}

/**
 * Guards against emitting an unescaped closing triple-quote sequence (`"""` or `""""`)
 * inside a triple-quoted prompt literal body before the closing `"""` delimiter.
 */
export function assertNoUnsafeTripleQuotes(emittedBody: string): void {
  let backslashCount = 0;
  for (let i = 0; i < emittedBody.length; i += 1) {
    const ch = emittedBody[i];
    if (ch === "\\") {
      backslashCount += 1;
      continue;
    }
    if (
      ch === '"' &&
      emittedBody[i + 1] === '"' &&
      emittedBody[i + 2] === '"' &&
      backslashCount % 2 === 0
    ) {
      throw new RiksuBuilderError(
        "INVALID_PROMPT",
        "Emitted prompt body contains an unescaped triple quote sequence",
      );
    }
    backslashCount = 0;
  }

  // Ensure a trailing quote cannot combine with the closing `"""` into `""""`.
  if (emittedBody.endsWith('"')) {
    let trailingBackslashes = 0;
    for (let i = emittedBody.length - 2; i >= 0 && emittedBody[i] === "\\"; i -= 1) {
      trailingBackslashes += 1;
    }
    if (trailingBackslashes % 2 === 0) {
      throw new RiksuBuilderError(
        "INVALID_PROMPT",
        'Emitted prompt body ends with an unescaped \'"\' before closing """',
      );
    }
  }
}
