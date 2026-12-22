import { RiksuBuilderError } from "./errors.js";

const IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PROGRAM_NAME_RE = /^[A-Za-z0-9_][A-Za-z0-9_-]*$/;

const FORBIDDEN_PROTO_IDENTIFIERS: ReadonlySet<string> = new Set([
  "__proto__",
  "constructor",
  "prototype",
]);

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
  if (FORBIDDEN_PROTO_IDENTIFIERS.has(name)) {
    throw new RiksuBuilderError(
      "INVALID_IDENTIFIER",
      `${label} cannot be a forbidden prototype property name: "${name}"`,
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
      `Program name must match /^[A-Za-z0-9_][A-Za-z0-9_-]*$/, got ${JSON.stringify(name)}`,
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
 * Recursively freezes an IR object graph so post-construction mutation fails closed.
 */
export function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return value;
  }
  seen.add(value);
  const rec = value as Record<PropertyKey, unknown>;
  for (const key of Reflect.ownKeys(value)) {
    const desc = Object.getOwnPropertyDescriptor(rec, key);
    if (desc && "value" in desc) {
      deepFreeze(desc.value, seen);
    }
  }
  return Object.freeze(value);
}

/**
 * Validates a tool function reference used in `agent.uses` (defense-in-depth against forged IR).
 */
export function assertValidToolFnRef(
  entry: unknown,
  label: string,
): { readonly kind: "tool_fn_ref"; readonly tool: string; readonly name: string } {
  if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must be a tool_fn_ref object`);
  }
  const obj = entry as { readonly kind?: unknown; readonly tool?: unknown; readonly name?: unknown };
  if (obj.kind !== "tool_fn_ref") {
    throw new RiksuBuilderError(
      "INVALID_ARGUMENT",
      `${label} must have kind "tool_fn_ref", got ${JSON.stringify(obj.kind)}`,
    );
  }
  const tool = assertValidIdentifier(obj.tool, `${label}.tool`);
  const name = assertValidIdentifier(obj.name, `${label}.name`);
  return { kind: "tool_fn_ref", tool, name };
}

/**
 * Recursively validates a TypeNode (including forged IR objects) so named type
 * references (`opaque` / `schema`) and constraints can never inject raw `.rk` syntax.
 */
export function assertValidTypeNode(
  node: unknown,
  label: string,
  seen = new WeakSet<object>(),
): void {
  if (node === null || typeof node !== "object" || Array.isArray(node)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must be a valid type node`);
  }
  if (seen.has(node)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must not contain circular references`);
  }
  const rec = node as {
    readonly kind?: unknown;
    readonly constraints?: unknown;
    readonly variants?: unknown;
    readonly inner?: unknown;
    readonly name?: unknown;
  };
  if (typeof rec.kind !== "string") {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} is missing a valid type kind`);
  }
  seen.add(node);
  try {
    switch (rec.kind) {
      case "string": {
        if (rec.constraints !== undefined) {
          if (
            rec.constraints === null ||
            typeof rec.constraints !== "object" ||
            Array.isArray(rec.constraints)
          ) {
            throw new RiksuBuilderError(
              "INVALID_ARGUMENT",
              `${label} string constraints must be an object`,
            );
          }
          const c = rec.constraints as {
            readonly min?: unknown;
            readonly max?: unknown;
            readonly pattern?: unknown;
          };
          if (c.min !== undefined) {
            assertSafeInteger(c.min, `${label} string min constraint`);
          }
          if (c.max !== undefined) {
            assertSafeInteger(c.max, `${label} string max constraint`);
          }
          if (c.pattern !== undefined) {
            assertValidString(c.pattern, `${label} string pattern constraint`);
          }
        }
        return;
      }
      case "int": {
        if (rec.constraints !== undefined) {
          if (
            rec.constraints === null ||
            typeof rec.constraints !== "object" ||
            Array.isArray(rec.constraints)
          ) {
            throw new RiksuBuilderError(
              "INVALID_ARGUMENT",
              `${label} int constraints must be an object`,
            );
          }
          const c = rec.constraints as { readonly min?: unknown; readonly max?: unknown };
          if (c.min !== undefined) {
            assertSafeInteger(c.min, `${label} int min constraint`);
          }
          if (c.max !== undefined) {
            assertSafeInteger(c.max, `${label} int max constraint`);
          }
        }
        return;
      }
      case "float": {
        if (rec.constraints !== undefined) {
          if (
            rec.constraints === null ||
            typeof rec.constraints !== "object" ||
            Array.isArray(rec.constraints)
          ) {
            throw new RiksuBuilderError(
              "INVALID_ARGUMENT",
              `${label} float constraints must be an object`,
            );
          }
          const c = rec.constraints as { readonly min?: unknown; readonly max?: unknown };
          if (c.min !== undefined) {
            assertFiniteNumber(c.min, `${label} float min constraint`);
          }
          if (c.max !== undefined) {
            assertFiniteNumber(c.max, `${label} float max constraint`);
          }
        }
        return;
      }
      case "bool":
      case "void":
        return;
      case "enum":
        assertValidEnumVariants(rec.variants as readonly unknown[]);
        return;
      case "untrusted":
      case "secret":
      case "list":
        assertValidTypeNode(rec.inner, `${label} inner type`, seen);
        return;
      case "opaque":
      case "schema":
        assertValidIdentifier(rec.name, `${label} ${rec.kind} type name`);
        return;
      default:
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          `${label} has unknown type node kind: "${rec.kind}"`,
        );
    }
  } finally {
    seen.delete(node);
  }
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
