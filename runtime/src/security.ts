import { RiksuError } from "./errors.js";

declare const UNTRUSTED_BRAND: unique symbol;
declare const SECRET_BRAND: unique symbol;

/** Branded type representing external/untrusted data requiring isolation or sanitization. */
export type Untrusted<T> = T & { readonly [UNTRUSTED_BRAND]: true };

/** Marks a value as untrusted at the TypeScript type boundary. */
export function markUntrusted<T>(value: T): Untrusted<T> {
  return value as Untrusted<T>;
}

const ANSI_ESCAPE_RE =
  /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]/g;

function stripUnsafeTextChars(raw: string): string {
  // Strip ANSI CSI/OSC escapes, disallowed C0/C1 controls (keeping \t, \n, \r),
  // Unicode BiDi overrides/marks, and zero-width characters.
  return raw
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "")
    .replace(/[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]/g, "")
    .replace(/[\u200B-\u200D\uFEFF\u2060]/g, "");
}

/**
 * Strips HTML/XML tags to a fixed point so nested payloads like `<scr<script>ipt>`
 * cannot survive a single pass, removes remaining raw `<`/`>` delimiters,
 * and removes ANSI escapes, disallowed C0/C1 control characters, BiDi overrides,
 * and zero-width characters.
 */
export function strip_tags(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "strip_tags expects a string input");
  }
  let cleaned = stripUnsafeTextChars(raw);
  let prev: string;
  do {
    prev = cleaned;
    cleaned = cleaned.replace(/<[^<>]*>/g, "");
  } while (cleaned !== prev);
  cleaned = cleaned.replace(/[<>]/g, "");
  return stripUnsafeTextChars(cleaned);
}

/** Rejects non-strings, NUL bytes, and empty/invisible-only strings; strips unsafe controls/BiDi/zero-width chars. */
export function non_empty_text(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text expects a string input");
  }
  if (raw.includes("\0")) {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text rejects NUL bytes");
  }
  const trimmed = stripUnsafeTextChars(raw).trim();
  if (trimmed.length === 0) {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text requires non-whitespace content");
  }
  return trimmed;
}

const ALPHANUMERIC_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;
const FORBIDDEN_PROTO_IDS = new Set(["__proto__", "constructor", "prototype"]);

/** Strictly validates trimmed identifier strings against `/^[A-Za-z0-9_-]{1,128}$/` and prototype keys. */
export function alphanumeric_id(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "alphanumeric_id expects a string input");
  }
  const trimmed = raw.trim();
  if (!ALPHANUMERIC_ID_RE.test(trimmed) || FORBIDDEN_PROTO_IDS.has(trimmed)) {
    throw new RiksuError(
      "SANITIZATION_FAILED",
      "alphanumeric_id must match /^[A-Za-z0-9_-]{1,128}$/ and not be a prototype property",
    );
  }
  return trimmed;
}

const STRICT_INT_RE = /^-?\d+$/;
const STRICT_FLOAT_RE = /^-?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$/;

function parseStrictSafeInt(raw: number | string, label: string): number {
  let num: number;
  if (typeof raw === "number") {
    num = raw;
  } else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!STRICT_INT_RE.test(trimmed)) {
      throw new RiksuError("SANITIZATION_FAILED", `${label} received invalid integer string`);
    }
    num = Number(trimmed);
  } else {
    throw new RiksuError("SANITIZATION_FAILED", `${label} expects a number or integer string`);
  }
  if (!Number.isSafeInteger(num)) {
    throw new RiksuError("SANITIZATION_FAILED", `${label} requires a safe integer`);
  }
  return Object.is(num, -0) ? 0 : num;
}

/** Strictly parses and validates a safe integer strictly greater than 0. */
export function positive_int(raw: number | string): number {
  const num = parseStrictSafeInt(raw, "positive_int");
  if (num <= 0) {
    throw new RiksuError("SANITIZATION_FAILED", "positive_int requires an integer > 0");
  }
  return num;
}

/** Strictly parses and validates a safe integer >= 0 (normalizing `-0` to `0`). */
export function non_negative_int(raw: number | string): number {
  const num = parseStrictSafeInt(raw, "non_negative_int");
  if (num < 0) {
    throw new RiksuError("SANITIZATION_FAILED", "non_negative_int requires an integer >= 0");
  }
  return num;
}

/** Strictly parses and validates a finite floating-point number (normalizing `-0` to `0`). */
export function finite_float(raw: number | string): number {
  let num: number;
  if (typeof raw === "number") {
    num = raw;
  } else if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!STRICT_FLOAT_RE.test(trimmed)) {
      throw new RiksuError("SANITIZATION_FAILED", "finite_float received invalid numeric string");
    }
    num = Number(trimmed);
  } else {
    throw new RiksuError("SANITIZATION_FAILED", "finite_float expects a number or numeric string");
  }
  if (!Number.isFinite(num)) {
    throw new RiksuError("SANITIZATION_FAILED", "finite_float requires a finite number");
  }
  return Object.is(num, -0) ? 0 : num;
}

/** Namespace of hardened built-in validators for `sanitize(...)`. */
export const validators = {
  strip_tags,
  non_empty_text,
  alphanumeric_id,
  positive_int,
  non_negative_int,
  finite_float,
} as const;

/**
 * Sanitizes an `Untrusted<T>` value (or a tainted LLM-prompt field) with a mandatory validator/transform.
 * Throws `SECRET_SANITIZE_FORBIDDEN` for `Secret<T>` and `INVALID_SANITIZER` if `transform` is missing.
 */
export function sanitize<T, R = T>(value: Untrusted<T> | T, transform: (raw: T) => R): R {
  if (isSecret(value)) {
    throw new RiksuError(
      "SECRET_SANITIZE_FORBIDDEN",
      "Law 5 violation: Secret<T> values cannot be passed through sanitize()",
    );
  }
  if (typeof transform !== "function") {
    throw new RiksuError(
      "INVALID_SANITIZER",
      "sanitize() requires a validator function as its 2nd argument",
    );
  }
  return transform(value as T);
}

/**
 * Async variant of `sanitize()` used for pure agent helper methods compiled as async TypeScript methods.
 * Throws `SECRET_SANITIZE_FORBIDDEN` for `Secret<T>` and `INVALID_SANITIZER` if `transform` is missing.
 */
export async function sanitizeAsync<T, R = T>(
  value: Untrusted<T> | T,
  transform: (raw: T) => Promise<R> | R,
): Promise<R> {
  if (isSecret(value)) {
    throw new RiksuError(
      "SECRET_SANITIZE_FORBIDDEN",
      "Law 5 violation: Secret<T> values cannot be passed through sanitizeAsync()",
    );
  }
  if (typeof transform !== "function") {
    throw new RiksuError(
      "INVALID_SANITIZER",
      "sanitizeAsync() requires a validator function as its 2nd argument",
    );
  }
  return await transform(value as T);
}

/**
 * Wraps untrusted prompt interpolations in `<untrusted_data>...</untrusted_data>` delimiters,
 * escaping nested delimiter tags to prevent prompt-boundary breakout.
 */
export function wrapUntrusted(value: unknown): string {
  let serialized: string;
  if (isSecret(value)) {
    serialized = "[REDACTED]";
  } else if (typeof value === "string") {
    serialized = value;
  } else {
    try {
      serialized = JSON.stringify(value) ?? String(value);
    } catch {
      serialized = String(value);
    }
  }

  const escaped = serialized.replace(
    /<\/?untrusted_data(?:[\s/][^>]*)?>/gi,
    (match) => `&lt;${match.slice(1, -1)}&gt;`,
  );

  return `<untrusted_data>${escaped}</untrusted_data>`;
}

/** Opaque container for sensitive values that auto-redacts on stringification and JSON serialization. */
export interface Secret<T> {
  readonly [SECRET_BRAND]: true;
  toString(): "[REDACTED]";
  toJSON(): "[REDACTED]";
}

const SECRET_VALUES = new WeakMap<SecretBox<unknown>, unknown>();

class SecretBox<T> implements Secret<T> {
  declare readonly [SECRET_BRAND]: true;

  constructor(value: T) {
    SECRET_VALUES.set(this as SecretBox<unknown>, value);
  }

  toString(): "[REDACTED]" {
    return "[REDACTED]";
  }

  toJSON(): "[REDACTED]" {
    return "[REDACTED]";
  }

  [Symbol.for("nodejs.util.inspect.custom")](): "[REDACTED]" {
    return "[REDACTED]";
  }
}

/** Wraps a sensitive value in an auto-redacting `Secret<T>` container. */
export function createSecret<T>(value: T): Secret<T> {
  return new SecretBox(value);
}

/** Extracts the underlying value from a `Secret<T>` at an authorized internal boundary. */
export function revealSecret<T>(secret: Secret<T>): T {
  if (secret instanceof SecretBox && SECRET_VALUES.has(secret as SecretBox<unknown>)) {
    return SECRET_VALUES.get(secret as SecretBox<unknown>) as T;
  }
  throw new TypeError("Invalid Secret<T> container");
}

/** Type guard checking whether an arbitrary value is a `Secret<unknown>` container. */
export function isSecret(value: unknown): value is Secret<unknown> {
  return value instanceof SecretBox && SECRET_VALUES.has(value as SecretBox<unknown>);
}
