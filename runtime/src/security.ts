declare const UNTRUSTED_BRAND: unique symbol;
declare const SECRET_BRAND: unique symbol;

/** Branded type representing external/untrusted data requiring isolation or sanitization. */
export type Untrusted<T> = T & { readonly [UNTRUSTED_BRAND]: true };

/** Marks a value as untrusted at the TypeScript type boundary. */
export function markUntrusted<T>(value: T): Untrusted<T> {
  return value as Untrusted<T>;
}

/** Escapes `<untrusted_data>` delimiters and strips control characters (except whitespace). */
function defaultStringSanitize(raw: string): string {
  // Strip ASCII control characters other than \t (0x09), \n (0x0A), and \r (0x0D).
  let cleaned = "";
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    const isAllowedControl = code === 0x09 || code === 0x0a || code === 0x0d;
    if ((code >= 0x20 && code !== 0x7f) || isAllowedControl) {
      cleaned += raw[i] ?? "";
    }
  }
  return cleaned
    .replace(/<\/untrusted_data>/gi, "&lt;/untrusted_data&gt;")
    .replace(/<untrusted_data>/gi, "&lt;untrusted_data&gt;");
}

/**
 * Sanitizes an `Untrusted<T>` value (or a tainted LLM-prompt field) and removes the `Untrusted` brand.
 * When no custom `transform` is supplied, string values strip unsafe control chars and tags.
 */
export function sanitize<T>(value: Untrusted<T>, transform?: (raw: T) => T): T;
export function sanitize<T>(value: T, transform?: (raw: T) => T): T;
export function sanitize<T>(value: Untrusted<T> | T, transform?: (raw: T) => T): T {
  const raw = value as T;
  if (transform) {
    return transform(raw);
  }
  if (typeof raw === "string") {
    return defaultStringSanitize(raw) as unknown as T;
  }
  return raw;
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

  const escaped = serialized
    .replace(/<\/untrusted_data>/gi, "&lt;/untrusted_data&gt;")
    .replace(/<untrusted_data>/gi, "&lt;untrusted_data&gt;");

  return `<untrusted_data>${escaped}</untrusted_data>`;
}

/** Opaque container for sensitive values that auto-redacts on stringification and JSON serialization. */
export interface Secret<T> {
  readonly [SECRET_BRAND]: true;
  toString(): "[REDACTED]";
  toJSON(): "[REDACTED]";
}

const SECRET_BOX_TOKEN = Symbol("riksu.secret.box");

class SecretBox<T> implements Secret<T> {
  declare readonly [SECRET_BRAND]: true;
  readonly [SECRET_BOX_TOKEN] = true;
  #value: T;

  constructor(value: T) {
    this.#value = value;
  }

  /** Internal accessor used only by `revealSecret`. */
  reveal(): T {
    return this.#value;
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
  if (secret instanceof SecretBox) {
    return secret.reveal();
  }
  throw new TypeError("Invalid Secret<T> container");
}

/** Type guard checking whether an arbitrary value is a `Secret<unknown>` container. */
export function isSecret(value: unknown): value is Secret<unknown> {
  return typeof value === "object" && value !== null && SECRET_BOX_TOKEN in value;
}
