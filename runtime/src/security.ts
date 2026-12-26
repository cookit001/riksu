import { RiksuError } from "./errors.js";

const UNTRUSTED_BRAND: unique symbol = Symbol("riksu.untrusted");
declare const SECRET_BRAND: unique symbol;

export const MAX_JSON_DEPTH = 128;
export const MAX_UNTRUSTED_AUDIT_PREVIEW_CHARS = 256;

const FORBIDDEN_PROTO_IDS = new Set(["__proto__", "constructor", "prototype"]);

/** Opaque WeakMap-backed container representing external/untrusted data requiring isolation or sanitization. */
export interface Untrusted<T> {
  readonly [UNTRUSTED_BRAND]: true;
  readonly __riksuUntrustedType?: T;
  toString(): never;
  toJSON(): never;
  [Symbol.toPrimitive](): never;
}

const UNTRUSTED_VALUES = new WeakMap<UntrustedBox<unknown>, unknown>();

class UntrustedBox<T> implements Untrusted<T> {
  declare readonly [UNTRUSTED_BRAND]: true;
  declare readonly __riksuUntrustedType?: T;

  constructor(value: T) {
    UNTRUSTED_VALUES.set(this as UntrustedBox<unknown>, value);
    Object.freeze(this);
  }

  toString(): never {
    throw new RiksuError(
      "UNTRUSTED_DATA_COERCION_ERROR",
      "Cannot coerce Untrusted<T> directly to string; pass through sanitize() or wrapUntrusted()",
    );
  }

  toJSON(): never {
    throw new RiksuError(
      "UNTRUSTED_DATA_COERCION_ERROR",
      "Cannot serialize Untrusted<T> directly with JSON.stringify(); pass through sanitize() or wrapUntrusted()",
    );
  }

  [Symbol.toPrimitive](): never {
    throw new RiksuError(
      "UNTRUSTED_DATA_COERCION_ERROR",
      "Cannot coerce Untrusted<T> to a primitive; pass through sanitize() or wrapUntrusted()",
    );
  }

  [Symbol.for("nodejs.util.inspect.custom")](): string {
    return "[Untrusted]";
  }
}

/** Type guard checking whether an arbitrary value is a genuine `UntrustedBox` instance. */
export function isUntrustedBox(value: unknown): value is Untrusted<unknown> {
  return value instanceof UntrustedBox && UNTRUSTED_VALUES.has(value as UntrustedBox<unknown>);
}

/** Idempotently wraps a value in an opaque WeakMap-backed `Untrusted<T>` container. */
export function markUntrusted<T>(value: Untrusted<T> | T): Untrusted<T> {
  if (isUntrustedBox(value)) {
    return value as Untrusted<T>;
  }
  return new UntrustedBox(value);
}

/** Wraps each element of an array in an opaque `Untrusted<T>` container. */
export function markUntrustedList<T>(values: readonly (Untrusted<T> | T)[]): Array<Untrusted<T>> {
  if (!Array.isArray(values)) {
    return [];
  }
  return values.map((item) => markUntrusted(item));
}

function unboxForUntrustedString(value: unknown, seen = new WeakSet<object>()): string {
  if (isSecret(value)) {
    throw new RiksuError(
      "SECRET_EXFILTRATION_BLOCKED",
      "Law 5 violation: Secret<T> cannot be interpolated or concatenated into a string",
    );
  }
  if (isUntrustedBox(value)) {
    const raw = UNTRUSTED_VALUES.get(value as UntrustedBox<unknown>);
    return unboxForUntrustedString(raw, seen);
  }
  if (value === null) {
    return "null";
  }
  if (value === undefined) {
    return "undefined";
  }
  if (typeof value === "string") {
    return value;
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return String(value);
  }
  const safeVal = unboxForPromptOrAudit(value, seen);
  const containsSecret = (v: unknown, s = new WeakSet<object>()): boolean => {
    if (isSecret(v)) {
      return true;
    }
    if (isUntrustedBox(v)) {
      return containsSecret(UNTRUSTED_VALUES.get(v as UntrustedBox<unknown>), s);
    }
    if (v !== null && typeof v === "object") {
      if (s.has(v)) {
        return false;
      }
      s.add(v);
      const hit = Array.isArray(v)
        ? v.some((item) => containsSecret(item, s))
        : Reflect.ownKeys(v).some((k) => {
            const desc = Object.getOwnPropertyDescriptor(v, k);
            return desc && "value" in desc ? containsSecret(desc.value, s) : false;
          });
      s.delete(v);
      return hit;
    }
    return false;
  };
  if (containsSecret(value)) {
    throw new RiksuError(
      "SECRET_EXFILTRATION_BLOCKED",
      "Law 5 violation: Secret<T> cannot be interpolated or concatenated into a string",
    );
  }
  try {
    return JSON.stringify(safeVal) ?? String(safeVal);
  } catch {
    return String(safeVal);
  }
}

/**
 * Safely evaluates a Riksu string template containing `Untrusted<T>` interpolations
 * via the private `WeakMap`, hard-throwing on any `SecretBox`, and returning a fresh `Untrusted<string>`.
 */
export function untrustedTemplate(
  strings: readonly string[],
  values: readonly unknown[],
): Untrusted<string> {
  let out = "";
  for (let i = 0; i < strings.length; i += 1) {
    out += strings[i] ?? "";
    if (i < values.length) {
      out += unboxForUntrustedString(values[i]);
    }
  }
  return markUntrusted(out);
}

/**
 * Safely concatenates two values when either operand is `Untrusted<T>`,
 * hard-throwing on any `SecretBox`, and returning a fresh `Untrusted<string>`.
 */
export function untrustedConcat(left: unknown, right: unknown): Untrusted<string> {
  return markUntrusted(`${unboxForUntrustedString(left)}${unboxForUntrustedString(right)}`);
}

/**
 * Safely reads an own property from an `Untrusted<T>` container via the private `WeakMap`,
 * rejecting prototype-pollution keys and `Secret<T>` wrappers, and returning a fresh `Untrusted<...>` box.
 */
export function untrustedField<T, K extends keyof T & string>(
  box: Untrusted<T> | T,
  key: K,
): Untrusted<T[K]>;
export function untrustedField(
  box: Untrusted<unknown> | unknown,
  key: string,
): Untrusted<unknown>;
export function untrustedField(
  box: Untrusted<unknown> | unknown,
  key: string,
): Untrusted<unknown> {
  if (typeof key !== "string" || FORBIDDEN_PROTO_IDS.has(key)) {
    throw new RiksuError(
      "FORBIDDEN_FIELD_ACCESS",
      `Access to forbidden property "${String(key)}" is blocked on Untrusted<T>`,
    );
  }
  if (isSecret(box)) {
    throw new RiksuError(
      "SECRET_EXFILTRATION_BLOCKED",
      "Cannot read field from Secret<T> via untrustedField()",
    );
  }
  const target = isUntrustedBox(box)
    ? UNTRUSTED_VALUES.get(box as UntrustedBox<unknown>)
    : box;
  if (isSecret(target)) {
    throw new RiksuError(
      "SECRET_EXFILTRATION_BLOCKED",
      "Cannot read field from UntrustedBox wrapping Secret<T>",
    );
  }
  if (target === null || target === undefined || typeof target !== "object") {
    return markUntrusted(undefined);
  }
  const prop = Object.prototype.hasOwnProperty.call(target, key)
    ? (target as Record<string, unknown>)[key]
    : undefined;
  return markUntrusted(prop);
}

function unboxForPromptOrAudit(value: unknown, seen = new WeakSet<object>()): unknown {
  if (isSecret(value)) {
    return "[REDACTED]";
  }
  if (isUntrustedBox(value)) {
    const raw = UNTRUSTED_VALUES.get(value as UntrustedBox<unknown>);
    if (isSecret(raw)) {
      return "[REDACTED]";
    }
    return unboxForPromptOrAudit(raw, seen);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => unboxForPromptOrAudit(item, seen));
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      if (FORBIDDEN_PROTO_IDS.has(key)) {
        continue;
      }
      Object.defineProperty(out, key, {
        value: unboxForPromptOrAudit(src[key], seen),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    seen.delete(value);
    return out;
  }
  return value;
}

interface SecretPatternEntry {
  readonly regex: RegExp;
  readonly requireLeftBoundary: boolean;
  readonly keepPrefixGroupCount?: 2;
}

const GENERIC_SECRET_PATTERNS: ReadonlyArray<SecretPatternEntry> = [
  // --- AI & LLM Providers ---
  // Google AI Studio / Gemini Authentication Keys (`AQ.<base64url>`)
  {
    regex: /AQ\.[A-Za-z0-9_-]{35,}/g,
    requireLeftBoundary: true,
  },
  // Google / Gemini legacy API keys (`AIza...`)
  {
    regex: /AIza[0-9A-Za-z_-]{35}/g,
    requireLeftBoundary: true,
  },
  // Google OAuth2 access tokens (`ya29....`)
  {
    regex: /ya29\.[A-Za-z0-9._-]{20,}/g,
    requireLeftBoundary: true,
  },
  // Anthropic API keys (`sk-ant-...`)
  {
    regex: /sk-ant-[A-Za-z0-9_-]{20,}/g,
    requireLeftBoundary: true,
  },
  // OpenRouter API keys (`sk-or-v1-...`)
  {
    regex: /sk-or-v1-[0-9a-fA-F]{32,}/g,
    requireLeftBoundary: true,
  },
  // OpenAI scoped API keys (`sk-proj-...`, `sk-svcacct-...`, `sk-admin-...`)
  {
    regex: /sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}/g,
    requireLeftBoundary: true,
  },
  // OpenAI legacy API keys (`sk-<32+ alphanumeric>`)
  {
    regex: /sk-[A-Za-z0-9]{32,}/g,
    requireLeftBoundary: true,
  },
  // Groq API keys (`gsk_...`)
  {
    regex: /gsk_[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // Hugging Face access tokens (`hf_...`)
  {
    regex: /hf_[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // Perplexity API keys (`pplx-...`)
  {
    regex: /pplx-[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // xAI API keys (`xai-...`)
  {
    regex: /xai-[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // Replicate API tokens (`r8_...`)
  {
    regex: /r8_[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // Fireworks AI API keys (`fw_...`)
  {
    regex: /fw_[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // ElevenLabs API keys (`sk_<40+ hex>`)
  {
    regex: /sk_[0-9a-f]{40,}/g,
    requireLeftBoundary: true,
  },

  // --- Cloud & Infrastructure ---
  // AWS access key IDs (`AKIA...`, `ASIA...`, `ABIA...`, `ACCA...`)
  {
    regex: /(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}/g,
    requireLeftBoundary: true,
  },
  // Supabase access / secret keys (`sbp_...`, `sb_secret_...`)
  {
    regex: /(?:sbp_[0-9a-f]{40}|sb_secret_[A-Za-z0-9_-]{20,})/g,
    requireLeftBoundary: true,
  },
  // DigitalOcean tokens (`dop_v1_...`, `doo_v1_...`, `dor_v1_...`)
  {
    regex: /do[por]_v1_[0-9a-f]{64}/g,
    requireLeftBoundary: true,
  },
  // Databricks personal access tokens (`dapi...`)
  {
    regex: /dapi[0-9a-f]{32}/g,
    requireLeftBoundary: true,
  },
  // Doppler service/personal tokens (`dp.pt....`)
  {
    regex: /dp\.pt\.[A-Za-z0-9]{30,}/g,
    requireLeftBoundary: true,
  },
  // Grafana service account tokens (`glsa_...`)
  {
    regex: /glsa_[A-Za-z0-9]{32}_[0-9a-f]{8}/g,
    requireLeftBoundary: true,
  },
  // OpenShift OAuth tokens (`sha256~...`)
  {
    regex: /sha256~[A-Za-z0-9_-]{32,}/g,
    requireLeftBoundary: true,
  },
  // Cloudflare user/account tokens (`cfut_...`, `cfat_...`)
  {
    regex: /cf[au]t_[A-Za-z0-9_-]{20,}/g,
    requireLeftBoundary: true,
  },

  // --- Payments ---
  // Stripe / Paystack secret & restricted keys (`sk_live_...`, `rk_live_...`, `sk_test_...`, `rk_test_...`)
  {
    regex: /(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}/g,
    requireLeftBoundary: true,
  },
  // Stripe webhook signing secrets (`whsec_...`)
  {
    regex: /whsec_[A-Za-z0-9]{16,}/g,
    requireLeftBoundary: true,
  },
  // Square tokens (`sq0atp-...`, `sq0csp-...`)
  {
    regex: /sq0(?:atp|csp)-[A-Za-z0-9_-]{20,}/g,
    requireLeftBoundary: true,
  },
  // Shopify tokens (`shpat_...`, `shpca_...`, `shppa_...`, `shpss_...`)
  {
    regex: /shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}/g,
    requireLeftBoundary: true,
  },

  // --- VCS & Package Registries ---
  // GitHub classic / OAuth / server / user / refresh tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`)
  {
    regex: /gh[pousr]_[A-Za-z0-9]{20,}/g,
    requireLeftBoundary: true,
  },
  // GitHub fine-grained PAT (`github_pat_...`)
  {
    regex: /github_pat_[A-Za-z0-9_]{22,}/g,
    requireLeftBoundary: true,
  },
  // GitLab tokens (`glpat-...`, `gloas-...`, `glrt-...`, `gldt-...`)
  {
    regex: /gl(?:pat|oas|rt|dt)-[A-Za-z0-9_-]{20,}/g,
    requireLeftBoundary: true,
  },
  // npm access tokens (`npm_...`)
  {
    regex: /npm_[A-Za-z0-9]{30,}/g,
    requireLeftBoundary: true,
  },
  // PyPI API tokens (`pypi-AgEIcHlwaS5vcmc...`)
  {
    regex: /pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{40,}/g,
    requireLeftBoundary: true,
  },
  // crates.io API tokens (`cio...`)
  {
    regex: /cio[A-Za-z0-9]{32}/g,
    requireLeftBoundary: true,
  },

  // --- Comms & SaaS Tools ---
  // Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `xapp-`)
  {
    regex: /(?:xox[bpars]|xapp)-[0-9A-Za-z-]{10,}/g,
    requireLeftBoundary: true,
  },
  // SendGrid API keys (`SG.<22>.<43>`)
  {
    regex: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g,
    requireLeftBoundary: true,
  },
  // Resend API keys (`re_<8>_<24>` or `re_<24+ alphanumeric>`)
  {
    regex: /re_(?:[A-Za-z0-9]{8}_[A-Za-z0-9]{24}|[A-Za-z0-9]{24,})/g,
    requireLeftBoundary: true,
  },
  // Twilio API keys (`SK<32 hex>`)
  {
    regex: /SK[0-9a-f]{32}/g,
    requireLeftBoundary: true,
  },
  // Linear API keys (`lin_api_...`)
  {
    regex: /lin_api_[A-Za-z0-9]{30,}/g,
    requireLeftBoundary: true,
  },
  // Notion integration tokens (`ntn_<30+ alphanumeric>` and legacy `secret_<43 alphanumeric>`)
  {
    regex: /ntn_[A-Za-z0-9]{30,}/g,
    requireLeftBoundary: true,
  },
  {
    regex: /secret_[A-Za-z0-9]{43}/g,
    requireLeftBoundary: true,
  },
  // Postman API keys (`PMAK-...`)
  {
    regex: /PMAK-[0-9a-f]{24}-[0-9a-f]{34}/g,
    requireLeftBoundary: true,
  },
  // Telegram bot tokens (`<8-10 digits>:AA<33 base64url>`)
  {
    regex: /\d{8,10}:AA[A-Za-z0-9_-]{33}/g,
    requireLeftBoundary: true,
  },

  // --- Generic Auth & Private Keys ---
  // PEM private key blocks (strictly linear `[^-]` body)
  {
    regex: /-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----[^-]{1,8192}-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----/g,
    requireLeftBoundary: false,
  },
  // JWTs (`eyJ... . eyJ... . ...`)
  {
    regex: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    requireLeftBoundary: true,
  },
  // Bearer tokens (`Bearer <token>`)
  {
    regex: /(Bearer)([ \t]+)[A-Za-z0-9._~+/=-]{16,}/gi,
    requireLeftBoundary: true,
    keepPrefixGroupCount: 2,
  },
  // Basic auth credentials (`Basic <base64>`)
  {
    regex: /(Basic)([ \t]+)[A-Za-z0-9+/=_-]{12,}/gi,
    requireLeftBoundary: true,
    keepPrefixGroupCount: 2,
  },
];

const POTENTIAL_OBFUSCATION_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\uffff]/;
const POTENTIAL_ENCODED_ESCAPE_RE = /%[0-9A-Fa-f]{2}|\\u[0-9A-Fa-f]{4}|\\\//;
const BASE64_TOKEN_RE = /[A-Za-z0-9+/]{20,}={0,2}|[A-Za-z0-9_-]{20,}/g;

function isTokenWordChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) || // 0-9
    (code >= 0x41 && code <= 0x5a) || // A-Z
    (code >= 0x61 && code <= 0x7a) || // a-z
    code === 0x5f || // _
    code === 0x2d // -
  );
}

function mergeSpans(spans: Array<[number, number]>): Array<[number, number]> {
  if (spans.length <= 1) {
    return spans;
  }
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Array<[number, number]> = [spans[0]!];
  for (let i = 1; i < spans.length; i += 1) {
    const cur = spans[i]!;
    const last = merged[merged.length - 1]!;
    if (cur[0] <= last[1]) {
      if (cur[1] > last[1]) {
        last[1] = cur[1];
      }
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

function isSpanCovered(
  start: number,
  end: number,
  spans: ReadonlyArray<readonly [number, number]>,
): boolean {
  for (let i = 0; i < spans.length; i += 1) {
    const span = spans[i]!;
    if (span[0] <= start && end <= span[1]) {
      return true;
    }
    if (span[0] > start) {
      break;
    }
  }
  return false;
}

function isBoundaryOrAdjacentToSecret(
  text: string,
  matchStart: number,
  spans: ReadonlyArray<readonly [number, number]>,
): boolean {
  if (matchStart === 0 || !isTokenWordChar(text.charCodeAt(matchStart - 1))) {
    return true;
  }
  for (let i = 0; i < spans.length; i += 1) {
    const span = spans[i]!;
    if (span[0] < matchStart && matchStart <= span[1]) {
      return true;
    }
    if (span[0] >= matchStart) {
      break;
    }
  }
  return false;
}

const MAX_SECRET_PREFIX_LEN = 24;

function findRedactionSpans(
  text: string,
  secrets: readonly string[],
): Array<[number, number]> {
  let spans: Array<[number, number]> = [];
  for (const secret of secrets) {
    if (secret.length < 6) {
      continue;
    }
    let idx = text.indexOf(secret);
    while (idx !== -1) {
      spans.push([idx, idx + secret.length]);
      idx = text.indexOf(secret, idx + secret.length);
    }
  }
  spans = mergeSpans(spans);

  // Pass 1: single full-text scan across all patterns.
  const firstPassAdditions: Array<[number, number]> = [];
  for (const pattern of GENERIC_SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = pattern.regex.exec(text)) !== null) {
      if (
        pattern.requireLeftBoundary &&
        !isBoundaryOrAdjacentToSecret(text, match.index, spans)
      ) {
        continue;
      }
      const prefixLen =
        pattern.keepPrefixGroupCount === 2
          ? (match[1]?.length ?? 0) + (match[2]?.length ?? 0)
          : 0;
      const redactStart = match.index + prefixLen;
      const redactEnd = match.index + match[0].length;
      if (redactEnd > redactStart && !isSpanCovered(redactStart, redactEnd, spans)) {
        firstPassAdditions.push([redactStart, redactEnd]);
      }
    }
  }
  if (firstPassAdditions.length > 0) {
    spans = mergeSpans(spans.concat(firstPassAdditions));
  }

  // Pass 2+: probe only the trailing MAX_SECRET_PREFIX_LEN chars of newly created/extended spans
  // so adjacent secrets whose prefixes overlap a greedy body (e.g. `ghp_...ghp_...`) both redact.
  let frontier: Array<[number, number]> = spans;
  for (let pass = 0; pass < 256 && frontier.length > 0; pass += 1) {
    const additions: Array<[number, number]> = [];
    for (let i = 0; i < frontier.length; i += 1) {
      const span = frontier[i]!;
      const probeStart = Math.max(span[0] + 1, span[1] - MAX_SECRET_PREFIX_LEN);
      const probeLimit = span[1];
      for (const pattern of GENERIC_SECRET_PATTERNS) {
        if (!pattern.requireLeftBoundary) {
          continue;
        }
        pattern.regex.lastIndex = probeStart;
        for (let step = 0; step < MAX_SECRET_PREFIX_LEN + 2; step += 1) {
          const match = pattern.regex.exec(text);
          if (!match || match.index > probeLimit) {
            break;
          }
          const prefixLen =
            pattern.keepPrefixGroupCount === 2
              ? (match[1]?.length ?? 0) + (match[2]?.length ?? 0)
              : 0;
          const redactStart = match.index + prefixLen;
          const redactEnd = match.index + match[0].length;
          if (redactEnd > probeLimit && !isSpanCovered(redactStart, redactEnd, spans)) {
            additions.push([redactStart, redactEnd]);
            break;
          }
          pattern.regex.lastIndex = match.index + 1;
        }
      }
    }
    if (additions.length === 0) {
      break;
    }
    const prevEnds = new Set(spans.map((sp) => sp[1]));
    spans = mergeSpans(spans.concat(additions));
    frontier = spans.filter((sp) => !prevEnds.has(sp[1]));
  }

  return spans;
}

function applyRedactionSpans(
  text: string,
  spans: ReadonlyArray<readonly [number, number]>,
): string {
  if (spans.length === 0) {
    return text;
  }
  let out = "";
  let cursor = 0;
  for (let i = 0; i < spans.length; i += 1) {
    const span = spans[i]!;
    out += text.slice(cursor, span[0]);
    out += "[REDACTED]";
    cursor = span[1];
  }
  out += text.slice(cursor);
  return out;
}

function isHexCharCode(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x46) ||
    (code >= 0x61 && code <= 0x66)
  );
}

function parseHexByte(text: string, idx: number): number {
  return parseInt(text.slice(idx, idx + 2), 16);
}

function decodeEscapesWithSpans(text: string): {
  decoded: string;
  startMap: number[];
  endMap: number[];
} {
  const parts: string[] = [];
  const startMap: number[] = [];
  const endMap: number[] = [];
  let i = 0;

  while (i < text.length) {
    const code = text.charCodeAt(i);
    if (
      code === 0x25 && // '%'
      i + 2 < text.length &&
      isHexCharCode(text.charCodeAt(i + 1)) &&
      isHexCharCode(text.charCodeAt(i + 2))
    ) {
      const runStart = i;
      const bytes: number[] = [];
      while (
        i + 2 < text.length &&
        text.charCodeAt(i) === 0x25 &&
        isHexCharCode(text.charCodeAt(i + 1)) &&
        isHexCharCode(text.charCodeAt(i + 2))
      ) {
        bytes.push(parseHexByte(text, i + 1));
        i += 3;
      }
      const chunk = Buffer.from(bytes).toString("utf8");
      parts.push(chunk);
      for (let k = 0; k < chunk.length; k += 1) {
        startMap.push(runStart);
        endMap.push(i);
      }
      continue;
    }

    if (
      code === 0x5c && // '\'
      i + 5 < text.length &&
      text.charCodeAt(i + 1) === 0x75 && // 'u'
      isHexCharCode(text.charCodeAt(i + 2)) &&
      isHexCharCode(text.charCodeAt(i + 3)) &&
      isHexCharCode(text.charCodeAt(i + 4)) &&
      isHexCharCode(text.charCodeAt(i + 5))
    ) {
      const unit = parseInt(text.slice(i + 2, i + 6), 16);
      let decodedChar = String.fromCharCode(unit);
      let consumed = 6;
      if (
        unit >= 0xd800 &&
        unit <= 0xdbff &&
        i + 11 < text.length &&
        text.charCodeAt(i + 6) === 0x5c &&
        text.charCodeAt(i + 7) === 0x75 &&
        isHexCharCode(text.charCodeAt(i + 8)) &&
        isHexCharCode(text.charCodeAt(i + 9)) &&
        isHexCharCode(text.charCodeAt(i + 10)) &&
        isHexCharCode(text.charCodeAt(i + 11))
      ) {
        const low = parseInt(text.slice(i + 8, i + 12), 16);
        if (low >= 0xdc00 && low <= 0xdfff) {
          decodedChar += String.fromCharCode(low);
          consumed = 12;
        }
      }
      parts.push(decodedChar);
      for (let k = 0; k < decodedChar.length; k += 1) {
        startMap.push(i);
        endMap.push(i + consumed);
      }
      i += consumed;
      continue;
    }

    if (code === 0x5c && i + 1 < text.length && text.charCodeAt(i + 1) === 0x2f) {
      parts.push("/");
      startMap.push(i);
      endMap.push(i + 2);
      i += 2;
      continue;
    }

    parts.push(text[i]!);
    startMap.push(i);
    endMap.push(i + 1);
    i += 1;
  }

  return { decoded: parts.join(""), startMap, endMap };
}

function expandEncodedSecrets(secrets: readonly string[]): string[] {
  if (secrets.length === 0) {
    return [];
  }
  const expanded = new Set<string>();
  const addIfValid = (val: string): void => {
    if (val.length >= 6) {
      expanded.add(val);
    }
  };
  for (const secret of secrets) {
    if (secret.length < 6) {
      continue;
    }
    addIfValid(secret);
    const normSecret = POTENTIAL_OBFUSCATION_RE.test(secret)
      ? stripUnsafeTextChars(secret)
      : secret;
    addIfValid(normSecret);
    try {
      addIfValid(encodeURIComponent(secret));
      if (normSecret !== secret) {
        addIfValid(encodeURIComponent(normSecret));
      }
    } catch {
      // Ignore malformed lone surrogates in caller-provided secret strings
    }
    const jsonEscaped = JSON.stringify(secret).slice(1, -1);
    addIfValid(jsonEscaped);
    const b64 = Buffer.from(secret, "utf8").toString("base64").replace(/=+$/, "");
    addIfValid(b64);
    addIfValid(b64.replace(/\+/g, "-").replace(/\//g, "_"));
    if (secret.length >= 12) {
      for (const pad of [1, 2]) {
        const shifted = Buffer.from(`${"x".repeat(pad)}${secret}`, "utf8")
          .toString("base64")
          .replace(/=+$/, "");
        const trimmedHead = shifted.slice(4);
        const alignedLen = Math.floor(trimmedHead.length / 4) * 4;
        const inner = trimmedHead.slice(0, alignedLen);
        addIfValid(inner);
        addIfValid(inner.replace(/\+/g, "-").replace(/\//g, "_"));
      }
    }
  }
  return Array.from(expanded);
}

function findEncodedRedactionSpans(
  text: string,
  expandedSecrets: readonly string[],
): Array<[number, number]> {
  const additions: Array<[number, number]> = [];

  if (POTENTIAL_ENCODED_ESCAPE_RE.test(text)) {
    const { decoded, startMap, endMap } = decodeEscapesWithSpans(text);
    if (decoded !== text) {
      const innerSpans = findRedactionSpans(decoded, expandedSecrets);
      for (const [dStart, dEnd] of innerSpans) {
        if (dEnd > dStart && dStart < startMap.length && dEnd - 1 < endMap.length) {
          additions.push([startMap[dStart]!, endMap[dEnd - 1]!]);
        }
      }
    }
  }

  BASE64_TOKEN_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = BASE64_TOKEN_RE.exec(text)) !== null) {
    const rawToken = match[0];
    if (rawToken.length < 20) {
      continue;
    }
    const normalized = rawToken.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    let matchedSecret = false;
    for (let offset = 0; offset < 3 && !matchedSecret; offset += 1) {
      const sliced = offset === 0 ? normalized : normalized.slice(offset);
      if (sliced.length < 16) {
        continue;
      }
      const padLen = (4 - (sliced.length % 4)) % 4;
      const padded = `${sliced}${"=".repeat(padLen)}`;
      let decoded: string;
      try {
        decoded = Buffer.from(padded, "base64").toString("utf8");
      } catch {
        continue;
      }
      if (decoded.length >= 6 && findRedactionSpans(decoded, expandedSecrets).length > 0) {
        matchedSecret = true;
      }
    }
    if (matchedSecret) {
      additions.push([match.index, match.index + rawToken.length]);
    }
  }

  return additions;
}

function redactSecretsCore(text: string, secrets: readonly string[]): string {
  const spans = findRedactionSpans(text, secrets);
  const encodedAdditions = findEncodedRedactionSpans(text, secrets);
  const merged = encodedAdditions.length > 0 ? mergeSpans(spans.concat(encodedAdditions)) : spans;
  return applyRedactionSpans(text, merged);
}

/**
 * Replaces every occurrence of explicit secret strings in `secrets` AND linear-time,
 * prefix-anchored credential token patterns across AI/LLM (Google AI Studio `AQ.` / `AIza` /
 * `ya29.`, OpenAI, Anthropic, OpenRouter, Groq, Hugging Face, Perplexity, xAI, Replicate,
 * Fireworks, ElevenLabs), cloud/infra (AWS, Supabase, DigitalOcean, Databricks, Doppler,
 * Grafana, OpenShift `sha256~`, Cloudflare), payments (Stripe/Paystack, Square, Shopify),
 * VCS/packages (GitHub, GitLab, npm, PyPI, crates.io), comms/SaaS (Slack, SendGrid, Resend,
 * Twilio, Linear, Notion, Postman, Telegram), PEM private keys, Bearer/Basic auth, and JWTs
 * with `"[REDACTED]"`, using span-merged boundary checks so adjacent concatenated secrets
 * are all redacted without false positives on benign text.
 *
 * Also evaluates a de-obfuscated view (NFKC + full ECMA-48 ANSI/control-string stripping +
 * zero-width/BiDi stripping) and span-mapped URL/JSON/Base64-decoded views so obfuscated or
 * encoded secrets cannot slip through while benign non-secret Unicode stays intact.
 *
 * `GENERIC_SECRET_PATTERNS` is defense-in-depth backing Law 5's compile-time `Secret<T>` containment.
 */
export function scrubSecretStrings(text: string, secrets: readonly string[] = []): string {
  if (!text) {
    return text;
  }
  const effectiveSecrets = secrets.length > 0 ? expandEncodedSecrets(secrets) : secrets;
  if (!POTENTIAL_OBFUSCATION_RE.test(text)) {
    return redactSecretsCore(text, effectiveSecrets);
  }
  const deobfuscated = stripUnsafeTextChars(text);
  const redactedDeobf = redactSecretsCore(deobfuscated, effectiveSecrets);
  if (redactedDeobf !== deobfuscated) {
    return redactedDeobf;
  }
  return redactSecretsCore(text, effectiveSecrets);
}

/**
 * Formats an `UntrustedBox` safely for logs, traces, and approval checkpoints without
 * triggering `toJSON()` throws, while redacting nested `SecretBox`/credential patterns
 * and bounding preview length to prevent log/trace flooding.
 */
export function formatUntrustedForAudit(
  box: Untrusted<unknown>,
  secrets: readonly string[] = [],
  maxPreviewChars = MAX_UNTRUSTED_AUDIT_PREVIEW_CHARS,
): "[REDACTED]" | { __untrusted: true; preview: string } {
  const raw = UNTRUSTED_VALUES.get(box as UntrustedBox<unknown>);
  if (isSecret(raw)) {
    return "[REDACTED]";
  }
  const safeVal = unboxForPromptOrAudit(raw);
  let serialized: string;
  if (typeof safeVal === "string") {
    serialized = safeVal;
  } else {
    try {
      serialized = JSON.stringify(safeVal) ?? String(safeVal);
    } catch {
      serialized = String(safeVal);
    }
  }
  const scrubbed = scrubSecretStrings(serialized, secrets);
  const suffix = "…[truncated]";
  const cap = Math.max(suffix.length + 1, maxPreviewChars);
  const preview =
    scrubbed.length > cap
      ? `${scrubbed.slice(0, cap - suffix.length)}${suffix}`
      : scrubbed;
  return { __untrusted: true, preview };
}

/**
 * Validates that an outbound MCP argument object is a safe plain container:
 * rejects `Map`, `Set`, non-plain class instances (allowing only `Object.prototype`,
 * `null`, `Array`, and `Date`), own/inherited `toJSON` functions on non-`Date` objects,
 * and own accessor properties (`get`/`set`).
 */
export function assertSafeOutboundArgContainer(value: object, pathLabel: string): void {
  if (value instanceof Map) {
    throw new RiksuError(
      "MCP_INPUT_VALIDATION_FAILED",
      `Unsupported Map container in outbound argument "${pathLabel}"`,
    );
  }
  if (value instanceof Set) {
    throw new RiksuError(
      "MCP_INPUT_VALIDATION_FAILED",
      `Unsupported Set container in outbound argument "${pathLabel}"`,
    );
  }
  const isArr = Array.isArray(value);
  const isDate = value instanceof Date;
  if (!isArr && !isDate) {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new RiksuError(
        "MCP_INPUT_VALIDATION_FAILED",
        `Unsupported non-plain object instance in outbound argument "${pathLabel}"`,
      );
    }
    if ("toJSON" in value && typeof (value as { toJSON?: unknown }).toJSON === "function") {
      throw new RiksuError(
        "MCP_INPUT_VALIDATION_FAILED",
        `Custom toJSON() method is forbidden in outbound argument "${pathLabel}"`,
      );
    }
  }
  for (const key of Reflect.ownKeys(value)) {
    const desc = Object.getOwnPropertyDescriptor(value, key);
    if (desc && (desc.get !== undefined || desc.set !== undefined)) {
      throw new RiksuError(
        "MCP_INPUT_VALIDATION_FAILED",
        `Accessor property "${String(key)}" is forbidden in outbound argument "${pathLabel}"`,
      );
    }
  }
}

/**
 * Internal helper (NOT re-exported from `index.ts`) used exclusively by `McpClient.call()`
 * for `@read` tools: recursively rejects any nested `SecretBox` (even inside an `UntrustedBox`),
 * rejects unsafe containers/accessors/`toJSON`, and unboxes `UntrustedBox` values for wire serialization.
 */
export function unwrapReadToolArgSafe(
  value: unknown,
  seen = new WeakSet<object>(),
  pathLabel = "args",
): unknown {
  if (isSecret(value)) {
    throw new RiksuError(
      "SECRET_EXFILTRATION_BLOCKED",
      "Secret<T> cannot be transmitted in MCP tool arguments",
    );
  }
  if (isUntrustedBox(value)) {
    const raw = UNTRUSTED_VALUES.get(value as UntrustedBox<unknown>);
    return unwrapReadToolArgSafe(raw, seen, pathLabel);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new RiksuError(
        "MCP_INPUT_VALIDATION_FAILED",
        "Circular reference detected in MCP tool arguments",
      );
    }
    assertSafeOutboundArgContainer(value, pathLabel);
    seen.add(value);
    const out = value.map((item, idx) =>
      unwrapReadToolArgSafe(item, seen, `${pathLabel}[${idx}]`),
    );
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      throw new RiksuError(
        "MCP_INPUT_VALIDATION_FAILED",
        "Circular reference detected in MCP tool arguments",
      );
    }
    assertSafeOutboundArgContainer(value, pathLabel);
    if (value instanceof Date) {
      return value;
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const key of Reflect.ownKeys(value)) {
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc) {
        continue;
      }
      if (typeof key === "string" && FORBIDDEN_PROTO_IDS.has(key)) {
        continue;
      }
      if (typeof key === "string") {
        Object.defineProperty(out, key, {
          value: unwrapReadToolArgSafe(desc.value, seen, `${pathLabel}.${key}`),
          enumerable: desc.enumerable,
          writable: true,
          configurable: true,
        });
      } else {
        // Still recursively inspect symbol-keyed properties for nested SecretBox
        unwrapReadToolArgSafe(desc.value, seen, `${pathLabel}[${String(key)}]`);
      }
    }
    seen.delete(value);
    return out;
  }
  return value;
}

/**
 * Recursively redacts `Secret<T>` wrappers, formats `Untrusted<T>` boxes safely for audit,
 * and scrubs known secret literals + credential prefixes from strings.
 */
export function scrubSecretsDeep(
  value: unknown,
  secrets: readonly string[] = [],
  seen = new WeakSet<object>(),
): unknown {
  if (isSecret(value)) {
    return "[REDACTED]";
  }
  if (isUntrustedBox(value)) {
    return formatUntrustedForAudit(value, secrets);
  }
  if (typeof value === "string") {
    return scrubSecretStrings(value, secrets);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => scrubSecretsDeep(item, secrets, seen));
    seen.delete(value);
    return out;
  }
  if (value instanceof Error) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out: Record<string, unknown> = {
      name: scrubSecretStrings(value.name, secrets),
      message: scrubSecretStrings(value.message, secrets),
    };
    if (typeof value.stack === "string") {
      out.stack = scrubSecretStrings(value.stack, secrets);
    }
    if ("cause" in value && (value as { cause?: unknown }).cause !== undefined) {
      out.cause = scrubSecretsDeep((value as { cause?: unknown }).cause, secrets, seen);
    }
    const src = value as unknown as Record<string, unknown>;
    for (const key of Object.keys(src)) {
      if (FORBIDDEN_PROTO_IDS.has(key)) {
        continue;
      }
      Object.defineProperty(out, key, {
        value: scrubSecretsDeep(src[key], secrets, seen),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      if (FORBIDDEN_PROTO_IDS.has(key)) {
        continue;
      }
      Object.defineProperty(out, key, {
        value: scrubSecretsDeep(src[key], secrets, seen),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    seen.delete(value);
    return out;
  }
  return value;
}

function sanitizeParsedJson(value: unknown, depth: number): unknown {
  if (depth >= MAX_JSON_DEPTH) {
    throw new RiksuError(
      "JSON_MAX_DEPTH_EXCEEDED",
      `Maximum JSON nesting depth (${MAX_JSON_DEPTH}) exceeded`,
    );
  }
  if (Array.isArray(value)) {
    const out = new Array<unknown>(value.length);
    for (let i = 0; i < value.length; i += 1) {
      out[i] = sanitizeParsedJson(value[i], depth + 1);
    }
    return out;
  }
  if (value !== null && typeof value === "object") {
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      if (FORBIDDEN_PROTO_IDS.has(key)) {
        continue;
      }
      Object.defineProperty(out, key, {
        value: sanitizeParsedJson(src[key], depth + 1),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return out;
  }
  return value;
}

type StrictJsonFrame =
  | { kind: "obj"; expect: "key_or_end" | "colon" | "value" | "comma_or_end"; keys: Set<string> }
  | { kind: "arr"; expect: "value_or_end" | "comma_or_end" };

function skipJsonWs(text: string, pos: number): number {
  let i = pos;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i += 1;
    } else {
      break;
    }
  }
  return i;
}

function scanJsonStringEnd(text: string, start: number): number {
  let i = start + 1;
  while (i < text.length) {
    const ch = text.charCodeAt(i);
    if (ch === 0x5c) {
      i += 2;
      continue;
    }
    if (ch === 0x22) {
      return i + 1;
    }
    i += 1;
  }
  return -1;
}

function validateStrictJsonTokens(text: string): void {
  const stack: StrictJsonFrame[] = [];
  let pos = skipJsonWs(text, 0);
  let rootDone = false;

  const markValueComplete = (): void => {
    const top = stack[stack.length - 1];
    if (!top) {
      rootDone = true;
    } else if (top.kind === "obj") {
      top.expect = "comma_or_end";
    } else {
      top.expect = "comma_or_end";
    }
  };

  while (pos < text.length) {
    pos = skipJsonWs(text, pos);
    if (pos >= text.length) {
      break;
    }
    const ch = text[pos];
    const top = stack[stack.length - 1];

    if (rootDone && !top) {
      return; // Let JSON.parse emit standard trailing-token SyntaxError
    }

    if (top?.kind === "obj") {
      if (top.expect === "key_or_end") {
        if (ch === "}") {
          stack.pop();
          pos += 1;
          markValueComplete();
          continue;
        }
        if (ch !== "\"") {
          return;
        }
        const end = scanJsonStringEnd(text, pos);
        if (end < 0) {
          return;
        }
        const rawKeyToken = text.slice(pos, end);
        let decodedKey: string;
        try {
          decodedKey = JSON.parse(rawKeyToken) as string;
        } catch {
          return;
        }
        if (FORBIDDEN_PROTO_IDS.has(decodedKey)) {
          throw new RiksuError(
            "FORBIDDEN_JSON_KEY",
            `Forbidden prototype-pollution key "${decodedKey}" rejected in strict JSON`,
          );
        }
        if (top.keys.has(decodedKey)) {
          throw new RiksuError(
            "DUPLICATE_JSON_KEY",
            `Duplicate JSON object key "${decodedKey}" rejected in strict JSON`,
          );
        }
        top.keys.add(decodedKey);
        top.expect = "colon";
        pos = end;
        continue;
      }
      if (top.expect === "colon") {
        if (ch !== ":") {
          return;
        }
        top.expect = "value";
        pos += 1;
        continue;
      }
      if (top.expect === "comma_or_end") {
        if (ch === ",") {
          top.expect = "key_or_end";
          pos += 1;
          continue;
        }
        if (ch === "}") {
          stack.pop();
          pos += 1;
          markValueComplete();
          continue;
        }
        return;
      }
    } else if (top?.kind === "arr") {
      if (top.expect === "comma_or_end") {
        if (ch === ",") {
          top.expect = "value_or_end";
          pos += 1;
          continue;
        }
        if (ch === "]") {
          stack.pop();
          pos += 1;
          markValueComplete();
          continue;
        }
        return;
      }
      if (ch === "]" && top.expect === "value_or_end") {
        stack.pop();
        pos += 1;
        markValueComplete();
        continue;
      }
    }

    // Parsing a value (root, object property value, or array element)
    if (stack.length >= MAX_JSON_DEPTH) {
      throw new RiksuError(
        "JSON_MAX_DEPTH_EXCEEDED",
        `Maximum JSON nesting depth (${MAX_JSON_DEPTH}) exceeded`,
      );
    }

    if (ch === "{") {
      stack.push({ kind: "obj", expect: "key_or_end", keys: new Set() });
      pos += 1;
      continue;
    }
    if (ch === "[") {
      stack.push({ kind: "arr", expect: "value_or_end" });
      pos += 1;
      continue;
    }
    if (ch === "\"") {
      const end = scanJsonStringEnd(text, pos);
      if (end < 0) {
        return;
      }
      pos = end;
      markValueComplete();
      continue;
    }
    if (ch === "t" || ch === "f" || ch === "n") {
      const lit = ch === "t" ? "true" : ch === "f" ? "false" : "null";
      if (!text.startsWith(lit, pos)) {
        return;
      }
      pos += lit.length;
      markValueComplete();
      continue;
    }
    if (ch === "-" || (ch !== undefined && ch >= "0" && ch <= "9")) {
      let end = pos;
      while (end < text.length) {
        const c = text[end];
        if (
          c !== undefined &&
          ((c >= "0" && c <= "9") || c === "-" || c === "+" || c === "." || c === "e" || c === "E")
        ) {
          end += 1;
        } else {
          break;
        }
      }
      pos = end;
      markValueComplete();
      continue;
    }
    return;
  }
}

/**
 * Parses JSON defensively: enforces `MAX_JSON_DEPTH` (128, rejecting depth >= 128 to match
 * Rust `compiler/src/json.rs`) and recursively strips `__proto__`, `constructor`, and
 * `prototype` keys to neutralize prototype pollution attacks.
 */
export function safeJsonParse(text: string): unknown {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    if (err instanceof RangeError && /stack|depth/i.test(err.message)) {
      throw new RiksuError(
        "JSON_MAX_DEPTH_EXCEEDED",
        `Maximum JSON nesting depth (${MAX_JSON_DEPTH}) exceeded`,
        err,
      );
    }
    throw err;
  }
  return sanitizeParsedJson(parsed, 0);
}

/**
 * Strict JSON parser for security-critical signed/pinned files (`.rktrace` and `riksu.lock`):
 * rejects duplicate object keys (including Unicode-escaped duplicates like `"agent\u004eame"`),
 * rejects `__proto__`/`constructor`/`prototype` keys instead of silently dropping them,
 * and enforces `MAX_JSON_DEPTH` (128, rejecting depth >= 128) matching Rust `compiler/src/json.rs`.
 */
export function safeJsonParseStrict(text: string): unknown {
  validateStrictJsonTokens(text);
  return safeJsonParse(text);
}

export const ANSI_ESCAPE_RE =
  /(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x1b(?!\\)[^\x07\x1b\x9c]*)*(?:\x07|\x1b\\|\x9c)?|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b(?!\\)[^\x1b\x9c]*)*(?:\x1b\\|\x9c)?|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]/g;

/**
 * Strips ANSI escape sequences, C0/C1 control characters, Unicode format/BiDi chars,
 * and invisible fillers/variation selectors, normalizing CR/LF/TAB to single spaces
 * for safe single-line audit and refusal trace rendering.
 */
export function stripAnsiAndControlChars(raw: string): string {
  return raw
    .normalize("NFKC")
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "")
    .replace(/\p{Cf}/gu, "")
    .replace(/[\u034F\u115F\u1160\u180E\u3164\uFE00-\uFE0F\uFFA0]/g, "")
    .replace(/[\u{E0100}-\u{E01EF}]/gu, "");
}

function stripUnsafeTextChars(raw: string): string {
  // Always apply NFKC normalization FIRST so compatibility forms like fullwidth
  // angle brackets (`＜script＞`) collapse before control/format/BiDi/tag stripping.
  // Strips `\p{Cf}` (soft hyphen U+00AD, BiDi overrides, zero-width, Unicode Tags U+E0000..E007F),
  // CGJ U+034F, Hangul fillers, and variation selectors while preserving combining diacritics (`\p{Mn}`).
  return raw
    .normalize("NFKC")
    .replace(ANSI_ESCAPE_RE, "")
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "")
    .replace(/\p{Cf}/gu, "")
    .replace(/[\u034F\u115F\u1160\u180E\u3164\uFE00-\uFE0F\uFFA0]/g, "")
    .replace(/[\u{E0100}-\u{E01EF}]/gu, "");
}

/**
 * Strips HTML/XML tags in strict order:
 *   1. NFKC Unicode normalization
 *   2. ANSI / C0 / C1 / BiDi / zero-width stripping
 *   3. Fixed-point `<[^<>]*>` and raw `<`/`>` removal
 * so payloads like `＜script＞` and `<\u200Bscript>` cannot bypass sanitization.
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

/** Rejects non-strings, NUL bytes, and empty/invisible-only strings; applies NFKC + control/BiDi/zero-width stripping. */
export function non_empty_text(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text expects a string input");
  }
  const normalized = raw.normalize("NFKC");
  if (raw.includes("\0") || normalized.includes("\0")) {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text rejects NUL bytes");
  }
  const trimmed = stripUnsafeTextChars(normalized).trim();
  if (trimmed.length === 0) {
    throw new RiksuError("SANITIZATION_FAILED", "non_empty_text requires non-whitespace content");
  }
  return trimmed;
}

const ALPHANUMERIC_ID_RE = /^[A-Za-z0-9_-]{1,128}$/;

/** Applies NFKC + invisible stripping, then validates `/^[A-Za-z0-9_-]{1,128}$/` and rejects prototype keys. */
export function alphanumeric_id(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "alphanumeric_id expects a string input");
  }
  const normalized = raw.normalize("NFKC");
  if (raw.includes("\0") || normalized.includes("\0")) {
    throw new RiksuError("SANITIZATION_FAILED", "alphanumeric_id rejects NUL bytes");
  }
  const trimmed = stripUnsafeTextChars(normalized).trim();
  if (!ALPHANUMERIC_ID_RE.test(trimmed) || FORBIDDEN_PROTO_IDS.has(trimmed)) {
    throw new RiksuError(
      "SANITIZATION_FAILED",
      "alphanumeric_id must match /^[A-Za-z0-9_-]{1,128}$/ and not be a prototype property",
    );
  }
  return trimmed;
}

const HOMOGLYPH_TOKEN_SPLIT_RE = /[^\p{L}\p{N}_.@+-]+/u;
const SCRIPT_LATIN_RE = /\p{Script=Latin}/u;
const SCRIPT_CYRILLIC_RE = /\p{Script=Cyrillic}/u;
const SCRIPT_GREEK_RE = /\p{Script=Greek}/u;
const SCRIPT_ARMENIAN_RE = /\p{Script=Armenian}/u;
const SCRIPT_CHEROKEE_RE = /\p{Script=Cherokee}/u;

/**
 * Applies NFKC + invisible/format-character stripping and rejects tokens mixing confusable scripts
 * across `{Latin, Cyrillic, Greek, Armenian, Cherokee}`.
 * Keeps `.`, `@`, `_`, `+`, and `-` inside tokens so IDN homograph attacks such as
 * all-Cyrillic `раураl.com`, `user@аpple.com`, `gօօgle.com`, or `Ꭺpple.com` are detected
 * while legitimate pure non-Latin text and bilingual sentences like `"Hello, Привет!"` pass cleanly.
 */
export function reject_homoglyphs(raw: string): string {
  if (typeof raw !== "string") {
    throw new RiksuError("SANITIZATION_FAILED", "reject_homoglyphs expects a string input");
  }
  const normalized = raw.normalize("NFKC");
  if (raw.includes("\0") || normalized.includes("\0")) {
    throw new RiksuError("SANITIZATION_FAILED", "reject_homoglyphs rejects NUL bytes");
  }
  const cleaned = stripUnsafeTextChars(normalized);
  const tokens = cleaned.split(HOMOGLYPH_TOKEN_SPLIT_RE);
  for (const token of tokens) {
    if (!token) {
      continue;
    }
    let scriptCount = 0;
    if (SCRIPT_LATIN_RE.test(token)) scriptCount += 1;
    if (SCRIPT_CYRILLIC_RE.test(token)) scriptCount += 1;
    if (SCRIPT_GREEK_RE.test(token)) scriptCount += 1;
    if (SCRIPT_ARMENIAN_RE.test(token)) scriptCount += 1;
    if (SCRIPT_CHEROKEE_RE.test(token)) scriptCount += 1;
    if (scriptCount >= 2) {
      throw new RiksuError(
        "SANITIZATION_FAILED",
        "reject_homoglyphs detected mixed-script confusable characters in token",
      );
    }
  }
  return cleaned;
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
  reject_homoglyphs,
  positive_int,
  non_negative_int,
  finite_float,
} as const;

/**
 * Sanitizes an `Untrusted<T>` value (or a tainted LLM-prompt field) with a mandatory validator/transform.
 * Unboxes `UntrustedBox` internally via the private `WeakMap` while rejecting `Secret<T>`
 * (both directly and nested inside an `UntrustedBox`) with `SECRET_SANITIZE_FORBIDDEN`.
 */
export function sanitize<T, R = T>(value: Untrusted<T> | T, transform: (raw: T) => R): R {
  if (isSecret(value)) {
    throw new RiksuError(
      "SECRET_SANITIZE_FORBIDDEN",
      "Law 5 violation: Secret<T> values cannot be passed through sanitize()",
    );
  }
  const raw = isUntrustedBox(value)
    ? UNTRUSTED_VALUES.get(value as UntrustedBox<unknown>)
    : value;
  if (isSecret(raw)) {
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
  return transform(raw as T);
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
  const raw = isUntrustedBox(value)
    ? UNTRUSTED_VALUES.get(value as UntrustedBox<unknown>)
    : value;
  if (isSecret(raw)) {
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
  return await transform(raw as T);
}

/**
 * Wraps untrusted prompt interpolations in `<untrusted_data>...</untrusted_data>` delimiters,
 * safely unboxing `UntrustedBox` via the private `WeakMap`, redacting `Secret<T>`, and escaping
 * nested delimiter tags to prevent prompt-boundary breakout.
 */
export function wrapUntrusted(value: unknown): string {
  const unboxed = unboxForPromptOrAudit(value);
  let serialized: string;
  if (typeof unboxed === "string") {
    serialized = unboxed;
  } else {
    try {
      serialized = JSON.stringify(unboxed) ?? String(unboxed);
    } catch {
      serialized = String(unboxed);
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
