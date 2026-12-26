import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import type { BudgetGuard, BudgetSnapshot } from "./budget.js";
import { RiksuError, SchemaValidationError } from "./errors.js";
import {
  isCascadeLlmProvider,
  type CascadeCapableProvider,
  type CascadeExecutionOptions,
  type CascadeExecutionResult,
  type CascadeTraceObserver,
  type LlmProvider,
  type LlmRequest,
  type LlmResponse,
} from "./llm.js";
import { canonicalJson, type McpBeforeCallHook, type McpToolHandler, type RiskTier } from "./mcp.js";
import { promptWithSchema, validateJsonAgainstSchema } from "./prompt.js";
import { RiksuRuntime, type RiksuRuntimeOptions } from "./runtime.js";
import {
  formatUntrustedForAudit,
  isSecret,
  isUntrustedBox,
  safeJsonParseStrict,
  scrubSecretStrings,
  scrubSecretsDeep,
  stripAnsiAndControlChars,
} from "./security.js";

export const TRACE_GENESIS_HASH = "0".repeat(64);
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;
const LOWER_HEX_64_RE = /^[0-9a-f]{64}$/;
const ISO_8601_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d{1,9})?(?:Z|([+-])(\d{2}):(\d{2}))$/;

export type TraceOutcome = "completed" | "refused";

export const REFUSAL_PHASES = [
  "mcp",
  "budget",
  "taint",
  "secret",
  "approval",
  "network",
  "validation",
  "runtime",
] as const;

export type RefusalPhase = (typeof REFUSAL_PHASES)[number];

const REFUSAL_PHASE_SET = new Set<string>(REFUSAL_PHASES);
const REFUSAL_ALLOWED_KEYS = new Set<string>([
  "type",
  "code",
  "phase",
  "reason",
  "timestamp",
  "prevHash",
  "eventSha256",
  "tool",
]);

export const MAX_REFUSAL_CODE_CHARS = 128;
export const MAX_REFUSAL_TOOL_CHARS = 256;
export const MAX_REFUSAL_REASON_CHARS = 512;

export interface LlmTraceEvent {
  step: number;
  kind: "llm";
  timestamp: string;
  model: string;
  tier?: string;
  escalatedFrom?: string[];
  prompt: string;
  systemPrompt?: string;
  response: string;
  costUsd: number;
  budgetAfter?: BudgetSnapshot;
  prevHash?: string;
  eventSha256?: string;
}

export interface McpTraceEvent {
  step: number;
  kind: "mcp";
  timestamp: string;
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
  args: Record<string, unknown>;
  result: unknown;
  costUsd: number;
  budgetAfter?: BudgetSnapshot;
  prevHash?: string;
  eventSha256?: string;
}

export interface RefusalTraceEvent {
  type: "refusal";
  code: string;
  phase: RefusalPhase;
  reason: string;
  timestamp: string;
  tool?: string;
  prevHash?: string;
  eventSha256?: string;
}

export type TraceEvent = LlmTraceEvent | McpTraceEvent | RefusalTraceEvent;

export function isRefusalTraceEvent(ev: TraceEvent): ev is RefusalTraceEvent {
  return "type" in ev && ev.type === "refusal";
}

export interface RiksuTrace {
  traceVersion: number;
  agentName: string;
  model: string;
  recordedAt: string;
  sourceSha256?: string;
  outcome?: TraceOutcome;
  events: TraceEvent[];
  integrityKeyId?: string;
  integritySha256?: string;
  integrityHmacSha256?: string;
}

export interface VerifyTraceIntegrityOptions {
  signingKey?: string | Uint8Array;
  expectedSourceSha256?: string;
  attestPath?: string;
  attestJson?: string;
  requirePolicyPin?: boolean;
}

export interface TraceIntegrityStatus {
  policyPinned: boolean;
  sourceSha256: string | null;
  legacyUnpinned: boolean;
  signed: boolean;
}

export interface DryRunMockedCall {
  step: number;
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
  args: Record<string, unknown>;
}

export interface ReplayRunnerOptions {
  fromStep?: number;
  dryRun?: boolean;
  liveLlm?: LlmProvider;
  signingKey?: string | Uint8Array;
  expectedSourceSha256?: string;
  attestPath?: string;
  attestJson?: string;
  requirePolicyPin?: boolean;
  dryRunMockResult?: (event: {
    step: number;
    serverUrl: string;
    toolName: string;
    riskTier: RiskTier;
    args: Record<string, unknown>;
  }) => unknown;
}

export interface ReplayCassetteResult {
  agentName: string;
  fromStep: number;
  dryRun: boolean;
  totalEvents: number;
  cachedSteps: number;
  activeSteps: number;
  dryRunMockedCalls: DryRunMockedCall[];
  totalApiCostUsd: number;
  durationMs: number;
  outcome?: TraceOutcome;
  refusal?: RefusalTraceEvent;
}

function isValidIso8601Timestamp(value: string): boolean {
  const m = ISO_8601_RE.exec(value);
  if (!m) {
    return false;
  }
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return false;
  }
  if (hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  if (m[7]) {
    const offHour = Number(m[8]);
    const offMin = Number(m[9]);
    if (offHour > 23 || offMin > 59) {
      return false;
    }
  }
  return true;
}

function truncateUtf16Safe(text: string, maxUnits: number, suffix = "...[truncated]"): string {
  if (text.length <= maxUnits) {
    return text;
  }
  const effectiveSuffix = suffix.length >= maxUnits ? "" : suffix;
  let end = maxUnits - effectiveSuffix.length;
  if (end > 0) {
    const last = text.charCodeAt(end - 1);
    if (last >= 0xd800 && last <= 0xdbff) {
      end -= 1;
    }
  }
  return `${text.slice(0, end)}${effectiveSuffix}`;
}

function hasLoneSurrogate(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < text.length ? text.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        i += 1;
      } else {
        return true;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      return true;
    }
  }
  return false;
}

function assertNoLoneSurrogatesDeep(value: unknown, seen = new WeakSet<object>()): void {
  if (typeof value === "string") {
    if (hasLoneSurrogate(value)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Trace contains an unpaired UTF-16 surrogate in string value",
      );
    }
    return;
  }
  if (value === null || typeof value !== "object") {
    return;
  }
  if (seen.has(value)) {
    return;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      assertNoLoneSurrogatesDeep(value[i], seen);
    }
  } else {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (hasLoneSurrogate(k)) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          "Trace contains an unpaired UTF-16 surrogate in object key",
        );
      }
      assertNoLoneSurrogatesDeep(v, seen);
    }
  }
  seen.delete(value);
}

function stripAnsiInValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (isSecret(value)) {
    return "[REDACTED]";
  }
  if (isUntrustedBox(value)) {
    return value;
  }
  if (typeof value === "string") {
    return stripAnsiAndControlChars(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => stripAnsiInValue(item, seen));
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        continue;
      }
      Object.defineProperty(out, k, {
        value: stripAnsiInValue(v, seen),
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

function sanitizeRefusalText(
  raw: unknown,
  secrets: readonly string[],
  maxUnits: number,
  suffix = "...[truncated]",
): string {
  if (typeof raw === "string") {
    const normalized = stripAnsiAndControlChars(raw).replace(/\s+/g, " ").trim();
    const redacted = scrubSecretStrings(normalized, secrets);
    return truncateUtf16Safe(redacted, maxUnits, suffix);
  }
  const ansiStripped = stripAnsiInValue(raw);
  const scrubbed = scrubSecretsDeep(ansiStripped, secrets);
  let text: string;
  if (typeof scrubbed === "string") {
    text = scrubbed;
  } else {
    try {
      text = JSON.stringify(scrubbed) ?? String(scrubbed);
    } catch {
      text = String(scrubbed);
    }
  }
  const stripped = stripAnsiAndControlChars(text).replace(/\s+/g, " ").trim();
  const rescrubbed = scrubSecretStrings(stripped, secrets);
  return truncateUtf16Safe(rescrubbed, maxUnits, suffix);
}

function redactTraceValue(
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
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => redactTraceValue(item, secrets, seen));
    seen.delete(value);
    return out;
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        continue;
      }
      Object.defineProperty(out, k, {
        value: redactTraceValue(v, secrets, seen),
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

function buildEventIntegrityPreimage(
  eventWithoutHash: Record<string, unknown>,
  sourceSha256?: string,
): string {
  const canonical = canonicalJson(eventWithoutHash);
  if (sourceSha256 !== undefined) {
    return `riksu.trace.event.v2|sourceSha256=${sourceSha256}|${canonical}`;
  }
  return canonical;
}

function finalizeChainedEvents(
  rawEvents: readonly TraceEvent[],
  sourceSha256?: string,
): TraceEvent[] {
  let prevHash = TRACE_GENESIS_HASH;
  return rawEvents.map((ev) => {
    const withoutHashes: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(ev as unknown as Record<string, unknown>)) {
      if (k === "prevHash" || k === "eventSha256" || v === undefined) {
        continue;
      }
      withoutHashes[k] = v;
    }
    withoutHashes.prevHash = prevHash;
    const eventSha256 = createHash("sha256")
      .update(buildEventIntegrityPreimage(withoutHashes, sourceSha256), "utf8")
      .digest("hex");
    prevHash = eventSha256;
    return {
      ...withoutHashes,
      eventSha256,
    } as unknown as TraceEvent;
  });
}

function buildRootForIntegrityHash(trace: RiksuTrace): Record<string, unknown> {
  // Exclude ONLY `integritySha256` and `integrityHmacSha256` so `sourceSha256`
  // and `integrityKeyId` (when present) are cryptographically bound into both digests.
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(trace as unknown as Record<string, unknown>)) {
    if (k === "integritySha256" || k === "integrityHmacSha256" || v === undefined) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function buildRootIntegrityPreimage(trace: RiksuTrace, sourceSha256?: string): string {
  const canonical = canonicalJson(buildRootForIntegrityHash(trace));
  if (sourceSha256 !== undefined) {
    return `riksu.trace.root.v2|sourceSha256=${sourceSha256}|${canonical}`;
  }
  return canonical;
}

function extractAttestationSourceSha256(attestJsonRaw: string): string {
  let parsed: unknown;
  try {
    parsed = safeJsonParseStrict(attestJsonRaw.startsWith("\uFEFF") ? attestJsonRaw.slice(1) : attestJsonRaw);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new RiksuError("TRACE_INTEGRITY_ERROR", `Failed to parse attestation JSON: ${msg}`, err);
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RiksuError("TRACE_INTEGRITY_ERROR", "Attestation root must be a JSON object");
  }
  const root = parsed as Record<string, unknown>;
  if (root.attestationVersion !== 1 || typeof root.compilerVersion !== "string") {
    throw new RiksuError("TRACE_INTEGRITY_ERROR", "Invalid attestationVersion or compilerVersion");
  }
  const artifacts = root.artifacts;
  const proofs = root.proofs;
  const integrity = root.integrity;
  if (
    artifacts === null ||
    typeof artifacts !== "object" ||
    Array.isArray(artifacts) ||
    proofs === null ||
    typeof proofs !== "object" ||
    Array.isArray(proofs) ||
    integrity === null ||
    typeof integrity !== "object" ||
    Array.isArray(integrity)
  ) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Attestation must contain artifacts, proofs, and integrity objects",
    );
  }
  const recordedPayloadSha = (integrity as Record<string, unknown>).payloadSha256;
  if (typeof recordedPayloadSha !== "string" || !HEX_64_RE.test(recordedPayloadSha)) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Attestation integrity.payloadSha256 must be a 64-character hex string",
    );
  }
  const canonicalPayload = canonicalJson({
    attestationVersion: 1,
    compilerVersion: root.compilerVersion,
    artifacts,
    proofs,
  });
  const actualDigest = createHash("sha256").update(canonicalPayload, "utf8").digest();
  const expectedDigest = Buffer.from(recordedPayloadSha.toLowerCase(), "hex");
  if (
    actualDigest.length !== expectedDigest.length ||
    !timingSafeEqual(actualDigest, expectedDigest)
  ) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Attestation payloadSha256 integrity verification failed",
    );
  }
  const sourceSha256 = (artifacts as Record<string, unknown>).sourceSha256;
  if (typeof sourceSha256 !== "string" || !LOWER_HEX_64_RE.test(sourceSha256)) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Attestation artifacts.sourceSha256 must be a 64-character lowercase hex string",
    );
  }
  return sourceSha256;
}

function normalizeSigningKey(key: string | Uint8Array): Buffer {
  return typeof key === "string" ? Buffer.from(key, "utf8") : Buffer.from(key);
}

/**
 * Verifies the per-event SHA-256 hash chain, optional `sourceSha256` policy pin
 * (using unambiguous domain-separated framing), top-level `integritySha256`
 * (including `integrityKeyId` when present), and optional HMAC-SHA256 signature on
 * a `.rktrace` object. Fails closed (`TRACE_INTEGRITY_ERROR`) if integrity fields
 * are missing, tampered, truncated, downgraded, or mismatched against expected policy.
 */
export function verifyTraceIntegrity(
  trace: RiksuTrace,
  options: VerifyTraceIntegrityOptions = {},
): TraceIntegrityStatus {
  assertNoLoneSurrogatesDeep(trace);

  if (typeof trace.agentName !== "string" || trace.agentName.trim().length === 0) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Trace agentName must be a non-empty string",
    );
  }

  let pinnedSourceSha256: string | undefined;
  const hasSourceProp = Object.prototype.hasOwnProperty.call(trace, "sourceSha256");
  if (hasSourceProp) {
    const rawSourceSha = (trace as unknown as Record<string, unknown>).sourceSha256;
    if (typeof rawSourceSha !== "string" || !LOWER_HEX_64_RE.test(rawSourceSha)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Trace sourceSha256 must be a 64-character lowercase hex string",
      );
    }
    pinnedSourceSha256 = rawSourceSha;
  }

  let expectedSourceSha256: string | undefined;
  if (options.expectedSourceSha256 !== undefined) {
    if (
      typeof options.expectedSourceSha256 !== "string" ||
      !LOWER_HEX_64_RE.test(options.expectedSourceSha256)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "expectedSourceSha256 must be a 64-character lowercase hex string",
      );
    }
    expectedSourceSha256 = options.expectedSourceSha256;
  }

  let attestSourceSha256: string | undefined;
  if (options.attestJson !== undefined) {
    attestSourceSha256 = extractAttestationSourceSha256(options.attestJson);
  } else if (options.attestPath !== undefined) {
    let rawAttest: string;
    try {
      rawAttest = readFileSync(options.attestPath, "utf8");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Failed to read attestation file "${options.attestPath}": ${msg}`,
        err,
      );
    }
    attestSourceSha256 = extractAttestationSourceSha256(rawAttest);
  }

  if (Object.prototype.hasOwnProperty.call(trace, "outcome")) {
    const outcome = (trace as unknown as Record<string, unknown>).outcome;
    if (outcome !== "completed" && outcome !== "refused") {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace outcome must be "completed" or "refused" when present`,
      );
    }
  }

  if (!Array.isArray(trace.events)) {
    throw new RiksuError("TRACE_INTEGRITY_ERROR", "Trace is missing events array");
  }

  let expectedPrev = TRACE_GENESIS_HASH;
  let prevStep = 0;
  let refusalCount = 0;
  for (let i = 0; i < trace.events.length; i += 1) {
    const ev = trace.events[i] as unknown as Record<string, unknown> | null;
    if (ev === null || typeof ev !== "object" || Array.isArray(ev)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} must be a JSON object`,
      );
    }
    if (typeof ev.prevHash !== "string" || !HEX_64_RE.test(ev.prevHash)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} is missing valid prevHash`,
      );
    }
    const providedPrevBuf = Buffer.from(ev.prevHash.toLowerCase(), "hex");
    const expectedPrevBuf = Buffer.from(expectedPrev.toLowerCase(), "hex");
    if (
      providedPrevBuf.length !== expectedPrevBuf.length ||
      !timingSafeEqual(providedPrevBuf, expectedPrevBuf)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event hash chain broken at index ${i} (prevHash mismatch)`,
      );
    }

    if (typeof ev.eventSha256 !== "string" || !HEX_64_RE.test(ev.eventSha256)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} is missing valid eventSha256`,
      );
    }
    const evWithoutHash: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(ev)) {
      if (k === "eventSha256" || v === undefined) {
        continue;
      }
      evWithoutHash[k] = v;
    }
    const expectedEventDigest = createHash("sha256")
      .update(buildEventIntegrityPreimage(evWithoutHash, pinnedSourceSha256), "utf8")
      .digest();
    const providedEventDigest = Buffer.from(ev.eventSha256.toLowerCase(), "hex");
    if (
      providedEventDigest.length !== expectedEventDigest.length ||
      !timingSafeEqual(providedEventDigest, expectedEventDigest)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} failed eventSha256 integrity verification`,
      );
    }
    expectedPrev = expectedEventDigest.toString("hex");

    // Structural parity with Rust compiler/src/replay.rs
    if (Object.prototype.hasOwnProperty.call(ev, "type")) {
      if (ev.type !== "refusal") {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace event at index ${i} has unknown type "${String(ev.type)}" (expected "refusal")`,
        );
      }
      for (const key of Object.keys(ev)) {
        if (!REFUSAL_ALLOWED_KEYS.has(key)) {
          throw new RiksuError(
            "TRACE_INTEGRITY_ERROR",
            `Trace refusal event at index ${i} contains unknown key "${key}"`,
          );
        }
      }
      if (refusalCount > 0 || i !== trace.events.length - 1) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace refusal event at index ${i} must be unique and strictly the final event`,
        );
      }
      if (
        typeof ev.code !== "string" ||
        ev.code.trim().length === 0 ||
        ev.code.length > MAX_REFUSAL_CODE_CHARS
      ) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace refusal event at index ${i} code must be a non-empty string <= ${MAX_REFUSAL_CODE_CHARS} UTF-16 code units`,
        );
      }
      if (typeof ev.phase !== "string" || !REFUSAL_PHASE_SET.has(ev.phase)) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace refusal event at index ${i} phase "${String(ev.phase)}" is invalid`,
        );
      }
      if (typeof ev.reason !== "string" || ev.reason.length > MAX_REFUSAL_REASON_CHARS) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace refusal event at index ${i} reason must be a string <= ${MAX_REFUSAL_REASON_CHARS} UTF-16 code units`,
        );
      }
      if (typeof ev.timestamp !== "string" || !isValidIso8601Timestamp(ev.timestamp)) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace refusal event at index ${i} timestamp must be a valid ISO-8601 string`,
        );
      }
      if (Object.prototype.hasOwnProperty.call(ev, "tool")) {
        if (
          typeof ev.tool !== "string" ||
          ev.tool.trim().length === 0 ||
          ev.tool.length > MAX_REFUSAL_TOOL_CHARS
        ) {
          throw new RiksuError(
            "TRACE_INTEGRITY_ERROR",
            `Trace refusal event at index ${i} tool must be a non-empty string <= ${MAX_REFUSAL_TOOL_CHARS} UTF-16 code units`,
          );
        }
      }
      refusalCount += 1;
      continue;
    }

    if (refusalCount > 0) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} cannot follow a terminal refusal event`,
      );
    }

    if (
      typeof ev.step !== "number" ||
      !Number.isSafeInteger(ev.step) ||
      ev.step < 1 ||
      ev.step <= prevStep
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} step must be a strictly ascending positive safe integer`,
      );
    }
    prevStep = ev.step;
    if (ev.kind === "mcp") {
      if (typeof ev.toolName !== "string" || ev.toolName.length === 0) {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace mcp event at index ${i} must include non-empty toolName`,
        );
      }
      if (ev.riskTier !== "read" && ev.riskTier !== "write" && ev.riskTier !== "destructive") {
        throw new RiksuError(
          "TRACE_INTEGRITY_ERROR",
          `Trace mcp event at index ${i} riskTier must be "read", "write", or "destructive"`,
        );
      }
    } else if (ev.kind !== "llm") {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} has unknown kind "${String(ev.kind)}" (expected "llm" or "mcp")`,
      );
    }
  }

  if (trace.outcome === "refused") {
    if (trace.events.length === 0 || refusalCount !== 1) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        'Trace with outcome "refused" must be non-empty and end with exactly one refusal event',
      );
    }
  } else if (refusalCount !== 0) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      'Trace with outcome "completed" or omitted outcome must contain zero refusal events',
    );
  }

  if (typeof trace.integritySha256 !== "string" || !HEX_64_RE.test(trace.integritySha256)) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Trace is missing required integritySha256 field",
    );
  }

  const canonicalRoot = buildRootIntegrityPreimage(trace, pinnedSourceSha256);
  const expectedRootDigest = createHash("sha256").update(canonicalRoot, "utf8").digest();
  const providedRootDigest = Buffer.from(trace.integritySha256.toLowerCase(), "hex");
  if (
    providedRootDigest.length !== expectedRootDigest.length ||
    !timingSafeEqual(providedRootDigest, expectedRootDigest)
  ) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Trace failed top-level integritySha256 verification",
    );
  }

  let signed = false;
  if (options.signingKey !== undefined) {
    const keyBuf = normalizeSigningKey(options.signingKey);
    if (keyBuf.length === 0) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Trace signing key must not be empty",
      );
    }
    if (
      typeof trace.integrityHmacSha256 !== "string" ||
      !HEX_64_RE.test(trace.integrityHmacSha256)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Unsigned trace rejected: --signing-key requires valid integrityHmacSha256",
      );
    }
    const expectedHmacDigest = createHmac("sha256", keyBuf)
      .update(canonicalRoot, "utf8")
      .digest();
    const providedHmacDigest = Buffer.from(trace.integrityHmacSha256.toLowerCase(), "hex");
    if (
      providedHmacDigest.length !== expectedHmacDigest.length ||
      !timingSafeEqual(providedHmacDigest, expectedHmacDigest)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Trace failed integrityHmacSha256 signature verification",
      );
    }
    signed = true;
  } else if (trace.integrityHmacSha256 !== undefined) {
    if (
      typeof trace.integrityHmacSha256 !== "string" ||
      !HEX_64_RE.test(trace.integrityHmacSha256)
    ) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Trace integrityHmacSha256 must be a 64-character hex string",
      );
    }
    signed = true;
  }

  if (pinnedSourceSha256 === undefined) {
    if (options.requirePolicyPin === true) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Unpinned legacy trace rejected: requirePolicyPin requires a valid sourceSha256 header",
      );
    }
    if (expectedSourceSha256 !== undefined || attestSourceSha256 !== undefined) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        "Unpinned trace is missing sourceSha256 required for policy verification",
      );
    }
    return {
      policyPinned: false,
      sourceSha256: null,
      legacyUnpinned: true,
      signed,
    };
  }

  const actualSourceBuf = Buffer.from(pinnedSourceSha256, "hex");
  if (expectedSourceSha256 !== undefined) {
    const expBuf = Buffer.from(expectedSourceSha256, "hex");
    if (actualSourceBuf.length !== expBuf.length || !timingSafeEqual(actualSourceBuf, expBuf)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace policy sourceSha256 mismatch (expected ${expectedSourceSha256}, got ${pinnedSourceSha256})`,
      );
    }
  }
  if (attestSourceSha256 !== undefined) {
    const attBuf = Buffer.from(attestSourceSha256, "hex");
    if (actualSourceBuf.length !== attBuf.length || !timingSafeEqual(actualSourceBuf, attBuf)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace attestation sourceSha256 mismatch (expected ${attestSourceSha256}, got ${pinnedSourceSha256})`,
      );
    }
  }

  return {
    policyPinned: true,
    sourceSha256: pinnedSourceSha256,
    legacyUnpinned: false,
    signed,
  };
}

export interface TraceRecorderOptions {
  agentName?: string;
  model?: string;
  sourceSha256?: string;
  signingKey?: string | Uint8Array;
  signingKeyId?: string;
}

/**
 * Records `.rktrace` JSON cassettes capturing prompts, LLM responses, MCP calls,
 * and `BudgetSnapshot` state while automatically redacting `Secret<T>`, scrubbing
 * credential prefixes, safely formatting `Untrusted<T>`, and computing a SHA-256
 * hash chain (+ optional `sourceSha256` policy pin and HMAC-SHA256 signature).
 */
export class TraceRecorder {
  readonly agentName: string;
  readonly model: string;
  readonly recordedAt: string;
  private readonly events: TraceEvent[] = [];
  private outcome: TraceOutcome = "completed";
  #sourceSha256?: string;
  #redactedSecrets: string[] = [];
  #signingKey?: Buffer;
  #signingKeyId?: string;

  constructor(options: TraceRecorderOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.model = options.model ?? "fast";
    this.recordedAt = new Date().toISOString();
    if (options.sourceSha256 !== undefined) {
      this.setSourceSha256(options.sourceSha256);
    }
    if (options.signingKey !== undefined) {
      const buf = normalizeSigningKey(options.signingKey);
      if (buf.length === 0) {
        throw new RiksuError("INVALID_SIGNING_KEY", "TraceRecorder signingKey must not be empty");
      }
      this.#signingKey = buf;
      this.#signingKeyId = options.signingKeyId;
      if (typeof options.signingKey === "string" && options.signingKey.length >= 6) {
        this.addRedactedSecrets([options.signingKey]);
      }
    }
  }

  getSourceSha256(): string | undefined {
    return this.#sourceSha256;
  }

  setSourceSha256(hash: string): void {
    if (typeof hash !== "string" || !LOWER_HEX_64_RE.test(hash)) {
      throw new RiksuError(
        "INVALID_SOURCE_SHA256",
        "TraceRecorder sourceSha256 must be a 64-character lowercase hex string",
      );
    }
    if (this.#sourceSha256 !== undefined && this.#sourceSha256 !== hash) {
      throw new RiksuError(
        "POLICY_HASH_MISMATCH",
        `Cannot rebind TraceRecorder sourceSha256 from ${this.#sourceSha256} to ${hash}`,
      );
    }
    this.#sourceSha256 = hash;
  }

  /** Registers additional sensitive literal strings (e.g. header tokens) to scrub from recorded events. */
  addRedactedSecrets(values: readonly string[]): void {
    const merged = new Set(this.#redactedSecrets);
    for (const v of values) {
      if (typeof v === "string" && v.length >= 6) {
        merged.add(v);
      }
    }
    this.#redactedSecrets = Array.from(merged).sort((a, b) => b.length - a.length);
  }

  recordLlm(entry: Omit<LlmTraceEvent, "step" | "kind" | "timestamp">): LlmTraceEvent {
    if (this.outcome === "refused") {
      throw new RiksuError(
        "TRACE_ALREADY_REFUSED",
        "Cannot record trace events after a terminal refusal event",
      );
    }
    const secrets = this.#redactedSecrets;
    const event: LlmTraceEvent = {
      step: this.events.length + 1,
      kind: "llm",
      timestamp: new Date().toISOString(),
      model: entry.model,
      tier: entry.tier,
      escalatedFrom: entry.escalatedFrom ? [...entry.escalatedFrom] : undefined,
      prompt: scrubSecretStrings(entry.prompt, secrets),
      systemPrompt:
        entry.systemPrompt !== undefined
          ? scrubSecretStrings(entry.systemPrompt, secrets)
          : undefined,
      response: scrubSecretStrings(entry.response, secrets),
      costUsd: entry.costUsd,
      budgetAfter: entry.budgetAfter ? { ...entry.budgetAfter } : undefined,
    };
    this.events.push(event);
    return event;
  }

  /** Updates the most recent LLM event's `budgetAfter` before `toTrace()` finalizes integrity hashes. */
  updateLastLlmBudget(snapshot: BudgetSnapshot): void {
    for (let i = this.events.length - 1; i >= 0; i -= 1) {
      const ev = this.events[i];
      if (ev && !isRefusalTraceEvent(ev) && ev.kind === "llm") {
        ev.budgetAfter = { ...snapshot };
        return;
      }
    }
  }

  recordMcp(entry: Omit<McpTraceEvent, "step" | "kind" | "timestamp">): McpTraceEvent {
    if (this.outcome === "refused") {
      throw new RiksuError(
        "TRACE_ALREADY_REFUSED",
        "Cannot record trace events after a terminal refusal event",
      );
    }
    const secrets = this.#redactedSecrets;
    const event: McpTraceEvent = {
      step: this.events.length + 1,
      kind: "mcp",
      timestamp: new Date().toISOString(),
      serverUrl: scrubSecretStrings(entry.serverUrl, secrets),
      toolName: entry.toolName,
      riskTier: entry.riskTier,
      args: scrubSecretsDeep(redactTraceValue(entry.args, secrets), secrets) as Record<
        string,
        unknown
      >,
      result: scrubSecretsDeep(redactTraceValue(entry.result, secrets), secrets),
      costUsd: entry.costUsd,
      budgetAfter: entry.budgetAfter ? { ...entry.budgetAfter } : undefined,
    };
    this.events.push(event);
    return event;
  }

  recordRefusal(entry: {
    code: string;
    phase: RefusalPhase;
    reason: string;
    tool?: string;
    timestamp?: string;
  }): RefusalTraceEvent {
    if (this.outcome === "refused") {
      throw new RiksuError(
        "TRACE_ALREADY_REFUSED",
        "Cannot record trace events after a terminal refusal event",
      );
    }
    if (!REFUSAL_PHASE_SET.has(entry.phase)) {
      throw new RiksuError(
        "INVALID_REFUSAL_EVENT",
        `Invalid refusal phase "${String(entry.phase)}"`,
      );
    }
    const secrets = this.#redactedSecrets;
    const code = sanitizeRefusalText(entry.code, secrets, MAX_REFUSAL_CODE_CHARS, "");
    if (!code) {
      throw new RiksuError("INVALID_REFUSAL_EVENT", "Refusal event code must not be empty");
    }
    const reason = sanitizeRefusalText(entry.reason, secrets, MAX_REFUSAL_REASON_CHARS, "...[truncated]");
    const timestamp = entry.timestamp ?? new Date().toISOString();
    if (!isValidIso8601Timestamp(timestamp)) {
      throw new RiksuError(
        "INVALID_REFUSAL_EVENT",
        `Refusal event timestamp must be a valid ISO-8601 string, got "${timestamp}"`,
      );
    }
    const cleanTool =
      entry.tool !== undefined
        ? sanitizeRefusalText(entry.tool, secrets, MAX_REFUSAL_TOOL_CHARS, "")
        : "";
    const event: RefusalTraceEvent = {
      type: "refusal",
      code,
      phase: entry.phase,
      reason,
      timestamp,
      ...(cleanTool.length > 0 ? { tool: cleanTool } : {}),
    };
    this.events.push(event);
    this.outcome = "refused";
    return event;
  }

  getEvents(): readonly TraceEvent[] {
    return finalizeChainedEvents(this.events, this.#sourceSha256);
  }

  toTrace(): RiksuTrace {
    const chainedEvents = finalizeChainedEvents(this.events, this.#sourceSha256);
    const base: RiksuTrace = {
      traceVersion: 1,
      agentName: this.agentName,
      model: this.model,
      recordedAt: this.recordedAt,
      ...(this.#sourceSha256 !== undefined ? { sourceSha256: this.#sourceSha256 } : {}),
      outcome: this.outcome,
      events: chainedEvents,
      ...(this.#signingKey && this.#signingKeyId !== undefined
        ? { integrityKeyId: this.#signingKeyId }
        : {}),
    };
    const canonicalRoot = buildRootIntegrityPreimage(base, this.#sourceSha256);
    const integritySha256 = createHash("sha256")
      .update(canonicalRoot, "utf8")
      .digest("hex");
    if (this.#signingKey) {
      const integrityHmacSha256 = createHmac("sha256", this.#signingKey)
        .update(canonicalRoot, "utf8")
        .digest("hex");
      return {
        ...base,
        integritySha256,
        integrityHmacSha256,
      };
    }
    return {
      ...base,
      integritySha256,
    };
  }

  toJSON(pretty = true): string {
    return JSON.stringify(this.toTrace(), null, pretty ? 2 : undefined);
  }

  async saveToFile(filePath: string): Promise<void> {
    const dir = path.dirname(filePath);
    if (dir && dir !== ".") {
      await mkdir(dir, { recursive: true });
    }
    await writeFile(filePath, `${this.toJSON(true)}\n`, "utf8");
  }
}

export interface ParseTraceOptions extends VerifyTraceIntegrityOptions {
  verifyIntegrity?: boolean;
}

/** Parses, validates structure, and verifies integrity hashes/signatures of a `.rktrace` JSON string. */
export function parseTrace(raw: string, options: ParseTraceOptions = {}): RiksuTrace {
  const clean = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  let parsed: Partial<RiksuTrace> | null;
  try {
    parsed = safeJsonParseStrict(clean) as Partial<RiksuTrace> | null;
  } catch (err) {
    if (
      err instanceof RiksuError &&
      (err.code === "DUPLICATE_JSON_KEY" ||
        err.code === "FORBIDDEN_JSON_KEY" ||
        err.code === "JSON_MAX_DEPTH_EXCEEDED")
    ) {
      throw new RiksuError("TRACE_INTEGRITY_ERROR", err.message, err);
    }
    throw err;
  }
  assertNoLoneSurrogatesDeep(parsed);
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    parsed.traceVersion !== 1 ||
    !Array.isArray(parsed.events)
  ) {
    throw new RiksuError(
      "INVALID_TRACE",
      "Invalid .rktrace cassette: expected traceVersion === 1, agentName, and events array",
    );
  }
  if (typeof parsed.agentName !== "string" || parsed.agentName.trim().length === 0) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Trace agentName must be a non-empty string",
    );
  }
  const trace = parsed as RiksuTrace;
  if (options.verifyIntegrity !== false) {
    verifyTraceIntegrity(trace, {
      signingKey: options.signingKey,
      expectedSourceSha256: options.expectedSourceSha256,
      attestPath: options.attestPath,
      attestJson: options.attestJson,
      requirePolicyPin: options.requirePolicyPin,
    });
  }
  return trace;
}

/**
 * Time-travel replay runner for `.rktrace` cassettes:
 * - Replays steps `< fromStep` from cache in milliseconds with `$0` API cost.
 * - Executes steps `>= fromStep` live, or safely mocks `@destructive` / `@write`
 *   MCP calls when `dryRun: true`.
 */
export class ReplayRunner {
  readonly trace: RiksuTrace;
  readonly fromStep: number;
  readonly dryRun: boolean;
  readonly dryRunMockedCalls: DryRunMockedCall[] = [];
  private readonly liveLlm?: LlmProvider;
  private readonly dryRunMockResult?: ReplayRunnerOptions["dryRunMockResult"];

  constructor(trace: RiksuTrace, options: ReplayRunnerOptions = {}) {
    const fromStep = options.fromStep ?? 1;
    if (!Number.isInteger(fromStep) || fromStep < 1) {
      throw new RiksuError("INVALID_REPLAY_STEP", `fromStep must be an integer >= 1, got ${fromStep}`);
    }
    this.trace = trace;
    this.fromStep = fromStep;
    this.dryRun = options.dryRun ?? false;
    this.liveLlm = options.liveLlm;
    this.dryRunMockResult = options.dryRunMockResult;
  }

  static async fromFile(filePath: string, options: ReplayRunnerOptions = {}): Promise<ReplayRunner> {
    const raw = await readFile(filePath, "utf8");
    return new ReplayRunner(
      parseTrace(raw, {
        signingKey: options.signingKey,
        expectedSourceSha256: options.expectedSourceSha256,
        attestPath: options.attestPath,
        attestJson: options.attestJson,
        requirePolicyPin: options.requirePolicyPin,
      }),
      options,
    );
  }

  /**
   * Builds a `RiksuRuntime` bound to this cassette for re-running compiled agents
   * from `fromStep` while serving steps `1..fromStep-1` from cache at `$0` cost.
   */
  createRuntime(overrides: Omit<RiksuRuntimeOptions, "mcpBeforeCall"> = {}): RiksuRuntime {
    let cursor = 1;
    const traceEvents = this.trace.events;
    const fromStep = this.fromStep;
    const dryRun = this.dryRun;
    const mockedCalls = this.dryRunMockedCalls;
    const dryRunMockResult = this.dryRunMockResult;
    const liveLlm = this.liveLlm ?? overrides.llm;

    const traceModel = this.trace.model;
    const replayLlm: CascadeCapableProvider = {
      name: liveLlm ? `replay(${liveLlm.name})` : "replay-cache",
      bindBudget: (budget: BudgetGuard) => {
        if (liveLlm && isCascadeLlmProvider(liveLlm)) {
          liveLlm.bindBudget?.(budget);
        }
      },
      setTraceObserver: (observer: CascadeTraceObserver | undefined) => {
        if (liveLlm && isCascadeLlmProvider(liveLlm)) {
          liveLlm.setTraceObserver?.(observer);
        }
      },
      complete: async (request: LlmRequest): Promise<LlmResponse> => {
        const step = cursor;
        const cached = traceEvents.find(
          (ev): ev is LlmTraceEvent | McpTraceEvent => !isRefusalTraceEvent(ev) && ev.step === step,
        );
        cursor += 1;

        if (step < fromStep && cached && cached.kind === "llm") {
          return {
            content: cached.response,
            costUsd: 0,
            tier: cached.tier,
            model: cached.model,
            escalatedFrom: cached.escalatedFrom,
          };
        }

        if (liveLlm) {
          return liveLlm.complete(request);
        }

        if (cached && cached.kind === "llm") {
          const cachedCost =
            typeof cached.costUsd === "number" && Number.isFinite(cached.costUsd)
              ? cached.costUsd
              : 0;
          return {
            content: cached.response,
            costUsd: dryRun ? 0 : cachedCost,
            tier: cached.tier,
            model: cached.model,
            escalatedFrom: cached.escalatedFrom,
          };
        }

        throw new RiksuError(
          "REPLAY_LLM_MISSING",
          `No live LLM provider configured for replay step ${step}`,
        );
      },
      executeWithValidation: async <T>(
        opts: CascadeExecutionOptions<T>,
      ): Promise<CascadeExecutionResult<T>> => {
        const step = cursor;
        const cached = traceEvents.find(
          (ev): ev is LlmTraceEvent | McpTraceEvent => !isRefusalTraceEvent(ev) && ev.step === step,
        );
        cursor += 1;

        if (step < fromStep && cached && cached.kind === "llm") {
          opts.budget?.recordStep(0, opts.label ?? `replay:cached_step_${step}`);
          const check = validateJsonAgainstSchema(cached.response, opts.schema);
          if (!check.ok) {
            throw new SchemaValidationError(
              `Cached trace step ${step} failed schema validation: ${check.errorSummary}`,
              {
                attempts: 1,
                lastRawOutput: cached.response,
                zodError: check.zodError,
                parseError: check.parseError,
              },
            );
          }
          return {
            data: check.data,
            rawContent: cached.response,
            tier: cached.tier ?? "cached",
            model: cached.model,
            costUsd: 0,
            escalatedFrom: cached.escalatedFrom ?? [],
          };
        }

        if (liveLlm) {
          if (isCascadeLlmProvider(liveLlm)) {
            return liveLlm.executeWithValidation(opts);
          }
          const data = await promptWithSchema<T>({
            prompt: opts.prompt,
            schema: opts.schema,
            systemPrompt: opts.systemPrompt,
            maxRetries: opts.maxRetriesPerTier,
            maxOutputTokens: opts.maxOutputTokens,
            label: opts.label,
            llm: liveLlm,
            budget: opts.budget,
            model: traceModel,
          });
          return {
            data,
            rawContent: JSON.stringify(data),
            tier: "live",
            model: traceModel,
            costUsd: 0,
            escalatedFrom: [],
          };
        }

        if (cached && cached.kind === "llm") {
          const cachedCost =
            typeof cached.costUsd === "number" && Number.isFinite(cached.costUsd)
              ? cached.costUsd
              : 0;
          const cost = dryRun ? 0 : cachedCost;
          opts.budget?.recordStep(cost, opts.label ?? `replay:step_${step}`);
          const check = validateJsonAgainstSchema(cached.response, opts.schema);
          if (!check.ok) {
            throw new SchemaValidationError(
              `Cached trace step ${step} failed schema validation: ${check.errorSummary}`,
              {
                attempts: 1,
                lastRawOutput: cached.response,
                zodError: check.zodError,
                parseError: check.parseError,
              },
            );
          }
          return {
            data: check.data,
            rawContent: cached.response,
            tier: cached.tier ?? "cached",
            model: cached.model,
            costUsd: cost,
            escalatedFrom: cached.escalatedFrom ?? [],
          };
        }

        throw new RiksuError(
          "REPLAY_LLM_MISSING",
          `No live LLM provider configured for replay step ${step}`,
        );
      },
    };

    const mcpBeforeCall: McpBeforeCallHook = async ({ serverUrl, toolName, riskTier, args }) => {
      const step = cursor;
      const cached = traceEvents.find(
        (ev): ev is LlmTraceEvent | McpTraceEvent => !isRefusalTraceEvent(ev) && ev.step === step,
      );
      cursor += 1;

      if (step < fromStep && cached && cached.kind === "mcp" && cached.toolName === toolName) {
        return {
          handled: true,
          result: cached.result,
          costUsd: 0,
        };
      }

      if (dryRun && (riskTier === "destructive" || riskTier === "write")) {
        mockedCalls.push({ step, serverUrl, toolName, riskTier, args: { ...args } });
        const result = dryRunMockResult
          ? dryRunMockResult({ step, serverUrl, toolName, riskTier, args })
          : riskTier === "destructive"
            ? true
            : { ok: true, dryRunMocked: true, toolName, riskTier };
        return {
          handled: true,
          result,
          costUsd: 0,
        };
      }

      return { handled: false };
    };

    return new RiksuRuntime({
      agentName: this.trace.agentName,
      model: this.trace.model,
      ...overrides,
      llm: replayLlm,
      mcpBeforeCall,
    });
  }

  /**
   * Executes a self-contained replay pass over every event in the loaded `.rktrace`
   * cassette (used by `riksu replay` CLI and offline diagnostics).
   */
  async runCassette(liveHandlers: Record<string, McpToolHandler> = {}): Promise<ReplayCassetteResult> {
    const startMs = Date.now();
    let cachedSteps = 0;
    let activeSteps = 0;
    let totalApiCostUsd = 0;
    let refusal: RefusalTraceEvent | undefined;
    this.dryRunMockedCalls.length = 0;

    for (const ev of this.trace.events) {
      if (isRefusalTraceEvent(ev)) {
        refusal = ev;
        continue;
      }
      if (ev.step < this.fromStep) {
        cachedSteps += 1;
        continue;
      }

      activeSteps += 1;
      if (ev.kind === "llm") {
        if (this.liveLlm) {
          const resp = await this.liveLlm.complete({
            prompt: ev.prompt,
            model: ev.model,
            systemPrompt: ev.systemPrompt,
            attempt: 1,
          });
          totalApiCostUsd +=
            typeof resp.costUsd === "number" && Number.isFinite(resp.costUsd) ? resp.costUsd : 0;
        }
      } else if (ev.kind === "mcp") {
        if (this.dryRun && (ev.riskTier === "destructive" || ev.riskTier === "write")) {
          this.dryRunMockedCalls.push({
            step: ev.step,
            serverUrl: ev.serverUrl,
            toolName: ev.toolName,
            riskTier: ev.riskTier,
            args: { ...ev.args },
          });
        } else {
          const handler = Object.prototype.hasOwnProperty.call(liveHandlers, ev.toolName)
            ? liveHandlers[ev.toolName]
            : undefined;
          if (handler) {
            await handler(ev.args, {
              serverUrl: ev.serverUrl,
              toolName: ev.toolName,
              riskTier: ev.riskTier,
            });
          }
          totalApiCostUsd +=
            typeof ev.costUsd === "number" && Number.isFinite(ev.costUsd) ? ev.costUsd : 0;
        }
      }
    }

    return {
      agentName: this.trace.agentName,
      fromStep: this.fromStep,
      dryRun: this.dryRun,
      totalEvents: this.trace.events.length,
      cachedSteps,
      activeSteps,
      dryRunMockedCalls: [...this.dryRunMockedCalls],
      totalApiCostUsd,
      durationMs: Date.now() - startMs,
      ...(this.trace.outcome !== undefined ? { outcome: this.trace.outcome } : {}),
      ...(refusal ? { refusal } : {}),
    };
  }
}
