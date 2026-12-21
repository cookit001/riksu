import { createHash, createHmac, timingSafeEqual } from "node:crypto";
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
} from "./security.js";

export const TRACE_GENESIS_HASH = "0".repeat(64);
const HEX_64_RE = /^[0-9a-fA-F]{64}$/;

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

export type TraceEvent = LlmTraceEvent | McpTraceEvent;

export interface RiksuTrace {
  traceVersion: number;
  agentName: string;
  model: string;
  recordedAt: string;
  events: TraceEvent[];
  integrityKeyId?: string;
  integritySha256?: string;
  integrityHmacSha256?: string;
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

function finalizeChainedEvents(rawEvents: readonly TraceEvent[]): TraceEvent[] {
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
      .update(canonicalJson(withoutHashes), "utf8")
      .digest("hex");
    prevHash = eventSha256;
    return {
      ...withoutHashes,
      eventSha256,
    } as unknown as TraceEvent;
  });
}

function buildRootForIntegrityHash(trace: RiksuTrace): Record<string, unknown> {
  // Exclude ONLY `integritySha256` and `integrityHmacSha256` so `integrityKeyId`
  // (when present) is cryptographically bound into both digests.
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(trace as unknown as Record<string, unknown>)) {
    if (k === "integritySha256" || k === "integrityHmacSha256" || v === undefined) {
      continue;
    }
    out[k] = v;
  }
  return out;
}

function normalizeSigningKey(key: string | Uint8Array): Buffer {
  return typeof key === "string" ? Buffer.from(key, "utf8") : Buffer.from(key);
}

/**
 * Verifies the per-event SHA-256 hash chain, top-level `integritySha256` (including
 * `integrityKeyId` when present), and optional HMAC-SHA256 signature on a `.rktrace` object.
 * Fails closed (`TRACE_INTEGRITY_ERROR`) if integrity fields are missing, tampered, truncated,
 * or if `signingKey` is supplied against an unsigned trace.
 */
export function verifyTraceIntegrity(
  trace: RiksuTrace,
  options: { signingKey?: string | Uint8Array } = {},
): void {
  if (!Array.isArray(trace.events)) {
    throw new RiksuError("TRACE_INTEGRITY_ERROR", "Trace is missing events array");
  }

  let expectedPrev = TRACE_GENESIS_HASH;
  let prevStep = 0;
  for (let i = 0; i < trace.events.length; i += 1) {
    const ev = trace.events[i] as unknown as Record<string, unknown> | null;
    if (ev === null || typeof ev !== "object" || Array.isArray(ev)) {
      throw new RiksuError(
        "TRACE_INTEGRITY_ERROR",
        `Trace event at index ${i} must be a JSON object`,
      );
    }
    // Structural parity with Rust compiler/src/replay.rs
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
      .update(canonicalJson(evWithoutHash), "utf8")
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
  }

  if (typeof trace.integritySha256 !== "string" || !HEX_64_RE.test(trace.integritySha256)) {
    throw new RiksuError(
      "TRACE_INTEGRITY_ERROR",
      "Trace is missing required integritySha256 field",
    );
  }

  const canonicalRoot = canonicalJson(buildRootForIntegrityHash(trace));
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
  }
}

export interface TraceRecorderOptions {
  agentName?: string;
  model?: string;
  signingKey?: string | Uint8Array;
  signingKeyId?: string;
}

/**
 * Records `.rktrace` JSON cassettes capturing prompts, LLM responses, MCP calls,
 * and `BudgetSnapshot` state while automatically redacting `Secret<T>`, scrubbing
 * credential prefixes, safely formatting `Untrusted<T>`, and computing a SHA-256
 * hash chain (+ optional HMAC-SHA256 signature).
 */
export class TraceRecorder {
  readonly agentName: string;
  readonly model: string;
  readonly recordedAt: string;
  private readonly events: TraceEvent[] = [];
  #redactedSecrets: string[] = [];
  #signingKey?: Buffer;
  #signingKeyId?: string;

  constructor(options: TraceRecorderOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.model = options.model ?? "fast";
    this.recordedAt = new Date().toISOString();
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
      if (ev && ev.kind === "llm") {
        ev.budgetAfter = { ...snapshot };
        return;
      }
    }
  }

  recordMcp(entry: Omit<McpTraceEvent, "step" | "kind" | "timestamp">): McpTraceEvent {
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

  getEvents(): readonly TraceEvent[] {
    return finalizeChainedEvents(this.events);
  }

  toTrace(): RiksuTrace {
    const chainedEvents = finalizeChainedEvents(this.events);
    const base: RiksuTrace = {
      traceVersion: 1,
      agentName: this.agentName,
      model: this.model,
      recordedAt: this.recordedAt,
      events: chainedEvents,
      ...(this.#signingKey && this.#signingKeyId !== undefined
        ? { integrityKeyId: this.#signingKeyId }
        : {}),
    };
    const canonicalRoot = canonicalJson(buildRootForIntegrityHash(base));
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

export interface ParseTraceOptions {
  signingKey?: string | Uint8Array;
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
  if (
    parsed === null ||
    typeof parsed !== "object" ||
    Array.isArray(parsed) ||
    parsed.traceVersion !== 1 ||
    typeof parsed.agentName !== "string" ||
    !Array.isArray(parsed.events)
  ) {
    throw new RiksuError(
      "INVALID_TRACE",
      "Invalid .rktrace cassette: expected traceVersion === 1, agentName, and events array",
    );
  }
  const trace = parsed as RiksuTrace;
  if (options.verifyIntegrity !== false) {
    verifyTraceIntegrity(trace, { signingKey: options.signingKey });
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
    return new ReplayRunner(parseTrace(raw, { signingKey: options.signingKey }), options);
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
        const cached = traceEvents.find((ev) => ev.step === step);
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
        const cached = traceEvents.find((ev) => ev.step === step);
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
      const cached = traceEvents.find((ev) => ev.step === step);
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
    this.dryRunMockedCalls.length = 0;

    for (const ev of this.trace.events) {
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
    };
  }
}
