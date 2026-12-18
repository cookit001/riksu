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
import type { McpBeforeCallHook, McpToolHandler, RiskTier } from "./mcp.js";
import { scrubSecretStrings, scrubSecretsDeep } from "./mcp.js";
import { promptWithSchema, validateJsonAgainstSchema } from "./prompt.js";
import { RiksuRuntime, type RiksuRuntimeOptions } from "./runtime.js";
import { isSecret } from "./security.js";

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
}

export type TraceEvent = LlmTraceEvent | McpTraceEvent;

export interface RiksuTrace {
  traceVersion: number;
  agentName: string;
  model: string;
  recordedAt: string;
  events: TraceEvent[];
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

function redactTraceValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (isSecret(value)) {
    return "[REDACTED]";
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => redactTraceValue(item, seen));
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
      out[k] = redactTraceValue(v, seen);
    }
    seen.delete(value);
    return out;
  }
  return value;
}

export interface TraceRecorderOptions {
  agentName?: string;
  model?: string;
}

/**
 * Records `.rktrace` JSON cassettes capturing prompts, LLM responses, MCP calls,
 * and `BudgetSnapshot` state while automatically redacting any `Secret<T>`.
 */
export class TraceRecorder {
  readonly agentName: string;
  readonly model: string;
  readonly recordedAt: string;
  private readonly events: TraceEvent[] = [];
  #redactedSecrets: string[] = [];

  constructor(options: TraceRecorderOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.model = options.model ?? "fast";
    this.recordedAt = new Date().toISOString();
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

  recordMcp(entry: Omit<McpTraceEvent, "step" | "kind" | "timestamp">): McpTraceEvent {
    const secrets = this.#redactedSecrets;
    const event: McpTraceEvent = {
      step: this.events.length + 1,
      kind: "mcp",
      timestamp: new Date().toISOString(),
      serverUrl: scrubSecretStrings(entry.serverUrl, secrets),
      toolName: entry.toolName,
      riskTier: entry.riskTier,
      args: scrubSecretsDeep(redactTraceValue(entry.args), secrets) as Record<string, unknown>,
      result: scrubSecretsDeep(redactTraceValue(entry.result), secrets),
      costUsd: entry.costUsd,
      budgetAfter: entry.budgetAfter ? { ...entry.budgetAfter } : undefined,
    };
    this.events.push(event);
    return event;
  }

  getEvents(): readonly TraceEvent[] {
    return this.events;
  }

  toTrace(): RiksuTrace {
    return {
      traceVersion: 1,
      agentName: this.agentName,
      model: this.model,
      recordedAt: this.recordedAt,
      events: [...this.events],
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

/** Parses and validates a `.rktrace` JSON string. */
export function parseTrace(raw: string): RiksuTrace {
  const clean = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  const parsed = JSON.parse(clean) as Partial<RiksuTrace> | null;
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
  return parsed as RiksuTrace;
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
    return new ReplayRunner(parseTrace(raw), options);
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
          const handler = liveHandlers[ev.toolName];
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
