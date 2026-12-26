import type { z } from "zod";
import {
  ApprovalManager,
  redactSecretsDeep,
  sanitizeApprovalPrompt,
  type ApprovalCheckpoint,
  type ApprovalDecision,
  type ApprovalOutcome,
  type ApprovalResolver,
  type CheckpointStore,
  type PauseForApprovalOptions,
} from "./approval.js";
import type { Untrusted } from "./security.js";
import { BudgetGuard } from "./budget.js";
import { RiksuError } from "./errors.js";
import {
  MockLlmProvider,
  isCascadeLlmProvider,
  type CascadeCapableProvider,
  type LlmProvider,
} from "./llm.js";
import {
  McpClient,
  createMcpClient,
  extractSensitiveHeaderValues,
  scrubSecretsDeep,
  type McpBeforeCallHook,
  type McpClientOptions,
  type McpLockfile,
} from "./mcp.js";
import {
  promptWithSchema,
  type PromptCallOptions,
  type PromptRequest,
} from "./prompt.js";
import type { TraceRecorder } from "./trace.js";

export interface RiksuRuntimeOptions {
  agentName?: string;
  model?: string;
  sourceSha256?: string;
  budget?: BudgetGuard | { maxCost: number; maxSteps: number };
  llm?: LlmProvider;
  maxRetries?: number;
  checkpointStore?: CheckpointStore;
  onApprovalRequired?: ApprovalResolver;
  resumeCheckpointId?: string;
  logger?: (...args: unknown[]) => void;
  lockfile?: McpLockfile;
  timeoutMs?: number;
  headers?: Record<string, string>;
  redactedSecrets?: readonly string[];
  mockMode?: boolean;
  mockMcp?: boolean;
  traceRecorder?: TraceRecorder;
  mcpBeforeCall?: McpBeforeCallHook;
}

/**
 * Primary runtime facade imported by Riksu-compiled TypeScript agents.
 */
export class RiksuRuntime {
  readonly agentName: string;
  readonly model: string;
  readonly budget: BudgetGuard;
  readonly llm: LlmProvider;
  readonly approvals: ApprovalManager;
  private readonly defaultMaxRetries: number;
  private readonly resumeCheckpointId?: string;
  private readonly logger: (...args: unknown[]) => void;
  private readonly lockfile?: McpLockfile;
  private readonly timeoutMs?: number;
  readonly #headers?: Record<string, string>;
  readonly #redactedSecrets: string[];
  private readonly mockMode?: boolean;
  private readonly traceRecorder?: TraceRecorder;
  #sourceSha256?: string;
  private readonly mcpBeforeCall?: McpBeforeCallHook;
  private readonly mcpClients = new Map<string, McpClient>();

  constructor(options: RiksuRuntimeOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.model = options.model ?? "fast";
    this.budget =
      options.budget instanceof BudgetGuard
        ? options.budget
        : new BudgetGuard(options.budget?.maxCost ?? 1.0, options.budget?.maxSteps ?? 20);
    const baseLlm = options.llm ?? new MockLlmProvider();
    this.defaultMaxRetries = options.maxRetries ?? 3;
    this.resumeCheckpointId = options.resumeCheckpointId;
    this.logger = options.logger ?? ((...args: unknown[]) => console.log(...args));
    this.lockfile = options.lockfile;
    this.timeoutMs = options.timeoutMs;
    this.#headers = options.headers
      ? Object.assign(Object.create(null) as Record<string, string>, options.headers)
      : undefined;
    this.#redactedSecrets = extractSensitiveHeaderValues(
      this.#headers,
      options.redactedSecrets,
    );
    this.mockMode = options.mockMode ?? options.mockMcp;
    this.traceRecorder = options.traceRecorder;
    if (this.traceRecorder && this.#redactedSecrets.length > 0) {
      this.traceRecorder.addRedactedSecrets(this.#redactedSecrets);
    }
    if (options.sourceSha256 !== undefined) {
      this.bindPolicySourceSha256(options.sourceSha256);
    }
    this.mcpBeforeCall = options.mcpBeforeCall;
    if (isCascadeLlmProvider(baseLlm)) {
      baseLlm.bindBudget?.(this.budget);
      if (this.traceRecorder) {
        baseLlm.setTraceObserver?.((event) => {
          this.traceRecorder?.recordLlm({
            model: event.model,
            tier: event.tier,
            escalatedFrom: event.escalatedFrom,
            prompt: event.prompt,
            systemPrompt: event.systemPrompt,
            response: event.response,
            costUsd: event.costUsd,
            budgetAfter: event.budgetAfter ?? this.budget.snapshot(),
          });
        });
      }
      this.llm = baseLlm as CascadeCapableProvider;
    } else if (this.traceRecorder) {
      this.llm = {
        name: baseLlm.name,
        complete: async (request) => {
          const response = await baseLlm.complete(request);
          this.traceRecorder?.recordLlm({
            model: response.model ?? request.model,
            tier: response.tier,
            escalatedFrom: response.escalatedFrom,
            prompt: request.prompt,
            systemPrompt: request.systemPrompt,
            response: response.content,
            costUsd: response.costUsd,
            budgetAfter: this.budget.snapshot(),
          });
          return response;
        },
      };
    } else {
      this.llm = baseLlm;
    }
    this.approvals = new ApprovalManager({
      agentName: this.agentName,
      store: options.checkpointStore,
      onApprovalRequired: options.onApprovalRequired,
      redactedSecrets: this.#redactedSecrets,
    });
  }

  /**
   * Binds the canonical LF `.rk` policy `sourceSha256` (64 lowercase hex chars) to this
   * runtime and its attached `TraceRecorder`. Fails closed if rebound to a different hash.
   */
  bindPolicySourceSha256(sourceSha256: string): void {
    if (typeof sourceSha256 !== "string" || !/^[0-9a-f]{64}$/.test(sourceSha256)) {
      throw new RiksuError(
        "INVALID_SOURCE_SHA256",
        "Policy sourceSha256 must be a 64-character lowercase hex string",
      );
    }
    if (this.#sourceSha256 !== undefined && this.#sourceSha256 !== sourceSha256) {
      throw new RiksuError(
        "POLICY_HASH_MISMATCH",
        `Cannot rebind runtime sourceSha256 from ${this.#sourceSha256} to ${sourceSha256}`,
      );
    }
    this.#sourceSha256 = sourceSha256;
    this.traceRecorder?.setSourceSha256(sourceSha256);
  }

  /** Returns the bound canonical `.rk` policy `sourceSha256`, if any. */
  getPolicySourceSha256(): string | undefined {
    return this.#sourceSha256;
  }

  /** Executes a structured LLM prompt validated against `schema` with automatic retries. */
  prompt<T>(
    promptText: string,
    schema: z.ZodType<T>,
    options?: PromptCallOptions,
  ): Promise<T>;
  /** Executes a structured LLM prompt from an options object with automatic retries. */
  prompt<T>(request: PromptRequest<T>): Promise<T>;
  async prompt<T>(
    promptOrRequest: string | PromptRequest<T>,
    schema?: z.ZodType<T>,
    options: PromptCallOptions = {},
  ): Promise<T> {
    if (typeof promptOrRequest === "string") {
      if (!schema) {
        throw new TypeError("runtime.prompt(promptText, schema) requires a Zod schema");
      }
      try {
        return await promptWithSchema<T>({
          prompt: promptOrRequest,
          schema,
          llm: this.llm,
          budget: this.budget,
          model: options.model ?? this.model,
          systemPrompt: options.systemPrompt,
          maxRetries: options.maxRetries ?? this.defaultMaxRetries,
          label: options.label,
        });
      } finally {
        this.traceRecorder?.updateLastLlmBudget(this.budget.snapshot());
      }
    }

    try {
      return await promptWithSchema<T>({
        ...promptOrRequest,
        llm: this.llm,
        budget: this.budget,
        model: promptOrRequest.model ?? this.model,
        maxRetries: promptOrRequest.maxRetries ?? this.defaultMaxRetries,
      });
    } finally {
      this.traceRecorder?.updateLastLlmBudget(this.budget.snapshot());
    }
  }

  /**
   * Pauses agent execution at a `require_human` gate, serializing state and current
   * budget usage into a checkpoint.
   */
  async pauseForApproval(
    prompt: string | Untrusted<string>,
    state: Record<string, unknown> = {},
    options: PauseForApprovalOptions = {},
  ): Promise<ApprovalOutcome> {
    const safePrompt = sanitizeApprovalPrompt(prompt, this.#redactedSecrets);
    const redactedState = redactSecretsDeep(state, this.#redactedSecrets) as Record<string, unknown>;
    const serializedState: Record<string, unknown> = {
      ...redactedState,
      __budget: this.budget.toJSON(),
    };

    return this.approvals.pauseForApproval(safePrompt, serializedState, {
      ...options,
      redactedSecrets: this.#redactedSecrets,
      resumeCheckpointId: options.resumeCheckpointId ?? this.resumeCheckpointId,
    });
  }

  /** Approves or rejects a persisted `require_human` checkpoint by ID. */
  async resumeApproval(
    checkpointId: string,
    decision: ApprovalDecision,
  ): Promise<ApprovalCheckpoint> {
    return this.approvals.resume(checkpointId, decision);
  }

  /** Connects to (or retrieves and configures a cached) MCP client stub bound to this runtime's `BudgetGuard`. */
  connectMcp(
    serverUrl: string,
    options?: Omit<McpClientOptions, "budget"> & { budget?: BudgetGuard },
  ): McpClient {
    const mergedHeaders =
      this.#headers || options?.headers
        ? { ...(this.#headers ?? {}), ...(options?.headers ?? {}) }
        : undefined;
    const mergedSecrets = extractSensitiveHeaderValues(mergedHeaders, [
      ...this.#redactedSecrets,
      ...(options?.extraRedactedSecrets ?? []),
    ]);
    const mergedOptions: Omit<McpClientOptions, "budget"> & { budget?: BudgetGuard } = {
      ...options,
      lockfile: options?.lockfile ?? this.lockfile,
      timeoutMs: options?.timeoutMs ?? this.timeoutMs,
      headers: mergedHeaders,
      extraRedactedSecrets: mergedSecrets,
      mockMode: options?.mockMode ?? this.mockMode,
      beforeCall: options?.beforeCall ?? this.mcpBeforeCall,
      onCallComplete:
        options?.onCallComplete ??
        (this.traceRecorder
          ? (event) => {
              this.traceRecorder?.recordMcp({
                serverUrl: event.serverUrl,
                toolName: event.toolName,
                riskTier: event.riskTier,
                args: event.args,
                result: event.result,
                costUsd: event.costUsd,
                budgetAfter: event.budgetAfter,
              });
            }
          : undefined),
    };

    const existing = this.mcpClients.get(serverUrl);
    if (existing) {
      existing.configure(mergedOptions);
      return existing;
    }

    const client = createMcpClient(serverUrl, {
      ...mergedOptions,
      budget: options?.budget ?? this.budget,
    });
    this.mcpClients.set(serverUrl, client);
    return client;
  }

  /** Logs diagnostic values while automatically redacting any `Secret<T>` instances and sensitive header secrets. */
  log(...args: unknown[]): void {
    const safeArgs = args.map((arg) =>
      scrubSecretsDeep(redactSecretsDeep(arg, this.#redactedSecrets), this.#redactedSecrets),
    );
    this.logger(...safeArgs);
  }
}

/** Convenience factory creating a configured `RiksuRuntime` instance. */
export function createRuntime(options: RiksuRuntimeOptions = {}): RiksuRuntime {
  return new RiksuRuntime(options);
}
