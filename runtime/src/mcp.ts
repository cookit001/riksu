import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { z } from "zod";
import type { BudgetGuard, BudgetSnapshot } from "./budget.js";
import { McpToolError, RiksuError } from "./errors.js";
import { synthesizeFromSchema } from "./llm.js";

export type RiskTier = "read" | "write" | "destructive";

export interface McpToolDefinition {
  name: string;
  riskTier: RiskTier;
  description?: string;
  paramsSignature?: string;
  returnType?: string;
  inputSchema?: z.ZodTypeAny;
  outputSchema?: z.ZodTypeAny;
}

export interface McpLockedFunction {
  riskTier: RiskTier;
  params: string;
  returnType: string;
  description: string;
  sha256: string;
}

export interface McpLockedTool {
  serverUrl: string;
  sha256: string;
  functions: Record<string, McpLockedFunction>;
}

export interface McpLockfile {
  lockfileVersion: number;
  source?: string;
  tools: Record<string, McpLockedTool>;
}

/**
 * Builds the canonical signature string matching `riksu lock` in the Rust compiler.
 */
export function canonicalMcpFunctionSignature(
  serverUrl: string,
  fnName: string,
  riskTier: RiskTier,
  params = "",
  returnType = "void",
  description = "",
): string {
  return `v1|url=${serverUrl}|fn=${fnName}|tier=${riskTier}|params=${params}|ret=${returnType}|desc=${description}`;
}

/**
 * Computes the deterministic SHA-256 hex digest for an MCP tool function signature.
 */
export function computeMcpFunctionHash(
  serverUrl: string,
  fnName: string,
  riskTier: RiskTier,
  params = "",
  returnType = "void",
  description = "",
): string {
  const canonical = canonicalMcpFunctionSignature(
    serverUrl,
    fnName,
    riskTier,
    params,
    returnType,
    description,
  );
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/** Parses and validates a `riksu.lock` JSON string. */
export function parseMcpLockfile(raw: string): McpLockfile {
  const clean = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  const parsed = JSON.parse(clean) as Partial<McpLockfile>;
  if (parsed.lockfileVersion !== 1 || !parsed.tools || typeof parsed.tools !== "object") {
    throw new RiksuError("INVALID_LOCKFILE", "Invalid riksu.lock: expected lockfileVersion === 1 and tools map");
  }
  return parsed as McpLockfile;
}

/** Loads and validates a `riksu.lock` JSON file from disk. */
export async function loadMcpLockfile(filePath: string): Promise<McpLockfile> {
  const raw = await readFile(filePath, "utf8");
  return parseMcpLockfile(raw);
}

export interface McpCallContext {
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
}

export type McpToolHandler = (
  args: Record<string, unknown>,
  context: McpCallContext,
) => unknown | Promise<unknown>;

export interface McpCallRecord {
  serverUrl: string;
  toolName: string;
  args: Record<string, unknown>;
  riskTier: RiskTier;
  timestamp: string;
  result?: unknown;
}

export interface McpCompletedCallEvent {
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
  args: Record<string, unknown>;
  result: unknown;
  costUsd: number;
  budgetAfter?: BudgetSnapshot;
}

export type McpBeforeCallResult =
  | { handled: false }
  | { handled: true; result: unknown; costUsd?: number };

export type McpBeforeCallHook = (
  context: McpCallContext & { args: Record<string, unknown> },
) => McpBeforeCallResult | Promise<McpBeforeCallResult>;

export interface McpClientOptions {
  allowList?: string[];
  handlers?: Record<string, McpToolHandler>;
  definitions?: Record<string, Partial<McpToolDefinition>>;
  budget?: BudgetGuard;
  costPerCall?: number;
  lockfile?: McpLockfile;
  beforeCall?: McpBeforeCallHook;
  onCallComplete?: (event: McpCompletedCallEvent) => void;
}

export interface McpCallOptions<TResult = unknown> {
  riskTier?: RiskTier;
  outputSchema?: z.ZodType<TResult, z.ZodTypeDef, any>;
  costUsd?: number;
}

/**
 * Lightweight MCP client stub enforcing runtime tool allow-lists, `riksu.lock` SHA-256
 * verification, optional input/output Zod validation, budget metering, and trace hooks.
 */
export class McpClient {
  readonly serverUrl: string;
  private allowList: Set<string> | null;
  private readonly handlers = new Map<string, McpToolHandler>();
  private readonly definitions = new Map<string, McpToolDefinition>();
  private readonly budget?: BudgetGuard;
  private readonly costPerCall: number;
  private lockfile?: McpLockfile;
  private beforeCall?: McpBeforeCallHook;
  private onCallComplete?: (event: McpCompletedCallEvent) => void;
  private readonly callLog: McpCallRecord[] = [];

  constructor(serverUrl: string, options: McpClientOptions = {}) {
    this.serverUrl = serverUrl;
    this.allowList = options.allowList ? new Set(options.allowList) : null;
    this.budget = options.budget;
    this.costPerCall = options.costPerCall ?? 0;
    this.lockfile = options.lockfile;
    this.beforeCall = options.beforeCall;
    this.onCallComplete = options.onCallComplete;

    if (options.definitions) {
      for (const [name, def] of Object.entries(options.definitions)) {
        this.definitions.set(name, {
          name,
          riskTier: def.riskTier ?? "read",
          description: def.description,
          paramsSignature: def.paramsSignature,
          returnType: def.returnType,
          inputSchema: def.inputSchema,
          outputSchema: def.outputSchema,
        });
      }
    }

    if (options.handlers) {
      for (const [name, handler] of Object.entries(options.handlers)) {
        this.handlers.set(name, handler);
      }
    }
  }

  /** Registers or overrides a local handler (and optional definition) for an MCP tool. */
  registerTool(
    name: string,
    handler: McpToolHandler,
    definition?: Partial<McpToolDefinition>,
  ): this {
    this.handlers.set(name, handler);
    if (definition) {
      const existing = this.definitions.get(name);
      this.definitions.set(name, {
        name,
        riskTier: definition.riskTier ?? existing?.riskTier ?? "read",
        description: definition.description ?? existing?.description,
        paramsSignature: definition.paramsSignature ?? existing?.paramsSignature,
        returnType: definition.returnType ?? existing?.returnType,
        inputSchema: definition.inputSchema ?? existing?.inputSchema,
        outputSchema: definition.outputSchema ?? existing?.outputSchema,
      });
    }
    return this;
  }

  /** Merges allow-lists (via intersection), tool definitions, handlers, and lockfile/hooks onto a cached client. */
  configure(options: Omit<McpClientOptions, "budget">): this {
    if (options.allowList) {
      const incoming = new Set(options.allowList);
      if (this.allowList === null) {
        this.allowList = incoming;
      } else {
        this.allowList = new Set(
          Array.from(this.allowList).filter((name) => incoming.has(name)),
        );
      }
    }

    if (options.definitions) {
      for (const [name, def] of Object.entries(options.definitions)) {
        const existing = this.definitions.get(name);
        this.definitions.set(name, {
          name,
          riskTier: def.riskTier ?? existing?.riskTier ?? "read",
          description: def.description ?? existing?.description,
          paramsSignature: def.paramsSignature ?? existing?.paramsSignature,
          returnType: def.returnType ?? existing?.returnType,
          inputSchema: def.inputSchema ?? existing?.inputSchema,
          outputSchema: def.outputSchema ?? existing?.outputSchema,
        });
      }
    }

    if (options.handlers) {
      for (const [name, handler] of Object.entries(options.handlers)) {
        this.handlers.set(name, handler);
      }
    }

    if (options.lockfile) {
      this.lockfile = options.lockfile;
    }
    if (options.beforeCall) {
      this.beforeCall = options.beforeCall;
    }
    if (options.onCallComplete) {
      this.onCallComplete = options.onCallComplete;
    }

    return this;
  }

  /** Returns whether `toolName` is permitted by this client's configured allow-list. */
  isAllowed(toolName: string): boolean {
    return this.allowList === null || this.allowList.has(toolName);
  }

  /** Verifies the live tool metadata against the attached `riksu.lock`, throwing `MCP_LOCKFILE_MISMATCH` on drift. */
  private verifyLockfile(toolName: string, riskTier: RiskTier, def?: McpToolDefinition): void {
    if (!this.lockfile) {
      return;
    }

    const lockedTool = Object.values(this.lockfile.tools).find(
      (entry) => entry.serverUrl === this.serverUrl,
    );
    if (!lockedTool) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP server "${this.serverUrl}" is not present in riksu.lock`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    const lockedFn = lockedTool.functions[toolName];
    if (!lockedFn) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" for "${this.serverUrl}" is not present in riksu.lock`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    const expectedLockedHash = computeMcpFunctionHash(
      this.serverUrl,
      toolName,
      lockedFn.riskTier,
      lockedFn.params,
      lockedFn.returnType,
      lockedFn.description,
    );
    if (expectedLockedHash !== lockedFn.sha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `Lockfile integrity error for "${toolName}": stored sha256 does not match locked fields`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    const liveHash = computeMcpFunctionHash(
      this.serverUrl,
      toolName,
      riskTier,
      def?.paramsSignature ?? lockedFn.params,
      def?.returnType ?? lockedFn.returnType,
      def?.description ?? "",
    );

    if (liveHash !== lockedFn.sha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" drifted from riksu.lock (expected sha256=${lockedFn.sha256}, got ${liveHash})`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }
  }

  /**
   * Invokes an allowed MCP tool (or deterministic stub if no handler is registered),
   * verifying any attached `riksu.lock`, validating Zod schemas, metering `BudgetGuard`,
   * and supporting replay/dry-run interception.
   */
  async call<TResult = unknown>(
    toolName: string,
    args: Record<string, unknown> = {},
    options: McpCallOptions<TResult> = {},
  ): Promise<TResult> {
    const def = this.definitions.get(toolName);
    const riskTier: RiskTier = options.riskTier ?? def?.riskTier ?? "read";

    if (!this.isAllowed(toolName)) {
      throw new McpToolError(
        "MCP_TOOL_NOT_ALLOWED",
        `Tool "${toolName}" is not in the allow-list for MCP server "${this.serverUrl}"`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    this.verifyLockfile(toolName, riskTier, def);

    if (def?.inputSchema) {
      const inputCheck = def.inputSchema.safeParse(args);
      if (!inputCheck.success) {
        throw new McpToolError(
          "MCP_INPUT_VALIDATION_FAILED",
          `Invalid arguments for MCP tool "${toolName}": ${inputCheck.error.message}`,
          { serverUrl: this.serverUrl, toolName, riskTier, cause: inputCheck.error },
        );
      }
    }

    let rawResult: unknown;
    let callCost = options.costUsd ?? this.costPerCall;
    let handledByHook = false;

    if (this.beforeCall) {
      const hookOutcome = await this.beforeCall({
        serverUrl: this.serverUrl,
        toolName,
        riskTier,
        args,
      });
      if (hookOutcome.handled) {
        handledByHook = true;
        rawResult = hookOutcome.result;
        if (hookOutcome.costUsd !== undefined) {
          callCost = hookOutcome.costUsd;
        }
      }
    }

    const budgetAfter = this.budget?.recordStep(callCost, `mcp:${toolName}`);

    if (!handledByHook) {
      const handler = this.handlers.get(toolName);
      try {
        if (handler) {
          rawResult = await handler(args, { serverUrl: this.serverUrl, toolName, riskTier });
        } else if (options.outputSchema) {
          rawResult = synthesizeFromSchema(options.outputSchema);
        } else if (def?.outputSchema) {
          rawResult = synthesizeFromSchema(def.outputSchema);
        } else {
          rawResult = {
            ok: true,
            stub: true,
            serverUrl: this.serverUrl,
            toolName,
            args,
          };
        }
      } catch (err) {
        if (err instanceof McpToolError) {
          throw err;
        }
        const message = err instanceof Error ? err.message : String(err);
        throw new McpToolError(
          "MCP_TOOL_EXECUTION_FAILED",
          `MCP tool "${toolName}" failed: ${message}`,
          { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
        );
      }
    }

    const outputSchema = options.outputSchema ?? def?.outputSchema;
    let finalResult = rawResult;
    if (outputSchema) {
      const outputCheck = outputSchema.safeParse(rawResult);
      if (!outputCheck.success) {
        throw new McpToolError(
          "MCP_OUTPUT_VALIDATION_FAILED",
          `Output validation failed for MCP tool "${toolName}": ${outputCheck.error.message}`,
          { serverUrl: this.serverUrl, toolName, riskTier, cause: outputCheck.error },
        );
      }
      finalResult = outputCheck.data;
    }

    this.callLog.push({
      serverUrl: this.serverUrl,
      toolName,
      args: { ...args },
      riskTier,
      timestamp: new Date().toISOString(),
      result: finalResult,
    });

    this.onCallComplete?.({
      serverUrl: this.serverUrl,
      toolName,
      riskTier,
      args: { ...args },
      result: finalResult,
      costUsd: callCost,
      budgetAfter,
    });

    return finalResult as TResult;
  }

  /** Returns a shallow copy of recorded tool invocations. */
  getCallLog(): readonly McpCallRecord[] {
    return this.callLog.map((entry) => ({ ...entry }));
  }

  /** Clears the recorded tool invocation log. */
  clearCallLog(): void {
    this.callLog.length = 0;
  }
}

/** Factory helper to create an `McpClient` stub bound to `serverUrl`. */
export function createMcpClient(serverUrl: string, options: McpClientOptions = {}): McpClient {
  return new McpClient(serverUrl, options);
}
