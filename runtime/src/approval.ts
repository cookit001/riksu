import { createHmac, randomUUID } from "node:crypto";
import { mkdir, readdir, readFile, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { ApprovalPendingError, ApprovalRejectedError, RiksuError } from "./errors.js";
import { canonicalJson } from "./mcp.js";
import { isSecret } from "./security.js";

export type ApprovalStatus = "pending" | "approved" | "rejected";

export interface ApprovalCheckpoint {
  id: string;
  agentName: string;
  prompt: string;
  status: ApprovalStatus;
  createdAt: string;
  resolvedAt?: string;
  resolvedBy?: string;
  resolutionReason?: string;
  state: Record<string, unknown>;
}

export interface ApprovalDecision {
  approved: boolean;
  resolvedBy?: string;
  reason?: string;
}

export type ApprovalResolver = (
  checkpoint: ApprovalCheckpoint,
) => ApprovalDecision | "pause" | Promise<ApprovalDecision | "pause">;

export interface ApprovalOutcome {
  approved: boolean;
  checkpoint: ApprovalCheckpoint;
}

export interface CheckpointStore {
  save(checkpoint: ApprovalCheckpoint): Promise<void>;
  load(id: string): Promise<ApprovalCheckpoint | null>;
  list(status?: ApprovalStatus): Promise<ApprovalCheckpoint[]>;
  delete(id: string): Promise<boolean>;
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

/**
 * Recursively replaces any `Secret<T>` wrappers with `"[REDACTED]"` so approval
 * prompts, checkpoint stores, and webhook payloads never serialize raw secret values.
 */
export function redactSecretsDeep(value: unknown, seen = new WeakSet<object>()): unknown {
  if (isSecret(value)) {
    return "[REDACTED]";
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => redactSecretsDeep(item, seen));
    seen.delete(value);
    return out;
  }
  if (typeof value === "object" && value !== null) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      out[key] = redactSecretsDeep(src[key], seen);
    }
    seen.delete(value);
    return out;
  }
  return value;
}

function isErrnoCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === code;
}

function validateCheckpointId(id: string): void {
  if (!/^[a-zA-Z0-9_-]+$/.test(id)) {
    throw new RiksuError(
      "INVALID_CHECKPOINT_ID",
      `Checkpoint id "${id}" must contain only alphanumeric characters, '-' or '_'`,
    );
  }
}

/** In-memory JSON-cloned checkpoint store suitable for tests and ephemeral agents. */
export class InMemoryCheckpointStore implements CheckpointStore {
  private readonly checkpoints = new Map<string, ApprovalCheckpoint>();

  async save(checkpoint: ApprovalCheckpoint): Promise<void> {
    validateCheckpointId(checkpoint.id);
    this.checkpoints.set(checkpoint.id, cloneJson(checkpoint));
  }

  async load(id: string): Promise<ApprovalCheckpoint | null> {
    validateCheckpointId(id);
    const found = this.checkpoints.get(id);
    return found ? cloneJson(found) : null;
  }

  async list(status?: ApprovalStatus): Promise<ApprovalCheckpoint[]> {
    const items: ApprovalCheckpoint[] = [];
    for (const entry of this.checkpoints.values()) {
      if (!status || entry.status === status) {
        items.push(cloneJson(entry));
      }
    }
    return items;
  }

  async delete(id: string): Promise<boolean> {
    validateCheckpointId(id);
    return this.checkpoints.delete(id);
  }
}

/** File-backed checkpoint store persisting each `require_human` pause as `<dir>/<id>.json`. */
export class JsonFileCheckpointStore implements CheckpointStore {
  readonly directory: string;

  constructor(directory: string) {
    this.directory = directory;
  }

  private filePath(id: string): string {
    validateCheckpointId(id);
    return path.join(this.directory, `${id}.json`);
  }

  async save(checkpoint: ApprovalCheckpoint): Promise<void> {
    const target = this.filePath(checkpoint.id);
    await mkdir(this.directory, { recursive: true });
    await writeFile(target, JSON.stringify(checkpoint, null, 2), "utf8");
  }

  async load(id: string): Promise<ApprovalCheckpoint | null> {
    const target = this.filePath(id);
    try {
      const raw = await readFile(target, "utf8");
      return JSON.parse(raw) as ApprovalCheckpoint;
    } catch (err) {
      if (isErrnoCode(err, "ENOENT")) {
        return null;
      }
      throw err;
    }
  }

  async list(status?: ApprovalStatus): Promise<ApprovalCheckpoint[]> {
    let entries: string[];
    try {
      entries = await readdir(this.directory);
    } catch (err) {
      if (isErrnoCode(err, "ENOENT")) {
        return [];
      }
      throw err;
    }

    const items: ApprovalCheckpoint[] = [];
    for (const entry of entries) {
      if (!entry.endsWith(".json")) {
        continue;
      }
      const raw = await readFile(path.join(this.directory, entry), "utf8");
      const parsed = JSON.parse(raw) as ApprovalCheckpoint;
      if (!status || parsed.status === status) {
        items.push(parsed);
      }
    }
    return items;
  }

  async delete(id: string): Promise<boolean> {
    const target = this.filePath(id);
    try {
      await unlink(target);
      return true;
    } catch (err) {
      if (isErrnoCode(err, "ENOENT")) {
        return false;
      }
      throw err;
    }
  }
}

export interface ApprovalManagerOptions {
  agentName?: string;
  store?: CheckpointStore;
  onApprovalRequired?: ApprovalResolver;
}

export interface PauseForApprovalOptions {
  checkpointId?: string;
  resumeCheckpointId?: string;
  resolver?: ApprovalResolver;
  throwOnReject?: boolean;
}

/**
 * Coordinates pause/resume checkpoints for `require_human(...)` gates.
 */
export class ApprovalManager {
  private readonly agentName: string;
  private readonly store: CheckpointStore;
  private readonly onApprovalRequired?: ApprovalResolver;

  constructor(options: ApprovalManagerOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.store = options.store ?? new InMemoryCheckpointStore();
    this.onApprovalRequired = options.onApprovalRequired;
  }

  /**
   * Pauses execution at a `require_human` gate, or resumes immediately if
   * `options.resumeCheckpointId` references a previously approved checkpoint.
   */
  async pauseForApproval(
    prompt: string,
    state: Record<string, unknown> = {},
    options: PauseForApprovalOptions = {},
  ): Promise<ApprovalOutcome> {
    if (options.resumeCheckpointId) {
      const existing = await this.store.load(options.resumeCheckpointId);
      if (!existing) {
        throw new RiksuError(
          "CHECKPOINT_NOT_FOUND",
          `Approval checkpoint "${options.resumeCheckpointId}" was not found`,
        );
      }
      if (existing.status === "approved") {
        return { approved: true, checkpoint: existing };
      }
      if (existing.status === "rejected") {
        if (options.throwOnReject === false) {
          return { approved: false, checkpoint: existing };
        }
        throw new ApprovalRejectedError(existing);
      }
      throw new ApprovalPendingError(existing);
    }

    const checkpointId = options.checkpointId ?? `chk_${randomUUID()}`;
    validateCheckpointId(checkpointId);

    const checkpoint: ApprovalCheckpoint = {
      id: checkpointId,
      agentName: this.agentName,
      prompt,
      status: "pending",
      createdAt: new Date().toISOString(),
      state: cloneJson(redactSecretsDeep(state) as Record<string, unknown>),
    };

    await this.store.save(checkpoint);

    const resolver = options.resolver ?? this.onApprovalRequired;
    if (!resolver) {
      throw new ApprovalPendingError(checkpoint);
    }

    const resolution = await resolver(cloneJson(checkpoint));
    if (resolution === "pause") {
      throw new ApprovalPendingError(checkpoint);
    }

    const resolved = await this.applyDecision(checkpoint, resolution);
    if (!resolution.approved) {
      if (options.throwOnReject === false) {
        return { approved: false, checkpoint: resolved };
      }
      throw new ApprovalRejectedError(resolved);
    }

    return { approved: true, checkpoint: resolved };
  }

  /** Applies an external human approval or rejection decision to a pending checkpoint. */
  async resume(checkpointId: string, decision: ApprovalDecision): Promise<ApprovalCheckpoint> {
    const existing = await this.store.load(checkpointId);
    if (!existing) {
      throw new RiksuError("CHECKPOINT_NOT_FOUND", `Approval checkpoint "${checkpointId}" was not found`);
    }
    if (existing.status !== "pending") {
      throw new RiksuError(
        "CHECKPOINT_ALREADY_RESOLVED",
        `Approval checkpoint "${checkpointId}" is already ${existing.status}`,
      );
    }
    return this.applyDecision(existing, decision);
  }

  async getCheckpoint(id: string): Promise<ApprovalCheckpoint | null> {
    return this.store.load(id);
  }

  async listPending(): Promise<ApprovalCheckpoint[]> {
    return this.store.list("pending");
  }

  private async applyDecision(
    checkpoint: ApprovalCheckpoint,
    decision: ApprovalDecision,
  ): Promise<ApprovalCheckpoint> {
    const updated: ApprovalCheckpoint = {
      ...checkpoint,
      status: decision.approved ? "approved" : "rejected",
      resolvedAt: new Date().toISOString(),
      resolvedBy: decision.resolvedBy,
      resolutionReason: decision.reason,
    };
    await this.store.save(updated);
    return updated;
  }
}

export interface PendingToolSummary {
  tool: string;
  riskTier?: string;
  args?: Record<string, unknown>;
}

export interface TerminalApprovalOptions {
  input?: NodeJS.ReadableStream & { isTTY?: boolean };
  output?: NodeJS.WritableStream;
  resolvedBy?: string;
}

export interface WebhookApprovalOptions {
  secret?: string;
  timeoutMs?: number;
  allowInsecureHttp?: boolean;
  headers?: Record<string, string>;
  resolvedBy?: string;
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === "localhost" || lower === "127.0.0.1" || lower === "::1" || lower === "[::1]";
}

function formatBudgetLine(state: Record<string, unknown>): string {
  const budget = state.__budget;
  if (typeof budget === "object" && budget !== null) {
    const b = budget as Record<string, unknown>;
    const spent = typeof b.spentCost === "number" ? b.spentCost : 0;
    const maxCost = typeof b.maxCost === "number" ? b.maxCost : 0;
    const steps = typeof b.usedSteps === "number" ? b.usedSteps : 0;
    const maxSteps = typeof b.maxSteps === "number" ? b.maxSteps : 0;
    return `$${spent.toFixed(4)} / $${maxCost.toFixed(4)} | steps ${steps} / ${maxSteps}`;
  }
  return "unavailable";
}

function extractPendingTools(state: Record<string, unknown>): PendingToolSummary[] {
  const raw = state.__pendingTools;
  if (!Array.isArray(raw)) {
    return [];
  }
  const tools: PendingToolSummary[] = [];
  for (const item of raw) {
    if (typeof item === "object" && item !== null) {
      const entry = item as Record<string, unknown>;
      tools.push({
        tool: typeof entry.tool === "string" ? entry.tool : "unknown",
        riskTier: typeof entry.riskTier === "string" ? entry.riskTier : "destructive",
        args:
          typeof entry.args === "object" && entry.args !== null && !Array.isArray(entry.args)
            ? (redactSecretsDeep(entry.args) as Record<string, unknown>)
            : {},
      });
    }
  }
  return tools;
}

const ANSI_ESCAPE_RE =
  /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x9d[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)?|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_]/g;

function sanitizeTerminalText(raw: string): string {
  // Strip ANSI CSI/OSC sequences first, then strip all remaining C0/C1 control chars.
  return raw.replace(ANSI_ESCAPE_RE, "").replace(/[\x00-\x1f\x7f-\x9f]/g, "");
}

function sanitizeTerminalValue(value: unknown, seen = new WeakSet<object>()): unknown {
  if (typeof value === "string") {
    return sanitizeTerminalText(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out = value.map((item) => sanitizeTerminalValue(item, seen));
    seen.delete(value);
    return out;
  }
  if (typeof value === "object" && value !== null) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const src = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(src)) {
      out[sanitizeTerminalText(key)] = sanitizeTerminalValue(src[key], seen);
    }
    seen.delete(value);
    return out;
  }
  return value;
}

const PROTECTED_WEBHOOK_HEADERS = new Set([
  "content-type",
  "x-riksu-timestamp",
  "x-riksu-signature",
]);

function terminalApproval(options: TerminalApprovalOptions = {}): ApprovalResolver {
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stderr;
  const resolvedBy = options.resolvedBy ?? "terminal";

  return async (checkpoint: ApprovalCheckpoint): Promise<ApprovalDecision> => {
    const isUsingProcessStdin = options.input === undefined || options.input === process.stdin;
    if ((isUsingProcessStdin && !process.stdin.isTTY) || input.isTTY === false) {
      return {
        approved: false,
        resolvedBy,
        reason: "Non-interactive input stream (not a TTY); failing closed",
      };
    }

    const safeState = redactSecretsDeep(checkpoint.state) as Record<string, unknown>;
    const pendingTools = extractPendingTools(safeState);
    const lines = [
      "",
      "=== Riksu Human Approval Required ===",
      `Checkpoint: ${sanitizeTerminalText(checkpoint.id)}`,
      `Agent:      ${sanitizeTerminalText(checkpoint.agentName)}`,
      `Prompt:     ${sanitizeTerminalText(checkpoint.prompt)}`,
      `Budget:     ${formatBudgetLine(safeState)}`,
    ];

    if (pendingTools.length > 0) {
      lines.push("Tools:");
      for (const tool of pendingTools) {
        const tier = sanitizeTerminalText(tool.riskTier ?? "destructive");
        const safeArgs = sanitizeTerminalValue(tool.args ?? {});
        const argsJson = sanitizeTerminalText(canonicalJson(safeArgs));
        lines.push(`  - ${sanitizeTerminalText(tool.tool)} [${tier}] args=${argsJson}`);
      }
    }

    const streamState = input as NodeJS.ReadableStream & {
      readableEnded?: boolean;
      destroyed?: boolean;
    };
    if (streamState.readableEnded || streamState.destroyed) {
      return {
        approved: false,
        resolvedBy,
        reason: "Input stream already closed/ended (EOF); failing closed",
      };
    }

    output.write(`${lines.join("\n")}\n`);

    const rl = createInterface({
      input,
      output,
      terminal: Boolean(input.isTTY),
    });

    const ac = new AbortController();
    const onCloseOrEnd = (): void => {
      ac.abort();
    };
    input.once("end", onCloseOrEnd);
    input.once("close", onCloseOrEnd);
    rl.once("close", onCloseOrEnd);

    try {
      const answer = await rl.question("Approve? [y/N]: ", { signal: ac.signal });
      const normalized = answer.trim().toLowerCase();
      const approved = normalized === "y" || normalized === "yes";
      return {
        approved,
        resolvedBy,
        reason: approved ? "Approved via terminal" : "Rejected via terminal",
      };
    } catch {
      return {
        approved: false,
        resolvedBy,
        reason: "EOF or closed input stream; failing closed",
      };
    } finally {
      input.removeListener("end", onCloseOrEnd);
      input.removeListener("close", onCloseOrEnd);
      rl.removeListener("close", onCloseOrEnd);
      rl.close();
    }
  };
}

function webhookApproval(url: string, options: WebhookApprovalOptions = {}): ApprovalResolver {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch (err) {
    throw new RiksuError("INVALID_WEBHOOK_URL", `Invalid approval webhook URL "${url}"`, err);
  }

  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    throw new RiksuError(
      "INVALID_WEBHOOK_URL",
      `Approval webhook URL "${url}" must use http: or https:`,
    );
  }

  if (parsedUrl.protocol === "http:" && !isLoopbackHost(parsedUrl.hostname) && !options.allowInsecureHttp) {
    throw new RiksuError(
      "INSECURE_WEBHOOK_URL",
      `Plaintext http:// webhook URL "${url}" is forbidden for non-loopback host "${parsedUrl.hostname}"; use https:// or pass allowInsecureHttp: true`,
    );
  }

  const timeoutMs = options.timeoutMs ?? 30_000;
  const resolvedBy = options.resolvedBy ?? "webhook";

  return async (checkpoint: ApprovalCheckpoint): Promise<ApprovalDecision> => {
    const safeState = redactSecretsDeep(checkpoint.state);
    const body = JSON.stringify({
      checkpointId: checkpoint.id,
      agentName: checkpoint.agentName,
      prompt: checkpoint.prompt,
      createdAt: checkpoint.createdAt,
      state: safeState,
    });
    const timestamp = String(Math.floor(Date.now() / 1000));
    const headers: Record<string, string> = {};
    if (options.headers) {
      for (const [k, v] of Object.entries(options.headers)) {
        if (!PROTECTED_WEBHOOK_HEADERS.has(k.toLowerCase())) {
          headers[k] = v;
        }
      }
    }
    headers["content-type"] = "application/json";
    headers["x-riksu-timestamp"] = timestamp;
    if (options.secret) {
      const signature = createHmac("sha256", options.secret)
        .update(`${timestamp}.${body}`, "utf8")
        .digest("hex");
      headers["x-riksu-signature"] = `sha256=${signature}`;
    }

    let response: Response;
    try {
      response = await fetch(parsedUrl.toString(), {
        method: "POST",
        headers,
        body,
        redirect: "error",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        approved: false,
        resolvedBy,
        reason: `Webhook request failed: ${msg}`,
      };
    }

    if (!response.ok) {
      return {
        approved: false,
        resolvedBy,
        reason: `Webhook returned HTTP ${response.status}`,
      };
    }

    let payload: unknown;
    try {
      payload = await response.json();
    } catch {
      return {
        approved: false,
        resolvedBy,
        reason: "Webhook returned invalid JSON body",
      };
    }

    if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
      return {
        approved: false,
        resolvedBy,
        reason: "Webhook response must be a JSON object",
      };
    }

    const record = payload as Record<string, unknown>;
    const approved =
      record.approved === true &&
      typeof record.checkpointId === "string" &&
      record.checkpointId.length > 0 &&
      record.checkpointId === checkpoint.id;

    return {
      approved,
      resolvedBy: typeof record.resolvedBy === "string" ? record.resolvedBy : resolvedBy,
      reason:
        typeof record.reason === "string"
          ? record.reason
          : approved
            ? "Approved via webhook"
            : "Webhook rejected or returned mismatched checkpointId",
    };
  };
}

export const approvals = {
  terminal: terminalApproval,
  webhook: webhookApproval,
};
