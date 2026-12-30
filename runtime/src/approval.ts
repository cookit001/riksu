import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { mkdir, readdir, readFile, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { createInterface } from "node:readline/promises";
import { ApprovalPendingError, ApprovalRejectedError, RiksuError } from "./errors.js";
import {
  MAX_HTTP_ERROR_RESPONSE_BYTES,
  createRequestTimeoutController,
  readBoundedResponseText,
} from "./http.js";
import { canonicalJson } from "./mcp.js";
import {
  ANSI_ESCAPE_RE,
  formatUntrustedForAudit,
  isSecret,
  isUntrustedBox,
  safeJsonParse,
  safeJsonParseStrict,
  scrubSecretStrings,
  type Untrusted,
} from "./security.js";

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
  return safeJsonParse(JSON.stringify(value)) as T;
}

/**
 * Sanitizes an approval prompt string or `UntrustedBox`/`SecretBox` so checkpoint stores,
 * terminal displays, and outbound webhooks never crash on `UntrustedBox` or leak secrets.
 */
export function sanitizeApprovalPrompt(
  prompt: unknown,
  secrets: readonly string[] = [],
): string {
  if (isSecret(prompt)) {
    return "[REDACTED]";
  }
  if (isUntrustedBox(prompt)) {
    const formatted = formatUntrustedForAudit(prompt, secrets);
    return typeof formatted === "string" ? formatted : `[Untrusted] ${formatted.preview}`;
  }
  return scrubSecretStrings(String(prompt), secrets);
}

/**
 * Recursively replaces any `Secret<T>` wrappers with `"[REDACTED]"`, safely formats
 * `Untrusted<T>` boxes without triggering `toJSON()` throws, and scrubs credential
 * prefixes + explicit `secrets` from strings so approval prompts, checkpoint stores,
 * and webhook payloads never leak secrets or crash.
 */
export function redactSecretsDeep(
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
    const out = value.map((item) => redactSecretsDeep(item, secrets, seen));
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
      out.cause = redactSecretsDeep((value as { cause?: unknown }).cause, secrets, seen);
    }
    const src = value as unknown as Record<string, unknown>;
    for (const key of Object.keys(src)) {
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        continue;
      }
      Object.defineProperty(out, key, {
        value: redactSecretsDeep(src[key], secrets, seen),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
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
      if (key === "__proto__" || key === "constructor" || key === "prototype") {
        continue;
      }
      Object.defineProperty(out, key, {
        value: redactSecretsDeep(src[key], secrets, seen),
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

function isErrnoCode(err: unknown, code: string): boolean {
  return typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === code;
}

function validateCheckpointId(id: string): void {
  if (id.length === 0 || id.length > 256 || !/^[a-zA-Z0-9_-]+$/.test(id)) {
    throw new RiksuError(
      "INVALID_CHECKPOINT_ID",
      `Checkpoint id "${id.slice(0, 64)}" must be 1..256 chars of alphanumeric characters, '-' or '_'`,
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
      return safeJsonParse(raw) as ApprovalCheckpoint;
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
      const parsed = safeJsonParse(raw) as ApprovalCheckpoint;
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
  redactedSecrets?: readonly string[];
}

export interface PauseForApprovalOptions {
  checkpointId?: string;
  resumeCheckpointId?: string;
  resolver?: ApprovalResolver;
  throwOnReject?: boolean;
  redactedSecrets?: readonly string[];
}

/**
 * Coordinates pause/resume checkpoints for `require_human(...)` gates.
 */
export class ApprovalManager {
  private readonly agentName: string;
  private readonly store: CheckpointStore;
  private readonly onApprovalRequired?: ApprovalResolver;
  readonly #redactedSecrets: readonly string[];

  constructor(options: ApprovalManagerOptions = {}) {
    this.agentName = options.agentName ?? "RiksuAgent";
    this.store = options.store ?? new InMemoryCheckpointStore();
    this.onApprovalRequired = options.onApprovalRequired;
    this.#redactedSecrets = options.redactedSecrets ? [...options.redactedSecrets] : [];
  }

  /**
   * Pauses execution at a `require_human` gate, or resumes immediately if
   * `options.resumeCheckpointId` references a previously approved checkpoint.
   */
  async pauseForApproval(
    prompt: string | Untrusted<string>,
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

    const secrets =
      options.redactedSecrets && options.redactedSecrets.length > 0
        ? [...this.#redactedSecrets, ...options.redactedSecrets]
        : this.#redactedSecrets;
    const checkpoint: ApprovalCheckpoint = {
      id: checkpointId,
      agentName: this.agentName,
      prompt: sanitizeApprovalPrompt(prompt, secrets),
      status: "pending",
      createdAt: new Date().toISOString(),
      state: cloneJson(redactSecretsDeep(state, secrets) as Record<string, unknown>),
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

function sanitizeTerminalText(raw: string): string {
  // Strip ANSI CSI/OSC/DCS/SOS/PM/APC sequences first, then strip all remaining C0/C1 control chars.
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
      terminal: false,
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
    const headers = Object.create(null) as Record<string, string>;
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

    const { controller, cleanup } = createRequestTimeoutController(timeoutMs);
    let rawText: string;
    try {
      const response = await fetch(parsedUrl.toString(), {
        method: "POST",
        headers,
        body,
        redirect: "error",
        signal: controller.signal,
      });

      if (!response.ok) {
        try {
          await response.body?.cancel();
        } catch {
          // Ignore cancel errors when rejecting non-2xx responses
        }
        return {
          approved: false,
          resolvedBy,
          reason: `Webhook returned HTTP ${response.status}`,
        };
      }

      rawText = await readBoundedResponseText(response, MAX_HTTP_ERROR_RESPONSE_BYTES, controller);
    } catch (err) {
      const msg = scrubSecretStrings(err instanceof Error ? err.message : String(err));
      return {
        approved: false,
        resolvedBy,
        reason: `Webhook request failed: ${msg}`,
      };
    } finally {
      cleanup();
    }

    let payload: unknown;
    try {
      payload = safeJsonParse(rawText);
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

export interface ReplayStore {
  has?(checkpointId: string): boolean | Promise<boolean>;
  consume(checkpointId: string, ttlSeconds: number): boolean | Promise<boolean>;
  insertIfAbsent?(checkpointId: string, ttlSeconds: number): boolean | Promise<boolean>;
}

export interface InMemoryReplayStoreOptions {
  maxEntries?: number;
  now?: () => number;
}

/**
 * Bounded, TTL-expiring in-memory replay store tracking consumed webhook `checkpointId`s.
 * Fails closed (`WEBHOOK_REPLAY_STORE_FULL`) when `maxEntries` is reached after pruning expired entries.
 */
export class InMemoryReplayStore implements ReplayStore {
  private readonly entries = new Map<string, number>();
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(options: InMemoryReplayStoreOptions = {}) {
    const maxEntries = options.maxEntries ?? 10_000;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RiksuError(
        "INVALID_REPLAY_STORE_CONFIG",
        `maxEntries must be a positive integer, got ${maxEntries}`,
      );
    }
    this.maxEntries = maxEntries;
    this.now = options.now ?? (() => Date.now());
  }

  private pruneExpired(nowMs: number): void {
    for (const [id, expiresAt] of this.entries.entries()) {
      if (expiresAt <= nowMs) {
        this.entries.delete(id);
      }
    }
  }

  has(checkpointId: string): boolean {
    const nowMs = this.now();
    this.pruneExpired(nowMs);
    const expiresAt = this.entries.get(checkpointId);
    return expiresAt !== undefined && expiresAt > nowMs;
  }

  /**
   * Atomically inserts `checkpointId` if absent (or expired) with the given TTL in seconds.
   * Returns `true` if inserted, or `false` if an unexpired entry already exists.
   */
  insertIfAbsent(checkpointId: string, ttlSeconds: number): boolean {
    if (typeof ttlSeconds !== "number" || !Number.isFinite(ttlSeconds) || ttlSeconds <= 0) {
      throw new RiksuError(
        "WEBHOOK_CONFIG_INVALID",
        `ttlSeconds must be a finite positive number, got ${String(ttlSeconds)}`,
      );
    }
    const nowMs = this.now();
    this.pruneExpired(nowMs);
    const existing = this.entries.get(checkpointId);
    if (existing !== undefined && existing > nowMs) {
      return false;
    }
    if (this.entries.size >= this.maxEntries) {
      throw new RiksuError(
        "WEBHOOK_REPLAY_STORE_FULL",
        `Webhook replay store reached maxEntries limit (${this.maxEntries}); failing closed`,
      );
    }
    const ttlMs = Math.max(1, ttlSeconds) * 1000;
    this.entries.set(checkpointId, nowMs + ttlMs);
    return true;
  }

  consume(checkpointId: string, ttlSeconds: number): boolean {
    return this.insertIfAbsent(checkpointId, ttlSeconds);
  }

  get size(): number {
    this.pruneExpired(this.now());
    return this.entries.size;
  }
}

const DEFAULT_WEBHOOK_REPLAY_STORE = new InMemoryReplayStore();
const IN_FLIGHT_REPLAY_CLAIMS = new WeakMap<ReplayStore, Set<string>>();
const WEBHOOK_SIGNATURE_RE = /^sha256=([0-9a-fA-F]{64})$/;
const WEBHOOK_TIMESTAMP_RE = /^\d+$/;

export interface VerifyWebhookApprovalOptions {
  headers: Record<string, string | string[] | undefined>;
  rawBody: string | Buffer;
  secret: string;
  replayStore?: ReplayStore;
  maxAgeSeconds?: number;
  maxFutureSkewSeconds?: number;
  nowMs?: number;
}

export interface VerifiedWebhookApproval {
  checkpointId: string;
  timestamp: number;
  payload: Record<string, unknown>;
}

function getSingleWebhookHeader(
  headers: Record<string, string | string[] | undefined>,
  targetName: string,
): string | undefined {
  const lowerTarget = targetName.toLowerCase();
  let found: string | undefined;
  let matchCount = 0;

  for (const key of Object.keys(headers)) {
    if (key.toLowerCase() !== lowerTarget) {
      continue;
    }
    const value = headers[key];
    if (value === undefined) {
      continue;
    }
    if (Array.isArray(value)) {
      throw new RiksuError(
        "WEBHOOK_HEADER_INVALID",
        `Webhook header "${targetName}" must not contain multiple values`,
      );
    }
    matchCount += 1;
    if (matchCount > 1) {
      throw new RiksuError(
        "WEBHOOK_HEADER_INVALID",
        `Webhook header "${targetName}" was provided multiple times`,
      );
    }
    found = value;
  }

  return found;
}

/**
 * Verifies an inbound Riksu approval webhook request:
 *   1. Requires a non-empty signing secret (`WEBHOOK_SECRET_REQUIRED`).
 *   2. Validates `x-riksu-timestamp` (strict single header) within `[now - 300s, now + 60s]`.
 *   3. Verifies `x-riksu-signature` (`sha256=<64-hex>`) over `${timestamp}.${rawBody}`
 *      using constant-time `crypto.timingSafeEqual` on raw 32-byte digests.
 *   4. Parses `rawBody` with `safeJsonParseStrict` (depth-capped + duplicate/prototype-key safe).
 *   5. Validates `checkpointId` (`1..256` chars, `[a-zA-Z0-9_-]+`).
 *   6. Atomically claims `checkpointId` in-process and inserts it via `insertIfAbsent` / `consume`
 *      with TTL equal to the signature validity window plus allowed clock skew (and 1s floor margin),
 *      AFTER signature verification so unauthenticated callers cannot fill the store.
 */
export async function verifyWebhookApproval(
  options: VerifyWebhookApprovalOptions,
): Promise<VerifiedWebhookApproval> {
  if (typeof options.secret !== "string" || options.secret.trim().length === 0) {
    throw new RiksuError(
      "WEBHOOK_SECRET_REQUIRED",
      "verifyWebhookApproval requires a non-empty signing secret",
    );
  }

  const maxAgeSeconds = options.maxAgeSeconds ?? 300;
  const maxFutureSkewSeconds = options.maxFutureSkewSeconds ?? 60;
  if (
    typeof maxAgeSeconds !== "number" ||
    !Number.isFinite(maxAgeSeconds) ||
    maxAgeSeconds < 0 ||
    typeof maxFutureSkewSeconds !== "number" ||
    !Number.isFinite(maxFutureSkewSeconds) ||
    maxFutureSkewSeconds < 0
  ) {
    throw new RiksuError(
      "WEBHOOK_CONFIG_INVALID",
      "maxAgeSeconds and maxFutureSkewSeconds must be finite non-negative numbers",
    );
  }
  const nowMs = options.nowMs ?? Date.now();
  if (typeof nowMs !== "number" || !Number.isFinite(nowMs)) {
    throw new RiksuError("WEBHOOK_CONFIG_INVALID", "nowMs must be a finite number");
  }
  const nowSec = Math.floor(nowMs / 1000);

  const rawTimestamp = getSingleWebhookHeader(options.headers, "x-riksu-timestamp");
  if (typeof rawTimestamp !== "string" || !WEBHOOK_TIMESTAMP_RE.test(rawTimestamp.trim())) {
    throw new RiksuError(
      "WEBHOOK_TIMESTAMP_INVALID",
      "Missing or invalid x-riksu-timestamp header (expected integer Unix seconds)",
    );
  }
  const timestamp = Number(rawTimestamp.trim());
  if (!Number.isSafeInteger(timestamp)) {
    throw new RiksuError(
      "WEBHOOK_TIMESTAMP_INVALID",
      "x-riksu-timestamp is not a safe integer",
    );
  }
  if (nowSec - timestamp > maxAgeSeconds) {
    throw new RiksuError(
      "WEBHOOK_TIMESTAMP_EXPIRED",
      `Webhook timestamp is older than the ${maxAgeSeconds}s replay window`,
    );
  }
  if (timestamp - nowSec > maxFutureSkewSeconds) {
    throw new RiksuError(
      "WEBHOOK_TIMESTAMP_FUTURE",
      `Webhook timestamp exceeds allowed future clock skew (${maxFutureSkewSeconds}s)`,
    );
  }

  const rawSig = getSingleWebhookHeader(options.headers, "x-riksu-signature");
  const sigMatch = typeof rawSig === "string" ? WEBHOOK_SIGNATURE_RE.exec(rawSig.trim()) : null;
  if (!sigMatch || !sigMatch[1]) {
    throw new RiksuError(
      "WEBHOOK_SIGNATURE_INVALID",
      "Missing or malformed x-riksu-signature header (expected sha256=<64-hex>)",
    );
  }

  const providedDigest = Buffer.from(sigMatch[1], "hex");
  const rawBodyStr = Buffer.isBuffer(options.rawBody)
    ? options.rawBody.toString("utf8")
    : options.rawBody;
  const expectedDigest = createHmac("sha256", options.secret)
    .update(`${timestamp}.${rawBodyStr}`, "utf8")
    .digest();

  if (
    providedDigest.length !== expectedDigest.length ||
    !timingSafeEqual(providedDigest, expectedDigest)
  ) {
    throw new RiksuError(
      "WEBHOOK_SIGNATURE_INVALID",
      "Webhook HMAC-SHA256 signature verification failed",
    );
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParseStrict(rawBodyStr);
  } catch (err) {
    if (err instanceof RiksuError) {
      throw err;
    }
    throw new RiksuError(
      "WEBHOOK_PAYLOAD_INVALID",
      "Webhook body is not valid JSON",
      err,
    );
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RiksuError(
      "WEBHOOK_PAYLOAD_INVALID",
      "Webhook body must be a JSON object",
    );
  }

  const payload = parsed as Record<string, unknown>;
  const checkpointId = payload.checkpointId;
  if (typeof checkpointId !== "string") {
    throw new RiksuError(
      "INVALID_CHECKPOINT_ID",
      "Webhook payload must include a string checkpointId",
    );
  }
  validateCheckpointId(checkpointId);

  const replayStore = options.replayStore ?? DEFAULT_WEBHOOK_REPLAY_STORE;
  // TTL covers the full HMAC signature validity window plus allowed clock skew (+1s floor margin).
  const ttlSeconds = Math.max(1, Math.ceil(maxAgeSeconds + maxFutureSkewSeconds) + 1);
  let inFlight = IN_FLIGHT_REPLAY_CLAIMS.get(replayStore);
  if (!inFlight) {
    inFlight = new Set<string>();
    IN_FLIGHT_REPLAY_CLAIMS.set(replayStore, inFlight);
  }
  if (inFlight.has(checkpointId)) {
    throw new RiksuError(
      "WEBHOOK_REPLAY_DETECTED",
      `Webhook checkpointId "${checkpointId}" has already been consumed`,
    );
  }
  inFlight.add(checkpointId);
  let consumed: boolean;
  try {
    consumed = replayStore.insertIfAbsent
      ? await replayStore.insertIfAbsent(checkpointId, ttlSeconds)
      : await replayStore.consume(checkpointId, ttlSeconds);
  } finally {
    inFlight.delete(checkpointId);
  }
  if (consumed !== true) {
    throw new RiksuError(
      "WEBHOOK_REPLAY_DETECTED",
      `Webhook checkpointId "${checkpointId}" has already been consumed`,
    );
  }

  return { checkpointId, timestamp, payload };
}

export const approvals = {
  terminal: terminalApproval,
  webhook: webhookApproval,
  verifyWebhook: verifyWebhookApproval,
};
