import { randomUUID } from "node:crypto";
import { mkdir, readdir, readFile, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { ApprovalPendingError, ApprovalRejectedError, RiksuError } from "./errors.js";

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
      state: cloneJson(state),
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
