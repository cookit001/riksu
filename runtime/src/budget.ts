import { BudgetExceededError, RiksuError } from "./errors.js";

export interface BudgetUsageEntry {
  step: number;
  costUsd: number;
  label: string;
  timestamp: string;
}

export interface BudgetSnapshot {
  maxCost: number;
  maxSteps: number;
  spentCost: number;
  usedSteps: number;
  remainingCost: number;
  remainingSteps: number;
}

export interface BudgetState {
  maxCost: number;
  maxSteps: number;
  spentCost: number;
  usedSteps: number;
  history: BudgetUsageEntry[];
}

function assertValidUsd(value: number, label = "costUsd"): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) {
    throw new RiksuError(
      "INVALID_BUDGET_USAGE",
      `${label} must be a finite non-negative number, got ${String(value)}`,
    );
  }
  return Object.is(value, -0) ? 0 : value;
}

function roundUsd(value: number): number {
  const valid = assertValidUsd(value);
  if (valid >= 1e15) {
    return valid;
  }
  const rounded = Math.round(valid * 1e10) / 1e10;
  return Object.is(rounded, -0) ? 0 : rounded;
}

export interface BudgetReservation {
  readonly estimatedCostUsd: number;
  commit(actualCostUsd: number, label?: string): BudgetSnapshot;
  release(actualCostUsd?: number, consumeStep?: boolean, label?: string): BudgetSnapshot;
}

/**
 * Enforces hard `max_cost` (USD) and `max_steps` limits on an agent instance,
 * with synchronous pre-flight reservation to prevent async TOCTOU / cascade overspend.
 */
export class BudgetGuard {
  readonly maxCost: number;
  readonly maxSteps: number;
  private spentCost = 0;
  private usedSteps = 0;
  private reservedCost = 0;
  private reservedSteps = 0;
  private epoch = 0;
  private history: BudgetUsageEntry[] = [];

  constructor(maxCost: number, maxSteps: number) {
    if (!Number.isFinite(maxCost) || maxCost < 0) {
      throw new RiksuError("INVALID_BUDGET", `maxCost must be a finite non-negative number, got ${maxCost}`);
    }
    if (!Number.isSafeInteger(maxSteps) || maxSteps < 0) {
      throw new RiksuError("INVALID_BUDGET", `maxSteps must be a non-negative safe integer, got ${maxSteps}`);
    }
    this.maxCost = maxCost;
    this.maxSteps = maxSteps;
  }

  /**
   * Verifies that incurring `additionalCost` and `additionalSteps` stays within configured bounds.
   * Throws `BudgetExceededError` if either limit would be exceeded.
   */
  check(additionalCost = 0, additionalSteps = 0): void {
    if (!Number.isFinite(additionalCost) || additionalCost < 0) {
      throw new RiksuError("INVALID_BUDGET_USAGE", `additionalCost must be >= 0, got ${additionalCost}`);
    }
    if (!Number.isInteger(additionalSteps) || additionalSteps < 0) {
      throw new RiksuError("INVALID_BUDGET_USAGE", `additionalSteps must be a non-negative integer, got ${additionalSteps}`);
    }

    const projectedSteps = this.usedSteps + this.reservedSteps + additionalSteps;
    if (projectedSteps > this.maxSteps) {
      throw new BudgetExceededError("steps", projectedSteps, this.maxSteps);
    }

    const projectedCost = roundUsd(
      this.spentCost + this.reservedCost + roundUsd(additionalCost),
    );
    if (projectedCost > roundUsd(this.maxCost)) {
      throw new BudgetExceededError("cost", projectedCost, this.maxCost);
    }
  }

  /**
   * Synchronously reserves 1 step and an estimated upper-bound cost before an async
   * LLM/MCP request fires, then reconciles actual cost on completion via `commit` / `release`.
   */
  reserveStep(estimatedCostUsd = 0, label = "step"): BudgetReservation {
    const est = roundUsd(estimatedCostUsd);
    this.check(est, 1);
    this.reservedSteps += 1;
    this.reservedCost = roundUsd(this.reservedCost + est);
    const reservationEpoch = this.epoch;

    let settled = false;
    return {
      estimatedCostUsd: est,
      commit: (actualCostUsd: number, finalLabel?: string): BudgetSnapshot => {
        const actual = roundUsd(assertValidUsd(actualCostUsd, "actualCostUsd"));
        if (settled) {
          return this.snapshot();
        }
        if (reservationEpoch !== this.epoch) {
          settled = true;
          return this.snapshot();
        }
        const nextReservedCost = roundUsd(Math.max(0, this.reservedCost - est));
        const projectedTotalCost = roundUsd(this.spentCost + nextReservedCost + actual);
        const maxCostRounded = roundUsd(this.maxCost);
        if (projectedTotalCost > maxCostRounded) {
          settled = true;
          this.reservedSteps = Math.max(0, this.reservedSteps - 1);
          this.reservedCost = nextReservedCost;
          throw new BudgetExceededError("cost", projectedTotalCost, this.maxCost);
        }
        settled = true;
        this.reservedSteps = Math.max(0, this.reservedSteps - 1);
        this.reservedCost = nextReservedCost;
        this.usedSteps += 1;
        this.spentCost = roundUsd(this.spentCost + actual);
        this.history.push({
          step: this.usedSteps,
          costUsd: actual,
          label: finalLabel ?? label,
          timestamp: new Date().toISOString(),
        });
        return this.snapshot();
      },
      release: (actualCostUsd = 0, consumeStep = false, finalLabel?: string): BudgetSnapshot => {
        const actual = roundUsd(assertValidUsd(actualCostUsd, "actualCostUsd"));
        if (settled) {
          return this.snapshot();
        }
        if (reservationEpoch !== this.epoch) {
          settled = true;
          return this.snapshot();
        }
        const nextReservedCost = roundUsd(Math.max(0, this.reservedCost - est));
        const projectedTotalCost = roundUsd(this.spentCost + nextReservedCost + actual);
        const maxCostRounded = roundUsd(this.maxCost);
        settled = true;
        this.reservedSteps = Math.max(0, this.reservedSteps - 1);
        this.reservedCost = nextReservedCost;
        if (actual > 0 && projectedTotalCost > maxCostRounded) {
          throw new BudgetExceededError("cost", projectedTotalCost, this.maxCost);
        }
        if (consumeStep || actual > 0) {
          if (consumeStep) {
            this.usedSteps += 1;
          }
          this.spentCost = roundUsd(this.spentCost + actual);
          this.history.push({
            step: this.usedSteps,
            costUsd: actual,
            label: finalLabel ?? `${label}:failed`,
            timestamp: new Date().toISOString(),
          });
        }
        return this.snapshot();
      },
    };
  }

  /** Atomically checks budget limits and records one step plus optional USD cost. */
  recordStep(costUsd = 0, label = "step"): BudgetSnapshot {
    this.check(costUsd, 1);
    this.usedSteps += 1;
    this.spentCost = roundUsd(this.spentCost + costUsd);
    this.history.push({
      step: this.usedSteps,
      costUsd: roundUsd(costUsd),
      label,
      timestamp: new Date().toISOString(),
    });
    return this.snapshot();
  }

  /** Atomically checks cost limits and records USD cost without incrementing step count. */
  recordCost(costUsd: number, label = "cost"): BudgetSnapshot {
    this.check(costUsd, 0);
    this.spentCost = roundUsd(this.spentCost + costUsd);
    this.history.push({
      step: this.usedSteps,
      costUsd: roundUsd(costUsd),
      label,
      timestamp: new Date().toISOString(),
    });
    return this.snapshot();
  }

  /** Returns active in-flight reserved USD cost and steps. */
  reserved(): { cost: number; steps: number } {
    return {
      cost: this.reservedCost,
      steps: this.reservedSteps,
    };
  }

  /** Returns remaining USD cost and steps (accounting for active reservations). */
  remaining(): { cost: number; steps: number } {
    return {
      cost: roundUsd(Math.max(0, this.maxCost - this.spentCost - this.reservedCost)),
      steps: Math.max(0, this.maxSteps - this.usedSteps - this.reservedSteps),
    };
  }

  /** Returns an immutable point-in-time budget usage summary. */
  snapshot(): BudgetSnapshot {
    const rem = this.remaining();
    return {
      maxCost: this.maxCost,
      maxSteps: this.maxSteps,
      spentCost: this.spentCost,
      usedSteps: this.usedSteps,
      remainingCost: rem.cost,
      remainingSteps: rem.steps,
    };
  }

  /** Returns a copy of all recorded budget usage entries. */
  getHistory(): readonly BudgetUsageEntry[] {
    return this.history.map((entry) => ({ ...entry }));
  }

  /** Resets spent cost, step counters, active reservations, and usage history to zero. */
  reset(): void {
    this.spentCost = 0;
    this.usedSteps = 0;
    this.reservedCost = 0;
    this.reservedSteps = 0;
    this.epoch += 1;
    this.history = [];
  }

  /** Serializes the guard state for checkpoint persistence across `require_human` pauses. */
  toJSON(): BudgetState {
    return {
      maxCost: this.maxCost,
      maxSteps: this.maxSteps,
      spentCost: this.spentCost,
      usedSteps: this.usedSteps,
      history: this.history.map((entry) => ({ ...entry })),
    };
  }

  /** Restores a `BudgetGuard` from serialized checkpoint state. */
  static fromJSON(state: BudgetState): BudgetGuard {
    if (typeof state !== "object" || state === null || Array.isArray(state)) {
      throw new RiksuError("INVALID_BUDGET", "BudgetGuard.fromJSON expects a state object");
    }
    const guard = new BudgetGuard(state.maxCost, state.maxSteps);
    if (typeof state.spentCost !== "number" || !Number.isFinite(state.spentCost) || state.spentCost < 0) {
      throw new RiksuError(
        "INVALID_BUDGET",
        `spentCost must be a finite non-negative number, got ${String(state.spentCost)}`,
      );
    }
    if (typeof state.usedSteps !== "number" || !Number.isSafeInteger(state.usedSteps) || state.usedSteps < 0) {
      throw new RiksuError(
        "INVALID_BUDGET",
        `usedSteps must be a non-negative safe integer, got ${String(state.usedSteps)}`,
      );
    }
    if (!Array.isArray(state.history)) {
      throw new RiksuError("INVALID_BUDGET", "BudgetState.history must be an array");
    }
    guard.spentCost = roundUsd(state.spentCost);
    guard.usedSteps = state.usedSteps;
    guard.history = state.history.map((entry) => ({ ...entry }));
    return guard;
  }
}
