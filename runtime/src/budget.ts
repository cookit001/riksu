import { BudgetExceededError, RiksuError } from "./errors.js";

const COST_EPSILON = 1e-9;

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

function roundUsd(value: number): number {
  const rounded = Math.round(value * 1e10) / 1e10;
  return Object.is(rounded, -0) ? 0 : rounded;
}

/**
 * Enforces hard `max_cost` (USD) and `max_steps` limits on an agent instance.
 */
export class BudgetGuard {
  readonly maxCost: number;
  readonly maxSteps: number;
  private spentCost = 0;
  private usedSteps = 0;
  private history: BudgetUsageEntry[] = [];

  constructor(maxCost: number, maxSteps: number) {
    if (!Number.isFinite(maxCost) || maxCost < 0) {
      throw new RiksuError("INVALID_BUDGET", `maxCost must be a finite non-negative number, got ${maxCost}`);
    }
    if (!Number.isInteger(maxSteps) || maxSteps < 0) {
      throw new RiksuError("INVALID_BUDGET", `maxSteps must be a non-negative integer, got ${maxSteps}`);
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

    const projectedSteps = this.usedSteps + additionalSteps;
    if (projectedSteps > this.maxSteps) {
      throw new BudgetExceededError("steps", projectedSteps, this.maxSteps);
    }

    const projectedCost = this.spentCost + additionalCost;
    if (projectedCost > this.maxCost + COST_EPSILON) {
      throw new BudgetExceededError("cost", roundUsd(projectedCost), this.maxCost);
    }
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

  /** Returns remaining USD cost and steps. */
  remaining(): { cost: number; steps: number } {
    return {
      cost: roundUsd(Math.max(0, this.maxCost - this.spentCost)),
      steps: Math.max(0, this.maxSteps - this.usedSteps),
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

  /** Resets spent cost, step counters, and usage history to zero. */
  reset(): void {
    this.spentCost = 0;
    this.usedSteps = 0;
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
    const guard = new BudgetGuard(state.maxCost, state.maxSteps);
    guard.spentCost = roundUsd(state.spentCost);
    guard.usedSteps = state.usedSteps;
    guard.history = state.history.map((entry) => ({ ...entry }));
    return guard;
  }
}
