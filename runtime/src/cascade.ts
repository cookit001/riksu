import type { z } from "zod";
import type { BudgetGuard, BudgetReservation, BudgetSnapshot } from "./budget.js";
import { BudgetExceededError, RiksuError, SchemaValidationError } from "./errors.js";
import type {
  CascadeCapableProvider,
  CascadeExecutionOptions,
  CascadeExecutionResult,
  CascadeTraceObserver,
  LlmProvider,
  LlmRequest,
  LlmResponse,
} from "./llm.js";
import { buildRetryPrompt, validateJsonAgainstSchema } from "./prompt.js";
import {
  autoForTier,
  planUpperBoundBudgetCall,
  type ModelPricing,
} from "./providers.js";

export type CascadeTierKind = "local" | "cloud" | "frontier";

export interface CascadeTier {
  tier: CascadeTierKind;
  model: string;
  provider?: LlmProvider;
  baseUrl?: string;
  apiKey?: string;
  timeoutMs?: number;
  httpRetries?: number;
  maxRetries?: number;
  pricing?: ModelPricing;
}

export interface CascadeEscalationEvent {
  fromTier: CascadeTierKind;
  fromModel: string;
  toTier?: CascadeTierKind;
  toModel?: string;
  reason: string;
}

export interface CascadeOptions {
  maxRetriesPerTier?: number;
  timeoutMs?: number;
  budget?: BudgetGuard;
  resolveProvider?: (tier: CascadeTier) => LlmProvider;
  onEscalation?: (event: CascadeEscalationEvent) => void;
}

/**
 * Resilient multi-tier LLM cascade provider (`providers.cascade([...])`):
 * - Executes tiers in order (`local` -> `cloud` -> `frontier`).
 * - Disables inner HTTP retry multiplication (`httpRetries: 0`) so 429/5xx escalate immediately.
 * - Reserves conservative upper-bound cost in `BudgetGuard` *before* every attempt and reconciles
 *   actual token cost on completion or failure.
 */
export class CascadeLlmProvider implements CascadeCapableProvider {
  readonly name = "cascade";
  readonly tiers: readonly CascadeTier[];
  private readonly defaultRetriesPerTier: number;
  private readonly timeoutMs?: number;
  private readonly resolveProvider?: (tier: CascadeTier) => LlmProvider;
  private readonly onEscalation?: (event: CascadeEscalationEvent) => void;
  private boundBudget?: BudgetGuard;
  private traceObserver?: CascadeTraceObserver;

  constructor(tiers: CascadeTier[], options: CascadeOptions = {}) {
    if (!Array.isArray(tiers) || tiers.length === 0) {
      throw new RiksuError("INVALID_CASCADE", "providers.cascade(...) requires at least one tier");
    }
    this.tiers = tiers.map((t) => ({ ...t }));
    this.defaultRetriesPerTier = options.maxRetriesPerTier ?? 1;
    this.timeoutMs = options.timeoutMs;
    this.boundBudget = options.budget;
    this.resolveProvider = options.resolveProvider;
    this.onEscalation = options.onEscalation;
  }

  bindBudget(budget: BudgetGuard): void {
    this.boundBudget = budget;
  }

  setTraceObserver(observer: CascadeTraceObserver | undefined): void {
    this.traceObserver = observer;
  }

  private getProviderForTier(tier: CascadeTier): LlmProvider {
    if (tier.provider) {
      return tier.provider;
    }
    if (this.resolveProvider) {
      return this.resolveProvider(tier);
    }
    return autoForTier(tier.tier, tier.model, {
      baseUrl: tier.baseUrl,
      apiKey: tier.apiKey,
      timeoutMs: tier.timeoutMs ?? this.timeoutMs,
      // Zero inner HTTP retry multiplication inside cascade; escalate immediately instead.
      httpRetries: tier.httpRetries ?? 0,
      pricing: tier.pricing,
    });
  }

  async complete(request: LlmRequest): Promise<LlmResponse> {
    const budget = this.boundBudget;
    const escalatedFrom: string[] = [];
    let lastError: unknown;

    for (let idx = 0; idx < this.tiers.length; idx += 1) {
      const tierSpec = this.tiers[idx];
      if (!tierSpec) {
        continue;
      }
      const provider = this.getProviderForTier(tierSpec);
      const plan = planUpperBoundBudgetCall({
        model: tierSpec.model,
        tier: tierSpec.tier,
        prompt: request.prompt,
        systemPrompt: request.systemPrompt,
        budget,
        requestedMaxOutputTokens: request.maxOutputTokens,
        pricingOverride: tierSpec.pricing,
      });

      const reservation: BudgetReservation | undefined = budget?.reserveStep(
        plan.estimatedUpperBoundUsd,
        `cascade:${tierSpec.tier}:${tierSpec.model}`,
      );

      try {
        const res = await provider.complete({
          ...request,
          model: tierSpec.model,
          maxOutputTokens: plan.maxOutputTokens,
        });
        const snapshot = reservation?.commit(
          res.costUsd,
          `cascade:${tierSpec.tier}:${tierSpec.model}`,
        );
        this.traceObserver?.({
          model: tierSpec.model,
          tier: tierSpec.tier,
          escalatedFrom: [...escalatedFrom],
          prompt: request.prompt,
          systemPrompt: request.systemPrompt,
          response: res.content,
          costUsd: res.costUsd,
          budgetAfter: snapshot,
        });
        return {
          ...res,
          tier: tierSpec.tier,
          model: tierSpec.model,
          escalatedFrom: [...escalatedFrom],
        };
      } catch (err) {
        if (
          err instanceof BudgetExceededError ||
          (err instanceof RiksuError && err.code === "INVALID_BUDGET_USAGE")
        ) {
          reservation?.release(0, false);
          throw err;
        }
        reservation?.release(0, true, `cascade:${tierSpec.tier}:${tierSpec.model}:error`);
        lastError = err;
        const nextTier = this.tiers[idx + 1];
        const reason = err instanceof Error ? err.message : String(err);
        escalatedFrom.push(`${tierSpec.tier}:${tierSpec.model}`);
        this.onEscalation?.({
          fromTier: tierSpec.tier,
          fromModel: tierSpec.model,
          toTier: nextTier?.tier,
          toModel: nextTier?.model,
          reason,
        });
      }
    }

    if (lastError instanceof Error) {
      throw lastError;
    }
    throw new RiksuError("CASCADE_EXHAUSTED", "All cascade tiers failed");
  }

  async executeWithValidation<T>(
    options: CascadeExecutionOptions<T>,
  ): Promise<CascadeExecutionResult<T>> {
    const budget = options.budget ?? this.boundBudget;
    const escalatedFrom: string[] = [];
    let totalAttempts = 0;
    let lastRawOutput = "";
    let lastError: unknown;
    let lastZodError: z.ZodError | undefined;
    let lastParseError: string | undefined;

    for (let idx = 0; idx < this.tiers.length; idx += 1) {
      const tierSpec = this.tiers[idx];
      if (!tierSpec) {
        continue;
      }
      const provider = this.getProviderForTier(tierSpec);
      const tierRetries = tierSpec.maxRetries ?? options.maxRetriesPerTier ?? this.defaultRetriesPerTier;
      const tierAttempts = Math.max(1, tierRetries + 1);
      const previousErrors: string[] = [];
      let tierFailureReason = "";

      for (let attempt = 1; attempt <= tierAttempts; attempt += 1) {
        totalAttempts += 1;
        const effectivePrompt = buildRetryPrompt(options.prompt, previousErrors, options.schema);
        const plan = planUpperBoundBudgetCall({
          model: tierSpec.model,
          tier: tierSpec.tier,
          prompt: effectivePrompt,
          systemPrompt: options.systemPrompt,
          budget,
          requestedMaxOutputTokens: options.maxOutputTokens,
          pricingOverride: tierSpec.pricing,
        });

        // Pre-flight reservation BEFORE network call (throws BudgetExceededError immediately if exhausted).
        const reservation: BudgetReservation | undefined = budget?.reserveStep(
          plan.estimatedUpperBoundUsd,
          options.label ?? `cascade:${tierSpec.tier}:${tierSpec.model}`,
        );

        let response: LlmResponse;
        try {
          response = await provider.complete({
            prompt: effectivePrompt,
            model: tierSpec.model,
            systemPrompt: options.systemPrompt,
            attempt,
            previousErrors: previousErrors.length > 0 ? [...previousErrors] : undefined,
            schema: options.schema,
            maxOutputTokens: plan.maxOutputTokens,
          });
        } catch (err) {
          if (err instanceof BudgetExceededError) {
            reservation?.release(0, false);
            throw err;
          }
          // Failed HTTP/timeout attempt still consumes its step before escalating.
          reservation?.release(
            0,
            true,
            `${options.label ?? `cascade:${tierSpec.tier}:${tierSpec.model}`}:error`,
          );
          lastError = err;
          tierFailureReason = err instanceof Error ? err.message : String(err);
          break; // Escalate immediately on transport/HTTP failure without retrying same tier
        }

        let snapshot: BudgetSnapshot | undefined;
        try {
          snapshot = reservation?.commit(
            response.costUsd,
            options.label ?? `cascade:${tierSpec.tier}:${tierSpec.model}`,
          );
        } catch (err) {
          reservation?.release(0, false);
          throw err;
        }
        lastRawOutput = response.content;

        const validation = validateJsonAgainstSchema(response.content, options.schema);
        if (validation.ok) {
          this.traceObserver?.({
            model: tierSpec.model,
            tier: tierSpec.tier,
            escalatedFrom: [...escalatedFrom],
            prompt: effectivePrompt,
            systemPrompt: options.systemPrompt,
            response: response.content,
            costUsd: response.costUsd,
            budgetAfter: snapshot,
          });
          return {
            data: validation.data,
            rawContent: response.content,
            tier: tierSpec.tier,
            model: tierSpec.model,
            costUsd: response.costUsd,
            escalatedFrom: [...escalatedFrom],
          };
        }

        lastZodError = validation.zodError;
        lastParseError = validation.parseError;
        tierFailureReason = validation.errorSummary;
        previousErrors.push(`Attempt ${attempt} ${validation.errorSummary}`);
      }

      const nextTier = this.tiers[idx + 1];
      escalatedFrom.push(`${tierSpec.tier}:${tierSpec.model}`);
      this.onEscalation?.({
        fromTier: tierSpec.tier,
        fromModel: tierSpec.model,
        toTier: nextTier?.tier,
        toModel: nextTier?.model,
        reason: tierFailureReason || "validation failed",
      });
    }

    if (lastZodError || lastParseError) {
      throw new SchemaValidationError(
        `Cascade prompt failed schema validation after ${totalAttempts} attempt(s) across ${this.tiers.length} tier(s)`,
        {
          attempts: totalAttempts,
          lastRawOutput,
          zodError: lastZodError,
          parseError: lastParseError,
        },
      );
    }

    if (lastError instanceof Error) {
      throw lastError;
    }
    throw new RiksuError("CASCADE_EXHAUSTED", "All cascade tiers failed");
  }
}

export function createCascadeProvider(
  tiers: CascadeTier[],
  options?: CascadeOptions,
): CascadeLlmProvider {
  return new CascadeLlmProvider(tiers, options);
}
