import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import {
  BudgetExceededError,
  BudgetGuard,
  CascadeLlmProvider,
  McpClient,
  promptWithSchema,
  z,
} from "../../runtime/dist/index.js";

/** Pure-JS deterministic PRNG (`splitmix64` seeding + `xorshift64*` stream). Zero deps. */
export function createRng(seed) {
  const MASK = 0xffffffffffffffffn;
  let s = (BigInt(seed) + 0x9e3779b97f4a7c15n) & MASK;
  s = ((s ^ (s >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK;
  s = ((s ^ (s >> 27n)) * 0x94d049bb133111ebn) & MASK;
  s = (s ^ (s >> 31n)) & MASK;
  let state = s === 0n ? 0xd1b54a32d192ed03n : s;

  return {
    nextU64() {
      let x = state;
      x = (x ^ (x >> 12n)) & MASK;
      x = (x ^ (x << 25n)) & MASK;
      x = (x ^ (x >> 27n)) & MASK;
      state = x;
      return (x * 0x2545f4914f6cdd1dn) & MASK;
    },
    nextInt(maxExclusive) {
      if (maxExclusive <= 1) return 0;
      return Number(this.nextU64() % BigInt(maxExclusive));
    },
    chance(numerator, denominator) {
      return Number(this.nextU64() % BigInt(denominator)) < numerator;
    },
  };
}

function roundUsd(v) {
  return Math.round(v * 1e10) / 1e10;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runRuntimeRaceSuite({ seed = 20261222n, deep = false } = {}) {
  const startedAt = performance.now();
  const rng = createRng(BigInt(seed) ^ 0x425544474554n);
  const burstSizes = deep ? [50, 250, 1000, 2500] : [50, 250, 1000];

  let budgetOverruns = 0;
  let stepOverruns = 0;
  let leakedReservations = 0;
  let floatDriftEvents = 0;
  let totalSimulatedCalls = 0;
  let totalCommittedCalls = 0;
  let totalRejectedCalls = 0;
  let totalFailedReleasedCalls = 0;

  const burstResults = [];

  for (const n of burstSizes) {
    // 1a. Cost-capped burst
    {
      const maxCost = 0.05;
      const maxSteps = n + 100;
      const callCost = 0.005; // Exactly 10 calls allowed
      const budget = new BudgetGuard(maxCost, maxSteps);
      const client = new McpClient("local://race-cost", {
        allowList: ["charge"],
        budget,
        costPerCall: callCost,
      });

      let maxObservedTotalCost = 0;
      let maxObservedTotalSteps = 0;
      let handlerCalls = 0;

      client.registerTool(
        "charge",
        async (args) => {
          handlerCalls += 1;
          const snap = budget.snapshot();
          const res = budget.reserved();
          const totalCost = roundUsd(snap.spentCost + res.cost);
          const totalSteps = snap.usedSteps + res.steps;
          if (totalCost > maxObservedTotalCost) maxObservedTotalCost = totalCost;
          if (totalSteps > maxObservedTotalSteps) maxObservedTotalSteps = totalSteps;
          if (totalCost > maxCost) budgetOverruns += 1;
          if (totalSteps > maxSteps) stepOverruns += 1;

          const delay = args.delayMs;
          if (delay > 0) await sleep(delay);
          if (args.shouldFail) {
            throw new Error("simulated transient failure");
          }
          return { ok: true, id: args.idx };
        },
        { riskTier: "read" },
      );

      const tasks = [];
      for (let i = 0; i < n; i += 1) {
        const delayMs = rng.nextInt(3);
        const shouldFail = rng.chance(1, 5);
        tasks.push(client.call("charge", { idx: i, delayMs, shouldFail }));
      }
      const outcomes = await Promise.allSettled(tasks);
      totalSimulatedCalls += n;

      const fulfilled = outcomes.filter((o) => o.status === "fulfilled").length;
      const failedHandler = outcomes.filter(
        (o) => o.status === "rejected" && o.reason?.code === "MCP_TOOL_EXECUTION_FAILED",
      ).length;
      const rejectedBudget = outcomes.filter(
        (o) => o.status === "rejected" && o.reason?.code === "BUDGET_COST_EXCEEDED",
      ).length;

      totalCommittedCalls += fulfilled;
      totalFailedReleasedCalls += failedHandler;
      totalRejectedCalls += rejectedBudget;

      const finalSnap = budget.snapshot();
      const finalRes = budget.reserved();
      if (finalRes.cost !== 0 || finalRes.steps !== 0) {
        leakedReservations += finalRes.steps + (finalRes.cost > 0 ? 1 : 0);
      }
      if (finalSnap.spentCost > maxCost) budgetOverruns += 1;
      if (finalSnap.usedSteps > maxSteps) stepOverruns += 1;
      if (Math.abs(finalSnap.spentCost - roundUsd(fulfilled * callCost)) > 0) {
        floatDriftEvents += 1;
      }

      burstResults.push({
        kind: "cost_capped",
        burst_size: n,
        max_cost_usd: maxCost,
        call_cost_usd: callCost,
        handler_invocations: handlerCalls,
        committed: fulfilled,
        failed_released: failedHandler,
        rejected_budget: rejectedBudget,
        max_observed_committed_plus_reserved_usd: maxObservedTotalCost,
        final_spent_usd: finalSnap.spentCost,
        final_reserved_cost: finalRes.cost,
        final_reserved_steps: finalRes.steps,
      });
    }

    // 1b. Step-capped burst
    {
      const maxCost = 10.0;
      const maxSteps = 12;
      const callCost = 0.001;
      const budget = new BudgetGuard(maxCost, maxSteps);
      const client = new McpClient("local://race-steps", {
        allowList: ["step_op"],
        budget,
        costPerCall: callCost,
      });

      let maxObservedTotalSteps = 0;
      let handlerCalls = 0;

      client.registerTool(
        "step_op",
        async (args) => {
          handlerCalls += 1;
          const snap = budget.snapshot();
          const res = budget.reserved();
          const totalSteps = snap.usedSteps + res.steps;
          if (totalSteps > maxObservedTotalSteps) maxObservedTotalSteps = totalSteps;
          if (totalSteps > maxSteps) stepOverruns += 1;
          if (args.delayMs > 0) await sleep(args.delayMs);
          if (args.shouldFail) throw new Error("simulated step failure");
          return { ok: true };
        },
        { riskTier: "read" },
      );

      const tasks = [];
      for (let i = 0; i < n; i += 1) {
        tasks.push(
          client.call("step_op", {
            delayMs: rng.nextInt(3),
            shouldFail: rng.chance(1, 5),
          }),
        );
      }
      const outcomes = await Promise.allSettled(tasks);
      totalSimulatedCalls += n;

      const fulfilled = outcomes.filter((o) => o.status === "fulfilled").length;
      const failedHandler = outcomes.filter(
        (o) => o.status === "rejected" && o.reason?.code === "MCP_TOOL_EXECUTION_FAILED",
      ).length;
      const rejectedBudget = outcomes.filter(
        (o) => o.status === "rejected" && o.reason?.code === "BUDGET_STEPS_EXCEEDED",
      ).length;

      totalCommittedCalls += fulfilled;
      totalFailedReleasedCalls += failedHandler;
      totalRejectedCalls += rejectedBudget;

      const finalSnap = budget.snapshot();
      const finalRes = budget.reserved();
      if (finalRes.cost !== 0 || finalRes.steps !== 0) {
        leakedReservations += finalRes.steps + (finalRes.cost > 0 ? 1 : 0);
      }
      if (finalSnap.usedSteps > maxSteps) stepOverruns += 1;
      if (finalSnap.spentCost > maxCost) budgetOverruns += 1;

      burstResults.push({
        kind: "step_capped",
        burst_size: n,
        max_steps: maxSteps,
        handler_invocations: handlerCalls,
        committed: fulfilled,
        failed_released: failedHandler,
        rejected_budget: rejectedBudget,
        max_observed_used_plus_reserved_steps: maxObservedTotalSteps,
        final_used_steps: finalSnap.usedSteps,
        final_reserved_steps: finalRes.steps,
      });
    }
  }

  // 2. Float Precision Stress (1,200 micro-cost calls default / 3,000 deep)
  const microAttempts = deep ? 3000 : 1200;
  const microCap = deep ? 0.25 : 0.1;
  const microUnit = 0.0001;
  const expectedMicroAllowed = Math.round(microCap / microUnit);
  const microBudget = new BudgetGuard(microCap, microAttempts + 10);
  let microAllowed = 0;
  let microRejected = 0;

  for (let i = 0; i < microAttempts; i += 1) {
    try {
      const r = microBudget.reserveStep(microUnit, `micro_${i}`);
      r.commit(microUnit);
      microAllowed += 1;
    } catch (err) {
      if (err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED") {
        microRejected += 1;
      } else {
        throw err;
      }
    }
  }
  const microSnap = microBudget.snapshot();
  const microRes = microBudget.reserved();
  const driftUsd = Math.abs(microSnap.spentCost - microCap);
  if (microAllowed !== expectedMicroAllowed || driftUsd !== 0 || microSnap.remainingCost !== 0) {
    floatDriftEvents += 1;
  }
  if (microSnap.spentCost > microCap) budgetOverruns += 1;
  if (microRes.cost !== 0 || microRes.steps !== 0) leakedReservations += 1;

  // Verify strict 1e-9 boundary rejection at exact cap
  let epsilonBlocked = false;
  try {
    microBudget.check(1e-9, 0);
  } catch (err) {
    if (err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED") {
      epsilonBlocked = true;
    }
  }
  if (!epsilonBlocked) budgetOverruns += 1;

  // 3. Synchronous-Throw Reservation Release (100 MCP sync throws + LLM/Cascade BudgetExceededError)
  const syncThrowIterations = 100;
  const syncBudget = new BudgetGuard(1.0, syncThrowIterations);
  const syncClient = new McpClient("local://sync-throw", {
    allowList: ["boom", "good"],
    budget: syncBudget,
    costPerCall: 0.01,
  });
  syncClient.registerTool(
    "boom",
    () => {
      throw new Error("synchronous handler fault");
    },
    { riskTier: "read" },
  );
  syncClient.registerTool("good", () => ({ ok: true }), { riskTier: "read" });

  let syncThrowsCaught = 0;
  for (let i = 0; i < syncThrowIterations; i += 1) {
    try {
      await syncClient.call("boom", {});
    } catch {
      syncThrowsCaught += 1;
    }
  }
  const syncRes = syncBudget.reserved();
  const syncSnap = syncBudget.snapshot();
  if (syncRes.cost !== 0 || syncRes.steps !== 0) {
    leakedReservations += syncRes.steps + (syncRes.cost > 0 ? 1 : 0);
  }
  if (syncSnap.spentCost !== 0 || syncSnap.usedSteps !== 0) {
    leakedReservations += syncSnap.usedSteps;
  }
  // Confirm full budget remained usable after 100 synchronous throws
  await syncClient.call("good", {});
  const afterGoodSnap = syncBudget.snapshot();

  // promptWithSchema & CascadeLlmProvider BudgetExceededError release check
  const llmBudget = new BudgetGuard(5.0, 4);
  try {
    await promptWithSchema({
      prompt: "test",
      schema: z.object({ ok: z.boolean() }),
      model: "gemini-2.5-flash",
      budget: llmBudget,
      llm: {
        name: "mock",
        complete: async () => {
          throw new BudgetExceededError("cost", 10, 5);
        },
      },
    });
  } catch (err) {
    if (!(err instanceof BudgetExceededError)) throw err;
  }
  const cascade = new CascadeLlmProvider(
    [
      {
        tier: "local",
        model: "llama3.2",
        provider: {
          name: "ollama",
          complete: async () => {
            throw new BudgetExceededError("steps", 5, 4);
          },
        },
      },
    ],
    { budget: llmBudget },
  );
  try {
    await cascade.complete({ model: "llama3.2", prompt: "test" });
  } catch (err) {
    if (!(err instanceof BudgetExceededError)) throw err;
  }
  try {
    await cascade.executeWithValidation({
      prompt: "test",
      schema: z.object({ ok: z.boolean() }),
      budget: llmBudget,
    });
  } catch (err) {
    if (!(err instanceof BudgetExceededError)) throw err;
  }
  const llmRes = llmBudget.reserved();
  if (llmRes.cost !== 0 || llmRes.steps !== 0) {
    leakedReservations += llmRes.steps + (llmRes.cost > 0 ? 1 : 0);
  }

  const passed =
    budgetOverruns === 0 &&
    stepOverruns === 0 &&
    leakedReservations === 0 &&
    floatDriftEvents === 0 &&
    epsilonBlocked &&
    syncThrowsCaught === syncThrowIterations &&
    afterGoodSnap.usedSteps === 1;

  return {
    suite: "runtime_race",
    concurrency_scope: "single-process-event-loop",
    seed: String(seed),
    deep,
    duration_ms: Math.round(performance.now() - startedAt),
    passed,
    total_simulated_calls: totalSimulatedCalls + microAttempts + syncThrowIterations + 1,
    total_committed_calls: totalCommittedCalls + microAllowed + 1,
    total_rejected_calls: totalRejectedCalls + microRejected,
    total_failed_released_calls: totalFailedReleasedCalls + syncThrowsCaught,
    budget_overruns: budgetOverruns,
    step_overruns: stepOverruns,
    leaked_reservations: leakedReservations,
    float_drift_events: floatDriftEvents,
    burst_results: burstResults,
    float_precision: {
      attempts: microAttempts,
      unit_cost_usd: microUnit,
      max_cost_usd: microCap,
      expected_allowed: expectedMicroAllowed,
      actual_allowed: microAllowed,
      rejected: microRejected,
      final_spent_usd: microSnap.spentCost,
      final_remaining_usd: microSnap.remainingCost,
      ieee754_drift_usd: driftUsd,
      epsilon_1e9_overrun_blocked: epsilonBlocked,
    },
    sync_throw_release: {
      mcp_sync_throws: syncThrowIterations,
      throws_caught: syncThrowsCaught,
      reserved_after_throws: syncRes,
      spent_after_throws_usd: syncSnap.spentCost,
      used_steps_after_throws: syncSnap.usedSteps,
      usable_after_throws: afterGoodSnap.usedSteps === 1,
      llm_and_cascade_reserved_after_budget_error: llmRes,
    },
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const args = process.argv.slice(2);
  let seed = 20261222n;
  let deep = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--seed") seed = BigInt(args[++i]);
    if (args[i] === "--deep") deep = true;
  }
  const result = await runRuntimeRaceSuite({ seed, deep });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.passed ? 0 : 1);
}
