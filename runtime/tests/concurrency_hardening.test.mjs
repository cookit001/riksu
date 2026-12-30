import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import {
  BudgetExceededError,
  BudgetGuard,
  InMemoryReplayStore,
  McpClient,
  RiksuError,
  promptWithSchema,
  verifyWebhookApproval,
  z,
} from "../dist/index.js";

/** Pure-JS deterministic PRNG (`splitmix64` seeding + `xorshift64*` stream). */
function createRng(seed) {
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

function roundUsd(value) {
  return Math.round(value * 1e10) / 1e10;
}

async function randomYield(rng) {
  const mode = rng.nextInt(5);
  if (mode === 0) {
    await Promise.resolve();
  } else if (mode === 1) {
    await new Promise((resolve) => queueMicrotask(resolve));
  } else if (mode === 2) {
    await new Promise((resolve) => setImmediate(resolve));
  } else if (mode === 3) {
    const ms = rng.nextInt(4);
    await new Promise((resolve) => setTimeout(resolve, ms));
  } else {
    const ticks = 1 + rng.nextInt(4);
    for (let i = 0; i < ticks; i += 1) {
      await Promise.resolve();
    }
  }
}

function signWebhook(body, tsSec, secret) {
  return `sha256=${createHmac("sha256", secret).update(`${tsSec}.${body}`, "utf8").digest("hex")}`;
}

// ============================================================================
// 1. Webhook Replay Concurrency & TTL Hardening
// ============================================================================
{
  const secret = "webhook-concurrency-secret-v022";
  const baseNowMs = 1_750_000_000_000;
  const baseNowSec = Math.floor(baseNowMs / 1000);
  const body = JSON.stringify({ checkpointId: "chk_concurrent_1", approved: true });
  const sig = signWebhook(body, baseNowSec, secret);
  const headers = {
    "x-riksu-timestamp": String(baseNowSec),
    "x-riksu-signature": sig,
  };

  // 1a. 50 identical concurrent requests against InMemoryReplayStore
  {
    const store = new InMemoryReplayStore({ maxEntries: 100, now: () => baseNowMs });
    const outcomes = await Promise.allSettled(
      Array.from({ length: 50 }, () =>
        verifyWebhookApproval({
          headers,
          rawBody: body,
          secret,
          replayStore: store,
          nowMs: baseNowMs,
        }),
      ),
    );
    const accepted = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");
    assert.equal(accepted.length, 1, `expected exactly 1 accepted, got ${accepted.length}`);
    assert.equal(rejected.length, 49, `expected 49 rejected, got ${rejected.length}`);
    for (const r of rejected) {
      assert.ok(r.reason instanceof RiksuError);
      assert.equal(r.reason.code, "WEBHOOK_REPLAY_DETECTED");
    }
    assert.equal(store.size, 1);
  }

  // 1b. 50 identical concurrent requests against a slow/yielding async ReplayStore
  //     with naive check-then-set inside consume() (verifies in-flight claim prevents race)
  {
    const rng = createRng(99112233n);
    const seen = new Set();
    const slowConsumeStore = {
      async has(id) {
        await randomYield(rng);
        return seen.has(id);
      },
      async consume(id) {
        // Deliberately non-atomic check-then-set with async yield
        if (seen.has(id)) {
          return false;
        }
        await randomYield(rng);
        seen.add(id);
        return true;
      },
    };
    const outcomes = await Promise.allSettled(
      Array.from({ length: 50 }, () =>
        verifyWebhookApproval({
          headers,
          rawBody: body,
          secret,
          replayStore: slowConsumeStore,
          nowMs: baseNowMs,
        }),
      ),
    );
    const accepted = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");
    assert.equal(accepted.length, 1, `slow consume: expected 1 accepted, got ${accepted.length}`);
    assert.equal(rejected.length, 49);
    for (const r of rejected) {
      assert.ok(r.reason instanceof RiksuError);
      assert.equal(r.reason.code, "WEBHOOK_REPLAY_DETECTED");
    }
  }

  // 1c. 50 identical concurrent requests against a slow/yielding async insertIfAbsent store
  {
    const rng = createRng(44556677n);
    const seen = new Set();
    const recordedTtls = [];
    const slowAtomicStore = {
      async insertIfAbsent(id, ttlSeconds) {
        recordedTtls.push(ttlSeconds);
        await randomYield(rng);
        if (seen.has(id)) {
          return false;
        }
        seen.add(id);
        await randomYield(rng);
        return true;
      },
      async consume(id, ttlSeconds) {
        return this.insertIfAbsent(id, ttlSeconds);
      },
    };
    const outcomes = await Promise.allSettled(
      Array.from({ length: 50 }, () =>
        verifyWebhookApproval({
          headers,
          rawBody: body,
          secret,
          replayStore: slowAtomicStore,
          nowMs: baseNowMs,
        }),
      ),
    );
    const accepted = outcomes.filter((o) => o.status === "fulfilled");
    const rejected = outcomes.filter((o) => o.status === "rejected");
    assert.equal(accepted.length, 1, `slow insertIfAbsent: expected 1 accepted, got ${accepted.length}`);
    assert.equal(rejected.length, 49);
    for (const r of rejected) {
      assert.ok(r.reason instanceof RiksuError);
      assert.equal(r.reason.code, "WEBHOOK_REPLAY_DETECTED");
    }
    assert.deepEqual(recordedTtls, [361]);
  }

  // 1d. TTL equals maxAgeSeconds + maxFutureSkewSeconds + 1 regardless of timestamp offset
  {
    const recorded = [];
    const recordingStore = {
      insertIfAbsent(id, ttlSeconds) {
        recorded.push({ id, ttlSeconds });
        return true;
      },
      consume(id, ttlSeconds) {
        return this.insertIfAbsent(id, ttlSeconds);
      },
    };
    for (const [label, offset] of [
      ["chk_ttl_now", 0],
      ["chk_ttl_old", -250],
      ["chk_ttl_future", 60],
    ]) {
      const ts = baseNowSec + offset;
      const b = JSON.stringify({ checkpointId: label, approved: true });
      await verifyWebhookApproval({
        headers: {
          "x-riksu-timestamp": String(ts),
          "x-riksu-signature": signWebhook(b, ts, secret),
        },
        rawBody: b,
        secret,
        replayStore: recordingStore,
        nowMs: baseNowMs,
      });
    }
    assert.deepEqual(
      recorded.map((r) => r.ttlSeconds),
      [361, 361, 361],
    );
  }

  // 1e. Max-future-skewed webhook remains blocked at +360_999ms and expires at +361_000ms
  {
    let clockMs = baseNowMs;
    const store = new InMemoryReplayStore({ now: () => clockMs });
    const futureTs = baseNowSec + 60;
    const b = JSON.stringify({ checkpointId: "chk_future_edge", approved: true });
    const s = signWebhook(b, futureTs, secret);

    await verifyWebhookApproval({
      headers: { "x-riksu-timestamp": String(futureTs), "x-riksu-signature": s },
      rawBody: b,
      secret,
      replayStore: store,
      nowMs: clockMs,
    });

    clockMs = baseNowMs + 360_999;
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: { "x-riksu-timestamp": String(futureTs), "x-riksu-signature": s },
          rawBody: b,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_REPLAY_DETECTED",
    );

    clockMs = baseNowMs + 361_000;
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: { "x-riksu-timestamp": String(futureTs), "x-riksu-signature": s },
          rawBody: b,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_TIMESTAMP_EXPIRED",
    );
  }

  // 1f. Invalid TTL, invalid nowMs, and duplicate JSON keys rejected strictly
  {
    const store = new InMemoryReplayStore({ now: () => baseNowMs });
    for (const badTtl of [Number.NaN, 0, -5, Number.POSITIVE_INFINITY]) {
      assert.throws(
        () => store.insertIfAbsent("chk_bad_ttl", badTtl),
        (err) => err instanceof RiksuError && err.code === "WEBHOOK_CONFIG_INVALID",
      );
    }
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers,
          rawBody: body,
          secret,
          replayStore: store,
          nowMs: Number.NaN,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_CONFIG_INVALID",
    );
    const dupBody = '{"checkpointId":"chk_fake","checkpointId":"chk_real","approved":true}';
    const dupSig = signWebhook(dupBody, baseNowSec, secret);
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(baseNowSec),
            "x-riksu-signature": dupSig,
          },
          rawBody: dupBody,
          secret,
          replayStore: store,
          nowMs: baseNowMs,
        }),
      (err) => err instanceof RiksuError && err.code === "DUPLICATE_JSON_KEY",
    );
  }

  console.log("[Concurrency Hardening - 1] Verified atomic webhook replay protection, in-flight dedup & TTL");
}

// ============================================================================
// 2. Randomized-Yield Reservation Concurrency Stress Tests
// ============================================================================
const SEEDS = [20261230n, 133742n, 987654321n, 3141592653n, 2718281828n];

function assertBudgetInvariants(budget, label) {
  const snap = budget.snapshot();
  const res = budget.reserved();
  const maxCostRounded = roundUsd(budget.maxCost);
  assert.ok(snap.spentCost >= 0, `${label}: negative spentCost ${snap.spentCost}`);
  assert.ok(res.cost >= 0, `${label}: negative reserved cost ${res.cost}`);
  assert.ok(snap.usedSteps >= 0, `${label}: negative usedSteps ${snap.usedSteps}`);
  assert.ok(res.steps >= 0, `${label}: negative reserved steps ${res.steps}`);
  assert.ok(snap.remainingCost >= 0, `${label}: negative remainingCost ${snap.remainingCost}`);
  assert.ok(snap.remainingSteps >= 0, `${label}: negative remainingSteps ${snap.remainingSteps}`);
  assert.ok(
    snap.spentCost <= maxCostRounded,
    `${label}: spentCost ${snap.spentCost} exceeded maxCost ${maxCostRounded}`,
  );
  assert.ok(
    roundUsd(snap.spentCost + res.cost) <= maxCostRounded,
    `${label}: spent+reserved ${roundUsd(snap.spentCost + res.cost)} exceeded maxCost ${maxCostRounded}`,
  );
  assert.ok(
    snap.usedSteps <= budget.maxSteps,
    `${label}: usedSteps ${snap.usedSteps} exceeded maxSteps ${budget.maxSteps}`,
  );
  assert.ok(
    snap.usedSteps + res.steps <= budget.maxSteps,
    `${label}: used+reserved steps ${snap.usedSteps + res.steps} exceeded maxSteps ${budget.maxSteps}`,
  );
}

function assertSettledBudgetClean(budget, label) {
  assertBudgetInvariants(budget, label);
  const snap = budget.snapshot();
  const res = budget.reserved();
  assert.equal(res.cost, 0, `${label}: leaked reserved cost ${res.cost}`);
  assert.equal(res.steps, 0, `${label}: leaked reserved steps ${res.steps}`);
  const historySum = roundUsd(
    budget.getHistory().reduce((acc, entry) => acc + entry.costUsd, 0),
  );
  assert.equal(
    snap.spentCost,
    historySum,
    `${label}: spentCost ${snap.spentCost} drifted from history sum ${historySum}`,
  );
}

// 2a. Scenario A: Direct BudgetGuard.reserveStep randomized-yield stress
for (const seed of SEEDS) {
  const rng = createRng(seed ^ 0xa1b2c3d4n);
  const maxCost = 0.05;
  const maxSteps = 12;
  const budget = new BudgetGuard(maxCost, maxSteps);
  const tasks = [];

  for (let i = 0; i < 120; i += 1) {
    tasks.push(
      (async () => {
        await randomYield(rng);

        // Mix in direct recordCost / recordStep calls
        const directRoll = rng.nextInt(15);
        if (directRoll === 0) {
          try {
            budget.recordCost(0.002 + rng.nextInt(5) * 0.001, `direct_cost_${i}`);
          } catch (err) {
            if (!(err instanceof BudgetExceededError)) throw err;
          }
          assertBudgetInvariants(budget, `seed=${seed}:direct_cost:${i}`);
          return;
        }
        if (directRoll === 1) {
          try {
            budget.recordStep(0.002 + rng.nextInt(5) * 0.001, `direct_step_${i}`);
          } catch (err) {
            if (!(err instanceof BudgetExceededError)) throw err;
          }
          assertBudgetInvariants(budget, `seed=${seed}:direct_step:${i}`);
          return;
        }

        const est = roundUsd(0.003 + rng.nextInt(10) * 0.001);
        let reservation;
        try {
          reservation = budget.reserveStep(est, `task_${i}`);
        } catch (err) {
          if (!(err instanceof BudgetExceededError)) throw err;
          assertBudgetInvariants(budget, `seed=${seed}:reserve_reject:${i}`);
          return;
        }
        assertBudgetInvariants(budget, `seed=${seed}:after_reserve:${i}`);

        await randomYield(rng);
        assertBudgetInvariants(budget, `seed=${seed}:mid_work:${i}`);
        await randomYield(rng);

        const mode = rng.nextInt(5);
        try {
          if (mode === 0) {
            // Exact cost commit
            reservation.commit(est, `exact_${i}`);
          } else if (mode === 1) {
            // Partial cost commit (refunds remainder)
            const actual = roundUsd(est * (0.2 + rng.nextInt(6) * 0.1));
            reservation.commit(actual, `partial_${i}`);
          } else if (mode === 2) {
            // Over-estimate commit (may exceed cap; must fail without leaking or overspending)
            const actual = roundUsd(est + 0.005 + rng.nextInt(25) * 0.002);
            reservation.commit(actual, `over_${i}`);
          } else if (mode === 3) {
            // Failed release without consuming step
            reservation.release(0, false, `rel_free_${i}`);
          } else {
            // Failed release consuming step and optionally partial cost
            const failCost = rng.chance(1, 2) ? roundUsd(rng.nextInt(4) * 0.001) : 0;
            reservation.release(failCost, true, `rel_step_${i}`);
          }
        } catch (err) {
          if (!(err instanceof BudgetExceededError)) throw err;
        }

        // Redundant double-commit / double-release calls must be idempotent no-ops
        if (rng.chance(1, 2)) {
          reservation.commit(est, `dup_commit_${i}`);
        }
        if (rng.chance(1, 2)) {
          reservation.release(0, false, `dup_release_${i}`);
        }
        assertBudgetInvariants(budget, `seed=${seed}:after_settle:${i}`);
      })(),
    );
  }

  await Promise.all(tasks);
  assertSettledBudgetClean(budget, `ScenarioA:seed=${seed}`);
}

// 2b. Scenario B: McpClient.call() randomized-yield concurrency stress
for (const seed of SEEDS) {
  const rng = createRng(seed ^ 0x55aa55aan);
  const maxCost = 0.04;
  const maxSteps = 10;
  const baseCost = 0.005;
  const budget = new BudgetGuard(maxCost, maxSteps);
  const outSchema = z.object({ ok: z.literal(true), idx: z.number() });

  const client = new McpClient("local://stress-mcp", {
    allowList: ["op"],
    budget,
    costPerCall: baseCost,
    beforeCall: async (ctx) => {
      await randomYield(rng);
      assertBudgetInvariants(budget, `ScenarioB:beforeCall:seed=${seed}`);
      const roll = rng.nextInt(6);
      if (roll === 0) {
        // Handled with lower cost
        return { handled: true, result: { ok: true, idx: ctx.args.idx }, costUsd: 0.002 };
      }
      if (roll === 1) {
        // Handled with equal cost
        return { handled: true, result: { ok: true, idx: ctx.args.idx }, costUsd: baseCost };
      }
      if (roll === 2) {
        // Handled with higher cost (may exceed cap)
        return {
          handled: true,
          result: { ok: true, idx: ctx.args.idx },
          costUsd: roundUsd(baseCost + 0.01 + rng.nextInt(4) * 0.01),
        };
      }
      return { handled: false };
    },
  });

  client.registerTool(
    "op",
    async (args) => {
      await randomYield(rng);
      assertBudgetInvariants(budget, `ScenarioB:handler:seed=${seed}`);
      if (args.syncBoom) {
        throw new Error("sync boom");
      }
      await randomYield(rng);
      if (args.asyncBoom) {
        throw new Error("async boom");
      }
      if (args.badOutput) {
        return { ok: false, idx: "invalid" };
      }
      return { ok: true, idx: args.idx };
    },
    { riskTier: "read", outputSchema: outSchema },
  );

  // Also test genuine synchronous throw without awaiting inside handler
  client.registerTool(
    "sync_op",
    () => {
      throw new Error("immediate sync throw");
    },
    { riskTier: "read" },
  );

  const tasks = [];
  for (let i = 0; i < 100; i += 1) {
    tasks.push(
      (async () => {
        await randomYield(rng);
        return client.call("op", {
          idx: i,
          syncBoom: rng.chance(1, 8),
          asyncBoom: rng.chance(1, 8),
          badOutput: rng.chance(1, 8),
        });
      })(),
    );
  }

  const outcomes = await Promise.allSettled(tasks);
  const fulfilledCount = outcomes.filter((o) => o.status === "fulfilled").length;
  assertSettledBudgetClean(budget, `ScenarioB:seed=${seed}`);
  assert.equal(
    budget.snapshot().usedSteps,
    fulfilledCount,
    `ScenarioB:seed=${seed}: usedSteps ${budget.snapshot().usedSteps} != fulfilled ${fulfilledCount}`,
  );
}

// 2c. Scenario C: BudgetGuard.reset() epoch isolation & promptWithSchema invalid costUsd release
{
  const budget = new BudgetGuard(1.0, 5);
  const staleRes = budget.reserveStep(0.4, "before_reset");
  assert.deepEqual(budget.reserved(), { cost: 0.4, steps: 1 });
  budget.reset();
  assert.deepEqual(budget.reserved(), { cost: 0, steps: 0 });
  assert.equal(budget.snapshot().spentCost, 0);
  assert.equal(budget.snapshot().usedSteps, 0);

  // Post-reset reservation must remain intact even after stale pre-reset commit/release
  const freshRes = budget.reserveStep(0.2, "after_reset");
  staleRes.commit(0.4, "stale_commit");
  staleRes.release(0.3, true, "stale_release");
  assert.deepEqual(budget.reserved(), { cost: 0.2, steps: 1 });
  assert.equal(budget.snapshot().spentCost, 0);
  assert.equal(budget.snapshot().usedSteps, 0);
  freshRes.commit(0.2, "fresh_commit");
  assertSettledBudgetClean(budget, "ScenarioC:epoch_isolation");
  assert.equal(budget.snapshot().spentCost, 0.2);
  assert.equal(budget.snapshot().usedSteps, 1);

  const pBudget = new BudgetGuard(5.0, 3);
  await assert.rejects(
    () =>
      promptWithSchema({
        prompt: "invalid cost test",
        schema: z.object({ ok: z.boolean() }),
        model: "gemini-2.5-flash",
        budget: pBudget,
        llm: {
          name: "mock-nan",
          complete: async () => ({
            content: '{"ok":true}',
            costUsd: Number.NaN,
          }),
        },
      }),
    (err) => err instanceof RiksuError && err.code === "INVALID_BUDGET_USAGE",
  );
  assertSettledBudgetClean(pBudget, "ScenarioC:prompt_nan_release");
}

console.log(
  "[Concurrency Hardening - 2] Verified randomized-yield reservation stress (5 seeds x direct/MCP/epoch/NaN)",
);
