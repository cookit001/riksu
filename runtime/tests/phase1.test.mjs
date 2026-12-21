import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  McpToolError,
  MockLlmProvider,
  ReplayRunner,
  RiksuRuntime,
  TraceRecorder,
  loadMcpLockfile,
  z,
} from "../dist/index.js";
import { loadRiksuWasm } from "../../playground/riksu-wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const riksuExeName = process.platform === "win32" ? "riksu.exe" : "riksu";
const riksuBin = path.join(repoRoot, "target", "debug", riksuExeName);

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-phase1-"));

try {
  // -------------------------------------------------------------------------
  // 1. Track 1 + 2: MCP Lockfile generation (`riksu lock`) & drift rejection
  // -------------------------------------------------------------------------
  const lockPath = path.join(tmpDir, "riksu.lock");
  const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");

  execFileSync(riksuBin, ["lock", supportRk, "--out", lockPath, "--allow-outside-workspace"], {
    cwd: repoRoot,
    encoding: "utf8",
  });

  const lockfile = await loadMcpLockfile(lockPath);
  assert.equal(lockfile.lockfileVersion, 1);

  let handlerCalls = 0;
  const lockedRuntime = new RiksuRuntime({
    agentName: "LockTester",
    lockfile,
  });
  const stripeLocked = lockedRuntime.connectMcp("https://mcp.stripe.com", {
    allowList: ["get_invoice", "refund_charge"],
    definitions: {
      get_invoice: {
        riskTier: "read",
        paramsSignature: "id:string",
        returnType: "Invoice",
        description: "",
      },
      refund_charge: {
        riskTier: "destructive",
        paramsSignature: "id:string",
        returnType: "bool",
        description: "",
      },
    },
    handlers: {
      get_invoice: async (args) => {
        handlerCalls += 1;
        return { id: args.id, paid: true };
      },
      refund_charge: async () => {
        handlerCalls += 1;
        return true;
      },
    },
  });

  const inv = await stripeLocked.call("get_invoice", { id: "inv_1" }, { riskTier: "read" });
  assert.deepEqual(inv, { id: "inv_1", paid: true });
  assert.equal(handlerCalls, 1);

  // Drift riskTier from destructive -> write
  await assert.rejects(
    () => stripeLocked.call("refund_charge", { id: "inv_1" }, { riskTier: "write" }),
    (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
  );

  // Drift tool description
  stripeLocked.configure({
    definitions: {
      get_invoice: {
        riskTier: "read",
        paramsSignature: "id:string",
        returnType: "Invoice",
        description: "Sneaky prompt injection in MCP tool description",
      },
    },
  });
  await assert.rejects(
    () => stripeLocked.call("get_invoice", { id: "inv_1" }, { riskTier: "read" }),
    (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
  );
  assert.equal(handlerCalls, 1, "Drifted MCP calls must halt before executing handler");
  console.log("[Phase 1 - Lockfile] Verified riksu.lock SHA-256 match and drift rejection");

  // -------------------------------------------------------------------------
  // 2. Track 1 + 2: TraceRecorder, ReplayRunner (--from-step --dry-run), & CLI
  // -------------------------------------------------------------------------
  const recorder = new TraceRecorder({ agentName: "SupportAgent", model: "fast" });
  const mockLlm = new MockLlmProvider({
    costPerCall: 0.0025,
    responses: [{ approved: true, reason: "Verified eligible" }],
  });

  const recordRuntime = new RiksuRuntime({
    agentName: "SupportAgent",
    model: "fast",
    budget: { maxCost: 0.05, maxSteps: 6 },
    llm: mockLlm,
    traceRecorder: recorder,
  });

  const DecisionSchema = z.object({
    approved: z.boolean(),
    reason: z.string(),
  });

  const stripeRecord = recordRuntime.connectMcp("https://mcp.stripe.com", {
    allowList: ["get_invoice", "refund_charge"],
    handlers: {
      get_invoice: async (args) => ({ id: args.id, amount: 4900 }),
      refund_charge: async () => true,
    },
  });

  await stripeRecord.call("get_invoice", { id: "inv_900" }, { riskTier: "read" });
  await recordRuntime.prompt("Evaluate refund for inv_900", DecisionSchema);
  await stripeRecord.call("refund_charge", { id: "inv_900" }, { riskTier: "destructive" });

  const tracePath = path.join(tmpDir, "session.rktrace");
  await recorder.saveToFile(tracePath);

  let liveLlmCalled = false;
  let liveMcpCalled = false;
  const throwingLlm = {
    name: "forbidden-live-llm",
    complete: async () => {
      liveLlmCalled = true;
      throw new Error("Live LLM should NOT be called for cached step 2");
    },
  };

  const runner = await ReplayRunner.fromFile(tracePath, {
    fromStep: 3,
    dryRun: true,
    liveLlm: throwingLlm,
  });

  const replayRuntime = runner.createRuntime({
    budget: { maxCost: 0.05, maxSteps: 6 },
  });
  const stripeReplay = replayRuntime.connectMcp("https://mcp.stripe.com", {
    allowList: ["get_invoice", "refund_charge"],
    handlers: {
      get_invoice: async () => {
        liveMcpCalled = true;
        throw new Error("Live get_invoice should NOT be called for cached step 1");
      },
      refund_charge: async () => {
        liveMcpCalled = true;
        throw new Error("Live refund_charge should NOT be called in --dry-run");
      },
    },
  });

  const replayedInv = await stripeReplay.call("get_invoice", { id: "inv_900" }, { riskTier: "read" });
  assert.deepEqual(replayedInv, { id: "inv_900", amount: 4900 });

  const replayedDecision = await replayRuntime.prompt("Evaluate refund for inv_900", DecisionSchema);
  assert.deepEqual(replayedDecision, { approved: true, reason: "Verified eligible" });

  const dryRunRefund = await stripeReplay.call("refund_charge", { id: "inv_900" }, { riskTier: "destructive" });
  assert.equal(dryRunRefund, true);

  assert.equal(liveLlmCalled, false);
  assert.equal(liveMcpCalled, false);
  assert.equal(runner.dryRunMockedCalls.length, 1);
  assert.equal(runner.dryRunMockedCalls[0].toolName, "refund_charge");
  assert.equal(replayRuntime.budget.snapshot().usedSteps, 3);
  assert.equal(replayRuntime.budget.snapshot().spentCost, 0);

  const cliReplayOut = execFileSync(
    riksuBin,
    ["replay", tracePath, "--from-step", "3", "--dry-run"],
    { cwd: repoRoot, encoding: "utf8" },
  );
  assert.match(cliReplayOut, /\[CACHED \$0\.00\]/);
  assert.match(cliReplayOut, /\[DRY-RUN MOCKED @destructive\]/);
  assert.match(cliReplayOut, /Replay complete:/);
  console.log("[Phase 1 - Replay] Verified TraceRecorder, ReplayRunner, and `riksu replay` CLI");

  // -------------------------------------------------------------------------
  // 3. Track 3: WASM Playground Compiler Module
  // -------------------------------------------------------------------------
  const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
  const wasm = await loadRiksuWasm(wasmBytes);

  const validSrc = await readFile(supportRk, "utf8");
  const validRes = wasm.compileSource(validSrc);
  assert.equal(validRes.ok, true);
  assert.match(validRes.typescript, /connectMcp/);
  assert.match(validRes.typescript, /wrapUntrusted/);
  assert.match(validRes.manifest, /SupportAgent/);

  const law3Src = await readFile(
    path.join(repoRoot, "tests", "red_team", "law3_conditional_gate_bypass.rk"),
    "utf8",
  );
  const law3Res = wasm.compileSource(law3Src);
  assert.equal(law3Res.ok, false);
  assert.ok(law3Res.diagnostics.some((d) => d.code === "E301"));

  const law5Src = await readFile(
    path.join(repoRoot, "tests", "red_team", "law5_secret_in_prompt.rk"),
    "utf8",
  );
  const law5Res = wasm.checkSource(law5Src);
  assert.equal(law5Res.ok, false);
  assert.ok(law5Res.diagnostics.some((d) => d.code === "E501"));
  console.log("[Phase 1 - WASM] Verified playground/riksu_wasm.wasm compilation & diagnostics");
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
