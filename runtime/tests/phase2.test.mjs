import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  BudgetExceededError,
  BudgetGuard,
  ReplayRunner,
  RiksuRuntime,
  TraceRecorder,
  estimateConservativeInputTokens,
  providers,
  resolveModelPricing,
  z,
} from "../dist/index.js";
import { loadRiksuWasm } from "../../playground/riksu-wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const riksuExeName = process.platform === "win32" ? "riksu.exe" : "riksu";
const riksuBin = path.join(repoRoot, "target", "debug", riksuExeName);

function startMockServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(async (req, res) => {
      let raw = "";
      for await (const chunk of req) {
        raw += chunk.toString("utf8");
      }
      const body = raw ? JSON.parse(raw) : {};
      await handler(req, res, body);
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
        close: () => new Promise((r) => server.close(() => r())),
      });
    });
  });
}

const DecisionSchema = z.object({
  approved: z.boolean(),
  reason: z.string(),
});

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-phase2-"));

try {
  // -------------------------------------------------------------------------
  // 1. Token Upper-Bound & Unknown-Model Conservative Fallback Checks
  // -------------------------------------------------------------------------
  const nonAscii = "🚨".repeat(10); // 40 UTF-8 bytes, only 20 JS UTF-16 code units
  assert.equal(estimateConservativeInputTokens(nonAscii), 20);
  const unknownPricing = resolveModelPricing("mystery-future-model-x", "cloud");
  assert.equal(unknownPricing.inputPer1M, 3.0);
  assert.equal(unknownPricing.outputPer1M, 15.0);

  // -------------------------------------------------------------------------
  // 2. Cascade Fallback over Local HTTP Mocks + Zero Retry Multiplication
  // -------------------------------------------------------------------------
  let localHits = 0;
  let cloudHits = 0;
  let cloudLastMaxTokens = 0;

  const localSrv = await startMockServer(async (_req, res) => {
    localHits += 1;
    if (localHits === 1) {
      // Scenario A: HTTP 500 -> should escalate immediately with httpRetries: 0
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "local ollama crashed" }));
      return;
    }
    // Scenario B: HTTP 200 with invalid JSON -> should escalate after tier retries
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ message: { content: "not valid json" }, prompt_eval_count: 10, eval_count: 5 }));
  });

  const cloudSrv = await startMockServer(async (_req, res, body) => {
    cloudHits += 1;
    cloudLastMaxTokens = body.max_tokens ?? 0;
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        choices: [{ message: { content: JSON.stringify({ approved: true, reason: "cloud verified" }) } }],
        usage: { prompt_tokens: 1000, completion_tokens: 500 },
      }),
    );
  });

  try {
    const escalations = [];
    const recorder = new TraceRecorder({ agentName: "CascadeAgent", model: "llama3.2" });
    const cascade = providers.cascade(
      [
        { tier: "local", model: "llama3.2", baseUrl: localSrv.baseUrl, maxRetries: 0 },
        { tier: "cloud", model: "gpt-4o-mini", baseUrl: cloudSrv.baseUrl },
      ],
      { onEscalation: (ev) => escalations.push(ev) },
    );

    const rt1 = new RiksuRuntime({
      agentName: "CascadeAgent",
      budget: { maxCost: 0.05, maxSteps: 6 },
      llm: cascade,
      traceRecorder: recorder,
    });

    const t0 = Date.now();
    const resA = await rt1.prompt("Evaluate refund", DecisionSchema);
    const elapsedA = Date.now() - t0;
    assert.deepEqual(resA, { approved: true, reason: "cloud verified" });
    assert.equal(localHits, 1);
    assert.equal(cloudHits, 1);
    assert.ok(cloudLastMaxTokens > 0 && cloudLastMaxTokens <= 1024);
    assert.ok(elapsedA < 2000, `Cascade should escalate immediately without nested backoff (${elapsedA}ms)`);
    assert.equal(escalations.length, 1);
    assert.equal(escalations[0].fromTier, "local");
    assert.equal(escalations[0].toTier, "cloud");

    // Verify exact token-to-USD cost for gpt-4o-mini: (1000 * 0.15 + 500 * 0.60) / 1e6 = 0.00045
    assert.equal(rt1.budget.snapshot().usedSteps, 2); // 1 failed local + 1 cloud
    assert.equal(rt1.budget.snapshot().spentCost, 0.00045);

    // Scenario B: Invalid JSON from local escalates to cloud
    const resB = await rt1.prompt("Evaluate second refund", DecisionSchema);
    assert.deepEqual(resB, { approved: true, reason: "cloud verified" });
    assert.equal(localHits, 2);
    assert.equal(cloudHits, 2);

    // Verify .rktrace recorded tier & escalatedFrom metadata
    const traceEvents = recorder.getEvents();
    assert.equal(traceEvents.length, 2);
    assert.equal(traceEvents[0].kind, "llm");
    assert.equal(traceEvents[0].tier, "cloud");
    assert.deepEqual(traceEvents[0].escalatedFrom, ["local:llama3.2"]);

    // -----------------------------------------------------------------------
    // 3. Standalone Single-Provider HTTP 429 Exponential Backoff
    // -----------------------------------------------------------------------
    let rateLimitHits = 0;
    const rateSrv = await startMockServer(async (_req, res) => {
      rateLimitHits += 1;
      if (rateLimitHits === 1) {
        res.writeHead(429, { "content-type": "application/json", "retry-after": "0" });
        res.end(JSON.stringify({ error: "rate limited" }));
        return;
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          choices: [{ message: { content: JSON.stringify({ approved: false, reason: "backoff ok" }) } }],
          usage: { prompt_tokens: 100, completion_tokens: 50 },
        }),
      );
    });
    try {
      const standalone = providers.openai({
        model: "gpt-4o-mini",
        baseUrl: rateSrv.baseUrl,
        httpRetries: 2,
      });
      const rtStandalone = new RiksuRuntime({
        agentName: "StandaloneRetry",
        budget: { maxCost: 0.05, maxSteps: 4 },
        llm: standalone,
      });
      const retryRes = await rtStandalone.prompt("Retry test", DecisionSchema);
      assert.deepEqual(retryRes, { approved: false, reason: "backoff ok" });
      assert.equal(rateLimitHits, 2);
    } finally {
      await rateSrv.close();
    }

    // -----------------------------------------------------------------------
    // 4. Strict BudgetGuard Halting Mid-Cascade (Cost & Steps)
    // -----------------------------------------------------------------------
    let frontierHits = 0;
    const frontierSrv = await startMockServer(async (_req, res) => {
      frontierHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ content: [{ text: "{}" }], usage: { input_tokens: 10, output_tokens: 5 } }));
    });
    try {
      // Frontier opus-4 ($15/$75 per 1M): 32 output tokens alone = $0.0024 > $0.001 maxCost
      // Pre-flight upper-bound reservation MUST reject BEFORE firing fetch!
      const costCascade = providers.cascade([
        { tier: "frontier", model: "claude-opus-4", baseUrl: frontierSrv.baseUrl },
      ]);
      const tightCostRt = new RiksuRuntime({
        agentName: "TightCostAgent",
        budget: new BudgetGuard(0.001, 5),
        llm: costCascade,
      });
      await assert.rejects(
        () => tightCostRt.prompt("Should never fire frontier", DecisionSchema),
        (err) => err instanceof BudgetExceededError && err.kind === "cost",
      );
      assert.equal(frontierHits, 0, "Frontier HTTP server must receive 0 requests when budget is insufficient");

      // Step limit = 1: tier 1 (local HTTP 500) consumes step 1, halting BEFORE tier 2 fires
      const cloudBefore = cloudHits;
      const stepCascade = providers.cascade([
        { tier: "local", model: "llama3.2", baseUrl: localSrv.baseUrl, maxRetries: 0 },
        { tier: "cloud", model: "gpt-4o-mini", baseUrl: cloudSrv.baseUrl },
      ]);
      const tightStepRt = new RiksuRuntime({
        agentName: "TightStepAgent",
        budget: new BudgetGuard(0.1, 1),
        llm: stepCascade,
      });
      await assert.rejects(
        () => tightStepRt.prompt("Should halt on step 2", DecisionSchema),
        (err) => err instanceof BudgetExceededError && err.kind === "steps",
      );
      assert.equal(cloudHits, cloudBefore, "Cloud tier must NOT fire after max_steps is exhausted");
    } finally {
      await frontierSrv.close();
    }

    // -----------------------------------------------------------------------
    // 5. ReplayRunner + Cascade Safety (Zero Live HTTP Calls on Cached Steps)
    // -----------------------------------------------------------------------
    const tracePath = path.join(tmpDir, "cascade.rktrace");
    await recorder.saveToFile(tracePath);

    const cloudHitsBeforeReplay = cloudHits;
    const runner = await ReplayRunner.fromFile(tracePath, {
      fromStep: 2,
      dryRun: true,
      liveLlm: cascade,
    });
    const replayRt = runner.createRuntime({
      budget: { maxCost: 0.05, maxSteps: 6 },
    });
    // Step 1 (< fromStep 2) MUST replay from cache without touching localSrv or cloudSrv
    const cachedPromptOut = await replayRt.prompt("Evaluate refund", DecisionSchema);
    assert.deepEqual(cachedPromptOut, { approved: true, reason: "cloud verified" });
    assert.equal(cloudHits, cloudHitsBeforeReplay, "Cached cascade replay must fire 0 HTTP calls");
    assert.equal(replayRt.budget.snapshot().spentCost, 0);
  } finally {
    await localSrv.close();
    await cloudSrv.close();
  }

  console.log("[Phase 2 - Cascade] Verified HTTP escalation, upper-bound budget, trace & replay safety");

  // -------------------------------------------------------------------------
  // 6. CLI E2E: `riksu build --attest` + `riksu verify` + `run-cli.js --mock`
  // -------------------------------------------------------------------------
  const buildDir = path.join(tmpDir, "cascade_build");
  const cascadeRk = path.join(repoRoot, "tests", "valid", "cascade_agent.rk");

  execFileSync(
    riksuBin,
    ["build", cascadeRk, "--out-dir", buildDir, "--attest", "--signing-key", "RIKSU_PHASE2_KEY", "--allow-outside-workspace"],
    {
      cwd: repoRoot,
      env: { ...process.env, RIKSU_PHASE2_KEY: "phase2-ci-hmac-secret" },
      encoding: "utf8",
    },
  );

  const attestFile = path.join(buildDir, "cascade_agent.attest.json");
  const verifyOut = execFileSync(
    riksuBin,
    ["verify", attestFile, "--signing-key", "RIKSU_PHASE2_KEY"],
    {
      cwd: repoRoot,
      env: { ...process.env, RIKSU_PHASE2_KEY: "phase2-ci-hmac-secret" },
      encoding: "utf8",
    },
  );
  assert.match(verifyOut, /VERIFIED:/);
  assert.match(verifyOut, /mode=hmac-sha256-symmetric/);

  // Map riksu/runtime (or legacy @riksu/runtime) import to dist/index.js for run-cli --mock verification
  const compiledTsPath = path.join(buildDir, "cascade_agent.ts");
  const tsText = await readFile(compiledTsPath, "utf8");
  const mappedTs = tsText.replace(
    /from "(?:riksu\/runtime|@riksu\/runtime)";/g,
    `from ${JSON.stringify(path.join(runtimeRoot, "dist", "index.js").replace(/\\/g, "/"))};`,
  );
  await writeFile(compiledTsPath, mappedTs, "utf8");

  execFileSync(
    process.platform === "win32" ? "npx.cmd" : "npx",
    [
      "tsc",
      "--target",
      "ES2022",
      "--module",
      "NodeNext",
      "--moduleResolution",
      "NodeNext",
      "--strict",
      "--skipLibCheck",
      compiledTsPath,
    ],
    { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
  );

  const compiledJsPath = path.join(buildDir, "cascade_agent.js");
  const cliTracePath = path.join(tmpDir, "run_cli.rktrace");
  const runCliOut = execFileSync(
    process.execPath,
    [
      path.join(runtimeRoot, "dist", "run-cli.js"),
      compiledJsPath,
      "--method",
      "process_refund",
      "--args",
      JSON.stringify(["inv_77", "Please refund"]),
      "--mock",
      "--trace",
      cliTracePath,
      "--allow-outside-workspace",
    ],
    { cwd: runtimeRoot, encoding: "utf8" },
  );
  const runJson = JSON.parse(runCliOut);
  assert.equal(runJson.ok, true);
  assert.equal(runJson.agent, "CascadeSupportAgent");
  assert.equal(runJson.result.approved, false);

  const savedCliTrace = await readFile(cliTracePath, "utf8");
  assert.match(savedCliTrace, /"toolName": "get_invoice"/);
  assert.match(savedCliTrace, /"kind": "llm"/);
  assert.match(savedCliTrace, /"toolName": "record_note"/);
  console.log("[Phase 2 - Attest & RunCLI] Verified --attest, verify, and run-cli --mock");

  // -------------------------------------------------------------------------
  // 7. Rebuilt WASM Playground Verification
  // -------------------------------------------------------------------------
  const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
  const wasm = await loadRiksuWasm(wasmBytes);

  const cascadeSrc = await readFile(cascadeRk, "utf8");
  const cascadeRes = wasm.compileSource(cascadeSrc);
  assert.equal(cascadeRes.ok, true);
  assert.match(cascadeRes.typescript, /providers\.cascade/);
  assert.match(cascadeRes.manifest, /"modelRoute"/);

  const numericTaintSrc = await readFile(
    path.join(repoRoot, "tests", "red_team", "law4_llm_numeric_taint_laundering.rk"),
    "utf8",
  );
  const numericTaintRes = wasm.compileSource(numericTaintSrc);
  assert.equal(numericTaintRes.ok, false);
  assert.ok(numericTaintRes.diagnostics.some((d) => d.code === "E403"));

  const emptyRouteSrc = await readFile(
    path.join(repoRoot, "tests", "red_team", "route_empty_cascade.rk"),
    "utf8",
  );
  const emptyRouteRes = wasm.compileSource(emptyRouteSrc);
  assert.equal(emptyRouteRes.ok, false);
  assert.ok(emptyRouteRes.diagnostics.some((d) => d.code === "E009"));

  console.log("[Phase 2 - WASM] Verified rebuilt riksu_wasm.wasm with cascade + E403 + E009");
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
