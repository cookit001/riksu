import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import {
  BudgetExceededError,
  BudgetGuard,
  CascadeLlmProvider,
  McpClient,
  RiksuError,
  TraceRecorder,
  parseTrace,
  promptWithSchema,
  redactSecretsDeep,
  scrubSecretStrings,
  scrubSecretsDeep,
  verifyTraceIntegrity,
  z,
} from "../dist/index.js";

// 1. BudgetGuard strict micro-cost boundary (no 1e-9 epsilon overrun) & reserved()
{
  const g = new BudgetGuard(0.1, 2000);
  for (let i = 0; i < 1000; i += 1) {
    const r = g.reserveStep(0.0001, `micro_${i}`);
    r.commit(0.0001);
  }
  assert.equal(g.snapshot().spentCost, 0.1);
  assert.equal(g.snapshot().remainingCost, 0);
  assert.deepEqual(g.reserved(), { cost: 0, steps: 0 });

  assert.throws(
    () => g.check(1e-9, 0),
    (err) => err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED",
  );
  assert.throws(
    () => g.reserveStep(1e-9, "tiny_over"),
    (err) => err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED",
  );
  assert.throws(
    () => g.recordCost(1e-9, "tiny_over"),
    (err) => err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED",
  );
  assert.equal(g.snapshot().spentCost, 0.1);

  const g2 = new BudgetGuard(0.5, 5);
  const res = g2.reserveStep(0.2, "inflight");
  assert.deepEqual(g2.reserved(), { cost: 0.2, steps: 1 });
  res.release(0, false);
  assert.deepEqual(g2.reserved(), { cost: 0, steps: 0 });
  console.log("[v0.2.2 Regressions - 1] BudgetGuard strict micro-cost cap & reserved()");
}

// 2. McpClient pre-flight reservation race, sync-throw release, hook cost check, & LLM BudgetExceededError release
{
  const budget = new BudgetGuard(0.05, 10);
  const client = new McpClient("local://race", {
    allowList: ["flaky", "ok"],
    budget,
    costPerCall: 0.01,
  });

  client.registerTool(
    "flaky",
    () => {
      throw new Error("sync boom");
    },
    { riskTier: "read" },
  );

  for (let i = 0; i < 5; i += 1) {
    await assert.rejects(() => client.call("flaky", {}));
  }
  assert.deepEqual(budget.reserved(), { cost: 0, steps: 0 });
  assert.equal(budget.snapshot().usedSteps, 0);
  assert.equal(budget.snapshot().spentCost, 0);

  let hookCalls = 0;
  const hookBudget = new BudgetGuard(0.02, 2);
  const hookClient = new McpClient("local://hook-race", {
    allowList: ["op"],
    budget: hookBudget,
    costPerCall: 0.01,
    beforeCall: async () => {
      hookCalls += 1;
      await new Promise((r) => setTimeout(r, 5));
      return { handled: true, result: { ok: true } };
    },
  });
  const results = await Promise.allSettled(
    Array.from({ length: 20 }, () => hookClient.call("op", {}, { riskTier: "read" })),
  );
  const okCount = results.filter((r) => r.status === "fulfilled").length;
  assert.equal(okCount, 2);
  assert.equal(hookCalls, 2, "pre-flight reservation must block excess beforeCall invocations");
  assert.deepEqual(hookBudget.reserved(), { cost: 0, steps: 0 });
  assert.equal(hookBudget.snapshot().spentCost, 0.02);

  // Hook returning higher cost than reserved must fail closed without exceeding maxCost
  const raiseBudget = new BudgetGuard(0.02, 5);
  const raiseClient = new McpClient("local://hook-raise", {
    allowList: ["op"],
    budget: raiseBudget,
    costPerCall: 0.01,
    beforeCall: async () => ({ handled: true, result: { ok: true }, costUsd: 0.05 }),
  });
  await assert.rejects(
    () => raiseClient.call("op", {}, { riskTier: "read" }),
    (err) => err instanceof BudgetExceededError && err.code === "BUDGET_COST_EXCEEDED",
  );
  assert.deepEqual(raiseBudget.reserved(), { cost: 0, steps: 0 });
  assert.equal(raiseBudget.snapshot().spentCost, 0);

  // promptWithSchema & CascadeLlmProvider release reservations when provider throws BudgetExceededError
  const pBudget = new BudgetGuard(5.0, 3);
  await assert.rejects(
    () =>
      promptWithSchema({
        prompt: "hi",
        schema: z.object({ ok: z.boolean() }),
        model: "gemini-2.5-flash",
        budget: pBudget,
        llm: {
          name: "mock",
          complete: async () => {
            throw new BudgetExceededError("cost", 10, 5);
          },
        },
      }),
    (err) => err instanceof BudgetExceededError,
  );
  assert.deepEqual(pBudget.reserved(), { cost: 0, steps: 0 });

  const cBudget = new BudgetGuard(5.0, 3);
  const cascade = new CascadeLlmProvider(
    [
      {
        tier: "local",
        model: "llama3.2",
        provider: {
          name: "ollama",
          complete: async () => {
            throw new BudgetExceededError("steps", 4, 3);
          },
        },
      },
    ],
    { budget: cBudget },
  );
  await assert.rejects(() => cascade.complete({ model: "llama3.2", prompt: "hi" }));
  assert.deepEqual(cBudget.reserved(), { cost: 0, steps: 0 });
  await assert.rejects(() =>
    cascade.executeWithValidation({
      prompt: "hi",
      schema: z.object({ ok: z.boolean() }),
      budget: cBudget,
    }),
  );
  assert.deepEqual(cBudget.reserved(), { cost: 0, steps: 0 });
  console.log("[v0.2.2 Regressions - 2] McpClient pre-flight reservation & LLM release");
}

// 3. Encoded secret evasion (JSON escape, URL escape, Base64/Base64URL, Basic auth) & Error stacks
{
  const tokA = "sk-ant-" + "api03-";
  const tokB = "AbCdEf0123456789GhIjKlMnOp";
  const tok = tokA + tokB;

  const jsonEscaped = `payload={"k":"${tokA.replace(/-/g, "\\u002d")}${tokB.replace(/A/, "\\u0041")}"}`;
  const urlEscaped = `url=https://example.com/?k=${encodeURIComponent(tok).replace(/-/g, "%2d")}`;
  const b64 = Buffer.from(tok, "utf8").toString("base64");
  const b64Url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const basicAuth = `Authorization: Basic ${Buffer.from(`svc:${tok}`, "utf8").toString("base64")}`;
  const b64Wrapped = `blob=${b64Url}`;

  for (const [label, sample] of [
    ["json-escaped", jsonEscaped],
    ["url-escaped", urlEscaped],
    ["base64-raw", `blob=${b64}`],
    ["base64url", b64Wrapped],
    ["basic-auth", basicAuth],
  ]) {
    const out = scrubSecretStrings(sample);
    assert.equal(out.includes(tokB), false, `${label} leaked raw tail: ${out}`);
    assert.equal(out.includes(b64.slice(0, 12)), false, `${label} leaked base64 head: ${out}`);
    assert.ok(out.includes("[REDACTED]"), `${label} did not contain [REDACTED]: ${out}`);
  }

  // Explicit custom secret (no known prefix) encoded in Base64 / URL / JSON escape
  const custom = "custom-pass-" + "9988776655";
  const customB64 = Buffer.from(`user:${custom}`, "utf8").toString("base64");
  const customOut = scrubSecretStrings(`hdr=${customB64}`, [custom]);
  assert.equal(customOut.includes(customB64), false);
  assert.ok(customOut.includes("[REDACTED]"));

  // Error object non-enumerable message/stack/cause scrubbing
  const rootErr = new Error(`upstream failed with ${tok}`);
  const outerErr = new Error(`handler crashed: ${urlEscaped}`, { cause: rootErr });
  const deepA = scrubSecretsDeep(outerErr);
  const deepB = redactSecretsDeep(outerErr);
  for (const [name, obj] of [
    ["scrubSecretsDeep", deepA],
    ["redactSecretsDeep", deepB],
  ]) {
    const serialized = JSON.stringify(obj);
    assert.equal(serialized.includes(tokB), false, `${name} leaked secret in Error`);
    assert.equal(serialized.includes("api03"), false, `${name} leaked secret prefix in Error`);
    assert.ok(serialized.includes("[REDACTED]"), `${name} omitted [REDACTED] in Error`);
    assert.ok(obj.stack && obj.stack.includes("[REDACTED]"), `${name} dropped/missed Error.stack`);
    assert.ok(obj.cause && obj.cause.message.includes("[REDACTED]"), `${name} missed Error.cause`);
  }

  // Benign strings remain untouched (no false positives)
  const benignSamples = [
    "Ticket TKT-4821 resolved for customer alice@example.com on 2026-12-22.",
    "Order #9012 shipped via FedEx tracking 123456789012.",
    "Привет мир 😀 café — 日本語",
  ];
  for (const b of benignSamples) {
    assert.equal(scrubSecretStrings(b), b, `benign string mutated: ${b}`);
  }

  // 50 KB repetitive noise stays fast (< 50ms)
  for (const input of [
    `sk-${"a".repeat(50_000)}!`,
    `Bearer ${"x".repeat(50_000)} `,
    "A".repeat(50_000),
    `%20${"z".repeat(50_000)}`,
  ]) {
    const t0 = performance.now();
    scrubSecretStrings(input);
    const dt = performance.now() - t0;
    assert.ok(dt < 50, `50KB input took ${dt.toFixed(2)}ms (expected < 50ms)`);
  }
  console.log("[v0.2.2 Regressions - 3] Encoded secrets, Basic auth, Error stacks, & 50KB timing");
}

// 4. `.rktrace` `sourceSha256` policy pinning & 100% TS <-> Rust E007 parity
{
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const runtimeRoot = path.resolve(__dirname, "..");
  const repoRoot = path.resolve(runtimeRoot, "..");
  const exe = process.platform === "win32" ? "riksu.exe" : "riksu";
  const riksuBin = path.join(repoRoot, "target", "debug", exe);
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-v022-pin-parity-"));

  try {
    const rkA = 'agent Alpha(model: "fast") { uses [] budget max_cost: 0.05, max_steps: 4 fn ping() -> string { return "a" } }\n';
    const rkB = 'agent Beta(model: "fast") { uses [] budget max_cost: 5.0, max_steps: 50 fn ping() -> string { return "b" } }\n';
    const shaA = createHash("sha256").update(rkA, "utf8").digest("hex");
    const shaB = createHash("sha256").update(rkB, "utf8").digest("hex");
    const rkAPath = path.join(tmpDir, "policy_a.rk");
    const rkBPath = path.join(tmpDir, "policy_b.rk");
    writeFileSync(rkAPath, rkA, "utf8");
    writeFileSync(rkBPath, rkB, "utf8");

    for (const [p, outSub] of [
      [rkAPath, "out_a"],
      [rkBPath, "out_b"],
    ]) {
      const b = spawnSync(
        riksuBin,
        ["build", p, "--out-dir", path.join(tmpDir, outSub), "--attest", "--allow-outside-workspace"],
        { encoding: "utf8" },
      );
      assert.equal(b.status, 0, b.stderr);
    }
    const attestA = path.join(tmpDir, "out_a", "policy_a.attest.json");
    const attestB = path.join(tmpDir, "out_b", "policy_b.attest.json");
    const signingKey = "parity-hmac-key-v022";

    const rec = new TraceRecorder({
      agentName: "Alpha",
      model: "fast",
      sourceSha256: shaA,
      signingKey,
      signingKeyId: "env:PARITY_KEY",
    });
    rec.recordLlm({
      model: "fast",
      prompt: "ping",
      response: '{"ok":true}',
      costUsd: 0.001,
    });
    const pinnedJson = rec.toJSON(true);
    const pinnedPath = path.join(tmpDir, "pinned.rktrace");
    writeFileSync(pinnedPath, pinnedJson, "utf8");

    // TS + Rust happy path with --attest, --expected-source-sha256, --require-policy-pin
    const parsedOk = parseTrace(pinnedJson, {
      signingKey,
      attestPath: attestA,
      expectedSourceSha256: shaA,
      requirePolicyPin: true,
    });
    const statusOk = verifyTraceIntegrity(parsedOk, {
      signingKey,
      attestPath: attestA,
      expectedSourceSha256: shaA,
      requirePolicyPin: true,
    });
    assert.deepEqual(statusOk, {
      policyPinned: true,
      sourceSha256: shaA,
      legacyUnpinned: false,
      signed: true,
    });

    const rustOk = spawnSync(
      riksuBin,
      [
        "verify",
        pinnedPath,
        "--attest",
        attestA,
        "--expected-source-sha256",
        shaA,
        "--require-policy-pin",
        "--signing-key",
        "PARITY_KEY",
      ],
      { encoding: "utf8", env: { ...process.env, PARITY_KEY: signingKey } },
    );
    assert.equal(rustOk.status, 0, rustOk.stderr || rustOk.stdout);
    assert.match(rustOk.stdout, /policyPinned=true/);

    // Policy rebind rejection on TraceRecorder
    assert.throws(
      () => rec.setSourceSha256(shaB),
      (err) => err instanceof RiksuError && err.code === "POLICY_HASH_MISMATCH",
    );

    // 5 parity tamper & policy-verification cases
    const cases = [
      {
        name: "mutated_source_sha256",
        raw: pinnedJson.replace(shaA, shaB),
        tsOpts: { signingKey },
        rustArgs: ["--signing-key", "PARITY_KEY"],
      },
      {
        name: "stripped_source_sha256",
        raw: pinnedJson.replace(`  "sourceSha256": "${shaA}",\n`, ""),
        tsOpts: { signingKey },
        rustArgs: ["--signing-key", "PARITY_KEY"],
      },
      {
        name: "malformed_empty_source_sha256",
        raw: pinnedJson.replace(shaA, ""),
        tsOpts: { signingKey },
        rustArgs: ["--signing-key", "PARITY_KEY"],
      },
      {
        name: "malformed_upper_source_sha256",
        raw: pinnedJson.replace(shaA, shaA.toUpperCase()),
        tsOpts: { signingKey },
        rustArgs: ["--signing-key", "PARITY_KEY"],
      },
      {
        name: "malformed_short_source_sha256",
        raw: pinnedJson.replace(shaA, shaA.slice(0, 63)),
        tsOpts: { signingKey },
        rustArgs: ["--signing-key", "PARITY_KEY"],
      },
      {
        name: "wrong_expected_source_sha256",
        raw: pinnedJson,
        tsOpts: { signingKey, expectedSourceSha256: shaB },
        rustArgs: ["--signing-key", "PARITY_KEY", "--expected-source-sha256", shaB],
      },
      {
        name: "wrong_attest_policy_swap",
        raw: pinnedJson,
        tsOpts: { signingKey, attestPath: attestB },
        rustArgs: ["--signing-key", "PARITY_KEY", "--attest", attestB],
      },
    ];

    // Legacy v0.2.1 unpinned trace
    const legacyRec = new TraceRecorder({
      agentName: "Legacy",
      model: "fast",
      signingKey,
      signingKeyId: "env:PARITY_KEY",
    });
    legacyRec.recordLlm({ model: "fast", prompt: "hi", response: "{}", costUsd: 0 });
    const legacyJson = legacyRec.toJSON(true);
    const legacyPath = path.join(tmpDir, "legacy.rktrace");
    writeFileSync(legacyPath, legacyJson, "utf8");

    const legacyStatus = verifyTraceIntegrity(parseTrace(legacyJson, { signingKey }), { signingKey });
    assert.deepEqual(legacyStatus, {
      policyPinned: false,
      sourceSha256: null,
      legacyUnpinned: true,
      signed: true,
    });
    const rustLegacyOk = spawnSync(
      riksuBin,
      ["verify", legacyPath, "--signing-key", "PARITY_KEY"],
      { encoding: "utf8", env: { ...process.env, PARITY_KEY: signingKey } },
    );
    assert.equal(rustLegacyOk.status, 0, rustLegacyOk.stderr);
    assert.match(rustLegacyOk.stdout, /policyPinned=false/);
    assert.match(rustLegacyOk.stdout, /legacy-unpinned/);

    cases.push({
      name: "require_policy_pin_rejects_legacy",
      raw: legacyJson,
      tsOpts: { signingKey, requirePolicyPin: true },
      rustArgs: ["--signing-key", "PARITY_KEY", "--require-policy-pin"],
    });

    for (const tc of cases) {
      assert.throws(
        () => parseTrace(tc.raw, tc.tsOpts),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `TS must reject ${tc.name} with TRACE_INTEGRITY_ERROR`,
      );
      const tPath = path.join(tmpDir, `${tc.name}.rktrace`);
      writeFileSync(tPath, tc.raw, "utf8");
      const rRes = spawnSync(riksuBin, ["verify", tPath, ...tc.rustArgs], {
        encoding: "utf8",
        env: { ...process.env, PARITY_KEY: signingKey },
      });
      assert.notEqual(rRes.status, 0, `Rust must reject ${tc.name}`);
      assert.match(rRes.stderr, /E007/, `Rust ${tc.name} must emit E007, got: ${rRes.stderr}`);
    }

    console.log("[v0.2.2 Regressions - 4] .rktrace sourceSha256 pinning & TS/Rust E007 parity");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

// 5. Isolated temp-directory E2E tests for `riksu init --ts` (ESM & CJS contexts + 5-Law violation)
{
  const __dirname = path.dirname(fileURLToPath(import.meta.url));
  const runtimeRoot = path.resolve(__dirname, "..");
  const repoRoot = path.resolve(runtimeRoot, "..");
  const exe = process.platform === "win32" ? "riksu.exe" : "riksu";
  const riksuBin = path.join(repoRoot, "target", "debug", exe);
  const tscBin = path.join(runtimeRoot, "node_modules", "typescript", "bin", "tsc");

  const runIsolatedE2E = (mode) => {
    const tmpDir = mkdtempSync(path.join(os.tmpdir(), `riksu-init-ts-e2e-${mode}-`));
    const linkedDeps = [];
    try {
      const pkgDir = path.join(tmpDir, "node_modules", "riksu");
      mkdirSync(path.dirname(pkgDir), { recursive: true });
      cpSync(path.join(repoRoot, "packages", "riksu", "package.json"), path.join(pkgDir, "package.json"));
      cpSync(path.join(runtimeRoot, "dist"), path.join(pkgDir, "runtime"), { recursive: true });
      const linkType = process.platform === "win32" ? "junction" : "dir";
      for (const dep of ["zod", "typescript", "@types", "undici-types"]) {
        const dst = path.join(tmpDir, "node_modules", dep);
        symlinkSync(path.join(runtimeRoot, "node_modules", dep), dst, linkType);
        linkedDeps.push(dst);
      }

      const initialPkgJson = JSON.stringify(
        {
          name: `isolated-${mode}-app`,
          version: "1.0.0",
          private: true,
          type: mode === "esm" ? "module" : "commonjs",
        },
        null,
        2,
      ) + "\n";
      const pkgJsonPath = path.join(tmpDir, "package.json");
      writeFileSync(pkgJsonPath, initialPkgJson, "utf8");

      const tsconfig =
        mode === "esm"
          ? {
              compilerOptions: {
                target: "ES2022",
                module: "NodeNext",
                moduleResolution: "NodeNext",
                strict: true,
                esModuleInterop: true,
                skipLibCheck: true,
                outDir: "./dist",
              },
              include: ["riksu.policy.ts", "riksu.verify.ts"],
            }
          : {
              compilerOptions: {
                target: "ES2022",
                module: "NodeNext",
                moduleResolution: "NodeNext",
                strict: true,
                esModuleInterop: true,
                skipLibCheck: true,
                outDir: "./dist",
              },
              include: ["riksu.policy.ts", "riksu.verify.ts"],
            };
      const tsconfigPath = path.join(tmpDir, "tsconfig.json");
      writeFileSync(tsconfigPath, JSON.stringify(tsconfig, null, 2), "utf8");

      // Run `riksu init --ts`
      const initRes = spawnSync(riksuBin, ["init", "--ts"], {
        cwd: tmpDir,
        encoding: "utf8",
      });
      assert.equal(initRes.status, 0, initRes.stderr || initRes.stdout);
      assert.equal(readFileSync(pkgJsonPath, "utf8"), initialPkgJson, "init --ts must never mutate package.json");

      // Compile generated TS
      const tscRes = spawnSync(process.execPath, [tscBin, "-p", tsconfigPath], {
        cwd: tmpDir,
        encoding: "utf8",
      });
      assert.equal(tscRes.status, 0, `tsc (${mode}) failed:\n${tscRes.stdout}\n${tscRes.stderr}`);

      if (mode === "cjs") {
        const emittedPolicy = readFileSync(path.join(tmpDir, "dist", "riksu.policy.js"), "utf8");
        assert.match(emittedPolicy, /require\(/, "CJS output must emit CommonJS require()");
      }

      // Execute compiled riksu.verify.js (compiles via Rust, runs guarded mock call, verifies .rktrace against .attest.json)
      const verifyEnv = { ...process.env, RIKSU_BIN: riksuBin };
      delete verifyEnv.RIKSU_TRACE_KEY;
      const runVerify = spawnSync(process.execPath, [path.join(tmpDir, "dist", "riksu.verify.js")], {
        cwd: tmpDir,
        encoding: "utf8",
        env: verifyEnv,
      });
      assert.equal(
        runVerify.status,
        0,
        `riksu.verify.js (${mode}) failed:\nstdout: ${runVerify.stdout}\nstderr: ${runVerify.stderr}`,
      );
      assert.match(runVerify.stdout, /VERIFIED: policy-pinned \.rktrace sourceSha256=[0-9a-f]{64}/);

      // Inject deliberate Law 4 violation (unsanitized customer_note -> write sink) and prove compile-time failure
      const policyPath = path.join(tmpDir, "riksu.policy.ts");
      const brokenPolicy = readFileSync(policyPath, "utf8").replace(
        "ctx.call(helpdesk.append_audit_note, p.ticket_id, cleanNote);",
        "ctx.call(helpdesk.append_audit_note, p.ticket_id, p.customer_note);",
      );
      writeFileSync(policyPath, brokenPolicy, "utf8");

      const tscBroken = spawnSync(process.execPath, [tscBin, "-p", tsconfigPath], {
        cwd: tmpDir,
        encoding: "utf8",
      });
      assert.equal(tscBroken.status, 0, tscBroken.stderr);

      const brokenRun = spawnSync(process.execPath, [path.join(tmpDir, "dist", "riksu.verify.js")], {
        cwd: tmpDir,
        encoding: "utf8",
        env: verifyEnv,
      });
      assert.notEqual(brokenRun.status, 0, `5-Law violation (${mode}) MUST fail closed at compile time`);
      assert.match(
        brokenRun.stderr,
        /E401/,
        `5-Law violation (${mode}) must emit E401, got: ${brokenRun.stderr}`,
      );
    } finally {
      for (const dst of linkedDeps) {
        try {
          unlinkSync(dst);
        } catch {
          // Ignore if already removed
        }
      }
      rmSync(tmpDir, { recursive: true, force: true });
    }
  };

  runIsolatedE2E("esm");
  runIsolatedE2E("cjs");
  console.log("[v0.2.2 Regressions - 5] Isolated ESM & CJS `riksu init --ts` E2E + 5-Law failure proof");
}
