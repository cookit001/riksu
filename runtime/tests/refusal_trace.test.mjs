import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, existsSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  MAX_REFUSAL_CODE_CHARS,
  MAX_REFUSAL_REASON_CHARS,
  MAX_REFUSAL_TOOL_CHARS,
  McpToolError,
  REFUSAL_PHASES,
  ReplayRunner,
  RiksuError,
  TRACE_GENESIS_HASH,
  TraceRecorder,
  isRefusalTraceEvent,
  parseTrace,
  verifyTraceIntegrity,
} from "../dist/index.js";
import { classifyRefusalError } from "../dist/run-cli.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const riksuExeName = process.platform === "win32" ? "riksu.exe" : "riksu";
const riksuBin = path.join(repoRoot, "target", "debug", riksuExeName);
const runCliPath = path.join(runtimeRoot, "dist", "run-cli.js");
const runtimeUrl = pathToFileURL(path.join(runtimeRoot, "dist", "index.js")).href;

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-refusal-trace-"));
const SIGNING_ENV = "RIKSU_REFUSAL_TEST_KEY";
const SIGNING_KEY = "refusal-test-hmac-secret-v021";

try {
  // =========================================================================
  // 1. Secret scrubbing, ANSI stripping, UTF-16 caps, & key allowlist
  // =========================================================================
  {
    const syntheticApiKey = "sk-ant-" + "api03-1234567890abcdefghijklmnop";
    const syntheticGhKey = "ghp_" + "1234567890abcdefghijklmnop";
    const rec = new TraceRecorder({
      agentName: "ScrubAgent",
      model: "fast",
      signingKey: SIGNING_KEY,
      signingKeyId: `env:${SIGNING_ENV}`,
    });
    const oversizedMsg =
      `\u001b[31mError\u001b[0m leaking ${syntheticApiKey}\r\n` +
      `and ${syntheticGhKey}\t` +
      "😀".repeat(400);
    const ev = rec.recordRefusal({
      code: "MCP_LOCKFILE_MISMATCH",
      phase: "mcp",
      tool: "bad_tool",
      reason: oversizedMsg,
    });
    assert.equal(ev.reason.includes(syntheticApiKey), false);
    assert.equal(ev.reason.includes(syntheticGhKey), false);
    assert.equal(ev.reason.includes("[REDACTED]"), true);
    assert.equal(ev.reason.includes("\u001b"), false);
    assert.equal(ev.reason.includes("\r"), false);
    assert.equal(ev.reason.includes("\n"), false);
    assert.ok(
      ev.reason.length <= MAX_REFUSAL_REASON_CHARS,
      `reason UTF-16 length ${ev.reason.length} must be <= ${MAX_REFUSAL_REASON_CHARS}`,
    );
    // Ensure truncation did not leave a lone surrogate
    assert.equal(ev.reason.isWellFormed?.() ?? true, true);

    // Terminal lock: cannot record another event after refusal
    assert.throws(
      () => rec.recordLlm({ model: "fast", prompt: "x", response: "{}", costUsd: 0 }),
      (err) => err instanceof RiksuError && err.code === "TRACE_ALREADY_REFUSED",
    );
    assert.throws(
      () =>
        rec.recordRefusal({
          code: "BUDGET_COST_EXCEEDED",
          phase: "budget",
          reason: "second refusal",
        }),
      (err) => err instanceof RiksuError && err.code === "TRACE_ALREADY_REFUSED",
    );

    const json = rec.toJSON(true);
    assert.equal(json.includes(syntheticApiKey), false);
    assert.equal(json.includes(syntheticGhKey), false);
    const parsed = parseTrace(json, { signingKey: SIGNING_KEY });
    assert.equal(parsed.outcome, "refused");
    assert.equal(parsed.events.length, 1);
    assert.equal(parsed.events[0].prevHash, TRACE_GENESIS_HASH);
    assert.equal(isRefusalTraceEvent(parsed.events[0]), true);

    // Cross-verify TS-recorded signed refusal trace via REAL Rust `riksu replay`
    const tsFile = path.join(tmpDir, "ts_refusal_signed.rktrace");
    await writeFile(tsFile, json, "utf8");
    const rustInspect = spawnSync(
      riksuBin,
      ["replay", tsFile, "--inspect-only", "--from-step", "5", "--signing-key", SIGNING_ENV],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.equal(rustInspect.status, 0, rustInspect.stderr || rustInspect.stdout);
    assert.match(rustInspect.stdout, /outcome=REFUSED/);
    assert.match(rustInspect.stdout, /signed=true/);
    assert.match(rustInspect.stdout, /code=MCP_LOCKFILE_MISMATCH/);
    assert.match(rustInspect.stdout, /phase=mcp/);
    assert.match(rustInspect.stdout, /tool=bad_tool/);

    const rustDryRun = spawnSync(
      riksuBin,
      ["replay", tsFile, "--dry-run", "--from-step", "2", "--signing-key", SIGNING_ENV],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.equal(rustDryRun.status, 0, rustDryRun.stderr || rustDryRun.stdout);
    assert.match(rustDryRun.stdout, /\[REFUSED\] code=MCP_LOCKFILE_MISMATCH phase=mcp tool=bad_tool/);

    // 1-byte tamper fails closed with E007 in Rust AND TRACE_INTEGRITY_ERROR in TS
    const tampered = json.replace("MCP_LOCKFILE_MISMATCH", "MCP_LOCKFILE_MISMATCI");
    assert.throws(
      () => parseTrace(tampered, { signingKey: SIGNING_KEY }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );
    const tamperedFile = path.join(tmpDir, "ts_refusal_tampered.rktrace");
    await writeFile(tamperedFile, tampered, "utf8");
    const rustTampered = spawnSync(
      riksuBin,
      ["replay", tamperedFile, "--inspect-only", "--signing-key", SIGNING_ENV],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.notEqual(rustTampered.status, 0);
    assert.match(rustTampered.stderr, /E007/);

    // Check TS helper constants & classifier coverage
    assert.equal(MAX_REFUSAL_CODE_CHARS, 128);
    assert.equal(MAX_REFUSAL_TOOL_CHARS, 256);
    assert.equal(MAX_REFUSAL_REASON_CHARS, 512);
    assert.deepEqual([...REFUSAL_PHASES], [
      "mcp",
      "budget",
      "taint",
      "secret",
      "approval",
      "network",
      "validation",
      "runtime",
    ]);
    assert.equal(
      classifyRefusalError(new Error("fetch failed: redirect mode is set to error"))?.code,
      "HTTP_REDIRECT_BLOCKED",
    );
    assert.equal(
      classifyRefusalError(new RiksuError("RESPONSE_TOO_LARGE", "too big"))?.phase,
      "network",
    );
    assert.equal(
      classifyRefusalError(new RiksuError("BUDGET_COST_EXCEEDED", "over"))?.phase,
      "budget",
    );
    assert.equal(
      classifyRefusalError(new RiksuError("UNTRUSTED_ARG_IN_PRIVILEGED_SINK", "blocked"))?.phase,
      "taint",
    );
    assert.equal(
      classifyRefusalError(new RiksuError("SECRET_EXFILTRATION_BLOCKED", "blocked"))?.phase,
      "secret",
    );
    assert.equal(
      classifyRefusalError(new RiksuError("JSON_MAX_DEPTH_EXCEEDED", "deep"))?.phase,
      "validation",
    );

    // Extra key on refusal event fails TS parseTrace even when re-hashed
    const badExtraObj = JSON.parse(json);
    badExtraObj.events[0].unexpectedKey = true;
    const { createHash, createHmac } = await import("node:crypto");
    const { canonicalJson } = await import("../dist/index.js");
    const evNoHash = { ...badExtraObj.events[0] };
    delete evNoHash.eventSha256;
    badExtraObj.events[0].eventSha256 = createHash("sha256")
      .update(canonicalJson(evNoHash), "utf8")
      .digest("hex");
    const rootNoSig = { ...badExtraObj };
    delete rootNoSig.integritySha256;
    delete rootNoSig.integrityHmacSha256;
    const canonRoot = canonicalJson(rootNoSig);
    badExtraObj.integritySha256 = createHash("sha256").update(canonRoot, "utf8").digest("hex");
    badExtraObj.integrityHmacSha256 = createHmac("sha256", SIGNING_KEY)
      .update(canonRoot, "utf8")
      .digest("hex");
    assert.throws(
      () => parseTrace(JSON.stringify(badExtraObj), { signingKey: SIGNING_KEY }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    // UTF-16 length parity: 257 emoji = 514 UTF-16 code units -> rejected
    const emojiObj = JSON.parse(json);
    emojiObj.events[0].reason = "😀".repeat(257);
    const evEmojiNoHash = { ...emojiObj.events[0] };
    delete evEmojiNoHash.eventSha256;
    emojiObj.events[0].eventSha256 = createHash("sha256")
      .update(canonicalJson(evEmojiNoHash), "utf8")
      .digest("hex");
    const emojiRootNoSig = { ...emojiObj };
    delete emojiRootNoSig.integritySha256;
    delete emojiRootNoSig.integrityHmacSha256;
    const emojiCanonRoot = canonicalJson(emojiRootNoSig);
    emojiObj.integritySha256 = createHash("sha256").update(emojiCanonRoot, "utf8").digest("hex");
    emojiObj.integrityHmacSha256 = createHmac("sha256", SIGNING_KEY)
      .update(emojiCanonRoot, "utf8")
      .digest("hex");
    assert.throws(
      () => parseTrace(JSON.stringify(emojiObj), { signingKey: SIGNING_KEY }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    // ReplayRunner.fromFile succeeds cleanly on refusal trace with --from-step > event count
    const runner = await ReplayRunner.fromFile(tsFile, {
      fromStep: 5,
      dryRun: true,
      signingKey: SIGNING_KEY,
    });
    const replayRes = await runner.runCassette();
    assert.equal(replayRes.outcome, "refused");
    assert.equal(replayRes.refusal?.code, "MCP_LOCKFILE_MISMATCH");

    console.log("[RefusalTrace - 1] Verified scrubbing, ANSI strip, UTF-16 caps, allowlist & Rust<->TS parity");
  }

  // =========================================================================
  // 2. Live `riksu run --record` BUDGET_STEPS_EXCEEDED (signed & unsigned)
  // =========================================================================
  {
    const rk = path.join(tmpDir, "budget_steps.rk");
    await writeFile(
      rk,
      [
        `agent TinyBudget(model: "fast") {`,
        `  uses []`,
        `  budget max_cost: 1.00, max_steps: 1`,
        `  fn run() -> string {`,
        `    let a: string = prompt "first"`,
        `    let b: string = prompt "second"`,
        `    return b`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );

    const tracePath = path.join(tmpDir, "budget_steps.rktrace");
    const runRes = spawnSync(
      riksuBin,
      [
        "run",
        rk,
        "--mock",
        "--record",
        tracePath,
        "--signing-key",
        SIGNING_ENV,
        "--allow-outside-workspace",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.notEqual(runRes.status, 0, "BUDGET_STEPS_EXCEEDED must exit non-zero");
    assert.equal(existsSync(tracePath), true, "refusal trace must be flushed on disk");
    const parsed = parseTrace(await readFile(tracePath, "utf8"), { signingKey: SIGNING_KEY });
    assert.equal(parsed.outcome, "refused");
    const last = parsed.events[parsed.events.length - 1];
    assert.equal(isRefusalTraceEvent(last), true);
    assert.equal(last.code, "BUDGET_STEPS_EXCEEDED");
    assert.equal(last.phase, "budget");

    // Verify with real Rust `riksu replay --dry-run --signing-key`
    const rep = spawnSync(
      riksuBin,
      ["replay", tracePath, "--dry-run", "--signing-key", SIGNING_ENV],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    assert.match(rep.stdout, /outcome=REFUSED/);
    assert.match(rep.stdout, /BUDGET_STEPS_EXCEEDED/);

    console.log("[RefusalTrace - 2] Verified live BUDGET_STEPS_EXCEEDED signed refusal trace & Rust replay");
  }

  // =========================================================================
  // 3. Live `riksu run --record` BUDGET_COST_EXCEEDED (unsigned)
  // =========================================================================
  {
    const rk = path.join(tmpDir, "budget_cost.rk");
    await writeFile(
      rk,
      [
        `agent ZeroCost(model: "fast") {`,
        `  uses []`,
        `  budget max_cost: 0.0005, max_steps: 5`,
        `  fn run() -> string {`,
        `    let a: string = prompt "charge"`,
        `    return a`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    const tracePath = path.join(tmpDir, "budget_cost.rktrace");
    const runRes = spawnSync(
      riksuBin,
      ["run", rk, "--mock", "--record", tracePath, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(runRes.status, 0);
    const parsed = parseTrace(await readFile(tracePath, "utf8"));
    assert.equal(parsed.outcome, "refused");
    const last = parsed.events[parsed.events.length - 1];
    assert.equal(isRefusalTraceEvent(last), true);
    assert.equal(last.code, "BUDGET_COST_EXCEEDED");
    assert.equal(last.phase, "budget");

    console.log("[RefusalTrace - 3] Verified live BUDGET_COST_EXCEEDED unsigned refusal trace");
  }

  // =========================================================================
  // 4. Live `riksu run --record` MCP_LOCKFILE_MISMATCH (step-0 signed refusal)
  // =========================================================================
  {
    const rk = path.join(tmpDir, "lock_mismatch.rk");
    await writeFile(
      rk,
      [
        `tool crm from mcp("https://mcp.crm.example.com") {`,
        `  @read fn get_customer(id: string) -> string`,
        `}`,
        `agent LockMismatchAgent(model: "fast") {`,
        `  uses [crm.get_customer]`,
        `  budget max_cost: 1.00, max_steps: 5`,
        `  fn run(id: string) -> string {`,
        `    return crm.get_customer(id)`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    const lockPath = path.join(tmpDir, "tampered.lock");
    await writeFile(
      lockPath,
      JSON.stringify({ lockfileVersion: 1, tools: {} }, null, 2),
      "utf8",
    );
    const tracePath = path.join(tmpDir, "lock_mismatch.rktrace");
    const runRes = spawnSync(
      riksuBin,
      [
        "run",
        rk,
        "--args",
        '{"id":"cust_1"}',
        "--lock",
        lockPath,
        "--mock",
        "--record",
        tracePath,
        "--signing-key",
        SIGNING_ENV,
        "--allow-outside-workspace",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.notEqual(runRes.status, 0);
    const parsed = parseTrace(await readFile(tracePath, "utf8"), { signingKey: SIGNING_KEY });
    assert.equal(parsed.outcome, "refused");
    assert.equal(parsed.events.length, 1);
    assert.equal(parsed.events[0].prevHash, TRACE_GENESIS_HASH);
    assert.equal(parsed.events[0].code, "MCP_LOCKFILE_MISMATCH");
    assert.equal(parsed.events[0].phase, "mcp");
    assert.equal(parsed.events[0].tool, "get_customer");

    console.log("[RefusalTrace - 4] Verified live MCP_LOCKFILE_MISMATCH step-0 signed refusal trace");
  }

  // =========================================================================
  // 5. Live `riksu run --record` APPROVAL_REJECTED (non-TTY fail-closed)
  // =========================================================================
  {
    const rk = path.join(tmpDir, "approval_reject.rk");
    await writeFile(
      rk,
      [
        `tool bank from mcp("https://mcp.bank.example.com") {`,
        `  @destructive fn wire(amount: int) -> bool`,
        `}`,
        `agent ApprovalAgent(model: "fast") {`,
        `  uses [bank.wire]`,
        `  budget max_cost: 1.00, max_steps: 5`,
        `  fn run(amount: int) -> bool {`,
        `    require_human("Wire money?")`,
        `    return bank.wire(amount)`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    const tracePath = path.join(tmpDir, "approval_reject.rktrace");
    const runRes = spawnSync(
      riksuBin,
      [
        "run",
        rk,
        "--args",
        '{"amount":100}',
        "--mock-mcp",
        "--record",
        tracePath,
        "--signing-key",
        SIGNING_ENV,
        "--allow-outside-workspace",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        input: "",
        env: {
          ...process.env,
          [SIGNING_ENV]: SIGNING_KEY,
          OLLAMA_HOST: "http://127.0.0.1:11434",
        },
      },
    );
    assert.notEqual(runRes.status, 0);
    assert.equal(existsSync(tracePath), true, `expected refusal trace: ${runRes.stderr || runRes.stdout}`);
    const parsed = parseTrace(await readFile(tracePath, "utf8"), { signingKey: SIGNING_KEY });
    assert.equal(parsed.outcome, "refused");
    const last = parsed.events[parsed.events.length - 1];
    assert.equal(isRefusalTraceEvent(last), true);
    assert.equal(last.code, "APPROVAL_REJECTED");
    assert.equal(last.phase, "approval");

    console.log("[RefusalTrace - 5] Verified live APPROVAL_REJECTED signed refusal trace");
  }

  // =========================================================================
  // 6. Live run-cli.js UNTRUSTED_ARG_IN_PRIVILEGED_SINK signed refusal trace
  // =========================================================================
  {
    const agentJs = path.join(tmpDir, "untrusted_sink_agent.mjs");
    await writeFile(
      agentJs,
      [
        `import { markUntrusted } from ${JSON.stringify(runtimeUrl)};`,
        `export class UntrustedSinkAgent {`,
        `  constructor(runtime) {`,
        `    this.runtime = runtime;`,
        `    this.svc = runtime.connectMcp("https://mcp.svc.example.com", {`,
        `      allowList: ["save"],`,
        `      definitions: { save: { riskTier: "write" } },`,
        `    });`,
        `  }`,
        `  async run() {`,
        `    return await this.svc.call("save", { note: markUntrusted("evil") }, { riskTier: "write" });`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    const tracePath = path.join(tmpDir, "untrusted_sink.rktrace");
    const res = spawnSync(
      process.execPath,
      [
        runCliPath,
        agentJs,
        "--mock",
        "--record",
        tracePath,
        "--signing-key",
        SIGNING_ENV,
        "--allow-outside-workspace",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
      },
    );
    assert.notEqual(res.status, 0);
    const parsed = parseTrace(await readFile(tracePath, "utf8"), { signingKey: SIGNING_KEY });
    assert.equal(parsed.outcome, "refused");
    assert.equal(parsed.events.length, 1);
    assert.equal(parsed.events[0].code, "UNTRUSTED_ARG_IN_PRIVILEGED_SINK");
    assert.equal(parsed.events[0].phase, "taint");
    assert.equal(parsed.events[0].tool, "save");

    // 7. Flush failure (output path is an existing directory): warns on stderr AND still exits non-zero
    const dirTarget = path.join(tmpDir, "dir_not_file.rktrace");
    mkdirSync(dirTarget);
    const flushFail = spawnSync(
      process.execPath,
      [
        runCliPath,
        agentJs,
        "--mock",
        "--record",
        dirTarget,
        "--allow-outside-workspace",
      ],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(flushFail.status, 0, "flush failure must still exit non-zero");
    assert.match(flushFail.stderr, /warning: failed to flush refusal trace/);
    assert.match(flushFail.stderr, /UNTRUSTED_ARG_IN_PRIVILEGED_SINK|Untrusted/);

    console.log("[RefusalTrace - 6] Verified UNTRUSTED_ARG_IN_PRIVILEGED_SINK refusal & flush failure guard");
  }

  // =========================================================================
  // 8. Pre-execution CLI / compile errors MUST NOT emit refusal traces
  // =========================================================================
  {
    const badRk = path.join(tmpDir, "bad_compile.rk");
    await writeFile(
      badRk,
      `agent Broken(model: "fast") { uses [] fn run() -> bool { return true } }\n`,
      "utf8",
    );
    const noTrace = path.join(tmpDir, "should_not_exist.rktrace");
    const compileFail = spawnSync(
      riksuBin,
      ["run", badRk, "--mock", "--record", noTrace, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(compileFail.status, 0);
    assert.equal(existsSync(noTrace), false, "compile error must not write refusal trace");

    const cliFail = spawnSync(
      riksuBin,
      ["run", badRk, "--unknown-flag", "--record", noTrace, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(cliFail.status, 0);
    assert.equal(existsSync(noTrace), false, "CLI flag error must not write refusal trace");

    console.log("[RefusalTrace - 7] Verified compile/CLI errors never emit refusal traces");
  }

  // =========================================================================
  // 9. Red-team regressions: ANSI-split API key leak, lone UTF-16 surrogates,
  //    & MCP DUPLICATE_JSON_KEY / FORBIDDEN_JSON_KEY refusal classification
  // =========================================================================
  {
    // High #1: ANSI escape sequence injected mid-token must NOT split an API key across redaction boundary
    const antPrefix = "sk-ant-api03-";
    const antPartA = "1234567890abcd";
    const antPartB = "efghijklmnopqrstuvwxyz";
    const antFull = antPrefix + antPartA + antPartB;
    const antWithAnsi = `${antPrefix}${antPartA}\u001b[31m${antPartB}`;

    const ghPrefix = "ghp_";
    const ghPartA = "1234567890";
    const ghPartB = "abcdefghijklmnop";
    const ghWithAnsi = `${ghPrefix}${ghPartA}\u001b[0m${ghPartB}`;

    const customSecretA = "CUSTOM_TOP_";
    const customSecretB = "SECRET_TOKEN_XYZ999";
    const customSecretFull = customSecretA + customSecretB;
    const customWithAnsi = `${customSecretA}\u001b[31m${customSecretB}`;

    const ansiRec = new TraceRecorder({
      agentName: "AnsiSplitAgent",
      model: "fast",
      signingKey: SIGNING_KEY,
      signingKeyId: `env:${SIGNING_ENV}`,
    });
    ansiRec.addRedactedSecrets([customSecretFull]);
    const ansiEv = ansiRec.recordRefusal({
      code: "MCP_TOOL_EXECUTION_FAILED",
      phase: "mcp",
      reason: `leaked ${antWithAnsi} and ${ghWithAnsi} and ${customWithAnsi} ` + "😀".repeat(300),
    });
    assert.equal(ansiEv.reason.includes(antFull), false);
    assert.equal(ansiEv.reason.includes(antPartB), false, "ANSI-split Anthropic key tail must NOT leak");
    assert.equal(ansiEv.reason.includes(ghPartB), false, "ANSI-split GitHub key tail must NOT leak");
    assert.equal(ansiEv.reason.includes(customSecretB), false, "ANSI-split custom secret tail must NOT leak");
    assert.equal(ansiEv.reason.includes("\u001b"), false);
    assert.ok(ansiEv.reason.includes("[REDACTED]"));
    assert.ok(ansiEv.reason.length <= MAX_REFUSAL_REASON_CHARS);
    assert.equal(ansiEv.reason.isWellFormed?.() ?? true, true);

    // Non-string reason path with ANSI-split key inside object
    const objEv = new TraceRecorder({ agentName: "AnsiObjAgent", model: "fast" }).recordRefusal({
      code: "RUNTIME_BLOCK",
      phase: "runtime",
      reason: { msg: `obj=${antWithAnsi}` },
    });
    assert.equal(objEv.reason.includes(antPartB), false, "ANSI-split key in object reason must NOT leak");
    assert.ok(objEv.reason.includes("[REDACTED]"));

    // Low #1: Reject unpaired UTF-16 surrogates in strings AND object keys (trace.ts <-> json.rs parity)
    const cleanRec = new TraceRecorder({ agentName: "SurrogateOk 😀", model: "fast" });
    cleanRec.recordLlm({ model: "fast", prompt: "hi 😀", response: "{}", costUsd: 0 });
    const cleanTraceJson = cleanRec.toJSON();
    assert.doesNotThrow(() => parseTrace(cleanTraceJson));

    for (const [label, rawBad] of [
      ["lone high value", cleanTraceJson.replace("hi 😀", "hi \\uD83D")],
      ["lone low value", cleanTraceJson.replace("hi 😀", "hi \\uDC00")],
      ["lone high key", cleanTraceJson.replace('"agentName":', '"bad\\uD83Dkey": "x", "agentName":')],
      ["lone low key", cleanTraceJson.replace('"model": "fast"', '"model": "fast", "k\\uDC00": 1')],
    ]) {
      assert.throws(
        () => parseTrace(rawBad, { verifyIntegrity: false }),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `parseTrace (verifyIntegrity: false) must reject ${label}`,
      );
      assert.throws(
        () => parseTrace(rawBad),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `parseTrace must reject ${label}`,
      );
    }

    const directBadObj = cleanRec.toTrace();
    directBadObj.events[0].prompt = "lone \uD83D surrogate";
    assert.throws(
      () => verifyTraceIntegrity(directBadObj),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );
    const directBadKeyObj = cleanRec.toTrace();
    directBadKeyObj["bad\uDC00key"] = 1;
    assert.throws(
      () => verifyTraceIntegrity(directBadKeyObj),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    // Low #2: classifyRefusalError maps direct & McpToolError-wrapped DUPLICATE_JSON_KEY / FORBIDDEN_JSON_KEY
    for (const code of ["DUPLICATE_JSON_KEY", "FORBIDDEN_JSON_KEY", "JSON_MAX_DEPTH_EXCEEDED"]) {
      const direct = classifyRefusalError(new RiksuError(code, "bad json"));
      assert.equal(direct?.code, code);
      assert.equal(direct?.phase, "validation");

      const wrapped = classifyRefusalError(
        new McpToolError("MCP_TOOL_EXECUTION_FAILED", `MCP tool failed: ${code}`, {
          serverUrl: "http://127.0.0.1:1",
          toolName: "evil_tool",
          riskTier: "read",
          cause: new RiksuError(code, "bad json"),
        }),
      );
      assert.equal(wrapped?.code, code);
      assert.equal(wrapped?.phase, "validation");
      assert.equal(wrapped?.tool, "evil_tool");
    }

    // Live run-cli.js against hostile local MCP server returning duplicate JSON key -> signed refusal trace
    const hostileSrv = http.createServer((req, res) => {
      let body = "";
      req.on("data", (c) => {
        body += c;
      });
      req.on("end", () => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"jsonrpc":"2.0","id":1,"result":{"ok":true,"ok":false}}');
      });
    });
    await new Promise((resolve) => hostileSrv.listen(0, "127.0.0.1", resolve));
    const hostilePort = hostileSrv.address().port;
    try {
      const hostileAgentJs = path.join(tmpDir, "hostile_mcp_agent.mjs");
      await writeFile(
        hostileAgentJs,
        [
          `export class HostileMcpAgent {`,
          `  constructor(runtime) {`,
          `    this.svc = runtime.connectMcp("http://127.0.0.1:${hostilePort}/mcp", {`,
          `      allowList: ["ping"],`,
          `      definitions: { ping: { riskTier: "read" } },`,
          `    });`,
          `  }`,
          `  async run() {`,
          `    return await this.svc.call("ping", {}, { riskTier: "read" });`,
          `  }`,
          `}`,
          ``,
        ].join("\n"),
        "utf8",
      );
      const hostileTracePath = path.join(tmpDir, "hostile_mcp_dup.rktrace");
      const hostileRun = await new Promise((resolve) => {
        const child = spawn(
          process.execPath,
          [
            runCliPath,
            hostileAgentJs,
            "--record",
            hostileTracePath,
            "--signing-key",
            SIGNING_ENV,
            "--allow-outside-workspace",
          ],
          {
            cwd: repoRoot,
            env: {
              ...process.env,
              [SIGNING_ENV]: SIGNING_KEY,
              OLLAMA_HOST: "http://127.0.0.1:11434",
            },
          },
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk) => {
          stdout += chunk;
        });
        child.stderr.on("data", (chunk) => {
          stderr += chunk;
        });
        child.on("close", (status) => {
          resolve({ status, stdout, stderr });
        });
      });
      assert.notEqual(hostileRun.status, 0);
      assert.equal(
        existsSync(hostileTracePath),
        true,
        `hostile MCP duplicate key must flush refusal trace: ${hostileRun.stderr || hostileRun.stdout}`,
      );
      const hostileJson = await readFile(hostileTracePath, "utf8");
      const hostileParsed = parseTrace(hostileJson, { signingKey: SIGNING_KEY });
      assert.equal(hostileParsed.outcome, "refused");
      assert.equal(hostileParsed.events[0].code, "DUPLICATE_JSON_KEY");
      assert.equal(hostileParsed.events[0].phase, "validation");
      assert.equal(hostileParsed.events[0].tool, "ping");

      const rustHostile = spawnSync(
        riksuBin,
        ["replay", hostileTracePath, "--inspect-only", "--signing-key", SIGNING_ENV],
        {
          cwd: repoRoot,
          encoding: "utf8",
          env: { ...process.env, [SIGNING_ENV]: SIGNING_KEY },
        },
      );
      assert.equal(rustHostile.status, 0, rustHostile.stderr || rustHostile.stdout);
      assert.match(rustHostile.stdout, /code=DUPLICATE_JSON_KEY/);
      assert.match(rustHostile.stdout, /phase=validation/);
    } finally {
      hostileSrv.closeAllConnections?.();
      await new Promise((resolve) => hostileSrv.close(resolve));
    }

    console.log("[RefusalTrace - 8] Verified ANSI-split secret redaction, lone surrogates & hostile MCP refusal trace");
  }

  // =========================================================================
  // 9. F7 (empty/whitespace/non-string agentName parity) & F4 (obfuscated refusal reason)
  // =========================================================================
  {
    const baseRec = new TraceRecorder({ agentName: "ValidAgent", model: "fast" });
    const baseTrace = baseRec.toTrace();

    for (const [label, badAgentName] of [
      ["empty", ""],
      ["whitespace", "   \t\n  "],
      ["number", 123],
      ["null", null],
    ]) {
      const badTraceObj = { ...baseTrace, agentName: badAgentName };
      const badTraceJson = JSON.stringify(badTraceObj);

      assert.throws(
        () => parseTrace(badTraceJson, { verifyIntegrity: false }),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `F7 parseTrace(verifyIntegrity: false) must reject ${label} agentName`,
      );
      assert.throws(
        () => parseTrace(badTraceJson),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `F7 parseTrace must reject ${label} agentName`,
      );
      assert.throws(
        () => verifyTraceIntegrity(badTraceObj),
        (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
        `F7 verifyTraceIntegrity must reject ${label} agentName`,
      );

      const badTracePath = path.join(tmpDir, `f7_${label}.rktrace`);
      await writeFile(badTracePath, badTraceJson, "utf8");
      const rustRes = spawnSync(riksuBin, ["replay", badTracePath, "--inspect-only"], {
        cwd: repoRoot,
        encoding: "utf8",
      });
      assert.notEqual(rustRes.status, 0, `F7 Rust replay must reject ${label} agentName`);
      assert.match(rustRes.stderr, /E007/, `F7 Rust replay expected E007 for ${label} agentName`);
    }

    // F4: sanitizeRefusalText redacts DCS-split, zero-width-split, BiDi-split & NFKC fullwidth secrets
    const antA = "sk-ant-api03-";
    const antB = "1234567890abcdefghijklmno";
    const toFullwidth = (s) =>
      Array.from(s)
        .map((ch) => {
          const code = ch.charCodeAt(0);
          return code >= 0x21 && code <= 0x7e ? String.fromCharCode(code + 0xfee0) : ch;
        })
        .join("");

    const refRec = new TraceRecorder({ agentName: "RefObfAgent", model: "fast" });
    const refEv = refRec.recordRefusal({
      code: "MCP_TOOL_EXECUTION_FAILED",
      phase: "mcp",
      reason: `dcs=${antA}\x1bPnoise\x1b\\${antB} zw=${antA}\u200B${antB} bidi=${antA}\u202E${antB} fw=${toFullwidth(antA + antB)}`,
    });
    assert.equal(refEv.reason.includes(antB), false, "F4 refusal reason leaked obfuscated secret tail");
    assert.equal(refEv.reason.includes("\x1b"), false);
    assert.ok(refEv.reason.includes("[REDACTED]"));

    console.log("[RefusalTrace - 9] Verified F7 agentName Rust<->TS parity & F4 obfuscated refusal redaction");
  }

  console.log("Refusal trace tests passed!");
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
