import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  InMemoryReplayStore,
  MAX_JSON_DEPTH,
  MAX_UNTRUSTED_AUDIT_PREVIEW_CHARS,
  MODEL_PRICING_USD_PER_1M,
  McpClient,
  McpToolError,
  ReplayRunner,
  RiksuError,
  RiksuRuntime,
  TRACE_GENESIS_HASH,
  TraceRecorder,
  alphanumeric_id,
  approvals,
  createSecret,
  formatUntrustedForAudit,
  isUntrustedBox,
  markUntrusted,
  non_empty_text,
  parseTrace,
  redactSecretsDeep,
  reject_homoglyphs,
  resolveModelPricing,
  safeJsonParse,
  sanitize,
  scrubSecretStrings,
  scrubSecretsDeep,
  strip_tags,
  untrustedField,
  validators,
  verifyTraceIntegrity,
  verifyWebhookApproval,
  wrapUntrusted,
  z,
} from "../dist/index.js";
import { loadArgsFile } from "../dist/run-cli.js";
import { loadRiksuWasm } from "../../playground/riksu-wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const riksuExeName = process.platform === "win32" ? "riksu.exe" : "riksu";
const riksuBin = path.join(repoRoot, "target", "debug", riksuExeName);
const tscBin = process.platform === "win32" ? "npx.cmd" : "npx";
const runtimeFsPath = path.join(runtimeRoot, "dist", "index.js");
const runtimeImport = JSON.stringify(runtimeFsPath.replace(/\\/g, "/"));
const runtimeFileUrl = JSON.stringify(pathToFileURL(runtimeFsPath).href);

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-wave4b-"));

try {
  // =========================================================================
  // 0. Wave 4A-1 carryover: playground/riksu-wasm.js checks ptr === 0 on alloc
  // =========================================================================
  {
    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    const oversizedSource = "x".repeat(4 * 1024 * 1024 + 16);
    assert.throws(
      () => wasm.checkSource(oversizedSource),
      (err) => err instanceof RangeError && /WASM allocation failed/.test(err.message),
      "checkSource over WASM alloc cap must throw clean RangeError before touching memory",
    );
    assert.throws(
      () => wasm.verifyMcpLock("agent A { uses [] budget max_cost: 0.1, max_steps: 1 }", oversizedSource),
      (err) => err instanceof RangeError && /WASM allocation failed/.test(err.message),
      "verifyMcpLock oversize lockfile must throw clean RangeError and free ptr1",
    );
    // Confirm WASM instance remains healthy (no offset-0 linear memory corruption).
    const ok = wasm.checkSource(
      `agent Healthy(model: "fast") { uses [] budget max_cost: 0.1, max_steps: 1 fn hi() -> bool { return true } }`,
    );
    assert.equal(ok.ok, true);
    console.log("[Wave 4B - 0] Verified playground/riksu-wasm.js ptr === 0 alloc guard");
  }

  // =========================================================================
  // 1. Strict WeakMap-backed UntrustedBox, untrustedField, audit cap, & McpClient
  // =========================================================================
  {
    const box = markUntrusted("hello <script>x</script>");
    assert.equal(isUntrustedBox(box), true);
    assert.equal(isUntrustedBox("hello"), false);
    assert.equal(markUntrusted(box), box, "markUntrusted must be idempotent");
    assert.equal(Object.isFrozen(box), true);
    assert.equal("unwrap" in box, false, "UntrustedBox must have zero public .unwrap()");
    assert.equal("value" in box, false, "UntrustedBox must have zero public .value getter");

    // Coercion throws structured UNTRUSTED_DATA_COERCION_ERROR
    assert.throws(
      () => String(box),
      (err) => err instanceof RiksuError && err.code === "UNTRUSTED_DATA_COERCION_ERROR",
    );
    assert.throws(
      () => `${box}`,
      (err) => err instanceof RiksuError && err.code === "UNTRUSTED_DATA_COERCION_ERROR",
    );
    assert.throws(
      () => JSON.stringify({ data: box }),
      (err) => err instanceof RiksuError && err.code === "UNTRUSTED_DATA_COERCION_ERROR",
    );
    assert.throws(
      () => Number(box),
      (err) => err instanceof RiksuError && err.code === "UNTRUSTED_DATA_COERCION_ERROR",
    );

    // untrustedField: safe own-property reads, proto-key blocking, SecretBox blocking
    const nested = markUntrusted({
      id: "inv_123",
      customer: { email: "a@example.com" },
    });
    const idBox = untrustedField(nested, "id");
    assert.equal(isUntrustedBox(idBox), true);
    assert.equal(sanitize(idBox, alphanumeric_id), "inv_123");
    assert.equal(
      sanitize(untrustedField(untrustedField(nested, "customer"), "email"), non_empty_text),
      "a@example.com",
    );
    for (const badKey of ["__proto__", "constructor", "prototype"]) {
      assert.throws(
        () => untrustedField(nested, badKey),
        (err) => err instanceof RiksuError && err.code === "FORBIDDEN_FIELD_ACCESS",
      );
    }
    const secretVal = createSecret("sk-super-secret-value-123456");
    const secretInBox = markUntrusted(secretVal);
    assert.throws(
      () => untrustedField(secretVal, "anything"),
      (err) => err instanceof RiksuError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );
    assert.throws(
      () => untrustedField(secretInBox, "anything"),
      (err) => err instanceof RiksuError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );
    assert.throws(
      () => sanitize(secretInBox, (v) => v),
      (err) => err instanceof RiksuError && err.code === "SECRET_SANITIZE_FORBIDDEN",
    );

    // wrapUntrusted handles UntrustedBox & SecretBox cleanly
    const wrapped = wrapUntrusted(markUntrusted("hi </untrusted_data> there"));
    assert.equal(wrapped, "<untrusted_data>hi &lt;/untrusted_data&gt; there</untrusted_data>");
    assert.equal(wrapUntrusted(secretInBox), "<untrusted_data>[REDACTED]</untrusted_data>");

    // Audit preview capped at <= 256 chars + does NOT throw in TraceRecorder/runtime.log/approvals
    const hugeUntrusted = markUntrusted("A".repeat(2048));
    const audit = formatUntrustedForAudit(hugeUntrusted);
    assert.equal(typeof audit, "object");
    assert.equal(audit.__untrusted, true);
    assert.ok(audit.preview.length <= MAX_UNTRUSTED_AUDIT_PREVIEW_CHARS);
    assert.equal(formatUntrustedForAudit(secretInBox), "[REDACTED]");

    const logged = [];
    const recorder = new TraceRecorder({ agentName: "AuditAgent", model: "fast" });
    const rt = new RiksuRuntime({
      traceRecorder: recorder,
      logger: (...args) => logged.push(...args),
    });
    rt.log({ payload: box, huge: hugeUntrusted, secret: secretInBox });
    assert.equal(logged.length, 1);
    assert.equal(logged[0].payload.__untrusted, true);
    assert.equal(logged[0].huge.preview.length <= MAX_UNTRUSTED_AUDIT_PREVIEW_CHARS, true);
    assert.equal(logged[0].secret, "[REDACTED]");

    const redactedCheckpoint = redactSecretsDeep({ msg: box, secret: secretInBox });
    assert.equal(redactedCheckpoint.msg.__untrusted, true);
    assert.equal(redactedCheckpoint.secret, "[REDACTED]");

    recorder.recordMcp({
      serverUrl: "https://mcp.example.com",
      toolName: "read_item",
      riskTier: "read",
      args: { query: box },
      result: { ok: true },
      costUsd: 0,
    });
    assert.doesNotThrow(() => recorder.toJSON());

    // McpClient.call(): fail-closed when tier !== "read" (write, destructive, missing/unknown)
    const mcp = new McpClient("https://mcp.example.com", {
      allowList: ["read_fn", "write_fn", "destr_fn", "unknown_fn"],
      definitions: {
        read_fn: { riskTier: "read", inputSchema: z.object({ q: z.string() }).strict() },
        write_fn: { riskTier: "write" },
        destr_fn: { riskTier: "destructive" },
      },
      handlers: {
        read_fn: (args) => ({ echoed: args.q }),
        write_fn: () => true,
        destr_fn: () => true,
        unknown_fn: () => true,
      },
    });
    for (const [tool, opts] of [
      ["write_fn", { riskTier: "write" }],
      ["destr_fn", { riskTier: "destructive" }],
      ["unknown_fn", {}],
    ]) {
      await assert.rejects(
        () => mcp.call(tool, { nested: { val: box } }, opts),
        (err) => err instanceof McpToolError && err.code === "UNTRUSTED_ARG_IN_PRIVILEGED_SINK",
        `McpClient.call must block UntrustedBox for ${tool}`,
      );
    }
    // @read tool unboxes non-secret UntrustedBox for Zod/handler while preserving provenance in callLog
    const readRes = await mcp.call("read_fn", { q: markUntrusted("invoice-42") }, { riskTier: "read" });
    assert.deepEqual(readRes, { echoed: "invoice-42" });
    assert.equal(isUntrustedBox(mcp.getCallLog()[0].args.q), true);

    // @read tool hard-throws SECRET_EXFILTRATION_BLOCKED when SecretBox is nested inside UntrustedBox
    await assert.rejects(
      () => mcp.call("read_fn", { q: markUntrusted({ nested: secretVal }) }, { riskTier: "read" }),
      (err) => err instanceof McpToolError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );

    console.log("[Wave 4B - 1] Verified UntrustedBox WeakMap isolation, untrustedField, audit cap & fail-closed McpClient");
  }

  // =========================================================================
  // 2. Prototype pollution hardening, safeJsonParse depth cap, & Zod .strict()
  // =========================================================================
  {
    const malicious =
      '{"ok":true,"__proto__":{"polluted":true},"constructor":{"prototype":{"pwn":true}},"prototype":{"x":1},"nested":{"__proto__":{"deep":true},"keep":42}}';
    const parsed = safeJsonParse(malicious);
    assert.equal(Object.prototype.polluted, undefined);
    assert.equal(Object.prototype.pwn, undefined);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "constructor"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed, "prototype"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(parsed.nested, "__proto__"), false);
    assert.equal(parsed.nested.keep, 42);

    // Depth cap (MAX_JSON_DEPTH = 128)
    const tooDeep = "[".repeat(MAX_JSON_DEPTH + 2) + "1" + "]".repeat(MAX_JSON_DEPTH + 2);
    assert.throws(
      () => safeJsonParse(tooDeep),
      (err) => err instanceof RiksuError && err.code === "JSON_MAX_DEPTH_EXCEEDED",
    );

    // Null-prototype MODEL_PRICING_USD_PER_1M prevents prototype-key lookup
    assert.equal(Object.getPrototypeOf(MODEL_PRICING_USD_PER_1M), null);
    assert.deepEqual(resolveModelPricing("constructor"), { inputPer1M: 3.0, outputPer1M: 15.0 });
    assert.deepEqual(resolveModelPricing("toString"), { inputPer1M: 3.0, outputPer1M: 15.0 });

    // --args-file strips prototype-pollution keys
    const protoArgsFile = path.join(tmpDir, "proto-args.json");
    await writeFile(protoArgsFile, malicious, "utf8");
    const loadedArgs = await loadArgsFile(protoArgsFile);
    assert.equal(Object.prototype.hasOwnProperty.call(loadedArgs, "__proto__"), false);
    assert.equal(Object.prototype.hasOwnProperty.call(loadedArgs, "constructor"), false);

    console.log("[Wave 4B - 2] Verified safeJsonParse (proto strip + depth cap 128) & null-prototype registries");
  }

  // =========================================================================
  // 3. Inbound 5-minute webhook replay verifier & atomic InMemoryReplayStore
  // =========================================================================
  {
    let clockMs = 1_700_000_000_000;
    const store = new InMemoryReplayStore({ maxEntries: 2, now: () => clockMs });
    const secret = "webhook-hmac-secret-wave4b";

    const sign = (body, tsSec, key = secret) => {
      const hex = createHmac("sha256", key).update(`${tsSec}.${body}`, "utf8").digest("hex");
      return `sha256=${hex}`;
    };

    const body1 = JSON.stringify({ checkpointId: "chk_alpha_1", approved: true });
    const nowSec = Math.floor(clockMs / 1000);

    // Reject empty/whitespace secret
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec),
            "x-riksu-signature": sign(body1, nowSec),
          },
          rawBody: body1,
          secret: "   ",
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_SECRET_REQUIRED",
    );

    // Reject multi-value headers
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "X-Riksu-Timestamp": [String(nowSec), String(nowSec)],
            "X-Riksu-Signature": sign(body1, nowSec),
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_HEADER_INVALID",
    );

    // Reject expired (> 300s) and future (> 60s) timestamps
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec - 301),
            "x-riksu-signature": sign(body1, nowSec - 301),
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_TIMESTAMP_EXPIRED",
    );
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec + 61),
            "x-riksu-signature": sign(body1, nowSec + 61),
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_TIMESTAMP_FUTURE",
    );

    // Reject invalid signature & non-hex format (and ensure replay store stays untouched!)
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec),
            "x-riksu-signature": sign(body1, nowSec, "wrong-secret"),
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_SIGNATURE_INVALID",
    );
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec),
            "x-riksu-signature": "sha256=nothex",
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_SIGNATURE_INVALID",
    );
    assert.equal(store.size, 0, "unauthenticated failures must not consume replay store entries");

    // Reject > 256 char checkpointId
    const longIdBody = JSON.stringify({ checkpointId: "a".repeat(257), approved: true });
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec),
            "x-riksu-signature": sign(longIdBody, nowSec),
          },
          rawBody: longIdBody,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "INVALID_CHECKPOINT_ID",
    );

    // Case-insensitive valid approval succeeds once, replay fails atomically
    const verified = await approvals.verifyWebhook({
      headers: {
        "X-Riksu-Timestamp": String(nowSec),
        "X-Riksu-Signature": sign(body1, nowSec),
      },
      rawBody: body1,
      secret,
      replayStore: store,
      nowMs: clockMs,
    });
    assert.equal(verified.checkpointId, "chk_alpha_1");
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: {
            "x-riksu-timestamp": String(nowSec),
            "x-riksu-signature": sign(body1, nowSec),
          },
          rawBody: body1,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_REPLAY_DETECTED",
    );

    // Bounded maxEntries fails closed on 3rd distinct checkpointId, succeeds after TTL expiry
    const body2 = JSON.stringify({ checkpointId: "chk_alpha_2", approved: true });
    const body3 = JSON.stringify({ checkpointId: "chk_alpha_3", approved: true });
    await verifyWebhookApproval({
      headers: { "x-riksu-timestamp": String(nowSec), "x-riksu-signature": sign(body2, nowSec) },
      rawBody: body2,
      secret,
      replayStore: store,
      nowMs: clockMs,
    });
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: { "x-riksu-timestamp": String(nowSec), "x-riksu-signature": sign(body3, nowSec) },
          rawBody: body3,
          secret,
          replayStore: store,
          nowMs: clockMs,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_REPLAY_STORE_FULL",
    );
    // Advance past TTL (300 + 60 = 360s)
    clockMs += 361_000;
    const futureSec = Math.floor(clockMs / 1000);
    const verifiedAfterTtl = await verifyWebhookApproval({
      headers: {
        "x-riksu-timestamp": String(futureSec),
        "x-riksu-signature": sign(body3, futureSec),
      },
      rawBody: body3,
      secret,
      replayStore: store,
      nowMs: clockMs,
    });
    assert.equal(verifiedAfterTtl.checkpointId, "chk_alpha_3");

    console.log("[Wave 4B - 3] Verified verifyWebhookApproval & bounded atomic InMemoryReplayStore");
  }

  // =========================================================================
  // 4. NFKC normalization & mixed-script / IDN homoglyph validator
  // =========================================================================
  {
    assert.equal(validators.reject_homoglyphs, reject_homoglyphs);
    // Exact strip_tags pipeline order: NFKC -> stripUnsafeTextChars -> HTML stripping
    assert.equal(strip_tags("＜script＞alert(1)＜/script＞"), "alert(1)");
    assert.equal(strip_tags("<\u200Bscript>alert(1)</script>"), "alert(1)");
    assert.equal(strip_tags("＜\u200Bscript＞pwn＜/script＞"), "pwn");
    assert.equal(non_empty_text("ｈｅｌｌｏ"), "hello");
    assert.equal(alphanumeric_id("ｕｓｒ＿１２３"), "usr_123");
    assert.throws(
      () => alphanumeric_id("＿＿ｐｒｏｔｏ＿＿"),
      (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
    );

    // Legitimate pure non-Latin Unicode and bilingual sentences pass
    assert.equal(reject_homoglyphs("Привет мир"), "Привет мир");
    assert.equal(reject_homoglyphs("Ελλάδα"), "Ελλάδα");
    assert.equal(reject_homoglyphs("Hello, Привет!"), "Hello, Привет!");
    assert.equal(reject_homoglyphs("東京 2026"), "東京 2026");

    // Mixed-script & IDN homograph attacks rejected
    for (const bad of [
      "pаypal", // Cyrillic 'а' inside Latin word
      "раураl.com", // Cyrillic labels + Latin 'l' and '.com'
      "user@аpple.com", // Cyrillic 'а' inside domain label
      "αlpha", // Greek alpha inside Latin word
      "рay.com", // Cyrillic 'р' inside Latin domain
    ]) {
      assert.throws(
        () => reject_homoglyphs(bad),
        (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
        `reject_homoglyphs must reject ${bad}`,
      );
    }

    console.log("[Wave 4B - 4] Verified NFKC ordering (＜script＞, <\\u200Bscript>) & IDN reject_homoglyphs");
  }

  // =========================================================================
  // 5. Generic secret-prefix scrubbing & zero false positives
  // =========================================================================
  {
    const fakeTokens = [
      "sk-ant-" + "api03-1234567890abcdefghijklmnop",
      "sk-proj-" + "1234567890abcdefghijklmnop",
      "sk-" + "1234567890abcdefghijklmnop123456",
      "sk_live_" + "1234567890abcdef",
      "rk_live_" + "1234567890abcdef",
      "ghp_" + "1234567890abcdefghij",
      "gho_" + "1234567890abcdefghij",
      "github_pat_" + "1234567890abcdefghijklmno",
      "AKIA" + "IOSFODNN7EXAMPLE",
      "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".abcDEF123456_xyz",
    ];
    for (const tok of fakeTokens) {
      const scrubbed = scrubSecretStrings(`leak=${tok}!`);
      assert.equal(scrubbed.includes(tok), false, `expected redaction for ${tok.slice(0, 12)}...`);
      assert.equal(scrubbed.includes("[REDACTED]"), true);
    }
    const bearerScrubbed = scrubSecretStrings("Authorization: Bearer tok_super_long_secret_value_12345");
    assert.equal(bearerScrubbed, "Authorization: Bearer [REDACTED]");

    // False-positive checks
    for (const benign of ["desk-1234", "sk-1234", "risk-12345678901234567890", "Bearer of news"]) {
      assert.equal(scrubSecretStrings(benign), benign, `must NOT redact benign string: ${benign}`);
    }

    const deepScrubbed = scrubSecretsDeep({
      msg: `key ${fakeTokens[0]}`,
      ok: "desk-1234",
    });
    assert.equal(deepScrubbed.msg, "key [REDACTED]");
    assert.equal(deepScrubbed.ok, "desk-1234");

    console.log("[Wave 4B - 5] Verified generic credential-prefix scrubbing with zero false positives");
  }

  // =========================================================================
  // 6. .rktrace hash chain, bound integrityKeyId, HMAC, & Rust <-> TS parity
  // =========================================================================
  {
    const traceKey = "wave4b-trace-hmac-key-001";
    const rec = new TraceRecorder({
      agentName: "ChainAgent",
      model: "fast",
      signingKey: traceKey,
      signingKeyId: "env:WAVE4B_TRACE_KEY",
    });
    const syntheticProjKey = "sk-proj-" + "1234567890abcdefghijklmnop";
    rec.recordMcp({
      serverUrl: "https://mcp.example.com",
      toolName: "lookup",
      riskTier: "read",
      args: { id: "inv_1" },
      result: { memo: syntheticProjKey },
      costUsd: 0,
    });
    rec.recordLlm({
      model: "fast",
      prompt: "Check inv_1",
      response: '{"ok":true}',
      costUsd: 0.002,
    });
    // Simulate RiksuRuntime.prompt() finally block budget update
    rec.updateLastLlmBudget({
      maxCost: 1.0,
      maxSteps: 10,
      spentCost: 0.002,
      usedSteps: 1,
      remainingCost: 0.998,
      remainingSteps: 9,
      halted: false,
    });

    const traceJson = rec.toJSON(true);
    assert.equal(traceJson.includes(syntheticProjKey), false);
    assert.equal(traceJson.includes(traceKey), false);
    const parsedTrace = parseTrace(traceJson, { signingKey: traceKey });
    assert.equal(parsedTrace.events[0].prevHash, TRACE_GENESIS_HASH);
    assert.equal(parsedTrace.events[1].prevHash, parsedTrace.events[0].eventSha256);
    assert.equal(parsedTrace.integrityKeyId, "env:WAVE4B_TRACE_KEY");
    assert.equal(typeof parsedTrace.integritySha256, "string");
    assert.equal(typeof parsedTrace.integrityHmacSha256, "string");

    // Cross-language parity: Rust `riksu replay --inspect-only --signing-key` MUST accept TS-recorded trace!
    const traceFile = path.join(tmpDir, "ts_signed.rktrace");
    await writeFile(traceFile, traceJson, "utf8");
    const rustVerify = spawnSync(
      riksuBin,
      ["replay", traceFile, "--inspect-only", "--signing-key", "WAVE4B_TRACE_KEY"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, WAVE4B_TRACE_KEY: traceKey },
      },
    );
    assert.equal(rustVerify.status, 0, rustVerify.stderr || rustVerify.stdout);
    assert.match(rustVerify.stdout, /signed=true/);

    // Tampered integrityKeyId fails BOTH TS and Rust
    const tamperedKeyId = traceJson.replace("env:WAVE4B_TRACE_KEY", "env:FORGED_KEY");
    assert.throws(
      () => parseTrace(tamperedKeyId, { signingKey: traceKey }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );
    const tamperedFile = path.join(tmpDir, "tampered_keyid.rktrace");
    await writeFile(tamperedFile, tamperedKeyId, "utf8");
    const rustTampered = spawnSync(
      riksuBin,
      ["replay", tamperedFile, "--inspect-only", "--signing-key", "WAVE4B_TRACE_KEY"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, WAVE4B_TRACE_KEY: traceKey },
      },
    );
    assert.notEqual(rustTampered.status, 0);
    assert.match(rustTampered.stderr, /E007/);

    // Unsigned trace rejected when signingKey is supplied
    const unsignedRec = new TraceRecorder({ agentName: "UnsignedAgent", model: "fast" });
    unsignedRec.recordLlm({ model: "fast", prompt: "hi", response: "{}", costUsd: 0 });
    assert.throws(
      () => verifyTraceIntegrity(unsignedRec.toTrace(), { signingKey: traceKey }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    // End-to-end CLI: `riksu run --mock --record --signing-key` -> `riksu replay --signing-key`
    const e2eTrace = path.join(tmpDir, "cli_signed.rktrace");
    const runRes = spawnSync(
      riksuBin,
      [
        "run",
        path.join(repoRoot, "tests", "valid", "support_agent.rk"),
        "--fn",
        "handle_refund",
        "--args",
        '{"invoice_id":"inv_7","msg":"damaged"}',
        "--mock",
        "--record",
        e2eTrace,
        "--signing-key",
        "E2E_TRACE_KEY",
        "--allow-outside-workspace",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, E2E_TRACE_KEY: "e2e-hmac-secret-value-123" },
      },
    );
    assert.equal(runRes.status, 0, runRes.stderr || runRes.stdout);
    const replayRes = spawnSync(
      riksuBin,
      ["replay", e2eTrace, "--dry-run", "--signing-key", "E2E_TRACE_KEY"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, E2E_TRACE_KEY: "e2e-hmac-secret-value-123" },
      },
    );
    assert.equal(replayRes.status, 0, replayRes.stderr || replayRes.stdout);
    assert.match(replayRes.stdout, /signed=true/);
    assert.match(replayRes.stdout, /Replay complete:/);

    // Confirm ReplayRunner.fromFile verifies signingKey too
    const runner = await ReplayRunner.fromFile(e2eTrace, {
      dryRun: true,
      signingKey: "e2e-hmac-secret-value-123",
    });
    assert.equal(runner.trace.agentName, "SupportAgent");
    await assert.rejects(
      () => ReplayRunner.fromFile(e2eTrace, { dryRun: true, signingKey: "wrong-key" }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    console.log("[Wave 4B - 6] Verified .rktrace hash chain, bound integrityKeyId, HMAC & E2E Rust<->TS parity");
  }

  // =========================================================================
  // 7. Strict tsc --noEmit --strict on all tests/valid/*.rk + Wave 4B agent
  //    AND runtime execution verifying host `as any` bypass is closed + .strict()
  // =========================================================================
  {
    const fixtures = [
      "support_agent.rk",
      "sanitized_write.rk",
      "branched_gate_and_secret.rk",
      "cascade_agent.rk",
    ];
    const tsFiles = [];
    for (const name of fixtures) {
      const outDir = path.join(tmpDir, `tsc_${name.replace(".rk", "")}`);
      execFileSync(
        riksuBin,
        ["build", path.join(repoRoot, "tests", "valid", name), "--out-dir", outDir, "--allow-outside-workspace"],
        { cwd: repoRoot, encoding: "utf8" },
      );
      const tsPath = path.join(outDir, name.replace(".rk", ".ts"));
      const raw = await readFile(tsPath, "utf8");
      await writeFile(tsPath, raw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`), "utf8");
      tsFiles.push(tsPath);
    }

    const wave4bRk = path.join(tmpDir, "wave4b_strict.rk");
    const wave4bOut = path.join(tmpDir, "tsc_wave4b_strict");
    await writeFile(
      wave4bRk,
      [
        `schema Customer { email: string }`,
        `schema Invoice { id: string, customer: Customer }`,
        `schema Decision { approved: bool, reason: string(min: 1, max: 120) }`,
        `tool billing from mcp("https://mcp.billing.example.com") {`,
        `  @read fn get_invoice(id: string(min: 4, max: 64, pattern: "^inv_[a-z0-9]+$")) -> Invoice`,
        `  @write fn record(id: string, note: string) -> bool`,
        `}`,
        `agent StrictAgent(model: "fast") {`,
        `  uses [billing.get_invoice, billing.record]`,
        `  budget max_cost: 0.05, max_steps: 6`,
        `  fn run(id: string, msg: Untrusted<string>) -> bool {`,
        `    let inv = billing.get_invoice(id)`,
        `    let safe_id = sanitize(inv.id, alphanumeric_id)`,
        `    let safe_msg = sanitize(msg, reject_homoglyphs)`,
        `    let d: Decision = prompt """Inv: {inv.customer.email}, Msg: {safe_msg}"""`,
        `    if d.approved {`,
        `      return billing.record(safe_id, sanitize(d.reason, strip_tags))`,
        `    }`,
        `    return false`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    execFileSync(
      riksuBin,
      ["build", wave4bRk, "--out-dir", wave4bOut, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    const wave4bTs = path.join(wave4bOut, "wave4b_strict.ts");
    const wave4bRaw = await readFile(wave4bTs, "utf8");
    await writeFile(wave4bTs, wave4bRaw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`), "utf8");
    tsFiles.push(wave4bTs);

    execFileSync(
      tscBin,
      [
        "tsc",
        "--noEmit",
        "--target",
        "ES2022",
        "--module",
        "NodeNext",
        "--moduleResolution",
        "NodeNext",
        "--strict",
        "--skipLibCheck",
        ...tsFiles,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    // Emit wave4b_strict.js as ESM for runtime checks of .strict() and line-1 markUntrusted
    await writeFile(path.join(wave4bOut, "package.json"), '{"type":"module"}\n', "utf8");
    execFileSync(
      tscBin,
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
        wave4bTs,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    // Runtime verification: compiled .strict() schema rejects unknown keys & line-1 markUntrusted executes
    const wave4bJs = path.join(wave4bOut, "wave4b_strict.js");
    const wave4bJsRaw = await readFile(wave4bJs, "utf8");
    await writeFile(
      wave4bJs,
      wave4bJsRaw.replace(new RegExp(`from ${runtimeImport.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")};`, "g"), `from ${runtimeFileUrl};`),
      "utf8",
    );
    const mod = await import(pathToFileURL(wave4bJs).href);
    assert.equal(
      mod.DecisionSchema.safeParse({ approved: true, reason: "ok", extra: "evil" }).success,
      false,
      "compiled DecisionSchema must reject unknown keys via .strict()",
    );
    assert.equal(
      mod.billing_get_invoice_ParamsSchema.safeParse({ id: "inv_1234", extra: "evil" }).success,
      false,
      "compiled billing_get_invoice_ParamsSchema must reject unknown keys via .strict()",
    );
    // Passing raw string (simulating host TS `as any` bypass) is boxed by line-1 markUntrusted,
    // so reject_homoglyphs still catches a mixed-script attack cleanly!
    const agent = new mod.StrictAgent(new RiksuRuntime({ mockMode: true }));
    await assert.rejects(
      () => agent.run("inv_1234", "раураl.com"),
      (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
    );

    console.log("[Wave 4B - 7] Verified tsc --noEmit --strict on all valid/*.rk + .strict() & host-boundary boxing");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
