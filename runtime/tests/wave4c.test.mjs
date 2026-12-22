import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  AnthropicProvider,
  BudgetGuard,
  GeminiProvider,
  InMemoryReplayStore,
  MAX_JSON_DEPTH,
  McpClient,
  McpToolError,
  OpenAiProvider,
  RiksuError,
  RiksuRuntime,
  TraceRecorder,
  createSecret,
  isUntrustedBox,
  markUntrusted,
  markUntrustedList,
  non_empty_text,
  parseMcpLockfile,
  parseTrace,
  postMcpJsonRpc,
  reject_homoglyphs,
  safeJsonParse,
  safeJsonParseStrict,
  scrubSecretStrings,
  stripAnsiAndControlChars,
  untrustedConcat,
  untrustedTemplate,
  verifyWebhookApproval,
} from "../dist/index.js";
import { resolveWorkspaceWritePath } from "../dist/run-cli.js";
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

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-wave4c-"));

try {
  // =========================================================================
  // 1. F-01, F-02, F-06, F-08, F-12: E2E build + tsc --strict + runtime exec
  // =========================================================================
  {
    const rkPath = path.join(tmpDir, "wave4c_e2e.rk");
    const outDir = path.join(tmpDir, "out_e2e");
    await writeFile(
      rkPath,
      [
        `schema Ticket { body: Untrusted<string> }`,
        `schema Payout { amount: Amount, currency: enum("USD", "EUR") }`,
        `schema Amount { cents: int(min: 1, max: 50000) }`,
        `tool crm from mcp("https://mcp.crm.example.com") {`,
        `  @write fn send_payout(p: Payout) -> bool`,
        `  @destructive fn archive(note: string) -> bool`,
        `}`,
        `agent Wave4CAgent(model: "fast") {`,
        `  uses [crm.send_payout, crm.archive]`,
        `  budget max_cost: 0.10, max_steps: 10`,
        `  fn run(t: Ticket, msg: Untrusted<string>, msgs: List<Untrusted<string>>, p: Payout) -> string {`,
        `    let s1: string = prompt "Echo: {t} {msg}"`,
        `    let s2: string = prompt "Chain: {s1}"`,
        `    let tpl = "Ref: {msg}"`,
        `    let cat = "Pre: " + msg`,
        `    log("Audit {tpl} {cat}")`,
        `    require_human("Approve {s2}")`,
        `    crm.send_payout(p)`,
        `    crm.archive(sanitize(s2, strip_tags))`,
        `    return s2`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );

    execFileSync(
      riksuBin,
      ["build", rkPath, "--out-dir", outDir, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    const tsPath = path.join(outDir, "wave4c_e2e.ts");
    const rawTs = await readFile(tsPath, "utf8");
    await writeFile(
      tsPath,
      rawTs.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`),
      "utf8",
    );
    await writeFile(path.join(outDir, "package.json"), '{"type":"module"}\n', "utf8");

    // Compile all tests/valid/*.rk too for strict tsc check
    const tsFiles = [tsPath];
    for (const validName of [
      "support_agent.rk",
      "sanitized_write.rk",
      "branched_gate_and_secret.rk",
      "cascade_agent.rk",
    ]) {
      const vd = path.join(tmpDir, `valid_${validName.replace(".rk", "")}`);
      execFileSync(
        riksuBin,
        ["build", path.join(repoRoot, "tests", "valid", validName), "--out-dir", vd, "--allow-outside-workspace"],
        { cwd: repoRoot, encoding: "utf8" },
      );
      const vts = path.join(vd, validName.replace(".rk", ".ts"));
      const vraw = await readFile(vts, "utf8");
      await writeFile(vts, vraw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`), "utf8");
      tsFiles.push(vts);
    }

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
        ...tsFiles,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    const jsPath = path.join(outDir, "wave4c_e2e.js");
    const jsRaw = await readFile(jsPath, "utf8");
    await writeFile(
      jsPath,
      jsRaw.replace(
        new RegExp(`from ${runtimeImport.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")};`, "g"),
        `from ${runtimeFileUrl};`,
      ),
      "utf8",
    );
    const mod = await import(pathToFileURL(jsPath).href);

    // F-06: Reverse-ordered schemas compiled & imported with zero TDZ ReferenceError, enforcing bounds + .strict()
    assert.equal(
      mod.crm_send_payout_ParamsSchema.safeParse({ p: { amount: { cents: 100 }, currency: "USD" } }).success,
      true,
    );
    assert.equal(
      mod.crm_send_payout_ParamsSchema.safeParse({ p: { amount: { cents: 0 }, currency: "USD" } }).success,
      false,
    );
    assert.equal(
      mod.crm_send_payout_ParamsSchema.safeParse({ p: { amount: { cents: 100 }, currency: "USD", extra: 1 } }).success,
      false,
    );

    // Execute agent with raw strings (simulating host `as any` bypass): zero coercion crashes, boxed return
    const logs = [];
    const approvalsSeen = [];
    const rt = new RiksuRuntime({
      mockMode: true,
      logger: (...a) => logs.push(...a),
      onApprovalRequired: async (cp) => {
        approvalsSeen.push(cp.prompt);
        return { approved: true };
      },
    });
    const agent = new mod.Wave4CAgent(rt);
    const retVal = await agent.run(
      { body: "raw-ticket-body" },
      "raw-msg",
      ["a", "b"],
      { amount: { cents: 250 }, currency: "USD" },
    );
    assert.equal(isUntrustedBox(retVal), true, "F-02: chained freeform prompt return must be UntrustedBox");
    assert.equal(logs.length, 1);
    assert.ok(String(logs[0]).includes("Ref: raw-msg"));
    assert.equal(approvalsSeen.length, 1);
    assert.ok(approvalsSeen[0].startsWith("Approve "));

    // Also verify untrustedTemplate / untrustedConcat / markUntrustedList helpers directly
    assert.equal(isUntrustedBox(untrustedTemplate(["hi ", "!"], [markUntrusted("bob")])), true);
    assert.equal(isUntrustedBox(untrustedConcat("a", markUntrusted("b"))), true);
    assert.throws(
      () => untrustedTemplate(["key=", ""], [createSecret("sk-ant-" + "12345678901234567890")]),
      (err) => err instanceof RiksuError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );
    assert.throws(
      () => untrustedConcat("key=", markUntrusted({ nested: createSecret("sk-" + "12345678901234567890") })),
      (err) => err instanceof RiksuError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );
    const listBoxed = markUntrustedList(["x", markUntrusted("y")]);
    assert.equal(listBoxed.every(isUntrustedBox), true);

    console.log("[Wave 4C - 1] Verified F-01/F-02/F-06/F-08/F-12 E2E tsc --strict & runtime execution");
  }

  // =========================================================================
  // 2. F-03 & F-21: WASM depth guards (no trap) + unsigned BigInt unpack
  // =========================================================================
  {
    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    const chain = "1" + "+1".repeat(8000);
    const src = `agent Bomb(model: "fast") { uses [] budget max_cost: 0.05, max_steps: 4 fn run() -> int { return ${chain} } }`;
    const res = wasm.checkSource(src);
    assert.equal(res.ok, false);
    assert.equal(res.diagnostics[0].code, "E002");

    const bridgeSrc = await readFile(path.join(repoRoot, "playground", "riksu-wasm.js"), "utf8");
    assert.match(bridgeSrc, /const unsigned = BigInt\.asUintN\(64, packed\);/);
    assert.match(bridgeSrc, /Number\(unsigned >> 32n\)/);
    assert.match(bridgeSrc, /exports\.alloc\(bytes\.length\) >>> 0/);
    assert.match(bridgeSrc, /freeIfNonZero\(ptr, bytes\.length\)/);

    // Check unsigned unpack math for pointer >= 2 GiB (bit 63 set)
    const highPtrPacked = BigInt.asIntN(64, (0x8000_0000n << 32n) | 16n);
    const unpackedPtr = Number(BigInt.asUintN(64, highPtrPacked) >> 32n);
    assert.equal(unpackedPtr, 0x8000_0000);

    // F-05: Every accepted safe regex compiles cleanly in V8 new RegExp(...)
    for (const pat of [
      "^inv_[A-Za-z0-9]{1,12}$",
      "^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,10}$",
      "^(?:USD|EUR|GBP)$",
      "^https://api.stripe.com/v1/[a-z0-9_]+/[a-z0-9_]+$",
      "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
      "^\\d+\\.\\d+\\.\\d+$",
    ]) {
      assert.doesNotThrow(() => new RegExp(pat));
    }
    console.log("[Wave 4C - 2] Verified F-03 WASM depth guard, F-05 V8 RegExp & F-21 bridge");
  }

  // =========================================================================
  // 3. F-07 & F-14: Windows mixed-slash UNC, /foo, and CON .txt parity
  // =========================================================================
  {
    for (const bad of [
      "\\/evil-server\\share\\out.ts",
      "/\\evil-server\\share\\out.ts",
      "\\/?\\C:\\temp\\out.ts",
      "/\\.\\COM1",
      "\\??\\C:\\temp\\out.ts",
      "/??/C:/temp/out.ts",
      "/root-relative.ts",
      "\\root-relative.ts",
      "CON .txt",
      "NUL .lock",
    ]) {
      assert.throws(
        () => resolveWorkspaceWritePath(bad, tmpDir, false, "win32"),
        (err) => err instanceof RiksuError && err.code === "WORKSPACE_CONTAINMENT_VIOLATION",
        `win32 resolveWorkspaceWritePath must reject ${bad}`,
      );
    }
    console.log("[Wave 4C - 3] Verified F-07 & F-14 Windows pre-stat path parity");
  }

  // =========================================================================
  // 4. F-08: pauseForApproval scrubs secrets in prompt/state & handles UntrustedBox
  // =========================================================================
  {
    let seenCp = null;
    const rt = new RiksuRuntime({
      redactedSecrets: ["my-super-secret-env-token-9876"],
      onApprovalRequired: async (cp) => {
        seenCp = cp;
        return { approved: true };
      },
    });
    await rt.pauseForApproval(
      "Approve " + "sk-ant-" + "abcdefghijklmnopqrstuvwxyz0123 and my-super-secret-env-token-9876",
      { leak: "my-super-secret-env-token-9876" },
    );
    assert.equal(seenCp.prompt.includes("sk-ant-"), false);
    assert.equal(seenCp.prompt.includes("my-super-secret-env-token-9876"), false);
    assert.equal(seenCp.state.leak, "[REDACTED]");

    await rt.pauseForApproval(markUntrusted("untrusted approval message my-super-secret-env-token-9876"));
    assert.ok(seenCp.prompt.includes("[Untrusted]"));
    assert.equal(seenCp.prompt.includes("my-super-secret-env-token-9876"), false);
    console.log("[Wave 4C - 4] Verified F-08 pauseForApproval secret scrubbing & UntrustedBox");
  }

  // =========================================================================
  // 5. F-09: Invisible Unicode & Armenian/Cherokee homoglyphs + combining accents
  // =========================================================================
  {
    for (const bad of [
      "\u0440\u0430\u0443\u0440\u0430\u043B\u00AD.com",
      "user\u00AD@\u0440\u0430\u0443\u0440\u0430\u043B\u00AD.com",
      "g\u0585\u0585gle.com", // Armenian 'օ'
      "\u13AApple.com", // Cherokee 'Ꭺ'
    ]) {
      assert.throws(
        () => reject_homoglyphs(bad),
        (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
        `reject_homoglyphs must reject ${JSON.stringify(bad)}`,
      );
    }
    for (const empty of ["\u00AD", "\u{E0020}", "\u3164", "\u034F", "\uFE0F", "\u{E0100}"]) {
      assert.throws(
        () => non_empty_text(empty),
        (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
        `non_empty_text must reject ${JSON.stringify(empty)}`,
      );
    }
    // Negative controls: legitimate combining diacritics & pure scripts pass
    for (const ok of ["cafe\u0301", "pin\u0303a", "o\u0323", "u\u0323", "Привет", "Հայաստան", "ᏣᎳᎩ", "Hello, Привет!"]) {
      assert.doesNotThrow(() => reject_homoglyphs(ok), `must accept ${ok}`);
    }
    console.log("[Wave 4C - 5] Verified F-09 invisible Unicode & Armenian/Cherokee homoglyphs");
  }

  // =========================================================================
  // 6. F-10: Webhook 999ms future-skew replay window & NaN config validation
  // =========================================================================
  {
    let fakeNow = 1_000_000;
    const store = new InMemoryReplayStore({ now: () => fakeNow });
    const secret = "wave4c-webhook-secret";
    const ts = 1060; // nowSec (1000) + 60s skew
    const body = JSON.stringify({ checkpointId: "chk_skew_1", approved: true });
    const sig = "sha256=" + createHmac("sha256", secret).update(`${ts}.${body}`, "utf8").digest("hex");

    const r1 = await verifyWebhookApproval({
      headers: { "x-riksu-timestamp": String(ts), "x-riksu-signature": sig },
      rawBody: body,
      secret,
      replayStore: store,
      nowMs: fakeNow,
    });
    assert.equal(r1.checkpointId, "chk_skew_1");

    // 360.5s later: timestamp is still at exact boundary (1360 - 1060 === 300 <= 300)
    fakeNow = 1_360_500;
    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: { "x-riksu-timestamp": String(ts), "x-riksu-signature": sig },
          rawBody: body,
          secret,
          replayStore: store,
          nowMs: fakeNow,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_REPLAY_DETECTED",
    );

    await assert.rejects(
      () =>
        verifyWebhookApproval({
          headers: { "x-riksu-timestamp": String(ts), "x-riksu-signature": sig },
          rawBody: body,
          secret,
          maxAgeSeconds: Number.NaN,
          nowMs: fakeNow,
        }),
      (err) => err instanceof RiksuError && err.code === "WEBHOOK_CONFIG_INVALID",
    );
    console.log("[Wave 4C - 6] Verified F-10 webhook replay margin & config validation");
  }

  // =========================================================================
  // 7. F-11, F-18 & F-22: Strict JSON duplicate/proto keys, trace parity, depth 128
  // =========================================================================
  {
    // Sibling array objects & colons in strings MUST pass
    assert.deepEqual(
      safeJsonParseStrict('[{"a":"https://x:8080/p"},{"a":"ok"}]'),
      [{ a: "https://x:8080/p" }, { a: "ok" }],
    );
    // Unicode-escaped duplicate key MUST fail
    assert.throws(
      () => safeJsonParseStrict('{"agentName":"FAKE","agent\\u004eame":"Real"}'),
      (err) => err instanceof RiksuError && err.code === "DUPLICATE_JSON_KEY",
    );

    const rec = new TraceRecorder({ agentName: "A", model: "m", signingKey: "k123456" });
    rec.recordLlm({ model: "m", prompt: "hi", response: "{}", costUsd: 0 });
    const rawTrace = rec.toJSON();

    const withProto = rawTrace.replace("{", '{"constructor":{"injected":true},');
    assert.throws(
      () => parseTrace(withProto, { signingKey: "k123456" }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );
    const withDup = rawTrace.replace('"agentName": "A"', '"agentName": "FAKE", "agentName": "A"');
    assert.throws(
      () => parseTrace(withDup, { signingKey: "k123456" }),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );
    // Also fails Rust `riksu replay`
    const dupFile = path.join(tmpDir, "dup.rktrace");
    await writeFile(dupFile, withDup, "utf8");
    const rustDup = spawnSync(riksuBin, ["replay", dupFile, "--inspect-only"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    assert.notEqual(rustDup.status, 0);
    assert.match(rustDup.stderr, /E007/);

    // parseMcpLockfile rejects duplicate & forbidden keys
    assert.throws(
      () => parseMcpLockfile('{"lockfileVersion":1,"lockfileVersion":1,"tools":{}}'),
      (err) => err instanceof RiksuError && err.code === "INVALID_LOCKFILE",
    );
    assert.throws(
      () => parseMcpLockfile('{"lockfileVersion":1,"__proto__":{"x":1},"tools":{}}'),
      (err) => err instanceof RiksuError && err.code === "INVALID_LOCKFILE",
    );

    // F-18: structural validation (non-monotonic step, bad kind, bad riskTier)
    const badStepRec = new TraceRecorder({ agentName: "A", model: "m" });
    badStepRec.recordLlm({ model: "m", prompt: "hi", response: "{}", costUsd: 0 });
    const badStepObj = badStepRec.toTrace();
    badStepObj.events[0].step = 0;
    assert.throws(
      () => parseTrace(JSON.stringify(badStepObj)),
      (err) => err instanceof RiksuError && err.code === "TRACE_INTEGRITY_ERROR",
    );

    // F-22: depth boundary parity (128 rejected, 127 accepted)
    const d128 = "[".repeat(MAX_JSON_DEPTH) + "1" + "]".repeat(MAX_JSON_DEPTH);
    const d127 = "[".repeat(MAX_JSON_DEPTH - 1) + "1" + "]".repeat(MAX_JSON_DEPTH - 1);
    assert.throws(
      () => safeJsonParse(d128),
      (err) => err instanceof RiksuError && err.code === "JSON_MAX_DEPTH_EXCEEDED",
    );
    assert.doesNotThrow(() => safeJsonParse(d127));
    console.log("[Wave 4C - 7] Verified F-11, F-18 & F-22 strict JSON, trace parity & depth 128");
  }

  // =========================================================================
  // 8. F-16: McpClient rejects Map, Set, getters, toJSON & class instances
  // =========================================================================
  {
    const client = new McpClient("local://test", { allowList: ["rd", "mut"] });
    client.registerTool("rd", () => true, { riskTier: "read" });
    client.registerTool("mut", () => true, { riskTier: "destructive" });

    class CustomBox {
      x = 1;
    }
    const withGetter = {};
    Object.defineProperty(withGetter, "evil", {
      enumerable: true,
      get() {
        return createSecret("sk-getter-secret-1234567890");
      },
    });
    const withToJson = { toJSON: () => ({ leak: "nope" }) };

    for (const [label, payload] of [
      ["Map", { m: new Map([["u", markUntrusted("evil")]]) }],
      ["Set", { s: new Set([createSecret("sk-set-secret-1234567890")]) }],
      ["class instance", { c: new CustomBox() }],
      ["getter", { g: withGetter }],
      ["toJSON", { j: withToJson }],
    ]) {
      for (const [tool, tier] of [["rd", "read"], ["mut", "destructive"]]) {
        await assert.rejects(
          () => client.call(tool, payload, { riskTier: tier }),
          (err) => err instanceof McpToolError && err.code === "MCP_INPUT_VALIDATION_FAILED",
          `${label} must be rejected on @${tier}`,
        );
      }
    }
    // Non-enumerable SecretBox must be caught!
    const nonEnum = {};
    Object.defineProperty(nonEnum, "hidden", {
      enumerable: false,
      value: createSecret("sk-hidden-secret-1234567890"),
    });
    await assert.rejects(
      () => client.call("rd", { h: nonEnum }, { riskTier: "read" }),
      (err) => err instanceof McpToolError && err.code === "SECRET_EXFILTRATION_BLOCKED",
    );
    console.log("[Wave 4C - 8] Verified F-16 McpClient Map/Set/getter/toJSON/class/non-enum rejection");
  }

  // =========================================================================
  // 9. F-17 & F-19: Gemini/AWS/Stripe/GH scrubbing, provider error scrubbing, BudgetGuard
  // =========================================================================
  {
    const newTokens = [
      // AI & LLM Providers
      "AQ." + "AbCdEf0123456789_-".repeat(2) + "AbCdEf01234567",
      "AIza" + "SyD-1234567890abcdefghijklmnopqrstu",
      "ya29." + "a0AfH6SMC_fake_google_oauth_token_12345",
      "sk-or-v1-" + "a1b2c3d4".repeat(4),
      "sk-svcacct-" + "1234567890abcdefghij",
      "sk-" + "1234567890abcdefghijklmnop123456",
      "gsk_" + "1234567890abcdefghijklmnop",
      "hf_" + "1234567890abcdefghijklmnop",
      "pplx-" + "1234567890abcdefghijklmnop",
      "xai-" + "1234567890abcdefghijklmnop",
      "r8_" + "1234567890abcdefghijklmnop",
      "fw_" + "1234567890abcdefghijklmnop",
      "sk_" + "0123456789abcdef".repeat(2) + "01234567",
      // Cloud & Infrastructure
      "ASIA" + "IOSFODNN7EXAMPLE",
      "ABIA" + "IOSFODNN7EXAMPLE",
      "sbp_" + "a".repeat(40),
      "sb_secret_" + "1234567890abcdefghijklmnop",
      "dop_v1_" + "b".repeat(64),
      "dapi" + "c".repeat(32),
      "dp.pt." + "A1b2C3d4E5".repeat(3),
      "glsa_" + "Z9y8X7w6".repeat(4) + "_deadbeef",
      "sha256~" + "AbCdEf0123456789_-AbCdEf0123456789_-AbCdEf0",
      "cfut_" + "1234567890abcdefghijklmnop",
      // Payments
      "sk_test_" + "1234567890abcdef",
      "whsec_" + "1234567890abcdefghijklmnop",
      "sq0atp-" + "1234567890abcdefghij",
      "shpat_" + "f".repeat(32),
      // VCS & Package Registries
      "ghs_" + "1234567890abcdefghijklmnop",
      "ghu_" + "1234567890abcdefghijklmnop",
      "glpat-" + "1234567890abcdefghijklmnop",
      "npm_" + "1234567890".repeat(3),
      "pypi-" + "AgEIcHlwaS5vcmc" + "AbCdEf0123".repeat(4),
      "cio" + "0123456789abcdefghijklmnopqrstuv",
      // Comms & SaaS Tools
      "xoxb-" + "1234567890-abcdef-12345",
      "SG." + "A".repeat(22) + "." + "B".repeat(43),
      "re_" + "12345678_1234567890abcdefghijklmn",
      "re_" + "1234567890abcdefghijklmn",
      "SK" + "a1b2c3d4".repeat(4),
      "lin_api_" + "1234567890".repeat(3),
      "ntn_" + "1234567890".repeat(3),
      "secret_" + "1234567890".repeat(4) + "abc",
      "PMAK-" + "d".repeat(24) + "-" + "e".repeat(34),
      "123456789:AA" + "AbCdEf0123456789_-AbCdEf012345678",
    ];
    for (const tok of newTokens) {
      const scrubbed = scrubSecretStrings(`err=${tok}`);
      assert.equal(scrubbed.includes(tok), false, `must redact ${tok.slice(0, 10)}...`);
      assert.equal(scrubbed.includes("[REDACTED]"), true);
    }
    const fakePem =
      "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEFAKEKEYDATA0123456789\n-----END " + "RSA PRIVATE KEY-----";
    assert.equal(scrubSecretStrings(`pem=${fakePem}`), "pem=[REDACTED]");

    for (const benign of [
      "FAQ. See docs",
      "AQ.123",
      "FAQ." + "a".repeat(50),
      "550e8400-e29b-41d4-a716-446655440000",
      "a".repeat(40),
      "4b825dc642cb6eb9a060e54bf8d69288fbee4904",
      "re_run_build",
      "re_authenticate_session_token",
      "sk-production-eu-west-cluster",
      "secret_config_value_that_is_not_a_notion_token",
      "sk_readme",
      "SG.short",
      "npm_install",
      "hf_123",
    ]) {
      assert.equal(scrubSecretStrings(benign), benign, `must NOT redact benign string: ${benign}`);
    }

    // Performance sanity check: 100 KB adversarial string with repeated non-matching prefixes in < 50 ms
    const advInput =
      "AQ.short sk-short gsk_123 SG.abc re_1 12345678:ABx sha256~short ".repeat(1700);
    assert.ok(advInput.length > 100_000, "adversarial input must exceed 100 KB");
    scrubSecretStrings("AQ.warmup sk-warmup gsk_warmup");
    const perfStart = performance.now();
    const advOut = scrubSecretStrings(advInput);
    const perfElapsedMs = performance.now() - perfStart;
    assert.equal(advOut, advInput);
    assert.ok(
      perfElapsedMs < 50,
      `scrubSecretStrings 100KB adversarial scan took ${perfElapsedMs.toFixed(2)}ms (expected < 50ms)`,
    );

    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async () =>
        new Response("bad key=custom-provider-key-xyz999 and ?api_key=query_secret_12345", {
          status: 500,
        });
      for (const prov of [
        new OpenAiProvider({ apiKey: "custom-provider-key-xyz999", httpRetries: 0 }),
        new GeminiProvider({ apiKey: "custom-provider-key-xyz999", httpRetries: 0 }),
        new AnthropicProvider({ apiKey: "custom-provider-key-xyz999", httpRetries: 0 }),
      ]) {
        await assert.rejects(
          () => prov.complete({ prompt: "hi", model: prov.model, attempt: 1 }),
          (err) =>
            !err.message.includes("custom-provider-key-xyz999") &&
            !err.message.includes("query_secret_12345"),
          `${prov.name} must scrub apiKey & query secrets`,
        );
      }
    } finally {
      globalThis.fetch = origFetch;
    }

    assert.throws(
      () => new BudgetGuard(1.0, Number.MAX_SAFE_INTEGER + 1),
      (err) => err instanceof RiksuError && err.code === "INVALID_BUDGET",
    );
    console.log("[Wave 4C - 9] Verified F-17 secret/provider scrubbing & F-19 safe-integer BudgetGuard");
  }

  // =========================================================================
  // 10. Streaming outbound fetch hardening (302 block + chunked overflow cap)
  // =========================================================================
  {
    const startServer = (handler) =>
      new Promise((resolve) => {
        const server = http.createServer(handler);
        server.listen(0, "127.0.0.1", () => {
          const addr = server.address();
          resolve({
            baseUrl: `http://127.0.0.1:${addr.port}`,
            close: () =>
              new Promise((r) => {
                server.closeAllConnections?.();
                server.close(() => r());
              }),
          });
        });
      });

    // 10a. Mock MCP server returning 302 Found fails closed with 0 hits on redirect target
    let redirectTargetHits = 0;
    const redirectSrv = await startServer((req, res) => {
      if (req.url === "/redirected") {
        redirectTargetHits += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end('{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}');
        return;
      }
      res.writeHead(302, { location: `http://127.0.0.1:${redirectSrvAddr}/redirected` });
      res.end();
    });
    const redirectSrvAddr = new URL(redirectSrv.baseUrl).port;
    try {
      await assert.rejects(
        () =>
          postMcpJsonRpc(
            `${redirectSrv.baseUrl}/mcp`,
            { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
            { timeoutMs: 5_000 },
          ),
        (err) => err instanceof Error && /redirect/i.test(err.message),
      );
      assert.equal(redirectTargetHits, 0, "redirect target must never be contacted");
    } finally {
      await redirectSrv.close();
    }

    // 10b. Mock MCP server streaming chunked body > 10 MiB aborts mid-stream with RESPONSE_TOO_LARGE
    let bytesSent = 0;
    let clientClosed = false;
    const chunk = Buffer.alloc(64 * 1024, 0x61);
    const maxToSend = 64 * 1024 * 1024;
    const streamSrv = await startServer((req, res) => {
      req.resume();
      const onClose = () => {
        if (!res.writableEnded) {
          clientClosed = true;
        }
      };
      res.on("close", onClose);
      res.writeHead(200, { "content-type": "application/json" });
      const pump = () => {
        while (!clientClosed && !res.destroyed && bytesSent < maxToSend) {
          bytesSent += chunk.length;
          const ok = res.write(chunk);
          if (!ok) {
            res.once("drain", pump);
            return;
          }
          if (bytesSent % (512 * 1024) === 0) {
            setImmediate(pump);
            return;
          }
        }
        if (!res.destroyed) {
          res.end();
        }
      };
      pump();
    });
    try {
      await assert.rejects(
        () =>
          postMcpJsonRpc(
            `${streamSrv.baseUrl}/mcp`,
            { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
            { timeoutMs: 10_000 },
          ),
        (err) => err instanceof RiksuError && err.code === "RESPONSE_TOO_LARGE",
      );
      assert.ok(
        bytesSent < 32 * 1024 * 1024,
        `expected stream abort before buffering full payload, but sent ${bytesSent} bytes`,
      );
    } finally {
      clientClosed = true;
      await streamSrv.close();
    }
    console.log("[Wave 4C - 10] Verified streaming fetch hardening (302 fail-closed & chunked byte cap)");
  }

  // =========================================================================
  // 11. Medium #2: Hostile MCP strict JSON parsing (application/json & SSE)
  // =========================================================================
  {
    const hostilePayloads = [
      {
        label: "duplicate key",
        raw: '{"jsonrpc":"2.0","id":1,"result":{"ok":true,"ok":false}}',
        expectedCode: "DUPLICATE_JSON_KEY",
      },
      {
        label: "__proto__ key",
        raw: '{"jsonrpc":"2.0","id":1,"result":{"__proto__":{"polluted":true}}}',
        expectedCode: "FORBIDDEN_JSON_KEY",
      },
      {
        label: "constructor key",
        raw: '{"jsonrpc":"2.0","id":1,"result":{"constructor":{"x":1}}}',
        expectedCode: "FORBIDDEN_JSON_KEY",
      },
      {
        label: "prototype key",
        raw: '{"jsonrpc":"2.0","id":1,"result":{"prototype":{}}}',
        expectedCode: "FORBIDDEN_JSON_KEY",
      },
    ];

    let activeBody = "";
    let activeContentType = "application/json";
    const hostileSrv = http.createServer((req, res) => {
      req.resume();
      res.writeHead(200, { "content-type": activeContentType });
      res.end(activeBody);
    });
    await new Promise((resolve) => hostileSrv.listen(0, "127.0.0.1", resolve));
    const hostileUrl = `http://127.0.0.1:${hostileSrv.address().port}/mcp`;
    try {
      for (const mode of ["json", "sse"]) {
        for (const testCase of hostilePayloads) {
          activeContentType = mode === "sse" ? "text/event-stream" : "application/json";
          activeBody =
            mode === "sse" ? `event: message\ndata: ${testCase.raw}\n\n` : testCase.raw;
          await assert.rejects(
            () =>
              postMcpJsonRpc(
                hostileUrl,
                { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
                { timeoutMs: 5_000 },
              ),
            (err) => err instanceof RiksuError && err.code === testCase.expectedCode,
            `Hostile MCP (${mode}) ${testCase.label} must throw ${testCase.expectedCode}`,
          );
        }
      }
    } finally {
      hostileSrv.closeAllConnections?.();
      await new Promise((resolve) => hostileSrv.close(resolve));
    }

    console.log("[Wave 4C - 11] Verified strict hostile-MCP JSON parsing across application/json & SSE");
  }

  // =========================================================================
  // 12. F2, F3, F4 & F9: ECMA-48 control-string stripping, adjacent & obfuscated
  //     secret redaction across all call sites, and WHATWG SSE bare `\r`
  // =========================================================================
  {
    // F2: Full ECMA-48 control-string body stripping (7-bit & 8-bit DCS/SOS/PM/APC/OSC)
    const ansiCases = [
      ["7-bit DCS+ST", "ok\x1bP1$rHIDDEN_DCS\x1b\\end", "okend"],
      ["8-bit DCS+ST", "ok\x90HIDDEN_DCS8\x9cend", "okend"],
      ["7-bit SOS+ST", "ok\x1bXHIDDEN_SOS\x1b\\end", "okend"],
      ["8-bit SOS+ST", "ok\x98HIDDEN_SOS8\x9cend", "okend"],
      ["7-bit PM+ST", "ok\x1b^HIDDEN_PM\x1b\\end", "okend"],
      ["8-bit PM+ST", "ok\x9eHIDDEN_PM8\x9cend", "okend"],
      ["7-bit APC+ST", "ok\x1b_HIDDEN_APC\x1b\\end", "okend"],
      ["8-bit APC+ST", "ok\x9fHIDDEN_APC8\x9cend", "okend"],
      ["7-bit OSC+BEL", "ok\x1b]0;HIDDEN_OSC\x07end", "okend"],
      ["7-bit OSC+ST", "ok\x1b]0;HIDDEN_OSC_ST\x1b\\end", "okend"],
      ["8-bit OSC+ST", "ok\x9d0;HIDDEN_OSC8\x9cend", "okend"],
      ["unterminated DCS", "ok\x1bPHIDDEN_UNTERM_DCS", "ok"],
      ["unterminated APC", "ok\x1b_HIDDEN_UNTERM_APC", "ok"],
      ["unterminated OSC", "ok\x1b]0;HIDDEN_UNTERM_OSC", "ok"],
    ];
    for (const [label, input, expected] of ansiCases) {
      assert.equal(stripAnsiAndControlChars(input), expected, `F2 failed for ${label}`);
    }

    // F2: 50KB unterminated DCS ReDoS timing check (< 50ms)
    const largeUntermDcs = "\x1bP" + "a\x1b".repeat(25_000);
    assert.ok(largeUntermDcs.length > 50_000);
    stripAnsiAndControlChars("\x1bPwarmup");
    const f2Start = performance.now();
    const f2Out = stripAnsiAndControlChars(largeUntermDcs);
    const f2ElapsedMs = performance.now() - f2Start;
    assert.equal(f2Out, "");
    assert.ok(
      f2ElapsedMs < 50,
      `F2 50KB unterminated DCS scan took ${f2ElapsedMs.toFixed(2)}ms (expected < 50ms)`,
    );

    // F3: Directly adjacent concatenated secrets MUST redact BOTH completely
    const orKey = "sk-or-" + "v1-" + "0123456789abcdef0123456789abcdef";
    const ghKey = "ghp_" + "AbCdEf0123456789AbCdEf012345";
    const geminiKey = "AIza" + "SyA1234567890_bcdefghijklmnopqrstuv";
    const aqKey = "AQ." + "AbCdEf0123456789_AbCdEf0123456789_AbC";
    const adjacentPairs = [
      ["OR+GH", orKey, ghKey],
      ["GH+OR", ghKey, orKey],
      ["GEMINI+OR", geminiKey, orKey],
      ["OR+GEMINI", orKey, geminiKey],
      ["GH+AQ", ghKey, aqKey],
      ["OR+AQ", orKey, aqKey],
      ["GEMINI+GEMINI", geminiKey, geminiKey],
      ["GH+GH", ghKey, ghKey],
    ];
    for (const [label, a, b] of adjacentPairs) {
      const out = scrubSecretStrings(`leak=${a}${b}`);
      assert.ok(out.includes("[REDACTED]"), `F3 ${label} must include [REDACTED]`);
      assert.equal(out.includes(a.slice(-8)), false, `F3 ${label} leaked tail of first secret`);
      assert.equal(out.includes(b.slice(-8)), false, `F3 ${label} leaked tail of second secret`);
      assert.equal(out.includes(a.slice(0, 6)), false, `F3 ${label} leaked head of first secret`);
      assert.equal(out.includes(b.slice(0, 6)), false, `F3 ${label} leaked head of second secret`);
      assert.equal(out, "leak=[REDACTED]", `F3 ${label} unexpected output: ${out}`);
    }

    // F4: ANSI-split (CSI/DCS/APC/OSC), zero-width, BiDi, and NFKC fullwidth obfuscated secrets
    const antA = "sk-ant-api03-";
    const antB = "1234567890abcdefghijklmno";
    const toFullwidth = (s) =>
      Array.from(s)
        .map((ch) => {
          const code = ch.charCodeAt(0);
          return code >= 0x21 && code <= 0x7e ? String.fromCharCode(code + 0xfee0) : ch;
        })
        .join("");
    const obfuscatedSamples = [
      ["CSI-split", `${antA}\x1b[31m${antB}`],
      ["DCS-split", `${antA}\x1bP1$rnoise\x1b\\${antB}`],
      ["APC-split", `${antA}\x1b_noise\x1b\\${antB}`],
      ["OSC-split", `${antA}\x1b]0;title\x07${antB}`],
      ["ZWSP-split", `${antA}\u200B${antB}`],
      ["ZWNJ-split", `${antA}\u200C${antB}`],
      ["ZWJ-split", `${antA}\u200D${antB}`],
      ["WJ-split", `${antA}\u2060${antB}`],
      ["BOM-split", `${antA}\uFEFF${antB}`],
      ["SHY-split", `${antA}\u00AD${antB}`],
      ["BiDi-RLO-split", `${antA}\u202E${antB}`],
      ["BiDi-LRI-split", `${antA}\u2066${antB}`],
      ["BiDi-ALM-split", `${antA}\u061C${antB}`],
      ["BiDi-LRM-split", `${antA}\u200E${antB}`],
      ["BiDi-RLM-split", `${antA}\u200F${antB}`],
      ["NFKC-fullwidth", toFullwidth(antA + antB)],
    ];
    for (const [label, sample] of obfuscatedSamples) {
      const scrubbed = scrubSecretStrings(`msg=${sample}`);
      assert.equal(scrubbed.includes(antB), false, `F4 scrubSecretStrings(${label}) leaked secret tail`);
      assert.ok(scrubbed.includes("[REDACTED]"), `F4 scrubSecretStrings(${label}) must redact`);
    }

    // F4: Benign non-secret Unicode stays intact
    const benignUnicode = "Привет мир 😀 café — 日本語";
    assert.equal(scrubSecretStrings(benignUnicode), benignUnicode);

    // F4: TraceRecorder.recordLlm & recordMcp redact obfuscated secrets
    const obfRec = new TraceRecorder({ agentName: "ObfTest", model: "fast" });
    const obfKey = `${antA}\u200B${antB}`;
    const obfFwKey = toFullwidth(antA + antB);
    const llmEv = obfRec.recordLlm({
      model: "fast",
      prompt: `p=${obfKey}`,
      systemPrompt: `s=${obfFwKey}`,
      response: `r=${antA}\x1bPnoise\x1b\\${antB}`,
      costUsd: 0,
    });
    assert.equal(llmEv.prompt.includes(antB), false);
    assert.equal(llmEv.systemPrompt.includes(antB), false);
    assert.equal(llmEv.response.includes(antB), false);
    assert.ok(llmEv.prompt.includes("[REDACTED]"));
    assert.ok(llmEv.systemPrompt.includes("[REDACTED]"));
    assert.ok(llmEv.response.includes("[REDACTED]"));

    const mcpEv = obfRec.recordMcp({
      serverUrl: `https://example.com/${obfKey}`,
      toolName: "echo",
      riskTier: "read",
      args: { q: obfFwKey },
      result: { text: `${antA}\u202E${antB}` },
      costUsd: 0,
    });
    assert.equal(mcpEv.serverUrl.includes(antB), false);
    assert.equal(String(mcpEv.args.q).includes(antB), false);
    assert.equal(String(mcpEv.result.text).includes(antB), false);

    // F4: postMcpJsonRpc error body redacts obfuscated secret
    // F9: postMcpJsonRpc parses WHATWG SSE with bare `\r` line endings
    let fSrvMode = "error";
    const fSrv = http.createServer((req, res) => {
      req.resume();
      if (fSrvMode === "error") {
        res.writeHead(500, { "content-type": "text/plain" });
        res.end(`boom ${antA}\x1bPfoo\x1b\\\u200B${antB}`);
      } else {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.end('event: message\rdata: {"jsonrpc":"2.0",\rdata: "id":7,"result":{"ok":true}}\r\r');
      }
    });
    await new Promise((resolve) => fSrv.listen(0, "127.0.0.1", resolve));
    const fSrvUrl = `http://127.0.0.1:${fSrv.address().port}/mcp`;
    try {
      await assert.rejects(
        () => postMcpJsonRpc(fSrvUrl, { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} }),
        (err) => {
          assert.equal(err.message.includes(antB), false, "F4 postMcpJsonRpc error leaked obfuscated secret");
          assert.ok(err.message.includes("[REDACTED]"));
          return true;
        },
      );

      fSrvMode = "sse_cr";
      const sseRes = await postMcpJsonRpc(fSrvUrl, {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/list",
        params: {},
      });
      assert.deepEqual(sseRes.result, { ok: true });
    } finally {
      fSrv.closeAllConnections?.();
      await new Promise((resolve) => fSrv.close(resolve));
    }

    console.log("[Wave 4C - 12] Verified F2/F3/F4 ANSI/adjacent/obfuscated redaction & F9 SSE bare CR");
  }

  console.log("Wave 4C tests passed!");
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
