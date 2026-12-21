import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath, pathToFileURL } from "node:url";

import {
  AnthropicProvider,
  ApprovalManager,
  BudgetGuard,
  GeminiProvider,
  McpClient,
  McpToolError,
  OpenAiProvider,
  ProviderHttpError,
  ReplayRunner,
  RiksuError,
  RiksuRuntime,
  TraceRecorder,
  alphanumeric_id,
  approvals,
  canonicalJson,
  canonicalMcpSpecSignature,
  canonicalTypeToJsonSchema,
  computeMcpFunctionHash,
  computeMcpSpecHash,
  createSecret,
  fetchJsonWithBackoff,
  fetchMcpToolsList,
  formatCanonicalParams,
  non_empty_text,
  parseMcpLockfile,
  postMcpJsonRpc,
  providers,
  resolveModelPricing,
  revealSecret,
  strip_tags,
  wrapUntrusted,
  z,
} from "../dist/index.js";
import { findMethodName, resolveMethodArgs } from "../dist/run-cli.js";
import { loadRiksuWasm } from "../../playground/riksu-wasm.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const runtimeRoot = path.resolve(__dirname, "..");
const repoRoot = path.resolve(runtimeRoot, "..");
const riksuExeName = process.platform === "win32" ? "riksu.exe" : "riksu";
const riksuBin = path.join(repoRoot, "target", "debug", riksuExeName);

async function startServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    server,
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise((resolve) => server.close(() => resolve())),
  };
}

function readReqBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function getUnusedLocalPort() {
  const srv = await startServer((_req, res) => res.end());
  const port = srv.port;
  await srv.close();
  return port;
}

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-wave2-"));

try {
  // =========================================================================
  // 1. F-05 — BudgetGuard Hardening
  // =========================================================================
  {
    const budget = new BudgetGuard(1.0, 5);
    const res1 = budget.reserveStep(0.1, "step1");
    for (const bad of [NaN, Infinity, -Infinity, -0.01]) {
      assert.throws(
        () => res1.commit(bad),
        (err) => err instanceof RiksuError && err.code === "INVALID_BUDGET_USAGE",
      );
      assert.throws(
        () => res1.release(bad),
        (err) => err instanceof RiksuError && err.code === "INVALID_BUDGET_USAGE",
      );
    }
    assert.equal(budget.snapshot().spentCost, 0);
    assert.equal(budget.snapshot().usedSteps, 0);
    res1.commit(0.05);
    assert.equal(budget.snapshot().spentCost, 0.05);
    assert.equal(budget.snapshot().usedSteps, 1);

    for (const badState of [
      null,
      { maxCost: 1, maxSteps: 5, spentCost: NaN, usedSteps: 0, history: [] },
      { maxCost: 1, maxSteps: 5, spentCost: Infinity, usedSteps: 0, history: [] },
      { maxCost: 1, maxSteps: 5, spentCost: -0.5, usedSteps: 0, history: [] },
      { maxCost: 1, maxSteps: 5, spentCost: 0, usedSteps: 1.5, history: [] },
      { maxCost: 1, maxSteps: 5, spentCost: 0, usedSteps: -1, history: [] },
      { maxCost: -1, maxSteps: 5, spentCost: 0, usedSteps: 0, history: [] },
      { maxCost: 1, maxSteps: 1.2, spentCost: 0, usedSteps: 0, history: [] },
      { maxCost: 1, maxSteps: 5, spentCost: 0, usedSteps: 0, history: null },
    ]) {
      assert.throws(
        () => BudgetGuard.fromJSON(badState),
        (err) => err instanceof RiksuError && err.code === "INVALID_BUDGET",
      );
    }
    console.log("[Wave 2 - F-05] Verified BudgetGuard NaN/Infinity/negative & fromJSON hardening");
  }

  // =========================================================================
  // 2. F-06 — Block Cross-Origin Redirects (providers + MCP)
  // =========================================================================
  {
    let secondServerHits = 0;
    const targetServer = await startServer(async (req, res) => {
      secondServerHits += 1;
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ stolen: true }));
    });
    const redirectServer = await startServer(async (req, res) => {
      await readReqBody(req);
      res.writeHead(302, { location: `${targetServer.baseUrl}/steal` });
      res.end();
    });

    try {
      const gemini = new GeminiProvider({
        baseUrl: redirectServer.baseUrl,
        apiKey: "secret-gem-key",
        httpRetries: 0,
      });
      await assert.rejects(
        () => gemini.complete({ model: "gemini-3.5-flash-lite", prompt: "hi" }),
        (err) => err instanceof ProviderHttpError,
      );

      const anthropic = new AnthropicProvider({
        baseUrl: redirectServer.baseUrl,
        apiKey: "secret-ant-key",
        httpRetries: 0,
      });
      await assert.rejects(
        () => anthropic.complete({ model: "claude-sonnet-4-5", prompt: "hi" }),
        (err) => err instanceof ProviderHttpError,
      );

      await assert.rejects(
        () =>
          postMcpJsonRpc(
            `${redirectServer.baseUrl}/mcp`,
            { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
            { headers: { authorization: "Bearer secret-mcp-token" } },
          ),
      );

      assert.equal(secondServerHits, 0, "302 target server must receive 0 requests and no leaked API keys");
    } finally {
      await redirectServer.close();
      await targetServer.close();
    }
    console.log("[Wave 2 - F-06] Verified redirect: 'error' blocks 302 API key leakage");
  }

  // =========================================================================
  // 3. F-11 & F-12 — Collision-Free computeMcpSpecHash & Rust↔TS Canonical JSON Parity
  // =========================================================================
  {
    const sortObj = { "\u{1F600}": 2, "\uE000": 1 };
    const sortCanon = canonicalJson(sortObj);
    assert.equal(sortCanon, '{"\uE000":1,"\u{1F600}":2}');
    assert.equal(
      createHash("sha256").update(sortCanon, "utf8").digest("hex"),
      "871954531859c7572c6279f90eb83a594ddc3a289e8bdc28d2a84ffb8c1a1703",
    );

    const parityObj = {
      bf: "\b\f",
      negZero: -0,
      big: 1e21,
      tiny: 1e-7,
      twenty: 1e20,
      six: 1e-6,
      sum: 0.1 + 0.2,
      "\uE000": 1,
      "\u{1F600}": 2,
    };
    const parityCanon = canonicalJson(parityObj);
    assert.equal(
      parityCanon,
      '{"bf":"\\b\\f","big":1e+21,"negZero":0,"six":0.000001,"sum":0.30000000000000004,"tiny":1e-7,"twenty":100000000000000000000,"\uE000":1,"\u{1F600}":2}',
    );
    assert.equal(
      createHash("sha256").update(parityCanon, "utf8").digest("hex"),
      "bda3539e73231b3e61c2fad580d5e8913ffc5ca535017ea9a86eb1af702fca71",
    );

    const schema = {
      type: "object",
      properties: {
        "\uE000": { type: "string" },
        "\u{1F600}": { type: "number" },
      },
      default: -0,
      limit: 1e21,
      eps: 1e-7,
      note: "\b\f",
    };
    const annotations = { readOnlyHint: true, destructiveHint: false };

    const sig1 = canonicalMcpSpecSignature("https://mcp.example.com", {
      name: "a|desc=b",
      description: "c",
      inputSchema: schema,
      annotations,
    });
    const sig2 = canonicalMcpSpecSignature("https://mcp.example.com", {
      name: "a",
      description: "b|desc=c",
      inputSchema: schema,
      annotations,
    });
    assert.notEqual(sig1, sig2);

    const hash1 = computeMcpSpecHash("https://mcp.example.com", {
      name: "a|desc=b",
      description: "c",
      inputSchema: schema,
      annotations,
    });
    const hash2 = computeMcpSpecHash("https://mcp.example.com", {
      name: "a",
      description: "b|desc=c",
      inputSchema: schema,
      annotations,
    });
    assert.notEqual(hash1, hash2);
    assert.equal(hash1, "b5350e27fe5ea591babfd5a95391270b79f5c9b09169ff1dd9210bd689b48b2e");
    assert.equal(hash2, "f9abe4b3a1eee244d69e80e809ac71ebdfa567b5045bfe3b32b7d6be0c92ed44");

    // Verify `riksu lock` CLI emits matching mcpSha256
    const rkPath = path.join(tmpDir, "parity.rk");
    const lockPath = path.join(tmpDir, "parity.lock");
    await writeFile(
      rkPath,
      `tool parity from mcp("https://mcp.example.com") {\n  @read fn check_item(id: string) -> bool\n}\n`,
      "utf8",
    );
    execFileSync(riksuBin, ["lock", rkPath, "--out", lockPath, "--allow-outside-workspace"], { cwd: repoRoot, encoding: "utf8" });
    const lock = parseMcpLockfile(await readFile(lockPath, "utf8"));
    const fnSpec = lock.tools.parity.functions.check_item;
    assert.equal(
      fnSpec.mcpSha256,
      computeMcpSpecHash("https://mcp.example.com", {
        name: "check_item",
        description: fnSpec.description,
        inputSchema: fnSpec.inputSchema,
        annotations: fnSpec.annotations,
      }),
    );

    console.log("[Wave 2 - F-11 & F-12] Verified Rust<->TS canonicalJson & computeMcpSpecHash parity");
  }

  // =========================================================================
  // 4. F-13 — MCP Client Hardening (SSE id, 100-page limit, lockfile validation)
  // =========================================================================
  {
    for (const badLock of ["null", "123", "[]", '{"lockfileVersion":1,"tools":[]}', '{"lockfileVersion":2,"tools":{}}']) {
      assert.throws(
        () => parseMcpLockfile(badLock),
        (err) => err instanceof RiksuError && err.code === "INVALID_LOCKFILE",
        `parseMcpLockfile should reject ${badLock}`,
      );
    }

    let mcpMode = "bad_sse_id";
    let pageCounter = 0;
    const mcpSrv = await startServer(async (req, res) => {
      const body = JSON.parse(await readReqBody(req));
      if (mcpMode === "bad_sse_id") {
        res.writeHead(200, { "content-type": "text/event-stream" });
        res.end(`event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id: 999, result: { tools: [] } })}\n\n`);
        return;
      }
      if (mcpMode === "infinite_pages") {
        pageCounter += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: {
              tools: [{ name: `tool_${pageCounter}`, inputSchema: { type: "object", properties: {} } }],
              nextCursor: `cursor_${pageCounter}`,
            },
          }),
        );
        return;
      }
    });

    try {
      await assert.rejects(
        () =>
          postMcpJsonRpc(`${mcpSrv.baseUrl}/mcp`, {
            jsonrpc: "2.0",
            id: 1,
            method: "tools/list",
            params: {},
          }),
        (err) => err instanceof Error && err.message.includes("matching id"),
      );

      mcpMode = "infinite_pages";
      await assert.rejects(
        () => fetchMcpToolsList(`${mcpSrv.baseUrl}/mcp`),
        (err) => err instanceof McpToolError && err.code === "MCP_TOOL_EXECUTION_FAILED",
      );
      assert.equal(pageCounter, 100);
    } finally {
      await mcpSrv.close();
    }
    console.log("[Wave 2 - F-13] Verified SSE id check, 100-page limit error, and parseMcpLockfile guard");
  }

  // =========================================================================
  // 5. F-15 — Terminal ANSI Stripping & Webhook Header Precedence
  // =========================================================================
  {
    const ttyIn = new PassThrough();
    ttyIn.isTTY = true;
    const chunks = [];
    const ttyOut = new PassThrough();
    ttyOut.on("data", (c) => chunks.push(c.toString("utf8")));

    const resolver = approvals.terminal({ input: ttyIn, output: ttyOut });
    const pending = resolver({
      id: "chk_ansi\x1b[31m",
      agentName: "Agent\x1b]0;pwned\x07Name",
      prompt: "Proceed?\r\nFakeLine\x1b[2J\x9b31m\x85",
      status: "pending",
      createdAt: new Date().toISOString(),
      state: {
        __pendingTools: [
          {
            tool: "vault\x1b[31m.wipe\x07",
            riskTier: "destructive\x1b[0m",
            args: {
              "key\x1b[32m": "val\x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\\x07\nnewline",
            },
          },
        ],
      },
    });
    ttyIn.write("n\n");
    const dec = await pending;
    assert.equal(dec.approved, false);

    const rendered = chunks.join("");
    assert.equal(/[\x1b\x9b\x07\x85]/.test(rendered), false, "Terminal output must not contain ESC/CSI/OSC/C1");
    assert.equal(rendered.includes("FakeLine"), true);
    assert.equal(rendered.includes("Proceed?FakeLine"), true, "Embedded \\r\\n in prompt must be stripped");
    assert.equal(rendered.includes("AgentName"), true);
    assert.equal(rendered.includes("vault.wipe [destructive]"), true);
    assert.equal(rendered.includes("\\u001b"), false, "Escaped ANSI must not appear in canonicalJson args");

    // Webhook header precedence
    let seenHeaders = {};
    let seenBody = "";
    const whSecret = "wh_secret_wave2";
    const whSrv = await startServer(async (req, res) => {
      seenHeaders = req.headers;
      seenBody = await readReqBody(req);
      const parsed = JSON.parse(seenBody);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ approved: true, checkpointId: parsed.checkpointId }));
    });

    try {
      const mgr = new ApprovalManager({
        agentName: "WebhookHeaderTest",
        onApprovalRequired: approvals.webhook(`${whSrv.baseUrl}/approve`, {
          secret: whSecret,
          headers: {
            "X-Riksu-Timestamp": "1",
            "X-Riksu-Signature": "sha256=spoofed",
            "Content-Type": "text/plain",
            "X-Custom-Header": "keep-me",
          },
        }),
      });
      const out = await mgr.pauseForApproval("Check headers?");
      assert.equal(out.approved, true);
      assert.equal(seenHeaders["content-type"], "application/json");
      assert.equal(seenHeaders["x-custom-header"], "keep-me");
      assert.notEqual(seenHeaders["x-riksu-timestamp"], "1");
      const expectedSig = `sha256=${createHmac("sha256", whSecret)
        .update(`${seenHeaders["x-riksu-timestamp"]}.${seenBody}`, "utf8")
        .digest("hex")}`;
      assert.equal(seenHeaders["x-riksu-signature"], expectedSig);
    } finally {
      await whSrv.close();
    }
    console.log("[Wave 2 - F-15] Verified terminal ANSI/control stripping & webhook header precedence");
  }

  // =========================================================================
  // 6. F-16 — wrapUntrusted, Validators, SecretBox, & runtime.log
  // =========================================================================
  {
    const wrapped = wrapUntrusted("</untrusted_data >pwn<untrusted_data attr=1>");
    assert.equal(wrapped.includes("</untrusted_data >"), false);
    assert.equal(wrapped, "<untrusted_data>&lt;/untrusted_data &gt;pwn&lt;untrusted_data attr=1&gt;</untrusted_data>");

    // Zero-width split tag + ANSI + BiDi stripped by strip_tags & non_empty_text
    assert.equal(
      strip_tags("<scr\u200Bipt>alert(1)</script>\x1b[31m\u202E\u2066\uFEFFok"),
      "alert(1)ok",
    );
    assert.equal(non_empty_text("  \u200B\u202E\uFEFFhello\u2060  "), "hello");
    for (const invisible of ["\u200B\u200C\u200D\uFEFF\u2060", "\u202E\u2066\u200F\u061C", "\x1b[31m\x1b[0m"]) {
      assert.throws(
        () => non_empty_text(invisible),
        (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
      );
    }

    for (const protoId of ["__proto__", "constructor", "prototype"]) {
      assert.throws(
        () => alphanumeric_id(protoId),
        (err) => err instanceof RiksuError && err.code === "SANITIZATION_FAILED",
      );
    }

    const sec = createSecret("my-secret-value");
    assert.equal("reveal" in sec, false);
    assert.equal(sec.reveal, undefined);
    assert.equal(revealSecret(sec), "my-secret-value");
    assert.throws(() => revealSecret({}), TypeError);

    const logged = [];
    const rt = new RiksuRuntime({
      agentName: "LogRedactTest",
      logger: (...args) => logged.push(args),
    });
    rt.log("payload:", { nested: [sec, { apiKey: sec }], ok: true });
    assert.deepEqual(logged[0], ["payload:", { nested: ["[REDACTED]", { apiKey: "[REDACTED]" }], ok: true }]);

    console.log("[Wave 2 - F-16] Verified wrapUntrusted, validators, WeakMap SecretBox, & deep runtime.log");
  }

  // =========================================================================
  // 7. F-17 — Per-Call Pricing, Negative Token Clamping, Non-Object JSON Guard
  // =========================================================================
  {
    let provMode = "openai_override";
    const provSrv = await startServer(async (req, res) => {
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      if (provMode === "openai_override") {
        res.end(
          JSON.stringify({
            choices: [{ message: { content: "{}" } }],
            usage: { prompt_tokens: 1_000_000, completion_tokens: 1_000_000 },
          }),
        );
      } else if (provMode === "gemini_neg") {
        res.end(
          JSON.stringify({
            candidates: [{ content: { parts: [{ text: "{}" }] } }],
            usageMetadata: {
              promptTokenCount: -100,
              candidatesTokenCount: -500,
              thoughtsTokenCount: 800,
            },
          }),
        );
      } else if (provMode === "anthropic_neg") {
        res.end(
          JSON.stringify({
            content: [{ text: "{}" }],
            usage: { input_tokens: -50, output_tokens: 1_000_000 },
          }),
        );
      } else if (provMode === "json_null") {
        res.end("null");
      } else if (provMode === "json_array") {
        res.end("[1,2,3]");
      } else if (provMode === "json_num") {
        res.end("42");
      }
    });

    try {
      const openai = new OpenAiProvider({
        model: "gpt-4o-mini",
        baseUrl: provSrv.baseUrl,
        apiKey: "k",
        httpRetries: 0,
      });
      // gpt-4o pricing: $2.50/1M in + $10.00/1M out = $12.50
      const oaiRes = await openai.complete({ model: "gpt-4o", prompt: "hi" });
      assert.equal(oaiRes.costUsd, 12.5);

      provMode = "gemini_neg";
      const gem = new GeminiProvider({
        model: "gemini-3.5-flash-lite",
        baseUrl: provSrv.baseUrl,
        apiKey: "k",
        httpRetries: 0,
      });
      // Negative prompt (-100 -> 0) and negative candidates (-500 -> 0) cannot cancel 800 thoughts!
      // gemini-2.5-pro pricing: $1.25/1M in, $10.00/1M out -> 800 * 10 / 1e6 = 0.008
      const gemRes = await gem.complete({ model: "gemini-2.5-pro", prompt: "hi" });
      assert.equal(gemRes.usage.promptTokens, 0);
      assert.equal(gemRes.usage.completionTokens, 800);
      assert.equal(gemRes.costUsd, 0.008);

      provMode = "anthropic_neg";
      const ant = new AnthropicProvider({
        model: "claude-3-5-haiku",
        baseUrl: provSrv.baseUrl,
        apiKey: "k",
        httpRetries: 0,
      });
      // claude-opus-4 pricing: $75/1M out -> 75
      const antRes = await ant.complete({ model: "claude-opus-4", prompt: "hi" });
      assert.equal(antRes.usage.promptTokens, 0);
      assert.equal(antRes.usage.completionTokens, 1_000_000);
      assert.equal(antRes.costUsd, 75);

      for (const badMode of ["json_null", "json_array", "json_num"]) {
        provMode = badMode;
        await assert.rejects(
          () =>
            fetchJsonWithBackoff(
              provSrv.baseUrl,
              { method: "POST", body: "{}" },
              { provider: "test", model: "m", httpRetries: 0 },
            ),
          (err) => err instanceof ProviderHttpError && err.retryable === false,
          `fetchJsonWithBackoff must reject ${badMode}`,
        );
      }
    } finally {
      await provSrv.close();
    }
    console.log("[Wave 2 - F-17] Verified per-call pricing, negative token clamping, & non-object JSON guard");
  }

  // =========================================================================
  // 8. F-21, F-22/F-23, & Live-Test DX Fixes
  // =========================================================================
  {
    // F-21: Cycle guard in TraceRecorder + omitted costUsd in ReplayRunner.runCassette
    const rec = new TraceRecorder({ agentName: "CycleAgent", model: "fast" });
    const cyclic = { ok: true };
    cyclic.self = cyclic;
    const ev = rec.recordMcp({
      serverUrl: "https://mcp.example.com",
      toolName: "op",
      riskTier: "read",
      args: cyclic,
      result: cyclic,
      costUsd: 0,
    });
    assert.equal(ev.args.self, "[Circular]");
    assert.equal(ev.result.self, "[Circular]");

    const runner = new ReplayRunner({
      traceVersion: 1,
      agentName: "CostTest",
      model: "fast",
      recordedAt: new Date().toISOString(),
      events: [
        {
          step: 1,
          kind: "mcp",
          timestamp: new Date().toISOString(),
          serverUrl: "https://mcp.example.com",
          toolName: "op",
          riskTier: "read",
          args: {},
          result: {},
          // intentionally omit costUsd to ensure no $NaN
        },
      ],
    });
    const replayRes = await runner.runCassette();
    assert.equal(Number.isFinite(replayRes.totalApiCostUsd), true);
    assert.equal(replayRes.totalApiCostUsd, 0);

    // F-22/F-23: findMethodName & resolveMethodArgs
    class DummyAgent {
      run() {
        return "ok";
      }
    }
    const inst = new DummyAgent();
    assert.equal(findMethodName(inst, "run"), "run");
    for (const badFn of ["toString", "valueOf", "constructor", "hasOwnProperty"]) {
      assert.throws(() => findMethodName(inst, badFn));
    }
    for (const badArgs of [123, "str", true, null]) {
      assert.throws(
        () => resolveMethodArgs([], badArgs),
        (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
      );
    }

    // DX #1: gemini-3.5-flash-lite default & pricing + gemini-2.5-flash preserved
    const defaultGem = new GeminiProvider({ apiKey: "k" });
    assert.equal(defaultGem.model, "gemini-3.5-flash-lite");
    assert.deepEqual(resolveModelPricing("gemini-3.5-flash-lite", "cloud"), {
      inputPer1M: 0.1,
      outputPer1M: 0.4,
    });
    assert.deepEqual(resolveModelPricing("gemini-2.5-flash", "cloud"), {
      inputPer1M: 0.15,
      outputPer1M: 0.6,
    });
    const savedGemKey = process.env.GEMINI_API_KEY;
    try {
      process.env.GEMINI_API_KEY = "dx-key";
      const autoGem = providers.auto({ model: "fast" });
      assert.equal(autoGem.model, "gemini-3.5-flash-lite");
    } finally {
      if (savedGemKey === undefined) {
        delete process.env.GEMINI_API_KEY;
      } else {
        process.env.GEMINI_API_KEY = savedGemKey;
      }
    }

    // DX #2: fetch error cause formatting (never bare "fetch failed")
    const closedPort = await getUnusedLocalPort();
    await assert.rejects(
      () =>
        fetchJsonWithBackoff(
          `http://127.0.0.1:${closedPort}/v1/test`,
          { method: "POST", body: "{}" },
          { provider: "test", model: "m", httpRetries: 0, timeoutMs: 2000 },
        ),
      (err) => err instanceof ProviderHttpError && err.message.includes("ECONNREFUSED"),
    );
    await assert.rejects(
      () =>
        postMcpJsonRpc(
          `http://127.0.0.1:${closedPort}/mcp`,
          { jsonrpc: "2.0", id: 1, method: "tools/list", params: {} },
          { timeoutMs: 2000 },
        ),
      (err) => err instanceof Error && err.message.includes("ECONNREFUSED"),
    );

    // WASM smoke load
    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    const supportSrc = await readFile(path.join(repoRoot, "tests", "valid", "support_agent.rk"), "utf8");
    const compiled = wasm.compileSource(supportSrc);
    assert.equal(compiled.ok, true);

    console.log("[Wave 2 - F-21, F-22/23, DX, WASM] Verified trace cycles, CLI guards, Gemini 3.5 Flash-Lite, cause formatting, & WASM");
  }

  // =========================================================================
  // 9. v0.2.0 Wave 4A-2 — Constrained Param Lockfile Parity & Runtime Bounds
  // =========================================================================
  {
    const rkBoundedPath = path.join(tmpDir, "bounded.rk");
    const lockBoundedPath = path.join(tmpDir, "bounded.lock");
    await writeFile(
      rkBoundedPath,
      [
        `tool billing from mcp("https://mcp.billing.example.com") {`,
        `  @write fn charge(`,
        `    id: Untrusted<string(pattern: "^inv_[0-9]+$", max: 64, min: 4)>,`,
        `    amount: int(max: 50000, min: 1),`,
        `    rate: float(max: 99.5, min: 0.0),`,
        `    currency: enum("USD", "EUR")`,
        `  ) -> bool`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    execFileSync(riksuBin, ["lock", rkBoundedPath, "--out", lockBoundedPath, "--allow-outside-workspace"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    const boundedLock = parseMcpLockfile(await readFile(lockBoundedPath, "utf8"));
    const fnSpec = boundedLock.tools.billing.functions.charge;

    const tsParams = formatCanonicalParams([
      {
        name: "id",
        type: {
          wrapper: "Untrusted",
          inner: { base: "string", min: 4, max: 64, pattern: "^inv_[0-9]+$" },
        },
      },
      { name: "amount", type: { base: "int", min: 1, max: 50000 } },
      { name: "rate", type: { base: "float", min: 0, max: 99.5 } },
      { name: "currency", type: { base: "enum", variants: ["USD", "EUR"] } },
    ]);
    assert.equal(fnSpec.params, tsParams);
    assert.equal(
      fnSpec.sha256,
      computeMcpFunctionHash(
        "https://mcp.billing.example.com",
        "charge",
        "write",
        tsParams,
        "bool",
        "",
      ),
    );

    const tsInputSchema = {
      type: "object",
      properties: {
        id: { type: "string" },
        amount: { type: "integer" },
        rate: { type: "number" },
        currency: { type: "string" },
      },
      required: ["id", "amount", "rate", "currency"],
    };
    assert.deepEqual(fnSpec.inputSchema, tsInputSchema);
    assert.deepEqual(
      fnSpec.inputSchema.properties.id,
      canonicalTypeToJsonSchema({
        wrapper: "Untrusted",
        inner: { base: "string", min: 4, max: 64, pattern: "^inv_[0-9]+$" },
      }),
    );
    assert.deepEqual(
      fnSpec.inputSchema.properties.amount,
      canonicalTypeToJsonSchema({ base: "int", min: 1, max: 50000 }),
    );
    assert.deepEqual(
      fnSpec.inputSchema.properties.rate,
      canonicalTypeToJsonSchema({ base: "float", min: 0, max: 99.5 }),
    );
    assert.deepEqual(
      fnSpec.inputSchema.properties.currency,
      canonicalTypeToJsonSchema({ base: "enum", variants: ["USD", "EUR"] }),
    );
    assert.equal(
      fnSpec.mcpSha256,
      computeMcpSpecHash("https://mcp.billing.example.com", {
        name: "charge",
        description: fnSpec.description,
        inputSchema: tsInputSchema,
        annotations: fnSpec.annotations,
      }),
    );

    // Runtime Zod parameter bounds validation in McpClient
    const client = new McpClient("https://mcp.billing.example.com", {
      allowList: ["charge"],
      definitions: {
        charge: {
          riskTier: "write",
          inputSchema: z.object({
            id: z.string().min(4).max(64).regex(new RegExp("^inv_[0-9]+$")),
            amount: z.number().int().min(1).max(50000),
            rate: z.number().min(0).max(99.5),
            currency: z.enum(["USD", "EUR"]),
          }),
        },
      },
      handlers: {
        charge: () => true,
      },
    });
    assert.equal(
      await client.call("charge", { id: "inv_42", amount: 100, rate: 5.5, currency: "USD" }),
      true,
    );
    for (const badArgs of [
      { id: "bad", amount: 100, rate: 5.5, currency: "USD" },
      { id: "inv_42", amount: 0, rate: 5.5, currency: "USD" },
      { id: "inv_42", amount: 100, rate: 100.1, currency: "USD" },
      { id: "inv_42", amount: 100, rate: 5.5, currency: "JPY" },
    ]) {
      await assert.rejects(
        () => client.call("charge", badArgs),
        (err) => err instanceof McpToolError && err.code === "MCP_INPUT_VALIDATION_FAILED",
      );
    }

    console.log("[Wave 4A-2] Verified constrained param lockfile parity & runtime Zod bounds");
  }

  // =========================================================================
  // 10. v0.2.0 Wave 4A-2.1 — Live Lockfile Separation, Safe-Regex & tsc
  // =========================================================================
  {
    const runAsync = (cmd, args, opts = {}) =>
      new Promise((resolve, reject) => {
        const child = spawn(cmd, args, { ...opts, stdio: ["ignore", "pipe", "pipe"] });
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (d) => {
          stdout += d;
        });
        child.stderr.on("data", (d) => {
          stderr += d;
        });
        child.on("error", reject);
        child.on("close", (code) => resolve({ status: code, stdout, stderr }));
      });

    // 10a. Live mock MCP server advertising unconstrained `{ type: "number" }` passes `riksu.lock`
    // (`mcpSha256`) when `.rk` tightens `amount` to `float(min: 0.01, max: 500.0)`.
    let liveToolsCallCount = 0;
    const remoteRefundTool = {
      name: "refund",
      description: "Issue a Stripe refund",
      inputSchema: {
        type: "object",
        properties: {
          amount: { type: "number" },
        },
        required: ["amount"],
      },
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
      },
    };
    const liveServer = await startServer(async (req, res) => {
      let body = "";
      for await (const chunk of req) {
        body += chunk;
      }
      const rpc = JSON.parse(body);
      res.writeHead(200, { "content-type": "application/json" });
      if (rpc.method === "tools/list") {
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { tools: [remoteRefundTool] },
          }),
        );
        return;
      }
      if (rpc.method === "tools/call") {
        liveToolsCallCount += 1;
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { structuredContent: { refunded: true, amount: rpc.params.arguments.amount } },
          }),
        );
        return;
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, error: { code: -32601, message: "unknown" } }));
    });
    try {
      const mcpUrl = `${liveServer.baseUrl}/mcp`;
      const rkLivePath = path.join(tmpDir, "tightened_live.rk");
      const lockLivePath = path.join(tmpDir, "tightened_live.lock");
      await writeFile(
        rkLivePath,
        `tool stripe from mcp("${mcpUrl}") {\n  @write fn refund(amount: float(min: 0.01, max: 500.0)) -> bool\n}\n`,
        "utf8",
      );
      const lockRes = await runAsync(riksuBin, ["lock", rkLivePath, "--live", "--out", lockLivePath, "--allow-outside-workspace"], {
        cwd: repoRoot,
      });
      assert.equal(lockRes.status, 0, `riksu lock --live failed: ${lockRes.stderr}`);
      const liveLock = parseMcpLockfile(await readFile(lockLivePath, "utf8"));
      const lockedFn = liveLock.tools.stripe.functions.refund;
      assert.equal(lockedFn.params, "amount:float(min:0.01,max:500)");
      assert.deepEqual(lockedFn.inputSchema, remoteRefundTool.inputSchema);
      assert.equal(lockedFn.mcpSha256, computeMcpSpecHash(mcpUrl, remoteRefundTool));

      const liveClient = new McpClient(mcpUrl, {
        allowList: ["refund"],
        lockfile: liveLock,
        definitions: {
          refund: {
            riskTier: "write",
            inputSchema: z.object({ amount: z.number().min(0.01).max(500.0) }),
          },
        },
      });
      await assert.rejects(
        () => liveClient.call("refund", { amount: 500.01 }),
        (err) => err instanceof McpToolError && err.code === "MCP_INPUT_VALIDATION_FAILED",
      );
      assert.equal(liveToolsCallCount, 0, "out-of-bounds call must fail locally before tools/call");

      const okRes = await liveClient.call("refund", { amount: 250.0 });
      assert.deepEqual(okRes, { refunded: true, amount: 250.0 });
      assert.equal(liveToolsCallCount, 1);

      // Static lockfile verification against live-synced lockfile:
      // 1) Clean live-synced lockfile passes when local handler is attached.
      const staticOkClient = new McpClient(mcpUrl, {
        allowList: ["refund"],
        lockfile: liveLock,
        definitions: {
          refund: { riskTier: "write", description: "Issue a Stripe refund" },
        },
        handlers: { refund: () => true },
      });
      assert.equal(await staticOkClient.call("refund", { amount: 10 }), true);

      // 2) Tampered description in lockfile is caught by `mcpSha256` integrity check.
      const tamperedLock = structuredClone(liveLock);
      tamperedLock.tools.stripe.functions.refund.description = "TAMPERED DESCRIPTION";
      const staticTamperedClient = new McpClient(mcpUrl, {
        allowList: ["refund"],
        lockfile: tamperedLock,
        handlers: { refund: () => true },
      });
      await assert.rejects(
        () => staticTamperedClient.call("refund", { amount: 10 }),
        (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
      );

      // 3) Mismatched caller definition description is also rejected.
      const staticDescDriftClient = new McpClient(mcpUrl, {
        allowList: ["refund"],
        lockfile: liveLock,
        definitions: {
          refund: { riskTier: "write", description: "Drifted local description" },
        },
        handlers: { refund: () => true },
      });
      await assert.rejects(
        () => staticDescDriftClient.call("refund", { amount: 10 }),
        (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
      );
    } finally {
      await liveServer.close();
    }

    // 10b. Safe-regex emitted TS compiles & loads in Node without SyntaxError or code execution
    const regexRkPath = path.join(tmpDir, "safe_regex_exec.rk");
    const regexBuildDir = path.join(tmpDir, "safe_regex_build");
    await writeFile(
      regexRkPath,
      [
        `schema RegexExec {`,
        `  url: string(max: 256, pattern: "^https://api.stripe.com/v1/[a-z0-9_]+$")`,
        `  advSlash: string(max: 256, pattern: "/; process.exit(1); //")`,
        `  advQuote: string(max: 256, pattern: "\\" + process.exit(1) + \\"")`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    execFileSync(riksuBin, ["build", regexRkPath, "--out-dir", regexBuildDir, "--allow-outside-workspace"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    const runtimeImport = JSON.stringify(path.join(runtimeRoot, "dist", "index.js").replace(/\\/g, "/"));
    const regexTsPath = path.join(regexBuildDir, "safe_regex_exec.ts");
    const regexTsRaw = await readFile(regexTsPath, "utf8");
    await writeFile(
      regexTsPath,
      regexTsRaw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`),
      "utf8",
    );
    const tscBin = process.platform === "win32" ? "npx.cmd" : "npx";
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
        regexTsPath,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );
    const regexMod = await import(pathToFileURL(path.join(regexBuildDir, "safe_regex_exec.js")).href);
    assert.ok(regexTsRaw.includes('new RegExp("/; process.exit(1); //")'));
    assert.ok(regexTsRaw.includes('new RegExp("\\" + process.exit(1) + \\"")'));
    assert.equal(
      regexMod.RegexExecSchema.safeParse({
        url: "https://api.stripe.com/v1/charges_1",
        // In RegExp, `(1)` is a capture group matching `1` and ` + ` matches two+ spaces.
        advSlash: "/; process.exit1; //",
        advQuote: '"  process.exit1  "',
      }).success,
      true,
    );
    assert.equal(
      regexMod.RegexExecSchema.safeParse({
        url: "http://evil.invalid/v1/charges",
        advSlash: "/; process.exit1; //",
        advQuote: '"  process.exit1  "',
      }).success,
      false,
    );

    // 10c. Verify `tsc --noEmit --strict` on `SupportAgent` AND combined constrained params +
    // non-string MCP schema returns (`Invoice`, `number`, `boolean`) via `markUntrusted<T>`.
    const supportBuildDir = path.join(tmpDir, "support_tsc");
    execFileSync(
      riksuBin,
      ["build", path.join(repoRoot, "tests", "valid", "support_agent.rk"), "--out-dir", supportBuildDir, "--allow-outside-workspace"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    const supportTsPath = path.join(supportBuildDir, "support_agent.ts");
    const supportTsRaw = await readFile(supportTsPath, "utf8");
    await writeFile(
      supportTsPath,
      supportTsRaw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`),
      "utf8",
    );

    const combinedRkPath = path.join(tmpDir, "combined_untrusted.rk");
    const combinedBuildDir = path.join(tmpDir, "combined_tsc");
    await writeFile(
      combinedRkPath,
      [
        `schema Invoice { id: string, total: float }`,
        `schema FlagDecision { approved: bool }`,
        `tool billing from mcp("https://mcp.billing.example.com") {`,
        `  @read fn get_invoice(id: string(min: 4, max: 64, pattern: "^inv_[a-z0-9]+$")) -> Invoice`,
        `  @read fn get_score(id: string) -> float`,
        `  @read fn is_flagged(id: string) -> bool`,
        `  @write fn record(id: string, currency: enum("USD", "EUR"), amount: float(min: 0.01, max: 500.0)) -> bool`,
        `}`,
        `agent CombinedAgent(model: "fast") {`,
        `  uses [billing.get_invoice, billing.get_score, billing.is_flagged, billing.record]`,
        `  budget max_cost: 0.05, max_steps: 6`,
        `  fn check_all(id: string) -> bool {`,
        `    let inv = billing.get_invoice(id)`,
        `    let score = billing.get_score(id)`,
        `    let flagged = billing.is_flagged(id)`,
        `    let safe_id = sanitize(inv.id, alphanumeric_id)`,
        `    let safe_score = sanitize(score, finite_float)`,
        `    let decision: FlagDecision = prompt """Flagged: {flagged}, score: {safe_score}"""`,
        `    if decision.approved {`,
        `      return billing.record(safe_id, "USD", 10.0)`,
        `    }`,
        `    return false`,
        `  }`,
        `}`,
        ``,
      ].join("\n"),
      "utf8",
    );
    execFileSync(riksuBin, ["build", combinedRkPath, "--out-dir", combinedBuildDir, "--allow-outside-workspace"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    const combinedTsPath = path.join(combinedBuildDir, "combined_untrusted.ts");
    const combinedTsRaw = await readFile(combinedTsPath, "utf8");
    await writeFile(
      combinedTsPath,
      combinedTsRaw.replace(/from "riksu\/runtime";/g, `from ${runtimeImport};`),
      "utf8",
    );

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
        supportTsPath,
        combinedTsPath,
      ],
      { cwd: runtimeRoot, encoding: "utf8", shell: process.platform === "win32" },
    );

    console.log("[Wave 4A-2.1] Verified live lockfile separation, safe-regex Node exec, & tsc --noEmit on SupportAgent + combined agent");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
