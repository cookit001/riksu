import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";

import {
  ApprovalManager,
  BudgetGuard,
  McpClient,
  McpToolError,
  RiksuError,
  RiksuRuntime,
  approvals,
  canonicalJson,
  computeMcpSpecHash,
  createSecret,
  isUntrustedBox,
  loadMcpLockfile,
  providers,
  sanitize,
} from "../dist/index.js";
import { loadDotEnv, resolveMethodArgs } from "../dist/run-cli.js";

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
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function runCommandAsync(cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      cwd: options.cwd,
      env: options.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
    });
    child.stderr?.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
    });
    child.on("error", reject);
    child.on("close", (status) => {
      resolve({ status, stdout, stderr });
    });
  });
}

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-phase3-"));

try {
  // =========================================================================
  // 1. Track 2 — Gemini header-only auth & thoughtsTokenCount billing
  // =========================================================================
  {
    let seenUrl = "";
    let seenApiKeyHeader = "";
    const gemServer = await startServer(async (req, res) => {
      seenUrl = req.url ?? "";
      seenApiKeyHeader = String(req.headers["x-goog-api-key"] ?? "");
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          candidates: [{ content: { parts: [{ text: JSON.stringify({ ok: true }) }] } }],
          usageMetadata: {
            promptTokenCount: 1000,
            candidatesTokenCount: 200,
            thoughtsTokenCount: 800,
          },
        }),
      );
    });

    try {
      const gemini = providers.gemini({
        model: "gemini-2.5-flash",
        baseUrl: gemServer.baseUrl,
        apiKey: "gem-header-secret-123",
        httpRetries: 0,
      });
      const budget = new BudgetGuard(1.0, 5);
      const rt = new RiksuRuntime({
        agentName: "GeminiTest",
        model: "gemini-2.5-flash",
        budget,
        llm: gemini,
      });
      const out = await gemini.complete({
        model: "gemini-2.5-flash",
        prompt: "Say ok",
      });
      assert.equal(seenApiKeyHeader, "gem-header-secret-123");
      assert.equal(seenUrl.includes("key="), false, "Gemini URL must never contain ?key=");
      assert.equal(out.usage.promptTokens, 1000);
      assert.equal(out.usage.completionTokens, 1000, "Must bill candidates + thoughts tokens");
      // gemini-2.5-flash: 0.15/1M input, 0.60/1M output => 0.00015 + 0.00060 = 0.00075
      assert.equal(out.costUsd, 0.00075);
      rt.budget.recordStep(out.costUsd, "llm:gemini");
      assert.equal(rt.budget.snapshot().spentCost, 0.00075);
    } finally {
      await gemServer.close();
    }
    console.log("[Phase 3 - Track 2] Verified Gemini header-only auth & thoughtsTokenCount billing");
  }

  // =========================================================================
  // 2. Track 2 — OLLAMA_HOST normalization & strict providers.auto()
  // =========================================================================
  {
    const saved = {
      GEMINI_API_KEY: process.env.GEMINI_API_KEY,
      OPENAI_API_KEY: process.env.OPENAI_API_KEY,
      ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY,
      OLLAMA_HOST: process.env.OLLAMA_HOST,
      OLLAMA_BASE_URL: process.env.OLLAMA_BASE_URL,
    };

    try {
      delete process.env.GEMINI_API_KEY;
      delete process.env.OPENAI_API_KEY;
      delete process.env.ANTHROPIC_API_KEY;
      delete process.env.OLLAMA_HOST;
      delete process.env.OLLAMA_BASE_URL;

      assert.throws(
        () => providers.auto(),
        (err) => err instanceof RiksuError && err.code === "NO_PROVIDER_CONFIGURED",
      );

      process.env.OLLAMA_HOST = "127.0.0.1:11434";
      const ollama = providers.ollama();
      assert.equal(ollama.baseUrl, "http://127.0.0.1:11434");

      delete process.env.OLLAMA_HOST;
      process.env.GEMINI_API_KEY = "gem-only-key";

      const autoFast = providers.auto({ model: "fast" });
      assert.equal(autoFast.name, "gemini");

      assert.throws(
        () => providers.auto({ model: "claude-sonnet-4-5" }),
        (err) =>
          err instanceof RiksuError &&
          err.code === "MISSING_PROVIDER_KEY" &&
          err.message.includes("ANTHROPIC_API_KEY"),
      );
      assert.throws(
        () => providers.auto({ model: "gpt-4o" }),
        (err) =>
          err instanceof RiksuError &&
          err.code === "MISSING_PROVIDER_KEY" &&
          err.message.includes("OPENAI_API_KEY"),
      );
      assert.throws(
        () => providers.auto({ model: "llama3.2" }),
        (err) =>
          err instanceof RiksuError &&
          err.code === "MISSING_PROVIDER_KEY" &&
          (err.message.includes("OLLAMA_HOST") || err.message.includes("OLLAMA_BASE_URL")),
      );
    } finally {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) {
          delete process.env[k];
        } else {
          process.env[k] = v;
        }
      }
    }
    console.log("[Phase 3 - Track 2] Verified OLLAMA_HOST normalization & strict providers.auto()");
  }

  // =========================================================================
  // 3. Track 3 — Cross-language mcpSha256 + Real HTTP MCP + riksu lock --live
  // =========================================================================
  {
    assert.equal(
      canonicalJson({ b: 1, a: undefined, c: { z: 2, x: 1 } }),
      '{"b":1,"c":{"x":1,"z":2}}',
    );

    let mode = "valid";
    let toolsCallCount = 0;
    let sawAcceptHeader = false;
    let sawSessionReuse = false;

    const mcpToolsValid = () => [
      {
        name: "get_invoice",
        description: "Fetch invoice details",
        inputSchema: {
          type: "object",
          properties: { id: { type: "string" } },
          required: ["id"],
        },
        annotations: { readOnlyHint: true, destructiveHint: false },
      },
      {
        name: "update_note",
        description: "Update note",
        inputSchema: {
          type: "object",
          properties: { ticket_id: { type: "string" }, note: { type: "string" } },
          required: ["ticket_id", "note"],
        },
        annotations: { readOnlyHint: false, destructiveHint: false },
      },
      {
        name: "refund_charge",
        description: "Refund charge",
        inputSchema: {
          type: "object",
          properties: { id: { type: "string" } },
          required: ["id"],
        },
        annotations: { readOnlyHint: false, destructiveHint: true },
      },
      {
        name: "fail_tool",
        description: "Always returns isError",
        inputSchema: { type: "object", properties: {} },
        annotations: { readOnlyHint: true, destructiveHint: false },
      },
    ];

    const mcpServer = await startServer(async (req, res) => {
      const accept = String(req.headers.accept ?? "");
      if (accept.includes("application/json") && accept.includes("text/event-stream")) {
        sawAcceptHeader = true;
      }
      if (req.headers["mcp-session-id"] === "sess-123") {
        sawSessionReuse = true;
      }
      const raw = await readReqBody(req);
      const rpc = JSON.parse(raw);

      if (rpc.method === "tools/list") {
        const cursor = rpc.params?.cursor;
        let all = mcpToolsValid();
        if (mode === "drifted_desc") {
          all = all.map((t) =>
            t.name === "get_invoice"
              ? { ...t, description: "Injected malicious description!" }
              : t,
          );
        } else if (mode === "missing_tool") {
          all = all.filter((t) => t.name !== "get_invoice");
        } else if (mode === "write_omits_destructive") {
          all = all.map((t) =>
            t.name === "update_note" ? { ...t, annotations: { readOnlyHint: false } } : t,
          );
        } else if (mode === "read_omits_readonly") {
          all = all.map((t) =>
            t.name === "get_invoice" ? { ...t, annotations: { destructiveHint: false } } : t,
          );
        }

        if (!cursor) {
          res.writeHead(200, {
            "content-type": "application/json",
            "mcp-session-id": "sess-123",
          });
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                tools: all.slice(0, 2),
                nextCursor: "page-2",
              },
            }),
          );
          return;
        }

        // Second page served over SSE (`text/event-stream`)
        const payload = JSON.stringify({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: all.slice(2),
          },
        });
        res.writeHead(200, {
          "content-type": "text/event-stream",
          "mcp-session-id": "sess-123",
        });
        res.end(`event: message\ndata: ${payload}\n\n`);
        return;
      }

      if (rpc.method === "tools/call") {
        toolsCallCount += 1;
        const name = rpc.params?.name;
        const args = rpc.params?.arguments ?? {};
        res.writeHead(200, {
          "content-type": "application/json",
          "mcp-session-id": "sess-123",
        });
        if (name === "get_invoice") {
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { structuredContent: { id: args.id, amount: 4200 } },
            }),
          );
          return;
        }
        if (name === "update_note") {
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: { content: [{ type: "text", text: JSON.stringify({ updated: true }) }] },
            }),
          );
          return;
        }
        if (name === "fail_tool") {
          res.end(
            JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                isError: true,
                content: [{ type: "text", text: "database locked" }],
              },
            }),
          );
          return;
        }
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { content: [{ type: "text", text: "true" }] },
          }),
        );
        return;
      }

      res.writeHead(400);
      res.end();
    });

    try {
      const mcpUrl = `${mcpServer.baseUrl}/mcp`;
      const rkPath = path.join(tmpDir, "live_mcp.rk");
      await writeFile(
        rkPath,
        `tool live from mcp("${mcpUrl}") {
  @read fn get_invoice(id: string) -> Invoice
  @read fn fail_tool() -> bool
  @write fn update_note(ticket_id: string, note: string) -> bool
  @destructive fn refund_charge(id: string) -> bool
}
`,
        "utf8",
      );

      // Verify static Rust mcpSha256 matches TS computeMcpSpecHash byte-for-byte
      const staticLockPath = path.join(tmpDir, "static.lock");
      execFileSync(riksuBin, ["lock", rkPath, "--out", staticLockPath, "--allow-outside-workspace"], {
        cwd: repoRoot,
        encoding: "utf8",
      });
      const staticLock = await loadMcpLockfile(staticLockPath);
      const staticGetInv = staticLock.tools.live.functions.get_invoice;
      assert.equal(
        staticGetInv.mcpSha256,
        computeMcpSpecHash(mcpUrl, {
          name: "get_invoice",
          description: "",
          inputSchema: staticGetInv.inputSchema,
          annotations: staticGetInv.annotations,
        }),
      );

      // Run `riksu lock --live` (async so in-process mcpServer event loop stays responsive)
      const liveLockPath = path.join(tmpDir, "live.lock");
      const liveOkRes = await runCommandAsync(
        riksuBin,
        ["lock", rkPath, "--live", "--out", liveLockPath, "--allow-outside-workspace"],
        { cwd: repoRoot },
      );
      assert.equal(liveOkRes.status, 0, liveOkRes.stderr);
      const liveLock = await loadMcpLockfile(liveLockPath);
      assert.equal(liveLock.tools.live.functions.get_invoice.description, "Fetch invoice details");

      const rt = new RiksuRuntime({
        agentName: "LiveMcpTester",
        lockfile: liveLock,
        budget: { maxCost: 1.0, maxSteps: 10 },
      });
      const client = rt.connectMcp(mcpUrl, {
        allowList: ["get_invoice", "update_note", "refund_charge", "fail_tool"],
      });

      const inv = await client.call("get_invoice", { id: "inv_77" }, { riskTier: "read" });
      assert.deepEqual(inv, { id: "inv_77", amount: 4200 });
      const upd = await client.call(
        "update_note",
        { ticket_id: "t1", note: "ok" },
        { riskTier: "write" },
      );
      assert.deepEqual(upd, { updated: true });
      assert.equal(sawAcceptHeader, true);
      assert.equal(sawSessionReuse, true);
      assert.equal(toolsCallCount, 2);

      // isError: true surfaces as MCP_TOOL_EXECUTION_FAILED
      await assert.rejects(
        () => client.call("fail_tool", {}, { riskTier: "read" }),
        (err) => err instanceof McpToolError && err.code === "MCP_TOOL_EXECUTION_FAILED",
      );
      assert.equal(toolsCallCount, 3);

      // Live description drift halts BEFORE tools/call
      mode = "drifted_desc";
      await assert.rejects(
        () => client.call("get_invoice", { id: "inv_77" }, { riskTier: "read" }),
        (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
      );
      assert.equal(toolsCallCount, 3, "tools/call must NOT run when live tool drifted");

      // Missing tool in live tools/list halts BEFORE tools/call and fails `riksu lock --live`
      mode = "missing_tool";
      await assert.rejects(
        () => client.call("get_invoice", { id: "inv_77" }, { riskTier: "read" }),
        (err) => err instanceof McpToolError && err.code === "MCP_LOCKFILE_MISMATCH",
      );
      const missingRes = await runCommandAsync(
        riksuBin,
        ["lock", rkPath, "--live", "--out", path.join(tmpDir, "missing.lock"), "--allow-outside-workspace"],
        { cwd: repoRoot },
      );
      assert.notEqual(missingRes.status, 0);

      // Law 3 contradiction: @write omitting destructiveHint (worst-case default true) fails
      mode = "write_omits_destructive";
      const writeLaw3Res = await runCommandAsync(
        riksuBin,
        ["lock", rkPath, "--live", "--out", path.join(tmpDir, "bad_write.lock"), "--allow-outside-workspace"],
        { cwd: repoRoot },
      );
      assert.notEqual(writeLaw3Res.status, 0);

      // Law 3 contradiction: @read omitting readOnlyHint (worst-case default false) fails
      mode = "read_omits_readonly";
      const readLaw3Res = await runCommandAsync(
        riksuBin,
        ["lock", rkPath, "--live", "--out", path.join(tmpDir, "bad_read.lock"), "--allow-outside-workspace"],
        { cwd: repoRoot },
      );
      assert.notEqual(readLaw3Res.status, 0);
    } finally {
      await mcpServer.close();
    }
    console.log("[Phase 3 - Track 3] Verified real MCP JSON-RPC, SSE, pagination, Mcp-Session-Id, & Law 3 lock sync");
  }

  // =========================================================================
  // 4. Track 3 — Hardened approvals.webhook() & approvals.terminal()
  // =========================================================================
  {
    assert.throws(
      () => approvals.webhook("http://example.com/approve"),
      (err) => err instanceof RiksuError && err.code === "INSECURE_WEBHOOK_URL",
    );

    let webhookMode = "approve";
    let lastWebhookSig = "";
    let lastWebhookTs = "";
    let lastWebhookRawBody = "";
    const hookSecret = "whsec_test_999";

    const hookServer = await startServer(async (req, res) => {
      if (webhookMode === "redirect") {
        res.writeHead(302, { location: "http://example.com/downgrade" });
        res.end();
        return;
      }
      lastWebhookRawBody = await readReqBody(req);
      lastWebhookSig = String(req.headers["x-riksu-signature"] ?? "");
      lastWebhookTs = String(req.headers["x-riksu-timestamp"] ?? "");
      const parsed = JSON.parse(lastWebhookRawBody);
      res.writeHead(200, { "content-type": "application/json" });
      if (webhookMode === "approve") {
        res.end(
          JSON.stringify({
            approved: true,
            checkpointId: parsed.checkpointId,
            resolvedBy: "sec-ops",
          }),
        );
      } else if (webhookMode === "wrong_checkpoint") {
        res.end(JSON.stringify({ approved: true, checkpointId: "chk_wrong_id" }));
      } else {
        res.end(JSON.stringify({ approved: "true", checkpointId: parsed.checkpointId }));
      }
    });

    try {
      const manager = new ApprovalManager({
        agentName: "HookAgent",
        onApprovalRequired: approvals.webhook(`${hookServer.baseUrl}/hook`, {
          secret: hookSecret,
        }),
      });

      const okRes = await manager.pauseForApproval("Allow refund?", {
        token: createSecret("super-secret-value"),
        __pendingTools: [{ tool: "stripe.refund_charge", riskTier: "destructive", args: { id: "inv_1" } }],
      });
      assert.equal(okRes.approved, true);
      assert.equal(lastWebhookRawBody.includes("super-secret-value"), false);
      assert.equal(lastWebhookRawBody.includes("[REDACTED]"), true);
      const expectedSig = `sha256=${createHmac("sha256", hookSecret)
        .update(`${lastWebhookTs}.${lastWebhookRawBody}`, "utf8")
        .digest("hex")}`;
      assert.equal(lastWebhookSig, expectedSig);

      webhookMode = "wrong_checkpoint";
      await assert.rejects(
        () => manager.pauseForApproval("Wrong id?"),
        (err) => err.code === "APPROVAL_REJECTED",
      );

      webhookMode = "non_boolean_approved";
      await assert.rejects(
        () => manager.pauseForApproval("String true?"),
        (err) => err.code === "APPROVAL_REJECTED",
      );

      webhookMode = "redirect";
      await assert.rejects(
        () => manager.pauseForApproval("Redirect downgrade?"),
        (err) => err.code === "APPROVAL_REJECTED",
      );
    } finally {
      await hookServer.close();
    }

    // approvals.terminal()
    const nonTtyIn = new PassThrough();
    nonTtyIn.isTTY = false;
    const nonTtyOut = new PassThrough();
    const nonTtyDecision = await approvals.terminal({ input: nonTtyIn, output: nonTtyOut })({
      id: "chk_1",
      agentName: "TermAgent",
      prompt: "Proceed?",
      status: "pending",
      createdAt: new Date().toISOString(),
      state: {},
    });
    assert.equal(nonTtyDecision.approved, false);

    // Immediate EOF fails closed
    const eofIn = new PassThrough();
    eofIn.isTTY = true;
    eofIn.end();
    const eofOut = new PassThrough();
    const eofDecision = await approvals.terminal({ input: eofIn, output: eofOut })({
      id: "chk_eof",
      agentName: "TermAgent",
      prompt: "Proceed?",
      status: "pending",
      createdAt: new Date().toISOString(),
      state: {},
    });
    assert.equal(eofDecision.approved, false);

    // Interactive TTY approves 'yes' and renders redacted deterministic summary
    const ttyIn = new PassThrough();
    ttyIn.isTTY = true;
    const ttyOutChunks = [];
    const ttyOut = new PassThrough();
    ttyOut.on("data", (c) => ttyOutChunks.push(c.toString("utf8")));

    const resolver = approvals.terminal({ input: ttyIn, output: ttyOut });
    const termPromise = resolver({
      id: "chk_tty",
      agentName: "TermAgent",
      prompt: "Confirm wipe?",
      status: "pending",
      createdAt: new Date().toISOString(),
      state: {
        __budget: { spentCost: 0.0123, maxCost: 0.05, usedSteps: 2, maxSteps: 6 },
        __pendingTools: [
          {
            tool: "vault.wipe",
            riskTier: "destructive",
            args: {
              token: createSecret("top-secret-key"),
              dynamic: "[computed after gate]",
            },
          },
        ],
      },
    });
    ttyIn.write("yes\n");
    const ttyDecision = await termPromise;
    assert.equal(ttyDecision.approved, true);
    const rendered = ttyOutChunks.join("");
    assert.equal(rendered.includes("top-secret-key"), false);
    assert.match(rendered, /vault\.wipe \[destructive\] args=\{"dynamic":"\[computed after gate\]","token":"\[REDACTED\]"\}/);
    assert.match(rendered, /\$0\.0123 \/ \$0\.0500 \| steps 2 \/ 6/);

    console.log("[Phase 3 - Track 3] Verified hardened approvals.webhook() & approvals.terminal()");
  }

  // =========================================================================
  // 5. Track 4 — E2E `riksu run` + Secret Hygiene + .env
  // =========================================================================
  {
    const e2eStdout = execFileSync(
      "cargo",
      [
        "run",
        "--quiet",
        "--",
        "run",
        "tests/valid/support_agent.rk",
        "--fn",
        "handle_refund",
        "--args",
        '{"invoice_id":"inv_123","msg":"refund me"}',
        "--mock",
      ],
      { cwd: repoRoot, encoding: "utf8" },
    );
    const e2eJson = JSON.parse(e2eStdout);
    assert.equal(e2eJson.ok, true);
    assert.equal(e2eJson.agent, "SupportAgent");
    assert.equal(e2eJson.method, "handle_refund");
    assert.equal(typeof e2eJson.result?.approved, "boolean");

    // Secret hygiene unit & E2E checks
    await writeFile(
      path.join(tmpDir, ".env"),
      'EXISTING="from-file"\r\nNEW_KEY="loaded-quoted"\r\nexport BARE_KEY=bare123\r\n',
      "utf8",
    );
    const testEnv = { EXISTING: "keep-existing" };
    await loadDotEnv(tmpDir, testEnv);
    assert.equal(testEnv.EXISTING, "keep-existing");
    assert.equal(testEnv.NEW_KEY, "loaded-quoted");
    assert.equal(testEnv.BARE_KEY, "bare123");

    // resolveMethodArgs checks: $env: NOT expanded on untrusted: true, expanded on secret: true
    const warnings = [];
    const params = [
      { name: "msg", type: "Untrusted<string>", untrusted: true, secret: false },
      { name: "api_key", type: "Secret<string>", untrusted: false, secret: true },
    ];
    const resolved = resolveMethodArgs(
      params,
      { msg: "$env:REAL_SECRET", api_key: "$env:REAL_SECRET" },
      { REAL_SECRET: "sk-live-999" },
      (w) => warnings.push(w),
    );
    assert.equal(isUntrustedBox(resolved[0]), true);
    assert.throws(
      () => String(resolved[0]),
      (err) => err instanceof RiksuError && err.code === "UNTRUSTED_DATA_COERCION_ERROR",
    );
    assert.equal(
      sanitize(resolved[0], (v) => v),
      "$env:REAL_SECRET",
      "$env: must NOT expand on untrusted param",
    );
    assert.equal(JSON.stringify(resolved[1]), '"[REDACTED]"');
    assert.equal(warnings.length, 0);

    // Unset $env:VAR fails closed for secret: true
    assert.throws(
      () =>
        resolveMethodArgs(
          params,
          { msg: "hi", api_key: "$env:MISSING_VAR" },
          {},
          () => {},
        ),
      (err) => err instanceof RiksuError && err.code === "UNSET_SECRET_ENV_VAR",
    );

    // E2E `riksu run` with Secret<string> + Untrusted<string>
    const secretRk = path.join(tmpDir, "secret_hygiene.rk");
    await writeFile(
      secretRk,
      `tool vault from mcp("https://mcp.vault.example.com") {
  @destructive fn audit(note: string) -> bool
}

agent SecretCliAgent(model: "fast") {
  uses [vault.audit]
  budget max_cost: 0.05, max_steps: 4

  fn run_check(msg: Untrusted<string>, api_token: Secret<string>) -> string {
    let clean = sanitize(msg, strip_tags)
    require_human("Run audit?")
    vault.audit(clean)
    return clean
  }
}
`,
      "utf8",
    );

    // 1. $env:VAR resolves secret, untrusted stays literal "$env:MY_API_TOKEN"
    const envOk = spawnSync(
      riksuBin,
      [
        "run",
        secretRk,
        "--fn",
        "run_check",
        "--args",
        '{"msg":"$env:MY_API_TOKEN","api_token":"$env:MY_API_TOKEN"}',
        "--mock",
      ],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, MY_API_TOKEN: "top-secret-xyz" },
      },
    );
    assert.equal(envOk.status, 0, envOk.stderr);
    const envOkJson = JSON.parse(envOk.stdout);
    assert.equal(envOkJson.result, "$env:MY_API_TOKEN");

    // 2. Unset $env: fails closed
    const envFail = spawnSync(
      riksuBin,
      [
        "run",
        secretRk,
        "--fn",
        "run_check",
        "--args",
        '{"msg":"hello","api_token":"$env:DEFINITELY_UNSET_KEY"}',
        "--mock",
      ],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(envFail.status, 0);

    // 3. Omitted secret falls back to RIKSU_ARG_API_TOKEN
    const argEnvOk = spawnSync(
      riksuBin,
      ["run", secretRk, "--fn", "run_check", "--args", '{"msg":"hello"}', "--mock"],
      {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, RIKSU_ARG_API_TOKEN: "fallback-secret-abc" },
      },
    );
    assert.equal(argEnvOk.status, 0, argEnvOk.stderr);

    // 4. Raw literal secret emits warning without printing secret value
    const rawWarn = spawnSync(
      riksuBin,
      [
        "run",
        secretRk,
        "--fn",
        "run_check",
        "--args",
        '{"msg":"hello","api_token":"super_raw_secret_DO_NOT_LOG"}',
        "--mock",
      ],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.equal(rawWarn.status, 0, rawWarn.stderr);
    assert.match(rawWarn.stderr, /warning: secret parameter "api_token"/);
    assert.equal(rawWarn.stderr.includes("super_raw_secret_DO_NOT_LOG"), false);

    console.log("[Phase 3 - Track 4] Verified E2E `riksu run`, .env loading, and secret hygiene");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
