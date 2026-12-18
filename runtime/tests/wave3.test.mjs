import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { RiksuError } from "../dist/index.js";
import { loadArgsFile, parseMcpHeaders } from "../dist/run-cli.js";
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

const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-wave3-"));

try {
  // =========================================================================
  // 1. --args-file unit & E2E tests (BOM stripping, mutual exclusion, errors)
  // =========================================================================
  {
    const bomFile = path.join(tmpDir, "bom-args.json");
    await writeFile(
      bomFile,
      "\uFEFF" + JSON.stringify({ invoice_id: "inv_bom_9", msg: "damaged item" }),
      "utf8",
    );
    const loaded = await loadArgsFile(bomFile);
    assert.deepEqual(loaded, { invoice_id: "inv_bom_9", msg: "damaged item" });

    const arrayFile = path.join(tmpDir, "array-args.json");
    await writeFile(arrayFile, '["a", "b"]', "utf8");
    await assert.rejects(
      () => loadArgsFile(arrayFile),
      (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
    );

    const invalidFile = path.join(tmpDir, "invalid-args.json");
    await writeFile(invalidFile, "{not json", "utf8");
    await assert.rejects(
      () => loadArgsFile(invalidFile),
      (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
    );

    await assert.rejects(
      () => loadArgsFile(path.join(tmpDir, "missing.json")),
      (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
    );

    const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");
    const runRes = spawnSync(
      riksuBin,
      ["run", supportRk, "--fn", "handle_refund", "--args-file", bomFile, "--mock"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.equal(runRes.status, 0, runRes.stderr);
    const runJson = JSON.parse(runRes.stdout);
    assert.equal(runJson.ok, true);
    assert.equal(runJson.agent, "SupportAgent");
    assert.equal(runJson.method, "handle_refund");

    const bothRes = spawnSync(
      riksuBin,
      ["run", supportRk, "--args", "{}", "--args-file", bomFile, "--mock"],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.notEqual(bothRes.status, 0);
    assert.match(bothRes.stderr, /mutually exclusive/);

    console.log("[Wave 3 - 1] Verified loadArgsFile (BOM/validation) & E2E riksu run --args-file");
  }

  // =========================================================================
  // 2. --mock-mcp (live LLM call with mocked MCP tools)
  // =========================================================================
  {
    let llmCalls = 0;
    const gemSrv = await startServer(async (req, res) => {
      llmCalls += 1;
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [
                  {
                    text: JSON.stringify({
                      approved: false,
                      reason: "Live Gemini evaluated mocked MCP invoice",
                    }),
                  },
                ],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 50, candidatesTokenCount: 20 },
        }),
      );
    });

    try {
      const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");
      const mockMcpRes = await runCommandAsync(
        riksuBin,
        [
          "run",
          supportRk,
          "--fn",
          "handle_refund",
          "--args",
          '{"invoice_id":"inv_55","msg":"item arrived broken"}',
          "--mock-mcp",
        ],
        {
          cwd: repoRoot,
          env: {
            ...process.env,
            GEMINI_API_KEY: "test-gem-key-wave3",
            GEMINI_BASE_URL: gemSrv.baseUrl,
          },
        },
      );
      assert.equal(mockMcpRes.status, 0, mockMcpRes.stderr);
      assert.equal(llmCalls, 1, "--mock-mcp must still call live LLM provider");
      const outJson = JSON.parse(mockMcpRes.stdout);
      assert.equal(outJson.ok, true);
      assert.equal(outJson.result.approved, false);
      assert.equal(outJson.result.reason, "Live Gemini evaluated mocked MCP invoice");
    } finally {
      await gemSrv.close();
    }

    console.log("[Wave 3 - 2] Verified E2E riksu run --mock-mcp (live LLM + mocked MCP)");
  }

  // =========================================================================
  // 3. --mcp-header unit & E2E tests ($env: expansion & secret hygiene)
  // =========================================================================
  {
    const parsed = parseMcpHeaders(
      ["Authorization: Bearer $env:MCP_TOK", "X-Custom: val1", "X-Custom: val2"],
      { MCP_TOK: "tok_super_secret_987" },
    );
    assert.deepEqual(parsed, {
      Authorization: "Bearer tok_super_secret_987",
      "X-Custom": "val2",
    });

    assert.throws(
      () => parseMcpHeaders(["Authorization: Bearer $env:MISSING_TOK"], {}),
      (err) =>
        err instanceof RiksuError &&
        err.code === "UNSET_MCP_HEADER_ENV_VAR" &&
        !err.message.includes("Bearer"),
    );

    assert.throws(
      () => parseMcpHeaders(["Authorization: Bearer $env:"], {}),
      (err) => err instanceof RiksuError && err.code === "INVALID_MCP_HEADER_ENV_REF",
    );

    assert.throws(
      () => parseMcpHeaders(["X-Inject: ok\r\nEvil: true"], {}),
      (err) => err instanceof RiksuError && err.code === "INVALID_MCP_HEADER",
    );

    assert.throws(
      () => parseMcpHeaders(["X-Inject: $env:CRLF_VAL"], { CRLF_VAL: "bad\nline" }),
      (err) => err instanceof RiksuError && err.code === "INVALID_MCP_HEADER",
    );

    // Live local MCP server test with --mcp-header + --record
    let seenAuth = "";
    let seenTenant = "";
    const secretToken = "mcp_secret_token_DO_NOT_LEAK";
    const mcpSrv = await startServer(async (req, res) => {
      seenAuth = String(req.headers["authorization"] ?? "");
      seenTenant = String(req.headers["x-tenant-id"] ?? "");
      const body = JSON.parse(await readReqBody(req));
      res.writeHead(200, { "content-type": "application/json" });
      if (body.method === "tools/call") {
        res.end(
          JSON.stringify({
            jsonrpc: "2.0",
            id: body.id,
            result: { structuredContent: { status: "ok", id: "item_1" } },
          }),
        );
        return;
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: {} }));
    });

    const gemSrv = await startServer(async (req, res) => {
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [{ text: JSON.stringify({ summary: "Checked item_1" }) }],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 20, candidatesTokenCount: 10 },
        }),
      );
    });

    try {
      const mcpHeaderRk = path.join(tmpDir, "mcp_header_agent.rk");
      await writeFile(
        mcpHeaderRk,
        `tool inv from mcp("${mcpSrv.baseUrl}/mcp") {
    @read fn lookup(id: string) -> Item
}

schema LookupSummary {
    summary: string
}

agent HeaderTestAgent(model: "gemini-3.5-flash-lite") {
    uses [inv.lookup]
    budget max_cost: 0.05, max_steps: 4

    fn check_item(id: string) -> LookupSummary {
        let item = inv.lookup(id)
        let out: LookupSummary = prompt """
            Summarize lookup for {item.id}
        """
        return out
    }
}
`,
        "utf8",
      );

      const traceOut = path.join(tmpDir, "mcp_header.rktrace");
      const res = await runCommandAsync(
        riksuBin,
        [
          "run",
          mcpHeaderRk,
          "--fn",
          "check_item",
          "--args",
          '{"id":"item_1"}',
          "--mcp-header",
          "Authorization: Bearer $env:TEST_MCP_SECRET",
          "--mcp-header",
          "X-Tenant-Id: tenant-42",
          "--record",
          traceOut,
        ],
        {
          cwd: repoRoot,
          env: {
            ...process.env,
            TEST_MCP_SECRET: secretToken,
            GEMINI_API_KEY: "test-gem-key-wave3",
            GEMINI_BASE_URL: gemSrv.baseUrl,
          },
        },
      );

      assert.equal(res.status, 0, res.stderr);
      assert.equal(seenAuth, `Bearer ${secretToken}`);
      assert.equal(seenTenant, "tenant-42");

      const traceContent = await readFile(traceOut, "utf8");
      assert.equal(res.stdout.includes(secretToken), false);
      assert.equal(res.stderr.includes(secretToken), false);
      assert.equal(traceContent.includes(secretToken), false);
    } finally {
      await mcpSrv.close();
      await gemSrv.close();
    }

    console.log("[Wave 3 - 3] Verified --mcp-header ($env: expansion, live delivery, zero trace leaks)");
  }

  // =========================================================================
  // 4. E2E riksu init + riksu run --mock on scaffolded agent.rk
  // =========================================================================
  {
    const initDir = path.join(tmpDir, "starter-proj");
    const initRes = spawnSync(riksuBin, ["init", initDir], { cwd: repoRoot, encoding: "utf8" });
    assert.equal(initRes.status, 0, initRes.stderr);

    const starterRk = path.join(initDir, "agent.rk");
    const runInitRes = spawnSync(
      riksuBin,
      [
        "run",
        starterRk,
        "--args",
        '{"message":"<b>Hello</b> from starter!"}',
        "--mock",
      ],
      { cwd: repoRoot, encoding: "utf8" },
    );
    assert.equal(runInitRes.status, 0, runInitRes.stderr);
    const outJson = JSON.parse(runInitRes.stdout);
    assert.equal(outJson.ok, true);
    assert.equal(outJson.agent, "StarterAgent");
    assert.equal(outJson.method, "triage");
    assert.equal(typeof outJson.result?.urgent, "boolean");

    console.log("[Wave 3 - 4] Verified E2E riksu init + riksu run --mock on scaffolded project");
  }

  // =========================================================================
  // 5. packages/riksu/bin/riksu.mjs launcher & WASM v0.1.5 verification
  // =========================================================================
  {
    const launcherPath = path.join(repoRoot, "packages", "riksu", "bin", "riksu.mjs");
    const verRes = spawnSync(process.execPath, [launcherPath, "--version"], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: riksuBin },
    });
    assert.equal(verRes.status, 0, verRes.stderr);
    assert.equal(verRes.stdout.trim(), "riksu 0.1.5");

    const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");
    const chkRes = spawnSync(process.execPath, [launcherPath, "check", supportRk], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: riksuBin },
    });
    assert.equal(chkRes.status, 0, chkRes.stderr);
    assert.match(chkRes.stdout, /v0\.1\.5/);

    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    const supportSrc = await readFile(supportRk, "utf8");
    const compiled = wasm.compileSource(supportSrc);
    assert.equal(compiled.ok, true);
    assert.equal(compiled.typescript.includes('from "riksu/runtime";'), true);
    assert.equal(compiled.typescript.includes("// Generated by riksu v0.1.5"), true);

    console.log("[Wave 3 - 5] Verified npm bin launcher (RIKSU_BIN) & WASM v0.1.5 riksu/runtime output");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
