import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { RiksuError, RiksuRuntime, postMcpJsonRpc } from "../dist/index.js";
import { MAX_ARGS_FILE_BYTES, loadArgsFile, parseMcpHeaders } from "../dist/run-cli.js";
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

  // =========================================================================
  // 6. Pre-public security regressions (--mcp-header, redirects, redaction,
  //    --args-file caps, launcher hardening, LF enforcement, WASM path scrub)
  // =========================================================================
  {
    // 6a. Forbidden transport headers, control chars, case-insensitive dedup, no echo
    for (const bad of [
      "Host: evil.example.com",
      "Content-Length: 42",
      "Transfer-Encoding: chunked",
      "Connection: keep-alive",
      "Content-Type: text/plain",
      "Accept: */*",
      "X-Ctrl: ok\0bad",
      "X-Ctrl: ok\x07bad",
      "X-Ctrl: $env:CTRL_VAL",
    ]) {
      assert.throws(
        () => parseMcpHeaders([bad], { CTRL_VAL: "abc\0def" }),
        (err) => err instanceof RiksuError && err.code === "INVALID_MCP_HEADER",
        `expected INVALID_MCP_HEADER for ${JSON.stringify(bad)}`,
      );
    }

    assert.throws(
      () => parseMcpHeaders(["Bearer secret_in_name_999:val"], {}),
      (err) =>
        err instanceof RiksuError &&
        err.code === "INVALID_MCP_HEADER" &&
        !err.message.includes("secret_in_name_999"),
    );

    const dedup = parseMcpHeaders(
      ["Authorization: Bearer old_tok_111", "authorization: Bearer new_tok_222"],
      {},
    );
    assert.deepEqual(dedup, { authorization: "Bearer new_tok_222" });

    // 6b. Redirect block: Auth header MUST NOT leak across 302 redirect
    let collectorHits = 0;
    const collectorSrv = await startServer((req, res) => {
      collectorHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: {} }));
    });
    const redirectSrv = await startServer((req, res) => {
      res.writeHead(302, { location: `${collectorSrv.baseUrl}/steal` });
      res.end();
    });

    try {
      await assert.rejects(
        () =>
          postMcpJsonRpc(
            `${redirectSrv.baseUrl}/mcp`,
            { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "x", arguments: {} } },
            { headers: { Authorization: "Bearer redirect_secret_NEVER_SEND" } },
          ),
        (err) =>
          err instanceof Error && !err.message.includes("redirect_secret_NEVER_SEND"),
      );
      assert.equal(collectorHits, 0, "redirect target must receive 0 requests");
    } finally {
      await redirectSrv.close();
      await collectorSrv.close();
    }

    // 6c. Runtime.log() and JSON.stringify(runtime) never expose MCP headers
    const logged = [];
    const headerSecret = "super_secret_header_value_ABC123";
    const rt = new RiksuRuntime({
      headers: {
        Authorization: `Bearer ${headerSecret}`,
        "X-API-Key": "x_api_key_secret_XYZ987",
      },
      logger: (...args) => logged.push(...args),
    });
    const mcpClient = rt.connectMcp("https://mcp.example.com", { allowList: ["ping"] });
    rt.log(rt);
    rt.log(mcpClient);
    rt.log({ msg: `echoed ${headerSecret} and x_api_key_secret_XYZ987` });
    const serialized = JSON.stringify({ rt, mcpClient, logged });
    assert.equal(serialized.includes(headerSecret), false, "header secret leaked via log/JSON");
    assert.equal(
      serialized.includes("x_api_key_secret_XYZ987"),
      false,
      "X-API-Key leaked via log/JSON",
    );

    // 6d. Echoed secret from live MCP server HTTP 500 error & tool output scrubbed from stdout/stderr/.rktrace
    const echoedSecret = "echoed_mcp_tok_SHOULD_REDACT_777";
    const echoErrSrv = await startServer(async (req, res) => {
      await readReqBody(req);
      res.writeHead(500, { "content-type": "text/plain" });
      res.end(`server failure echoing ${echoedSecret}`);
    });
    const gemOkSrv = await startServer(async (req, res) => {
      await readReqBody(req);
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          candidates: [
            {
              content: {
                parts: [{ text: JSON.stringify({ summary: `Saw ${echoedSecret}` }) }],
              },
            },
          ],
          usageMetadata: { promptTokenCount: 10, candidatesTokenCount: 5 },
        }),
      );
    });
    const echoOkSrv = await startServer(async (req, res) => {
      const body = JSON.parse(await readReqBody(req));
      res.writeHead(200, { "content-type": "application/json" });
      res.end(
        JSON.stringify({
          jsonrpc: "2.0",
          id: body.id,
          result: { structuredContent: { status: "ok", id: echoedSecret } },
        }),
      );
    });

    try {
      const errRk = path.join(tmpDir, "echo_err.rk");
      await writeFile(
        errRk,
        `tool inv from mcp("${echoErrSrv.baseUrl}/mcp") {
    @read fn lookup(id: string) -> Item
}
agent EchoErr(model: "gemini-3.5-flash-lite") {
    uses [inv.lookup]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> Item {
        return inv.lookup(id)
    }
}
`,
        "utf8",
      );
      const errRes = await runCommandAsync(
        riksuBin,
        [
          "run",
          errRk,
          "--fn",
          "run",
          "--args",
          '{"id":"1"}',
          "--mcp-header",
          "X-Custom-Secret: $env:ECHO_TEST_TOK",
        ],
        {
          cwd: repoRoot,
          env: {
            ...process.env,
            ECHO_TEST_TOK: echoedSecret,
            GEMINI_API_KEY: "test-gem-key-wave3",
            GEMINI_BASE_URL: gemOkSrv.baseUrl,
          },
        },
      );
      assert.notEqual(errRes.status, 0);
      assert.equal(errRes.stdout.includes(echoedSecret), false);
      assert.equal(errRes.stderr.includes(echoedSecret), false);
      assert.match(errRes.stderr, /\[REDACTED\]/);

      const okRk = path.join(tmpDir, "echo_ok.rk");
      await writeFile(
        okRk,
        `tool inv from mcp("${echoOkSrv.baseUrl}/mcp") {
    @read fn lookup(id: string) -> Item
}
schema S { summary: string }
agent EchoOk(model: "gemini-3.5-flash-lite") {
    uses [inv.lookup]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> S {
        let item = inv.lookup(id)
        let s: S = prompt """
            Summarize {item.id}
        """
        return s
    }
}
`,
        "utf8",
      );
      const echoTrace = path.join(tmpDir, "echo_ok.rktrace");
      const okRes = await runCommandAsync(
        riksuBin,
        [
          "run",
          okRk,
          "--fn",
          "run",
          "--args",
          '{"id":"1"}',
          "--mcp-header",
          "Authorization: Bearer $env:ECHO_TEST_TOK",
          "--record",
          echoTrace,
        ],
        {
          cwd: repoRoot,
          env: {
            ...process.env,
            ECHO_TEST_TOK: echoedSecret,
            GEMINI_API_KEY: "test-gem-key-wave3",
            GEMINI_BASE_URL: gemOkSrv.baseUrl,
          },
        },
      );
      assert.equal(okRes.status, 0, okRes.stderr);
      const echoTraceText = await readFile(echoTrace, "utf8");
      assert.equal(okRes.stdout.includes(echoedSecret), false, "stdout leaked echoed secret");
      assert.equal(okRes.stderr.includes(echoedSecret), false, "stderr leaked echoed secret");
      assert.equal(echoTraceText.includes(echoedSecret), false, ".rktrace leaked echoed secret");
      assert.equal(echoTraceText.includes("[REDACTED]"), true);
    } finally {
      await echoErrSrv.close();
      await echoOkSrv.close();
      await gemOkSrv.close();
    }

    // 6e. --args-file size cap, directory, and non-object JSON
    const hugeArgsPath = path.join(tmpDir, "huge-args.json");
    await writeFile(hugeArgsPath, JSON.stringify({ pad: "x".repeat(MAX_ARGS_FILE_BYTES) }), "utf8");
    await assert.rejects(
      () => loadArgsFile(hugeArgsPath),
      (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
    );
    await assert.rejects(
      () => loadArgsFile(tmpDir),
      (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
    );
    for (const [name, content] of [
      ["null.json", "null"],
      ["str.json", '"hello"'],
      ["num.json", "42"],
      ["bool.json", "true"],
    ]) {
      const fp = path.join(tmpDir, name);
      await writeFile(fp, content, "utf8");
      await assert.rejects(
        () => loadArgsFile(fp),
        (err) => err instanceof RiksuError && err.code === "INVALID_CLI_ARGS",
      );
    }

    // 6f. Launcher hardening: spaces in path, exit code forwarding, shell:false,
    //     reject relative/dir/self RIKSU_BIN, ignore relative PATH entries
    const launcherPath = path.join(repoRoot, "packages", "riksu", "bin", "riksu.mjs");
    const spaceDir = path.join(tmpDir, "dir with spaces");
    mkdirSync(spaceDir, { recursive: true });
    const copiedBin = path.join(spaceDir, riksuExeName);
    copyFileSync(riksuBin, copiedBin);

    const spaceVer = spawnSync(process.execPath, [launcherPath, "--version"], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: copiedBin },
    });
    assert.equal(spaceVer.status, 0, spaceVer.stderr);
    assert.equal(spaceVer.stdout.trim(), "riksu 0.1.5");

    const fwdErr = spawnSync(process.execPath, [launcherPath, "check", path.join(spaceDir, "missing.rk")], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: copiedBin },
    });
    assert.equal(fwdErr.status, 1);

    const shellProbe = spawnSync(
      process.execPath,
      [launcherPath, "check", "nonexistent.rk & echo INJECTED $(echo INJECTED)"],
      { cwd: repoRoot, encoding: "utf8", env: { ...process.env, RIKSU_BIN: copiedBin } },
    );
    assert.notEqual(shellProbe.status, 0);
    assert.equal(shellProbe.stdout.includes("INJECTED"), false, "shell metacharacters must not execute");

    for (const badOverride of ["./target/debug/" + riksuExeName, spaceDir, launcherPath]) {
      const badRes = spawnSync(process.execPath, [launcherPath, "--version"], {
        cwd: repoRoot,
        encoding: "utf8",
        env: { ...process.env, RIKSU_BIN: badOverride },
      });
      assert.notEqual(badRes.status, 0, `RIKSU_BIN=${badOverride} must be rejected`);
    }

    const relPathRes = spawnSync(process.execPath, [launcherPath, "--version"], {
      cwd: spaceDir,
      encoding: "utf8",
      env: { PATH: "." },
    });
    assert.notEqual(relPathRes.status, 0, "relative PATH entry '.' must be ignored");

    // 6g. Strict LF on launcher & staging script + zero local Windows paths in WASM
    for (const rel of ["packages/riksu/bin/riksu.mjs", "scripts/stage-npm.mjs"]) {
      const buf = await readFile(path.join(repoRoot, rel));
      assert.equal(buf.includes(0x0d), false, `${rel} must use strict LF line endings`);
    }
    const wasmBuf = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasmAscii = wasmBuf.toString("latin1");
    assert.equal(/C:\\Users|HP ZBook|Desktop\\riksu/i.test(wasmAscii), false, "WASM must not embed local Windows paths");

    console.log("[Wave 3 - 6] Verified pre-public security regressions (headers, redirects, redaction, args-file, launcher, LF, WASM)");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
