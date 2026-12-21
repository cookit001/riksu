import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { readFile, writeFile } from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  RiksuError,
  RiksuRuntime,
  postMcpJsonRpc,
  synthesizeFromSchema,
  z,
} from "../dist/index.js";
import {
  MAX_ARGS_FILE_BYTES,
  loadArgsFile,
  parseMcpHeaders,
  resolveWorkspaceWritePath,
} from "../dist/run-cli.js";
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
          "--allow-outside-workspace",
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
    const initRes = spawnSync(riksuBin, ["init", initDir, "--allow-outside-workspace"], { cwd: repoRoot, encoding: "utf8" });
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
  // 5. packages/riksu/bin/riksu.mjs launcher & WASM v0.2.0 verification
  // =========================================================================
  {
    const launcherPath = path.join(repoRoot, "packages", "riksu", "bin", "riksu.mjs");
    const verRes = spawnSync(process.execPath, [launcherPath, "--version"], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: riksuBin },
    });
    assert.equal(verRes.status, 0, verRes.stderr);
    assert.equal(verRes.stdout.trim(), "riksu 0.2.0");

    const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");
    const chkRes = spawnSync(process.execPath, [launcherPath, "check", supportRk], {
      cwd: repoRoot,
      encoding: "utf8",
      env: { ...process.env, RIKSU_BIN: riksuBin },
    });
    assert.equal(chkRes.status, 0, chkRes.stderr);
    assert.match(chkRes.stdout, /v0\.2\.0/);

    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    const supportSrc = await readFile(supportRk, "utf8");
    const compiled = wasm.compileSource(supportSrc);
    assert.equal(compiled.ok, true);
    assert.equal(compiled.typescript.includes('from "riksu/runtime";'), true);
    assert.equal(compiled.typescript.includes("// Generated by riksu v0.2.0"), true);

    console.log("[Wave 3 - 5] Verified npm bin launcher (RIKSU_BIN) & WASM v0.2.0 riksu/runtime output");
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
          "--allow-outside-workspace",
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
    assert.equal(spaceVer.stdout.trim(), "riksu 0.2.0");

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

  // =========================================================================
  // 7. True external-project E2E: stage -> pack -> init -> npm install ->
  //    check -> run -> build -> replay (isolated temp dir outside repo)
  // =========================================================================
  {
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
    const npmShell = process.platform === "win32";
    const stageRes = spawnSync(process.execPath, [path.join(repoRoot, "scripts", "stage-npm.mjs")], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    assert.equal(stageRes.status, 0, stageRes.stderr || stageRes.stdout);

    const extRoot = mkdtempSync(path.join(os.tmpdir(), "riksu-ext-e2e-"));
    try {
      const packDir = path.join(extRoot, "pack");
      const projDir = path.join(extRoot, "my-agent");
      mkdirSync(packDir, { recursive: true });
      mkdirSync(projDir, { recursive: true });

      const packRes = spawnSync(npmCmd, ["pack", "--pack-destination", packDir], {
        cwd: path.join(repoRoot, "packages", "riksu"),
        encoding: "utf8",
        shell: npmShell,
      });
      assert.equal(packRes.status, 0, packRes.stderr || packRes.stdout);
      const tgzName = packRes.stdout.trim().split(/\r?\n/).pop()?.trim();
      assert.ok(tgzName && tgzName.endsWith(".tgz"), `unexpected npm pack output: ${packRes.stdout}`);
      const tgzPath = path.join(packDir, tgzName);

      // Scaffold external project
      const initRes = spawnSync(riksuBin, ["init", "."], { cwd: projDir, encoding: "utf8" });
      assert.equal(initRes.status, 0, initRes.stderr);

      for (const expected of ["agent.rk", "input.json", "package.json", ".env.example", ".gitignore"]) {
        assert.equal(existsSync(path.join(projDir, expected)), true, `missing scaffolded ${expected}`);
      }
      const starterInput = JSON.parse(await readFile(path.join(projDir, "input.json"), "utf8"));
      assert.deepEqual(starterInput, { message: "Hello from Riksu!" });

      const pkgPath = path.join(projDir, "package.json");
      const pkg = JSON.parse(await readFile(pkgPath, "utf8"));
      assert.equal(pkg.scripts?.run, "riksu run agent.rk --args-file input.json --mock");
      pkg.dependencies.riksu = `file:${tgzPath.replace(/\\/g, "/")}`;
      await writeFile(pkgPath, `${JSON.stringify(pkg, null, 2)}\n`, "utf8");

      // Clean install from local tarball (omit optional platform pkgs since CI/local hasn't published them yet)
      const installRes = spawnSync(
        npmCmd,
        ["install", "--prefer-offline", "--no-audit", "--no-fund", "--omit=optional"],
        { cwd: projDir, encoding: "utf8", shell: npmShell },
      );
      assert.equal(installRes.status, 0, installRes.stderr || installRes.stdout);

      assert.equal(existsSync(path.join(projDir, "node_modules", "riksu", "runtime", "index.js")), true);
      assert.equal(existsSync(path.join(projDir, "node_modules", "typescript", "bin", "tsc")), true);
      const installedZodPkgPath = path.join(projDir, "node_modules", "zod", "package.json");
      assert.equal(existsSync(installedZodPkgPath), true);
      const installedZodPkg = JSON.parse(await readFile(installedZodPkgPath, "utf8"));
      const zodVerParts = String(installedZodPkg.version ?? "").split(".").map(Number);
      assert.ok(
        zodVerParts[0] >= 4 &&
          (zodVerParts[0] > 4 ||
            zodVerParts[1] > 6 ||
            (zodVerParts[1] === 6 && zodVerParts[2] >= 6)),
        `expected installed zod >= 4.6.6, got ${installedZodPkg.version}`,
      );

      const auditRes = spawnSync(npmCmd, ["audit", "--omit=optional", "--json"], {
        cwd: projDir,
        encoding: "utf8",
        shell: npmShell,
      });
      assert.equal(auditRes.status, 0, auditRes.stderr || auditRes.stdout);
      const auditJson = JSON.parse(auditRes.stdout);
      assert.equal(
        auditJson.metadata?.vulnerabilities?.total,
        0,
        `expected 0 npm audit vulnerabilities, got: ${JSON.stringify(auditJson.metadata?.vulnerabilities)}`,
      );

      const cleanEnv = { ...process.env, RIKSU_BIN: riksuBin };
      delete cleanEnv.RIKSU_RUNTIME_DIR;

      const parseJsonPayload = (stdout) => {
        const idx = stdout.indexOf("{");
        assert.ok(idx >= 0, `expected JSON object in stdout, got: ${stdout}`);
        return JSON.parse(stdout.slice(idx));
      };

      const checkScriptRes = spawnSync(npmCmd, ["run", "check"], {
        cwd: projDir,
        env: cleanEnv,
        encoding: "utf8",
        shell: npmShell,
      });
      assert.equal(checkScriptRes.status, 0, checkScriptRes.stderr || checkScriptRes.stdout);

      const runScriptRes = spawnSync(npmCmd, ["run", "run"], {
        cwd: projDir,
        env: cleanEnv,
        encoding: "utf8",
        shell: npmShell,
      });
      assert.equal(runScriptRes.status, 0, runScriptRes.stderr || runScriptRes.stdout);
      assert.equal(/missing TypeScript compiler|could not locate zod \.d\.ts/i.test(runScriptRes.stderr), false);
      const runScriptJson = parseJsonPayload(runScriptRes.stdout);
      assert.equal(runScriptJson.ok, true);
      assert.equal(runScriptJson.agent, "StarterAgent");
      assert.equal(runScriptJson.method, "triage");

      const buildScriptRes = spawnSync(npmCmd, ["run", "build"], {
        cwd: projDir,
        env: cleanEnv,
        encoding: "utf8",
        shell: npmShell,
      });
      assert.equal(buildScriptRes.status, 0, buildScriptRes.stderr || buildScriptRes.stdout);
      assert.equal(existsSync(path.join(projDir, "dist", "agent.ts")), true);
      assert.equal(existsSync(path.join(projDir, "dist", "agent.json")), true);
      assert.equal(existsSync(path.join(projDir, "dist", "agent.attest.json")), true);

      // Direct installed bin launcher: check -> run --record -> replay --dry-run
      const installedBin = path.join(projDir, "node_modules", "riksu", "bin", "riksu.mjs");
      const binCheckRes = spawnSync(process.execPath, [installedBin, "check", "agent.rk"], {
        cwd: projDir,
        env: cleanEnv,
        encoding: "utf8",
      });
      assert.equal(binCheckRes.status, 0, binCheckRes.stderr || binCheckRes.stdout);

      const binRunRes = spawnSync(
        process.execPath,
        [installedBin, "run", "agent.rk", "--args-file", "input.json", "--mock", "--record", "mock.rktrace"],
        { cwd: projDir, env: cleanEnv, encoding: "utf8" },
      );
      assert.equal(binRunRes.status, 0, binRunRes.stderr || binRunRes.stdout);
      assert.equal(/missing TypeScript compiler|could not locate zod \.d\.ts/i.test(binRunRes.stderr), false);
      const binRunJson = JSON.parse(binRunRes.stdout);
      assert.equal(binRunJson.ok, true);
      assert.equal(binRunJson.agent, "StarterAgent");
      assert.equal(binRunJson.method, "triage");
      assert.equal(existsSync(path.join(projDir, "mock.rktrace")), true);

      const replayRes = spawnSync(process.execPath, [installedBin, "replay", "mock.rktrace", "--dry-run"], {
        cwd: projDir,
        env: cleanEnv,
        encoding: "utf8",
      });
      assert.equal(replayRes.status, 0, replayRes.stderr || replayRes.stdout);
      assert.match(replayRes.stdout, /Replay complete:/);

      // Direct native binary (no launcher, no RIKSU_RUNTIME_DIR) from projDir and nested subdir
      const directRunRes = spawnSync(
        riksuBin,
        ["run", "agent.rk", "--args-file", "input.json", "--mock"],
        { cwd: projDir, env: cleanEnv, encoding: "utf8" },
      );
      assert.equal(directRunRes.status, 0, directRunRes.stderr || directRunRes.stdout);
      assert.equal(JSON.parse(directRunRes.stdout).ok, true);

      const nestedDir = path.join(projDir, "sub", "nested");
      mkdirSync(nestedDir, { recursive: true });
      const nestedRunRes = spawnSync(
        riksuBin,
        ["run", "../../agent.rk", "--args-file", "../../input.json", "--mock"],
        { cwd: nestedDir, env: cleanEnv, encoding: "utf8" },
      );
      assert.equal(nestedRunRes.status, 0, nestedRunRes.stderr || nestedRunRes.stdout);
      assert.equal(JSON.parse(nestedRunRes.stdout).ok, true);

      // Simulate `file:` symlink install where RIKSU_RUNTIME_DIR has no ancestor node_modules
      const symlinkSimEnv = {
        ...cleanEnv,
        RIKSU_RUNTIME_DIR: path.join(repoRoot, "packages", "riksu", "runtime"),
      };
      const symlinkSimRes = spawnSync(
        riksuBin,
        ["run", "agent.rk", "--args-file", "input.json", "--mock"],
        { cwd: projDir, env: symlinkSimEnv, encoding: "utf8" },
      );
      assert.equal(symlinkSimRes.status, 0, symlinkSimRes.stderr || symlinkSimRes.stdout);
      assert.equal(JSON.parse(symlinkSimRes.stdout).ok, true);
    } finally {
      rmSync(extRoot, { recursive: true, force: true });
    }

    console.log("[Wave 3 - 7] Verified isolated external-project E2E (stage -> pack -> init -> install -> audit(0) -> check -> run -> build -> replay)");
  }

  // =========================================================================
  // 8. Zod v4 synthesizeFromSchema() & dual-ESM duck-type resilience
  // =========================================================================
  {
    const zodV4Cases = [
      ["object-complex", z.object({
        plain: z.string(),
        minStr: z.string().min(12),
        chainedEmail: z.string().email(),
        topEmail: z.email(),
        topUrl: z.url(),
        topUuid: z.uuid(),
        num: z.number(),
        intNum: z.number().int(),
        minNum: z.number().min(5),
        gtNum: z.number().gt(5),
        flag: z.boolean(),
        lit: z.literal("ok"),
        litMulti: z.literal(["a", "b"]),
        enumArr: z.enum(["x", "y"]),
        enumObj: z.enum({ A: "a", B: "b" }),
        list: z.array(z.string()),
        dict: z.record(z.string(), z.number()),
        pair: z.tuple([z.string(), z.number()]),
        uni: z.union([z.string(), z.number()]),
        disc: z.discriminatedUnion("kind", [
          z.object({ kind: z.literal("alpha"), count: z.number().int() }),
          z.object({ kind: z.literal("beta"), label: z.string() }),
        ]),
        defVal: z.string().default("hi"),
        defFn: z.string().default(() => "fn_hi"),
        prefaultVal: z.string().prefault("pre"),
        opt: z.string().optional(),
        nilable: z.string().nullable(),
        caught: z.string().catch("fb"),
        ro: z.object({ a: z.string() }).readonly(),
        dt: z.date(),
        nil: z.null(),
      })],
      ["pipe-transform", z.string().transform((s) => s.length)],
    ];

    for (const [label, schema] of zodV4Cases) {
      const value = synthesizeFromSchema(schema);
      const parsed = schema.safeParse(value);
      assert.equal(
        parsed.success,
        true,
        `synthesizeFromSchema(${label}) failed validation: ${JSON.stringify(parsed.error?.issues)}`,
      );
    }

    // Dual-ESM resilience: plain duck-typed Zod v4 `_zod.def` objects (not `instanceof` z.Zod*)
    const duckSchema = {
      _zod: {
        def: {
          type: "object",
          shape: {
            email: { _zod: { def: { type: "string", format: "email" } } },
            padded: {
              _zod: {
                def: {
                  type: "string",
                  checks: [{ _zod: { def: { check: "min_length", minimum: 16 } } }],
                },
              },
            },
            score: {
              _zod: {
                def: {
                  type: "number",
                  checks: [{ _zod: { def: { check: "greater_than", value: 10, inclusive: false } } }],
                },
              },
            },
            tags: { _zod: { def: { type: "array", element: { _zod: { def: { type: "string" } } } } } },
            counts: { _zod: { def: { type: "record", valueType: { _zod: { def: { type: "number" } } } } } },
            role: { _zod: { def: { type: "enum", entries: { ADMIN: "admin", USER: "user" } } } },
            kind: { _zod: { def: { type: "literal", values: ["v4", "v3"] } } },
            preset: { _zod: { def: { type: "default", defaultValue: "ready" } } },
            piped: {
              _zod: {
                def: {
                  type: "pipe",
                  in: { _zod: { def: { type: "string" } } },
                  out: { _zod: { def: { type: "number" } } },
                },
              },
            },
          },
        },
      },
    };
    const duckResult = synthesizeFromSchema(duckSchema);
    assert.deepEqual(duckResult, {
      email: "mock@example.com",
      padded: "mock_padded_____",
      score: 11,
      tags: ["mock_tags"],
      counts: { key: 0 },
      role: "admin",
      kind: "v4",
      preset: "ready",
      piped: "mock_piped",
    });

    console.log("[Wave 3 - 8] Verified Zod v4 synthesizeFromSchema() & dual-ESM duck-type resilience");
  }

  // =========================================================================
  // 9. v0.2.0 Wave 4A-1 — Containment, pre-network strict lock, WASM limits
  // =========================================================================
  {
    const wsRoot = path.join(tmpDir, "w4a1_ws");
    const wsSibling = path.join(tmpDir, "w4a1_ws_evil");
    mkdirSync(wsRoot, { recursive: true });
    mkdirSync(wsSibling, { recursive: true });

    // Valid nested inside workspace
    const okPath = resolveWorkspaceWritePath("nested/trace.rktrace", wsRoot, false);
    assert.ok(okPath.endsWith(path.join("nested", "trace.rktrace")));

    // Escapes & traversal blocked by default
    for (const badTarget of [
      "../escape.rktrace",
      "sub/../../escape.rktrace",
      path.join(wsSibling, "pwn.rktrace"),
      "\\\\?\\C:\\temp\\escape.rktrace",
      "\\\\evil-server\\share\\file.rktrace",
      "//evil-server/share/file.rktrace",
    ]) {
      assert.throws(
        () => resolveWorkspaceWritePath(badTarget, wsRoot, false),
        (err) => err instanceof RiksuError && err.code === "WORKSPACE_CONTAINMENT_VIOLATION",
        `expected ${badTarget} to be blocked`,
      );
    }

    // Windows hygiene checks (run explicitly against win32 mode on every platform)
    for (const winBad of [
      "C:rel.rktrace",
      "sub/file.rktrace:ads",
      "sub/foo./out.rktrace",
      "sub/foo /out.rktrace",
      "CON",
      "sub/nul.rktrace",
      "LPT9.txt",
    ]) {
      assert.throws(
        () => resolveWorkspaceWritePath(winBad, wsRoot, false, "win32"),
        (err) => err instanceof RiksuError && err.code === "WORKSPACE_CONTAINMENT_VIOLATION",
        `expected Windows path ${winBad} to be blocked`,
      );
    }

    // Explicit opt-in allows outside workspace
    const optedIn = resolveWorkspaceWritePath("sub/../../escape.rktrace", wsRoot, true);
    assert.ok(optedIn.endsWith("escape.rktrace"));

    // Symlink dir, existing final-file symlink, and dangling symlink (where OS permits)
    const extTarget = path.join(wsSibling, "ext.rktrace");
    writeFileSync(extTarget, "{}", "utf8");
    let symOk = false;
    try {
      symlinkSync(wsSibling, path.join(wsRoot, "sym_dir"), "dir");
      symlinkSync(extTarget, path.join(wsRoot, "sym_file.rktrace"), "file");
      symlinkSync(path.join(wsSibling, "missing.rktrace"), path.join(wsRoot, "dangling.rktrace"), "file");
      symOk = true;
    } catch (err) {
      if (!(err && typeof err === "object" && "code" in err && (err.code === "EPERM" || err.code === "EACCES"))) {
        throw err;
      }
    }
    if (symOk) {
      for (const symBad of [
        path.join(wsRoot, "sym_dir", "out.rktrace"),
        path.join(wsRoot, "sym_file.rktrace"),
        path.join(wsRoot, "dangling.rktrace"),
      ]) {
        assert.throws(
          () => resolveWorkspaceWritePath(symBad, wsRoot, false),
          (err) => err instanceof RiksuError && err.code === "WORKSPACE_CONTAINMENT_VIOLATION",
          `expected symlink path ${symBad} to be blocked`,
        );
      }
    }

    // E2E run-cli.js blocks --record escape directly in Node
    const supportRk = path.join(repoRoot, "tests", "valid", "support_agent.rk");
    const runEscape = spawnSync(
      riksuBin,
      ["run", supportRk, "--args", '{"invoice_id":"inv_1","msg":"hi"}', "--mock", "--record", "../escape.rktrace"],
      { cwd: wsRoot, encoding: "utf8" },
    );
    assert.notEqual(runEscape.status, 0);
    assert.match(runEscape.stderr, /E014/);
    assert.equal(existsSync(path.join(tmpDir, "escape.rktrace")), false);

    // E2E pre-network ordering: `riksu lock --live --strict-new-servers` hits 0 HTTP requests
    let httpHits = 0;
    const probeSrv = await startServer((_req, res) => {
      httpHits += 1;
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { tools: [] } }));
    });
    try {
      const lockDir = path.join(tmpDir, "w4a1_strict_live");
      mkdirSync(lockDir, { recursive: true });
      const liveRk = path.join(lockDir, "agent.rk");
      const liveLock = path.join(lockDir, "riksu.lock");
      await writeFile(
        liveRk,
        `tool probe from mcp("${probeSrv.baseUrl}/mcp") {\n  @read fn ping() -> bool\n}\n`,
        "utf8",
      );

      // 1) Missing prior lockfile -> exit 1, 0 HTTP hits, no lockfile created
      const missRes = await runCommandAsync(
        riksuBin,
        ["lock", "agent.rk", "--live", "--strict-new-servers", "--out", "riksu.lock"],
        { cwd: lockDir },
      );
      assert.notEqual(missRes.status, 0);
      assert.equal(httpHits, 0, "--strict-new-servers must block before contacting MCP on missing lockfile");
      assert.equal(existsSync(liveLock), false);

      // 2) Create baseline pointing at a different URL, then swap to probeSrv -> 0 HTTP hits
      await writeFile(
        liveRk,
        `tool probe from mcp("https://trusted.example.invalid/mcp") {\n  @read fn ping() -> bool\n}\n`,
        "utf8",
      );
      const initLock = spawnSync(riksuBin, ["lock", "agent.rk", "--out", "riksu.lock"], {
        cwd: lockDir,
        encoding: "utf8",
      });
      assert.equal(initLock.status, 0, initLock.stderr);

      await writeFile(
        liveRk,
        `tool probe from mcp("${probeSrv.baseUrl}/mcp") {\n  @read fn ping() -> bool\n}\n`,
        "utf8",
      );
      const swapRes = await runCommandAsync(
        riksuBin,
        ["lock", "agent.rk", "--live", "--strict-new-servers", "--out", "riksu.lock"],
        { cwd: lockDir },
      );
      assert.notEqual(swapRes.status, 0);
      assert.match(swapRes.stderr, /\[CHANGED\]/);
      assert.match(swapRes.stderr, /scheme downgrade/);
      assert.equal(httpHits, 0, "--strict-new-servers must block before contacting swapped MCP server");
    } finally {
      await probeSrv.close();
    }

    // Compiled WASM binary bounds: empty string, >1 MiB .rk, >4 MiB lockfile
    const wasmBytes = await readFile(path.join(repoRoot, "playground", "riksu_wasm.wasm"));
    const wasm = await loadRiksuWasm(wasmBytes);
    assert.equal(wasm.checkSource("").ok, true);
    assert.equal(wasm.compileSource("").ok, true);

    const bigRk = wasm.compileSource("x".repeat(1_048_577));
    assert.equal(bigRk.ok, false);
    assert.equal(bigRk.diagnostics[0].code, "E001");
    assert.match(bigRk.diagnostics[0].message, /exceeds maximum size/);

    // >4 MiB lockfile hits WASM alloc() returning 0; JS wrapper throws clean RangeError before writing memory.
    assert.throws(
      () => wasm.verifyMcpLock("", " ".repeat(4_194_305)),
      (err) => err instanceof RangeError && /WASM allocation failed for lockfile/.test(err.message),
    );

    console.log("[Wave 4A-1] Verified Node containment, pre-network strict --live lock, and WASM bounds");
  }
} finally {
  rmSync(tmpDir, { recursive: true, force: true });
}
