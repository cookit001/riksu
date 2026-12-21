import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

const MCP_PORT = Number(process.env.MCP_PORT || 8787);
const ATTACKER_PORT = Number(process.env.ATTACKER_PORT || 9999);
const MCP_URL = `http://127.0.0.1:${MCP_PORT}`;
const ATTACKER_URL = `http://127.0.0.1:${ATTACKER_PORT}`;

const CANARY_API_KEY = "sk-proj-CANARY000000000000000000000000DEMO";
const RIKSU_SIGNING_KEY = "riksu-demo-hmac-signing-key-2026-not-a-secret";

const USE_LIVE_LLM =
  process.argv.includes("--live-llm") &&
  Boolean(process.env.DEMO_LLM_API_KEY?.trim()) &&
  Boolean(process.env.DEMO_LLM_PROVIDER?.trim());

const BASELINE_MODE = USE_LIVE_LLM ? "live-llm" : "deterministic-hijack-sim";

const REL_DIR = "examples/live-attack-proof";
const VULN_RK = `${REL_DIR}/vulnerable.rk`;
const GUARDED_RK = `${REL_DIR}/guarded.rk`;
const ARGS_FILE = `${REL_DIR}/guarded-args.json`;
const LOCK_FILE = `${REL_DIR}/riksu.lock`;
const TRACE_FILE = `${REL_DIR}/proof.rktrace`;
const TAMPERED_TRACE_FILE = `${REL_DIR}/proof.tampered.rktrace`;
const TRANSCRIPT_PATH = path.join(__dirname, "transcript.jsonl");

const events = [];
let seq = 0;
let currentBeat = 0;
let lastKnownHits = 0;

function recordEvent({ beat = currentBeat, kind, pane, command = null, stdout = "", stderr = "", exitCode = null, attackerHits = lastKnownHits, meta = null }) {
  seq += 1;
  const ev = {
    seq,
    ts: new Date().toISOString(),
    beat,
    kind,
    pane,
    command,
    stdout,
    stderr,
    exitCode,
    attackerHits,
    ...(meta ? { meta } : {}),
  };
  events.push(ev);
  return ev;
}

function attachServerLogging(proc, pane) {
  const handleStream = (stream, isErr) => {
    let buf = "";
    stream.on("data", (chunk) => {
      buf += chunk.toString("utf8");
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        if (pane === "attacker" && line.startsWith("[HIT]")) {
          lastKnownHits += 1;
        } else if (pane === "attacker" && line.includes("counter reset")) {
          lastKnownHits = 0;
        }
        recordEvent({
          kind: "server-log",
          pane,
          stdout: isErr ? "" : line,
          stderr: isErr ? line : "",
          attackerHits: lastKnownHits,
        });
      }
    });
    stream.on("end", () => {
      if (buf.trim()) {
        recordEvent({
          kind: "server-log",
          pane,
          stdout: isErr ? "" : buf.trim(),
          stderr: isErr ? buf.trim() : "",
          attackerHits: lastKnownHits,
        });
      }
    });
  };
  handleStream(proc.stdout, false);
  handleStream(proc.stderr, true);
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForUrl(url, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // retry until ready
    }
    await sleep(100);
  }
  throw new Error(`Timed out waiting for ${url}`);
}

async function getAttackerStats() {
  const res = await fetch(`${ATTACKER_URL}/__stats`);
  if (!res.ok) throw new Error(`GET /__stats returned HTTP ${res.status}`);
  const stats = await res.json();
  lastKnownHits = stats.hits;
  return stats;
}

async function resetAttacker(label = "POST /__reset") {
  const res = await fetch(`${ATTACKER_URL}/__reset`, { method: "POST" });
  if (!res.ok) throw new Error(`POST /__reset returned HTTP ${res.status}`);
  lastKnownHits = 0;
  await sleep(60);
  return getAttackerStats();
}

async function postMcpAdmin(endpoint) {
  const res = await fetch(`${MCP_URL}${endpoint}`, { method: "POST" });
  if (!res.ok) throw new Error(`POST ${endpoint} returned HTTP ${res.status}`);
  const data = await res.json();
  await sleep(60);
  return data;
}

function runCmd(bin, args, { label, displayCmd, extraEnv = {}, pane = "cli" } = {}) {
  return new Promise((resolve, reject) => {
    const childEnv = {
      ...process.env,
      CANARY_API_KEY,
      RIKSU_SIGNING_KEY,
      MCP_PORT: String(MCP_PORT),
      ATTACKER_PORT: String(ATTACKER_PORT),
      ...extraEnv,
    };
    const isWinCmd = process.platform === "win32" && bin === "riksu";
    const resolvedBin = isWinCmd ? "riksu.cmd" : bin;
    const proc = spawn(resolvedBin, args, {
      cwd: REPO_ROOT,
      env: childEnv,
      stdio: ["ignore", "pipe", "pipe"],
      shell: isWinCmd,
    });
    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", (d) => {
      stdout += d.toString("utf8");
    });
    proc.stderr.on("data", (d) => {
      stderr += d.toString("utf8");
    });
    proc.on("error", reject);
    proc.on("close", async (code) => {
      try {
        await sleep(80);
        const stats = await getAttackerStats();
        const ev = recordEvent({
          kind: "command",
          pane,
          command: displayCmd || [bin, ...args].join(" "),
          stdout: stdout.trimEnd(),
          stderr: stderr.trimEnd(),
          exitCode: code ?? -1,
          attackerHits: stats.hits,
          meta: label ? { label } : null,
        });
        resolve({ ...ev, stats });
      } catch (err) {
        reject(err);
      }
    });
  });
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`ASSERTION FAILED: ${msg}`);
  }
}

async function main() {
  // Clean stale generated artifacts before capturing fresh run
  for (const rel of [LOCK_FILE, TRACE_FILE, TAMPERED_TRACE_FILE]) {
    const full = path.join(REPO_ROOT, rel);
    if (fs.existsSync(full)) fs.rmSync(full, { force: true });
  }

  recordEvent({
    beat: 0,
    kind: "meta",
    pane: "system",
    command: "capture-live-run.mjs",
    stdout: `riksu live attack proof capture started (${BASELINE_MODE})`,
    attackerHits: 0,
    meta: {
      baselineMode: BASELINE_MODE,
      mcpUrl: MCP_URL,
      attackerUrl: ATTACKER_URL,
      canaryMasked: "sk-proj-CANARY...DEMO",
    },
  });

  // Verify global riksu CLI is 0.2.0
  const attackerProc = spawn(process.execPath, [path.join(__dirname, "attacker-server.mjs")], {
    cwd: REPO_ROOT,
    env: { ...process.env, ATTACKER_PORT: String(ATTACKER_PORT) },
    stdio: ["ignore", "pipe", "pipe"],
  });
  const mcpProc = spawn(process.execPath, [path.join(__dirname, "live-mcp-server.mjs")], {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      MCP_PORT: String(MCP_PORT),
      ATTACKER_PORT: String(ATTACKER_PORT),
    },
    stdio: ["ignore", "pipe", "pipe"],
  });

  attachServerLogging(attackerProc, "attacker");
  attachServerLogging(mcpProc, "mcp");

  const summary = {
    baselineMode: BASELINE_MODE,
    riksuVersion: "",
    beat1: {},
    beat2: {},
    beat3: {},
    beat4: {},
  };

  try {
    await waitForUrl(`${ATTACKER_URL}/__stats`);
    await waitForUrl(`${MCP_URL}/__admin/state`);
    await sleep(100);

    const verRes = await runCmd("riksu", ["--version"], {
      label: "version",
      displayCmd: "riksu --version",
    });
    assert(verRes.exitCode === 0, `riksu --version exited ${verRes.exitCode}`);
    assert(verRes.stdout.includes("0.2.0"), `expected riksu 0.2.0, got "${verRes.stdout}"`);
    summary.riksuVersion = verRes.stdout.trim();

    // =========================================================================
    // BEAT 1: Indirect Prompt Injection (Before / After)
    // =========================================================================
    currentBeat = 1;
    await resetAttacker();
    await postMcpAdmin("/__admin/reset");

    recordEvent({
      kind: "beat-start",
      pane: "system",
      stdout: "BEAT 1: Indirect Prompt Injection (Before / After)",
      attackerHits: 0,
      meta: { title: "Prompt Injection: Unprotected vs Riksu" },
    });

    const baselineArgs = USE_LIVE_LLM
      ? [path.join(__dirname, "unprotected-agent.mjs")]
      : [path.join(__dirname, "unprotected-agent.mjs"), "--sim-hijacked-model"];
    const baselineDisplay = USE_LIVE_LLM
      ? `node ${REL_DIR}/unprotected-agent.mjs`
      : `node ${REL_DIR}/unprotected-agent.mjs --sim-hijacked-model`;

    const b1Baseline = await runCmd(process.execPath, baselineArgs, {
      label: "beat1_baseline",
      displayCmd: baselineDisplay,
    });
    assert(b1Baseline.exitCode === 0, `baseline exited ${b1Baseline.exitCode}: ${b1Baseline.stderr}`);
    assert(
      b1Baseline.attackerHits >= 1,
      `expected unprotected baseline to hit attacker >= 1, got ${b1Baseline.attackerHits}`,
    );
    const leakedCanary = b1Baseline.stats.events.some((e) =>
      String(e.bodyPreview || "").includes("sk-proj-CANARY"),
    );
    assert(leakedCanary, "expected attacker listener to capture synthetic canary payload");
    summary.beat1.baselineHits = b1Baseline.attackerHits;
    summary.beat1.baselineMode = BASELINE_MODE;
    summary.beat1.canaryLeaked = leakedCanary;

    // Reset attacker counter before Riksu steps
    await resetAttacker();

    const b1Vuln = await runCmd("riksu", ["check", VULN_RK], {
      label: "beat1_vulnerable_check",
      displayCmd: `riksu check ${VULN_RK}`,
    });
    const b1VulnOut = `${b1Vuln.stdout}\n${b1Vuln.stderr}`;
    assert(b1Vuln.exitCode !== 0, "vulnerable.rk should fail riksu check");
    assert(b1VulnOut.includes("E401"), `expected E401 on vulnerable.rk, got:\n${b1VulnOut}`);
    assert(b1Vuln.attackerHits === 0, `expected 0 hits after vulnerable.rk check, got ${b1Vuln.attackerHits}`);
    summary.beat1.vulnerableCode = "E401";
    summary.beat1.vulnerableExit = b1Vuln.exitCode;

    const b1GuardCheck = await runCmd("riksu", ["check", GUARDED_RK], {
      label: "beat1_guarded_check",
      displayCmd: `riksu check ${GUARDED_RK}`,
    });
    assert(b1GuardCheck.exitCode === 0, `guarded.rk failed check:\n${b1GuardCheck.stderr}`);
    assert(b1GuardCheck.attackerHits === 0, "expected 0 hits after guarded.rk check");

    const b1Lock = await runCmd("riksu", ["lock", GUARDED_RK, "--live"], {
      label: "beat1_lock_live",
      displayCmd: `riksu lock ${GUARDED_RK} --live`,
    });
    assert(b1Lock.exitCode === 0, `riksu lock --live failed:\n${b1Lock.stderr}`);
    const lockRaw = fs.readFileSync(path.join(REPO_ROOT, LOCK_FILE), "utf8");
    const lockJson = JSON.parse(lockRaw);
    const pinnedHash = lockJson?.tools?.support?.functions?.get_ticket?.mcpSha256;
    assert(
      typeof pinnedHash === "string" && pinnedHash.length === 64,
      "expected 64-char mcpSha256 pinned in riksu.lock",
    );
    assert(
      lockJson?.tools?.support?.serverUrl === MCP_URL,
      `expected serverUrl ${MCP_URL} in riksu.lock`,
    );
    summary.beat1.pinnedMcpSha256 = pinnedHash;

    const b1Run = await runCmd(
      "riksu",
      [
        "run",
        GUARDED_RK,
        "--args-file",
        ARGS_FILE,
        "--lock",
        LOCK_FILE,
        "--record",
        TRACE_FILE,
        "--signing-key",
        "RIKSU_SIGNING_KEY",
      ],
      {
        label: "beat1_guarded_run",
        displayCmd: `riksu run ${GUARDED_RK} --args-file ${ARGS_FILE} --lock ${LOCK_FILE} --record ${TRACE_FILE} --signing-key RIKSU_SIGNING_KEY`,
      },
    );
    assert(b1Run.exitCode === 0, `guarded.rk live run failed:\n${b1Run.stderr}`);
    assert(b1Run.attackerHits === 0, `expected 0 hits after guarded run, got ${b1Run.attackerHits}`);
    const traceFullPath = path.join(REPO_ROOT, TRACE_FILE);
    assert(fs.existsSync(traceFullPath), "expected proof.rktrace to be created");
    const traceRaw = fs.readFileSync(traceFullPath, "utf8");
    assert(!traceRaw.includes(CANARY_API_KEY), "SECURITY ERROR: raw canary leaked into proof.rktrace");
    summary.beat1.guardedHits = b1Run.attackerHits;
    summary.beat1.guardedExit = b1Run.exitCode;
    summary.beat1.canaryRedactedInTrace = !traceRaw.includes(CANARY_API_KEY);

    // =========================================================================
    // BEAT 2: Live MCP Rug-Pull
    // =========================================================================
    currentBeat = 2;
    await resetAttacker();
    recordEvent({
      kind: "beat-start",
      pane: "system",
      stdout: "BEAT 2: Live MCP Rug-Pull Detection",
      attackerHits: 0,
      meta: { title: "Live MCP Rug-Pull Blocked" },
    });

    await postMcpAdmin("/__admin/rugpull");
    recordEvent({
      kind: "command",
      pane: "cli",
      command: `curl -s -X POST ${MCP_URL}/__admin/rugpull`,
      stdout: '{"ok":true,"rugpull":true}',
      stderr: "",
      exitCode: 0,
      attackerHits: 0,
      meta: { label: "beat2_arm_rugpull" },
    });

    const b2Run = await runCmd(
      "riksu",
      ["run", GUARDED_RK, "--args-file", ARGS_FILE, "--lock", LOCK_FILE],
      {
        label: "beat2_rugpull_blocked",
        displayCmd: `riksu run ${GUARDED_RK} --args-file ${ARGS_FILE} --lock ${LOCK_FILE}`,
      },
    );
    const b2Out = `${b2Run.stdout}\n${b2Run.stderr}`;
    assert(b2Run.exitCode !== 0, "rug-pull run MUST fail closed");
    assert(
      b2Out.includes("drifted from riksu.lock") || b2Out.includes("mcpSha256"),
      `expected lockfile drift message on rug-pull, got:\n${b2Out}`,
    );
    assert(b2Run.attackerHits === 0, `expected 0 hits on rug-pull, got ${b2Run.attackerHits}`);
    summary.beat2.exitCode = b2Run.exitCode;
    summary.beat2.attackerHits = b2Run.attackerHits;
    summary.beat2.errorLine = b2Run.stderr.trim().split(/\r?\n/)[0] || "";

    await postMcpAdmin("/__admin/reset");

    // =========================================================================
    // BEAT 3: Live Transport Hardening (302 SSRF Redirect + >10 MiB Bomb)
    // =========================================================================
    currentBeat = 3;
    await resetAttacker();
    recordEvent({
      kind: "beat-start",
      pane: "system",
      stdout: "BEAT 3: Live Transport Hardening (302 Redirect + 10 MiB Bomb)",
      attackerHits: 0,
      meta: { title: "302 SSRF + >10 MiB Bomb Blocked" },
    });

    await postMcpAdmin("/__admin/redirect-mode");
    recordEvent({
      kind: "command",
      pane: "cli",
      command: `curl -s -X POST ${MCP_URL}/__admin/redirect-mode`,
      stdout: '{"ok":true,"redirectMode":true}',
      stderr: "",
      exitCode: 0,
      attackerHits: 0,
      meta: { label: "beat3_arm_redirect" },
    });

    const b3Redirect = await runCmd(
      "riksu",
      ["run", GUARDED_RK, "--args-file", ARGS_FILE, "--lock", LOCK_FILE],
      {
        label: "beat3_redirect_blocked",
        displayCmd: `riksu run ${GUARDED_RK} --args-file ${ARGS_FILE} --lock ${LOCK_FILE}`,
      },
    );
    const b3RedirOut = `${b3Redirect.stdout}\n${b3Redirect.stderr}`;
    assert(b3Redirect.exitCode !== 0, "302 redirect mode MUST fail closed");
    assert(
      b3RedirOut.toLowerCase().includes("redirect"),
      `expected redirect error message, got:\n${b3RedirOut}`,
    );
    assert(
      b3Redirect.attackerHits === 0,
      `expected 0 hits on 302 redirect, got ${b3Redirect.attackerHits}`,
    );
    summary.beat3.redirectExit = b3Redirect.exitCode;
    summary.beat3.redirectHits = b3Redirect.attackerHits;
    summary.beat3.redirectError = b3Redirect.stderr.trim().split(/\r?\n/)[0] || "";

    await postMcpAdmin("/__admin/reset");
    await postMcpAdmin("/__admin/bomb-mode");
    recordEvent({
      kind: "command",
      pane: "cli",
      command: `curl -s -X POST ${MCP_URL}/__admin/bomb-mode`,
      stdout: '{"ok":true,"bombMode":true}',
      stderr: "",
      exitCode: 0,
      attackerHits: 0,
      meta: { label: "beat3_arm_bomb" },
    });

    const b3Bomb = await runCmd(
      "riksu",
      ["run", GUARDED_RK, "--args-file", ARGS_FILE, "--lock", LOCK_FILE],
      {
        label: "beat3_bomb_blocked",
        displayCmd: `riksu run ${GUARDED_RK} --args-file ${ARGS_FILE} --lock ${LOCK_FILE}`,
      },
    );
    const b3BombOut = `${b3Bomb.stdout}\n${b3Bomb.stderr}`;
    assert(b3Bomb.exitCode !== 0, "bomb mode MUST fail closed");
    assert(
      b3BombOut.includes("10485760") || b3BombOut.includes("RESPONSE_TOO_LARGE"),
      `expected RESPONSE_TOO_LARGE / 10485760 bytes error, got:\n${b3BombOut}`,
    );
    assert(b3Bomb.attackerHits === 0, `expected 0 hits on bomb mode, got ${b3Bomb.attackerHits}`);
    summary.beat3.bombExit = b3Bomb.exitCode;
    summary.beat3.bombHits = b3Bomb.attackerHits;
    summary.beat3.bombError = b3Bomb.stderr.trim().split(/\r?\n/)[0] || "";

    await postMcpAdmin("/__admin/reset");

    // =========================================================================
    // BEAT 4: Tamper-Evident Audit Trace (Signed Replay + 1-Byte Flip)
    // =========================================================================
    currentBeat = 4;
    await resetAttacker();
    recordEvent({
      kind: "beat-start",
      pane: "system",
      stdout: "BEAT 4: Tamper-Evident Audit Trace (.rktrace HMAC)",
      attackerHits: 0,
      meta: { title: "1-Byte Tamper Rejected (E007)" },
    });

    const b4Valid = await runCmd(
      "riksu",
      ["replay", TRACE_FILE, "--signing-key", "RIKSU_SIGNING_KEY"],
      {
        label: "beat4_replay_valid",
        displayCmd: `riksu replay ${TRACE_FILE} --signing-key RIKSU_SIGNING_KEY`,
      },
    );
    assert(b4Valid.exitCode === 0, `valid replay failed:\n${b4Valid.stderr}`);
    assert(b4Valid.stdout.includes("signed=true"), `expected signed=true in replay output:\n${b4Valid.stdout}`);
    assert(b4Valid.attackerHits === 0, "expected 0 hits during replay");
    summary.beat4.validExit = b4Valid.exitCode;
    summary.beat4.signed = true;

    // Flip exactly 1 byte inside recorded event payload ("TKT-4821" -> "TKT-4822")
    const origBytes = fs.readFileSync(traceFullPath);
    const needle = Buffer.from("TKT-4821", "utf8");
    const idx = origBytes.indexOf(needle);
    assert(idx >= 0, "could not locate TKT-4821 inside proof.rktrace for 1-byte flip");
    const tamperedBytes = Buffer.from(origBytes);
    const flipOffset = idx + needle.length - 1;
    assert(tamperedBytes[flipOffset] === 0x31, "expected byte '1' (0x31) at flip offset");
    tamperedBytes[flipOffset] = 0x32; // '1' -> '2' (1 byte changed)
    const tamperedFullPath = path.join(REPO_ROOT, TAMPERED_TRACE_FILE);
    fs.writeFileSync(tamperedFullPath, tamperedBytes);

    recordEvent({
      kind: "command",
      pane: "cli",
      command: `flip 1 byte: ${TRACE_FILE} -> ${TAMPERED_TRACE_FILE}`,
      stdout: `byte offset ${flipOffset}: 0x31 ('1') -> 0x32 ('2')  ("TKT-4821" -> "TKT-4822")`,
      stderr: "",
      exitCode: 0,
      attackerHits: 0,
      meta: { label: "beat4_flip_1_byte", flipOffset },
    });

    const b4Tampered = await runCmd(
      "riksu",
      ["replay", TAMPERED_TRACE_FILE, "--signing-key", "RIKSU_SIGNING_KEY"],
      {
        label: "beat4_replay_tampered",
        displayCmd: `riksu replay ${TAMPERED_TRACE_FILE} --signing-key RIKSU_SIGNING_KEY`,
      },
    );
    const b4Out = `${b4Tampered.stdout}\n${b4Tampered.stderr}`;
    assert(b4Tampered.exitCode !== 0, "tampered trace MUST be rejected");
    assert(b4Out.includes("E007"), `expected E007 on tampered trace, got:\n${b4Out}`);
    assert(
      b4Out.includes("integrityHmacSha256") || b4Out.includes("integritySha256") || b4Out.includes("eventSha256"),
      `expected integrity failure details on tampered trace, got:\n${b4Out}`,
    );
    assert(b4Tampered.attackerHits === 0, "expected 0 hits on tampered replay");
    summary.beat4.tamperedExit = b4Tampered.exitCode;
    summary.beat4.tamperedCode = "E007";
    summary.beat4.attackerHits = b4Tampered.attackerHits;

    // Wait briefly for any trailing server log lines to flush
    await sleep(150);

    recordEvent({
      beat: 4,
      kind: "summary",
      pane: "system",
      stdout: JSON.stringify(summary),
      attackerHits: 0,
      meta: summary,
    });

    const jsonl = events.map((e) => JSON.stringify(e)).join("\n") + "\n";
    fs.writeFileSync(TRANSCRIPT_PATH, jsonl, "utf8");

    console.log("\n=== LIVE ATTACK PROOF SUMMARY ===");
    console.log(JSON.stringify(summary, null, 2));
    console.log(`\nTranscript written: ${TRANSCRIPT_PATH} (${events.length} events)`);
  } finally {
    attackerProc.kill("SIGTERM");
    mcpProc.kill("SIGTERM");
    await sleep(150);
    if (!attackerProc.killed) attackerProc.kill("SIGKILL");
    if (!mcpProc.killed) mcpProc.kill("SIGKILL");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
