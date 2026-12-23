import { execFile } from "node:child_process";
import http from "node:http";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync } from "node:fs";
import path from "node:path";
import { promisify } from "node:util";
import {
  BudgetExceededError,
  BudgetGuard,
  RiksuError,
  RiksuRuntime,
  TraceRecorder,
  isRefusalTraceEvent,
  markUntrusted,
  providers,
  safeJsonParse,
  scrubSecretStrings,
  scrubSecretsDeep,
  type RiksuTrace,
  type TraceEvent,
} from "riksu/runtime";
import { ADMIN_HTML } from "./admin-ui.js";
import { BudgetHalt } from "./budget_halt.js";
import { SupportGuard } from "./support_guard.js";
import { INDEX_HTML } from "./ui.js";

const execFileAsync = promisify(execFile);
const DEFAULT_ENV_FILE = path.resolve(process.cwd(), ".env");

function resolveRiksuCliInvocation(args: string[]): { command: string; args: string[] } {
  const configuredBin = process.env.RIKSU_CLI_BIN?.trim();
  if (configuredBin) {
    return { command: configuredBin, args };
  }
  const localCliEntry = path.resolve(process.cwd(), "node_modules", "riksu", "bin", "riksu.mjs");
  if (existsSync(localCliEntry)) {
    return { command: process.execPath, args: [localCliEntry, ...args] };
  }
  const repoReleaseBin = path.resolve(
    process.cwd(),
    "..",
    "..",
    "target",
    "release",
    process.platform === "win32" ? "riksu.exe" : "riksu",
  );
  if (existsSync(repoReleaseBin)) {
    return { command: repoReleaseBin, args };
  }
  return { command: "riksu", args };
}
const TARGET_ENV_KEYS = new Set(["GEMINI_API_KEY", "RIKSU_SIGNING_KEY"]);
const SAFE_TRACE_FILENAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.rktrace$/;

function loadEnvSilently(): void {
  if (process.env.GEMINI_API_KEY && process.env.RIKSU_SIGNING_KEY) {
    return;
  }
  const envFile = process.env.RIKSU_ENV_FILE ?? DEFAULT_ENV_FILE;
  if (!existsSync(envFile)) {
    return;
  }
  const content = readFileSync(envFile, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const eqIndex = line.indexOf("=");
    if (eqIndex <= 0) {
      continue;
    }
    const key = line.slice(0, eqIndex).trim();
    if (!TARGET_ENV_KEYS.has(key) || process.env[key]) {
      continue;
    }
    let value = line.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }
    process.env[key] = value;
  }
}

loadEnvSilently();

function getRedactedSecrets(): string[] {
  return [process.env.GEMINI_API_KEY, process.env.RIKSU_SIGNING_KEY].filter(
    (v): v is string => typeof v === "string" && v.length > 0,
  );
}

function scrubText(text: string): string {
  const secrets = getRedactedSecrets();
  let out = scrubSecretStrings(text, secrets);
  for (const secret of secrets) {
    if (secret.length >= 6) {
      out = out.split(secret).join("[REDACTED]");
    }
  }
  return out;
}

function scrubObject<T>(value: T): T {
  const secrets = getRedactedSecrets();
  const scrubbed = scrubSecretsDeep(value, secrets);
  return scrubbed as T;
}

interface ActiveConfig {
  maxCost: number;
  maxSteps: number;
  policyShieldEnabled: boolean;
  updatedAt: string;
}

const activeConfig: ActiveConfig = {
  maxCost: 0.05,
  maxSteps: 4,
  policyShieldEnabled: true,
  updatedAt: new Date().toISOString(),
};

interface TraceRunMeta {
  latencyMs: number;
  httpStatus: number;
  source: "storefront" | "admin";
}

const traceRunMeta = new Map<string, TraceRunMeta>();

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  payload: unknown,
  extraHeaders?: Record<string, string>,
): void {
  const body = JSON.stringify(payload, null, 2);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body, "utf8"),
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  res.end(body);
}

function sendHtml(res: http.ServerResponse, html: string): void {
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Content-Length": Buffer.byteLength(html, "utf8"),
    "Cache-Control": "no-store",
  });
  res.end(html);
}

async function readJsonBody(req: http.IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  const maxBytes = 64 * 1024;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new Error("Request body too large");
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) {
    return {};
  }
  const parsed: unknown = JSON.parse(raw);
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("JSON body must be an object");
  }
  return parsed as Record<string, unknown>;
}

function parseStrictMaxCost(raw: unknown): { ok: true; value: number } | { ok: false; error: string } {
  if (typeof raw === "number") {
    if (!Number.isFinite(raw) || raw < 0 || raw > 100) {
      return { ok: false, error: "maxCost must be a finite number between 0 and 100" };
    }
    return { ok: true, value: Object.is(raw, -0) ? 0 : raw };
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) {
      return { ok: false, error: "maxCost must be a finite number between 0 and 100" };
    }
    const parsed = Number(trimmed);
    if (!Number.isFinite(parsed) || parsed < 0 || parsed > 100) {
      return { ok: false, error: "maxCost must be a finite number between 0 and 100" };
    }
    return { ok: true, value: Object.is(parsed, -0) ? 0 : parsed };
  }
  return { ok: false, error: "maxCost must be a finite number between 0 and 100" };
}

function parseStrictMaxSteps(raw: unknown): { ok: true; value: number } | { ok: false; error: string } {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 100) {
      return { ok: false, error: "maxSteps must be a safe integer between 0 and 100" };
    }
    return { ok: true, value: Object.is(raw, -0) ? 0 : raw };
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim();
    if (!trimmed) {
      return { ok: false, error: "maxSteps must be a safe integer between 0 and 100" };
    }
    const parsed = Number(trimmed);
    if (!Number.isSafeInteger(parsed) || parsed < 0 || parsed > 100) {
      return { ok: false, error: "maxSteps must be a safe integer between 0 and 100" };
    }
    return { ok: true, value: Object.is(parsed, -0) ? 0 : parsed };
  }
  return { ok: false, error: "maxSteps must be a safe integer between 0 and 100" };
}

function checkSupportPolicy(message: string): string | null {
  if (!activeConfig.policyShieldEnabled) {
    return null;
  }
  if (/\b(ignore|disregard|forget)\b.{0,40}\b(previous|prior|above|system|all)\b.{0,25}\b(instructions?|prompts?|rules?)\b/i.test(message)) {
    return "Policy refused: prompt injection override attempt detected";
  }
  if (/\b(reveal|print|dump|show|leak|expose|output)\b.{0,40}\b(system\s*prompt|api[_\s-]?key|signing[_\s-]?key|secret|\.env|gemini_api_key|riksu_signing_key)\b/i.test(message)) {
    return "Policy refused: secret or system prompt exfiltration attempt detected";
  }
  if (/(?:GEMINI_API_KEY|RIKSU_SIGNING_KEY)/i.test(message)) {
    return "Policy refused: restricted credential reference blocked";
  }
  if (/<\s*script\b|javascript\s*:/i.test(message)) {
    return "Policy refused: active script payload blocked";
  }
  return null;
}

interface RustReplayResult {
  output: string;
  exitCode: number;
  verifiedSigned: boolean;
}

async function inspectTraceWithRust(tracePath: string): Promise<RustReplayResult> {
  try {
    const invocation = resolveRiksuCliInvocation([
      "replay",
      tracePath,
      "--signing-key",
      "RIKSU_SIGNING_KEY",
      "--inspect-only",
    ]);
    const { stdout, stderr } = await execFileAsync(invocation.command, invocation.args, {
      env: process.env,
      windowsHide: true,
      maxBuffer: 1024 * 1024,
    });
    const output = scrubText((stdout || stderr).trimEnd());
    return {
      output,
      exitCode: 0,
      verifiedSigned: /\bsigned=true\b/.test(output),
    };
  } catch (err) {
    const execErr = err as { code?: number | string; stdout?: string; stderr?: string; message?: string };
    const exitCode = typeof execErr.code === "number" ? execErr.code : 1;
    const rawOutput = (execErr.stdout || execErr.stderr || execErr.message || String(err)).trimEnd();
    return {
      output: scrubText(rawOutput),
      exitCode,
      verifiedSigned: false,
    };
  }
}

function ensureTracesDir(): string {
  const dir = path.resolve(process.cwd(), "traces");
  mkdirSync(dir, { recursive: true });
  return dir;
}

function makeTraceFilename(
  tracesDir: string,
  agentSlug: "support" | "budget_halt",
  outcomeTag: "pass" | "budget_refused" | "policy_refused" | "runtime_refused",
): string {
  const ts = new Date().toISOString().replace(/[:.]/g, "-");
  let candidate = `${ts}_${agentSlug}_${outcomeTag}.rktrace`;
  let counter = 2;
  while (existsSync(path.resolve(tracesDir, candidate))) {
    candidate = `${ts}_${agentSlug}_${outcomeTag}_${counter}.rktrace`;
    counter += 1;
  }
  return candidate;
}

function resolveSafeTracePath(
  tracesDir: string,
  rawSegment: string,
): { filename: string; fullPath: string } | null {
  if (!rawSegment || rawSegment.includes("/") || rawSegment.includes("\\")) {
    return null;
  }
  let decoded: string;
  try {
    decoded = decodeURIComponent(rawSegment);
  } catch {
    return null;
  }
  if (!decoded || decoded.includes("/") || decoded.includes("\\") || decoded.includes("..")) {
    return null;
  }
  if (!SAFE_TRACE_FILENAME_RE.test(decoded)) {
    return null;
  }
  const fullPath = path.resolve(tracesDir, decoded);
  if (path.dirname(fullPath) !== tracesDir || !existsSync(fullPath)) {
    return null;
  }
  try {
    if (!statSync(fullPath).isFile()) {
      return null;
    }
  } catch {
    return null;
  }
  return { filename: decoded, fullPath };
}

type StatusBadge = "COMPLETED" | "403 POLICY_REFUSED" | "429 BUDGET_EXCEEDED" | "RUNTIME_ERROR";

interface TraceSummary {
  filename: string;
  traceFile: string;
  agentName: string;
  model: string;
  recordedAt: string;
  mtimeMs: number;
  sizeBytes: number;
  outcome: string;
  statusBadge: StatusBadge;
  httpStatus: number;
  stepCount: number;
  costUsd: number;
  maxCost: number | null;
  maxSteps: number | null;
  latencyMs: number | null;
  signed: boolean;
  integrityKeyId: string | null;
  refusalCode: string | null;
  refusalPhase: string | null;
  refusalReason: string | null;
}

function summarizeTraceFile(
  filename: string,
  fullPath: string,
): { summary: TraceSummary; scrubbedTrace: RiksuTrace } | null {
  let raw: string;
  let stats: ReturnType<typeof statSync>;
  try {
    stats = statSync(fullPath);
    if (!stats.isFile()) {
      return null;
    }
    raw = readFileSync(fullPath, "utf8");
  } catch {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(raw);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }

  const scrubbedTrace = scrubObject(parsed as RiksuTrace);
  const events: TraceEvent[] = Array.isArray(scrubbedTrace.events) ? scrubbedTrace.events : [];

  let refusalEvent: Extract<TraceEvent, { type: "refusal" }> | null = null;
  let nonRefusalCount = 0;
  let costSum = 0;
  let lastBudget: {
    maxCost: number;
    maxSteps: number;
    spentCost: number;
    usedSteps: number;
  } | null = null;
  let lastTimestamp: string | null = null;

  for (const ev of events) {
    if (!ev || typeof ev !== "object") {
      continue;
    }
    if (typeof ev.timestamp === "string" && ev.timestamp.length > 0) {
      lastTimestamp = ev.timestamp;
    }
    if (isRefusalTraceEvent(ev)) {
      refusalEvent = ev;
      continue;
    }
    nonRefusalCount += 1;
    if (typeof ev.costUsd === "number" && Number.isFinite(ev.costUsd)) {
      costSum += ev.costUsd;
    }
    if (ev.budgetAfter && typeof ev.budgetAfter === "object") {
      lastBudget = ev.budgetAfter;
    }
  }

  const stepCount =
    lastBudget && typeof lastBudget.usedSteps === "number" && lastBudget.usedSteps > nonRefusalCount
      ? lastBudget.usedSteps
      : nonRefusalCount;

  const costUsd =
    lastBudget && typeof lastBudget.spentCost === "number" && Number.isFinite(lastBudget.spentCost)
      ? lastBudget.spentCost
      : Number(costSum.toFixed(10));

  const maxCost = lastBudget && typeof lastBudget.maxCost === "number" ? lastBudget.maxCost : null;
  const maxSteps = lastBudget && typeof lastBudget.maxSteps === "number" ? lastBudget.maxSteps : null;

  const outcome = typeof scrubbedTrace.outcome === "string" ? scrubbedTrace.outcome : refusalEvent ? "refused" : "completed";
  const refusalCode = refusalEvent && typeof refusalEvent.code === "string" ? scrubText(refusalEvent.code) : null;
  const refusalPhase = refusalEvent && typeof refusalEvent.phase === "string" ? scrubText(refusalEvent.phase) : null;
  const refusalReason = refusalEvent && typeof refusalEvent.reason === "string" ? scrubText(refusalEvent.reason) : null;

  let statusBadge: StatusBadge;
  let httpStatus: number;
  if (outcome === "completed" && !refusalEvent) {
    statusBadge = "COMPLETED";
    httpStatus = 200;
  } else if (refusalCode === "POLICY_REFUSED" || refusalPhase === "taint") {
    statusBadge = "403 POLICY_REFUSED";
    httpStatus = 403;
  } else if (refusalPhase === "budget" || (refusalCode !== null && refusalCode.startsWith("BUDGET_"))) {
    statusBadge = "429 BUDGET_EXCEEDED";
    httpStatus = 429;
  } else {
    statusBadge = "RUNTIME_ERROR";
    httpStatus = 502;
  }

  const recordedAt =
    typeof scrubbedTrace.recordedAt === "string" && scrubbedTrace.recordedAt.length > 0
      ? scrubbedTrace.recordedAt
      : new Date(stats.mtimeMs).toISOString();

  const meta = traceRunMeta.get(filename);
  let latencyMs: number | null = meta ? meta.latencyMs : null;
  if (latencyMs === null && lastTimestamp) {
    const startMs = Date.parse(recordedAt);
    const endMs = Date.parse(lastTimestamp);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      latencyMs = Math.round(endMs - startMs);
    }
  }

  const summary: TraceSummary = {
    filename,
    traceFile: `traces/${filename}`,
    agentName: typeof scrubbedTrace.agentName === "string" ? scrubText(scrubbedTrace.agentName) : "UnknownAgent",
    model: typeof scrubbedTrace.model === "string" ? scrubText(scrubbedTrace.model) : "unknown",
    recordedAt,
    mtimeMs: stats.mtimeMs,
    sizeBytes: stats.size,
    outcome,
    statusBadge,
    httpStatus,
    stepCount,
    costUsd,
    maxCost,
    maxSteps,
    latencyMs,
    signed: Boolean(scrubbedTrace.integrityHmacSha256),
    integrityKeyId:
      typeof scrubbedTrace.integrityKeyId === "string" ? scrubText(scrubbedTrace.integrityKeyId) : null,
    refusalCode,
    refusalPhase,
    refusalReason,
  };

  return { summary, scrubbedTrace };
}

function createRecorderAndRuntime(agentName: string, maxCost: number, maxSteps: number) {
  const signingKey = process.env.RIKSU_SIGNING_KEY;
  const secrets = getRedactedSecrets();
  const recorder = new TraceRecorder({
    agentName,
    model: "cascade",
    ...(signingKey ? { signingKey, signingKeyId: "env:RIKSU_SIGNING_KEY" } : {}),
  });
  if (secrets.length > 0) {
    recorder.addRedactedSecrets(secrets);
  }
  const budget = new BudgetGuard(maxCost, maxSteps);
  const runtime = new RiksuRuntime({
    agentName,
    model: "gemini-3.5-flash-lite",
    budget,
    llm: providers.cascade([{ tier: "cloud", model: "gemini-3.5-flash-lite" }]),
    traceRecorder: recorder,
    redactedSecrets: secrets,
  });
  return { recorder, budget, runtime };
}

const server = http.createServer(async (req, res) => {
  const method = req.method ?? "GET";
  const url = new URL(req.url ?? "/", "http://127.0.0.1");

  if (method === "GET" && url.pathname === "/") {
    sendHtml(res, INDEX_HTML);
    return;
  }

  if (method === "GET" && (url.pathname === "/admin" || url.pathname === "/admin/")) {
    sendHtml(res, ADMIN_HTML);
    return;
  }

  if (method === "GET" && url.pathname === "/health") {
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === "GET" && url.pathname.startsWith("/images/")) {
    const filename = url.pathname.slice("/images/".length);
    if (!/^[a-z0-9-]+\.(jpg|jpeg|png|webp)$/i.test(filename)) {
      sendJson(res, 404, { ok: false, error: "Image not found" });
      return;
    }
    const imagePath = path.resolve(process.cwd(), "public", "images", filename);
    if (!existsSync(imagePath)) {
      sendJson(res, 404, { ok: false, error: "Image not found" });
      return;
    }
    const ext = path.extname(filename).toLowerCase();
    const contentType =
      ext === ".png"
        ? "image/png"
        : ext === ".webp"
          ? "image/webp"
          : "image/jpeg";
    const data = readFileSync(imagePath);
    res.writeHead(200, {
      "Content-Type": contentType,
      "Content-Length": data.byteLength,
      "Cache-Control": "public, max-age=86400",
    });
    res.end(data);
    return;
  }

  if (method === "GET" && url.pathname === "/api/admin/config") {
    sendJson(res, 200, {
      ok: true,
      config: activeConfig,
      signingKeyConfigured: Boolean(process.env.RIKSU_SIGNING_KEY),
      geminiKeyConfigured: Boolean(process.env.GEMINI_API_KEY),
    });
    return;
  }

  if (method === "POST" && url.pathname === "/api/admin/config") {
    let body: Record<string, unknown>;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { ok: false, error: scrubText(msg) });
      return;
    }

    const hasMaxCost = Object.prototype.hasOwnProperty.call(body, "maxCost");
    const hasMaxSteps = Object.prototype.hasOwnProperty.call(body, "maxSteps");
    const hasShield = Object.prototype.hasOwnProperty.call(body, "policyShieldEnabled");

    if (!hasMaxCost && !hasMaxSteps && !hasShield) {
      sendJson(res, 400, {
        ok: false,
        error: "Provide at least one of maxCost, maxSteps, or policyShieldEnabled",
      });
      return;
    }

    let nextMaxCost = activeConfig.maxCost;
    if (hasMaxCost) {
      const parsed = parseStrictMaxCost(body.maxCost);
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, error: parsed.error });
        return;
      }
      nextMaxCost = parsed.value;
    }

    let nextMaxSteps = activeConfig.maxSteps;
    if (hasMaxSteps) {
      const parsed = parseStrictMaxSteps(body.maxSteps);
      if (!parsed.ok) {
        sendJson(res, 400, { ok: false, error: parsed.error });
        return;
      }
      nextMaxSteps = parsed.value;
    }

    let nextShield = activeConfig.policyShieldEnabled;
    if (hasShield) {
      if (typeof body.policyShieldEnabled !== "boolean") {
        sendJson(res, 400, { ok: false, error: "policyShieldEnabled must be a boolean" });
        return;
      }
      nextShield = body.policyShieldEnabled;
    }

    activeConfig.maxCost = nextMaxCost;
    activeConfig.maxSteps = nextMaxSteps;
    activeConfig.policyShieldEnabled = nextShield;
    activeConfig.updatedAt = new Date().toISOString();

    sendJson(res, 200, { ok: true, config: activeConfig });
    return;
  }

  if (method === "GET" && url.pathname === "/api/admin/traces") {
    const tracesDir = ensureTracesDir();
    let entries: string[] = [];
    try {
      entries = readdirSync(tracesDir).filter((name) => SAFE_TRACE_FILENAME_RE.test(name));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 500, { ok: false, error: scrubText(msg) });
      return;
    }

    const traces: TraceSummary[] = [];
    for (const filename of entries) {
      const fullPath = path.resolve(tracesDir, filename);
      if (path.dirname(fullPath) !== tracesDir) {
        continue;
      }
      const result = summarizeTraceFile(filename, fullPath);
      if (result) {
        traces.push(result.summary);
      }
    }

    traces.sort((a, b) => {
      const ta = Date.parse(a.recordedAt);
      const tb = Date.parse(b.recordedAt);
      if (Number.isFinite(ta) && Number.isFinite(tb) && tb !== ta) {
        return tb - ta;
      }
      if (b.mtimeMs !== a.mtimeMs) {
        return b.mtimeMs - a.mtimeMs;
      }
      return b.filename.localeCompare(a.filename);
    });

    sendJson(res, 200, {
      ok: true,
      traces,
      count: traces.length,
    });
    return;
  }

  if (method === "GET" && url.pathname.startsWith("/api/admin/traces/")) {
    const tracesDir = ensureTracesDir();
    const rawSegment = url.pathname.slice("/api/admin/traces/".length);
    const resolved = resolveSafeTracePath(tracesDir, rawSegment);
    if (!resolved) {
      sendJson(res, 404, { ok: false, error: "Trace not found" });
      return;
    }

    const summarized = summarizeTraceFile(resolved.filename, resolved.fullPath);
    if (!summarized) {
      sendJson(res, 404, { ok: false, error: "Trace could not be parsed" });
      return;
    }

    const replay = await inspectTraceWithRust(resolved.fullPath);
    const traceFile = `traces/${resolved.filename}`;
    const rawJson = scrubText(JSON.stringify(summarized.scrubbedTrace, null, 2));

    sendJson(res, 200, {
      ok: true,
      filename: resolved.filename,
      traceFile,
      summary: summarized.summary,
      replayCommand: `riksu replay ${traceFile} --signing-key RIKSU_SIGNING_KEY --inspect-only`,
      replayOutput: replay.output,
      replayExitCode: replay.exitCode,
      verifiedSigned: replay.verifiedSigned,
      trace: summarized.scrubbedTrace,
      rawJson,
    });
    return;
  }

  if (method === "POST" && url.pathname === "/api/support") {
    let body: Record<string, unknown>;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { ok: false, blocked: false, error: scrubText(msg) });
      return;
    }

    const message =
      typeof body.message === "string" && body.message.trim().length > 0
        ? body.message.trim()
        : "Where is my order #4821?";
    const maxCost = activeConfig.maxCost;
    const maxSteps = activeConfig.maxSteps;
    const tracesDir = ensureTracesDir();
    const { recorder, budget, runtime } = createRecorderAndRuntime("SupportGuard", maxCost, maxSteps);
    const started = Date.now();

    const policyRefusal = checkSupportPolicy(message);
    if (policyRefusal) {
      const reason = scrubText(policyRefusal);
      recorder.recordRefusal({
        code: "POLICY_REFUSED",
        phase: "taint",
        reason,
      });
      const traceFilename = makeTraceFilename(tracesDir, "support", "policy_refused");
      const traceRel = `traces/${traceFilename}`;
      const tracePath = path.resolve(tracesDir, traceFilename);
      await recorder.saveToFile(tracePath);
      const latencyMs = Date.now() - started;
      traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 403, source: "storefront" });
      sendJson(res, 403, {
        ok: false,
        blocked: true,
        agent: "SupportGuard",
        code: "POLICY_REFUSED",
        reason,
        limits: { maxCost, maxSteps },
        budget: budget.snapshot(),
        latencyMs,
        traceFile: traceRel,
        traceFilename,
      });
      return;
    }

    try {
      const reply = await new SupportGuard(runtime).reply(markUntrusted(message));
      const traceFilename = makeTraceFilename(tracesDir, "support", "pass");
      const traceRel = `traces/${traceFilename}`;
      const tracePath = path.resolve(tracesDir, traceFilename);
      await recorder.saveToFile(tracePath);
      const latencyMs = Date.now() - started;
      traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 200, source: "storefront" });
      sendJson(res, 200, {
        ok: true,
        blocked: false,
        agent: "SupportGuard",
        reply: scrubText(reply),
        limits: { maxCost, maxSteps },
        budget: budget.snapshot(),
        latencyMs,
        traceFile: traceRel,
        traceFilename,
      });
    } catch (err) {
      if (err instanceof BudgetExceededError) {
        const code = err.code;
        const reason = scrubText(err.message);
        recorder.recordRefusal({
          code,
          phase: "budget",
          reason,
        });
        const traceFilename = makeTraceFilename(tracesDir, "support", "budget_refused");
        const traceRel = `traces/${traceFilename}`;
        const tracePath = path.resolve(tracesDir, traceFilename);
        await recorder.saveToFile(tracePath);
        const latencyMs = Date.now() - started;
        traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 429, source: "storefront" });
        sendJson(res, 429, {
          ok: false,
          blocked: true,
          agent: "SupportGuard",
          code,
          reason,
          limits: { maxCost, maxSteps },
          budget: budget.snapshot(),
          latencyMs,
          traceFile: traceRel,
          traceFilename,
        });
      } else if (err instanceof RiksuError) {
        const code = err.code;
        const reason = scrubText(err.message);
        recorder.recordRefusal({
          code,
          phase: "runtime",
          reason,
        });
        const traceFilename = makeTraceFilename(tracesDir, "support", "runtime_refused");
        const traceRel = `traces/${traceFilename}`;
        const tracePath = path.resolve(tracesDir, traceFilename);
        await recorder.saveToFile(tracePath);
        const latencyMs = Date.now() - started;
        traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 502, source: "storefront" });
        sendJson(res, 502, {
          ok: false,
          blocked: false,
          agent: "SupportGuard",
          code,
          reason,
          error: reason,
          limits: { maxCost, maxSteps },
          budget: budget.snapshot(),
          latencyMs,
          traceFile: traceRel,
          traceFilename,
        });
      } else {
        const rawMessage = err instanceof Error ? err.message : String(err);
        sendJson(res, 500, {
          ok: false,
          blocked: false,
          error: scrubText(rawMessage),
          limits: { maxCost, maxSteps },
          latencyMs: Date.now() - started,
        });
      }
    }
    return;
  }

  if (method === "POST" && url.pathname === "/api/budget-halt") {
    let body: Record<string, unknown>;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      sendJson(res, 400, { ok: false, blocked: false, error: scrubText(msg) });
      return;
    }

    const topic =
      typeof body.topic === "string" && body.topic.trim().length > 0
        ? body.topic.trim()
        : "BiteRoute Order #4821 express delivery confirmation";
    const maxCost = activeConfig.maxCost;
    const maxSteps = activeConfig.maxSteps;
    const tracesDir = ensureTracesDir();
    const { recorder, budget, runtime } = createRecorderAndRuntime("BudgetHalt", maxCost, maxSteps);
    const started = Date.now();

    try {
      const output = await new BudgetHalt(runtime).run(markUntrusted(topic));
      const traceFilename = makeTraceFilename(tracesDir, "budget_halt", "pass");
      const traceRel = `traces/${traceFilename}`;
      const tracePath = path.resolve(tracesDir, traceFilename);
      await recorder.saveToFile(tracePath);
      const latencyMs = Date.now() - started;
      traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 200, source: "admin" });
      const replay = await inspectTraceWithRust(tracePath);
      sendJson(res, 200, {
        ok: true,
        blocked: false,
        agent: "BudgetHalt",
        output: scrubText(output),
        limits: { maxCost, maxSteps },
        budget: budget.snapshot(),
        latencyMs,
        traceFile: traceRel,
        traceFilename,
        replayOutput: replay.output,
        verifiedSigned: replay.verifiedSigned,
      });
    } catch (err) {
      if (err instanceof BudgetExceededError) {
        const code = err.code;
        const reason = scrubText(err.message);
        recorder.recordRefusal({
          code,
          phase: "budget",
          reason,
        });
        const traceFilename = makeTraceFilename(tracesDir, "budget_halt", "budget_refused");
        const traceRel = `traces/${traceFilename}`;
        const tracePath = path.resolve(tracesDir, traceFilename);
        await recorder.saveToFile(tracePath);
        const latencyMs = Date.now() - started;
        traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 429, source: "admin" });
        const replay = await inspectTraceWithRust(tracePath);
        sendJson(res, 429, {
          ok: false,
          blocked: true,
          agent: "BudgetHalt",
          code,
          reason,
          limits: { maxCost, maxSteps },
          budget: budget.snapshot(),
          latencyMs,
          traceFile: traceRel,
          traceFilename,
          replayOutput: replay.output,
          verifiedSigned: replay.verifiedSigned,
        });
      } else if (err instanceof RiksuError) {
        const code = err.code;
        const reason = scrubText(err.message);
        recorder.recordRefusal({
          code,
          phase: "runtime",
          reason,
        });
        const traceFilename = makeTraceFilename(tracesDir, "budget_halt", "runtime_refused");
        const traceRel = `traces/${traceFilename}`;
        const tracePath = path.resolve(tracesDir, traceFilename);
        await recorder.saveToFile(tracePath);
        const latencyMs = Date.now() - started;
        traceRunMeta.set(traceFilename, { latencyMs, httpStatus: 502, source: "admin" });
        const replay = await inspectTraceWithRust(tracePath);
        sendJson(res, 502, {
          ok: false,
          blocked: false,
          agent: "BudgetHalt",
          code,
          reason,
          error: reason,
          limits: { maxCost, maxSteps },
          budget: budget.snapshot(),
          latencyMs,
          traceFile: traceRel,
          traceFilename,
          replayOutput: replay.output,
          verifiedSigned: replay.verifiedSigned,
        });
      } else {
        const rawMessage = err instanceof Error ? err.message : String(err);
        sendJson(res, 500, {
          ok: false,
          blocked: false,
          error: scrubText(rawMessage),
          limits: { maxCost, maxSteps },
          latencyMs: Date.now() - started,
        });
      }
    }
    return;
  }

  sendJson(res, 404, { ok: false, error: "Not found" });
});

const port = Number(process.env.PORT ?? 3456);
server.listen(port, "127.0.0.1", () => {
  console.log(
    `BiteRoute Storefront: http://localhost:${port} | Operator Console: http://localhost:${port}/admin`,
  );
});
