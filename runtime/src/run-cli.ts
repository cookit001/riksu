import dns from "node:dns";
import { lstatSync, realpathSync } from "node:fs";
import { access, open, readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { approvals } from "./approval.js";
import { BudgetGuard } from "./budget.js";
import { McpToolError, RiksuError } from "./errors.js";
import { MockLlmProvider, type LlmProvider } from "./llm.js";
import {
  FORBIDDEN_MCP_HEADERS,
  HTTP_HEADER_NAME_RE,
  extractSensitiveHeaderValues,
  loadMcpLockfile,
  scrubSecretStrings,
  scrubSecretsDeep,
  type McpLockfile,
} from "./mcp.js";
import { providers } from "./providers.js";
import { RiksuRuntime } from "./runtime.js";
import { createSecret, markUntrusted, safeJsonParse } from "./security.js";
import { TraceRecorder, type RefusalPhase } from "./trace.js";

export interface ManifestParam {
  name: string;
  type: string;
  untrusted?: boolean;
  secret?: boolean;
}

export interface ManifestMethod {
  name: string;
  params: ManifestParam[];
  return_type: string;
}

export interface ManifestAgent {
  name: string;
  model: string;
  modelRoute?: Array<{ tier: "local" | "cloud" | "frontier"; model: string }>;
  budget?: { max_cost: number; max_steps: number };
  methods: ManifestMethod[];
}

export interface AgentManifest {
  schemaVersion: string;
  source?: string;
  sourceSha256?: string;
  agents: ManifestAgent[];
}

interface CliArgs {
  agentPath: string;
  agentClass?: string;
  methodName?: string;
  rawArgs?: unknown;
  hasInlineArgs: boolean;
  argsFile?: string;
  mock: boolean;
  mockMcp: boolean;
  mcpHeaders: string[];
  tracePath?: string;
  signingKeyEnv?: string;
  allowOutsideWorkspace: boolean;
  lockfilePath?: string;
  manifestPath?: string;
  sourceDir?: string;
}

export const MAX_ARGS_FILE_BYTES = 1_048_576; // 1 MiB

const FORBIDDEN_HEADER_CTRL_RE = /[\x00-\x08\x0a-\x1f\x7f]/;

/**
 * Loads JSON object arguments from disk (enforcing regular-file check, size cap,
 * and stripping UTF-8 BOM if present).
 */
export async function loadArgsFile(filePath: string): Promise<Record<string, unknown>> {
  let info;
  try {
    info = await stat(filePath);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new RiksuError("INVALID_CLI_ARGS", `Failed to read --args-file "${filePath}": ${msg}`, err);
  }

  if (!info.isFile()) {
    throw new RiksuError("INVALID_CLI_ARGS", `--args-file "${filePath}" must be a regular file`);
  }
  if (info.size > MAX_ARGS_FILE_BYTES) {
    throw new RiksuError(
      "INVALID_CLI_ARGS",
      `--args-file "${filePath}" exceeds maximum size of ${MAX_ARGS_FILE_BYTES} bytes`,
    );
  }

  let buf: Buffer;
  let handle;
  try {
    handle = await open(filePath, "r");
    const scratch = Buffer.allocUnsafe(MAX_ARGS_FILE_BYTES + 1);
    let total = 0;
    while (total < scratch.length) {
      const { bytesRead } = await handle.read(scratch, total, scratch.length - total, null);
      if (bytesRead === 0) {
        break;
      }
      total += bytesRead;
    }
    if (total > MAX_ARGS_FILE_BYTES) {
      throw new RiksuError(
        "INVALID_CLI_ARGS",
        `--args-file "${filePath}" exceeds maximum size of ${MAX_ARGS_FILE_BYTES} bytes`,
      );
    }
    buf = scratch.subarray(0, total);
  } catch (err) {
    if (err instanceof RiksuError) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new RiksuError("INVALID_CLI_ARGS", `Failed to read --args-file "${filePath}": ${msg}`, err);
  } finally {
    await handle?.close();
  }

  const raw = buf.toString("utf8");
  const clean = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  let parsed: unknown;
  try {
    parsed = safeJsonParse(clean);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new RiksuError("INVALID_CLI_ARGS", `Invalid JSON in --args-file "${filePath}": ${msg}`, err);
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new RiksuError(
      "INVALID_CLI_ARGS",
      `--args-file "${filePath}" must contain a JSON object at top level`,
    );
  }

  return parsed as Record<string, unknown>;
}

/**
 * Parses repeatable `--mcp-header <Name:Value>` flags, returning both the normalized
 * header map and any expanded/sensitive secret strings for redaction.
 */
export function parseMcpHeadersWithSecrets(
  rawHeaders: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): { headers: Record<string, string>; expandedSecrets: string[] } {
  const out: Record<string, string> = {};
  const keyMap = new Map<string, string>();
  const rawSecrets: string[] = [];

  for (const entry of rawHeaders) {
    if (entry.includes("\r") || entry.includes("\n")) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        "--mcp-header must not contain CR or LF characters",
      );
    }
    if (FORBIDDEN_HEADER_CTRL_RE.test(entry)) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        "--mcp-header must not contain NUL or control characters",
      );
    }

    const colonIdx = entry.indexOf(":");
    if (colonIdx < 0) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        "Invalid --mcp-header format; expected Name:Value",
      );
    }

    const name = entry.slice(0, colonIdx).trim();
    if (!name || !HTTP_HEADER_NAME_RE.test(name)) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        "Invalid HTTP header name in --mcp-header; header names must be valid RFC 7230 tokens",
      );
    }
    const lowerName = name.toLowerCase();
    if (FORBIDDEN_MCP_HEADERS.has(lowerName)) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        `Header "${name}" cannot be overridden via --mcp-header`,
      );
    }

    const rawValue = entry.slice(colonIdx + 1).trim();
    let expandedValue = "";
    let usedEnvExpansion = false;
    let cursor = 0;

    while (cursor < rawValue.length) {
      const refIdx = rawValue.indexOf("$env:", cursor);
      if (refIdx < 0) {
        expandedValue += rawValue.slice(cursor);
        break;
      }

      expandedValue += rawValue.slice(cursor, refIdx);
      const afterPrefix = rawValue.slice(refIdx + 5);
      const match = /^([A-Za-z_][A-Za-z0-9_]*)/.exec(afterPrefix);
      if (!match || !match[1]) {
        throw new RiksuError(
          "INVALID_MCP_HEADER_ENV_REF",
          `Invalid empty or malformed $env: reference in --mcp-header "${name}"`,
        );
      }

      const varName = match[1];
      const envVal = env[varName];
      if (envVal === undefined) {
        throw new RiksuError(
          "UNSET_MCP_HEADER_ENV_VAR",
          `--mcp-header "${name}" references unset environment variable "${varName}"`,
        );
      }

      usedEnvExpansion = true;
      expandedValue += envVal;
      cursor = refIdx + 5 + varName.length;
    }

    if (expandedValue.includes("\r") || expandedValue.includes("\n")) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        `Expanded value for --mcp-header "${name}" contains forbidden CR or LF characters`,
      );
    }
    if (FORBIDDEN_HEADER_CTRL_RE.test(expandedValue)) {
      throw new RiksuError(
        "INVALID_MCP_HEADER",
        `Expanded value for --mcp-header "${name}" contains forbidden control characters`,
      );
    }

    const prevKey = keyMap.get(lowerName);
    if (prevKey && prevKey !== name) {
      delete out[prevKey];
    }
    keyMap.set(lowerName, name);
    out[name] = expandedValue;

    if (usedEnvExpansion) {
      rawSecrets.push(expandedValue);
    }
  }

  return {
    headers: out,
    expandedSecrets: extractSensitiveHeaderValues(out, rawSecrets),
  };
}

/**
 * Parses repeatable `--mcp-header <Name:Value>` flags, validating HTTP header names,
 * rejecting CR/LF injection, and expanding `$env:VAR` references without leaking values.
 */
export function parseMcpHeaders(
  rawHeaders: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): Record<string, string> {
  return parseMcpHeadersWithSecrets(rawHeaders, env).headers;
}

/**
 * Auto-loads `.env` from `cwd` (stripping CRLF and surrounding quotes)
 * without ever overwriting existing `process.env` entries.
 */
export async function loadDotEnv(
  cwd = process.cwd(),
  env: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  const envPath = path.join(cwd, ".env");
  let content: string;
  try {
    content = await readFile(envPath, "utf8");
  } catch (err) {
    if (typeof err === "object" && err !== null && "code" in err && (err as { code?: unknown }).code === "ENOENT") {
      return;
    }
    throw err;
  }

  for (const rawLine of content.split(/\r?\n/)) {
    let line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    if (line.startsWith("export ")) {
      line = line.slice(7).trimStart();
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = line.slice(0, eqIdx).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) {
      continue;
    }
    if (env[key] !== undefined) {
      continue;
    }
    let val = line.slice(eqIdx + 1).trim();
    if (
      val.length >= 2 &&
      ((val.startsWith("\"") && val.endsWith("\"")) || (val.startsWith("'") && val.endsWith("'")))
    ) {
      val = val.slice(1, -1);
    }
    env[key] = val;
  }
}

/**
 * Resolves compiled method arguments from `--args` (named object or positional array),
 * auto-branding `untrusted: true` params with `markUntrusted(...)`, and applying
 * `$env:VAR` / `RIKSU_ARG_<UPPER_PARAM>` secret hygiene strictly to `secret: true` params.
 */
export function resolveMethodArgs(
  params: readonly ManifestParam[],
  rawArgs: unknown,
  env: NodeJS.ProcessEnv = process.env,
  warn: (message: string) => void = (msg) => console.error(msg),
): unknown[] {
  if (rawArgs !== undefined && (rawArgs === null || typeof rawArgs !== "object")) {
    throw new RiksuError("INVALID_CLI_ARGS", "--args must be a JSON object or JSON array");
  }
  const parsedArgs = rawArgs === undefined ? {} : rawArgs;

  if (params.length === 0) {
    return Array.isArray(parsedArgs) ? parsedArgs : [];
  }

  const isArr = Array.isArray(parsedArgs);
  const obj = isArr ? undefined : (parsedArgs as Record<string, unknown>);

  return params.map((param, idx) => {
    const hasExplicit = isArr
      ? idx < parsedArgs.length && parsedArgs[idx] !== undefined
      : Object.prototype.hasOwnProperty.call(obj, param.name) && obj?.[param.name] !== undefined;
    let val: unknown = isArr ? parsedArgs[idx] : obj?.[param.name];

    if (param.secret === true) {
      if (!hasExplicit) {
        const envKey = `RIKSU_ARG_${param.name.toUpperCase()}`;
        const envVal = env[envKey];
        if (envVal === undefined) {
          throw new RiksuError(
            "MISSING_SECRET_ARG",
            `Secret parameter "${param.name}" was omitted from --args and ${envKey} is not set`,
          );
        }
        val = createSecret(envVal);
      } else if (typeof val === "string" && val.startsWith("$env:")) {
        const varName = val.slice(5).trim();
        if (!varName) {
          throw new RiksuError(
            "INVALID_SECRET_ENV_REF",
            `Invalid empty $env: reference for secret parameter "${param.name}"`,
          );
        }
        const envVal = env[varName];
        if (envVal === undefined) {
          throw new RiksuError(
            "UNSET_SECRET_ENV_VAR",
            `Secret parameter "${param.name}" references unset environment variable "${varName}"`,
          );
        }
        val = createSecret(envVal);
      } else {
        warn(
          `warning: secret parameter "${param.name}" was passed as a raw literal in --args; prefer "$env:VAR_NAME" or RIKSU_ARG_${param.name.toUpperCase()}`,
        );
        val = createSecret(val);
      }

      return param.untrusted === true ? markUntrusted(val) : val;
    }

    if (!hasExplicit) {
      throw new RiksuError(
        "MISSING_METHOD_ARG",
        `Missing required argument "${param.name}" in --args`,
      );
    }

    if (param.untrusted === true) {
      return markUntrusted(val);
    }

    return val;
  });
}

function parseCliArgs(argv: string[]): CliArgs {
  const agentPath = argv[0];
  if (!agentPath) {
    throw new Error(
      "Usage: run-cli <agent.js> [--agent <ClassName>] [--fn <method>] [--args <json> | --args-file <path.json>] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--record <out.rktrace>] [--lock <riksu.lock>] [--manifest <agent.json>] [--source-dir <dir>]",
    );
  }

  let agentClass: string | undefined;
  let methodName: string | undefined;
  let rawArgs: unknown = undefined;
  let hasInlineArgs = false;
  let argsFile: string | undefined;
  let mock = false;
  let mockMcp = false;
  const mcpHeaders: string[] = [];
  let tracePath: string | undefined;
  let signingKeyEnv: string | undefined;
  let allowOutsideWorkspace = false;
  let lockfilePath: string | undefined;
  let manifestPath: string | undefined;
  let sourceDir: string | undefined;

  for (let i = 1; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--agent") {
      agentClass = argv[++i];
    } else if (flag === "--fn" || flag === "--method") {
      methodName = argv[++i];
    } else if (flag === "--args") {
      const raw = argv[++i];
      if (raw === undefined) {
        throw new RiksuError("INVALID_CLI_ARGS", "--args requires a JSON payload");
      }
      hasInlineArgs = true;
      rawArgs = safeJsonParse(raw);
    } else if (flag === "--args-file") {
      const fileArg = argv[++i];
      if (!fileArg) {
        throw new RiksuError("INVALID_CLI_ARGS", "--args-file requires a JSON file path");
      }
      if (argsFile !== undefined) {
        throw new RiksuError("INVALID_CLI_ARGS", "--args-file cannot be specified more than once");
      }
      argsFile = fileArg;
    } else if (flag === "--mock") {
      mock = true;
    } else if (flag === "--mock-mcp") {
      mockMcp = true;
    } else if (flag === "--mcp-header") {
      const headerArg = argv[++i];
      if (headerArg === undefined) {
        throw new RiksuError("INVALID_MCP_HEADER", "--mcp-header requires a Name:Value argument");
      }
      mcpHeaders.push(headerArg);
    } else if (flag === "--record" || flag === "--trace") {
      tracePath = argv[++i];
      if (!tracePath) {
        throw new RiksuError("INVALID_CLI_ARGS", `${flag} requires an output path`);
      }
    } else if (flag === "--signing-key") {
      const envVar = argv[++i];
      if (!envVar) {
        throw new RiksuError("INVALID_CLI_ARGS", "--signing-key requires an environment variable name");
      }
      signingKeyEnv = envVar;
    } else if (flag === "--allow-outside-workspace") {
      allowOutsideWorkspace = true;
    } else if (flag === "--lock" || flag === "--lockfile") {
      lockfilePath = argv[++i];
    } else if (flag === "--manifest") {
      manifestPath = argv[++i];
    } else if (flag === "--source-dir") {
      sourceDir = argv[++i];
    } else {
      throw new Error(`Unknown flag: ${flag}`);
    }
  }

  if (hasInlineArgs && argsFile !== undefined) {
    throw new RiksuError("INVALID_CLI_ARGS", "--args and --args-file are mutually exclusive");
  }
  if (signingKeyEnv !== undefined && tracePath === undefined) {
    throw new RiksuError("INVALID_CLI_ARGS", "--signing-key requires --record");
  }

  return {
    agentPath,
    agentClass,
    methodName,
    rawArgs,
    hasInlineArgs,
    argsFile,
    mock,
    mockMcp,
    mcpHeaders,
    tracePath,
    signingKeyEnv,
    allowOutsideWorkspace,
    lockfilePath,
    manifestPath,
    sourceDir,
  };
}

type AgentConstructor = new (runtime?: RiksuRuntime) => Record<string, unknown>;

function findAgentClass(
  mod: Record<string, unknown>,
  preferredName?: string,
): { name: string; Ctor: AgentConstructor } {
  if (preferredName) {
    const candidate = Object.prototype.hasOwnProperty.call(mod, preferredName)
      ? mod[preferredName]
      : undefined;
    if (typeof candidate === "function") {
      return { name: preferredName, Ctor: candidate as AgentConstructor };
    }
    throw new Error(`Agent class "${preferredName}" not exported from module`);
  }

  for (const [name, value] of Object.entries(mod)) {
    if (typeof value === "function" && /^[A-Z]/.test(name) && !name.endsWith("Schema")) {
      return { name, Ctor: value as AgentConstructor };
    }
  }
  throw new Error("No exported Agent class found in compiled module");
}

export function findMethodName(instance: Record<string, unknown>, preferred?: string): string {
  const proto = Object.getPrototypeOf(instance) as Record<string, unknown> | null;
  if (preferred !== undefined) {
    if (
      preferred !== "constructor" &&
      proto !== null &&
      Object.prototype.hasOwnProperty.call(proto, preferred) &&
      typeof proto[preferred] === "function"
    ) {
      return preferred;
    }
    throw new Error(`Method "${preferred}" does not exist on agent instance`);
  }

  if (proto) {
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (name !== "constructor" && typeof proto[name] === "function") {
        return name;
      }
    }
  }
  throw new Error("No callable methods found on agent instance");
}

async function fileExists(target: string): Promise<boolean> {
  try {
    await access(target);
    return true;
  } catch {
    return false;
  }
}

async function discoverLockfile(
  explicitPath: string | undefined,
  agentDir: string,
  sourceDir?: string,
): Promise<McpLockfile | undefined> {
  if (explicitPath) {
    return loadMcpLockfile(explicitPath);
  }
  const candidates: string[] = [];
  if (sourceDir) {
    candidates.push(path.join(sourceDir, "riksu.lock"));
  }
  candidates.push(path.join(agentDir, "riksu.lock"));
  candidates.push(path.resolve(process.cwd(), "riksu.lock"));

  const seen = new Set<string>();
  for (const candidate of candidates) {
    const resolved = path.resolve(candidate);
    if (seen.has(resolved)) {
      continue;
    }
    seen.add(resolved);
    if (await fileExists(resolved)) {
      return loadMcpLockfile(resolved);
    }
  }
  return undefined;
}

async function loadManifest(
  explicitPath: string | undefined,
  agentDir: string,
): Promise<AgentManifest | undefined> {
  const target = explicitPath ?? path.join(agentDir, "agent.json");
  if (!(await fileExists(target))) {
    return undefined;
  }
  const raw = await readFile(target, "utf8");
  return safeJsonParse(raw) as AgentManifest;
}

const RESERVED_WINDOWS_DEVICES = new Set([
  "CON",
  "PRN",
  "AUX",
  "NUL",
  "COM1",
  "COM2",
  "COM3",
  "COM4",
  "COM5",
  "COM6",
  "COM7",
  "COM8",
  "COM9",
  "LPT1",
  "LPT2",
  "LPT3",
  "LPT4",
  "LPT5",
  "LPT6",
  "LPT7",
  "LPT8",
  "LPT9",
]);

function stripWindowsVerbatimPrefix(p: string): string {
  if (p.startsWith("\\\\?\\UNC\\")) {
    return `\\\\${p.slice(8)}`;
  }
  if (p.startsWith("\\\\?\\")) {
    return p.slice(4);
  }
  return p;
}

function containmentError(message: string): RiksuError {
  return new RiksuError(
    "WORKSPACE_CONTAINMENT_VIOLATION",
    `${message} (pass --allow-outside-workspace to explicitly permit writes outside the current workspace)`,
  );
}

function validateRawWritePath(raw: string, platform: NodeJS.Platform): void {
  if (!raw) {
    throw new RiksuError("WORKSPACE_CONTAINMENT_VIOLATION", "Output path must not be empty");
  }
  if (raw.includes("\0")) {
    throw containmentError(`Output path "${raw}" contains forbidden NUL byte`);
  }
  // Never strip `\\?\` from raw user input; reject device/UNC prefixes (incl. mixed-slash `\/`, `/\`, `\??\`) before stat/realpath.
  if (/^[\\/]{2}/.test(raw) || /^[\\/]\?\?[\\/]/.test(raw)) {
    throw containmentError(
      `Refusing device or UNC output path "${raw}" before filesystem resolution`,
    );
  }

  if (platform === "win32") {
    let rest = raw;
    if (/^[A-Za-z]:/.test(raw)) {
      if (raw.length === 2 || (raw[2] !== "/" && raw[2] !== "\\")) {
        throw containmentError(`Refusing drive-relative Windows output path "${raw}"`);
      }
      rest = raw.slice(3);
    } else if (raw.startsWith("/") || raw.startsWith("\\")) {
      throw containmentError(`Refusing drive-relative root Windows output path "${raw}"`);
    }
    for (const seg of rest.split(/[\\/]/)) {
      if (!seg || seg === "." || seg === "..") {
        continue;
      }
      if (seg.includes(":")) {
        throw containmentError(
          `Refusing output path "${raw}" containing NTFS alternate data stream or colon in segment "${seg}"`,
        );
      }
      if (seg.endsWith(".") || seg.endsWith(" ")) {
        throw containmentError(
          `Refusing output path "${raw}" with trailing dot or space in segment "${seg}"`,
        );
      }
      const stem = (seg.split(".")[0] ?? seg).replace(/[ .]+$/, "").toUpperCase();
      if (RESERVED_WINDOWS_DEVICES.has(stem)) {
        throw containmentError(
          `Refusing reserved Windows device name "${seg}" in output path "${raw}"`,
        );
      }
    }
  }
}

function splitPathParts(target: string, platform: NodeJS.Platform): {
  root: string | null;
  segments: string[];
} {
  if (platform === "win32") {
    const driveMatch = /^([A-Za-z]:[\\/])(.*)$/.exec(target);
    if (driveMatch) {
      const root = driveMatch[1] ?? "";
      const rest = driveMatch[2] ?? "";
      return { root, segments: rest.split(/[\\/]/).filter((s) => s.length > 0) };
    }
    if (target.startsWith("/") || target.startsWith("\\")) {
      const root = target[0] ?? "\\";
      return { root, segments: target.slice(1).split(/[\\/]/).filter((s) => s.length > 0) };
    }
    return { root: null, segments: target.split(/[\\/]/).filter((s) => s.length > 0) };
  }

  if (target.startsWith("/")) {
    return { root: "/", segments: target.slice(1).split("/").filter((s) => s.length > 0) };
  }
  return { root: null, segments: target.split("/").filter((s) => s.length > 0) };
}

function normalizeCmpSegment(seg: string, platform: NodeJS.Platform): string {
  return platform === "win32" ? seg.replace(/\\/g, "/").toLowerCase() : seg;
}

function isWithinRoot(candidate: string, rootCanon: string, platform: NodeJS.Platform): boolean {
  const rootParts = splitPathParts(rootCanon, platform);
  const candParts = splitPathParts(candidate, platform);
  const rRoot = rootParts.root ? normalizeCmpSegment(rootParts.root, platform) : "";
  const cRoot = candParts.root ? normalizeCmpSegment(candParts.root, platform) : "";
  if (rRoot !== cRoot) {
    return false;
  }
  if (candParts.segments.length < rootParts.segments.length) {
    return false;
  }
  for (let i = 0; i < rootParts.segments.length; i += 1) {
    if (
      normalizeCmpSegment(rootParts.segments[i] ?? "", platform) !==
      normalizeCmpSegment(candParts.segments[i] ?? "", platform)
    ) {
      return false;
    }
  }
  return true;
}

function getErrCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null && "code" in err) {
    const code = (err as { code?: unknown }).code;
    return typeof code === "string" ? code : undefined;
  }
  return undefined;
}

function canonicalRealpath(target: string): string {
  return stripWindowsVerbatimPrefix(realpathSync.native(target));
}

/**
 * Resolves a CLI write target against `workspaceRoot` and enforces containment
 * unless `allowOutside` is explicitly true. Walks left-to-right calling
 * `lstatSync` before `realpathSync.native` (never upfront `path.resolve()`),
 * rejecting dangling symlinks, existing external file symlinks, `..` in
 * uncreated suffixes, and Windows UNC/device/ADS/reserved-name paths.
 */
export function resolveWorkspaceWritePath(
  targetPath: string,
  workspaceRoot = process.cwd(),
  allowOutside = false,
  platform: NodeJS.Platform = process.platform,
): string {
  if (!allowOutside) {
    validateRawWritePath(targetPath, platform);
  } else if (!targetPath) {
    throw new RiksuError("WORKSPACE_CONTAINMENT_VIOLATION", "Output path must not be empty");
  }

  let rootCanon: string;
  try {
    rootCanon = canonicalRealpath(workspaceRoot);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new RiksuError(
      "WORKSPACE_CONTAINMENT_VIOLATION",
      `Failed to canonicalize workspace root "${workspaceRoot}": ${msg}`,
    );
  }

  const parsed = splitPathParts(targetPath, platform);
  let cur: string;
  if (parsed.root !== null) {
    try {
      cur = canonicalRealpath(parsed.root);
    } catch (err) {
      if (allowOutside) {
        return path.resolve(targetPath);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw containmentError(`Refusing unresolvable root path "${targetPath}": ${msg}`);
    }
  } else {
    cur = rootCanon;
  }

  let suffixStart = parsed.segments.length;
  for (let i = 0; i < parsed.segments.length; i += 1) {
    const seg = parsed.segments[i] ?? "";
    if (seg === ".") {
      continue;
    }
    if (seg === "..") {
      try {
        cur = canonicalRealpath(path.join(cur, ".."));
      } catch (err) {
        if (!allowOutside) {
          const msg = err instanceof Error ? err.message : String(err);
          throw containmentError(`Refusing to traverse parent directory in "${targetPath}": ${msg}`);
        }
        suffixStart = i;
        break;
      }
      continue;
    }

    const next = path.join(cur, seg);
    let lst;
    try {
      lst = lstatSync(next);
    } catch (err) {
      const code = getErrCode(err);
      if (code === "ENOENT") {
        suffixStart = i;
        break;
      }
      if (!allowOutside) {
        const msg = err instanceof Error ? err.message : String(err);
        throw containmentError(`Refusing to write to "${targetPath}": failed to inspect "${next}": ${msg}`);
      }
      suffixStart = i;
      break;
    }

    try {
      cur = canonicalRealpath(next);
    } catch (err) {
      const code = getErrCode(err);
      if (!allowOutside) {
        if (lst.isSymbolicLink() && code === "ENOENT") {
          throw containmentError(`Refusing to write through dangling symlink "${targetPath}"`);
        }
        const msg = err instanceof Error ? err.message : String(err);
        throw containmentError(
          `Refusing to write to "${targetPath}": failed to resolve "${next}": ${msg}`,
        );
      }
      suffixStart = i;
      break;
    }
  }

  const suffix = parsed.segments.slice(suffixStart);
  if (allowOutside) {
    return path.resolve(cur, ...suffix);
  }

  let resolved = cur;
  for (const seg of suffix) {
    if (seg === ".") {
      continue;
    }
    if (seg === "..") {
      throw containmentError(
        `Output path "${targetPath}" contains ".." traversal in non-existent path suffix`,
      );
    }
    resolved = path.join(resolved, seg);
  }

  if (!isWithinRoot(resolved, rootCanon, platform)) {
    throw containmentError(
      `Refusing to write outside workspace "${rootCanon}": "${targetPath}" resolves to "${resolved}"`,
    );
  }

  return resolved;
}

function safeRealpath(target: string): string {
  try {
    return realpathSync(target);
  } catch {
    return path.resolve(target);
  }
}

function normalizeComparePath(target: string): string {
  return process.platform === "win32" ? target.toLowerCase() : target;
}

let activeRedactedSecrets: string[] = [];

const REFUSAL_CODE_PHASE_MAP = new Map<string, RefusalPhase>([
  // mcp
  ["MCP_LOCKFILE_MISMATCH", "mcp"],
  ["MCP_TOOL_NOT_ALLOWED", "mcp"],
  ["MCP_INPUT_VALIDATION_FAILED", "mcp"],
  ["MCP_OUTPUT_VALIDATION_FAILED", "mcp"],
  ["INVALID_LOCKFILE", "mcp"],
  ["INVALID_MCP_HEADER", "mcp"],
  // budget
  ["BUDGET_COST_EXCEEDED", "budget"],
  ["BUDGET_STEPS_EXCEEDED", "budget"],
  ["INVALID_BUDGET_USAGE", "budget"],
  ["INVALID_BUDGET", "budget"],
  // taint
  ["UNTRUSTED_ARG_IN_PRIVILEGED_SINK", "taint"],
  ["UNTRUSTED_DATA_COERCION_ERROR", "taint"],
  ["SANITIZATION_FAILED", "taint"],
  ["INVALID_SANITIZER", "taint"],
  ["FORBIDDEN_FIELD_ACCESS", "taint"],
  // secret
  ["SECRET_EXFILTRATION_BLOCKED", "secret"],
  ["SECRET_SANITIZE_FORBIDDEN", "secret"],
  // approval
  ["APPROVAL_REJECTED", "approval"],
  ["APPROVAL_PENDING", "approval"],
  ["INSECURE_WEBHOOK_URL", "approval"],
  ["INVALID_WEBHOOK_URL", "approval"],
  ["WEBHOOK_REPLAY_DETECTED", "approval"],
  ["WEBHOOK_REPLAY_STORE_FULL", "approval"],
  ["WEBHOOK_SIGNATURE_INVALID", "approval"],
  ["WEBHOOK_TIMESTAMP_EXPIRED", "approval"],
  ["WEBHOOK_TIMESTAMP_FUTURE", "approval"],
  ["WEBHOOK_TIMESTAMP_INVALID", "approval"],
  ["WEBHOOK_HEADER_INVALID", "approval"],
  ["WEBHOOK_SECRET_REQUIRED", "approval"],
  ["WEBHOOK_PAYLOAD_INVALID", "approval"],
  ["WEBHOOK_CONFIG_INVALID", "approval"],
  ["INVALID_CHECKPOINT_ID", "approval"],
  ["CHECKPOINT_NOT_FOUND", "approval"],
  ["CHECKPOINT_ALREADY_RESOLVED", "approval"],
  // network
  ["RESPONSE_TOO_LARGE", "network"],
  ["HTTP_REDIRECT_BLOCKED", "network"],
  ["PROVIDER_HTTP_ERROR", "network"],
  // validation
  ["JSON_MAX_DEPTH_EXCEEDED", "validation"],
  ["DUPLICATE_JSON_KEY", "validation"],
  ["FORBIDDEN_JSON_KEY", "validation"],
  ["SCHEMA_VALIDATION_FAILED", "validation"],
]);

function hasCauseCode(err: unknown, code: string): boolean {
  const seen = new Set<unknown>();
  let current: unknown = err;
  while (current !== undefined && current !== null && !seen.has(current)) {
    seen.add(current);
    if (current instanceof RiksuError && current.code === code) {
      return true;
    }
    if (typeof current === "object" && "cause" in current) {
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

function hasRedirectMessage(err: unknown): boolean {
  const seen = new Set<unknown>();
  let current: unknown = err;
  while (current !== undefined && current !== null && !seen.has(current)) {
    seen.add(current);
    if (current instanceof Error) {
      if (/redirect/i.test(current.message)) {
        return true;
      }
      current = (current as { cause?: unknown }).cause;
    } else if (typeof current === "string") {
      return /redirect/i.test(current);
    } else if (typeof current === "object" && "cause" in current) {
      current = (current as { cause?: unknown }).cause;
    } else {
      break;
    }
  }
  return false;
}

/**
 * Maps any fail-closed runtime security or policy error thrown during agent execution
 * to a closed `RefusalPhase` entry suitable for `TraceRecorder.recordRefusal()`.
 */
export function classifyRefusalError(
  err: unknown,
): { code: string; phase: RefusalPhase; reason: string; tool?: string } | null {
  const tool = err instanceof McpToolError && err.toolName ? err.toolName : undefined;
  const rawMessage = err instanceof Error ? err.message : String(err);

  if (err instanceof RiksuError) {
    if (err.code === "MCP_TOOL_EXECUTION_FAILED") {
      if (hasCauseCode(err, "RESPONSE_TOO_LARGE") || /exceeded maximum allowed size/i.test(rawMessage)) {
        return { code: "RESPONSE_TOO_LARGE", phase: "network", reason: rawMessage, ...(tool ? { tool } : {}) };
      }
      if (hasCauseCode(err, "DUPLICATE_JSON_KEY")) {
        return { code: "DUPLICATE_JSON_KEY", phase: "validation", reason: rawMessage, ...(tool ? { tool } : {}) };
      }
      if (hasCauseCode(err, "FORBIDDEN_JSON_KEY")) {
        return { code: "FORBIDDEN_JSON_KEY", phase: "validation", reason: rawMessage, ...(tool ? { tool } : {}) };
      }
      if (hasCauseCode(err, "JSON_MAX_DEPTH_EXCEEDED")) {
        return { code: "JSON_MAX_DEPTH_EXCEEDED", phase: "validation", reason: rawMessage, ...(tool ? { tool } : {}) };
      }
      if (hasRedirectMessage(err)) {
        return { code: "HTTP_REDIRECT_BLOCKED", phase: "network", reason: rawMessage, ...(tool ? { tool } : {}) };
      }
      return { code: err.code, phase: "mcp", reason: rawMessage, ...(tool ? { tool } : {}) };
    }
    if (err.code === "PROVIDER_HTTP_ERROR" && hasRedirectMessage(err)) {
      return { code: "HTTP_REDIRECT_BLOCKED", phase: "network", reason: rawMessage, ...(tool ? { tool } : {}) };
    }
    const phase = REFUSAL_CODE_PHASE_MAP.get(err.code) ?? "runtime";
    return { code: err.code, phase, reason: rawMessage, ...(tool ? { tool } : {}) };
  }

  if (err instanceof Error && hasRedirectMessage(err)) {
    return { code: "HTTP_REDIRECT_BLOCKED", phase: "network", reason: rawMessage };
  }

  return null;
}

async function main(): Promise<void> {
  try {
    dns.setDefaultResultOrder("ipv4first");
  } catch {
    // Ignore on platforms/runtimes where setDefaultResultOrder is unavailable
  }
  await loadDotEnv();
  const cli = parseCliArgs(process.argv.slice(2));
  const resolvedTracePath = cli.tracePath
    ? resolveWorkspaceWritePath(cli.tracePath, process.cwd(), cli.allowOutsideWorkspace)
    : undefined;
  const rawArgs = cli.argsFile ? await loadArgsFile(cli.argsFile) : cli.rawArgs;
  const { headers: mcpHeaders, expandedSecrets } = parseMcpHeadersWithSecrets(
    cli.mcpHeaders,
    process.env,
  );
  let traceSigningKey: string | undefined;
  if (cli.signingKeyEnv) {
    const envVal = process.env[cli.signingKeyEnv];
    if (typeof envVal !== "string" || envVal.length === 0) {
      throw new RiksuError(
        "INVALID_SIGNING_KEY",
        `Signing key environment variable "${cli.signingKeyEnv}" is unset or empty`,
      );
    }
    traceSigningKey = envVal;
  }
  activeRedactedSecrets = traceSigningKey
    ? [...expandedSecrets, traceSigningKey]
    : expandedSecrets;
  const absPath = safeRealpath(cli.agentPath);
  const agentDir = path.dirname(absPath);

  const mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;
  const { name: agentName, Ctor } = findAgentClass(mod, cli.agentClass);

  const manifest = await loadManifest(cli.manifestPath, agentDir);
  const agentMeta =
    manifest?.agents.find((a) => a.name === agentName) ?? manifest?.agents[0];

  const lockfile = await discoverLockfile(cli.lockfilePath, agentDir, cli.sourceDir);
  const budget = agentMeta?.budget
    ? new BudgetGuard(agentMeta.budget.max_cost, agentMeta.budget.max_steps)
    : new BudgetGuard(1.0, 20);

  const traceSourceSha256 =
    typeof manifest?.sourceSha256 === "string" && /^[0-9a-f]{64}$/.test(manifest.sourceSha256)
      ? manifest.sourceSha256
      : undefined;

  const traceRecorder = cli.tracePath
    ? new TraceRecorder({
        agentName,
        model: cli.mock
          ? "mock"
          : agentMeta?.modelRoute && agentMeta.modelRoute.length > 0
            ? "cascade"
            : (agentMeta?.model ?? "default"),
        sourceSha256: traceSourceSha256,
        signingKey: traceSigningKey,
        signingKeyId: cli.signingKeyEnv ? `env:${cli.signingKeyEnv}` : undefined,
      })
    : undefined;

  let llm: LlmProvider;
  if (cli.mock) {
    llm = new MockLlmProvider();
  } else if (agentMeta?.modelRoute && agentMeta.modelRoute.length > 0) {
    llm = providers.cascade(agentMeta.modelRoute);
  } else {
    llm = providers.auto({ model: agentMeta?.model });
  }

  const runtime = new RiksuRuntime({
    agentName,
    model: cli.mock ? "mock" : (agentMeta?.model ?? "default"),
    budget,
    llm,
    headers: Object.keys(mcpHeaders).length > 0 ? mcpHeaders : undefined,
    redactedSecrets: activeRedactedSecrets.length > 0 ? activeRedactedSecrets : undefined,
    mockMode: cli.mock || cli.mockMcp,
    traceRecorder,
    lockfile,
    onApprovalRequired: cli.mock
      ? async () => ({ approved: true, resolvedBy: "mock-cli", reason: "--mock auto-approve" })
      : approvals.terminal(),
  });

  const agent = new Ctor(runtime);
  const method = findMethodName(agent, cli.methodName);
  const methodMeta = agentMeta?.methods.find((m) => m.name === method);

  let resolvedArgs: unknown[];
  if (methodMeta) {
    resolvedArgs = resolveMethodArgs(methodMeta.params, rawArgs, process.env);
  } else if (rawArgs !== undefined && (rawArgs === null || typeof rawArgs !== "object")) {
    throw new RiksuError("INVALID_CLI_ARGS", "--args must be a JSON object or JSON array");
  } else if (Array.isArray(rawArgs)) {
    resolvedArgs = rawArgs;
  } else if (rawArgs && typeof rawArgs === "object") {
    resolvedArgs = Object.values(rawArgs as Record<string, unknown>);
  } else {
    resolvedArgs = [];
  }

  const fn = agent[method] as (...fnArgs: unknown[]) => Promise<unknown>;
  let result: unknown;
  try {
    result = await fn.apply(agent, resolvedArgs);
  } catch (err) {
    if (traceRecorder && resolvedTracePath) {
      const refusal = classifyRefusalError(err);
      if (refusal) {
        try {
          traceRecorder.recordRefusal(refusal);
          await traceRecorder.saveToFile(resolvedTracePath);
        } catch (flushErr) {
          const rawFlush = flushErr instanceof Error ? flushErr.message : String(flushErr);
          const safeFlush = scrubSecretStrings(rawFlush, activeRedactedSecrets);
          console.error(
            `warning: failed to flush refusal trace to "${resolvedTracePath}": ${safeFlush}`,
          );
        }
      }
    }
    throw err;
  }

  if (traceRecorder && resolvedTracePath) {
    await traceRecorder.saveToFile(resolvedTracePath);
  }

  const safeResult = scrubSecretsDeep(result, activeRedactedSecrets);
  console.log(JSON.stringify({ ok: true, agent: agentName, method, result: safeResult }, null, 2));
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  normalizeComparePath(safeRealpath(process.argv[1])) ===
    normalizeComparePath(safeRealpath(fileURLToPath(import.meta.url)));

if (isDirectExecution) {
  main().catch((err: unknown) => {
    const rawMessage = err instanceof Error ? err.message : String(err);
    const message = scrubSecretStrings(rawMessage, activeRedactedSecrets);
    console.error(`run-cli error: ${message}`);
    process.exit(1);
  });
}
