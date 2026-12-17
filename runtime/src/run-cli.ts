import dns from "node:dns";
import { access, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { approvals } from "./approval.js";
import { BudgetGuard } from "./budget.js";
import { RiksuError } from "./errors.js";
import { MockLlmProvider, type LlmProvider } from "./llm.js";
import { loadMcpLockfile, type McpLockfile } from "./mcp.js";
import { providers } from "./providers.js";
import { RiksuRuntime } from "./runtime.js";
import { createSecret, markUntrusted } from "./security.js";
import { TraceRecorder } from "./trace.js";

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
  agents: ManifestAgent[];
}

interface CliArgs {
  agentPath: string;
  agentClass?: string;
  methodName?: string;
  rawArgs?: unknown;
  mock: boolean;
  tracePath?: string;
  lockfilePath?: string;
  manifestPath?: string;
  sourceDir?: string;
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
      "Usage: run-cli <agent.js> [--agent <ClassName>] [--fn <method>] [--args <json>] [--mock] [--record <out.rktrace>] [--lock <riksu.lock>] [--manifest <agent.json>] [--source-dir <dir>]",
    );
  }

  let agentClass: string | undefined;
  let methodName: string | undefined;
  let rawArgs: unknown = undefined;
  let mock = false;
  let tracePath: string | undefined;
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
      const raw = argv[++i] ?? "{}";
      rawArgs = JSON.parse(raw) as unknown;
    } else if (flag === "--mock") {
      mock = true;
    } else if (flag === "--record" || flag === "--trace") {
      tracePath = argv[++i];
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

  return {
    agentPath,
    agentClass,
    methodName,
    rawArgs,
    mock,
    tracePath,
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
    const candidate = mod[preferredName];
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
  return JSON.parse(raw) as AgentManifest;
}

async function main(): Promise<void> {
  try {
    dns.setDefaultResultOrder("ipv4first");
  } catch {
    // Ignore on platforms/runtimes where setDefaultResultOrder is unavailable
  }
  await loadDotEnv();
  const cli = parseCliArgs(process.argv.slice(2));
  const absPath = path.resolve(cli.agentPath);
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

  const traceRecorder = cli.tracePath
    ? new TraceRecorder({
        agentName,
        model: cli.mock
          ? "mock"
          : agentMeta?.modelRoute && agentMeta.modelRoute.length > 0
            ? "cascade"
            : (agentMeta?.model ?? "default"),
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
    mockMode: cli.mock,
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
    resolvedArgs = resolveMethodArgs(methodMeta.params, cli.rawArgs, process.env);
  } else if (cli.rawArgs !== undefined && (cli.rawArgs === null || typeof cli.rawArgs !== "object")) {
    throw new RiksuError("INVALID_CLI_ARGS", "--args must be a JSON object or JSON array");
  } else if (Array.isArray(cli.rawArgs)) {
    resolvedArgs = cli.rawArgs;
  } else if (cli.rawArgs && typeof cli.rawArgs === "object") {
    resolvedArgs = Object.values(cli.rawArgs as Record<string, unknown>);
  } else {
    resolvedArgs = [];
  }

  const fn = agent[method] as (...fnArgs: unknown[]) => Promise<unknown>;
  const result = await fn.apply(agent, resolvedArgs);

  if (traceRecorder && cli.tracePath) {
    await traceRecorder.saveToFile(cli.tracePath);
  }

  console.log(JSON.stringify({ ok: true, agent: agentName, method, result }, null, 2));
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  main().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`run-cli error: ${message}`);
    process.exit(1);
  });
}
