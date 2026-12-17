import path from "node:path";
import { pathToFileURL } from "node:url";
import { MockLlmProvider } from "./llm.js";
import { loadMcpLockfile, type McpLockfile } from "./mcp.js";
import { RiksuRuntime } from "./runtime.js";
import { TraceRecorder } from "./trace.js";

interface CliArgs {
  agentPath: string;
  agentClass?: string;
  methodName?: string;
  args: unknown[];
  mock: boolean;
  tracePath?: string;
  lockfilePath?: string;
}

function parseCliArgs(argv: string[]): CliArgs {
  const agentPath = argv[0];
  if (!agentPath) {
    throw new Error(
      "Usage: run-cli <agent.js> [--agent <ClassName>] [--method <fn>] [--args <jsonArray>] [--mock] [--trace <out.rktrace>] [--lockfile <riksu.lock>]",
    );
  }

  let agentClass: string | undefined;
  let methodName: string | undefined;
  let args: unknown[] = [];
  let mock = false;
  let tracePath: string | undefined;
  let lockfilePath: string | undefined;

  for (let i = 1; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--agent") {
      agentClass = argv[++i];
    } else if (flag === "--method") {
      methodName = argv[++i];
    } else if (flag === "--args") {
      const raw = argv[++i] ?? "[]";
      const parsed = JSON.parse(raw) as unknown;
      if (!Array.isArray(parsed)) {
        throw new Error("--args must be a JSON array");
      }
      args = parsed;
    } else if (flag === "--mock") {
      mock = true;
    } else if (flag === "--trace") {
      tracePath = argv[++i];
    } else if (flag === "--lockfile") {
      lockfilePath = argv[++i];
    } else {
      throw new Error(`Unknown flag: ${flag}`);
    }
  }

  return { agentPath, agentClass, methodName, args, mock, tracePath, lockfilePath };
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

function findMethodName(instance: Record<string, unknown>, preferred?: string): string {
  if (preferred) {
    if (typeof instance[preferred] === "function") {
      return preferred;
    }
    throw new Error(`Method "${preferred}" does not exist on agent instance`);
  }

  const proto = Object.getPrototypeOf(instance) as Record<string, unknown> | null;
  if (proto) {
    for (const name of Object.getOwnPropertyNames(proto)) {
      if (name !== "constructor" && typeof proto[name] === "function") {
        return name;
      }
    }
  }
  throw new Error("No callable methods found on agent instance");
}

async function main(): Promise<void> {
  const cli = parseCliArgs(process.argv.slice(2));
  const absPath = path.resolve(cli.agentPath);
  const mod = (await import(pathToFileURL(absPath).href)) as Record<string, unknown>;
  const { name: agentName, Ctor } = findAgentClass(mod, cli.agentClass);

  const lockfile: McpLockfile | undefined = cli.lockfilePath
    ? await loadMcpLockfile(cli.lockfilePath)
    : undefined;
  const traceRecorder = cli.tracePath
    ? new TraceRecorder({ agentName, model: cli.mock ? "mock" : "cascade" })
    : undefined;

  let runtime: RiksuRuntime | undefined;
  if (cli.mock || traceRecorder || lockfile) {
    runtime = new RiksuRuntime({
      agentName,
      model: cli.mock ? "mock" : "fast",
      llm: cli.mock ? new MockLlmProvider() : undefined,
      traceRecorder,
      lockfile,
      onApprovalRequired: cli.mock
        ? async () => ({ approved: true, resolvedBy: "mock-cli", reason: "--mock auto-approve" })
        : undefined,
    });
  }

  const agent = new Ctor(runtime);
  const method = findMethodName(agent, cli.methodName);
  const fn = agent[method] as (...fnArgs: unknown[]) => Promise<unknown>;
  const result = await fn.apply(agent, cli.args);

  if (traceRecorder && cli.tracePath) {
    await traceRecorder.saveToFile(cli.tracePath);
  }

  console.log(JSON.stringify({ ok: true, agent: agentName, method, result }, null, 2));
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`run-cli error: ${message}`);
  process.exit(1);
});
