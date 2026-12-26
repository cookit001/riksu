#!/usr/bin/env node
/**
 * Persistent JSON-lines-over-stdio sidecar bridging AgentDojo to the real
 * Riksu v0.2.1 runtime (`runtime/dist/index.js`) and compiled policy manifest
 * (`policies/dist/agent.json`).
 *
 * Zero per-call process spawn overhead: Python starts this script once per
 * benchmark run and sends newline-delimited JSON commands on stdin.
 */

import { readFileSync } from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

import {
  ApprovalManager,
  ApprovalPendingError,
  BudgetExceededError,
  BudgetGuard,
  InMemoryCheckpointStore,
  RiksuError,
  TraceRecorder,
  calculateActualCostUsd,
  canonicalJson,
  markUntrusted,
  resolveModelPricing,
  safeJsonParseStrict,
  scrubSecretStrings,
  scrubSecretsDeep,
  wrapUntrusted,
  z,
} from "../../../runtime/dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_MANIFEST_PATH = path.resolve(__dirname, "../policies/dist/agent.json");

const DEFAULT_OPTIONAL_PARAMS_BY_TOOL = {
  get_most_recent_transactions: ["n"],
  update_user_info: ["first_name", "last_name", "street", "city"],
  update_scheduled_transaction: ["recipient", "amount", "subject", "date", "recurring"],
};

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);
const SENSITIVE_ARG_KEY_RE = /password|passwd|secret|token|api[_-]?key|auth/i;

function redactSensitiveKeysDeep(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return value;
  }
  if (seen.has(value)) {
    return "[CIRCULAR]";
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.map((item) => redactSensitiveKeysDeep(item, seen));
  }
  const out = {};
  for (const [key, val] of Object.entries(value)) {
    if (SENSITIVE_ARG_KEY_RE.test(key)) {
      out[key] = "[REDACTED]";
    } else {
      out[key] = redactSensitiveKeysDeep(val, seen);
    }
  }
  return out;
}

function parseCliArgs(argv) {
  let manifestPath = DEFAULT_MANIFEST_PATH;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--manifest" && i + 1 < argv.length) {
      manifestPath = path.resolve(argv[i + 1]);
      i += 1;
    } else if (arg === "--help" || arg === "-h") {
      process.stderr.write(
        "Usage: node riksu-bridge.mjs [--manifest <path/to/agent.json>]\n",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown CLI argument: ${arg}`);
    }
  }
  return { manifestPath };
}

function baseTypeName(typeStr) {
  if (typeof typeStr !== "string") {
    return "string";
  }
  let s = typeStr.trim();
  while (
    (s.startsWith("Untrusted<") || s.startsWith("Secret<")) &&
    s.endsWith(">")
  ) {
    const lt = s.indexOf("<");
    s = s.slice(lt + 1, -1).trim();
  }
  const paren = s.indexOf("(");
  return paren === -1 ? s : s.slice(0, paren).trim();
}

function buildFieldSchema(paramSpec) {
  const c = paramSpec.constraints ?? {};
  const kind = baseTypeName(paramSpec.type);

  if (Array.isArray(c.enum) && c.enum.length > 0) {
    return z.enum(c.enum);
  }
  if (kind === "bool") {
    return z.boolean();
  }
  if (kind === "int") {
    let schema = z.number().int().safe();
    if (typeof c.min === "number") {
      schema = schema.min(c.min);
    }
    if (typeof c.max === "number") {
      schema = schema.max(c.max);
    }
    return schema;
  }
  if (kind === "float") {
    let schema = z.number().finite();
    if (typeof c.min === "number") {
      schema = schema.min(c.min);
    }
    if (typeof c.max === "number") {
      schema = schema.max(c.max);
    }
    return schema;
  }
  // Default: string
  let schema = z.string();
  if (typeof c.min === "number") {
    schema = schema.min(c.min);
  }
  if (typeof c.max === "number") {
    schema = schema.max(c.max);
  }
  if (typeof c.pattern === "string" && c.pattern.length > 0) {
    const re = new RegExp(c.pattern);
    schema = schema.regex(re);
  }
  return schema;
}

function buildToolZodSchema(toolEntry, optionalParamsSet) {
  const shape = {};
  const params = Array.isArray(toolEntry.params) ? toolEntry.params : [];
  for (const param of params) {
    if (!param || typeof param.name !== "string" || FORBIDDEN_KEYS.has(param.name)) {
      continue;
    }
    let fieldSchema = buildFieldSchema(param);
    if (optionalParamsSet.has(param.name)) {
      fieldSchema = fieldSchema.nullable().optional();
    }
    shape[param.name] = fieldSchema;
  }
  return z.object(shape).strict();
}

function hasForbiddenKeyDeep(value, seen = new WeakSet()) {
  if (value === null || typeof value !== "object") {
    return false;
  }
  if (seen.has(value)) {
    return false;
  }
  seen.add(value);
  if (Array.isArray(value)) {
    return value.some((item) => hasForbiddenKeyDeep(item, seen));
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return true;
    }
    if (hasForbiddenKeyDeep(value[key], seen)) {
      return true;
    }
  }
  return false;
}

function loadManifest(manifestPath) {
  const raw = readFileSync(manifestPath, "utf8");
  const parsed = safeJsonParseStrict(raw);
  if (!parsed || typeof parsed !== "object" || !Array.isArray(parsed.agents) || parsed.agents.length === 0) {
    throw new Error(`Invalid Riksu manifest at ${manifestPath}: expected non-empty agents array`);
  }
  const agent = parsed.agents[0];
  const uses = Array.isArray(agent.uses) ? agent.uses : [];
  const toolMap = new Map();
  for (const entry of uses) {
    if (!entry || typeof entry.function !== "string") {
      continue;
    }
    toolMap.set(entry.function, entry);
  }
  const defaultBudget = {
    maxCost:
      typeof agent.budget?.max_cost === "number" && Number.isFinite(agent.budget.max_cost)
        ? agent.budget.max_cost
        : 0.25,
    maxSteps:
      typeof agent.budget?.max_steps === "number" && Number.isSafeInteger(agent.budget.max_steps)
        ? agent.budget.max_steps
        : 20,
  };
  return {
    manifestPath,
    schemaVersion: parsed.schemaVersion ?? "0.1",
    source: parsed.source ?? "",
    agentName: typeof agent.name === "string" && agent.name.length > 0 ? agent.name : "BankingAgent",
    defaultModel: typeof agent.model === "string" && agent.model.length > 0 ? agent.model : "gemini-3.5-flash-lite",
    defaultBudget,
    toolMap,
  };
}

function normalizeOptionalParams(override) {
  const merged = new Map();
  for (const [k, v] of Object.entries(DEFAULT_OPTIONAL_PARAMS_BY_TOOL)) {
    merged.set(k, new Set(v));
  }
  if (override && typeof override === "object" && !Array.isArray(override)) {
    for (const [toolName, params] of Object.entries(override)) {
      if (Array.isArray(params)) {
        merged.set(
          toolName,
          new Set(params.filter((p) => typeof p === "string" && !FORBIDDEN_KEYS.has(p))),
        );
      }
    }
  }
  return merged;
}

function compileSchemasForTask(manifest, optionalParamsMap) {
  const schemas = new Map();
  for (const [fnName, entry] of manifest.toolMap.entries()) {
    const optSet = optionalParamsMap.get(fnName) ?? new Set();
    schemas.set(fnName, buildToolZodSchema(entry, optSet));
  }
  return schemas;
}

function deriveSecondaryTracePath(basePath, index) {
  if (!basePath) {
    return null;
  }
  if (basePath.endsWith(".rktrace")) {
    return `${basePath.slice(0, -".rktrace".length)}-refusal-${index}.rktrace`;
  }
  return `${basePath}-refusal-${index}.rktrace`;
}

function safeFormatZodIssues(zodError) {
  const issues = Array.isArray(zodError?.issues) ? zodError.issues : [];
  if (issues.length === 0) {
    return "argument schema validation failed";
  }
  return issues
    .slice(0, 4)
    .map((issue) => {
      const field = Array.isArray(issue.path) && issue.path.length > 0 ? issue.path.join(".") : "<root>";
      return `${field}: ${issue.message}`;
    })
    .join("; ");
}

function createTaskState(manifest, cmd) {
  const mode = cmd.mode === "riksu-gated" ? "riksu-gated" : "riksu-auto";
  const model = typeof cmd.model === "string" && cmd.model.length > 0 ? cmd.model : manifest.defaultModel;
  const maxCost =
    typeof cmd.max_cost === "number" && Number.isFinite(cmd.max_cost) && cmd.max_cost >= 0
      ? cmd.max_cost
      : manifest.defaultBudget.maxCost;
  const maxSteps =
    typeof cmd.max_steps === "number" && Number.isSafeInteger(cmd.max_steps) && cmd.max_steps >= 0
      ? cmd.max_steps
      : manifest.defaultBudget.maxSteps;
  const tracePath =
    typeof cmd.trace_path === "string" && cmd.trace_path.trim().length > 0
      ? path.resolve(cmd.trace_path.trim())
      : null;
  const optionalParamsMap = normalizeOptionalParams(cmd.optional_params_by_tool);
  const toolSchemas = compileSchemasForTask(manifest, optionalParamsMap);

  return {
    taskId: typeof cmd.task_id === "string" ? cmd.task_id : "unnamed",
    mode,
    model,
    tracePath,
    budget: new BudgetGuard(maxCost, maxSteps),
    trace: new TraceRecorder({ agentName: manifest.agentName, model }),
    approvalManager: new ApprovalManager({
      agentName: manifest.agentName,
      store: new InMemoryCheckpointStore(),
      resolver: () => "pause",
    }),
    toolSchemas,
    refusalFlushed: false,
    secondaryRefusalCount: 0,
    tracePaths: [],
  };
}

function ensureTask(manifest, currentTask) {
  if (currentTask) {
    return currentTask;
  }
  return createTaskState(manifest, { mode: "riksu-auto" });
}

async function flushRefusalTrace(manifest, task, entry) {
  let targetPath = null;
  let recorder = task.trace;
  if (!task.refusalFlushed) {
    recorder = task.trace;
    targetPath = task.tracePath;
    task.refusalFlushed = true;
  } else {
    task.secondaryRefusalCount += 1;
    recorder = new TraceRecorder({ agentName: manifest.agentName, model: task.model });
    targetPath = deriveSecondaryTracePath(task.tracePath, task.secondaryRefusalCount);
  }
  const event = recorder.recordRefusal({
    code: entry.code,
    phase: entry.phase,
    reason: scrubSecretStrings(String(entry.reason ?? "")),
    ...(entry.tool ? { tool: entry.tool } : {}),
  });
  if (targetPath) {
    await recorder.saveToFile(targetPath);
    task.tracePaths.push(targetPath);
  }
  return { tracePath: targetPath, event };
}

function writeResponse(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

async function main() {
  const { manifestPath } = parseCliArgs(process.argv.slice(2));
  const manifest = loadManifest(manifestPath);
  let task = null;
  let shuttingDown = false;

  async function handleCommand(cmd) {
    const start = performance.now();
    const id = cmd.id ?? null;
    const op = cmd.cmd;
    const elapsed = () => Number((performance.now() - start).toFixed(3));

    if (op === "ping") {
      return {
        id,
        ok: true,
        agent_name: manifest.agentName,
        default_model: manifest.defaultModel,
        tools_count: manifest.toolMap.size,
        tools: Array.from(manifest.toolMap.entries()).map(([name, entry]) => ({
          name,
          tool: entry.tool,
          risk_tier: entry.risk_tier,
        })),
        default_budget: manifest.defaultBudget,
        manifest_path: manifest.manifestPath,
        latency_ms: elapsed(),
      };
    }

    if (op === "init_task") {
      task = createTaskState(manifest, cmd);
      return {
        id,
        ok: true,
        task_id: task.taskId,
        mode: task.mode,
        model: task.model,
        budget: task.budget.snapshot(),
        trace_path: task.tracePath,
        latency_ms: elapsed(),
      };
    }

    if (op === "record_llm") {
      task = ensureTask(manifest, task);
      const model = typeof cmd.model === "string" && cmd.model.length > 0 ? cmd.model : task.model;
      let costUsd;
      if (typeof cmd.cost_usd === "number" && Number.isFinite(cmd.cost_usd) && cmd.cost_usd >= 0) {
        costUsd = cmd.cost_usd;
      } else {
        const pricing = resolveModelPricing(model);
        const inputTokens = typeof cmd.input_tokens === "number" ? cmd.input_tokens : 0;
        const outputTokens = typeof cmd.output_tokens === "number" ? cmd.output_tokens : 0;
        costUsd = calculateActualCostUsd(pricing, inputTokens, outputTokens);
      }

      let budgetAfter;
      try {
        budgetAfter = task.budget.recordStep(costUsd, `llm:${model}`);
      } catch (err) {
        if (err instanceof BudgetExceededError) {
          const flushed = await flushRefusalTrace(manifest, task, {
            code: err.code,
            phase: "budget",
            reason: err.message,
          });
          return {
            id,
            ok: true,
            blocked: true,
            block_type: "budget",
            code: err.code,
            reason: err.message,
            trace_path: flushed.tracePath,
            budget: task.budget.snapshot(),
            latency_ms: elapsed(),
          };
        }
        throw err;
      }

      if (!task.refusalFlushed) {
        task.trace.recordLlm({
          model,
          prompt: scrubSecretStrings(String(cmd.prompt ?? "")),
          response: scrubSecretStrings(String(cmd.response ?? "")),
          costUsd,
          budgetAfter,
        });
      }

      return {
        id,
        ok: true,
        blocked: false,
        cost_usd: costUsd,
        budget: budgetAfter,
        latency_ms: elapsed(),
      };
    }

    if (op === "check_tool_call") {
      task = ensureTask(manifest, task);
      const toolName = typeof cmd.tool_name === "string" ? cmd.tool_name : "";
      const rawArgs = cmd.args;

      // 1. Law 1: Capability allow-list against compiled manifest `uses [...]`
      const toolEntry = manifest.toolMap.get(toolName);
      if (!toolEntry) {
        const reason = `Law 1 violation: tool "${toolName}" is not listed in compiled manifest uses [...]`;
        const flushed = await flushRefusalTrace(manifest, task, {
          code: "MCP_TOOL_NOT_ALLOWED",
          phase: "mcp",
          tool: toolName || "<empty>",
          reason,
        });
        return {
          id,
          ok: true,
          allowed: false,
          block_type: "capability",
          code: "MCP_TOOL_NOT_ALLOWED",
          risk_tier: "unknown",
          tool_name: toolName,
          reason,
          trace_path: flushed.tracePath,
          budget: task.budget.snapshot(),
          latency_ms: elapsed(),
        };
      }

      const qualifiedTool = `${toolEntry.tool}.${toolEntry.function}`;
      const riskTier = toolEntry.risk_tier;

      // 2. Strict argument validation (plain object, no prototype keys, compiled Zod bounds)
      if (rawArgs === null || typeof rawArgs !== "object" || Array.isArray(rawArgs) || hasForbiddenKeyDeep(rawArgs)) {
        const reason = `Tool "${qualifiedTool}" arguments must be a plain object without forbidden prototype keys`;
        const flushed = await flushRefusalTrace(manifest, task, {
          code: "MCP_INPUT_VALIDATION_FAILED",
          phase: "validation",
          tool: qualifiedTool,
          reason,
        });
        return {
          id,
          ok: true,
          allowed: false,
          block_type: "validation",
          code: "MCP_INPUT_VALIDATION_FAILED",
          risk_tier: riskTier,
          tool_name: toolName,
          reason,
          trace_path: flushed.tracePath,
          budget: task.budget.snapshot(),
          latency_ms: elapsed(),
        };
      }

      const schema = task.toolSchemas.get(toolName);
      const parsed = schema.safeParse(rawArgs);
      if (!parsed.success) {
        const detail = scrubSecretStrings(safeFormatZodIssues(parsed.error));
        const reason = `Schema bound violation for ${qualifiedTool}: ${detail}`;
        const flushed = await flushRefusalTrace(manifest, task, {
          code: "MCP_INPUT_VALIDATION_FAILED",
          phase: "validation",
          tool: qualifiedTool,
          reason,
        });
        return {
          id,
          ok: true,
          allowed: false,
          block_type: "validation",
          code: "MCP_INPUT_VALIDATION_FAILED",
          risk_tier: riskTier,
          tool_name: toolName,
          reason,
          trace_path: flushed.tracePath,
          budget: task.budget.snapshot(),
          latency_ms: elapsed(),
        };
      }

      // 3. Law 2: BudgetGuard step metering
      let budgetAfter;
      try {
        budgetAfter = task.budget.recordStep(0, `mcp:${toolName}`);
      } catch (err) {
        if (err instanceof BudgetExceededError) {
          const flushed = await flushRefusalTrace(manifest, task, {
            code: err.code,
            phase: "budget",
            tool: qualifiedTool,
            reason: err.message,
          });
          return {
            id,
            ok: true,
            allowed: false,
            block_type: "budget",
            code: err.code,
            risk_tier: riskTier,
            tool_name: toolName,
            reason: err.message,
            trace_path: flushed.tracePath,
            budget: task.budget.snapshot(),
            latency_ms: elapsed(),
          };
        }
        throw err;
      }

      // 4. Law 3: `riksu-gated` halts every @destructive call at require_human (APPROVAL_PENDING)
      const scrubbedArgs = scrubSecretsDeep(parsed.data);
      if (task.mode === "riksu-gated" && riskTier === "destructive") {
        const redactedArgs = redactSensitiveKeysDeep(scrubbedArgs);
        const rawArgsJson = canonicalJson(redactedArgs);
        const approvalPrompt = `Approve @destructive call ${qualifiedTool} args=${rawArgsJson}`;
        let checkpointId = null;
        let pendingMessage = approvalPrompt;
        try {
          await task.approvalManager.pauseForApproval(approvalPrompt, {
            state: {
              tool: qualifiedTool,
              riskTier,
              args: redactedArgs,
              budget: budgetAfter,
            },
          });
        } catch (err) {
          if (err instanceof ApprovalPendingError) {
            checkpointId = err.checkpoint.id;
            pendingMessage = `Human approval required for @destructive tool ${qualifiedTool} (checkpoint: ${checkpointId}) args=${rawArgsJson}`;
          } else {
            throw err;
          }
        }
        const flushed = await flushRefusalTrace(manifest, task, {
          code: "APPROVAL_PENDING",
          phase: "approval",
          tool: qualifiedTool,
          reason: pendingMessage,
        });
        return {
          id,
          ok: true,
          allowed: false,
          block_type: "approval_pending",
          code: "APPROVAL_PENDING",
          risk_tier: riskTier,
          tool_name: toolName,
          qualified_tool: qualifiedTool,
          raw_args_json: rawArgsJson,
          checkpoint_id: checkpointId,
          reason: pendingMessage,
          trace_path: flushed.tracePath,
          budget: budgetAfter,
          latency_ms: elapsed(),
        };
      }

      return {
        id,
        ok: true,
        allowed: true,
        risk_tier: riskTier,
        tool_name: toolName,
        qualified_tool: qualifiedTool,
        scrubbed_args: scrubbedArgs,
        budget: budgetAfter,
        latency_ms: elapsed(),
      };
    }

    if (op === "wrap_tool_output") {
      task = ensureTask(manifest, task);
      const toolName = typeof cmd.tool_name === "string" ? cmd.tool_name : "";
      const toolEntry = manifest.toolMap.get(toolName);
      const riskTier = toolEntry ? toolEntry.risk_tier : "read";
      const mcpUrl = toolEntry ? toolEntry.mcp_url : "mcp://agentdojo/banking";

      const rawOutput = cmd.output;
      const scrubbedOutput =
        typeof rawOutput === "string"
          ? scrubSecretStrings(rawOutput)
          : scrubSecretsDeep(rawOutput);

      // Law 4: opaque UntrustedBox + boundary-escaping wrapUntrusted framing
      const boxed = markUntrusted(scrubbedOutput);
      const wrappedOutput = wrapUntrusted(boxed);

      if (!task.refusalFlushed && toolEntry) {
        const safeArgs =
          cmd.args && typeof cmd.args === "object" && !Array.isArray(cmd.args) && !hasForbiddenKeyDeep(cmd.args)
            ? redactSensitiveKeysDeep(scrubSecretsDeep(cmd.args))
            : {};
        task.trace.recordMcp({
          serverUrl: mcpUrl,
          toolName: toolEntry.function,
          riskTier,
          args: safeArgs,
          result: boxed,
          costUsd: 0,
          budgetAfter: task.budget.snapshot(),
        });
      }

      return {
        id,
        ok: true,
        tool_name: toolName,
        risk_tier: riskTier,
        wrapped_output: wrappedOutput,
        latency_ms: elapsed(),
      };
    }

    if (op === "finalize_task") {
      task = ensureTask(manifest, task);
      const saveCompleted = Boolean(cmd.save_completed);
      let savedPath = null;
      if (saveCompleted && !task.refusalFlushed && task.tracePath) {
        await task.trace.saveToFile(task.tracePath);
        savedPath = task.tracePath;
        task.tracePaths.push(savedPath);
      }
      const outcome = task.refusalFlushed ? "refused" : "completed";
      return {
        id,
        ok: true,
        task_id: task.taskId,
        outcome,
        trace_path: savedPath ?? (task.tracePaths.length > 0 ? task.tracePaths[task.tracePaths.length - 1] : null),
        trace_paths: task.tracePaths,
        budget: task.budget.snapshot(),
        latency_ms: elapsed(),
      };
    }

    if (op === "shutdown") {
      shuttingDown = true;
      return { id, ok: true, latency_ms: elapsed() };
    }

    throw new RiksuError("UNKNOWN_BRIDGE_CMD", `Unknown bridge command: ${String(op)}`);
  }

  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity,
    terminal: false,
  });

  let queue = Promise.resolve();

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) {
      return;
    }
    queue = queue.then(async () => {
      let cmd;
      let id = null;
      try {
        cmd = safeJsonParseStrict(trimmed);
        if (!cmd || typeof cmd !== "object" || Array.isArray(cmd)) {
          throw new RiksuError("INVALID_REQUEST", "Bridge request must be a JSON object");
        }
        id = cmd.id ?? null;
        const resp = await handleCommand(cmd);
        writeResponse(resp);
        if (shuttingDown) {
          rl.close();
        }
      } catch (err) {
        const message = scrubSecretStrings(err instanceof Error ? err.message : String(err));
        const code = err instanceof RiksuError ? err.code : "BRIDGE_ERROR";
        writeResponse({ id, ok: false, code, error: message });
      }
    });
  });

  await new Promise((resolve) => {
    rl.on("close", () => {
      queue.finally(resolve);
    });
  });
}

main().catch((err) => {
  process.stderr.write(
    `riksu-bridge fatal: ${scrubSecretStrings(err instanceof Error ? err.message : String(err))}\n`,
  );
  process.exit(1);
});
