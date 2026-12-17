import { readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { McpToolError } from "./errors.js";
import {
  computeMcpSpecHash,
  fetchMcpToolsList,
  normalizeMcpToolSpec,
  parseMcpLockfile,
  type McpLockedFunction,
  type McpLockedTool,
  type McpLockfile,
  type McpTransportOptions,
  type RiskTier,
} from "./mcp.js";

/**
 * Enforces Law 3 annotation consistency against live MCP tool annotations using
 * MCP specification worst-case defaults (`readOnlyHint: false`, `destructiveHint: true` when omitted).
 */
export function verifyLaw3Annotations(
  serverUrl: string,
  fnName: string,
  riksuTier: RiskTier,
  annotations: Record<string, unknown>,
): void {
  const effectiveReadOnly =
    typeof annotations.readOnlyHint === "boolean" ? annotations.readOnlyHint : false;
  const effectiveDestructive =
    typeof annotations.destructiveHint === "boolean" ? annotations.destructiveHint : true;

  if (riksuTier === "read" && effectiveReadOnly !== true) {
    throw new McpToolError(
      "MCP_LOCKFILE_MISMATCH",
      `Law 3 contradiction for @read tool "${fnName}" on "${serverUrl}": live MCP annotations have effective readOnlyHint=${String(effectiveReadOnly)} (expected true)`,
      { serverUrl, toolName: fnName, riskTier: riksuTier },
    );
  }

  if (riksuTier === "write" && effectiveDestructive === true) {
    throw new McpToolError(
      "MCP_LOCKFILE_MISMATCH",
      `Law 3 contradiction for @write tool "${fnName}" on "${serverUrl}": live MCP annotations have effective destructiveHint=true (must explicitly declare destructiveHint: false or be marked @destructive in .rk)`,
      { serverUrl, toolName: fnName, riskTier: riksuTier },
    );
  }
}

/**
 * Queries live HTTP(S) MCP `tools/list` endpoints for every tool in a baseline `riksu.lock`,
 * enforces Law 3 annotation consistency and missing-tool fail-closed checks, and populates
 * live `description`, `inputSchema`, `annotations`, and `mcpSha256` digests.
 */
export async function syncMcpLockfile(
  lockfile: McpLockfile,
  options: McpTransportOptions = {},
): Promise<McpLockfile> {
  const syncedTools: Record<string, McpLockedTool> = {};

  for (const [toolAlias, lockedTool] of Object.entries(lockfile.tools)) {
    const { tools: liveTools } = await fetchMcpToolsList(lockedTool.serverUrl, options);
    const liveByName = new Map(liveTools.map((item) => [item.name, item]));
    const syncedFunctions: Record<string, McpLockedFunction> = {};

    for (const [fnName, lockedFn] of Object.entries(lockedTool.functions)) {
      const liveTool = liveByName.get(fnName);
      if (!liveTool) {
        throw new McpToolError(
          "MCP_LOCKFILE_MISMATCH",
          `Live MCP server "${lockedTool.serverUrl}" is missing tool "${fnName}" declared in riksu.lock`,
          { serverUrl: lockedTool.serverUrl, toolName: fnName, riskTier: lockedFn.riskTier },
        );
      }

      const norm = normalizeMcpToolSpec(liveTool);
      verifyLaw3Annotations(lockedTool.serverUrl, fnName, lockedFn.riskTier, norm.annotations);
      const mcpSha256 = computeMcpSpecHash(lockedTool.serverUrl, norm);

      syncedFunctions[fnName] = {
        riskTier: lockedFn.riskTier,
        params: lockedFn.params,
        returnType: lockedFn.returnType,
        description: norm.description,
        inputSchema: norm.inputSchema,
        annotations: norm.annotations,
        sha256: lockedFn.sha256,
        mcpSha256,
      };
    }

    syncedTools[toolAlias] = {
      serverUrl: lockedTool.serverUrl,
      sha256: lockedTool.sha256,
      functions: syncedFunctions,
    };
  }

  return {
    lockfileVersion: lockfile.lockfileVersion,
    ...(lockfile.source !== undefined ? { source: lockfile.source } : {}),
    tools: syncedTools,
  };
}

function parseSyncCliArgs(argv: string[]): {
  inPath: string;
  outPath: string;
  timeoutMs?: number;
} {
  let inPath: string | undefined;
  let outPath: string | undefined;
  let timeoutMs: number | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--in") {
      inPath = argv[++i];
    } else if (flag === "--out") {
      outPath = argv[++i];
    } else if (flag === "--timeout-ms") {
      const raw = argv[++i];
      const parsed = Number(raw);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        throw new Error(`--timeout-ms must be a positive number, got "${raw}"`);
      }
      timeoutMs = parsed;
    } else {
      throw new Error(`Unknown flag for mcp-lock-sync: ${flag}`);
    }
  }

  if (!inPath || !outPath) {
    throw new Error("Usage: mcp-lock-sync --in <baseline.json> --out <riksu.lock> [--timeout-ms <ms>]");
  }

  return { inPath, outPath, timeoutMs };
}

async function main(): Promise<void> {
  const cli = parseSyncCliArgs(process.argv.slice(2));
  const raw = await readFile(cli.inPath, "utf8");
  const baseline = parseMcpLockfile(raw);
  const synced = await syncMcpLockfile(baseline, {
    timeoutMs: cli.timeoutMs,
  });
  await writeFile(cli.outPath, `${JSON.stringify(synced, null, 2)}\n`, "utf8");
}

const isDirectExecution =
  typeof process.argv[1] === "string" &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectExecution) {
  main().catch((err: unknown) => {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`mcp-lock-sync error: ${message}`);
    process.exit(1);
  });
}
