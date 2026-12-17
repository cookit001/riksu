import { ReplayRunner } from "./trace.js";

function parseArgs(argv: string[]): { tracePath: string; fromStep: number; dryRun: boolean } {
  const tracePath = argv[0];
  if (!tracePath) {
    throw new Error("Usage: replay-cli <trace.rktrace> [--from-step <N>] [--dry-run]");
  }

  let fromStep = 1;
  let dryRun = false;

  for (let i = 1; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--from-step") {
      const raw = argv[i + 1];
      const parsed = raw ? Number.parseInt(raw, 10) : Number.NaN;
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new Error(`Invalid --from-step value: ${raw ?? "<missing>"}`);
      }
      fromStep = parsed;
      i += 1;
    } else if (flag === "--dry-run") {
      dryRun = true;
    } else {
      throw new Error(`Unknown flag: ${flag}`);
    }
  }

  return { tracePath, fromStep, dryRun };
}

async function main(): Promise<void> {
  const { tracePath, fromStep, dryRun } = parseArgs(process.argv.slice(2));
  const runner = await ReplayRunner.fromFile(tracePath, { fromStep, dryRun });
  const result = await runner.runCassette();

  console.log(
    `Replay complete: agent=${result.agentName} cached=${result.cachedSteps} active=${result.activeSteps} mocked=${result.dryRunMockedCalls.length} apiCost=$${result.totalApiCostUsd.toFixed(4)} duration=${result.durationMs}ms`,
  );
  if (result.dryRunMockedCalls.length > 0) {
    for (const call of result.dryRunMockedCalls) {
      console.log(
        `  [DRY-RUN MOCKED] step=${call.step} tool=${call.toolName} (@${call.riskTier}) args=${JSON.stringify(call.args)}`,
      );
    }
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`replay-cli error: ${message}`);
  process.exit(1);
});
