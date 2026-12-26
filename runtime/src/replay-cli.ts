import { ReplayRunner } from "./trace.js";

function parseArgs(argv: string[]): {
  tracePath: string;
  fromStep: number;
  dryRun: boolean;
  signingKeyEnv?: string;
  expectedSourceSha256?: string;
  attestPath?: string;
  requirePolicyPin: boolean;
} {
  const tracePath = argv[0];
  if (!tracePath) {
    throw new Error(
      "Usage: replay-cli <trace.rktrace> [--from-step <N>] [--dry-run] [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <path>] [--require-policy-pin]",
    );
  }

  let fromStep = 1;
  let dryRun = false;
  let signingKeyEnv: string | undefined;
  let expectedSourceSha256: string | undefined;
  let attestPath: string | undefined;
  let requirePolicyPin = false;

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
    } else if (flag === "--signing-key") {
      const raw = argv[i + 1];
      if (!raw) {
        throw new Error("--signing-key requires an environment variable name");
      }
      signingKeyEnv = raw;
      i += 1;
    } else if (flag === "--expected-source-sha256") {
      const raw = argv[i + 1];
      if (!raw) {
        throw new Error("--expected-source-sha256 requires a 64-character lowercase hex digest");
      }
      expectedSourceSha256 = raw;
      i += 1;
    } else if (flag === "--attest") {
      const raw = argv[i + 1];
      if (!raw) {
        throw new Error("--attest requires a path to a .attest.json file");
      }
      attestPath = raw;
      i += 1;
    } else if (flag === "--require-policy-pin") {
      requirePolicyPin = true;
    } else {
      throw new Error(`Unknown flag: ${flag}`);
    }
  }

  return {
    tracePath,
    fromStep,
    dryRun,
    signingKeyEnv,
    expectedSourceSha256,
    attestPath,
    requirePolicyPin,
  };
}

async function main(): Promise<void> {
  const {
    tracePath,
    fromStep,
    dryRun,
    signingKeyEnv,
    expectedSourceSha256,
    attestPath,
    requirePolicyPin,
  } = parseArgs(process.argv.slice(2));
  let signingKey: string | undefined;
  if (signingKeyEnv) {
    const envVal = process.env[signingKeyEnv];
    if (typeof envVal !== "string" || envVal.length === 0) {
      throw new Error(`Signing key environment variable "${signingKeyEnv}" is unset or empty`);
    }
    signingKey = envVal;
  }
  const runner = await ReplayRunner.fromFile(tracePath, {
    fromStep,
    dryRun,
    signingKey,
    expectedSourceSha256,
    attestPath,
    requirePolicyPin,
  });
  const result = await runner.runCassette();

  const outcomePart = result.outcome ? ` outcome=${result.outcome.toUpperCase()}` : "";
  const policyPart = runner.trace.sourceSha256
    ? ` policyPinned=true sourceSha256=${runner.trace.sourceSha256}`
    : " policyPinned=false";
  console.log(
    `Replay complete: agent=${result.agentName}${outcomePart}${policyPart} cached=${result.cachedSteps} active=${result.activeSteps} mocked=${result.dryRunMockedCalls.length} apiCost=$${result.totalApiCostUsd.toFixed(4)} duration=${result.durationMs}ms`,
  );
  if (result.dryRunMockedCalls.length > 0) {
    for (const call of result.dryRunMockedCalls) {
      console.log(
        `  [DRY-RUN MOCKED] step=${call.step} tool=${call.toolName} (@${call.riskTier}) args=${JSON.stringify(call.args)}`,
      );
    }
  }
  if (result.refusal) {
    const r = result.refusal;
    const toolPart = r.tool ? ` tool=${r.tool}` : "";
    console.log(`  [REFUSED] code=${r.code} phase=${r.phase}${toolPart} reason=${r.reason}`);
  }
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error(`replay-cli error: ${message}`);
  process.exit(1);
});
