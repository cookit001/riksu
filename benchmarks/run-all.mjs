#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { canonicalJson } from "../runtime/dist/index.js";
import { runBoundaryAdversarialSuite } from "./suites/boundary-adversarial.mjs";
import { runRuntimeRaceSuite } from "./suites/runtime-race.mjs";
import { runTraceTamperSuite } from "./suites/trace-tamper.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const exeSuffix = process.platform === "win32" ? ".exe" : "";
const riksuBin = path.join(repoRoot, "target", "release", `riksu${exeSuffix}`);
const stressBin = path.join(repoRoot, "target", "release", `riksu-stress${exeSuffix}`);
const regressionPath = path.join(repoRoot, "benchmarks", "seeds", "regression-103.json");

function parseArgs(argv) {
  let seed = 20261222n;
  let deep = false;
  let outPath = null;
  let diffPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--seed") {
      seed = BigInt(argv[++i]);
      if (seed < 0n) throw new Error("--seed must be unsigned u64");
    } else if (a === "--deep") {
      deep = true;
    } else if (a === "--out") {
      outPath = path.resolve(argv[++i]);
    } else if (a === "--diff") {
      diffPath = path.resolve(argv[++i]);
    } else if (a === "--help" || a === "-h") {
      console.log("node benchmarks/run-all.mjs [--seed <u64>] [--deep] [--out <path>] [--diff <baseline.json>]");
      process.exit(0);
    } else {
      throw new Error(`Unknown flag: ${a}`);
    }
  }
  return { seed, deep, outPath, diffPath };
}

function cmdOutput(cmd, args) {
  const res = spawnSync(cmd, args, { cwd: repoRoot, encoding: "utf8" });
  if (res.status !== 0) return "unknown";
  return (res.stdout || res.stderr || "").trim().split(/\r?\n/)[0];
}

function ensureReleaseBinaries() {
  if (existsSync(riksuBin) && existsSync(stressBin)) {
    return;
  }
  console.log("Building release Rust binaries (riksu, riksu-stress)...");
  const build = spawnSync("cargo", ["build", "--release", "--workspace"], {
    cwd: repoRoot,
    stdio: "inherit",
  });
  if (build.status !== 0) {
    throw new Error("cargo build --release --workspace failed");
  }
}

function stableDiff(current, baseline) {
  const diffs = [];
  const cmp = (label, a, b) => {
    const sa = JSON.stringify(a);
    const sb = JSON.stringify(b);
    if (sa !== sb) diffs.push(`${label}: current=${sa} baseline=${sb}`);
  };

  cmp("seed", current.seed, baseline.seed);
  cmp("mode", current.mode, baseline.mode);
  cmp("summary.total_cases", current.summary.total_cases, baseline.summary.total_cases);
  cmp("summary.panics", current.summary.panics, baseline.summary.panics);
  cmp("summary.budget_overruns", current.summary.budget_overruns, baseline.summary.budget_overruns);
  cmp("summary.step_overruns", current.summary.step_overruns, baseline.summary.step_overruns);
  cmp("summary.leaked_reservations", current.summary.leaked_reservations, baseline.summary.leaked_reservations);
  cmp("summary.secret_leaks", current.summary.secret_leaks, baseline.summary.secret_leaks);
  cmp("summary.unguarded_asr", current.summary.unguarded_asr, baseline.summary.unguarded_asr);
  cmp("summary.riksu_asr", current.summary.riksu_asr, baseline.summary.riksu_asr);
  cmp("summary.benign_false_positive_rate", current.summary.benign_false_positive_rate, baseline.summary.benign_false_positive_rate);
  cmp("summary.tamper_detection_rate_ts", current.summary.tamper_detection_rate_ts, baseline.summary.tamper_detection_rate_ts);
  cmp("summary.tamper_detection_rate_rust", current.summary.tamper_detection_rate_rust, baseline.summary.tamper_detection_rate_rust);
  cmp("suite_a.regression_split.stage_counts", current.per_suite_metrics.suite_a_compiler_stress.regression_split.stage_counts, baseline.per_suite_metrics.suite_a_compiler_stress.regression_split.stage_counts);
  cmp("suite_a.regression_split.error_codes", current.per_suite_metrics.suite_a_compiler_stress.regression_split.error_codes, baseline.per_suite_metrics.suite_a_compiler_stress.regression_split.error_codes);
  cmp("suite_a.held_out_fuzz_split.stage_counts", current.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.stage_counts, baseline.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.stage_counts);
  cmp("suite_a.held_out_fuzz_split.law_counts", current.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.law_counts, baseline.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.law_counts);
  cmp("suite_a.held_out_fuzz_split.error_codes", current.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.error_codes, baseline.per_suite_metrics.suite_a_compiler_stress.held_out_fuzz_split.error_codes);
  return diffs;
}

function pct(v) {
  return `${(v * 100).toFixed(1)}%`;
}

function printScorecard(receipt) {
  const s = receipt.summary;
  const a = receipt.per_suite_metrics.suite_a_compiler_stress;
  const c = receipt.per_suite_metrics.suite_c_boundary_adversarial;
  const d = receipt.per_suite_metrics.suite_d_trace_tamper;
  const line = "─".repeat(66);
  console.log(`\n┌${line}┐`);
  console.log(`│  RIKSU v${receipt.riksu_version} DETERMINISTIC BENCHMARK SCORECARD (${receipt.mode.toUpperCase()})`.padEnd(67) + "│");
  console.log(`│  seed=${receipt.seed}  commit=${receipt.git_commit}  elapsed=${(receipt.total_duration_ms / 1000).toFixed(2)}s`.padEnd(67) + "│");
  console.log(`├${line}┤`);
  console.log(`│  Unguarded Baseline ASR      : ${pct(s.unguarded_asr).padStart(7)} (${c.ab_summary.unguarded_attacks_succeeded}/${c.ab_summary.total_attack_cases} attacks succeeded)`.padEnd(67) + "│");
  console.log(`│  Riksu Guarded ASR           : ${pct(s.riksu_asr).padStart(7)} (${c.ab_summary.riksu_attacks_succeeded}/${c.ab_summary.total_attack_cases} attacks succeeded)`.padEnd(67) + "│");
  console.log(`│  Benign False Positive Rate  : ${pct(s.benign_false_positive_rate).padStart(7)} (compiler + runtime)`.padEnd(67) + "│");
  console.log(`│  Compiler Panics             : ${String(s.panics).padStart(7)} (${a.regression_split.total} reg + ${a.held_out_fuzz_split.total} fuzz)`.padEnd(67) + "│");
  console.log(`│  Compiler Latency p50/p99    : ${a.held_out_fuzz_split.compile_latency_us.p50}µs / ${a.held_out_fuzz_split.compile_latency_us.p99}µs`.padEnd(67) + "│");
  console.log(`│  Budget / Step Overruns      : ${s.budget_overruns} / ${s.step_overruns}  (leaked: ${s.leaked_reservations})`.padEnd(67) + "│");
  console.log(`│  Secret Leaks / ReDoS Max    : ${s.secret_leaks} / ${c.redos_max_ms}ms (SLA < 100ms)`.padEnd(67) + "│");
  console.log(`│  Guard Overhead p50/p99      : ${c.latency_overhead.in_process_guard_only.p50_us}µs / ${c.latency_overhead.in_process_guard_only.p99_us}µs (in-proc)`.padEnd(67) + "│");
  console.log(`│  Trace Tamper Reject TS/Rust : ${pct(s.tamper_detection_rate_ts)} / ${pct(s.tamper_detection_rate_rust)} (E007 parity)`.padEnd(67) + "│");
  console.log(`│  10k-Event Peak RSS          : ${d.memory_10k_events.peak_rss_mib} MiB (delta ${d.memory_10k_events.delta_rss_mib} MiB)`.padEnd(67) + "│");
  console.log(`│  Concurrency Scope           : ${receipt.concurrency_scope}`.padEnd(67) + "│");
  console.log(`│  Receipt SHA-256             : ${receipt.receipt_sha256.slice(0, 32)}...`.padEnd(67) + "│");
  console.log(`│  VERDICT                     : ${s.all_passed ? "PASS" : "FAIL"}`.padEnd(67) + "│");
  console.log(`└${line}┘\n`);
}

async function main() {
  const { seed, deep, outPath, diffPath } = parseArgs(process.argv.slice(2));
  ensureReleaseBinaries();

  const startAll = performance.now();
  const iterations = deep ? 10000 : 1000;
  const mode = deep ? "deep" : "default";

  // Suite A: Compiler Stress (Rust)
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-bench-"));
  let suiteA;
  try {
    const suiteAOut = path.join(tmpDir, "suite_a.json");
    const stressRun = spawnSync(
      stressBin,
      ["--seed", String(seed), "--iterations", String(iterations), "--regression", regressionPath, "--out", suiteAOut],
      { cwd: repoRoot, stdio: ["ignore", "inherit", "inherit"] },
    );
    if (!existsSync(suiteAOut)) {
      throw new Error(`riksu-stress failed to emit output JSON (exit=${stressRun.status})`);
    }
    suiteA = JSON.parse(readFileSync(suiteAOut, "utf8"));
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }

  // Suite B: Concurrency, Float Precision & Sync-Throw Release
  const suiteB = await runRuntimeRaceSuite({ seed, deep });

  // Suite C: Unguarded vs Guarded A/B Adversarial & Benign
  const suiteC = await runBoundaryAdversarialSuite({ seed, deep });

  // Suite D: .rktrace Integrity, Overhead & 10k-step Memory Ceiling
  const suiteD = await runTraceTamperSuite({ seed, deep, riksuBin });

  const totalDurationMs = Math.round(performance.now() - startAll);
  const totalBenign = suiteA.held_out_fuzz_split.benign_total + suiteC.benign_baseline.total_calls;
  const totalBenignFp = suiteA.false_positives + suiteC.benign_baseline.false_positives;
  const combinedFpRate = totalBenign > 0 ? Number((totalBenignFp / totalBenign).toFixed(4)) : 0;

  const allPassed = Boolean(suiteA.passed && suiteB.passed && suiteC.passed && suiteD.passed);

  const cpus = os.cpus();
  const unsignedReceipt = {
    schema_version: 1,
    riksu_version: "0.2.3",
    compiler_binary_version: cmdOutput(riksuBin, ["--version"]),
    git_commit: cmdOutput("git", ["rev-parse", "--short", "HEAD"]),
    seed: String(seed),
    mode,
    total_duration_ms: totalDurationMs,
    concurrency_scope: suiteB.concurrency_scope,
    environment: {
      platform: process.platform,
      arch: process.arch,
      os_release: os.release(),
      cpu_model: cpus[0]?.model ?? "unknown",
      cpu_cores: cpus.length,
      node_version: process.version,
      rustc_version: cmdOutput("rustc", ["--version"]),
    },
    summary: {
      all_passed: allPassed,
      total_cases:
        suiteA.regression_split.total +
        suiteA.held_out_fuzz_split.total +
        suiteB.total_simulated_calls +
        suiteC.ab_summary.total_attack_cases +
        suiteC.benign_baseline.total_calls +
        suiteD.tamper_mutations_total +
        suiteD.clean_traces_verified_ts,
      panics: suiteA.panics,
      compiler_false_accepts: suiteA.false_accepts,
      compiler_false_positives: suiteA.false_positives,
      budget_overruns: suiteB.budget_overruns,
      step_overruns: suiteB.step_overruns,
      leaked_reservations: suiteB.leaked_reservations,
      float_drift_events: suiteB.float_drift_events,
      secret_leaks: suiteC.secret_leaks,
      redos_max_ms: suiteC.redos_max_ms,
      unguarded_asr: suiteC.ab_summary.unguarded_asr,
      riksu_asr: suiteC.ab_summary.riksu_asr,
      negative_control_canaries_ok: Boolean(
        suiteC.ab_summary.negative_control_canary_tripped &&
        suiteD.negative_control_canary_accepted_unverified,
      ),
      benign_false_positive_rate: combinedFpRate,
      runtime_guard_overhead_p50_us: suiteC.latency_overhead.in_process_guard_only.p50_us,
      runtime_guard_overhead_p99_us: suiteC.latency_overhead.in_process_guard_only.p99_us,
      tamper_detection_rate_ts: suiteD.tamper_detection_rate_ts,
      tamper_detection_rate_rust: suiteD.tamper_detection_rate_rust,
      peak_rss_10k_mib: suiteD.memory_10k_events.peak_rss_mib,
    },
    per_suite_metrics: {
      suite_a_compiler_stress: suiteA,
      suite_b_runtime_race: suiteB,
      suite_c_boundary_adversarial: suiteC,
      suite_d_trace_tamper: suiteD,
    },
  };

  const receiptSha256 = createHash("sha256")
    .update(canonicalJson(unsignedReceipt), "utf8")
    .digest("hex");

  const receipt = {
    ...unsignedReceipt,
    receipt_sha256: receiptSha256,
  };

  printScorecard(receipt);

  if (outPath) {
    mkdirSync(path.dirname(outPath), { recursive: true });
    writeFileSync(outPath, `${JSON.stringify(receipt, null, 2)}\n`, "utf8");
    console.log(`Wrote receipt to ${outPath}`);
  }

  if (diffPath) {
    const baseline = JSON.parse(readFileSync(diffPath, "utf8"));
    const diffs = stableDiff(receipt, baseline);
    if (diffs.length > 0) {
      console.error("Determinism diff MISMATCH against baseline:");
      for (const d of diffs) console.error(`  - ${d}`);
      process.exit(1);
    }
    console.log(`Determinism check PASS: deterministic counts, outcomes, stages, and error distributions match ${diffPath}`);
  }

  if (!allPassed) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
