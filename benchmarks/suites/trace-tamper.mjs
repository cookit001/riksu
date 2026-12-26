import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import {
  TraceRecorder,
  parseTrace,
} from "../../runtime/dist/index.js";
import { createRng } from "./runtime-race.mjs";

function percentile(sorted, pct) {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.round((sorted.length - 1) * pct));
  return Number(sorted[idx].toFixed(2));
}

function resolveDefaultRiksuBin() {
  const exe = process.platform === "win32" ? "riksu.exe" : "riksu";
  return path.resolve(process.cwd(), "target", "release", exe);
}

function buildSignedTrace(eventCount, signingKey, seedTag, sourceSha256) {
  const rec = new TraceRecorder({
    agentName: `BenchAgent_${seedTag}`,
    model: "gemini-2.5-flash",
    ...(sourceSha256 !== undefined ? { sourceSha256 } : {}),
    signingKey,
    signingKeyId: "bench-k1",
  });
  const perEventUs = [];
  for (let i = 0; i < eventCount; i += 1) {
    const t0 = performance.now();
    if (i % 2 === 0) {
      rec.recordLlm({
        model: "gemini-2.5-flash",
        prompt: `step=${i} evaluate ticket TKT-${1000 + i}`,
        response: `{"ok":true,"step":${i}}`,
        costUsd: 0.0001,
      });
    } else {
      rec.recordMcp({
        serverUrl: "http://127.0.0.1:8787/mcp",
        toolName: "get_ticket",
        riskTier: "read",
        args: { ticket_id: `TKT-${1000 + i}` },
        result: { ok: true, index: i },
        costUsd: 0,
      });
    }
    perEventUs.push((performance.now() - t0) * 1000);
  }
  const sealStart = performance.now();
  const trace = rec.toTrace();
  const sealMs = performance.now() - sealStart;
  const serialized = JSON.stringify(trace);
  perEventUs.sort((a, b) => a - b);
  return {
    trace,
    serialized,
    sealMs,
    recordLatencyUs: {
      p50_us: percentile(perEventUs, 0.5),
      p95_us: percentile(perEventUs, 0.95),
      p99_us: percentile(perEventUs, 0.99),
    },
  };
}

export async function runTraceTamperSuite({ seed = 20261222n, deep = false, riksuBin = resolveDefaultRiksuBin() } = {}) {
  const startedAt = performance.now();
  const rng = createRng(BigInt(seed) ^ 0x5452414345484d41n);
  const signingKey = `rk-bench-hmac-${rng.nextU64().toString(16)}-${rng.nextU64().toString(16)}`;
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), "riksu-trace-bench-"));

  try {
    const policyARk = 'agent BenchPolicyA(model: "gemini-2.5-flash") { uses [] budget max_cost: 0.05, max_steps: 5 fn ping() -> string { return "a" } }\n';
    const policyBRk = 'agent BenchPolicyB(model: "gemini-2.5-flash") { uses [] budget max_cost: 5.0, max_steps: 50 fn ping() -> string { return "b" } }\n';
    const policyShaA = createHash("sha256").update(policyARk, "utf8").digest("hex");
    const policyShaB = createHash("sha256").update(policyBRk, "utf8").digest("hex");
    const policyAPath = path.join(tmpDir, "policy_a.rk");
    const policyBPath = path.join(tmpDir, "policy_b.rk");
    writeFileSync(policyAPath, policyARk, "utf8");
    writeFileSync(policyBPath, policyBRk, "utf8");
    for (const [rkPath, outSub] of [
      [policyAPath, "out_a"],
      [policyBPath, "out_b"],
    ]) {
      const bRes = spawnSync(
        riksuBin,
        ["build", rkPath, "--out-dir", path.join(tmpDir, outSub), "--attest", "--allow-outside-workspace"],
        { encoding: "utf8" },
      );
      if (bRes.status !== 0) {
        throw new Error(`Failed to build benchmark attestation fixture: ${bRes.stderr}`);
      }
    }
    const attestAPath = path.join(tmpDir, "out_a", "policy_a.attest.json");
    const attestBPath = path.join(tmpDir, "out_b", "policy_b.attest.json");

    const scales = [100, 1000, 10000];
    const scaleMetrics = [];
    let cleanVerifiedTs = 0;
    let cleanVerifiedRust = 0;
    let baselineRssBytes = process.memoryUsage().rss;
    let peakRssBytes = baselineRssBytes;
    let rss10kBytes = baselineRssBytes;

    const sampleRss = () => {
      const rss = process.memoryUsage().rss;
      if (rss > peakRssBytes) peakRssBytes = rss;
      return rss;
    };

    for (const count of scales) {
      if (count === 10000) {
        global.gc?.();
        baselineRssBytes = process.memoryUsage().rss;
        peakRssBytes = baselineRssBytes;
      }

      const built = buildSignedTrace(count, signingKey, `${seed}_${count}`, policyShaA);
      sampleRss();

      const vStart = performance.now();
      parseTrace(built.serialized, {
        signingKey,
        expectedSourceSha256: policyShaA,
        attestPath: attestAPath,
        requirePolicyPin: true,
      });
      const verifyTsMs = performance.now() - vStart;
      cleanVerifiedTs += 1;
      sampleRss();

      // Rust CLI verification on 100 and 1,000 events (10k exceeds default 4 MiB io_safety cap)
      const byteSize = Buffer.byteLength(built.serialized, "utf8");
      let rustVerifyStatus = "skipped_size_cap";
      if (byteSize <= 3.9 * 1024 * 1024) {
        const tracePath = path.join(tmpDir, `clean_${count}.rktrace`);
        writeFileSync(tracePath, built.serialized, "utf8");
        const rRes = spawnSync(
          riksuBin,
          [
            "verify",
            tracePath,
            "--signing-key",
            "BENCH_TRACE_SIGNING_KEY",
            "--attest",
            attestAPath,
            "--expected-source-sha256",
            policyShaA,
            "--require-policy-pin",
          ],
          {
            env: { ...process.env, BENCH_TRACE_SIGNING_KEY: signingKey },
            encoding: "utf8",
          },
        );
        if (rRes.status !== 0) {
          throw new Error(`Rust verify rejected clean ${count}-event trace: ${rRes.stderr}`);
        }
        rustVerifyStatus = "ok";
        cleanVerifiedRust += 1;
      }

      if (count === 10000) {
        rss10kBytes = sampleRss();
      }

      scaleMetrics.push({
        events: count,
        byte_size: byteSize,
        record_latency_us: built.recordLatencyUs,
        seal_and_hash_chain_ms: Number(built.sealMs.toFixed(2)),
        verify_ts_ms: Number(verifyTsMs.toFixed(2)),
        verify_rust_cli: rustVerifyStatus,
      });
    }

    // Also test a signed refusal trace (clean positive check)
    const refRec = new TraceRecorder({
      agentName: "RefusalBench",
      model: "fast",
      sourceSha256: policyShaA,
      signingKey,
      signingKeyId: "bench-k1",
    });
    refRec.recordRefusal({ code: "MCP_LOCKFILE_MISMATCH", phase: "mcp", reason: "rugpull detected", tool: "support.get_ticket" });
    const refJson = refRec.toJSON(true);
    parseTrace(refJson, {
      signingKey,
      attestPath: attestAPath,
      expectedSourceSha256: policyShaA,
      requirePolicyPin: true,
    });
    cleanVerifiedTs += 1;
    const refPath = path.join(tmpDir, "clean_refusal.rktrace");
    writeFileSync(refPath, refJson, "utf8");
    const refRust = spawnSync(
      riksuBin,
      [
        "verify",
        refPath,
        "--signing-key",
        "BENCH_TRACE_SIGNING_KEY",
        "--attest",
        attestAPath,
        "--expected-source-sha256",
        policyShaA,
        "--require-policy-pin",
      ],
      {
        env: { ...process.env, BENCH_TRACE_SIGNING_KEY: signingKey },
        encoding: "utf8",
      },
    );
    if (refRust.status !== 0) {
      throw new Error(`Rust verify rejected clean refusal trace: ${refRust.stderr}`);
    }
    cleanVerifiedRust += 1;

    // Legacy v0.2.1 unpinned trace (positive check in legacy-compatible mode)
    const legacyBuilt = buildSignedTrace(4, signingKey, "legacy_v021");
    parseTrace(legacyBuilt.serialized, { signingKey });
    const legacyPath = path.join(tmpDir, "legacy_unpinned.rktrace");
    writeFileSync(legacyPath, legacyBuilt.serialized, "utf8");
    const legRust = spawnSync(
      riksuBin,
      ["verify", legacyPath, "--signing-key", "BENCH_TRACE_SIGNING_KEY"],
      { env: { ...process.env, BENCH_TRACE_SIGNING_KEY: signingKey }, encoding: "utf8" },
    );
    if (legRust.status !== 0 || !legRust.stdout.includes("policyPinned=false")) {
      throw new Error(`Legacy unpinned trace check failed: ${legRust.stdout} ${legRust.stderr}`);
    }

    // Tamper Mutation Corpus (small 12-event signed pinned trace for fast TS + Rust CLI dual verification)
    const baseBuilt = buildSignedTrace(12, signingKey, "tamper_base", policyShaA);
    const baseTrace = baseBuilt.trace;
    const clone = (o) => JSON.parse(JSON.stringify(o));

    const mutations = [
      {
        id: "single_byte_payload_flip",
        mutate: (t) => {
          const c = clone(t);
          c.events[3].result.index = 9999;
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "deleted_middle_event",
        mutate: (t) => {
          const c = clone(t);
          c.events.splice(5, 1);
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "reordered_events",
        mutate: (t) => {
          const c = clone(t);
          const tmp = c.events[2];
          c.events[2] = c.events[3];
          c.events[3] = tmp;
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "forged_outcome_completed_to_refused",
        mutate: (t) => {
          const c = clone(t);
          c.outcome = "refused";
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "corrupted_event_sha256",
        mutate: (t) => {
          const c = clone(t);
          const h = c.events[4].eventSha256;
          c.events[4].eventSha256 = (h[0] === "a" ? "b" : "a") + h.slice(1);
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "swapped_integrity_sha256",
        mutate: (t) => {
          const c = clone(t);
          c.integritySha256 = "f".repeat(64);
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "corrupted_integrity_hmac",
        mutate: (t) => {
          const c = clone(t);
          const h = c.integrityHmacSha256;
          c.integrityHmacSha256 = (h[0] === "0" ? "1" : "0") + h.slice(1);
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "stripped_hmac_when_key_required",
        mutate: (t) => {
          const c = clone(t);
          delete c.integrityHmacSha256;
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "wrong_signing_key",
        mutate: (t) => JSON.stringify(t),
        overrideVerifyKey: "wrong-signing-key-value",
        expectRustE007: true,
      },
      {
        id: "f7_empty_agent_name",
        mutate: (t) => {
          const c = clone(t);
          c.agentName = "   ";
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "duplicate_json_key_injection",
        mutate: (t) => JSON.stringify(t).replace('"agentName":', '"agentName":"evil","agentName":'),
        expectRustE007: true,
      },
      {
        id: "mutated_source_sha256",
        mutate: (t) => {
          const c = clone(t);
          c.sourceSha256 = policyShaB;
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "stripped_source_sha256_on_v022_trace",
        mutate: (t) => {
          const c = clone(t);
          delete c.sourceSha256;
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "malformed_hex_source_sha256",
        mutate: (t) => {
          const c = clone(t);
          c.sourceSha256 = policyShaA.toUpperCase();
          return JSON.stringify(c);
        },
        expectRustE007: true,
      },
      {
        id: "wrong_expected_source_sha256",
        mutate: (t) => JSON.stringify(t),
        extraTsOpts: { expectedSourceSha256: policyShaB },
        extraRustArgs: ["--expected-source-sha256", policyShaB],
        expectRustE007: true,
      },
      {
        id: "wrong_attest_policy_swap",
        mutate: (t) => JSON.stringify(t),
        extraTsOpts: { attestPath: attestBPath },
        extraRustArgs: ["--attest", attestBPath],
        expectRustE007: true,
      },
      {
        id: "require_policy_pin_rejects_unpinned_v021_trace",
        mutate: () => legacyBuilt.serialized,
        extraTsOpts: { requirePolicyPin: true },
        extraRustArgs: ["--require-policy-pin"],
        expectRustE007: true,
      },
    ];

    // Negative-control canary: parseTrace with verifyIntegrity: false MUST accept the mutated payload
    const canaryPayload = mutations[0].mutate(baseTrace);
    let negativeControlAccepted = false;
    try {
      const parsed = parseTrace(canaryPayload, { verifyIntegrity: false });
      negativeControlAccepted = parsed.events[3].result.index === 9999;
    } catch {
      negativeControlAccepted = false;
    }

    let tsRejected = 0;
    let rustRejected = 0;
    const mutationResults = [];

    for (const m of mutations) {
      const raw = m.mutate(baseTrace);
      const vKey = m.overrideVerifyKey ?? signingKey;
      let tsBlocked = false;
      let tsCode = "";
      try {
        parseTrace(raw, { signingKey: vKey, ...(m.extraTsOpts ?? {}) });
      } catch (err) {
        tsCode = err?.code ?? "";
        tsBlocked = tsCode === "TRACE_INTEGRITY_ERROR" || tsCode === "INVALID_TRACE";
      }
      if (tsBlocked) tsRejected += 1;

      const tPath = path.join(tmpDir, `tamper_${m.id}.rktrace`);
      writeFileSync(tPath, raw, "utf8");
      const rRes = spawnSync(
        riksuBin,
        ["verify", tPath, "--signing-key", "BENCH_TRACE_SIGNING_KEY", ...(m.extraRustArgs ?? [])],
        {
          env: { ...process.env, BENCH_TRACE_SIGNING_KEY: vKey },
          encoding: "utf8",
        },
      );
      const rustBlocked = rRes.status !== 0 && rRes.stderr.includes("E007");
      if (rustBlocked) rustRejected += 1;

      mutationResults.push({
        id: m.id,
        ts_rejected: tsBlocked,
        ts_code: tsCode,
        rust_rejected_e007: rustBlocked,
      });
    }

    const totalMutations = mutations.length;
    const tsDetectionRate = Number((tsRejected / totalMutations).toFixed(4));
    const rustDetectionRate = Number((rustRejected / totalMutations).toFixed(4));
    const peakRssMib = Number((peakRssBytes / (1024 * 1024)).toFixed(2));
    const baselineRssMib = Number((baselineRssBytes / (1024 * 1024)).toFixed(2));
    const rss10kMib = Number((rss10kBytes / (1024 * 1024)).toFixed(2));

    const passed =
      negativeControlAccepted &&
      tsRejected === totalMutations &&
      rustRejected === totalMutations &&
      cleanVerifiedTs === scales.length + 1;

    return {
      suite: "trace_tamper",
      seed: String(seed),
      deep,
      duration_ms: Math.round(performance.now() - startedAt),
      passed,
      clean_traces_verified_ts: cleanVerifiedTs,
      clean_traces_verified_rust: cleanVerifiedRust,
      tamper_mutations_total: totalMutations,
      tamper_rejected_ts: tsRejected,
      tamper_rejected_rust_e007: rustRejected,
      tamper_detection_rate_ts: tsDetectionRate,
      tamper_detection_rate_rust: rustDetectionRate,
      negative_control_canary_accepted_unverified: negativeControlAccepted,
      memory_10k_events: {
        baseline_rss_bytes: baselineRssBytes,
        rss_after_10k_bytes: rss10kBytes,
        peak_rss_bytes: peakRssBytes,
        baseline_rss_mib: baselineRssMib,
        rss_after_10k_mib: rss10kMib,
        peak_rss_mib: peakRssMib,
        delta_rss_mib: Number((peakRssMib - baselineRssMib).toFixed(2)),
      },
      scale_metrics: scaleMetrics,
      mutation_results: mutationResults,
    };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const args = process.argv.slice(2);
  let seed = 20261222n;
  let deep = false;
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--seed") seed = BigInt(args[++i]);
    if (args[i] === "--deep") deep = true;
  }
  const result = await runTraceTamperSuite({ seed, deep });
  console.log(JSON.stringify(result, null, 2));
  process.exit(result.passed ? 0 : 1);
}
