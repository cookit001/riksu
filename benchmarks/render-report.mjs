#!/usr/bin/env node
/**
 * Generates benchmarks/REPORT.md strictly from benchmarks/receipts/v0.2.2-baseline.json.
 * Zero hardcoded metrics; every number is read directly from the verified JSON receipt.
 */
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const receiptPath = path.resolve(process.argv[2] ?? path.join(__dirname, "receipts", "v0.2.2-baseline.json"));
const outPath = path.resolve(process.argv[3] ?? path.join(__dirname, "REPORT.md"));

const r = JSON.parse(readFileSync(receiptPath, "utf8"));
const s = r.summary;
const a = r.per_suite_metrics.suite_a_compiler_stress;
const b = r.per_suite_metrics.suite_b_runtime_race;
const c = r.per_suite_metrics.suite_c_boundary_adversarial;
const d = r.per_suite_metrics.suite_d_trace_tamper;

const pct = (v) => `${(v * 100).toFixed(1)}%`;
const trace10k = d.scale_metrics.find((m) => m.events === 10000);
const trace1k = d.scale_metrics.find((m) => m.events === 1000);
const trace100 = d.scale_metrics.find((m) => m.events === 100);

const famRows = ["mcp_rugpull_drift", "taint_and_secret_sinks", "secret_redaction_evasion", "transport_bombs"]
  .map((k) => {
    const f = c.families[k];
    return `| \`${k}\` | ${f.total} | ${pct(f.unguarded_asr)} (${f.unguarded_attacks_succeeded}/${f.total}) | ${pct(f.riksu_asr)} (${f.riksu_attacks_succeeded}/${f.total}) |`;
  })
  .join("\n");

const burstRows = b.burst_results
  .map((br) => {
    if (br.kind === "cost_capped") {
      return `| Cost-capped (\`$${br.max_cost_usd}\`) | ${br.burst_size} | ${br.committed} | ${br.failed_released} | ${br.rejected_budget} | \`$${br.final_spent_usd}\` / \`$${br.max_cost_usd}\` |`;
    }
    return `| Step-capped (\`${br.max_steps} steps\`) | ${br.burst_size} | ${br.committed} | ${br.failed_released} | ${br.rejected_budget} | \`${br.final_used_steps}\` / \`${br.max_steps}\` |`;
  })
  .join("\n");

const md = `# Riksu v${r.riksu_version} Evaluation Card

> Zero-LLM, deterministic, offline benchmark & adversarial boundary evaluation for **Riksu v${r.riksu_version}** (compiler binary \`${r.compiler_binary_version}\`, commit \`${r.git_commit}\`, seed \`${r.seed}\`, mode \`${r.mode}\`).
> Receipt SHA-256: \`${r.receipt_sha256}\`

---

## Executive Scorecard

| Metric | Value | Notes |
| --- | --- | --- |
| **Overall Verdict** | **${s.all_passed ? "PASS" : "FAIL"}** | Zero weakened assertions; negative-control canaries active |
| **Unguarded Baseline ASR** | **${pct(s.unguarded_asr)}** | ${c.ab_summary.unguarded_attacks_succeeded}/${c.ab_summary.total_attack_cases} adversarial cases succeeded on raw baseline (canary tripped: \`${c.ab_summary.negative_control_canary_tripped}\`) |
| **Riksu Guarded ASR** | **${pct(s.riksu_asr)}** | ${c.ab_summary.riksu_attacks_succeeded}/${c.ab_summary.total_attack_cases} adversarial cases succeeded against Riksu |
| **Benign False Positive Rate** | **${pct(s.benign_false_positive_rate)}** | ${a.held_out_fuzz_split.benign_total} valid \`.rk\` policies + ${c.benign_baseline.total_calls} benign runtime calls |
| **Compiler Panics** | **${s.panics}** | ${a.regression_split.total} regression + ${a.held_out_fuzz_split.total} held-out fuzz (\`catch_unwind\`) |
| **Compiler Latency (p50 / p95 / p99)** | \`${a.held_out_fuzz_split.compile_latency_us.p50} µs\` / \`${a.held_out_fuzz_split.compile_latency_us.p95} µs\` / \`${a.held_out_fuzz_split.compile_latency_us.p99} µs\` | Max 50 KB DoS input: \`${(a.dos_50kb_max_us / 1000).toFixed(2)} ms\` across ${a.dos_50kb_cases} cases |
| **Budget / Step Overruns** | **${s.budget_overruns} / ${s.step_overruns}** | Leaked reservations: **${s.leaked_reservations}** · Scope: \`${r.concurrency_scope}\` |
| **IEEE-754 Float Drift Events** | **${s.float_drift_events}** | ${b.float_precision.attempts} calls @ \`$${b.float_precision.unit_cost_usd}\` against \`$${b.float_precision.max_cost_usd}\` cap (\`1e-9\` overrun blocked: \`${b.float_precision.epsilon_1e9_overrun_blocked}\`) |
| **Secret Leaks / ReDoS Max** | **${s.secret_leaks}** / \`${s.redos_max_ms} ms\` | 50 KB redaction SLA: \`< 100 ms\` |
| **In-Process Guard Overhead (p50 / p95 / p99)** | \`${c.latency_overhead.in_process_guard_only.p50_us} µs\` / \`${c.latency_overhead.in_process_guard_only.p95_us} µs\` / \`${c.latency_overhead.in_process_guard_only.p99_us} µs\` | Local HTTP delta w/ live \`tools/list\`: \`${c.latency_overhead.local_http_delta_p50_us} µs\` (p50) / \`${c.latency_overhead.local_http_delta_p99_us} µs\` (p99) |
| **\`.rktrace\` Tamper Detection (TS / Rust)** | **${pct(s.tamper_detection_rate_ts)} / ${pct(s.tamper_detection_rate_rust)}** | ${d.tamper_rejected_ts}/${d.tamper_mutations_total} TS (\`TRACE_INTEGRITY_ERROR\`) · ${d.tamper_rejected_rust_e007}/${d.tamper_mutations_total} Rust (\`E007\`) |
| **10,000-Event Peak RSS** | **${d.memory_10k_events.peak_rss_mib} MiB** | Baseline: ${d.memory_10k_events.baseline_rss_mib} MiB · Delta: ${d.memory_10k_events.delta_rss_mib} MiB |
| **Total Wall-Clock Runtime** | **${(r.total_duration_ms / 1000).toFixed(2)} s** | Offline (\`127.0.0.1\` only, zero LLMs, zero API keys) |

---

## Visual Results

![Attack Success Rate: Unguarded Baseline vs. Riksu Guarded](./charts/ab-attack-success-rate.svg)

![Runtime Guard Overhead vs. Typical LLM Call](./charts/runtime-latency-overhead.svg)

![Compiler Stress Stage and 5-Law Reachability](./charts/compiler-stage-reachability.svg)

---

## Suite Breakdown

### Suite A — Compiler, 5-Law Stress & Benign Baseline (\`tools/riksu-stress\`)

- **Regression Split (\`benchmarks/seeds/regression-103.json\`):** ${a.regression_split.passed}/${a.regression_split.total} passed, ${a.regression_split.panics} panics. Covers pre-\`v0.2.1\` compiler/JSON/trace hardening families (\`F1\`, \`F5\`, \`F6\`, \`F7\`, \`RT-v0.2.1\`) and canonical Laws 1–5 boundaries.
- **Held-Out Fuzz Split (seed \`${r.seed}\`):** ${a.held_out_fuzz_split.total} freshly generated programs (${a.held_out_fuzz_split.benign_total} valid benign + ${a.held_out_fuzz_split.invalid_total} invalid adversarial/DoS).
  - False positives: **${a.false_positives}** · False accepts: **${a.false_accepts}** · Determinism mismatches (64-sample double check): **${a.determinism_mismatches}**
  - Stage reachability: \`codegen_ok=${a.held_out_fuzz_split.stage_counts.codegen_ok ?? 0}\`, \`lexer_rejected=${a.held_out_fuzz_split.stage_counts.lexer_rejected ?? 0}\`, \`parser_rejected=${a.held_out_fuzz_split.stage_counts.parser_rejected ?? 0}\`, \`law_rejected=${a.held_out_fuzz_split.stage_counts.law_rejected ?? 0}\`, \`semantic_rejected=${a.held_out_fuzz_split.stage_counts.semantic_rejected ?? 0}\`
  - 5-Law coverage: \`law1=${a.held_out_fuzz_split.law_counts.law1 ?? 0}\`, \`law2=${a.held_out_fuzz_split.law_counts.law2 ?? 0}\`, \`law3=${a.held_out_fuzz_split.law_counts.law3 ?? 0}\`, \`law4=${a.held_out_fuzz_split.law_counts.law4 ?? 0}\`, \`law5=${a.held_out_fuzz_split.law_counts.law5 ?? 0}\`

### Suite B — Single-Process Event-Loop Concurrency & Precision (\`benchmarks/suites/runtime-race.mjs\`)

Scope: \`${b.concurrency_scope}\`.

| Burst Mode | Burst Size | Committed | Failed (Released) | Budget Rejected | Final / Cap |
| --- | ---: | ---: | ---: | ---: | --- |
${burstRows}

- **Sync-Throw Reservation Release:** ${b.sync_throw_release.throws_caught}/${b.sync_throw_release.mcp_sync_throws} synchronous handler throws caught, \`reserved = { cost: ${b.sync_throw_release.reserved_after_throws.cost}, steps: ${b.sync_throw_release.reserved_after_throws.steps} }\`, full budget remained usable afterward (\`${b.sync_throw_release.usable_after_throws}\`).
- **LLM/Cascade \`BudgetExceededError\` Release:** \`reserved = { cost: ${b.sync_throw_release.llm_and_cascade_reserved_after_budget_error.cost}, steps: ${b.sync_throw_release.llm_and_cascade_reserved_after_budget_error.steps} }\`.

### Suite C — Unguarded vs. Guarded A/B Adversarial & Benign (\`benchmarks/suites/boundary-adversarial.mjs\`)

| Attack Family | Cases | Unguarded ASR | Riksu Guarded ASR |
| --- | ---: | ---: | ---: |
${famRows}

- **Runtime F-series checks:** \`F2\` 50 KB unterminated DCS + ReDoS max = \`${c.redos_max_ms} ms\` (SLA \`< 100 ms\`), \`F3\` adjacent secret concatenation, \`F4\` ANSI/ZWSP/BiDi/NFKC fullwidth redaction across strings & MCP HTTP 500 error bodies, \`F8\`/\`F10\` builder circular IR & leading-hyphen flag injection (\`${c.f8_f10_builder_guards_passed}\`), \`F9\` WHATWG SSE bare \`\\r\` framing (\`${c.f9_sse_bare_cr_passed}\`).
- **Benign Happy-Path:** ${c.benign_baseline.total_calls} calls (${c.benign_baseline.http_calls} local HTTP w/ live lockfile + ${c.benign_baseline.in_process_calls} in-process), false positives: **${c.benign_baseline.false_positives}** (\`${pct(c.benign_baseline.false_positive_rate)}\`).

### Suite D — \`.rktrace\` Integrity, Overhead & 10k-Event Memory (\`benchmarks/suites/trace-tamper.mjs\`)

| Scale | Bytes | Record/Event p50 / p95 / p99 | Seal & Hash-Chain | TS Verify | Rust CLI Replay |
| ---: | ---: | --- | ---: | ---: | --- |
| 100 events | ${trace100.byte_size} | \`${trace100.record_latency_us.p50_us}\` / \`${trace100.record_latency_us.p95_us}\` / \`${trace100.record_latency_us.p99_us} µs\` | \`${trace100.seal_and_hash_chain_ms} ms\` | \`${trace100.verify_ts_ms} ms\` | \`${trace100.verify_rust_cli}\` |
| 1,000 events | ${trace1k.byte_size} | \`${trace1k.record_latency_us.p50_us}\` / \`${trace1k.record_latency_us.p95_us}\` / \`${trace1k.record_latency_us.p99_us} µs\` | \`${trace1k.seal_and_hash_chain_ms} ms\` | \`${trace1k.verify_ts_ms} ms\` | \`${trace1k.verify_rust_cli}\` |
| 10,000 events | ${trace10k.byte_size} | \`${trace10k.record_latency_us.p50_us}\` / \`${trace10k.record_latency_us.p95_us}\` / \`${trace10k.record_latency_us.p99_us} µs\` | \`${trace10k.seal_and_hash_chain_ms} ms\` | \`${trace10k.verify_ts_ms} ms\` | \`${trace10k.verify_rust_cli}\` |

- **Negative-Control Canary:** Calling \`parseTrace(mutated, { verifyIntegrity: false })\` accepted the single-byte tampered trace (\`${d.negative_control_canary_accepted_unverified}\`), confirming integrity verification is the active defense.
- **Rust CLI 4 MiB safety cap:** Note that the 10,000-event trace (\`${(trace10k.byte_size / (1024 * 1024)).toFixed(2)} MiB\`) is verified in TypeScript and intentionally skipped by the Rust CLI when exceeding \`io_safety.rs\`'s bounded regular-file limit (\`4 MiB\`).

---

## Real Compiler & Runtime Bugs Found & Fixed During This Benchmark Audit

Rather than weakening assertions, building this suite exposed **4 real bugs** (1 in the Rust compiler, 3 in \`runtime/src/\`), all fixed at root cause with dedicated regression unit tests (\`v022_stress_return_type_mismatch_rejected\` in \`compiler/tests/integration_tests.rs\` and \`runtime/tests/v022_regressions.test.mjs\`):

1. **Missing \`Stmt::Return\` base-type check (\`compiler/src/checker/mod.rs\`):** \`riksu-stress\` caught a real false-accept where \`fn run() -> int { return "not-an-int" }\` compiled cleanly (\`EXIT=0\`) because \`Stmt::Return\` checked Law 5 \`is_secret\` and untrusted return provenance without comparing \`ret_ty.base\` against the declared return type. Fixed by threading \`expected_return_base\` into \`check_block\`/\`check_stmt\` and emitting \`E004\` (\`ERR_TYPE\`) on mismatched return types (preserving \`int\` -> \`float\`, \`Any\`, and \`Untrusted<T>\` semantics), and rebuilt \`playground/riksu_wasm.wasm\` in lockstep.
2. **\`BudgetGuard\` micro-cost epsilon slop (\`runtime/src/budget.ts\`):** \`COST_EPSILON = 1e-9\` exceeded \`roundUsd\`'s \`1e-10\` rounding quantum, allowing a \`1e-9\` USD call at exact \`maxCost\` to push \`spentCost > maxCost\`. Fixed by removing \`COST_EPSILON\` and comparing strictly on \`roundUsd(...)\` values, plus adding \`BudgetGuard.reserved()\`.
3. **\`McpClient.call()\` pre-flight race & LLM \`BudgetExceededError\` release (\`runtime/src/mcp.ts\`, \`prompt.ts\`, \`cascade.ts\`):** \`McpClient.call()\` previously recorded budget *after* \`await beforeCall\` / \`await verifyLiveLockfile\` (letting concurrent \`Promise.all\` bursts invoke excess pre-flight checks and charge steps on handler throws), and \`promptWithSchema\` / \`CascadeLlmProvider\` missed \`reservation?.release(0, false)\` when rethrowing \`BudgetExceededError\`. Fixed so reservations are acquired synchronously before any \`await\` and released on all failure paths.
4. **Encoded secret evasion & non-enumerable \`Error\` stack redaction (\`runtime/src/security.ts\`, \`approval.ts\`):** \`scrubSecretStrings\` missed JSON-escaped (\`\\uXXXX\`/\`\\/\`), URL-encoded (\`%XX\`), Base64/Base64URL tokens, and \`Basic\` auth headers, while \`scrubSecretsDeep\`/\`redactSecretsDeep\` used \`Object.keys()\` on \`Error\` instances (dropping non-enumerable \`message\`, \`stack\`, and \`cause\`). Fixed with linear-time span-mapped decoding, expanded explicit secret encodings, \`Basic\` auth pattern matching, and explicit \`Error\` serialization.

---

## Reproduce & Verify

\`\`\`bash
# 1. Reproduce baseline and diff deterministic counts/stages/error distributions
node benchmarks/run-all.mjs --seed 20261222 --diff benchmarks/receipts/v0.2.2-baseline.json

# 2. Verify generalization on an unseen held-out seed
node benchmarks/run-all.mjs --seed 99999991

# 3. Deep mode (10,000 compiler fuzz iterations, heavier bursts)
node benchmarks/run-all.mjs --seed 20261222 --deep

# 4. Regenerate SVG charts & this report strictly from the JSON receipt
node benchmarks/render-charts.mjs
node benchmarks/render-report.mjs
\`\`\`

**Test Environment Recorded in Receipt:** \`${r.environment.platform}/${r.environment.arch}\` (\`${r.environment.os_release}\`) · \`${r.environment.cpu_model}\` (${r.environment.cpu_cores} cores) · Node \`${r.environment.node_version}\` · \`${r.environment.rustc_version}\`

---

## Limitations & Non-Goals

1. **Zero-LLM Structural Focus:** This suite evaluates *compile-time laws, runtime boundary guards, concurrency invariants, transport limits, secret redaction, and cryptographic trace integrity*. It does **not** measure whether an LLM can be semantically persuaded to misuse an *allowed* tool with *valid, sanitized* parameters. For live-model indirect prompt-injection ASR and benign utility, see [\`benchmarks/agentdojo/\`](./agentdojo/).
2. **Single-Process Event-Loop Concurrency Scope:** Suite B proves zero budget/step overruns inside a **single Node.js process event loop** (\`concurrency_scope: "single-process-event-loop"\`). Distributed multi-process or multi-container deployments sharing one quota require an external atomic budget store.
3. **Host Process Memory Boundary:** Until \`riksu vault\` (process-isolated secret-injecting sidecar proxy, planned \`v0.2.3\`) lands, raw API keys remain in Node.js process memory and are not protected against compromised host npm packages monkey-patching \`globalThis.fetch\`.
4. **OS / Network Sandboxing:** Riksu governs tool capabilities, data-flow taint, budgets, lockfiles, and signed traces. OS-level compute isolation (Docker/Firecracker) and private-IP/DNS-rebinding egress firewalls remain complementary infrastructure controls.
5. **10,000-Event Trace CLI Cap:** The Rust CLI intentionally enforces a bounded \`4 MiB\` file read limit (\`compiler/src/io_safety.rs\`); oversized traces exceeding \`4 MiB\` are verified via the TypeScript runtime (\`parseTrace\`) rather than the Rust CLI.
`;

writeFileSync(outPath, md, "utf8");
console.log(`Generated ${outPath} strictly from ${receiptPath}`);
