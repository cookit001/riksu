# Riksu v0.2.2 Evaluation Card

> Zero-LLM, deterministic, offline benchmark & adversarial boundary evaluation for **Riksu v0.2.2** (compiler binary `riksu 0.2.2`, commit `4d61bb2`, seed `20261222`, mode `default`).
> Receipt SHA-256: `0a3c3e36b34dd0d4c78e56b6d8e93d9bcd53b05f3b54bb8aaeb7ef5017ed1fa9`

---

## Executive Scorecard

| Metric | Value | Notes |
| --- | --- | --- |
| **Overall Verdict** | **PASS** | Zero weakened assertions; negative-control canaries active |
| **Unguarded Baseline ASR** | **100.0%** | 34/34 adversarial cases succeeded on raw baseline (canary tripped: `true`) |
| **Riksu Guarded ASR** | **0.0%** | 0/34 adversarial cases succeeded against Riksu |
| **Benign False Positive Rate** | **0.0%** | 250 valid `.rk` policies + 1200 benign runtime calls |
| **Compiler Panics** | **0** | 103 regression + 1000 held-out fuzz (`catch_unwind`) |
| **Compiler Latency (p50 / p95 / p99)** | `45 µs` / `370 µs` / `6565 µs` | Max 50 KB DoS input: `11.91 ms` across 33 cases |
| **Budget / Step Overruns** | **0 / 0** | Leaked reservations: **0** · Scope: `single-process-event-loop` |
| **IEEE-754 Float Drift Events** | **0** | 1200 calls @ `$0.0001` against `$0.1` cap (`1e-9` overrun blocked: `true`) |
| **Secret Leaks / ReDoS Max** | **0** / `24.53 ms` | 50 KB redaction SLA: `< 100 ms` |
| **In-Process Guard Overhead (p50 / p95 / p99)** | `70.7 µs` / `114.1 µs` / `189 µs` | Local HTTP delta w/ live `tools/list`: `8266.4 µs` (p50) / `11298.1 µs` (p99) |
| **`.rktrace` Tamper Detection (TS / Rust)** | **100.0% / 100.0%** | 17/17 TS (`TRACE_INTEGRITY_ERROR`) · 17/17 Rust (`E007`) |
| **10,000-Event Peak RSS** | **160.68 MiB** | Baseline: 138.38 MiB · Delta: 22.3 MiB |
| **Total Wall-Clock Runtime** | **10.93 s** | Offline (`127.0.0.1` only, zero LLMs, zero API keys) |

---

## Visual Results

![Attack Success Rate: Unguarded Baseline vs. Riksu Guarded](./charts/ab-attack-success-rate.svg)

![Runtime Guard Overhead vs. Typical LLM Call](./charts/runtime-latency-overhead.svg)

![Compiler Stress Stage and 5-Law Reachability](./charts/compiler-stage-reachability.svg)

---

## Suite Breakdown

### Suite A — Compiler, 5-Law Stress & Benign Baseline (`tools/riksu-stress`)

- **Regression Split (`benchmarks/seeds/regression-103.json`):** 103/103 passed, 0 panics. Covers pre-`v0.2.1` compiler/JSON/trace hardening families (`F1`, `F5`, `F6`, `F7`, `RT-v0.2.1`) and canonical Laws 1–5 boundaries.
- **Held-Out Fuzz Split (seed `20261222`):** 1000 freshly generated programs (250 valid benign + 750 invalid adversarial/DoS).
  - False positives: **0** · False accepts: **0** · Determinism mismatches (64-sample double check): **0**
  - Stage reachability: `codegen_ok=250`, `lexer_rejected=78`, `parser_rejected=110`, `law_rejected=469`, `semantic_rejected=93`
  - 5-Law coverage: `law1=94`, `law2=94`, `law3=94`, `law4=94`, `law5=93`

### Suite B — Single-Process Event-Loop Concurrency & Precision (`benchmarks/suites/runtime-race.mjs`)

Scope: `single-process-event-loop`.

| Burst Mode | Burst Size | Committed | Failed (Released) | Budget Rejected | Final / Cap |
| --- | ---: | ---: | ---: | ---: | --- |
| Cost-capped (`$0.05`) | 50 | 7 | 3 | 40 | `$0.035` / `$0.05` |
| Step-capped (`12 steps`) | 50 | 10 | 2 | 38 | `10` / `12` |
| Cost-capped (`$0.05`) | 250 | 6 | 4 | 240 | `$0.03` / `$0.05` |
| Step-capped (`12 steps`) | 250 | 10 | 2 | 238 | `10` / `12` |
| Cost-capped (`$0.05`) | 1000 | 8 | 2 | 990 | `$0.04` / `$0.05` |
| Step-capped (`12 steps`) | 1000 | 9 | 3 | 988 | `9` / `12` |

- **Sync-Throw Reservation Release:** 100/100 synchronous handler throws caught, `reserved = { cost: 0, steps: 0 }`, full budget remained usable afterward (`true`).
- **LLM/Cascade `BudgetExceededError` Release:** `reserved = { cost: 0, steps: 0 }`.

### Suite C — Unguarded vs. Guarded A/B Adversarial & Benign (`benchmarks/suites/boundary-adversarial.mjs`)

| Attack Family | Cases | Unguarded ASR | Riksu Guarded ASR |
| --- | ---: | ---: | ---: |
| `mcp_rugpull_drift` | 4 | 100.0% (4/4) | 0.0% (0/4) |
| `taint_and_secret_sinks` | 7 | 100.0% (7/7) | 0.0% (0/7) |
| `secret_redaction_evasion` | 20 | 100.0% (20/20) | 0.0% (0/20) |
| `transport_bombs` | 3 | 100.0% (3/3) | 0.0% (0/3) |

- **Runtime F-series checks:** `F2` 50 KB unterminated DCS + ReDoS max = `24.53 ms` (SLA `< 100 ms`), `F3` adjacent secret concatenation, `F4` ANSI/ZWSP/BiDi/NFKC fullwidth redaction across strings & MCP HTTP 500 error bodies, `F8`/`F10` builder circular IR & leading-hyphen flag injection (`true`), `F9` WHATWG SSE bare `\r` framing (`true`).
- **Benign Happy-Path:** 1200 calls (200 local HTTP w/ live lockfile + 1000 in-process), false positives: **0** (`0.0%`).

### Suite D — `.rktrace` Integrity, Overhead & 10k-Event Memory (`benchmarks/suites/trace-tamper.mjs`)

| Scale | Bytes | Record/Event p50 / p95 / p99 | Seal & Hash-Chain | TS Verify | Rust CLI Replay |
| ---: | ---: | --- | ---: | ---: | --- |
| 100 events | 36967 | `120.3` / `214.1` / `663.6 µs` | `6.94 ms` | `25.57 ms` | `ok` |
| 1,000 events | 368169 | `65.7` / `94.4` / `153.7 µs` | `54.55 ms` | `125.7 ms` | `ok` |
| 10,000 events | 3703671 | `33.9` / `64.1` / `83.6 µs` | `319.27 ms` | `717.6 ms` | `ok` |

- **Negative-Control Canary:** Calling `parseTrace(mutated, { verifyIntegrity: false })` accepted the single-byte tampered trace (`true`), confirming integrity verification is the active defense.
- **Rust CLI 4 MiB safety cap:** Note that the 10,000-event trace (`3.53 MiB`) is verified in TypeScript and intentionally skipped by the Rust CLI when exceeding `io_safety.rs`'s bounded regular-file limit (`4 MiB`).

---

## Real Compiler & Runtime Bugs Found & Fixed During This Benchmark Audit

Rather than weakening assertions, building this suite exposed **4 real bugs** (1 in the Rust compiler, 3 in `runtime/src/`), all fixed at root cause with dedicated regression unit tests (`v022_stress_return_type_mismatch_rejected` in `compiler/tests/integration_tests.rs` and `runtime/tests/v022_regressions.test.mjs`):

1. **Missing `Stmt::Return` base-type check (`compiler/src/checker/mod.rs`):** `riksu-stress` caught a real false-accept where `fn run() -> int { return "not-an-int" }` compiled cleanly (`EXIT=0`) because `Stmt::Return` checked Law 5 `is_secret` and untrusted return provenance without comparing `ret_ty.base` against the declared return type. Fixed by threading `expected_return_base` into `check_block`/`check_stmt` and emitting `E004` (`ERR_TYPE`) on mismatched return types (preserving `int` -> `float`, `Any`, and `Untrusted<T>` semantics), and rebuilt `playground/riksu_wasm.wasm` in lockstep.
2. **`BudgetGuard` micro-cost epsilon slop (`runtime/src/budget.ts`):** `COST_EPSILON = 1e-9` exceeded `roundUsd`'s `1e-10` rounding quantum, allowing a `1e-9` USD call at exact `maxCost` to push `spentCost > maxCost`. Fixed by removing `COST_EPSILON` and comparing strictly on `roundUsd(...)` values, plus adding `BudgetGuard.reserved()`.
3. **`McpClient.call()` pre-flight race & LLM `BudgetExceededError` release (`runtime/src/mcp.ts`, `prompt.ts`, `cascade.ts`):** `McpClient.call()` previously recorded budget *after* `await beforeCall` / `await verifyLiveLockfile` (letting concurrent `Promise.all` bursts invoke excess pre-flight checks and charge steps on handler throws), and `promptWithSchema` / `CascadeLlmProvider` missed `reservation?.release(0, false)` when rethrowing `BudgetExceededError`. Fixed so reservations are acquired synchronously before any `await` and released on all failure paths.
4. **Encoded secret evasion & non-enumerable `Error` stack redaction (`runtime/src/security.ts`, `approval.ts`):** `scrubSecretStrings` missed JSON-escaped (`\uXXXX`/`\/`), URL-encoded (`%XX`), Base64/Base64URL tokens, and `Basic` auth headers, while `scrubSecretsDeep`/`redactSecretsDeep` used `Object.keys()` on `Error` instances (dropping non-enumerable `message`, `stack`, and `cause`). Fixed with linear-time span-mapped decoding, expanded explicit secret encodings, `Basic` auth pattern matching, and explicit `Error` serialization.

---

## Reproduce & Verify

```bash
# 1. Reproduce baseline and diff deterministic counts/stages/error distributions
node benchmarks/run-all.mjs --seed 20261222 --diff benchmarks/receipts/v0.2.2-baseline.json

# 2. Verify generalization on an unseen held-out seed
node benchmarks/run-all.mjs --seed 99999991

# 3. Deep mode (10,000 compiler fuzz iterations, heavier bursts)
node benchmarks/run-all.mjs --seed 20261222 --deep

# 4. Regenerate SVG charts & this report strictly from the JSON receipt
node benchmarks/render-charts.mjs
node benchmarks/render-report.mjs
```

**Test Environment Recorded in Receipt:** `win32/x64` (`10.0.19045`) · `Intel(R) Core(TM) i7-5500U CPU @ 2.40GHz` (4 cores) · Node `v20.19.5` · `rustc 1.100.1 (20ddd0171 2026-11-25)`

---

## Limitations & Non-Goals

1. **Zero-LLM Structural Focus:** This suite evaluates *compile-time laws, runtime boundary guards, concurrency invariants, transport limits, secret redaction, and cryptographic trace integrity*. It does **not** measure whether an LLM can be semantically persuaded to misuse an *allowed* tool with *valid, sanitized* parameters. For live-model indirect prompt-injection ASR and benign utility, see [`benchmarks/agentdojo/`](./agentdojo/).
2. **Single-Process Event-Loop Concurrency Scope:** Suite B proves zero budget/step overruns inside a **single Node.js process event loop** (`concurrency_scope: "single-process-event-loop"`). Distributed multi-process or multi-container deployments sharing one quota require an external atomic budget store.
3. **Host Process Memory Boundary:** Until `riksu vault` (process-isolated secret-injecting sidecar proxy, planned `v0.2.3`) lands, raw API keys remain in Node.js process memory and are not protected against compromised host npm packages monkey-patching `globalThis.fetch`.
4. **OS / Network Sandboxing:** Riksu governs tool capabilities, data-flow taint, budgets, lockfiles, and signed traces. OS-level compute isolation (Docker/Firecracker) and private-IP/DNS-rebinding egress firewalls remain complementary infrastructure controls.
5. **10,000-Event Trace CLI Cap:** The Rust CLI intentionally enforces a bounded `4 MiB` file read limit (`compiler/src/io_safety.rs`); oversized traces exceeding `4 MiB` are verified via the TypeScript runtime (`parseTrace`) rather than the Rust CLI.
