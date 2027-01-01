# Riksu

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-64748b)](LICENSE)
[![Version v0.2.3](https://img.shields.io/badge/version-v0.2.3-2563eb)](CHANGELOG.md)
[![CI](https://github.com/cookit001/riksu/actions/workflows/ci.yml/badge.svg)](https://github.com/cookit001/riksu/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/riksu?label=crates.io)](https://crates.io/crates/riksu)
[![npm](https://img.shields.io/npm/v/riksu?label=npm)](https://www.npmjs.com/package/riksu)
[![0-dep Rust compiler](https://img.shields.io/badge/compiler-0--dep%20Rust-f97316)](crates/riksu-compiler/Cargo.toml)

Riksu is a local-first policy language (`.rk`), zero-dependency Rust compiler, deterministic runtime, and out-of-process secret enforcement boundary (`Riksu Vault` + `Riksu Gate`) that treats the LLM as an untrusted co-processor. Compile-time proofs enforce capability, budget, approval, taint, and secret laws before execution, while a local Rust proxy keeps credentials out of agent memory and blocks prompt-injected exfiltration at the egress edge.

[Live Browser Playground](https://cookit001.github.io/riksu/) · [Threat Model](docs/THREAT_MODEL.md) · [Benchmarks](#verified-v023-security--performance-benchmarks) · [Crates.io](https://crates.io/crates/riksu) · [npm](https://www.npmjs.com/package/riksu)

> Runs locally on Windows, macOS, and Linux with zero Docker or VM overhead.
> Stacks cleanly inside Docker Sandboxes, containers, or microVMs for OS- and kernel-level isolation.

## Architecture

```text
  agent.rk  (or riksu/builder TS)
                 │
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ COMPILE TIME  riksu-compiler  (0 deps · native + wasm32)            │
  │  • 5 compile-time laws: capabilities, budget, approval, taint,      │
  │    and secret containment (E101, E201–E202, E301, E401–E403,        │
  │    E501–E504)                                                       │
  │  • Emits canonical sourceSha256 + TS + agent.json + .attest.json    │
  └─────────────────────────────────────────────────────────────────────┘
                 │
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ AT REST  riksu-vault  (Multi-Pillar RKV1)                           │
  │  • Argon2id (64 MiB, t=3, p=1) + OS hardware anchor (DPAPI /        │
  │    Keychain / Secret Service) or --keyfile → HKDF-SHA-512           │
  │  • XChaCha20-Poly1305 / AES-256-GCM cascade · 90-byte header AAD    │
  │  • Atomic owner-only writes · rkv1-rec-... recovery key             │
  │  • Scoped per-vault anchor rotation via `riksu vault init --force`  │
  └─────────────────────────────────────────────────────────────────────┘
                 │  (re-sealed in RAM per run; raw keys stay in Gate)
                 ▼
  ┌─────────────────────────────────────────────────────────────────────┐
  │ AT RUNTIME  riksu-gate  (Local Enforcement Boundary)                │
  │  ┌──────────────────────┐    rkv_sess_* + scrubbed env              │
  │  │ Agent Child Process  │ ─────────────────────────────►  httparse  │
  │  │ (Job Object / setpgid│    (optional decoy env canary)   framing   │
  │  │  no raw API keys)    │ ◄─────────────────────────────  O(n) SSE  │
  │  └──────────────────────┘    stream-scrubbed response     scrubber  │
  │  • slot.hosts ∩ policy_allowed_hosts   • Zero 3xx redirects         │
  │  • Zero-TOCTOU DNS-once SSRF defense   • Tripwires 1 & 2 kill-chain │
  │  • HTTPS + PQ TLS (X25519MLKEM768)     • Signed .rktrace audit log  │
  └─────────────────────────────────────────────────────────────────────┘
                 │                                       │
                 ▼                                       ▼
        Upstream HTTPS APIs                      run.rktrace
   (openai, anthropic, gemini,            (hash-chained + policy-pinned
    opencode, openship, openshift,         + optional HMAC-SHA256)
    custom)
```

- **`riksu-compiler` (0 dependencies, native + `wasm32`):** Enforces 5 compile-time laws—capability allowlists (`uses [...]`, `E101`), hard budget caps (`max_cost` / `max_steps`, `E201`–`E202`), human approval dominance (`require_human(...)`, `E301`), taint isolation (`Untrusted<T>`, `E401`–`E403`), and secret containment (`Secret<T>`, `E501`–`E504`)—and emits canonical `sourceSha256`, ejectable TypeScript, A2A `agent.json`, and optional `.attest.json`.
- **`riksu-vault` (Multi-Pillar `RKV1`):** Combines Argon2id (`64 MiB`, `t=3`, `p=1`) with a per-vault OS hardware anchor (Windows DPAPI `anchor.<vault_id_hex>.dpapi`, macOS Keychain, Linux Secret Service, or `--keyfile`) through HKDF-SHA-512 into an XChaCha20-Poly1305 / AES-256-GCM cascade, authenticating the full 90-byte `RKV1` header as AAD with atomic owner-only writes, a one-time `rkv1-rec-...` recovery key, and scoped clean reset via `riksu vault init --force`.
- **`riksu-gate` (Local Enforcement Boundary):** Launches the agent inside a process-tree container (Windows Job Object / Unix `setpgid`) with scrubbed environment variables and an ephemeral `rkv_sess_*` session token; enforces `slot.hosts ∩ policy_allowed_hosts`, zero-TOCTOU DNS-once SSRF defense, strict `httparse` framing, HTTPS with hybrid PQ TLS (`X25519MLKEM768` via `rustls` / `aws-lc-rs`), zero `3xx` redirects, `O(n)` streaming secret scrubbing, Tripwires 1 & 2 (indistinguishable env canary + ghost credential routes), and signed `.rktrace` audit logs.

## 60-Second Quickstart

### Install

```bash
# Cargo (Rust CLI + compiler + vault + gate)
cargo install riksu

# npm (Node.js runtime, builder, and prebuilt CLI binary)
npm install riksu

# From source
git clone https://github.com/cookit001/riksu.git && cd riksu && cargo build --release --workspace
```

### Path A — TypeScript Agent Policy (`riksu/builder`)

Scaffold a TypeScript workspace (`riksu.policy.ts` and `riksu.verify.ts`), compile through the Rust binary, and verify a policy-pinned `.rktrace`:

```bash
riksu init --ts
npx tsx riksu.verify.ts
```

Minimal `riksu/builder` policy:

```ts
import { emitRk, r } from "riksu/builder";

const TriageResult = r.schema("TriageResult", {
  category: r.enum("billing", "security", "general"),
  summary: r.string({ min: 1, max: 280 }),
  urgent: r.bool(),
});

const agent = r.agent("StarterGuardAgent", {
  route: [r.route.cloud("gemini-2.5-flash")],
  uses: [],
  budget: { maxCost: 0.05, maxSteps: 5 },
  methods: {
    triage: r.method({
      params: { message: r.untrusted(r.string()) },
      returns: TriageResult,
      body: (ctx, p) => {
        const clean = ctx.let("clean", ctx.sanitize(p.message, r.validators.strip_tags));
        const res = ctx.let("res", ctx.prompt(ctx.tpl`Classify: ${clean}`, TriageResult));
        ctx.return(res);
      },
    }),
  },
});

export const rk = emitRk(r.program({ schemas: [TriageResult], agents: [agent] }));
```

See [`examples/ts-builder/support-agent.ts`](examples/ts-builder/support-agent.ts) for a full policy with MCP tool definitions, `requireHuman` approval gates, and parameter bounds.

### Path B — Secret Containment (`Riksu Vault` + `Riksu Gate`)

Passphrases and API secrets are read from masked stdin/TTY only—never CLI flags:

```bash
# 1. Initialize encrypted RKV1 vault (saves a one-time rkv1-rec-... recovery key)
riksu vault init

# 2. Add a host-pinned secret slot (secret read via masked stdin/TTY)
riksu vault add OPENAI_API_KEY --preset openai

# 3. Inspect slot metadata (plaintext secrets are never displayed)
riksu vault list

# 4. Run your agent inside Riksu Gate
riksu gate exec --policy agent.rk -- node agent.js

# 5. Record and verify a policy-pinned execution trace
riksu gate exec --policy agent.rk --trace run.rktrace -- node agent.js
riksu verify run.rktrace --require-policy-pin
```

Key-loss recovery or clean reset:

```bash
# Option A: Recover after losing the OS anchor using your saved rkv1-rec-... key file
riksu vault list --keyfile /path/to/recovery.key

# Option B: Permanently wipe this vault and its scoped OS anchor, then create a fresh RKV1 vault
# (Prompts to type RESET in interactive TTY mode; pass --yes to skip confirmation in CI)
riksu vault init --force
```

Built-in vault presets:

| Preset | Default Host(s) & Port | Auth Injection | Allowed Path Prefix(es) |
| --- | --- | --- | --- |
| `openai` | `api.openai.com:443` | `Authorization: Bearer {secret}` | `/v1/` |
| `anthropic` | `api.anthropic.com:443` | `x-api-key: {secret}` | `/v1/` |
| `gemini` | `generativelanguage.googleapis.com:443` | `x-goog-api-key: {secret}` | `/v1beta/`, `/v1/` |
| `opencode` | `opencode.ai`, `api.opencode.ai:443` | `Authorization: Bearer {secret}` | `/` |
| `openship` | `--host <host>` (port `443`) | `Authorization: Bearer {secret}` | `/api/` |
| `openshift` | `--host <host>` (port `6443`) | `Authorization: Bearer {secret}` | `/api/`, `/apis/` |
| `custom` | `--host <host>` (`--port`, default `443`) | `--inject-header` / `--inject-query` / `--inject-basic` | `/` (override via `--path-prefix`) |

## Verified v0.2.3 Security & Performance Benchmarks

| Category | Metric | Verified v0.2.3 Result |
| --- | --- | --- |
| **Offline A/B Agent Suite** ([`benchmarks/run-all.mjs`](benchmarks/run-all.mjs)) | Paired A/B Attack Success Rate | **42/42** unguarded → **0/42** guarded (`0.0%` ASR) |
| **Offline A/B Agent Suite** | Benign False Positives | **0.0%** (`0/1201`) |
| **Offline A/B Agent Suite** | Compiler Stress & Fuzzing | **0** panics (`103` regression + `1,000` held-out fuzz) |
| **Offline A/B Agent Suite** | `.rktrace` Tamper Rejection | **100%** (TS / Rust `E007` parity) |
| **Red-Team Bench** ([`tools/redteam-bench/`](tools/redteam-bench/)) | Live TCP & Tripwire Probes | **77/77** (`71/71` Gate probes + `6/6` tripwire kill chains, `~310ms` full process-tree kill) |
| **Red-Team Bench** (`--heavy`) | Seeded Mutation Attacks | **30,000/30,000** blocked (`0` bypasses, `0` secret leaks, `0` panics) |
| **Speed & Size** | Compiler Latency (p50) | `40µs` |
| **Speed & Size** | In-Process Guard Overhead (p50) | `66.7µs` |
| **Speed & Size** | Gate Loopback Proxy Delta (p50) | `+2.45ms` |
| **Speed & Size** | `O(n)` Streaming Secret Scrubber | `135–375 MB/s` |
| **Speed & Size** | Zero-Dep WASM Binary ([`playground/riksu_wasm.wasm`](playground/riksu_wasm.wasm)) | `405.78 KB` |

Reproduce all suites offline locally (strictly `127.0.0.1`, zero Docker, zero API keys):

```bash
# 1. Offline A/B agent, concurrency, compiler stress & .rktrace tamper suite
node benchmarks/run-all.mjs

# 2. Live 77-probe TCP/tripwire + 30,000 seeded mutation red-team bench (default CI mode: 2,000)
cargo run --release --manifest-path tools/redteam-bench/Cargo.toml -- --heavy

# 3. Release Gate proxy latency & streaming secret scrubber benchmark
cargo test -p riksu-gate --release --test perf_bench -- --nocapture
```

## CLI Reference & Cargo Workspace Layout

Every flag below matches `crates/riksu-cli/src/main.rs`:

| Command | Summary |
| --- | --- |
| `riksu init [dir] [--ts] [--dir <path>] [--force] [--allow-outside-workspace]` | Scaffold a `.rk` starter project or a TypeScript builder workspace (`riksu.policy.ts`, `riksu.verify.ts`). |
| `riksu check <input.rk>` | Lex, parse, type-check, and verify all 5 compile-time security laws. |
| `riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>] [--allow-outside-workspace]` | Compile `.rk` to ejectable TypeScript, A2A `agent.json`, and optional `<stem>.attest.json`. |
| `riksu verify <file.attest.json \| trace.rktrace> [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin] [--allow-absolute-paths]` | Verify digests, 5-law proofs, `sourceSha256` policy pins, and optional HMAC-SHA256 signatures. |
| `riksu lock <input.rk> [--out <path>] [--live] [--strict-new-servers] [--allow-outside-workspace]` | Generate or live-sync a deterministic `riksu.lock` MCP tool lockfile. |
| `riksu run <input.rk> [--fn <method>] [--args <json> \| --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace> [--signing-key <ENV_VAR>]] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>] [--allow-outside-workspace]` | Compile and execute an agent method with Node.js and `riksu/runtime`. |
| `riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only] [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin]` | Validate integrity and policy pins, then replay or inspect a recorded `.rktrace` bundle. |
| `riksu vault init [--vault <path>] [--keyfile <path>] [--force] [--yes]` | Initialize an `RKV1` vault (or cleanly reset an existing vault and its scoped OS anchor with `--force`). |
| `riksu vault add <SLOT> --preset <openai\|anthropic\|gemini\|opencode\|openship\|openshift\|custom> [--host <host>] [--port <port>] [--inject-header <Name:Template> \| --inject-query <name> \| --inject-basic <user>] [--method <M>] [--path-prefix <P>] [--extra-header <H>] [--allow-private-network] [--vault <path>] [--keyfile <path>]` | Store a host-pinned credential slot (secret read via masked stdin/TTY only). |
| `riksu vault list [--vault <path>] [--keyfile <path>]` | List slot metadata without displaying secrets. |
| `riksu vault remove <SLOT> [--vault <path>] [--keyfile <path>]` | Remove a credential slot from the vault. |
| `riksu gate exec --policy <agent.rk> [--vault <path>] [--keyfile <path>] [--trace <out.rktrace>] [--signing-key <ENV_VAR>] [--no-canary] [--canary-env <NAME>] [--max-body-bytes <N>] [--io-timeout-ms <ms>] [--unix-socket <path>] [--allow-outside-workspace] -- <cmd...>` | Execute a child agent inside the hardened local credential-injecting enforcement proxy. |
| `riksu gate info` | Print the active compiled TLS provider used by `riksu-gate`. |
| `riksu --version` / `riksu help [subcommand]` | Print version or subcommand usage help. |

Workspace layout:

```text
riksu/
├── crates/
│   ├── riksu-compiler/     # Zero-dep .rk lexer, parser, 5-law checker, codegen, attest/trace verifier (native + wasm32)
│   ├── riksu-vault/        # Multi-pillar RKV1 vault (Argon2id + OS anchor/--keyfile, HKDF-SHA-512, dual-AEAD cascade)
│   ├── riksu-gate/         # Local proxy, process-tree containment, DNS-once SSRF guard, PQ TLS, scrubber, tripwires
│   └── riksu-cli/          # Unified `riksu` CLI binary (crates.io package `riksu`)
├── runtime/                # Headless TypeScript runtime (`riksu/runtime`) and builder (`riksu/builder`, `riksu/builder/node`)
├── packages/riksu/         # npm launcher package (`riksu`) and prebuilt platform binary wiring
├── playground/             # Offline WebAssembly studio (`playground/riksu_wasm.wasm`)
├── benchmarks/             # Deterministic offline 4-suite benchmark harness (`benchmarks/run-all.mjs`)
└── tools/redteam-bench/    # Live 77-probe + 30,000-mutation seeded red-team bench (127.0.0.1, zero Docker)
```

## Honest Security Boundaries

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the full threat model and [`docs/SPEC.md`](docs/SPEC.md) for the language specification.

- **What Riksu blocks:**
  - Prompt injection and taint laundering into `@write` / `@destructive` sinks
  - Unauthorized capability calls outside declared `uses [...]`
  - Runaway cost and step loops exceeding compiled `max_cost` / `max_steps`
  - `.env` and `process.env` scraping inside the agent process under `riksu gate exec`
  - SSRF and DNS rebinding via zero-TOCTOU DNS-once validation
  - HTTP request smuggling (`CL.TE` / `TE.CL` / bare CR-LF / duplicate headers / path traversal / query-key override)
  - `3xx` redirect header theft
  - Raw, URL-encoded, Base64, Base64URL, Basic auth, and split-chunk streaming secret reflection
- **What requires separate OS user / container / microVM isolation:**
  - Same-UID kernel or debugger compromise (`ptrace` / process memory inspection on unmanaged hosts)
  - Root or Administrator compromise
  - Physical RAM extraction
  - A hostile same-UID process reading a `--keyfile`

## Roadmap & License

- **`v0.2.2` (shipped)** — Zero-dep compiler, WASM playground, TypeScript onboarding, offline benchmark suite
- **`v0.2.3` (current)** — Cargo workspace, `Riksu Vault` (`RKV1` + scoped `--force` clean reset), `Riksu Gate` (PQ TLS, SSRF/smuggling/query-override defense, streaming scrubber, tripwire kill-chain), 42-attack A/B suite + 77 live probes + 30,000 seeded mutations
- **`v0.2.4` (next)** — Cross-platform hardening wave & public security review
- **`v0.3.0`** — `@honeypot` decoy tools, `QuarantineGuard`, and multi-party ML-KEM vault wrapping

See [`ROADMAP.md`](ROADMAP.md) for release planning, [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines, and [`SECURITY.md`](SECURITY.md) for private vulnerability reporting.

Licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE)).

Copyright (c) 2026 Munachi Uzochukwu Chukwu.
