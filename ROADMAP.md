# Riksu Foundation Roadmap (`v0.2.3` → `v1.0.0`)

This document is the authoritative release roadmap for **Riksu** (`v0.2.2` current baseline). It strictly separates **Shipped** capabilities from **Planned** work, enforces one focused foundation capability per release, and stays locked 1-to-1 with [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) and [`docs/SPEC.md`](docs/SPEC.md).

---

## 1. North Star & Architecture Principle

Riksu aims to be the **deterministic, zero-dependency security foundation layer** underneath AI agent frameworks, MCP servers, and enterprise backends—so teams can swap LLMs or agent frameworks without rewriting policies or losing cryptographic `.rktrace` auditability.

- **Zero-Hype Separation:** Nothing listed under *Planned (`v0.2.3`–`v1.0.0`)* is implemented today. Current enforcement guarantees are limited to what is shipped in `v0.2.2` and documented in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
- **One Feature Per Release Cadence:** Ship one focused, verifiable foundation capability per release rather than bloated mega-releases.

---

## 2. Mandatory 3-File Release Gate (Doc-Lockstep Policy)

No planned capability may ship or claim a security guarantee without passing all three gates:

1. **`docs/THREAT_MODEL.md` Gate:** No feature merges into `main` without its corresponding threat row, mitigation detail, and explicit scope boundary in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
2. **`docs/SPEC.md` Gate:** No wire-format or CLI contract change merges without a [`docs/SPEC.md`](docs/SPEC.md) update and cross-language test vectors.
3. **`README.md` & Evidence Gate:** No guarantee appears in [`README.md`](README.md) (or graduates out of *Non-Goals*) until an automated test suite and reproducible benchmark receipt prove it.

---

## 3. Shipped Baseline Summary (`v0.2.0` – `v0.2.2`)

Current released version: **`v0.2.2`**. Full history and evidence live in [`CHANGELOG.md`](CHANGELOG.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`benchmarks/REPORT.md`](benchmarks/REPORT.md).

- **`v0.2.0` — Core Compiler & Runtime Hardening (Shipped):** Bounded file I/O and WASM caps (`io_safety.rs`), CLI workspace containment (`E014`), default-untrusted external MCP returns (`E401`/`E403`), schema parameter bounds with safe-regex validation and `riksu.lock` `sha256` vs `mcpSha256` separation + URL-drift warnings, opaque `WeakMap`-backed `UntrustedBox`, prototype-pollution-safe `safeJsonParse` / `safeJsonParseStrict`, inbound approval webhook replay protection (`verifyWebhookApproval`), NFKC/invisible/`reject_homoglyphs` validators, multi-provider secret scrubbing, hash-chained/HMAC-signed `.rktrace` integrity (`E007`), and Wave 4C audit remediation (`F-01`–`F-22`).
- **`v0.2.1` — Developer Ergonomics & Refusal Auditability (Shipped):** Pure zero-I/O Zod-style TypeScript builder (`riksu/builder`) and Node CLI bridge (`riksu/builder/node`) lowering deterministically to canonical LF `.rk` and compiling through the Rust binary, plus signed refusal traces (`.rktrace` `outcome: "refused"` + secret-scrubbed `refusal` event) with Rust ↔ TypeScript `E007` parity.
- **`v0.2.2` — Zero-Friction TypeScript Onboarding, Policy-Pinned Traces & Benchmarks (Shipped):** Rust-native `riksu init --ts` scaffolding (`riksu.policy.ts`, `riksu.verify.ts`) with unconditional symlink/NTFS-junction/reparse-point/traversal/device confinement and tight fail-closed defaults (`$0.05`, `5` steps); `.rktrace` `sourceSha256` header pinning with domain-separated `v2` hash chains and `--expected-source-sha256` / `--attest` / `--require-policy-pin` checks; four audit hardening fixes (`Stmt::Return` base-type `E004`, exact micro-cost `BudgetGuard`, synchronous `McpClient.call()` pre-flight reservation & `BudgetExceededError` release, and span-mapped encoded secret + non-enumerable `Error` scrubbing); and reproducible offline/AgentDojo benchmark receipts under `benchmarks/`.

---

## 4. Unified Planned Roadmap (`v0.2.3` → `v1.0.0`)

Every item below is **Planned** (not yet implemented).

### `v0.2.3` — Process-Isolated Secret Proxy (`riksu vault`)
- Encrypted local credential vault (`riksu vault set <NAME> --allow-host <HOST>`, `riksu vault list`).
- `127.0.0.1` Rust sidecar spawned during `riksu run` issuing ephemeral, single-run `rk_sess_...` handles zeroed on exit.
- Strict domain pinning (`403` on unauthorized host) and non-loopback HTTPS enforcement for provider endpoints.
- *Threat gap closed:* Layer 2 Provider Endpoint Spoofing and Layer 4 Host Process / `fetch` Monkey-Patching so raw API keys never enter Node.js RAM.

### `v0.2.4` — CI/CD PR Gate & Framework Onboarding (`riksu-security-gate` + SARIF)
- Official GitHub Action (`riksu-security-gate`) running `riksu check`, `.attest.json` verification, and `riksu verify --require-policy-pin` on every PR.
- `--format sarif` output for GitHub Code Scanning covering `E101`–`E504`, `E007`, and `E014`.
- `riksu init --ts` backend presets (`--template express`, `nextjs`, `fastify`).
- *Threat gap closed:* Human PR review blindspots.

### `v0.2.5` — Framework Adapters & Brownfield Adoption (`riksu init --adopt`)
- Thin, zero-bloat adapters for LangGraph, Vercel AI SDK, OpenAI Agents SDK, and CrewAI—all lowering to canonical LF `.rk` and compiling through the zero-dependency Rust binary.
- `riksu init --adopt` to scan existing repositories and generate starter fail-closed policies.
- *Threat gap closed:* Shadow tools and integration drift across framework swaps.

### `v0.2.6` — Asymmetric Audit Authority & Browser Verification
- Ed25519 detached signatures for `.attest.json` and `.rktrace`, separating signing authority from verification.
- `riksu bundle` to emit a single signed offline audit archive containing `.rk` + `.attest.json` + `riksu.lock` + `.rktrace`.
- `riksu diff` to render human-readable capability and budget deltas between `.rk` commits.
- Drop-in `riksu_wasm.wasm` browser verifier for offline client-side audit checks.
- *Threat gap closed:* Shared-secret compromise in audit and CI environments.

### `v0.2.7` — Python Runtime Parity & Cross-Language Conformance Suite
- Thin Python runtime SDK sharing canonical `.rk`, `.attest.json`, `riksu.lock`, and `.rktrace` `sourceSha256` pinning.
- One language-agnostic test-vector conformance suite executed across Rust, TypeScript, and Python.
- *Threat gap closed:* The polyglot enforcement gap.

### `v0.2.8` — Native Rust Hot-Path Runtime & Streaming `.rktrace`
- Move hot-path secret scrubbing, canonical JSON hashing, and append-only streaming `.rktrace` writing into native Rust (N-API / sidecar).
- Explicit backpressure and fail-closed disk-full handling.
- *Threat gap closed:* JS event-loop DoS and high-event-count RSS growth.

### `v0.2.9` — Distributed Multi-Worker Sidecar (`riksu proxy`)
- Evolve `v0.2.3`'s Rust sidecar into a shared multi-worker proxy backed by atomic Redis / PostgreSQL / SQLite-WAL state.
- Enforces one hard global `max_cost` / `max_steps` ceiling across Kubernetes pods and serverless fleets.
- *Scope graduation:* Graduates single-process event-loop concurrency out of *Non-Goals* into a verified distributed guarantee once backed by automated tests and benchmark receipts.

### `v0.3.0` — Containment, Deception, SSRF Isolation & Frozen Spec `v1.0-rc`
- `@honeypot` canary tools and `QuarantineGuard` circuit breaker (hard-halt outbound calls, zero session handles, lock `QUARANTINED` state, and emit a signed forensic `.rktrace`).
- Outbound SSRF IP/scheme guard (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, `file://`) with explicit local-dev opt-in.
- MCP OAuth 2.1 / bearer auth, strict `Origin` checks, non-loopback HTTPS enforcement, and OS/container sandboxing guidance for untrusted MCP servers.
- RAG / persistent memory `Untrusted<T>` branding by default.
- Boot-time policy attestation gate and OpenTelemetry / SIEM exporters.
- Frozen `v1.0-rc` wire specifications for `.rk`, `.attest.json`, `riksu.lock`, and `.rktrace`.
- *Threat gap closed:* Layer 1 RAG/memory poisoning, Layer 2 SSRF/MCP transport hijacking/TOCTOU isolation, and post-breach blast-radius containment.

### `v0.4.0` – `v1.0.0` — Continuous Fuzzing (`riksu fuzz`) & Law 6 Multi-Agent Isolation
- `riksu fuzz` CI harness exercising `Untrusted<T>` entry points alongside `cargo-fuzz` targets for `compiler/src/lexer/` and `compiler/src/parser/`.
- Law 6 compile-time cross-agent capability attenuation (strict subset of `uses [...]` and remaining `budget`) and wire-level taint preservation across A2A boundaries.
- *Threat gap closed:* Parser/lexer memory & crash bugs and Layer 3 Multi-Agent Confused Deputy escalation.

---

## 5. Planned Release Summary Table (`v0.2.3` – `v1.0.0`)

| Version | Primary Deliverable | Threat Model Gap Closed | Spec / Doc Lockstep |
| :--- | :--- | :--- | :--- |
| **`v0.2.3`** | Process-isolated secret proxy (`riksu vault`, `127.0.0.1` sidecar, `rk_sess_...`, `--allow-host`) | Layer 2 Provider Endpoint Spoofing; Layer 4 Host Process / `fetch` Monkey-Patching | `THREAT_MODEL.md` Layer 2/4 & §4A; `SPEC.md` CLI/vault contract; test suite |
| **`v0.2.4`** | `riksu-security-gate` GitHub Action, `--format sarif`, `riksu init --ts --template` presets | Human PR review blindspots | `THREAT_MODEL.md` CI gate row; `SPEC.md` SARIF & CLI flags; CI workflow tests |
| **`v0.2.5`** | Thin adapters (LangGraph, Vercel AI SDK, OpenAI Agents SDK, CrewAI) + `riksu init --adopt` | Shadow tools & integration drift across framework swaps | `THREAT_MODEL.md` adapter lowering boundary; `SPEC.md` `.rk` lowering contract; adapter tests |
| **`v0.2.6`** | Ed25519 detached signatures, `riksu bundle`, `riksu diff`, `riksu_wasm.wasm` verifier | Layer 5 Shared HMAC Secret Exposure in Audit/CI | `THREAT_MODEL.md` Layer 5 row; `SPEC.md` signature/bundle schema; cross-target vectors |
| **`v0.2.7`** | Python runtime SDK + shared cross-language conformance test-vector suite | Polyglot enforcement gap (Rust ↔ TS ↔ Python parity) | `THREAT_MODEL.md` parity row; `SPEC.md` conformance vectors; 3-language CI matrix |
| **`v0.2.8`** | Native Rust hot-path scrubbing/hashing + streaming append-only `.rktrace` with backpressure | JS event-loop DoS & high-event-count RSS growth | `THREAT_MODEL.md` DoS/disk-full boundary; `SPEC.md` streaming format; scale benchmark receipt |
| **`v0.2.9`** | Distributed multi-worker sidecar (`riksu proxy`) with atomic Redis / PostgreSQL / SQLite-WAL state | Layer 4 Multi-Worker / Distributed Budget Race | `THREAT_MODEL.md` Layer 4 row & Non-Goal graduation; `SPEC.md` proxy protocol; race-test receipt |
| **`v0.3.0`** | `@honeypot`, `QuarantineGuard`, SSRF guard, MCP OAuth 2.1/`Origin`/HTTPS, RAG `Untrusted<T>`, boot-time attestation, OTel/SIEM, frozen `v1.0-rc` specs | Layer 1 RAG poisoning; Layer 2 SSRF/MCP hijacking/TOCTOU; containment & forensic halt | `THREAT_MODEL.md` Layer 1/2 & §4B–C; `SPEC.md` frozen `v1.0-rc` wire specs; security suite |
| **`v0.4.0`–`v1.0.0`** | `riksu fuzz` CI harness, `cargo-fuzz` targets, Law 6 cross-agent attenuation & wire taint | Lexer/parser robustness; Layer 3 Multi-Agent Confused Deputy | `THREAT_MODEL.md` Layer 3 row; `SPEC.md` Law 6 & A2A wire taint; fuzz & A2A test suites |
