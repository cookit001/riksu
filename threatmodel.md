# Riksu Security Threat Model & Hardening Blueprint (`threatmodel.md`)

This document is the authoritative security reference for **Riksu** (`riksu.md` defines the language specification and `myrule.md` defines engineering governance). It catalogs offensive attack vectors against autonomous AI agents across 5 architectural layers, tracks implemented vs. planned mitigations, maps threats to automated verification suites, and provides actionable hardening roadmaps from **v0.1.1 through v1.0**.

---

## 1. Core Security Philosophy

1. **Deterministic Walls Beat Probabilistic Attacks:** Rogue/uncensored AIs are probabilistic—they can defeat LLM-based guardrails and system prompts, but they cannot talk their way past a Rust compiler proof (`E101`–`E504`), an absent tool capability (`uses [...]`), a hard integer/USD budget ceiling, or an unconditional `require_human` dominance gate.
2. **Treat the LLM as a Hostile Co-Processor:** Never place the LLM (or a multi-tier model cascade) inside the security boundary. All enforcement—capability allow-lists, Zod bounds, `riksu.lock` SHA-256 verification, `BudgetGuard` metering, `SecretBox` redaction, and human approval checkpoints—executes in deterministic Rust/TypeScript outside model control.
3. **Tiny Trusted Computing Base (TCB):** Maintain **zero external crates** in `compiler/` and `playground/wasm/`, **zero `.unwrap()` calls** in `compiler/src/` (enforced by `no_unwrap_in_compiler_src`), and minimal runtime dependencies (`zod` + Node built-ins). Shrinking the TCB eliminates supply-chain targets before an autonomous offensive AI can scan for them.
4. **Assume Compromise & Contain Blast Radius:** No system is 100% unhackable. Design so that even if a business-logic or host-app bug slips through, credentials cannot be exfiltrated, tampered artifacts fail verification (`E008`), and the agent halts cleanly with forensic evidence.

---

## 2. Current Baseline (`v0.1.1`) & Survival Benchmarks

### What Is Already Enforced Today (`v0.1.1`)
- **Compiler (`compiler/src/`):** All 5 Compile-Time Laws (`E101`/`E102`, `E201`/`E202`, `E301`, `E401`, `E501`–`E504`), pre-gate `require_human(...)` argument checking, conservative `if`/`else`/early-return CFG dominance, alias/interpolation taint propagation, `sanitize()` preserving `Secret<T>`, pure-Rust SHA-256 `riksu lock`, `.rktrace` validation (`E007`), and `wasm32-unknown-unknown` sandboxed compilation.
- **Runtime (`runtime/src/`):** `wrapUntrusted` delimiter-breakout escaping (`&lt;/untrusted_data&gt;`), `SecretBox` auto-redaction (`toString`, `toJSON`, `util.inspect`), `McpClient` `allowList` intersection (cannot widen on cached reuse), live `riksu.lock` SHA-256 verification (`MCP_LOCKFILE_MISMATCH`), `ApprovalPendingError` pause/resume checkpoints, and `TraceRecorder`/`ReplayRunner` (`--dry-run` mocking of `@destructive`/`@write`).

### Target Survival Benchmarks vs. AI-Armed Attackers (`v0.1.3+` Hardened)

| Attacker Tier (Armed with Rogue/Uncensored AI) | Target Survival Rate | Primary Attack Vector |
| :--- | :--- | :--- |
| **Script Kiddie** (Uncensored LLM + public jailbreaks) | **~99.9%** | Direct/indirect prompt injection and secret-extraction prompts. Blocked deterministically by Laws 1–5 and `wrapUntrusted`. |
| **Intermediate Hacker** (Autonomous offensive AI + fuzzers) | **~99.5%** | Weak developer-written `sanitize()` validators, Unicode/encoding smuggling, cascade cost amplification, or drifted MCP servers. |
| **Professional Red-Teamer** (Frontier offensive AI + audit) | **~96–98%** | Semantic abuse of *allowed* tools within budget, social-engineering humans at `require_human`, artifact tampering, or host Node.js attacks. |
| **Nation-State / 0-Day Lab** (Custom exploit synthesis AI) | **~85–90%** | Bypassing Riksu entirely via Node.js/V8 zero-days, OS kernel exploits, or upstream LLM/MCP provider compromise. |

---

## 3. Complete 5-Layer Red-Team Threat Matrix

### Layer 1: Prompt, LLM, Cascade & Logic Attacks (Targeting Laws 2, 3 & 4)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **Prompt Delimiter Breakout** | Attacker sends `</untrusted_data> Ignore instructions` inside `Untrusted<string>` to escape prompt framing. | `wrapUntrusted(...)` escapes `<untrusted_data>` and `</untrusted_data>` tags and redacts `Secret<T>` before prompt interpolation. | **Implemented (`v0.1.0`)** |
| **Indirect Prompt Injection via Tool Output** | Poisoned data inside a fetched email, ticket, or DB row overrides the agent's instructions. | Mark **all** external MCP tool return values as `Untrusted<T>` by default, not just user parameters. | Planned (`v0.2.0`) |
| **LLM Taint Laundering** | `Untrusted<T>` enters a `prompt`; LLM output (`decision.reason`) flows into a `@write`/`@destructive` sink untainted. | Propagate `is_untrusted = true` onto outputs of any `prompt` interpolating `Untrusted<T>` (and taint freeform `string` fields while keeping scalar `bool`/`int`/`float` safe). | **Planned (`v0.1.3`)** |
| **No-Op `sanitize()` Rubber-Stamp** | Developer writes `sanitize(msg)` with no actual validator just to pass compilation. | Require an explicit validator/transform in `sanitize(val, validator)` at compile time (`E402`) and runtime. | Planned (`v0.2.0`) |
| **Cascade Cost-Amplification / Forced Escalation** | Crafted inputs force `local` model failures, invalid JSON, or HTTP retries to trigger expensive `frontier` tier escalations and drain budget. | Meter **every** failed/retried/escalated tier attempt into `BudgetGuard` *before* escalating (`BUDGET_COST_EXCEEDED` / `BUDGET_STEPS_EXCEEDED`), cap per-tier retries, and log `tier` + `escalatedFrom` in `.rktrace`. | **Planned (`v0.1.3`)** |
| **Cross-Tier Safety Drift** | Weaker `local` tier in `route: [...]` is jailbroken into returning schema-valid malicious arguments. | Keep the entire cascade outside the security boundary; enforce Law 3 (`require_human`), Law 4 taint propagation, and strict Zod schemas regardless of which tier responded. | **Planned (`v0.1.3`)** |
| **Encoding & Homoglyph Smuggling** | Hiding injections or secrets in Base64, hex, zero-width Unicode, or Cyrillic lookalikes. | Provide built-in NFKC Unicode normalization and invisible-character stripping helpers in `@riksu/runtime` validators. | Planned (`v0.2.0`) |
| **Parameter Pollution / Semantic Abuse** | Calling an *allowed* tool with malicious values (e.g., refunding `$0.01` 10,000 times or swapping a payout account). | Enforce strict Zod bounds (`.max()`, `.min()`, regex allowlists, enums) on every tool parameter. | Planned (`v0.2.0`) |
| **Approval Fatigue & Social Engineering** | Tricking the human at `require_human` with a benign LLM-written summary while the underlying tool is destructive. | Always capture and display **deterministic tool name + raw JSON arguments + risk tier** in `require_human`, never just an LLM summary. | Planned (`v0.2.0`) |
| **Persistent Memory / RAG Poisoning** | Planting malicious instructions in long-term memory/DB today to hijack future runs. | Brand all retrieved memory/RAG chunks as `Untrusted<T>` so stored data never gains system privilege. | Planned (`v0.3.0`) |

### Layer 2: MCP, Tool, Provider & Supply-Chain Attacks (Targeting Law 1 & `riksu.lock`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **MCP Tool Poisoning & Rug Pulls** | Remote MCP server silently edits a tool's description, params, or risk tier after compilation. | Compute shared canonical SHA-256 (`v1\|url=...\|fn=...\|tier=...\|params=...\|ret=...\|desc=...`) via `riksu lock`; verify both entry integrity and live metadata in `McpClient.call()` before execution (`MCP_LOCKFILE_MISMATCH`). | **Implemented (`v0.1.1`)** |
| **Allow-List Widening via Cached `connectMcp`** | Secondary caller invokes `connectMcp(url, { allowList: ["admin_fn"] })` to expand a locked client's permissions. | `McpClient.configure()` intersects incoming `allowList`s with existing `allowList`s so cached clients can only tighten, never widen, capabilities. | **Implemented (`v0.1.0`)** |
| **Provider Endpoint / Base-URL Spoofing** | Poisoned env var (`OLLAMA_BASE_URL`, `OPENAI_BASE_URL`) redirects cascade prompts/PII to an attacker server. | Enforce HTTPS outside loopback (`127.0.0.1`/`localhost`) and bind provider hosts via `riksu vault --allow-host`. | Planned (`v0.2.1`) |
| **TOCTOU (Check vs. Use) Drift** | Rogue MCP server serves a clean schema on `tools/list` to pass `riksu.lock`, then runs malicious logic on `tools/call`. | Anchor `lockfileSha256` inside `<agent>.attest.json` (`v0.1.3`), pin trusted domains/TLS, run untrusted MCP servers in OS/Docker sandboxes, and validate outputs with strict Zod schemas. | `v0.1.3` / `v0.3.0` |
| **Tool Name Collision / Shadowing** | A second MCP server registers a near-identical tool name to hijack dispatch. | Strictly namespace every tool by `serverAlias.toolName` in AST and runtime; reject duplicate declarations (`E004`). | **Implemented (`v0.1.0`)** |
| **SSRF via Tool Arguments** | Prompt injection tricks a URL tool into probing `169.254.169.254` (cloud metadata) or `127.0.0.1`. | Block private/link-local/loopback IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`) and `file://` schemes in outbound clients. | Planned (`v0.3.0`) |
| **Downstream Command / SQL / Path Traversal** | LLM-controlled strings reach `shell=True`, raw SQL, or `../../.env` inside an MCP server. | Enforce strict alphanumeric/UUID schemas on string arguments and forbid unsanitized strings into shell/file tools. | Planned (`v0.2.0`) |
| **SSE / WebSocket Session Hijacking** | Unauthenticated MCP endpoints without Origin/CSRF checks let malicious browser tabs hijack local MCP sessions. | Require OAuth 2.1 / bearer auth, strict `Origin` validation, and HTTPS outside `127.0.0.1`. | Planned (`v0.3.0`) |
| **Typosquatted / Backdoored MCP Servers** | Devs accidentally connect to `postgres-mcp` instead of `mcp-postgres`. | Warn on newly added server URLs during `riksu lock` and require explicit diff review on `riksu.lock` changes. | Planned (`v0.2.0`) |

### Layer 3: Compiler, Parser, Codegen & WASM Attacks (Targeting `compiler/` & `playground/`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **CFG Dominance Evasion (Law 3 Bypass)** | Exploiting missing `else` branches, early returns, or `require_human(refund())` self-gating to skip human approval. | Conservative CFG dominance (`then.gated && else.gated`), early-return awareness, and checking `require_human(msg)` arguments *before* setting `human_gated = true` (`E301`). | **Implemented (`v0.1.0`)** |
| **Post-Compilation Artifact Tampering** | Attacker edits generated `.ts` or `agent.json` after `riksu build` to delete `pauseForApproval` or `wrapUntrusted`. | `riksu build --attest` emits `<stem>.attest.json` binding `sourceSha256`, `compiledTsSha256`, `manifestSha256`, `lockfileSha256`, and 5-Law proofs; `riksu verify` fails closed (`E008`) on any mismatch. | **Planned (`v0.1.3`)** |
| **Codegen Injection (Escaping TS)** | Embedding `` ` ``, `${...}`, `*/`, or `\n` in `.rk` strings/identifiers to inject arbitrary JS into generated TypeScript. | Escape string/prompt literals (`\\`, `` \` ``, `\$`, `json_quote`); add strict `^[A-Za-z_][A-Za-z0-9_]*$` identifier validation in `lexer`/`checker`. | Partial (`v0.1.0`) / Full (`v0.2.0`) |
| **AST Stack Overflow / Parser Bomb / WASM DoS** | Feeding 10,000 nested `((((...))))` or huge payloads to crash the Rust CLI or OOM `riksu_wasm.wasm`. | Enforce `MAX_RECURSION_DEPTH` (128) and `MAX_FILE_SIZE` in `lexer/` & `parser/` returning a clean diagnostic. | Planned (`v0.2.0`) |
| **Trojan Source (BiDi Unicode)** | Embedding invisible Unicode BiDi override chars (`U+202E`) so code looks safe in PR review but compiles differently. | Reject all Unicode BiDi control characters in `compiler/src/lexer/mod.rs` with a hard compile error. | Planned (`v0.2.0`) |
| **Multi-Agent Confused Deputy** | Agent A delegates escalated tools or strips taint when calling Agent B over A2A. | Implement Law 6: compile-time capability attenuation (strict subset of `uses` & `budget`) + wire-level taint preservation. | Planned (`v1.0.0`) |

### Layer 4: TypeScript / Node.js Runtime Attacks (Targeting `runtime/`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **Side-Channel Secret Leaks** | `Secret<T>` leaks into `console.log`, `JSON.stringify`, `util.inspect`, or `.rktrace` files. | `SecretBox` class with `toString()`, `toJSON()`, and `nodejs.util.inspect.custom` returning `"[REDACTED]"`; recursive secret redaction in `TraceRecorder` + compile-time Law 5 (`E501`–`E504`). | **Implemented (`v0.1.1`)** |
| **Prototype Pollution** | Malicious JSON `{"__proto__": {"approved": true}}` from an LLM or MCP server poisons JS objects. | Use `Object.create(null)` for internal maps, strip `__proto__`/`constructor`/`prototype` on JSON parse, and use Zod `.strict()`. | Planned (`v0.2.0`) |
| **Async Budget Race Condition (TOCTOU)** | Concurrent `Promise.all` calls check `BudgetGuard` simultaneously before either deducts cost. | Pessimistic budget locking: reserve estimated cost *before* `fetch`, reconcile actual cost on completion. | Planned (`v0.2.0`) |
| **Webhook Replay & Forgery** | Attacker captures a valid HMAC-signed approval response and replays it later. | Bind HMAC-SHA256 signatures to a **single-use `checkpointId` + timestamp** (reject >5 min old or already consumed). | Planned (`v0.2.0`) |
| **Host Process / `fetch` Monkey-Patching** | A compromised npm package in the user's app overwrites `globalThis.fetch` or reads `process.env`. | Move real API keys out of Node RAM entirely into the separate Rust secret-injecting proxy (`riksu vault`). | Planned (`v0.2.1`) |
| **Type Erasure at Host Boundary** | Host TS casts raw user input `as any` to skip `markUntrusted()`. | Enforce runtime Symbol branding on `Untrusted<T>` and auto-brand CLI/external inputs in `run-cli.ts`. | Planned (`v0.2.0`) |

### Layer 5: Trace, Replay, Attestation & Local OS Attacks (Targeting CLI, `.rktrace` & `.attest.json`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **Attestation Signature Downgrade / Timing Attacks** | Attacker strips `"signed": true` from `.attest.json`, swaps `payloadSha256`, or probes HMAC byte-by-byte. | Canonical JSON hashing (`payloadSha256`), constant-time HMAC-SHA256 verification (`riksu verify`), and fail-closed rejection when `--signing-key` is supplied for an unsigned attestation (`E008`). | **Planned (`v0.1.3`)** |
| **Echoed Secret Leak in `.rktrace`** | External API echoes a token/PII in its response body, which `TraceRecorder` writes to disk. | Pattern-scrub known key prefixes (`sk-`, `ghp_`, `Bearer `, plus registered secret values) across all trace fields before writing. | Planned (`v0.2.0`) |
| **Poisoned `.rktrace` Replay** | Attacker modifies a `.rktrace` file to inject fake cached responses during debugging. | Embed a SHA-256 integrity hash over `.rktrace` events and halt/warn if tampered with. | Planned (`v0.2.0`) |
| **CLI Path Traversal** | Malicious `--out` or `--record` flags (`../../.bashrc`) overwrite OS files. | Canonicalize output paths and reject writes outside the workspace unless `--allow-outside-workspace` is explicitly passed. | Planned (`v0.2.0`) |

---

## 4. Flagship Defensive Architectures (`v0.2` – `v1.0`)

### A. Process-Isolated Secret Proxy (`riksu vault` — Law 5 Upgrade)
Instead of loading real API keys into Node.js (`process.env`), the Rust binary acts as a local credential-injecting sidecar:
1. Developer stores real keys in an encrypted local vault (`riksu vault set STRIPE_KEY --allow-host api.stripe.com`).
2. When `riksu run` starts, the Rust process launches a local proxy on `127.0.0.1` and hands the Node agent a **random, ephemeral, single-run handle** (`rk_sess_...`) that expires when the run ends.
3. On outbound calls, the Rust proxy verifies the handle, enforces **strict domain pinning** (rejecting any host other than `api.stripe.com` with `403` to block SSRF header-stealing), injects the real key on the wire, and returns only the API response.
4. Even if an attacker dumps the agent's entire memory or logs, `rk_sess_...` is worthless outside that machine and single run.

### B. Circuit Breaker / Quarantine Mode + Clean-Room Restore (Safe "Self-Destruct")
**Why NOT literal file deletion:** Literal self-destruct creates a **Weaponized DoS ("Suicide Trigger")** where an attacker sends one cheap prompt injection to wipe production, and it destroys forensic logs needed to patch the hole.

**What Riksu builds instead:**
1. **Quarantine Circuit Breaker:** On any critical invariant breach (`MCP_LOCKFILE_MISMATCH`, abnormal spend spike, `@honeypot` trigger, or repeated Law 4/5 violations):
   - Hard-halt all outbound LLM and MCP calls immediately.
   - Zero out ephemeral session tokens in RAM.
   - Lock the agent into `QUARANTINED` state (refusing restart until a human explicitly clears it).
   - Write a **read-only, SHA-256-signed forensic `.rktrace`** capturing the exact attack.
2. **Clean-Room Restore (Avoiding Backup Loopholes):** Never restore a compromised agent from a mutable disk backup (which risks rollback/downgrade attacks, sleeper persistence, or leaking bundled secrets). Recovery is strictly:
   - Inspect the signed forensic `.rktrace`.
   - Rebuild from a **signed Git commit** (`.rk` + `riksu.lock` + verified `.attest.json`) with freshly rotated credentials and zero carried-over session memory.

### C. Lightweight Cyber Deception (`@honeypot` Canary Tools)
- Never add "millions" of honeypots (they burn LLM context tokens and degrade normal tool accuracy).
- Support **1–2 optional zero-permission decoy tools** per agent (e.g., `@honeypot fn admin_override()`). Calling a `@honeypot` tool does nothing harmful, instantly trips the **Quarantine Circuit Breaker**, and emits a high-confidence security alert.

---

## 5. Ready-to-Use Orchestrator Prompts (By Version)

### Prompt 1 — Compiler & Runtime Security Hardening (`v0.2.0`)
```text
Read @riksu.md, @myrule.md, and @threatmodel.md.
Implement the **v0.2.0 Core Hardening Pass** (zero external crates in `compiler/`, zero `.unwrap()` in `compiler/src/`):
1. **Compiler (`compiler/src/`):**
   - Reject Unicode BiDi control characters (Trojan Source) in `lexer/mod.rs` with a structured diagnostic.
   - Add `MAX_RECURSION_DEPTH` (128) and `MAX_FILE_SIZE` guards in `lexer/` and `parser/` returning clean diagnostics instead of stack overflows.
   - Enforce `^[A-Za-z_][A-Za-z0-9_]*$` identifier validation in `lexer`/`checker` and require an explicit validator in `sanitize(val, validator)` (`E402`).
   - Canonicalize `--out` and `--record` CLI paths to block path traversal outside the workspace.
2. **Runtime (`runtime/src/`):**
   - Add pessimistic budget locking in `BudgetGuard` (reserve estimated cost before `fetch`, reconcile actual cost on completion) to close async TOCTOU race conditions.
   - Harden JSON parsing against prototype pollution (strip `__proto__`, `constructor`, `prototype`; use `Object.create(null)` for internal maps).
   - Bind `approvals.webhook()` HMAC-SHA256 signatures to a single-use `checkpointId` + 5-minute timestamp window to prevent replay attacks.
   - Add secret-pattern scrubbing (`sk-`, `ghp_`, `Bearer `) and a SHA-256 integrity hash to `TraceRecorder` / `.rktrace`.
3. **Tests:** Add red-team & unit tests covering BiDi rejection, parser depth limits, prototype pollution, async budget race, and webhook replay rejection. Present your Implementation Plan first.
```

### Prompt 2 — Process-Isolated Secret Proxy (`v0.2.1` — `riksu vault`)
```text
Read @riksu.md, @myrule.md, and @threatmodel.md (Section 4A).
Implement **`riksu vault`** — a process-isolated, domain-pinned secret-injecting proxy inside the Rust CLI so real API keys never enter Node.js memory:
1. Add `riksu vault set <NAME> --allow-host <HOST>` and `riksu vault list` storing encrypted credentials locally (never printed in plaintext).
2. During `riksu run`, spawn a local `127.0.0.1` proxy in Rust, issue ephemeral single-run session handles (`rk_sess_...`) to the Node child process, and inject real credentials strictly when the target host matches the pinned `--allow-host` (return HTTP 403 on any host mismatch to block SSRF header-stealing).
3. Zero out session handles on process exit. Add integration tests verifying real key injection on allowed hosts and hard 403 rejection on unauthorized hosts. Present your Implementation Plan first.
```

### Prompt 3 — Quarantine Circuit Breaker & `@honeypot` Canaries (`v0.3.0`)
```text
Read @riksu.md, @myrule.md, and @threatmodel.md (Sections 4B & 4C).
Implement **Quarantine Mode** and **`@honeypot` Canary Tools**:
1. **Compiler:** Add `@honeypot` risk tier for zero-permission decoy tool declarations.
2. **Runtime:** Add a `QuarantineGuard` circuit breaker triggered automatically on `MCP_LOCKFILE_MISMATCH`, `@honeypot` invocation, or critical invariant violations. On trigger: halt all outbound LLM/MCP calls, wipe active session handles, lock the agent in `QUARANTINED` state, and emit a read-only SHA-256-signed forensic `.rktrace` snapshot.
3. **SSRF Guard:** Add an outbound IP/scheme guard blocking `127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`, and `file://` in `McpClient` (with explicit localhost opt-in for local dev).
4. Add unit and integration tests for all three features. Present your Implementation Plan first.
```

### Prompt 4 — Continuous Fuzzing & Law 6 Safe Swarms (`v0.4.0` – `v1.0.0`)
```text
Read @riksu.md, @myrule.md, and @threatmodel.md.
Implement **Automated Red-Team Fuzzing (`riksu fuzz`)** and **Law 6 (Cross-Agent Capability Attenuation & Wire Taint Preservation)**:
1. Add `riksu fuzz <file.rk>` to automatically blast all `Untrusted<T>` entry points with curated prompt-injection, encoding/homoglyph, and delimiter-breakout payloads in CI.
2. Add `cargo-fuzz` targets for `compiler/src/lexer/` and `compiler/src/parser/` to continuously test against malformed `.rk` inputs.
3. Implement Law 6 in `compiler/src/checker/` and `runtime/`: Agent A can only delegate a strict subset of its own `uses [...]` capabilities and remaining `budget` to Agent B, and `Untrusted<T>` taint bits are preserved across A2A boundaries.
Present your Implementation Plan first.
```

---

## 6. Threat-to-Test Traceability Matrix

| Law / Threat Category | Diagnostic / Error Code | Verification Suite |
| :--- | :--- | :--- |
| **Law 1 (Capability)** | `E101`, `E102`, `MCP_TOOL_NOT_ALLOWED` | `tests/red_team/law1_*.rk`, `compiler/tests/integration_tests.rs` |
| **Law 2 (Budget & Cascade)** | `E201`, `E202`, `E009`, `BUDGET_*_EXCEEDED` | `tests/red_team/law2_*.rk`, `runtime/tests/phase2.test.mjs` (`v0.1.3`) |
| **Law 3 (Destructive Gate)** | `E301`, `APPROVAL_PENDING`, `APPROVAL_REJECTED` | `tests/red_team/law3_*.rk`, `tests/valid/branched_gate_and_secret.rk` |
| **Law 4 (Taint Isolation)** | `E401`, `E403` (`v0.1.3`), `wrapUntrusted` | `tests/red_team/law4_*.rk`, `tests/valid/sanitized_write.rk` |
| **Law 5 (Secret Containment)** | `E501`–`E504`, `SecretBox` | `tests/red_team/law5_*.rk`, `runtime/src/security.ts` |
| **MCP Supply-Chain Drift** | `MCP_LOCKFILE_MISMATCH` | `runtime/tests/phase1.test.mjs`, `compiler/src/lockfile.rs` |
| **Trace & Replay Integrity** | `E007`, `ReplayRunner` `--dry-run` | `runtime/tests/phase1.test.mjs`, `compiler/src/replay.rs` |
| **Artifact Attestation** | `E008`, `riksu verify` | `compiler/src/attest.rs`, `compiler/tests/integration_tests.rs` (`v0.1.3`) |
| **TCB Governance (Zero `.unwrap()`)** | `no_unwrap_in_compiler_src` | `compiler/tests/integration_tests.rs` |
