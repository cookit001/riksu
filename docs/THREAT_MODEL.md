# Riksu Security Threat Model & Hardening Blueprint (`docs/THREAT_MODEL.md`)

This document is the authoritative security reference for **Riksu** (`docs/SPEC.md` defines the language specification and `CONTRIBUTING.md` defines engineering governance). It catalogs offensive attack vectors against autonomous AI agents across 5 architectural layers, tracks implemented vs. planned mitigations, maps threats to automated verification suites, and provides actionable hardening roadmaps from **v0.1.5 through v1.0**.

---

## 1. Core Security Philosophy

1. **Deterministic Walls Beat Probabilistic Attacks:** Rogue/uncensored AIs are probabilistic—they can defeat LLM-based guardrails and system prompts, but they cannot talk their way past a Rust compiler proof (`E101`–`E504`), an absent tool capability (`uses [...]`), a hard integer/USD budget ceiling, or an unconditional `require_human` dominance gate.
2. **Treat the LLM as a Hostile Co-Processor:** Never place the LLM (or a multi-tier model cascade) inside the security boundary. All enforcement—capability allow-lists, Zod bounds, `riksu.lock` SHA-256 verification, `BudgetGuard` metering, `SecretBox` redaction, and human approval checkpoints—executes in deterministic Rust/TypeScript outside model control.
3. **Tiny Trusted Computing Base (TCB):** Maintain **zero external crates** in `compiler/` and `playground/wasm/`, **zero `.unwrap()` calls** in `compiler/src/` (enforced by `no_unwrap_in_compiler_src`), and minimal runtime dependencies (`zod` + Node built-ins). Shrinking the TCB eliminates supply-chain targets before an autonomous offensive AI can scan for them.
4. **Assume Compromise & Contain Blast Radius:** No system is 100% unhackable. Design so that even if a business-logic or host-app bug slips through, credentials cannot be exfiltrated, tampered artifacts fail verification (`E008`), and the agent halts cleanly with forensic evidence.

---

## 2. Current Baseline (`v0.1.5`) & Survival Benchmarks

### What Is Already Enforced Today (`v0.1.5`)
- **Compiler (`compiler/src/`):**
  - All 5 Compile-Time Laws (`E101`/`E102`, `E201`/`E202`, `E301`, `E401`–`E403`, `E501`–`E504`), including mandatory validator enforcement & pure custom helper verification (`E402`), LLM taint laundering propagation (`E403`), pre-gate `require_human(...)` argument checking, conservative `if`/`else`/early-return CFG dominance, alias/interpolation taint propagation, and `sanitize()` preserving `Secret<T>`.
  - Wave 1 compiler hardening: Unicode BiDi Trojan Source and float-overflow rejection (`E001`), `MAX_RECURSION_DEPTH` (128) in `parser/mod.rs` and `json.rs`, UTF-16 surrogate pair validation, reserved JS identifier / `__proto__` / member / duplicate method rejection, prompt template sentinel & codegen injection neutralization, sibling-method taint/secret qualifier enforcement, and transitive schema `Secret<T>` blocking (including in `require_human`).
  - Supply-chain & artifact verification: canonical JSON `riksu lock` parity (Rust <-> TS), signed/unsigned `riksu build --attest` & `riksu verify` (`E008`, constant-time HMAC-SHA256, cross-platform traversal & `--allow-absolute-paths` guards, `--signing-key` rejected without `--attest`), `E007` `.rktrace` validation, `E009` route validation, and `wasm32-unknown-unknown` sandboxed builds with stripped host paths.
- **Runtime (`runtime/src/`, imported as `riksu/runtime`):**
  - Prompt & validator hardening: `wrapUntrusted` delimiter-breakout escaping (`&lt;/untrusted_data&gt;`) and 6 hardened built-in validators (`strip_tags`, `non_empty_text`, `alphanumeric_id`, `positive_int`, `non_negative_int`, `finite_float`) stripping ANSI/C0/C1/BiDi/zero-width characters and blocking prototype keys.
  - Secret hygiene: WeakMap-backed `SecretBox` auto-redaction (`toString`, `toJSON`, `util.inspect`), deep redaction across `runtime.log`, `TraceRecorder` (with cycle guards), approval checkpoints, and `--mcp-header` `$env:`-expanded secret scrubbing (`scrubSecretStrings`/`scrubSecretsDeep`).
  - Budget & cascade enforcement: pessimistic `BudgetGuard.reserveStep` + `commit`/`release` with `NaN`/`Infinity`/negative validation (`INVALID_BUDGET_USAGE`), and `CascadeLlmProvider` per-tier metering with `tier`/`escalatedFrom` trace logging.
  - Network, MCP, & approval hardening: `redirect: "error"` across LLM, MCP, and webhook clients (blocking 302 API key leakage); live MCP JSON-RPC with SSE `id` checking, 100-page pagination cap, `allowList` intersection, and canonical `mcpSha256` lockfile verification (`MCP_LOCKFILE_MISMATCH`); hardened `approvals.terminal()` (scope-aware `__pendingTools` summary + terminal ANSI stripping) and `approvals.webhook()` (non-loopback HTTPS enforcement, HMAC-SHA256 `x-riksu-timestamp`/`x-riksu-signature`, protected header precedence, strict `checkpointId` matching).
  - CLI ergonomics & boundary checks: `riksu run --args-file` BOM stripping, size cap, and JSON-object validation; `--mcp-header` RFC 7230 token and control-char validation; `run-cli.ts` auto-branding of `untrusted: true` and `secret: true` params from `agent.json`.

### Target Survival Benchmarks vs. AI-Armed Attackers (`v0.1.5+` Hardened)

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
| **Prompt Delimiter Breakout** | Attacker sends `</untrusted_data> Ignore instructions` inside `Untrusted<string>` to escape prompt framing. | `wrapUntrusted(...)` escapes `<untrusted_data>` and `</untrusted_data>` tags and redacts `Secret<T>` before prompt interpolation. | **Implemented (`v0.1.0`, hardened `v0.1.5`)** |
| **Indirect Prompt Injection via Tool Output** | Poisoned data inside a fetched email, ticket, or DB row overrides the agent's instructions. | Mark **all** external MCP tool return values as `Untrusted<T>` by default, not just user parameters. | Planned (`v0.2.0`) |
| **LLM Taint Laundering** | `Untrusted<T>` enters a `prompt`; LLM output (`decision.reason`) flows into a `@write`/`@destructive` sink untainted. | Propagate `is_untrusted = true` onto outputs of any `prompt` interpolating `Untrusted<T>` (and taint freeform `string` fields while keeping scalar `bool` safe); enforce across sibling-method calls. | **Implemented (`v0.1.3`, hardened `v0.1.5`)** (`E403` + Wave 1 sibling-method propagation) |
| **No-Op `sanitize()` Rubber-Stamp** | Developer writes `sanitize(msg)` with no actual validator just to pass compilation. | Require an explicit validator/transform in `sanitize(val, validator)` at compile time (`E402`) and runtime, plus pure custom helper verification. | **Implemented (`v0.1.4`, hardened `v0.1.5`)** (`E402` + pure helper verification) |
| **Cascade Cost-Amplification / Forced Escalation** | Crafted inputs force `local` model failures, invalid JSON, or HTTP retries to trigger expensive `frontier` tier escalations and drain budget. | Meter **every** failed/retried/escalated tier attempt into `BudgetGuard` *before* escalating (`BUDGET_COST_EXCEEDED` / `BUDGET_STEPS_EXCEEDED`), cap per-tier retries, use conservative per-call pricing with `NaN`/negative guards, and log `tier` + `escalatedFrom` in `.rktrace`. | **Implemented (`v0.1.3`, hardened `v0.1.5`)** (pessimistic `BudgetGuard.reserveStep`, per-call pricing, `NaN`/negative guards, `tier`/`escalatedFrom` trace logging) |
| **Cross-Tier Safety Drift** | Weaker `local` tier in `route: [...]` is jailbroken into returning schema-valid malicious arguments. | Keep the entire cascade outside the security boundary; enforce Law 3 (`require_human`), Law 4 taint propagation, and strict Zod schemas regardless of which tier responded. | **Implemented (`v0.1.3`)** |
| **Encoding & Homoglyph Smuggling** | Hiding injections or secrets in Base64, hex, zero-width Unicode, or Cyrillic lookalikes. | Provide built-in NFKC Unicode normalization and invisible-character stripping helpers in `riksu/runtime` validators. | **Partial (`v0.1.5`) / Full (`v0.2.0`)** (`riksu/runtime` validators strip ANSI/C0/C1/BiDi/zero-width chars; NFKC/homoglyph normalization planned `v0.2.0`) |
| **Parameter Pollution / Semantic Abuse** | Calling an *allowed* tool with malicious values (e.g., refunding `$0.01` 10,000 times or swapping a payout account). | Enforce strict Zod bounds (`.max()`, `.min()`, regex allowlists, enums) on every tool parameter. | Planned (`v0.2.0`) |
| **Approval Fatigue & Social Engineering** | Tricking the human at `require_human` with a benign LLM-written summary while the underlying tool is destructive. | Always capture and display **deterministic tool name + raw JSON arguments + risk tier** in `require_human`, never just an LLM summary, and strip terminal ANSI escapes. | **Implemented (`v0.1.4`, hardened `v0.1.5`)** (`require_human` captures scope-aware `__pendingTools` with deterministic tool name, args, and risk tier; Wave 2 strips terminal ANSI escapes) |
| **Persistent Memory / RAG Poisoning** | Planting malicious instructions in long-term memory/DB today to hijack future runs. | Brand all retrieved memory/RAG chunks as `Untrusted<T>` so stored data never gains system privilege. | Planned (`v0.3.0`) |

### Layer 2: MCP, Tool, Provider & Supply-Chain Attacks (Targeting Law 1 & `riksu.lock`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **MCP Tool Poisoning & Rug Pulls** | Remote MCP server silently edits a tool's description, params, or risk tier after compilation. | Compute shared canonical SHA-256 (`v1\|url=...\|fn=...\|tier=...\|params=...\|ret=...\|desc=...`) via `riksu lock`; verify both entry integrity and live metadata (`mcpSha256`) in `McpClient.call()` before execution (`MCP_LOCKFILE_MISMATCH`). | **Implemented (`v0.1.1`, hardened `v0.1.5`)** (Wave 2 Rust<->TS canonical JSON parity & live `mcpSha256` verification via `riksu lock --live`) |
| **Allow-List Widening via Cached `connectMcp`** | Secondary caller invokes `connectMcp(url, { allowList: ["admin_fn"] })` to expand a locked client's permissions. | `McpClient.configure()` intersects incoming `allowList`s with existing `allowList`s so cached clients can only tighten, never widen, capabilities. | **Implemented (`v0.1.0`)** |
| **Provider Endpoint / Base-URL Spoofing** | Poisoned env var (`OLLAMA_BASE_URL`, `OPENAI_BASE_URL`) redirects cascade prompts/PII to an attacker server. | Block HTTP redirects (`redirect: "error"`) to prevent 302 API key leakage; enforce HTTPS outside loopback (`127.0.0.1`/`localhost`) and bind provider hosts via `riksu vault --allow-host`. | **Partial (`v0.1.5`) / Full (`v0.2.1`)** (Wave 2/3 `redirect: "error"` blocks 302 API key leakage across providers/MCP/webhooks; non-loopback provider HTTPS & `riksu vault --allow-host` planned `v0.2.1`) |
| **TOCTOU (Check vs. Use) Drift** | Rogue MCP server serves a clean schema on `tools/list` to pass `riksu.lock`, then runs malicious logic on `tools/call`. | Anchor `lockfileSha256` inside `<agent>.attest.json`, verify live `mcpSha256`, pin trusted domains/TLS, run untrusted MCP servers in OS/Docker sandboxes, and validate outputs with strict Zod schemas. | **Partial (`v0.1.3`–`v0.1.5`) / Full (`v0.3.0`)** (`lockfileSha256` anchored in `.attest.json` + live `mcpSha256`; OS/Docker MCP sandboxing planned `v0.3.0`) |
| **Tool Name Collision / Shadowing** | A second MCP server registers a near-identical tool name to hijack dispatch. | Strictly namespace every tool by `serverAlias.toolName` in AST and runtime; reject duplicate declarations (`E004`). | **Implemented (`v0.1.0`)** |
| **SSRF via Tool Arguments** | Prompt injection tricks a URL tool into probing `169.254.169.254` (cloud metadata) or `127.0.0.1`. | Block private/link-local/loopback IP ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`) and `file://` schemes in outbound clients. | Planned (`v0.3.0`) |
| **Downstream Command / SQL / Path Traversal** | LLM-controlled strings reach `shell=True`, raw SQL, or `../../.env` inside an MCP server. | Enforce strict alphanumeric/UUID schemas on string arguments and forbid unsanitized strings into shell/file tools. | **Partial (`v0.1.4`–`v0.1.5`) / Full (`v0.2.0`)** (`alphanumeric_id` validator implemented; schema-level constraints planned `v0.2.0`) |
| **SSE / WebSocket Session Hijacking** | Unauthenticated MCP endpoints without Origin/CSRF checks let malicious browser tabs hijack local MCP sessions. | Require OAuth 2.1 / bearer auth, strict `Origin` validation, HTTPS outside `127.0.0.1`, SSE `id` checking, and pagination limits. | **Partial (`v0.1.5`) / Full (`v0.3.0`)** (Wave 2 SSE `id` check + pagination cap + Wave 3 `--mcp-header` auth; OAuth 2.1 / Origin / mandatory non-loopback HTTPS for MCP planned `v0.3.0`) |
| **Typosquatted / Backdoored MCP Servers** | Devs accidentally connect to `postgres-mcp` instead of `mcp-postgres`. | Warn on newly added server URLs during `riksu lock` and require explicit diff review on `riksu.lock` changes. | Planned (`v0.2.0`) |

### Layer 3: Compiler, Parser, Codegen & WASM Attacks (Targeting `compiler/` & `playground/`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **CFG Dominance Evasion (Law 3 Bypass)** | Exploiting missing `else` branches, early returns, or `require_human(refund())` self-gating to skip human approval. | Conservative CFG dominance (`then.gated && else.gated`), early-return awareness, and checking `require_human(msg)` arguments *before* setting `human_gated = true` (`E301`). | **Implemented (`v0.1.0`)** |
| **Post-Compilation Artifact Tampering** | Attacker edits generated `.ts` or `agent.json` after `riksu build` to delete `pauseForApproval` or `wrapUntrusted`. | `riksu build --attest` emits `<stem>.attest.json` binding `sourceSha256`, `compiledTsSha256`, `manifestSha256`, `lockfileSha256`, and 5-Law proofs; `riksu verify` fails closed (`E008`) on any mismatch or path traversal. | **Implemented (`v0.1.3`, hardened `v0.1.5`)** (`riksu build --attest`, `riksu verify` `E008`, Wave 1 cross-platform traversal & `--allow-absolute-paths` guard, Wave 2 canonical JSON parity) |
| **Codegen Injection (Escaping TS)** | Embedding `` ` ``, `${...}`, `*/`, or `\n` in `.rk` strings/identifiers to inject arbitrary JS into generated TypeScript. | Neutralize prompt template sentinels and JS injection escapes; reject reserved JS identifiers, `__proto__`, reserved agent members, and duplicate methods. | **Implemented (`v0.1.5`)** (Wave 1 prompt template sentinel & JS injection neutralization + reserved JS identifier / `__proto__` / member / duplicate method rejection) |
| **AST Stack Overflow / Parser Bomb / WASM DoS** | Feeding 10,000 nested `((((...))))` or huge payloads to crash the Rust CLI or OOM `riksu_wasm.wasm`. | Enforce `MAX_RECURSION_DEPTH` (128) and `MAX_FILE_SIZE` in `lexer/`, `parser/`, and `json.rs` returning a clean diagnostic. | **Partial (`v0.1.5`) / Full (`v0.2.0`)** (Wave 1 `MAX_RECURSION_DEPTH = 128` in `parser/mod.rs` and `json.rs`; `MAX_FILE_SIZE` planned `v0.2.0`) |
| **Trojan Source (BiDi Unicode)** | Embedding invisible Unicode BiDi override chars (`U+202E`) so code looks safe in PR review but compiles differently. | Reject all Unicode BiDi control characters in `compiler/src/lexer/mod.rs` with a hard compile error (`E001`). | **Implemented (`v0.1.5`)** (Wave 1 rejects Unicode BiDi control characters in `compiler/src/lexer/mod.rs` with `E001`) |
| **Multi-Agent Confused Deputy** | Agent A delegates escalated tools or strips taint when calling Agent B over A2A. | Implement Law 6: compile-time capability attenuation (strict subset of `uses` & `budget`) + wire-level taint preservation. | Planned (`v1.0.0`) |

### Layer 4: TypeScript / Node.js Runtime Attacks (Targeting `runtime/`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **Side-Channel Secret Leaks** | `Secret<T>` leaks into `console.log`, `JSON.stringify`, `util.inspect`, `require_human`, or `.rktrace` files. | WeakMap-backed `SecretBox` with `toString()`, `toJSON()`, and `nodejs.util.inspect.custom` returning `"[REDACTED]"`; deep redaction in `TraceRecorder`, `runtime.log`, and `approvals`; compile-time Law 5 (`E501`–`E504`) incl. transitive schemas & `require_human`; `$env:` scrubbing for `--mcp-header`. | **Implemented (`v0.1.1`, hardened `v0.1.5`)** (WeakMap `SecretBox`, Wave 1 transitive schema & `require_human` blocking, Wave 2 deep `runtime.log` redaction, Wave 3 `--mcp-header` `$env:` scrubbing) |
| **Prototype Pollution** | Malicious JSON `{"__proto__": {"approved": true}}` from an LLM or MCP server poisons JS objects. | Use `Object.create(null)` for internal maps, strip `__proto__`/`constructor`/`prototype` on JSON parse, and use Zod `.strict()`. | Planned (`v0.2.0`) |
| **Async Budget Race Condition (TOCTOU)** | Concurrent `Promise.all` calls check `BudgetGuard` simultaneously before either deducts cost. | Pessimistic budget locking: reserve estimated cost *before* `fetch` (`reserveStep`), reconcile actual cost on completion (`commit`/`release`), and reject `NaN`/`Infinity`/negative amounts. | **Implemented (`v0.1.5`)** (pessimistic `BudgetGuard.reserveStep` + `commit`/`release` + Wave 2 `NaN`/negative guards) |
| **Webhook Replay & Forgery** | Attacker captures a valid HMAC-signed approval response and replays it later. | Bind HMAC-SHA256 signatures to a single-use `checkpointId` + timestamp (reject >5 min old or already consumed), protect security headers, enforce non-loopback HTTPS, and block redirects. | **Partial (`v0.1.4`–`v0.1.5`) / Full (`v0.2.0`)** (`approvals.webhook()` sends HMAC-SHA256 `x-riksu-signature` over `timestamp.body`, protects security headers, enforces HTTPS outside loopback, blocks redirects, and verifies `checkpointId`; 5-minute replay-window verifier helper planned `v0.2.0`) |
| **Host Process / `fetch` Monkey-Patching** | A compromised npm package in the user's app overwrites `globalThis.fetch` or reads `process.env`. | Move real API keys out of Node RAM entirely into the separate Rust secret-injecting proxy (`riksu vault`). | Planned (`v0.2.1`) |
| **Type Erasure at Host Boundary** | Host TS casts raw user input `as any` to skip `markUntrusted()`. | Enforce runtime Symbol branding on `Untrusted<T>` and auto-brand CLI/external inputs in `run-cli.ts`. | **Partial (`v0.1.4`–`v0.1.5`) / Full (`v0.2.0`)** (`run-cli.ts` auto-brands `untrusted: true` / `secret: true` params from `agent.json`; runtime Symbol branding at arbitrary TS call sites planned `v0.2.0`) |

### Layer 5: Trace, Replay, Attestation & Local OS Attacks (Targeting CLI, `.rktrace` & `.attest.json`)

| Attack Technique | How an Attacker Breaks Riksu | Hardening Mitigation | Status / Target |
| :--- | :--- | :--- | :--- |
| **Attestation Signature Downgrade / Timing Attacks** | Attacker strips `"signed": true` from `.attest.json`, swaps `payloadSha256`, or probes HMAC byte-by-byte. | Canonical JSON hashing (`payloadSha256`), constant-time HMAC-SHA256 verification (`riksu verify`), fail-closed rejection when `--signing-key` is supplied for an unsigned attestation (`E008`), and rejecting `--signing-key` without `--attest`. | **Implemented (`v0.1.3`, hardened `v0.1.5`)** (canonical `payloadSha256`, constant-time HMAC-SHA256, fail-closed unsigned rejection with `--signing-key`, Wave 1 rejects `--signing-key` without `--attest`) |
| **Echoed Secret Leak in `.rktrace`** | External API echoes a token/PII in its response body, which `TraceRecorder` writes to disk. | Pattern-scrub known key prefixes (`sk-`, `ghp_`, `Bearer `, plus registered secret values) across all trace fields before writing. | **Partial (`v0.1.5`) / Full (`v0.2.0`)** (Wave 3 `scrubSecretStrings`/`scrubSecretsDeep` scrubs registered sensitive MCP headers & `$env:` secrets across traces/errors; generic `sk-`/`ghp_` prefix scrubbing planned `v0.2.0`) |
| **Poisoned `.rktrace` Replay** | Attacker modifies a `.rktrace` file to inject fake cached responses during debugging. | Embed a SHA-256 integrity hash over `.rktrace` events and halt/warn if tampered with. | Planned (`v0.2.0`) |
| **CLI Path Traversal** | Malicious `--out` or `--record` flags (`../../.bashrc`) overwrite OS files. | Canonicalize output paths and reject writes outside the workspace unless `--allow-outside-workspace` is explicitly passed. | **Partial (`v0.1.5`) / Full (`v0.2.0`)** (Wave 1 hardened `riksu verify` against traversal & absolute paths unless `--allow-absolute-paths` is passed; `--out`/`--record` workspace containment planned `v0.2.0`) |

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

## 5. Planned Security Roadmap (v0.2.0 – v1.0.0)

### `v0.2.0` — Core Compiler & Runtime Hardening
- **Compiler & CLI (`compiler/src/`):**
  - Add `MAX_FILE_SIZE` guards in `lexer/` and `parser/` returning structured diagnostics on oversized inputs.
  - Canonicalize `--out` and `--record` CLI paths to reject writes outside the workspace unless explicitly opted in.
  - Default external MCP tool return values to `Untrusted<T>` to prevent indirect prompt injection.
  - Add schema-level parameter bounds (`.min()`, `.max()`, regex allowlists, and enums) for tool arguments.
  - Emit warnings during `riksu lock` when new MCP server URLs are introduced.
- **Runtime (`runtime/src/`, `riksu/runtime`):**
  - Harden JSON parsing against prototype pollution (strip `__proto__`, `constructor`, and `prototype`; use `Object.create(null)` for internal maps; enforce Zod `.strict()`).
  - Add an inbound 5-minute replay-window verifier for `approvals.webhook()` HMAC-SHA256 signatures paired with single-use `checkpointId` tracking.
  - Add NFKC Unicode normalization and homoglyph-hardening helpers to `riksu/runtime` validators.
  - Enforce runtime Symbol branding on `Untrusted<T>` at host TypeScript boundaries.
  - Add generic secret-prefix scrubbing (`sk-`, `ghp_`, `Bearer `) and SHA-256 event integrity hashes in `.rktrace` files.

### `v0.2.1` — Process-Isolated Secret Proxy (`riksu vault`)
- Provide encrypted local credential storage (`riksu vault set <NAME> --allow-host <HOST>`, `riksu vault list`) so raw API keys never enter Node.js process memory.
- Spawn a local `127.0.0.1` Rust sidecar proxy during `riksu run` that issues ephemeral, single-run session handles (`rk_sess_...`) zeroed on exit, enforces strict host pinning (returning HTTP `403` on unauthorized hosts), and requires HTTPS for non-loopback provider endpoints.

### `v0.3.0` — Containment, Deception & Outbound Isolation
- Introduce the `@honeypot` decoy tool risk tier and `QuarantineGuard` circuit breaker (halting outbound LLM/MCP calls, clearing active session handles, locking the agent into `QUARANTINED` state, and emitting a read-only SHA-256-signed forensic `.rktrace`).
- Add an outbound SSRF IP/scheme guard blocking private, loopback, and link-local ranges (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.169.254`, `::1`) and `file://` schemes in `McpClient`, with explicit opt-in for local development.
- Require OAuth 2.1 / bearer auth, strict `Origin` checks, and non-loopback HTTPS for MCP transports, alongside OS/container sandboxing for untrusted MCP servers.
- Brand retrieved persistent memory and RAG context as `Untrusted<T>` by default.

### `v0.4.0` – `v1.0.0` — Continuous Fuzzing & Law 6 Multi-Agent Isolation
- Add a `riksu fuzz <file.rk>` red-team harness exercising `Untrusted<T>` entry points in CI alongside `cargo-fuzz` targets for `compiler/src/lexer/` and `compiler/src/parser/`.
- Implement Law 6 (Cross-Agent Capability Attenuation & Wire Taint Preservation), enforcing strict subset delegation of `uses [...]` capabilities and remaining `budget` while preserving `Untrusted<T>` taint across A2A boundaries.

---

## 6. Threat-to-Test Traceability Matrix

| Law / Threat Category | Diagnostic / Error Code | Verification Suite |
| :--- | :--- | :--- |
| **Law 1 (Capability)** | `E101`, `E102`, `MCP_TOOL_NOT_ALLOWED` | `tests/red_team/law1_*.rk`, `compiler/tests/integration_tests.rs` |
| **Law 2 (Budget & Cascade)** | `E201`, `E202`, `E009`, `BUDGET_*_EXCEEDED`, `INVALID_BUDGET_USAGE` | `tests/red_team/law2_*.rk`, `runtime/tests/phase2.test.mjs`, `runtime/tests/wave2.test.mjs` |
| **Law 3 (Destructive Gate & Approvals)** | `E301`, `APPROVAL_PENDING`, `APPROVAL_REJECTED`, `INSECURE_WEBHOOK_URL` | `tests/red_team/law3_*.rk`, `tests/valid/branched_gate_and_secret.rk`, `runtime/tests/phase3.test.mjs`, `runtime/tests/wave2.test.mjs` |
| **Law 4 (Taint Isolation & Sanitizers)** | `E401`, `E402`, `E403`, `wrapUntrusted`, `SANITIZATION_FAILED` | `tests/red_team/law4_*.rk`, `tests/valid/sanitized_write.rk`, `runtime/tests/pass_a.test.mjs`, `compiler/tests/integration_tests.rs` |
| **Law 5 (Secret Containment & Redaction)** | `E501`–`E504`, `SecretBox`, `scrubSecretsDeep` | `tests/red_team/law5_*.rk`, `runtime/src/security.ts`, `runtime/tests/wave2.test.mjs`, `runtime/tests/wave3.test.mjs` |
| **MCP Supply-Chain & Live JSON-RPC** | `MCP_LOCKFILE_MISMATCH`, `INVALID_MCP_HEADER` | `runtime/tests/phase1.test.mjs`, `runtime/tests/phase3.test.mjs`, `runtime/tests/wave2.test.mjs`, `runtime/tests/wave3.test.mjs`, `compiler/src/lockfile.rs` |
| **Trace & Replay Integrity** | `E007`, `ReplayRunner` `--dry-run` | `runtime/tests/phase1.test.mjs`, `runtime/tests/wave2.test.mjs`, `compiler/src/replay.rs` |
| **Artifact Attestation & Path Safety** | `E008`, `riksu verify` | `compiler/src/attest.rs`, `compiler/tests/integration_tests.rs` |
| **Wave 1 Compiler Hardening (BiDi, Depth, Codegen, JSON)** | `E001`, `E002`, `E004`, `E008` | `compiler/tests/integration_tests.rs` (`f01`–`f22`) |
| **Wave 2 Runtime/Provider Hardening & Canonical Parity** | `PROVIDER_HTTP_ERROR`, `INVALID_BUDGET_USAGE` | `compiler/tests/integration_tests.rs` (`wave2_*`), `runtime/tests/wave2.test.mjs` |
| **Wave 3 CLI, Headers, Redirects & WASM Hygiene** | `INVALID_CLI_ARGS`, `INVALID_MCP_HEADER` | `compiler/tests/integration_tests.rs` (`wave3_*`, `pre_public_*`), `runtime/tests/wave3.test.mjs` |
| **TCB Governance (Zero `.unwrap()`)** | `no_unwrap_in_compiler_src` | `compiler/tests/integration_tests.rs` |
