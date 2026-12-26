# Changelog

All notable changes to **Riksu** are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.2] - 2026-12-26

### Added
- **Security-hardened `riksu init --ts`:** Implemented directly in the zero-dependency Rust CLI (with optional `--dir <path>` and `--force`), scaffolding strictly erasable, ESM/CJS/`tsx`/Node-22+-compatible `riksu.policy.ts` and `riksu.verify.ts` with tight fail-closed defaults (`maxCost: 0.05`, `maxSteps: 5`, minimal tool allowlist, `Untrusted<T>` / `Secret<T>` handling), ephemeral per-run `crypto.randomBytes(32)` demo keys (never hardcoded secrets), atomic pre-flight + create-exclusive writes, and unconditional symlink/NTFS-junction/reparse-point/traversal/device-name confinement (`--force` never bypasses confinement).
- **`.rktrace` `sourceSha256` header pinning & policy verification:** Bound canonical `.rk` `sourceSha256` into `.rktrace` headers, per-event SHA-256 hash chains, and root `integritySha256`/`integrityHmacSha256` using unambiguous domain-separated framing (`riksu.trace.{event,root}.v2|sourceSha256=<64-lower-hex>|...`) with 100% Rust <-> TypeScript parity. Added `--expected-source-sha256 <hex>`, `--attest <file.attest.json>`, and `--require-policy-pin` to `riksu verify` / `riksu replay` and matching options to `verifyTraceIntegrity` / `parseTrace`.
- **Deterministic zero-LLM benchmark suite (`benchmarks/`):** Added reproducible offline suites (`riksu-stress`, event-loop concurrency/precision, A/B adversarial boundary, and `.rktrace` tamper/scale) with JSON receipts, SVG charts, and `benchmarks/REPORT.md`.

### Changed
- **Lockstep `0.2.2` release:** Bumped `compiler/Cargo.toml`, `playground/wasm/Cargo.toml`, `runtime`, `packages/riksu` (including `optionalDependencies`), all `@riksu-lang/*` platform packages, `playground`, and `examples/biteroute-demo` to `0.2.2`, and added `"default"` fallback conditions to package `exports` for CJS/ESM compatibility.

### Fixed
- **Compiler `Stmt::Return` base-type verification (`compiler/src/checker/mod.rs`):** Rejected mismatched return base types with `E004` (`ERR_TYPE`) while preserving `int` -> `float` widening and `Untrusted<T>` semantics.
- **`BudgetGuard` exact micro-cost enforcement (`runtime/src/budget.ts`):** Removed `1e-9` epsilon slop exceeding `roundUsd`'s `1e-10` quantum and added `BudgetGuard.reserved()`.
- **`McpClient.call()` synchronous pre-flight reservation & LLM release (`runtime/src/mcp.ts`, `prompt.ts`, `cascade.ts`):** Acquired budget reservations synchronously before any `await` (`beforeCall` / live lockfile check) and ensured release on synchronous throws and `BudgetExceededError` rethrows.
- **Encoded secret & `Error` stack scrubbing (`runtime/src/security.ts`, `approval.ts`):** Added linear-time span-mapped decoding for URL-escaped (`%XX`), JSON-escaped (`\uXXXX` / `\/`), Base64/Base64URL, and `Basic` auth tokens, plus explicit non-enumerable `Error` `name`/`message`/`stack`/`cause` redaction.

## [0.2.1] - 2026-12-22

### Added
- **TypeScript builder (`riksu/builder`) & Node CLI bridge (`riksu/builder/node`):** Pure zero-I/O declarative TypeScript builder exporting `r`, `emitRk`, `emitExpr`, `emitType`, `escapeSingleString`, `escapeTripleStringSegment`, and `RiksuBuilderError` (lowering deterministically to canonical LF `.rk` source) plus the Node CLI bridge exporting `checkProgram`, `buildProgram`, `parseCompilerDiagnostics`, and `resolveRiksuBin`, packaged in `riksu` alongside runnable example [`examples/ts-builder/support-agent.ts`](examples/ts-builder/support-agent.ts).
- **Signed Refusal Traces (`.rktrace`):** Added top-level `outcome: "completed" | "refused"` and secret-scrubbed (`scrubSecretsDeep`), ANSI/control/BiDi-stripped, UTF-16-bounded (`reason <= 512`, `code <= 128`, optional `tool <= 256`) `refusal` events with a closed `phase` allowlist and single-terminal-refusal invariant, fail-closed trace flushing on runtime security/policy blocks in `riksu run --record`, and exact Rust <-> TypeScript `riksu replay` (`E007` / `TRACE_INTEGRITY_ERROR`) verification parity while preserving backward compatibility with legacy `v0.2.0` traces omitting `outcome`.

### Changed
- **Lockstep `0.2.1` release:** Bumped `compiler/Cargo.toml`, `playground/wasm/Cargo.toml`, `runtime`, `packages/riksu` (including `optionalDependencies`), all `@riksu-lang/*` platform packages, and `playground` to `0.2.1`.
- **Test-suite hygiene:** Split synthetic secret test literals in `runtime/tests/wave4b.test.mjs` and `runtime/tests/wave4c.test.mjs` so automated secret scanners stay clean without reducing test coverage.

### Security
- **Pre-release adversarial hardening pass (F1-F10):** Blocked Law 5 implicit-flow `Secret<T>` branching in `if` conditions (and propagated `is_secret` through unary `!`, `prompt`, and purity checks), enforced strict RFC 8259 JSON number and whitespace parity in `compiler/src/json.rs` and non-empty `agentName` parity in `runtime/src/trace.ts`, hardened ANSI/ECMA-48 control-string stripping (DCS/SOS/PM/APC/OSC), adjacent-secret boundary redaction, and NFKC/zero-width/BiDi obfuscation defense in `runtime/src/security.ts`, added WHATWG SSE bare `\r` line-ending handling in `runtime/src/mcp.ts`, and added cycle/shape guards and CLI input validation (NUL, leading `-` program names and flags) in `riksu/builder`.

### Community Feedback
- Thanks to Jensen Ong (`@jo_architecture`) for feedback on Zod-style TypeScript builder ergonomics and Christopher Lee Sellers (`@SmallFounder`) for highlighting operator-inspectable signed refusal records.

## [0.2.0] - 2026-12-20

### Added
- **Schema-level parameter bounds (`compiler/src/constraints.rs`):** Inline refinement constraints for `int(min, max)`, `float(min, max)`, `string(min, max, pattern)` (with mandatory explicit `max: 1..=4096` and V8-safe regex validation emitting `new RegExp("<JS/JSON-escaped>")`), and `enum(...)` on tool parameters and schema fields, composing cleanly with `Untrusted<...>` and `Secret<...>`.
- **Opaque `WeakMap`-backed `UntrustedBox<T>` & `untrustedField`:** Module-private `Symbol("riksu.untrusted")` container with zero public `.unwrap()` or `.value` getter, throwing `UNTRUSTED_DATA_COERCION_ERROR` on `toString()`, `toJSON()`, and `[Symbol.toPrimitive]()`, idempotent `markUntrusted()`, and safe `untrustedField(box, key)` rejecting `__proto__`, `constructor`, `prototype`, and `Secret<T>`.
- **Prototype-pollution-safe `safeJsonParse`:** Depth-capped (`MAX_JSON_DEPTH = 128`) JSON parser recursively stripping `__proto__`, `constructor`, and `prototype` keys across LLM responses, MCP responses/lockfiles, approval webhooks/checkpoints, `--args-file`, and `.rktrace` files.
- **Inbound webhook replay verifier (`verifyWebhookApproval`):** Verifies `x-riksu-timestamp` within a strict 5-minute replay window (60s future skew), validates raw 32-byte `sha256=<hex>` HMAC-SHA256 digests with `crypto.timingSafeEqual`, rejects empty secrets and multi-value headers, and enforces atomic single-use `checkpointId` consumption via `ReplayStore` and bounded `InMemoryReplayStore`.
- **Mixed-script homoglyph validator (`reject_homoglyphs`):** Recognized built-in validator in both the Rust compiler and `riksu/runtime` detecting confusable script mixing across Latin, Cyrillic, Greek, Armenian, and Cherokee inside tokens including IDN domain and email labels (e.g., `раураl.com`, `user@аpple.com`) while allowing legitimate pure non-Latin Unicode text and bilingual sentences.
- **`.rktrace` integrity hash chain & HMAC signing:** Per-event SHA-256 hash chaining (`prevHash`, `eventSha256`), top-level `integritySha256` (binding `integrityKeyId` when present), and optional HMAC-SHA256 signing via `--signing-key <ENV_VAR>` on both `riksu run --record` and `riksu replay`, verified with exact Rust <-> TypeScript parity including strict structural event validation and rejection of `null` HMAC fields (`E007` / `TRACE_INTEGRITY_ERROR`).
- **Workspace write containment & lockfile URL drift warnings:** Left-to-right canonicalized write path validation across `init`, `build`, `lock`, and `run --record` (`E014` / `WORKSPACE_CONTAINMENT_VIOLATION`, opt-out via `--allow-outside-workspace`), pre-stat Windows device/UNC/ADS/reserved-name rejection, and `riksu lock` URL-drift / downgrade warnings with `--strict-new-servers` fail-closed mode.
- **Bounded file I/O (`compiler/src/io_safety.rs`):** Enforces `File::take(limit + 1)` and regular-file checks (`1 MiB` `.rk` / `--args-file`, `4 MiB` JSON / lockfiles / traces / attestations / artifacts) plus WASM ABI bounds and allocation cap.

### Changed
- **Default-untrusted MCP returns:** All non-void external MCP tool return values default to `Untrusted<T>` at compile time (propagated through member access and interprocedural sibling-method return taint) and are wrapped with `markUntrusted(...)` at runtime without double-wrapping.
- **Strict TypeScript codegen:** Compiled agent methods emit `param = markUntrusted(param);` for `Untrusted<T>` parameters, `untrustedField(target, "field")` for member access on untrusted values, `.strict()` on generated `schema` and tool-parameter Zod objects, and `Promise<Untrusted<T>>` where interprocedural return taint requires it.
- **Lockfile digest separation:** Separated local `.rk` contract hashes (`sha256`, hashing with empty description) from remote live MCP descriptor metadata digests (`mcpSha256`) so live `riksu lock --live` syncs do not break local contract checks.
- **Lockstep `0.2.0` release:** Bumped `compiler/Cargo.toml`, `playground/wasm/Cargo.toml`, `runtime`, `packages/riksu`, all `@riksu-lang/*` platform packages, and `playground` to `0.2.0`.

### Security
- **Fail-closed `McpClient.call()` outbound checks:** Hard-throws `UNTRUSTED_ARG_IN_PRIVILEGED_SINK` whenever an `UntrustedBox` reaches any tool whose risk tier is not `"read"` (including missing/unknown tiers), and hard-throws `SECRET_EXFILTRATION_BLOCKED` if a `SecretBox` is passed anywhere (including nested inside an `UntrustedBox`).
- **Generic credential-prefix scrubbing (defense-in-depth):** Expanded `scrubSecretStrings` / `scrubSecretsDeep` with strictly linear-time, prefix-anchored `GENERIC_SECRET_PATTERNS` backing Law 5's compile-time `Secret<T>` containment, covering Google AI Studio / Gemini (`AQ.`, `AIza`, `ya29.`), OpenAI (tightened scoped `sk-(?:proj|svcacct|admin)-` vs legacy alphanumeric `sk-[A-Za-z0-9]{32,}`), Anthropic, OpenRouter, Groq, Hugging Face, Perplexity, xAI, Replicate, Fireworks AI, ElevenLabs, AWS (`AKIA`/`ASIA`/`ABIA`/`ACCA`), Supabase (`sbp_`, `sb_secret_`), DigitalOcean (`do*_v1_`), Databricks (`dapi`), Doppler (`dp.pt.`), Grafana (`glsa_`), OpenShift (`sha256~`), Cloudflare (`cf[au]t_`), Stripe/Paystack (`sk_`/`rk_`, `whsec_`), Square (`sq0atp-`/`sq0csp-`), Shopify (`shp*_`), GitHub (`gh[pousr]_`, `github_pat_`), GitLab (`glpat-`/`gloas-`/`glrt-`/`gldt-`), npm (`npm_`), PyPI (`pypi-AgEIcHlwaS5vcmc`), crates.io (`cio`), Slack (`xox*-`/`xapp-`), SendGrid (`SG.`), Resend (tightened `re_<8>_<24>` / `re_<24+ alphanumeric>`), Twilio (`SK`), Linear (`lin_api_`), Notion (tightened `ntn_` vs exact-length legacy `secret_<43 alphanumeric>`), Postman (`PMAK-`), Telegram bot tokens, PEM private keys, `Bearer <token>`, and JWTs across traces, logs, and errors with strict boundaries to avoid false positives.
- **Streaming outbound `fetch` hardening:** All outbound HTTP calls across `mcp.ts`, `approval.ts`, and `providers.ts` enforce `redirect: "error"`, keep an `AbortController` timeout active across both headers and full body streaming (stopping Slowloris drips), and stream via `readBoundedResponseText(...)` (`runtime/src/http.ts`) which fast-rejects oversized `Content-Length` headers and cancels/aborts chunked streams exceeding `10 MiB` (MCP/provider bodies) or `1 MiB` (error/approval responses) with `RESPONSE_TOO_LARGE`. DNS rebinding and private-IP egress restriction remain OS/network-layer controls so local `127.0.0.1` MCP servers work out of the box.
- **NFKC normalization ordering:** Built-in validators (`strip_tags`, `non_empty_text`, `alphanumeric_id`, `reject_homoglyphs`) apply `.normalize("NFKC")` before stripping ANSI, C0/C1, BiDi, and zero-width characters, and `strip_tags` runs HTML tag stripping strictly afterward (neutralizing payloads like `＜script＞` and `<\u200Bscript>`).
- **Null-prototype internal registries & bounded audit previews:** Converted internal security/pricing/header lookup maps to `Object.create(null)` / `Map` / `Set` with own-property checks, and capped `formatUntrustedForAudit` previews at `256` characters.

### Fixed
- **WASM `ptr === 0` allocation guard:** `playground/riksu-wasm.js` now throws a `RangeError` immediately if WASM `alloc(...)` returns `0` before writing into linear memory, preventing offset-0 memory corruption on oversized inputs.
- **Trace `budgetAfter` hash finalization:** `RiksuRuntime.prompt()` updates the last LLM trace event via `TraceRecorder.updateLastLlmBudget(...)` prior to sealing, preventing post-hash mutation drift.
- **Pre-release adversarial audit remediation (Wave 4C, `F-01`–`F-22`):** Transitive `SchemaInfo.contains_untrusted` propagation with matching TS `Untrusted<Schema>` typing and `markUntrustedList(...)`, freeform/chained-LLM prompt `markUntrusted(...)`, complete parser recursion-depth guards, safe-regex nested-alternation/adjacent-repeat/multi-wildcard/non-BMP/lone-surrogate closures, topological schema emission before constrained schema tool `ParamsSchema`, mixed-slash UNC/device prefix and `riksu init` pre-stat ordering, `CON .txt` trailing space/dot stripping, backslash URL authority drift detection, `pauseForApproval`/`runtime.log` secret scrubbing plus `untrustedTemplate`/`untrustedConcat`/`formatUntrustedForAudit`, `\p{Cf}`/CGJ/Hangul/variation-selector stripping and Armenian/Cherokee homoglyph detection, webhook replay margin (`+2s`) and finite config validation, duplicate-key strict JSON parsing (`compiler/src/json.rs` & `safeJsonParseStrict` on `.rktrace`/`riksu.lock`) with exact depth-`128` parity, expanded JS/TS reserved-word and runtime-helper collision bans, `McpClient.call()` container/accessor/`toJSON`/prototype hardening, multi-provider prefixed key scrubbing (`AQ.`, `AIza`, `sk-or-v1-`, OpenShift `sha256~`, etc.) and provider `apiKey`/query scrubbing, `.rktrace` structural validation and `null` HMAC rejection, `max_steps` safe JS integer bounds, `\r`/`U+2028`/`U+2029` template literal escaping, and unsigned WASM pointer unpacking with alloc-failure cleanup.
- **Subcommand `--help` / `-h` stdout handling:** `riksu <subcommand> --help` / `-h` across `init`, `check`, `build`, `verify`, `lock`, `run`, and `replay` now prints clean usage text to `stdout` and exits `0` without treating `--help` as a file path, while ignoring `--help`/`-h` when passed as a value to preceding value-taking flags or after `--`.

## [0.1.5] - 2026-11-15

### Added
- Public distribution via `riksu` npm launcher, `@riksu-lang/*` prebuilt platform binaries, crates.io metadata, Docker/GHCR image, and OIDC Trusted Publishing release workflow.
- **Playground 2.0:** 4-tier offline WASM studio (Break/Fix Sandbox, Budget Simulator, MCP Rug-Pull Lab, and Taint-Flow Graph Inspector).
- CLI ergonomics including `riksu run --args-file`, `--mock-mcp`, and repeatable `--mcp-header <Name:Value>` with `$env:` expansion.

### Security
- Compiler hardening: Unicode BiDi Trojan Source rejection (`E001`), recursion depth limits (`128`), UTF-16 surrogate validation, reserved JS identifier rejection, prompt template sentinel escaping, sibling-method taint enforcement, and transitive schema `Secret<T>` blocking.
- Runtime hardening: `redirect: "error"` across LLM/MCP/webhook clients, pessimistic `BudgetGuard.reserveStep` locking with `NaN`/negative guards, terminal ANSI stripping, `$env:` secret scrubbing across errors and `.rktrace` files, and Rust <-> TypeScript canonical JSON parity.
- Switched project license to Apache-2.0 with `NOTICE`.

## [0.1.4] - 2026-10-20

### Added
- Compile-time `E402` mandatory sanitizer enforcement with pure custom helper verification and 6 hardened built-in validators (`strip_tags`, `non_empty_text`, `alphanumeric_id`, `positive_int`, `non_negative_int`, `finite_float`).
- Live MCP Streamable HTTP JSON-RPC 2.0 client (SSE `id` checking, pagination cap, `Mcp-Session-Id` reuse), Gemini header auth + thoughts-token billing, hardened `approvals.terminal()` and `approvals.webhook()`, and `riksu run` CLI.

## [0.1.3] - 2026-09-25

### Added
- Signed/unsigned build attestations (`riksu build --attest` and `riksu verify`, `E008`) with constant-time HMAC-SHA256 verification.
- Multi-tier model cascades (`route: [...]`, `CascadeLlmProvider`) with per-tier budget metering and `E009` route validation.
- LLM taint laundering prevention (`E403`).

## [0.1.1] - 2026-09-01

### Added
- Zero-dependency Rust compiler implementing the 5 Compile-Time Security Laws (`E101`–`E504`), ejectable TypeScript codegen, A2A `agent.json` manifest generation, deterministic `riksu.lock` MCP lockfiles, `.rktrace` replay validation (`E007`), `riksu/runtime`, and browser WASM playground.
