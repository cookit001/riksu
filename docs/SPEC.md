# Riksu Language Specification (v0.2.1)

**Riksu** (Akkadian: *binding treaty*) is a statically-checked, security-first programming language for autonomous AI agents. It compiles `.rk` source files into clean, ejectable TypeScript using a zero-dependency **Rust** compiler.

## 1. Architecture & Repo Layout
* **Compiler (`riksu`):** Written in Rust. Compiles `.rk` -> `.ts` + `agent.json` (A2A manifest) + optional signed `<stem>.attest.json`.
* **Runtime (`riksu/runtime`):** Lightweight TypeScript package imported by generated code (handles LLM API calls, multi-tier cascades, MCP client bindings, budget tracking, opaque `WeakMap`-backed `UntrustedBox` and `SecretBox` containers, `safeJsonParse` / `safeJsonParseStrict` prototype-pollution and duplicate-key defenses, NFKC/invisible/homoglyph validators, generic secret-prefix and query-param scrubbing, inbound webhook replay verification, hash-chained/signed `.rktrace` tracing & replay including refusal traces, and `require_human` pause/resume).
* **TypeScript Builder (`riksu/builder` & `riksu/builder/node`):** Pure zero-I/O declarative TypeScript builder lowering deterministically to canonical LF `.rk` source, paired with a Node CLI bridge (`checkProgram`, `buildProgram`, `parseCompilerDiagnostics`, `resolveRiksuBin`) that delegates verification and codegen to the Rust compiler.

```text
riksu/
├── README.md               # Public overview, quick start, & CLI reference
├── CONTRIBUTING.md         # Engineering governance rules & local checks
├── SECURITY.md             # Vulnerability reporting policy
├── docs/
│   ├── SPEC.md             # This file (source of truth)
│   └── THREAT_MODEL.md     # 5-layer threat model & hardening blueprint
├── compiler/               # Zero-dependency Rust workspace
│   └── src/
│       ├── lexer/          # Tokenizer (.rk -> Tokens)
│       ├── parser/         # Recursive-descent parser (Tokens -> AST)
│       ├── checker/        # Type, capability, & taint/secret verifier
│       ├── codegen/        # AST -> TypeScript + agent.json
│       ├── attest.rs       # Attestation generation & verification
│       ├── lockfile.rs     # Deterministic MCP tool lockfiles
│       ├── replay.rs       # Trace cassette validation & dry-run planning
│       └── main.rs         # CLI (`init`, `check`, `build`, `verify`, `lock`, `run`, `replay`)
├── runtime/                # Minimal TypeScript runtime (`riksu/runtime`)
├── packages/               # npm launcher (`riksu`) & platform binary packages
├── playground/             # Browser WASM playground (`wasm32-unknown-unknown`)
└── tests/                  # Valid .rk fixtures + red-team failing .rk fixtures
```

---

## 2. Core Primitives (v0.2.1)

### A. Tool Declarations (Native MCP)
Tools are imported with an explicit allow-list and risk tier (`@read`, `@write`, `@destructive`). All non-void return values from external MCP tools default to `Untrusted<T>` (preventing indirect prompt injection).
```riksu
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string(min: 1, max: 64, pattern: "^inv_[A-Za-z0-9]+$")) -> Invoice
    @destructive fn refund_charge(id: string, amount_cents: int(min: 1, max: 50000), currency: enum("USD", "EUR")) -> bool
}
```

### B. Strict Schemas & Parameter Bounds
Structured data contracts used to enforce deterministic JSON outputs from LLMs and strict Zod bounds on tool arguments. Primitive types support inline refinement constraints on both `tool` parameters and `schema` fields, and compose cleanly with `Untrusted<...>` and `Secret<...>`:
* `int(min: <int>, max: <int>)` (either or both)
* `float(min: <float>, max: <float>)` (finite floats; either or both)
* `string(min: <int>, max: <int>, pattern: "<regex>")` (non-negative length bounds; whenever `pattern:` is declared, an explicit `max:` in `1..=4096` is **required** to neutralize polynomial V8 ReDoS; safe-regex subset <= 256 bytes allowing unescaped `/`, balanced groups/classes, valid character ranges including literal `-` at class start/end, valid escapes, rejecting empty `[]`/`[^]`, inverted ranges like `[z-a]`, shorthand range endpoints, `\u{...}` without `/u`, non-BMP code points and lone UTF-16 surrogates, trailing `\`, orphan/inverted/excessive quantifiers, backreferences, lookarounds, nested quantifiers, repeating groups containing alternations, directly adjacent repeating quantifiers, and multiple repeating match-all wildcards in the same branch)
* `enum("A", "B", ...)` (non-empty unique string literals; generates TS literal union and `z.enum([...])`)
* Generated regex checks always emit `new RegExp("<JS/JSON-escaped>")` (escaping `"`, `\`, control chars, and `U+2028`/`U+2029`), never raw `/.../` literals.

```riksu
schema RefundDecision {
    approved: bool
    reason: string(min: 1, max: 500)
}
```

### C. Security Types
* `Untrusted<T>`: Data from users, external APIs, or web scrapes. Enforced at runtime as an opaque `WeakMap`-backed `UntrustedBox<T>` (module-private `Symbol("riksu.untrusted")`, zero public `.unwrap()` or `.value`, throwing `UNTRUSTED_DATA_COERCION_ERROR` on `toString`/`toJSON`/`[Symbol.toPrimitive]`). Must be sanitized via `sanitize(value, validator)` or explicitly isolated with `wrapUntrusted(...)` before touching privileged sinks; `McpClient.call()` fails closed (`UNTRUSTED_ARG_IN_PRIVILEGED_SINK`) if any `UntrustedBox` reaches a non-`@read` tool. Field access on untrusted values compiles to `untrustedField(target, "field")` (rejecting `__proto__`/`constructor`/`prototype` and `SecretBox` wrappers).
* `Secret<T>`: Credentials, PII, or API keys. Blocked from outbound prompts, logs, and external tool calls.

### D. Agents, Budgets & Prompts
Every `agent` block **must** declare its allowed tools (`uses`) and a hard `budget`.
```riksu
agent SupportAgent(model: "fast") {
    uses [stripe.get_invoice, stripe.refund_charge]
    budget max_cost: 0.05, max_steps: 6

    fn handle_refund(invoice_id: string, msg: Untrusted<string>) -> RefundDecision {
        let inv = stripe.get_invoice(invoice_id)

        let decision: RefundDecision = prompt """
            Evaluate refund for invoice {inv.id}.
            Customer message: {msg}
        """

        if decision.approved {
            require_human("Approve refund for {invoice_id}?")
            stripe.refund_charge(invoice_id)
        }

        return decision
    }
}
```

---

## 3. The 5 Compile-Time Laws (v0.2.1 Security Checker)
The Rust `checker/` **must reject compilation** with a clear error if any of these are violated:

1. **No Unlisted Tools (Capability Law):** Calling any tool function not explicitly listed in the agent's `uses [...]` block is a compile error (`E101`/`E102`).
2. **No Unbounded Agents (Budget Law):** An `agent` block without `budget max_cost: <float>, max_steps: <int>` fails to compile (`E201`/`E202`).
3. **Destructive Gate Law:** Any call to a `@destructive` tool must be dominated by a `require_human(...)` statement in the same control-flow path (`E301`).
4. **Taint Boundary Law (`Untrusted<T>`):** `Untrusted<T>` values, all non-void external MCP tool return values (default-untrusted, propagating through member access via `untrustedField(...)` and wrapped with `markUntrusted(...)` at method boundaries and MCP returns without double-wrapping), and non-boolean outputs of prompts interpolating `Untrusted<T>` cannot be passed directly to a `@write` or `@destructive` tool without passing through a validated `sanitize(value, validator)` call (`E401`–`E403`). Built-in validators (`strip_tags`, `non_empty_text`, `alphanumeric_id`, `reject_homoglyphs`, `positive_int`, `non_negative_int`, `finite_float`) apply NFKC Unicode normalization and invisible/BiDi/control-char stripping before validation; `reject_homoglyphs` detects mixed-script confusables including IDN domain/email labels (`раураl.com`, `user@аpple.com`). Inside a `prompt`, the codegen wraps `Untrusted<T>` interpolations with `wrapUntrusted(...)` (`<untrusted_data>...</untrusted_data>`).
5. **Secret Containment Law (`Secret<T>`):** A `Secret<T>` value can never be interpolated into a `prompt`, passed to `log(...)`, returned from an agent function, or passed to external tool calls (`E501`–`E504`).

---

## 4. Transpilation Contract (`.rk` -> `.ts`)
Generated TypeScript must be human-readable, ejectable, and import directly from `"riksu/runtime"`:
* `schema` -> TypeScript `interface` + strict Zod schema (`z.object({...}).strict()`), emitted in topological order before any tool `ParamsSchema`. Schemas transitively containing `Untrusted<T>` are typed as `Untrusted<SchemaName>` at method/prompt boundaries. Tool parameters with refinement constraints (including declared `Schema` / `List<Schema>` params) likewise emit `.strict()` Zod objects.
* `agent` -> TypeScript `class` initialized with a `BudgetGuard(max_cost, max_steps)` (`max_steps` bounded by `Number.MAX_SAFE_INTEGER`), emitting `param = markUntrusted(param);` for `Untrusted<T>` / untrusted-schema parameters and `param = markUntrustedList(param);` for `List<Untrusted<T>>`, `untrustedField(obj, "field")` for member access on untrusted values, and `untrustedTemplate` / `untrustedConcat` for untrusted string composition.
* `prompt` -> `await runtime.prompt<RefundDecision>(...)` with automatic schema retry and depth-capped, prototype-pollution-safe `safeJsonParse`.
* `require_human` -> `await runtime.pauseForApproval(...)` (serializes state to SQLite/JSON with `SecretBox` redaction and bounded `UntrustedBox` audit previews).
* `.rktrace` -> Hash-chained cassettes (`prevHash`, `eventSha256`, top-level `integritySha256`, and optional `integrityKeyId` + `integrityHmacSha256` via `--signing-key <ENV_VAR>` on `riksu run --record` and `riksu replay`), verified identically in Rust (`compiler/src/replay.rs`) and TypeScript (`runtime/src/trace.ts`).
* Inbound approval webhooks -> `verifyWebhookApproval(...)` verifies `x-riksu-timestamp` (5-minute replay window, 60s future skew), constant-time HMAC-SHA256 `x-riksu-signature`, and atomic single-use `checkpointId` consumption via `ReplayStore` / bounded `InMemoryReplayStore`.

---

## 5. TypeScript Builder & Signed Refusal Traces (v0.2.1)

### A. TypeScript Builder Lowering Contract (`riksu/builder` & `riksu/builder/node`)
* `riksu/builder` is a pure zero-I/O, Zod-style declarative TypeScript builder exporting `r`, `emitRk`, `emitExpr`, `emitType`, `escapeSingleString`, `escapeTripleStringSegment`, and `RiksuBuilderError` (see [`examples/ts-builder/support-agent.ts`](../examples/ts-builder/support-agent.ts) for a full runnable example). It lowers deterministically to canonical LF `.rk` source.
* `riksu/builder/node` provides the Node CLI bridge exporting `checkProgram`, `buildProgram`, `parseCompilerDiagnostics`, and `resolveRiksuBin` to invoke the zero-dependency Rust compiler against lowered `.rk` programs.
* The Rust compiler remains the single source of truth for all 5 Compile-Time Laws (`E101`-`E504`), schema bounds, and codegen. Riksu does not perform static taint analysis on arbitrary host TypeScript.
* **Attestation boundary:** `sourceSha256` in `<stem>.attest.json` binds the emitted canonical `.rk` artifact, not arbitrary host TypeScript executed during spec assembly.

### B. Signed Refusal Traces (`.rktrace` v0.2.1 Extension)
* `.rktrace` includes a top-level `outcome` field (`"completed" | "refused"`) and a `refusal` event (`type: "refusal"`, `code`, `phase`, `reason`, `timestamp`, and optional `tool`) chained into `prevHash`, `eventSha256`, `integritySha256`, and optional `integrityKeyId` + `integrityHmacSha256`.
* **Conditional integrity binding:** `outcome` is included in the canonical `integritySha256` (and `integrityHmacSha256`) preimage if and only if present in the trace root object, matching `integrityKeyId`. Legacy `v0.2.0` traces omitting `outcome` remain valid, while stripping or flipping `outcome` on any `v0.2.1` trace fails closed with `E007` / `TRACE_INTEGRITY_ERROR`.
* **Closed `phase` enum and strict key allowlist:** `phase` must be one of `"mcp" | "budget" | "taint" | "secret" | "approval" | "network" | "validation" | "runtime"`. Refusal events allow only keys `type`, `code`, `phase`, `reason`, `timestamp`, `prevHash`, `eventSha256`, and optional `tool`; any unknown key fails closed with `E007` / `TRACE_INTEGRITY_ERROR`.
* **Secret scrubbing and UTF-16 length caps:** `reason` (and optional `tool`) runs ANSI/control/BiDi stripping before secret scrubbing (`scrubSecretStrings` / `scrubSecretsDeep`) and UTF-16 truncation prior to hashing or disk flush so mid-token ANSI escapes cannot split API keys across a redaction boundary and blocked error messages cannot leak echoed secrets or inject terminal sequences. UTF-16 code-unit bounds are enforced identically in Rust and TypeScript: `reason <= 512`, `code <= 128` (non-empty), and optional `tool <= 256` (non-empty when present).
* **Single-terminal-refusal invariant:** At most one `refusal` event is allowed per trace, strictly as the final event (`events[events.length - 1]`). Any event after `refusal` fails closed (`E007` / `TRACE_INTEGRITY_ERROR`). Traces with `outcome: "refused"` must be non-empty and end with a `refusal` event (supporting 1-event step-0 refusal traces chained off the genesis `prevHash`). Traces with `outcome: "completed"` or omitted `outcome` must contain zero `refusal` events.
* **Runtime recording and flush guard:** When `riksu run --record` fails closed on a runtime security or policy block (`MCP_LOCKFILE_MISMATCH`, `MCP_TOOL_NOT_ALLOWED`, `MCP_INPUT_VALIDATION_FAILED`, `BUDGET_COST_EXCEEDED`, `BUDGET_STEPS_EXCEEDED`, `INVALID_BUDGET_USAGE`, `UNTRUSTED_ARG_IN_PRIVILEGED_SINK`, `UNTRUSTED_DATA_COERCION_ERROR`, `SANITIZATION_FAILED`, `SECRET_EXFILTRATION_BLOCKED`, `APPROVAL_REJECTED`, `APPROVAL_PENDING`, `INSECURE_WEBHOOK_URL`, `WEBHOOK_REPLAY_DETECTED`, `RESPONSE_TOO_LARGE`, `JSON_MAX_DEPTH_EXCEEDED`, `DUPLICATE_JSON_KEY`, `FORBIDDEN_JSON_KEY`, or HTTP redirect/network blocks), the runtime flushes the signed `.rktrace` once before exiting non-zero. Pre-execution CLI or compile errors do not emit refusal traces. If flushing fails (e.g., disk error or unwritable path), the runtime logs a `stderr` warning and still exits non-zero.
* **Verification and replay contract:** `riksu replay <refusal.rktrace> --inspect-only` and `--dry-run` (with or without `--signing-key` and `--from-step`) exit `0` when integrity, optional HMAC signature, and structural invariants are valid, displaying `REFUSED`, `code`, `phase`, optional `tool`, and `reason`. Any tamper, missing/invalid signature, or structural invariant violation fails closed with `E007` / `TRACE_INTEGRITY_ERROR`.
