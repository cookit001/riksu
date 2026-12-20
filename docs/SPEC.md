# Riksu Language Specification (v0.1.5)

**Riksu** (Akkadian: *binding treaty*) is a statically-checked, security-first programming language for autonomous AI agents. It compiles `.rk` source files into clean, ejectable TypeScript using a zero-dependency **Rust** compiler.

## 1. Architecture & Repo Layout
* **Compiler (`riksu`):** Written in Rust. Compiles `.rk` -> `.ts` + `agent.json` (A2A manifest) + optional signed `<stem>.attest.json`.
* **Runtime (`riksu/runtime`):** Lightweight TypeScript package imported by generated code (handles LLM API calls, multi-tier cascades, MCP client bindings, budget tracking, secret redaction, tracing/replay, and `require_human` pause/resume).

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

## 2. Core Primitives (v0.1.5)

### A. Tool Declarations (Native MCP)
Tools are imported with an explicit allow-list and risk tier (`@read`, `@write`, `@destructive`).
```riksu
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund_charge(id: string) -> bool
}
```

### B. Strict Schemas
Structured data contracts used to enforce deterministic JSON outputs from LLMs.
```riksu
schema RefundDecision {
    approved: bool
    reason: string
}
```

### C. Security Types
* `Untrusted<T>`: Data from users, external APIs, or web scrapes. Must be sanitized or explicitly isolated before touching privileged sinks.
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

## 3. The 5 Compile-Time Laws (v0.1.5 Security Checker)
The Rust `checker/` **must reject compilation** with a clear error if any of these are violated:

1. **No Unlisted Tools (Capability Law):** Calling any tool function not explicitly listed in the agent's `uses [...]` block is a compile error (`E101`/`E102`).
2. **No Unbounded Agents (Budget Law):** An `agent` block without `budget max_cost: <float>, max_steps: <int>` fails to compile (`E201`/`E202`).
3. **Destructive Gate Law:** Any call to a `@destructive` tool must be dominated by a `require_human(...)` statement in the same control-flow path (`E301`).
4. **Taint Boundary Law (`Untrusted<T>`):** `Untrusted<T>` values and non-boolean outputs of prompts interpolating `Untrusted<T>` cannot be passed directly to a `@write` or `@destructive` tool without passing through a validated `sanitize(value, validator)` call (`E401`–`E403`). Inside a `prompt`, the codegen wraps `Untrusted<T>` interpolations with `wrapUntrusted(...)` (`<untrusted_data>...</untrusted_data>`).
5. **Secret Containment Law (`Secret<T>`):** A `Secret<T>` value can never be interpolated into a `prompt`, passed to `log(...)`, returned from an agent function, or passed to external tool calls (`E501`–`E504`).

---

## 4. Transpilation Contract (`.rk` -> `.ts`)
Generated TypeScript must be human-readable, ejectable, and import directly from `"riksu/runtime"`:
* `schema` -> TypeScript `interface` + Zod schema for runtime validation.
* `agent` -> TypeScript `class` initialized with a `BudgetGuard(max_cost, max_steps)`.
* `prompt` -> `await runtime.prompt<RefundDecision>(...)` with automatic schema retry.
* `require_human` -> `await runtime.pauseForApproval(...)` (serializes state to SQLite/JSON).
