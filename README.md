# Riksu (v0.1.5)

**Riksu** (*Akkadian: binding treaty*) is a statically-checked, security-first programming language and compiler for autonomous AI agents. Write `.rk` agent specs verified at compile time against five security laws, and compile them into clean, ejectable TypeScript powered by `riksu/runtime`.

## The 5 Compile-Time Security Laws

1. **Law 1 — Capability Law:** Calling any MCP tool function not explicitly listed in `uses [...]` fails compilation (`E101`).
2. **Law 2 — Budget Law:** Every `agent` must declare `budget max_cost: <float>, max_steps: <int>` (`E201`/`E202`), enforced at runtime by `BudgetGuard`.
3. **Law 3 — Destructive Gate Law:** Every `@destructive` MCP call must be dominated on all control-flow paths by `require_human(...)` (`E301`).
4. **Law 4 — Taint Boundary Law:** `Untrusted<T>` values (and freeform string outputs of prompts interpolating `Untrusted<T>`) cannot flow into `@write`/`@destructive` sinks without passing through a valid `sanitize(...)` validator (`E401`–`E403`), and are automatically delimited with `wrapUntrusted(...)` in prompts.
5. **Law 5 — Secret Containment Law:** `Secret<T>` values can never enter `prompt`, `log(...)`, external tool calls, or return values (`E501`–`E504`), and are redacted automatically in traces and approval prompts.

## Quick Start

### npm / npx (recommended)

```bash
npx riksu init my-agent
cd my-agent
npm install
npm run check
npm run run
```

Or install `riksu` in an existing project:

```bash
npm install riksu
```

Generated TypeScript imports directly from `"riksu/runtime"`.

### Cargo (Rust compiler & CLI)

```bash
cargo install riksu
riksu init my-agent
```

### Docker (GHCR)

```bash
docker run --rm -v "$PWD:/work" -w /work ghcr.io/cookit001/riksu check agent.rk
```

## Example (`.rk` -> TypeScript)

```riksu
schema TriageResult {
    category: string
    summary: string
    urgent: bool
}

agent StarterAgent {
    route: [
        cloud("gemini-3.5-flash-lite")
    ]
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn triage(message: Untrusted<string>) -> TriageResult {
        let cleaned = sanitize(message, strip_tags)

        let result: TriageResult = prompt """
            Classify and summarize the following user message:
            {cleaned}
        """

        return result
    }
}
```

Compile to ejectable TypeScript + A2A `agent.json` + signed attestation:

```bash
riksu build agent.rk --out-dir dist --attest
```

Generated `.ts` imports from `"riksu/runtime"`:

```ts
import { BudgetGuard, RiksuRuntime, wrapUntrusted, sanitize, z } from "riksu/runtime";
import { strip_tags } from "riksu/runtime";
import { providers } from "riksu/runtime";
```

## CLI Reference

- `riksu init [dir] [--force]` — Scaffold a runnable starter project (`agent.rk`, `input.json`, `package.json`, `.env.example`, `.gitignore`).
- `riksu check <input.rk>` — Run the lexer, parser, typechecker, and 5-law security verifier.
- `riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>]` — Emit `<stem>.ts`, `agent.json`, and optional `<stem>.attest.json`.
- `riksu verify <file.attest.json> [--signing-key <ENV_VAR>] [--allow-absolute-paths]` — Verify attestation SHA-256 hashes and optional HMAC-SHA256 signatures.
- `riksu lock <input.rk> [--out <path>] [--live]` — Generate or live-sync a `riksu.lock` MCP tool pinfile.
- `riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace>] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>]` — Compile and execute an agent method:
  - `--args-file <path.json>`: Load JSON object arguments from disk (strips UTF-8 BOM; mutually exclusive with `--args`).
  - `--mock`: Mock both LLM and MCP tool calls.
  - `--mock-mcp`: Use a live LLM provider (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_HOST`) while mocking MCP tool calls.
  - `--mcp-header <Name:Value>`: Repeatable custom HTTP header for live MCP requests (supports `$env:VAR` expansion without logging secrets).
- `riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only]` — Deterministically replay or inspect a recorded `.rktrace` cassette.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) — Language specification, security types, 5 Compile-Time Laws, and transpilation contract.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — 5-layer threat model, `v0.1.5` hardening status, and security roadmap.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Engineering governance rules and verification workflow.
- [`SECURITY.md`](SECURITY.md) — Private vulnerability reporting policy.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)). See [NOTICE](NOTICE) for attribution details.

Copyright (c) 2026 Munachi Uzochukwu Chukwu.
