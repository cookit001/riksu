# Riksu (v0.2.2)

**Riksu** *(Akkadian: binding treaty)* is a local-first, security-first programming language, Rust compiler, and deterministic runtime for autonomous AI agents. Write `.rk` agent specs statically verified at compile time against five security laws, and compile them into clean, ejectable TypeScript enforced at runtime by `riksu/runtime`. It provides hard budget halts, taint-flow tracking, and MCP lockfile verification locally, with zero cloud proxies and zero LLM-as-a-judge.

[![Try Playground 2.0: Live, Offline WASM](https://img.shields.io/badge/Playground_2.0-Live_Offline_WASM-0ea5e9?style=for-the-badge)](https://cookit001.github.io/riksu/)
[![npm v0.2.2](https://img.shields.io/badge/npm-v0.2.2-22c55e?style=for-the-badge)](https://www.npmjs.com/package/riksu)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-64748b?style=for-the-badge)](LICENSE)

**[Try Playground 2.0 (Live, Offline WASM) →](https://cookit001.github.io/riksu/)** · Zero-dependency Rust compiler (`v0.2.2`) · `403 KB` (`145 KB` gzip) offline WebAssembly engine in a Web Worker (zero backend) · `npm install -g riksu` && `riksu init .`

[![Riksu Playground 2.0: Compile-Time AI Agent Security](playground/public/og-card.png)](https://cookit001.github.io/riksu/)

### Jump Straight Into a Playground Lab

| Tier | Lab | What You Can Break & Verify |
| --- | --- | --- |
| **Tier 1** | [Break / Fix Taint](https://cookit001.github.io/riksu/?preset=taint-injection&broken=1) | Law 4 (`E401`) blocks raw `Untrusted<string>` into `@write` tools; 1-click fix passes all 5 laws. |
| **Tier 2** | [Budget Sim](https://cookit001.github.io/riksu/?tier=2) | Law 2 (`BudgetGuard`) halts runaway agent loops at your compiled `max_cost` / `max_steps` ceiling. |
| **Tier 3** | [MCP Rug-Pull Lab](https://cookit001.github.io/riksu/?tier=3) | Mutate `riksu.lock` to trigger SHA-256 tamper detection (`E013`) and Law 3 escalation block (`E302`). |
| **Tier 4** | [Taint-Flow Graph](https://cookit001.github.io/riksu/?tier=4) | Interactive SVG taint-flow & AST inspector with click-to-jump editor line highlights. |

## The 5 Compile-Time Security Laws

1. **Law 1 - Capability Law:** Calling any MCP tool function not explicitly listed in `uses [...]` fails compilation (`E101`).
2. **Law 2 - Budget Law:** Every `agent` must declare `budget max_cost: <float>, max_steps: <int>` (`E201`/`E202`), enforced at runtime by `BudgetGuard`.
3. **Law 3 - Destructive Gate Law:** Every `@destructive` MCP call must be dominated on all control-flow paths by `require_human(...)` (`E301`).
4. **Law 4 - Taint Boundary Law:** `Untrusted<T>` values (and freeform string outputs of prompts interpolating `Untrusted<T>`) cannot flow into `@write`/`@destructive` sinks without passing through a valid `sanitize(...)` validator (`E401`–`E403`), and are automatically delimited with `wrapUntrusted(...)` in prompts.
5. **Law 5 - Secret Containment Law:** `Secret<T>` values can never enter `prompt`, `log(...)`, external tool calls, or return values (`E501`–`E504`), and are redacted automatically in traces and approval prompts.

## Why Not Just Use a Sandbox?

A container or firewall does not replace a type system or parameterized queries.

- **OS/compute sandboxes (Docker, Firecracker, E2B)** isolate host blast radius if untrusted code runs.
- **Riksu** governs data flow, tool capabilities, and MCP supply-chain drift so a prompt-injected agent cannot be tricked into abusing the legitimate tools you gave it.

Run your agent in a sandbox for OS isolation, and compile/run it with Riksu so it cannot abuse its own tools.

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

### Author in TypeScript (`riksu/builder`)

```ts
import { emitRk, r } from "riksu/builder";

const TriageResult = r.schema("TriageResult", { category: r.string({ min: 1, max: 64 }), urgent: r.bool() });
const starter = r.agent("StarterAgent", {
  route: [r.route.cloud("gemini-3.5-flash-lite")],
  budget: { maxCost: 0.05, maxSteps: 4 },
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
export const rk = emitRk(r.program({ schemas: [TriageResult], agents: [starter] }));
```

See [`examples/ts-builder/support-agent.ts`](examples/ts-builder/support-agent.ts) for the full runnable example, and use `checkProgram` / `buildProgram` from `"riksu/builder/node"` to invoke the Rust compiler directly.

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

- `riksu init [dir] [--ts] [--dir <path>] [--force]` - Scaffold a runnable `.rk` starter project (`agent.rk`, `input.json`, `package.json`, `.env.example`, `.gitignore`) or a zero-friction TypeScript workspace (`riksu.policy.ts`, `riksu.verify.ts`).
- `riksu check <input.rk>` - Run the lexer, parser, typechecker, and 5-law security verifier.
- `riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>]` - Emit `<stem>.ts`, `agent.json`, and optional `<stem>.attest.json`.
- `riksu verify <file.attest.json | trace.rktrace> [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin] [--allow-absolute-paths]` - Verify attestation SHA-256 hashes or policy-pinned `.rktrace` bundles with optional HMAC-SHA256 signatures and downgrade protection.
- `riksu lock <input.rk> [--out <path>] [--live]` - Generate or live-sync a `riksu.lock` MCP tool pinfile.
- `riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace>] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>]` - Compile and execute an agent method:
  - `--args-file <path.json>`: Load JSON object arguments from disk (strips UTF-8 BOM; mutually exclusive with `--args`).
  - `--mock`: Mock both LLM and MCP tool calls.
  - `--mock-mcp`: Use a live LLM provider (`GEMINI_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `OLLAMA_HOST`) while mocking MCP tool calls.
  - `--record <out.rktrace>`: Runtime security blocks flush signed `outcome: "refused"` `.rktrace` bundles verifiable via `riksu replay`.
  - `--mcp-header <Name:Value>`: Repeatable custom HTTP header for live MCP requests (supports `$env:VAR` expansion without logging secrets).
- `riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only]` - Deterministically replay or inspect a recorded `.rktrace` cassette.

## Documentation

- [`docs/SPEC.md`](docs/SPEC.md) - Language specification, security types, 5 Compile-Time Laws, and transpilation contract.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) - 5-layer threat model, `v0.2.2` hardening status, and security roadmap.
- [`ROADMAP.md`](ROADMAP.md) - Unified `v0.2.3` → `v1.0.0` foundation roadmap and doc-lockstep release gate.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) - Engineering governance rules and verification workflow.
- [`SECURITY.md`](SECURITY.md) - Private vulnerability reporting policy.

## Roadmap

- **Current (`v0.2.2`):** Ships the headless TypeScript runtime (`riksu/runtime`, `riksu/builder`), zero-friction `riksu init --ts` onboarding, policy-pinned `.rktrace` verification, deterministic offline benchmarks (`benchmarks/`), and Rust compiler/CLI (`riksu init`, `check`, `build`, `verify`, `lock`, `run`, `replay`).
- **Preview UI:** [`examples/biteroute-demo`](examples/biteroute-demo) previews the `/admin` operator runtime console (live budget/policy controls, signed `.rktrace` ledger, and Rust CLI signature inspection).
- **Upcoming:** A built-in local operator console (`riksu inspect --ui`) is planned for upcoming releases.

## Acknowledgments

Thanks to the community feedback from X (formerly Twitter) that shaped the `v0.2.1` design: Jensen Ong (`@jo_architecture`) for feedback on Zod-style TypeScript builder ergonomics, and Christopher Lee Sellers (`@SmallFounder`) for highlighting operator-inspectable signed refusal records.

## License

Licensed under the Apache License, Version 2.0 ([LICENSE](LICENSE)). See [NOTICE](NOTICE) for attribution details.

Copyright (c) 2026 Munachi Uzochukwu Chukwu.
