# Riksu v0.2.2 Reproducible Zero-LLM Benchmarks

Offline, deterministic, zero-LLM evaluation harness for **Riksu v0.2.2**. Uses zero third-party dependencies (`node:*` built-ins + local `runtime/dist` + zero-dependency Rust crate `tools/riksu-stress`).

> Looking for live-model indirect prompt-injection benchmarks (AgentDojo)? See [`benchmarks/agentdojo/`](./agentdojo/).

## Quickstart (One-Line Reproduce & Diff)

```bash
node benchmarks/run-all.mjs --seed 20261222 --diff benchmarks/receipts/v0.2.2-baseline.json
```

## Commands

| Purpose | Command |
| --- | --- |
| Run default suite & save receipt | `node benchmarks/run-all.mjs --seed 20261222 --out benchmarks/receipts/v0.2.2-baseline.json` |
| Verify determinism vs. baseline | `node benchmarks/run-all.mjs --seed 20261222 --diff benchmarks/receipts/v0.2.2-baseline.json` |
| Test unseen held-out seed | `node benchmarks/run-all.mjs --seed 99999991` |
| Deep stress mode (10,000 compiler fuzz iterations) | `node benchmarks/run-all.mjs --seed 20261222 --deep` |
| Regenerate SVG charts from receipt | `node benchmarks/render-charts.mjs` |
| Regenerate `REPORT.md` from receipt | `node benchmarks/render-report.mjs` |

## Layout

- `seeds/regression-103.json` — Fixed 103-case deterministic regression split mapped to pre-`v0.2.1` findings (`F1`, `F5`, `F6`, `F7`, `RT-v0.2.1`) and Laws 1–5.
- `suites/runtime-race.mjs` — High-concurrency `Promise.all` bursts, micro-cost IEEE-754 precision, and synchronous-throw reservation release (`single-process-event-loop`).
- `suites/boundary-adversarial.mjs` — Paired unguarded-vs-guarded local `127.0.0.1` A/B adversarial suite (MCP rug-pulls, taint/secret sinks, encoded/obfuscated secret redaction `F2`–`F4`, `F8`–`F10`, 302/12 MiB/Slowloris transport bombs, 50 KB ReDoS checks) + benign latency baseline.
- `suites/trace-tamper.mjs` — `.rktrace` signing/verify latency, 10k-event RSS memory check, and 11 tamper mutations verified against both TS (`TRACE_INTEGRITY_ERROR`) and Rust CLI (`E007`).
- `receipts/v0.2.2-baseline.json` — Verified execution receipt with SHA-256 hash.
- `charts/` — Pure-Node SVGs rendered strictly from `v0.2.2-baseline.json`.
- `REPORT.md` — Public Evaluation Card rendered strictly from `v0.2.2-baseline.json`.
