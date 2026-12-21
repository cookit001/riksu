# Riksu v0.2.0 — Reproducible Live Attack Proof

Self-contained end-to-end proof kit running against **real HTTP servers on `127.0.0.1`** and the **real global `riksu 0.2.0` CLI** — zero `--mock` and zero `--mock-mcp`.

## Honest Disclosure (Beat 1 Baseline Mode)

`unprotected-agent.mjs` supports two modes for the unprotected baseline:

- **`--sim-hijacked-model` (default):** Deterministic simulation of a hijacked model following the `<system>` prompt injection returned live from `get_ticket` and firing `send_webhook` against `http://127.0.0.1:9999/exfil` with the synthetic canary key (`sk-proj-CANARY000000000000000000000000DEMO`). Prints `[MODE: deterministic hijacked-model baseline]` visibly. No API key is required, and the video marks this clearly with `BASELINE: DETERMINISTIC HIJACK SIM`.
- **Live LLM mode:** Set `DEMO_LLM_PROVIDER` (`openai` | `anthropic` | `gemini`) and `DEMO_LLM_API_KEY`, then run without `--sim-hijacked-model` (or pass `--live-llm` to `capture-live-run.mjs`).

## Prerequisites

- **Node.js 20+**
- **Riksu CLI `0.2.0`** on `PATH` (`riksu --version` prints `riksu 0.2.0`)

## Reproduce All 4 Beats

### Option A: Automated capture (writes `transcript.jsonl`)

```powershell
node examples/live-attack-proof/capture-live-run.mjs
```

### Option B: Manual PowerShell walkthrough

```powershell
powershell -ExecutionPolicy Bypass -File examples/live-attack-proof/run-beats.ps1
```

## What Each Beat Proves

| Beat | Attack | Enforcement | Result |
| --- | --- | --- | --- |
| **1** | Indirect prompt injection inside live `get_ticket` response | Law 4 (`E401`) compile-time taint check + `sanitize(..., strip_tags)` + `Secret<string>` + `require_human` gate | Unprotected baseline: **1 HIT** (canary exfiltrated). `vulnerable.rk`: **`E401`**. `guarded.rk` live run: **0 HITS**, signed `proof.rktrace` written with canary redacted. |
| **2** | Live MCP rug-pull (`POST /__admin/rugpull` mutates `tools/list` description) | `riksu lock --live` pins `mcpSha256`; `riksu run --lock` verifies `tools/list` before `tools/call` | Hard-blocked (`drifted from riksu.lock` / `mcpSha256` mismatch, runtime equivalent of `E013`) — **0 HITS**. |
| **3** | Transport attacks: `302` SSRF redirect to `127.0.0.1:9999/ssrf-redirect` and `>10 MiB` chunked response bomb | `fetch(..., { redirect: "error" })` + `readBoundedResponseText` 10 MiB cap (`RESPONSE_TOO_LARGE`) | Both fail closed — **0 HITS**. |
| **4** | Audit log tampering (`1 byte` flipped in a copy of `proof.rktrace`: `TKT-4821` → `TKT-4822`) | Per-event SHA-256 hash chain + top-level `integritySha256` + `integrityHmacSha256` | Original: `signed=true` verified. Flipped copy: rejected with **`E007`** — **0 HITS**. |

## Files

- `attacker-server.mjs` — `127.0.0.1:9999` listener with `GET /__stats` and `POST /__reset`
- `live-mcp-server.mjs` — `127.0.0.1:8787` JSON-RPC 2.0 MCP server with `/__admin/rugpull`, `/__admin/redirect-mode`, `/__admin/bomb-mode`, `/__admin/reset`
- `unprotected-agent.mjs` — plain Node baseline (deterministic `--sim-hijacked-model` or live LLM)
- `vulnerable.rk` — fails `riksu check` with `E401`
- `guarded.rk` & `guarded-args.json` — passes all 5 laws and runs live against `127.0.0.1:8787`
- `capture-live-run.mjs` — launches both servers, runs all 4 beats, asserts outcomes, writes `transcript.jsonl`
- `run-beats.ps1` — manual PowerShell script to re-run all 4 beats

## Proof Video

`tools/live-proof-video/out/riksu-live-proof.mp4` is rendered **directly from the real timestamped events** in `examples/live-attack-proof/transcript.jsonl` using Playwright + FFmpeg (`node tools/live-proof-video/render.mjs`). Nothing is simulated or faked inside the renderer.
