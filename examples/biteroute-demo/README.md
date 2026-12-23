# BiteRoute Demo

A runnable preview of a Riksu `v0.2.1` storefront (`/`) and live operator runtime console (`/admin`).

- **`/` (Storefront):** BiteRoute food-delivery demo backed by the generated `SupportGuard` agent.
- **`/admin` (Operator Console):** Preview UI for live budget/policy controls (`BudgetHalt` & `SupportGuard`), an HMAC-signed `.rktrace` ledger, and on-demand verification via `riksu replay --inspect-only`.

> A built-in local console (`riksu inspect --ui`) is planned for upcoming releases.

## Prerequisites

- **Node.js 20+**
- Your own **`GEMINI_API_KEY`**
- A local **`RIKSU_SIGNING_KEY`** (any strong random secret used to HMAC-sign `.rktrace` files)

## Run Locally

```bash
cd examples/biteroute-demo
npm install
```

Set your environment variables (or place them in a local `.env` file in this directory — `.env` is gitignored):

**PowerShell:**

```powershell
$env:GEMINI_API_KEY = "your-gemini-api-key"
$env:RIKSU_SIGNING_KEY = "your-local-hmac-signing-key"
npm start
```

**macOS / Linux (bash/zsh):**

```bash
export GEMINI_API_KEY="your-gemini-api-key"
export RIKSU_SIGNING_KEY="your-local-hmac-signing-key"
npm start
```

Optionally set `RIKSU_CLI_BIN` to point to a specific `riksu` executable, or `RIKSU_ENV_FILE` to load `.env` from another path. By default, the server resolves `riksu` from `node_modules/riksu/bin/riksu.mjs`, then `../../target/release/riksu(.exe)`, then `PATH`.

## URLs

- Storefront: `http://localhost:3456`
- Operator Console: `http://localhost:3456/admin`

## Notes

- Run artifacts are written to `examples/biteroute-demo/traces/`, which is generated locally and ignored by git (`traces/` and `*.rktrace`).
- Never commit `.env` files, API keys, or signing keys.
