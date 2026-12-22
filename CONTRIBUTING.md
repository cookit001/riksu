# Contributing to Riksu

Thank you for contributing to **Riksu**. To keep the compiler's Trusted Computing Base (TCB) small and its security proofs deterministic, all changes must follow the rules below.

## Governance Rules

- Always read [`docs/SPEC.md`](docs/SPEC.md) before modifying `compiler/src/parser/` or `compiler/src/checker/`.
- Never weaken or delete a test in `tests/red_team/` to make `cargo test` pass.
- Never use `.unwrap()` in `compiler/src/` (enforced by `no_unwrap_in_compiler_src`); always return structured compiler diagnostics (`Diagnostic`) with line and column numbers.
- Keep **zero external crate dependencies** in `compiler/` and `playground/wasm/`.

## Local Verification

Run the same checks enforced by CI before opening a pull request:

```bash
cargo check --all-targets
cargo test
cargo build --manifest-path playground/wasm/Cargo.toml --target wasm32-unknown-unknown --release

cd runtime
npm ci
npm run typecheck
npm run build
npm test
```

## Security & Architecture

- Review [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for the 5-layer threat matrix, current `v0.2.1` hardening baseline, and planned mitigations.
- Do **not** disclose security vulnerabilities in public issues or pull requests. Follow [`SECURITY.md`](SECURITY.md) instead.

## License

Riksu is licensed under the Apache License, Version 2.0 ([`LICENSE`](LICENSE)). See [`NOTICE`](NOTICE) for attribution details. By contributing, you agree that your contributions will be licensed under the same terms.
