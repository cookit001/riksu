# Riksu Project & Agent Governance Rules

- Always read `SPEC.md` before modifying `parser/` or `checker/`.
- Never weaken or delete a test in `tests/red_team/` to make `cargo test` pass.
- Never use `unwrap()` in compiler code; always return structured compiler diagnostics with line and column numbers.
