# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |
| `< 0.1.0` | No |

## Reporting a Vulnerability

Please report security vulnerabilities through **GitHub Private Vulnerability Reporting** on [`cookit001/riksu`](https://github.com/cookit001/riksu/security/advisories/new).

Do **not** open a public GitHub issue, discussion, or pull request for a security vulnerability.

When submitting a report, please include:

- **Affected component** (e.g., `compiler/`, `runtime/`, `playground/wasm/`, CLI subcommand, or packaging script).
- **Minimal reproduction** (a `.rk` snippet, TypeScript snippet, or CLI invocation).
- **Expected vs. actual behavior** (including which security law, error code, or invariant was bypassed).
- **Potential impact** (e.g., secret leakage, capability escalation, taint bypass, artifact tampering, or denial of service).

For background on Riksu's security guarantees, threat boundaries, and known roadmap items, see [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).
