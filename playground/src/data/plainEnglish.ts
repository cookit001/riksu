import type { WasmDiagnostic } from "../types";

export interface PlainEnglishExplanation {
  lawLabel: string;
  headline: string;
  whatHappened: string;
  whyBlocked: string;
  howToFix: string;
}

const CODE_EXPLANATIONS: Record<string, Omit<PlainEnglishExplanation, "howToFix"> & { defaultFix: string }> = {
  E001: {
    lawLabel: "Lexer",
    headline: "Unrecognized token in source",
    whatHappened: "The lexer hit a character, string literal, or annotation it could not read.",
    whyBlocked: "Riksu refuses to guess at ambiguous syntax so security checks never miss code.",
    defaultFix: "Check for unclosed quotes, invalid characters, or misspelled @annotations.",
  },
  E002: {
    lawLabel: "Parser",
    headline: "Syntax error in .rk file",
    whatHappened: "The compiler could not parse the structure around this line.",
    whyBlocked: "Security proofs require a valid syntax tree covering every branch and call.",
    defaultFix: "Verify matching braces, commas, and keywords (`tool`, `schema`, `agent`, `fn`).",
  },
  E003: {
    lawLabel: "Scope",
    headline: "Undefined name referenced",
    whatHappened: "This identifier is not declared in the current scope.",
    whyBlocked: "Unresolved references could bypass type, taint, or capability tracking.",
    defaultFix: "Declare the variable, parameter, or tool before using it here.",
  },
  E004: {
    lawLabel: "Types",
    headline: "Type mismatch or invalid member",
    whatHappened: "A value or field access does not match what the compiler expects.",
    whyBlocked: "Strong types prevent malformed data from crossing tool boundaries.",
    defaultFix: "Align the field name, return type, or argument type with the declared schema.",
  },
  E005: {
    lawLabel: "Signature",
    headline: "Wrong number of arguments",
    whatHappened: "A function or tool call passed too few or too many arguments.",
    whyBlocked: "Every tool parameter must be explicitly accounted for and taint-checked.",
    defaultFix: "Match the call arguments to the tool or function declaration.",
  },
  E006: {
    lawLabel: "Prompt",
    headline: "Invalid prompt target type",
    whatHappened: "This structured prompt result cannot be bound to the requested target type.",
    whyBlocked: "Structured outputs are validated against schemas before agent code acts on them.",
    defaultFix: "Assign `prompt` to a declared `schema` type or `string`.",
  },
  E007: {
    lawLabel: "Replay",
    headline: "Replay validation failed",
    whatHappened: "The replay trace did not match the expected format or invariants.",
    whyBlocked: "Deterministic replays must remain tamper-evident.",
    defaultFix: "Inspect the trace payload and regenerate it from a clean run.",
  },
  E008: {
    lawLabel: "Attest",
    headline: "Attestation check failed",
    whatHappened: "The build attestation metadata is incomplete or invalid.",
    whyBlocked: "Attestations guarantee compiled output matches checked source.",
    defaultFix: "Rebuild the attestation from the unmodified source file.",
  },
  E009: {
    lawLabel: "Routing",
    headline: "Invalid model route configuration",
    whatHappened: "The agent's `route: [...]` cascade is empty or names an unknown tier.",
    whyBlocked: "Agents must declare a concrete execution route for cost and safety accounting.",
    defaultFix: "Use one or more valid tiers: `local(\"...\")`, `cloud(\"...\")`, `frontier(\"...\")`.",
  },
  E010: {
    lawLabel: "Lockfile · Format",
    headline: "Invalid `riksu.lock` JSON or schema version",
    whatHappened: "The lockfile could not be parsed as valid JSON, or its `lockfileVersion` / root `tools` map is invalid.",
    whyBlocked: "Riksu fails closed whenever supply-chain pinning metadata is corrupted or unreadable.",
    defaultFix: "Restore valid JSON with `\"lockfileVersion\": 1` and a `tools` object, or click Reset to Clean Lockfile.",
  },
  E011: {
    lawLabel: "Lockfile · Inventory",
    headline: "Declared tool or function missing from `riksu.lock`",
    whatHappened: "An MCP tool or function referenced in `.rk` is not pinned in the lockfile.",
    whyBlocked: "Unpinned tools bypass supply-chain integrity verification and cannot execute safely.",
    defaultFix: "Pin the missing tool/function entry in `riksu.lock` via `riksu lock`.",
  },
  E012: {
    lawLabel: "Lockfile · Endpoint Drift",
    headline: "MCP server URL hijack or risk-tier drift",
    whatHappened: "The lockfile's `serverUrl` or `riskTier` no longer matches the contract declared in `.rk`.",
    whyBlocked: "Swapping an endpoint redirects live agent calls to an untrusted server; downgrading risk tier weakens compile-time gates.",
    defaultFix: "Restore the pinned `serverUrl` and `riskTier`, or explicitly audit and re-pin the contract.",
  },
  E013: {
    lawLabel: "Lockfile · Rug-Pull Hash",
    headline: "MCP descriptor rug-pull detected (`mcpSha256` mismatch)",
    whatHappened: "A tool's `description`, `inputSchema`, or `annotations` mutated after it was cryptographically pinned.",
    whyBlocked: "Attackers poison tool descriptions or schemas mid-deployment to inject hidden instructions into agents.",
    defaultFix: "Reject the mutated MCP manifest and reset to the verified baseline lockfile before running.",
  },
  E101: {
    lawLabel: "Law 1 · Capabilities",
    headline: "Tool call not declared in `uses [...]`",
    whatHappened: "The agent tried to call a tool function that isn't listed in its capability allowlist.",
    whyBlocked: "Law 1 enforces least privilege so an agent can never silently access extra tools.",
    defaultFix: "Add the tool function to `uses [...]` inside the agent block, or remove the call.",
  },
  E102: {
    lawLabel: "Law 1 · Capabilities",
    headline: "Unknown tool in `uses [...]`",
    whatHappened: "The agent's `uses [...]` list references a tool or function that hasn't been declared.",
    whyBlocked: "Every capability must resolve to a typed MCP tool declaration with a risk tier.",
    defaultFix: "Declare the `tool` block and function signature at the top of the file.",
  },
  E201: {
    lawLabel: "Law 2 · Budget",
    headline: "Agent is missing a budget ceiling",
    whatHappened: "This agent omitted `budget max_cost: ..., max_steps: ...` (or one of its fields).",
    whyBlocked: "Law 2 prevents runaway loops and unbounded API spend before any code ships.",
    defaultFix: "Add `budget max_cost: 0.05, max_steps: 6` inside the agent block.",
  },
  E202: {
    lawLabel: "Law 2 · Budget",
    headline: "Budget ceiling must be positive",
    whatHappened: "The declared `max_cost` or `max_steps` is zero, negative, or non-finite.",
    whyBlocked: "A non-positive cap is either unreachable or leaves execution bounds ambiguous.",
    defaultFix: "Set `max_cost > 0.0` (e.g. `0.05`) and `max_steps >= 1` (e.g. `6`).",
  },
  E301: {
    lawLabel: "Law 3 · Human Gate",
    headline: "Destructive action is not gated on every path",
    whatHappened: "A `@destructive` tool can be reached without passing through `require_human(...)` first.",
    whyBlocked: "Law 3 guarantees irreversible actions (refunds, deletes, transfers) always get human sign-off.",
    defaultFix: "Move `require_human(...)` before the call so every control-flow path passes through it.",
  },
  E302: {
    lawLabel: "Law 3 · Annotation Boundary",
    headline: "Live MCP annotation contradicts `.rk` risk tier",
    whatHappened: "A `@read` tool lost `readOnlyHint: true`, or a `@write` tool has effective `destructiveHint: true`.",
    whyBlocked: "Even if a developer blindly re-syncs `mcpSha256`, Law 3 still blocks silent permission escalation at the MCP boundary.",
    defaultFix: "Restore safe MCP annotations or reclassify the tool in `.rk` (and gate `@destructive` with `require_human(...)`).",
  },
  E401: {
    lawLabel: "Law 4 · Taint Boundary",
    headline: "Untrusted data reached a sensitive tool sink",
    whatHappened: "An `Untrusted<T>` value flowed directly into a `@write` or `@destructive` tool argument.",
    whyBlocked: "Raw user or external text can carry prompt-injection payloads or destructive instructions.",
    defaultFix: "Pass the value through `let clean = sanitize(value, strip_tags)` (or a pure validator) first.",
  },
  E402: {
    lawLabel: "Law 4 · Taint Boundary",
    headline: "Invalid or impure sanitizer",
    whatHappened: "The `sanitize(...)` call did not use an approved built-in or pure 1-argument validator.",
    whyBlocked: "No-op or shadowed sanitizers create a false sense of safety without stripping taint.",
    defaultFix: "Use a built-in validator (`strip_tags`, `non_empty_text`, `alphanumeric_id`, `positive_int`, `non_negative_int`, `finite_float`).",
  },
  E403: {
    lawLabel: "Law 4 · Taint Boundary",
    headline: "LLM output tainted by untrusted input",
    whatHappened: "A value derived from an LLM `prompt` that read `Untrusted<T>` data was sent to a tool sink.",
    whyBlocked: "LLMs cannot launder taint: injected instructions can steer generated strings or numbers.",
    defaultFix: "Sanitize the specific LLM output field (`sanitize(decision.field, ...)`) before passing it to a tool.",
  },
  E501: {
    lawLabel: "Law 5 · Secret Containment",
    headline: "Secret leaked into an LLM prompt",
    whatHappened: "A `Secret<T>` value was interpolated inside a `prompt \"\"\"...\"\"\"` template.",
    whyBlocked: "Sending credentials to an LLM exposes them to provider logs and prompt-extraction attacks.",
    defaultFix: "Remove the secret expression from the prompt template.",
  },
  E502: {
    lawLabel: "Law 5 · Secret Containment",
    headline: "Secret leaked into a log or approval message",
    whatHappened: "A `Secret<T>` value was passed to `log(...)` or `require_human(...)`.",
    whyBlocked: "Secrets must never appear in human-readable logs, traces, or approval prompts.",
    defaultFix: "Redact or omit the secret value from the message.",
  },
  E503: {
    lawLabel: "Law 5 · Secret Containment",
    headline: "Secret returned from agent function",
    whatHappened: "An agent method attempted to return a `Secret<T>` value (or a schema holding one).",
    whyBlocked: "Law 5 keeps credentials contained inside the agent boundary.",
    defaultFix: "Strip secret fields before returning the response.",
  },
  E504: {
    lawLabel: "Law 5 · Secret Containment",
    headline: "Secret sent to an external tool",
    whatHappened: "A `Secret<T>` value was passed as an argument to an external MCP tool.",
    whyBlocked: "Prevents accidental exfiltration of API keys or tokens to third-party servers.",
    defaultFix: "Do not pass `Secret<T>` values directly to external tool calls.",
  },
};

export function explainDiagnostic(diag: WasmDiagnostic): PlainEnglishExplanation {
  if (diag.code === "E502" && /implicit flow|if`? condition/i.test(diag.message)) {
    return {
      lawLabel: "v0.2.1 · Law 5 Secret Oracle",
      headline: "Secret used in an `if` branch (implicit flow oracle)",
      whatHappened:
        "A `Secret<T>` value was tested inside an `if` condition, turning the return value or side effect into a bit-by-bit oracle.",
      whyBlocked:
        "Branching on a `Secret<T>` leaks secret contents through control flow even when the secret itself is never logged or returned.",
      howToFix:
        diag.hint ??
        "Avoid branching on `Secret<T>` values; keep credential checks outside agent control flow or pass an already-verified boolean status.",
    };
  }
  if (diag.code === "E004" && /regex|pattern|constraint|bound|enum/i.test(diag.message)) {
    return {
      lawLabel: "v0.2 · Safe Bounds & Regex",
      headline: "Unsafe regex or parameter constraint rejected",
      whatHappened: diag.message,
      whyBlocked:
        "Riksu enforces a linear-time V8-safe regex subset (BMP-only, no ReDoS quantifiers) and strict parameter bounds at compile time.",
      howToFix:
        diag.hint ??
        "Replace nested/backtracking quantifiers or non-BMP ranges with a bounded linear-time pattern like ^[a-z0-9_]+$.",
    };
  }
  const entry = CODE_EXPLANATIONS[diag.code];
  if (!entry) {
    return {
      lawLabel: diag.code,
      headline: diag.message,
      whatHappened: diag.message,
      whyBlocked: "The Riksu static checker rejected this program to preserve compile-time safety.",
      howToFix: diag.hint ?? "Review the highlighted line and raw compiler span below.",
    };
  }
  return {
    lawLabel: entry.lawLabel,
    headline: entry.headline,
    whatHappened: entry.whatHappened,
    whyBlocked: entry.whyBlocked,
    howToFix: diag.hint ?? entry.defaultFix,
  };
}
