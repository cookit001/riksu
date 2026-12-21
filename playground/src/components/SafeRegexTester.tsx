import { useEffect, useState } from "preact/hooks";
import type { WasmRegexCheckResult } from "../types";

interface SafeRegexTesterProps {
  result: WasmRegexCheckResult | null;
  onCheckNow: (pattern: string) => void;
  onCheckDebounced: (pattern: string) => void;
}

const EVIL_EXAMPLES = [
  { label: "ReDoS Alt", pattern: "^(a|a)+$" },
  { label: "Wildcard", pattern: "^.*a.*a.*a.*b$" },
  { label: "Non-BMP", pattern: "^[😀-😁]+$" },
] as const;

const SAFE_EXAMPLES = [
  { label: "Stripe URL", pattern: "^https://api\\.stripe\\.com/v1/[a-z0-9_]+$" },
  { label: "Account ID", pattern: "^[a-z0-9_]+$" },
] as const;

const INITIAL_PATTERN = "^(a|a)+$";

export function SafeRegexTester({
  result,
  onCheckNow,
  onCheckDebounced,
}: SafeRegexTesterProps) {
  const [pattern, setPattern] = useState(INITIAL_PATTERN);

  useEffect(() => {
    onCheckNow(INITIAL_PATTERN);
  }, [onCheckNow]);

  const handleInput = (next: string) => {
    setPattern(next);
    if (next.length > 0) {
      onCheckDebounced(next);
    }
  };

  const handlePick = (next: string) => {
    setPattern(next);
    onCheckNow(next);
  };

  const activeResult = pattern.length > 0 && result && result.pattern === pattern ? result : null;
  const firstDiag = activeResult && !activeResult.ok ? activeResult.diagnostics[0] : null;

  return (
    <section class="regex-tester-card" aria-label="Safe-Regex WASM Verifier">
      <div class="regex-head">
        <div class="regex-title-group">
          <h3 class="regex-title">Safe-Regex Tester</h3>
          <span class="regex-sub">Live WASM validate_safe_regex</span>
        </div>

        {pattern.length === 0 ? (
          <span class="regex-status idle">Idle</span>
        ) : !activeResult ? (
          <span class="regex-status loading">Checking…</span>
        ) : activeResult.ok ? (
          <span class="regex-status ok">
            <span class="status-dot" />
            SAFE · Linear-Time
            <span class="status-ms">{activeResult.durationMs.toFixed(1)} ms</span>
          </span>
        ) : (
          <span class="regex-status err">
            <span class="status-dot" />
            BLOCKED · {firstDiag?.code ?? "E004"}
            <span class="status-ms">{activeResult.durationMs.toFixed(1)} ms</span>
          </span>
        )}
      </div>

      <div class="regex-input-row">
        <input
          type="text"
          class="regex-input"
          spellcheck={false}
          aria-label="Regex pattern to verify"
          placeholder="Enter a regex pattern (e.g. ^[a-z0-9_]+$)"
          value={pattern}
          onInput={(e) => handleInput((e.currentTarget as HTMLInputElement).value)}
        />
        {pattern.length > 0 && (
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            onClick={() => setPattern("")}
          >
            Clear
          </button>
        )}
      </div>

      <div class="regex-pills" role="group" aria-label="Safe-regex test examples">
        <span class="regex-pill-label">Evil:</span>
        {EVIL_EXAMPLES.map((ex) => (
          <button
            key={ex.pattern}
            type="button"
            class={`regex-pill evil ${pattern === ex.pattern ? "active" : ""}`}
            onClick={() => handlePick(ex.pattern)}
            title={`Test unsafe pattern ${ex.pattern}`}
          >
            {ex.pattern}
          </button>
        ))}
        <span class="regex-pill-label">Safe:</span>
        {SAFE_EXAMPLES.map((ex) => (
          <button
            key={ex.pattern}
            type="button"
            class={`regex-pill safe ${pattern === ex.pattern ? "active" : ""}`}
            onClick={() => handlePick(ex.pattern)}
            title={`Test safe pattern ${ex.pattern}`}
          >
            {ex.pattern}
          </button>
        ))}
      </div>

      {pattern.length === 0 ? (
        <div class="regex-verdict idle">
          Enter a regex pattern or click an example above to test against Riksu&apos;s Rust WASM engine.
        </div>
      ) : activeResult?.ok ? (
        <div class="regex-verdict ok">
          Linear-time V8-safe pattern. Emits{" "}
          <code>{`new RegExp(${JSON.stringify(activeResult.pattern)})`}</code>
        </div>
      ) : firstDiag ? (
        <div class="regex-verdict err">
          <strong>{firstDiag.code}:</strong> {firstDiag.message}
        </div>
      ) : null}
    </section>
  );
}
