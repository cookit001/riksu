import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import { BudgetSimulator } from "./components/BudgetSimulator";
import { McpRugPullLab } from "./components/McpRugPullLab";
import { RiksuEditor, type EditorJumpTarget } from "./components/RiksuEditor";
import { SafeRegexTester } from "./components/SafeRegexTester";
import { TaintGraphInspector } from "./components/TaintGraphInspector";
import { explainDiagnostic } from "./data/plainEnglish";
import {
  DEFAULT_PRESET_ID,
  EXTRA_PRESETS,
  TOGGLE_SCENARIOS,
  getExtraPreset,
  getPresetCode,
  getToggleScenario,
  isToggleScenario,
  matchBuiltInPreset,
} from "./data/presets";
import { useRiksuWorker } from "./hooks/useRiksuWorker";
import { buildShareUrl, loadInitialStateFromUrl } from "./lib/urlState";
import type { OutputTab, PresetId, TierId, ToggleScenarioId, WasmCompileResult } from "./types";

const LOCAL_CLI_SNIPPET = "npx riksu check agent.rk\nnpx riksu build agent.rk";
const MAX_ISSUE_SNIPPET_CHARS = 1200;
const MAX_ISSUE_URL_CHARS = 3800;

function buildSecurityIssueUrl(params: {
  tier: TierId;
  presetId: PresetId;
  source: string;
  result: WasmCompileResult | null;
}): string {
  const { tier, presetId, source, result } = params;
  const diagSummary = !result
    ? "Pending"
    : result.ok
      ? "PASS · 5 Laws"
      : `BLOCKED (${result.diagnostics.length}): ${result.diagnostics
          .slice(0, 5)
          .map((d) => `${d.code} (L${d.line}:${d.col})`)
          .join(", ")}`;

  const diagLines =
    result && !result.ok
      ? result.diagnostics
          .slice(0, 5)
          .map((d) => {
            const msg = d.message.length > 160 ? `${d.message.slice(0, 157)}...` : d.message;
            return `- \`${d.code}\` (line ${d.line}:${d.col}): ${msg}`;
          })
          .join("\n")
      : "- None";

  const makeUrl = (snippet: string) => {
    const body = [
      "### Environment",
      "- Version: `v0.2.1` (Offline WASM Playground)",
      `- Tier: \`${tier}\` · Preset: \`${presetId}\``,
      `- Status: ${diagSummary}`,
      "",
      "### Diagnostics",
      diagLines,
      "",
      "### Repro Snippet",
      "```riksu",
      snippet,
      "```",
      "",
      "### Expected vs Actual",
      "- **Expected:** ",
      "- **Actual:** ",
    ].join("\n");

    const qs = new URLSearchParams({
      title: "[Security] Potential bypass in Riksu v0.2.1",
      labels: "security",
      body,
    });
    return `https://github.com/cookit001/riksu/issues/new?${qs.toString()}`;
  };

  let limit = MAX_ISSUE_SNIPPET_CHARS;
  let snippet =
    source.length > limit ? `${source.slice(0, limit)}\n// ... (truncated)` : source;
  let url = makeUrl(snippet);

  while (url.length > MAX_ISSUE_URL_CHARS && limit > 200) {
    limit = Math.floor(limit * 0.6);
    snippet = `${source.slice(0, limit)}\n// ... (truncated)`;
    url = makeUrl(snippet);
  }
  return url;
}

const TIERS: Array<{ id: TierId; label: string; sub: string }> = [
  { id: 1, label: "Tier 1 · Sandbox", sub: "Break / Fix" },
  { id: 2, label: "Tier 2 · Budget Sim", sub: "Law 2 Guard" },
  { id: 3, label: "Tier 3 · MCP Rug-Pull", sub: "Supply Chain" },
  { id: 4, label: "Tier 4 · Taint Graph", sub: "AST & Flow" },
];

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export function App() {
  const [tier, setTier] = useState<TierId>(1);
  const [presetId, setPresetId] = useState<PresetId>(DEFAULT_PRESET_ID);
  const [broken, setBroken] = useState(true);
  const [source, setSource] = useState(() => getPresetCode(DEFAULT_PRESET_ID, true));
  const [customLockJson, setCustomLockJson] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<OutputTab>("diagnostics");
  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [jumpTarget, setJumpTarget] = useState<EditorJumpTarget | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [shareLabel, setShareLabel] = useState<"Share" | "Copied!" | "Copied link" | "Error">("Share");
  const [cliOpen, setCliOpen] = useState(false);
  const [cliCopied, setCliCopied] = useState(false);
  const [outputCopied, setOutputCopied] = useState(false);

  const shareTimerRef = useRef<number | null>(null);
  const lastAutoVerifiedExpectedRef = useRef<string | null>(null);
  const worker = useRiksuWorker();

  // Hydrate initial state from query/hash URL once on mount
  useEffect(() => {
    let cancelled = false;
    void loadInitialStateFromUrl().then(({ state, notice: urlNotice }) => {
      if (cancelled) return;
      setTier(state.tier);
      setPresetId(state.presetId);
      setBroken(state.broken);
      setSource(state.source);
      setCustomLockJson(state.lockJson);
      lastAutoVerifiedExpectedRef.current = null;
      if (urlNotice) {
        setNotice(urlNotice);
      }
      worker.compileNow(state.source);
      if (state.tier === 2 || state.tier === 4) {
        worker.inspectGraphNow(state.source);
      } else if (state.tier === 3) {
        worker.verifyLockNow(state.source, state.lockJson ?? "{}");
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  // When Tier 3 opens with no custom lockfile yet, auto-verify the Rust-generated
  // expectedLockfile so the user lands directly on a clean green LOCKFILE VERIFIED state.
  useEffect(() => {
    if (tier !== 3 || customLockJson !== null) return;
    const expected = worker.lockResult?.expectedLockfile;
    if (!expected) return;
    if (lastAutoVerifiedExpectedRef.current === expected && worker.lockResult?.ok) return;
    if (lastAutoVerifiedExpectedRef.current !== expected) {
      lastAutoVerifiedExpectedRef.current = expected;
      worker.verifyLockNow(source, expected);
    }
  }, [tier, customLockJson, worker.lockResult, source]);

  const matchedPreset = useMemo(() => matchBuiltInPreset(source), [source]);
  const isCustomEdited = matchedPreset === null;
  const activeScenario = isToggleScenario(presetId) ? getToggleScenario(presetId) : null;

  const hasReadTool = useMemo(() => {
    const tools = worker.graphResult?.astSummary.tools;
    if (tools && tools.length > 0) {
      return tools.some((t) => t.functions.some((f) => f.riskTier === "read"));
    }
    const expected = worker.lockResult?.expectedLockfile;
    if (expected) {
      return expected.includes('"riskTier": "read"');
    }
    return false;
  }, [worker.graphResult, worker.lockResult]);

  const currentOutputText = useMemo(() => {
    if (!worker.result || !worker.result.ok) {
      return "";
    }
    if (activeTab === "typescript") return worker.result.typescript;
    if (activeTab === "manifest") return worker.result.manifest;
    if (activeTab === "lockfile") return worker.result.lockfile ?? "";
    return "";
  }, [worker.result, activeTab]);

  const diagCount = worker.result?.diagnostics.length ?? 0;
  const isPass = worker.result?.ok === true;
  const isBlocked = worker.result?.ok === false;
  const bypassIssueUrl = useMemo(
    () => buildSecurityIssueUrl({ tier, presetId, source, result: worker.result }),
    [tier, presetId, source, worker.result],
  );

  const dispatchForTier = (nextTier: TierId, nextSource: string, nextLock: string | null) => {
    if (nextTier === 2 || nextTier === 4) {
      worker.inspectGraphNow(nextSource);
    } else if (nextTier === 3) {
      worker.verifyLockNow(nextSource, nextLock ?? "{}");
    }
  };

  const handleSelectTier = (nextTier: TierId) => {
    setTier(nextTier);
    if (nextTier === 2 || nextTier === 4) {
      worker.inspectGraphNow(source);
    } else if (nextTier === 3) {
      if (customLockJson !== null) {
        worker.verifyLockNow(source, customLockJson);
      } else {
        lastAutoVerifiedExpectedRef.current = null;
        worker.verifyLockNow(source, "{}");
      }
    }
  };

  const handleSelectScenario = (id: ToggleScenarioId, nextBroken: boolean) => {
    const nextCode = getPresetCode(id, nextBroken);
    setPresetId(id);
    setBroken(nextBroken);
    setSource(nextCode);
    setCustomLockJson(null);
    lastAutoVerifiedExpectedRef.current = null;
    setNotice(null);
    setActiveTab("diagnostics");
    worker.compileNow(nextCode);
    dispatchForTier(tier, nextCode, null);
  };

  const handleSelectExtraPreset = (nextPresetId: string) => {
    if (isToggleScenario(nextPresetId)) {
      handleSelectScenario(nextPresetId, true);
      return;
    }
    const extra = getExtraPreset(nextPresetId);
    if (!extra) return;
    setPresetId(extra.id);
    setBroken(false);
    setSource(extra.code);
    setCustomLockJson(null);
    lastAutoVerifiedExpectedRef.current = null;
    setNotice(null);
    setActiveTab(extra.defaultTab);
    worker.compileNow(extra.code);
    dispatchForTier(tier, extra.code, null);
  };

  const handleEditorChange = (nextValue: string) => {
    setSource(nextValue);
    worker.compileDebounced(nextValue);
    if (tier === 2 || tier === 4) {
      worker.inspectGraphDebounced(nextValue);
    } else if (tier === 3) {
      if (customLockJson !== null) {
        worker.verifyLockDebounced(nextValue, customLockJson);
      } else {
        lastAutoVerifiedExpectedRef.current = null;
        worker.verifyLockDebounced(nextValue, "{}");
      }
    }
  };

  const handleLockChange = (nextLock: string | null, immediate = false) => {
    setCustomLockJson(nextLock);
    if (nextLock === null) {
      lastAutoVerifiedExpectedRef.current = null;
      worker.verifyLockNow(source, worker.lockResult?.expectedLockfile ?? "{}");
    } else if (immediate) {
      worker.verifyLockNow(source, nextLock);
    } else {
      worker.verifyLockDebounced(source, nextLock);
    }
  };

  const handleReset = () => {
    const nextCode = getPresetCode(presetId, broken);
    setSource(nextCode);
    setCustomLockJson(null);
    lastAutoVerifiedExpectedRef.current = null;
    worker.compileNow(nextCode);
    dispatchForTier(tier, nextCode, null);
  };

  const handleShare = async () => {
    try {
      const { url, mode } = await buildShareUrl(
        { tier, presetId, broken, source, lockJson: customLockJson },
        worker.lockResult?.expectedLockfile,
      );
      window.history.replaceState(null, "", url);
      const ok = await copyTextToClipboard(url);
      setShareLabel(ok ? (mode === "preset" ? "Copied!" : "Copied link") : "Error");
    } catch (err) {
      setShareLabel("Error");
      setNotice(err instanceof Error ? err.message : "Failed to build share URL.");
    }
    if (shareTimerRef.current !== null) {
      window.clearTimeout(shareTimerRef.current);
    }
    shareTimerRef.current = window.setTimeout(() => setShareLabel("Share"), 1800);
  };

  const handleCopyOutput = async () => {
    if (!currentOutputText) return;
    const ok = await copyTextToClipboard(currentOutputText);
    if (ok) {
      setOutputCopied(true);
      window.setTimeout(() => setOutputCopied(false), 1600);
    }
  };

  const handleCopyCli = async () => {
    const ok = await copyTextToClipboard(LOCAL_CLI_SNIPPET);
    if (ok) {
      setCliCopied(true);
      window.setTimeout(() => setCliCopied(false), 1600);
    }
  };

  const handleJumpTo = (line: number, col: number) => {
    setJumpTarget((prev) => ({ line, col, nonce: (prev?.nonce ?? 0) + 1 }));
  };

  const statusPillClass =
    worker.status === "error" || isBlocked
      ? "status-pill err"
      : isPass
        ? "status-pill ok"
        : "status-pill loading";

  const statusPillText =
    worker.status === "loading"
      ? "Loading WASM..."
      : worker.status === "error"
        ? "Worker Error"
        : isBlocked
          ? `BLOCKED (${diagCount})`
          : isPass
            ? "PASS · 5 Laws"
            : "Checking...";

  return (
    <div class="shell">
      <header class="topbar">
        <div class="brand">
          <div class="logo-mark" aria-hidden="true">
            R
          </div>
          <div class="brand-text">
            <div class="brand-title">
              <h1>Riksu Playground</h1>
              <span class="version-chip">v0.2.1</span>
            </div>
            <span class="brand-sub">Zero-backend offline WASM security compiler</span>
          </div>
        </div>

        <div class="topbar-actions">
          <span class={statusPillClass} role="status" aria-live="polite">
            <span class="status-dot" />
            {statusPillText}
            {worker.durationMs !== null && worker.status !== "loading" && (
              <span class="status-ms">{worker.durationMs.toFixed(1)} ms</span>
            )}
          </span>

          <div class="cli-wrapper">
            <button
              type="button"
              class="btn btn-ghost"
              onClick={() => setCliOpen((v) => !v)}
              aria-expanded={cliOpen}
            >
              Run Locally
            </button>
            {cliOpen && (
              <div class="cli-popover" role="dialog" aria-label="Run Riksu CLI locally">
                <div class="cli-popover-head">
                  <span>Run locally with CLI</span>
                  <button type="button" class="btn-link" onClick={() => setCliOpen(false)}>
                    Close
                  </button>
                </div>
                <pre class="cli-code">{LOCAL_CLI_SNIPPET}</pre>
                <button type="button" class="btn btn-primary btn-sm" onClick={handleCopyCli}>
                  {cliCopied ? "Copied snippet!" : "Copy commands"}
                </button>
              </div>
            )}
          </div>

          <a
            class="btn btn-ghost bypass-link"
            href={bypassIssueUrl}
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Report a security bypass on GitHub"
          >
            <svg width="13" height="13" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
              <path d="M8 .25a.75.75 0 0 1 .27.05l5.5 2.2A.75.75 0 0 1 14.25 3.2v4.3c0 3.74-2.54 6.95-6.02 8.21a.75.75 0 0 1-.46 0C4.29 14.45 1.75 11.24 1.75 7.5V3.2a.75.75 0 0 1 .48-.7l5.5-2.2A.75.75 0 0 1 8 .25Zm0 1.56L3.25 3.71V7.5c0 3.06 2.04 5.71 4.75 6.77 2.71-1.06 4.75-3.71 4.75-6.77V3.71L8 1.81ZM7.25 5.25a.75.75 0 0 1 1.5 0v3.25a.75.75 0 0 1-1.5 0V5.25Zm.75 6a1 1 0 1 1 0-2 1 1 0 0 1 0 2Z" />
            </svg>
            <span>Found a Bypass?</span>
          </a>

          <a
            class="btn btn-ghost github-link"
            href="https://github.com/cookit001/riksu"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="View Riksu on GitHub"
          >
            <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden="true">
              <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8Z" />
            </svg>
            <span>GitHub</span>
          </a>

          <button type="button" class="btn btn-primary" onClick={handleShare}>
            {shareLabel}
          </button>
        </div>
      </header>

      <nav class="tier-bar" aria-label="Playground security lab tiers">
        {TIERS.map((t) => (
          <button
            key={t.id}
            type="button"
            class={`tier-btn ${tier === t.id ? "active" : ""}`}
            aria-current={tier === t.id ? "page" : undefined}
            onClick={() => handleSelectTier(t.id)}
          >
            <span class="tier-label">{t.label}</span>
            <span class="tier-sub">{t.sub}</span>
          </button>
        ))}
      </nav>

      {notice && (
        <div class="notice-banner" role="alert">
          <span>{notice}</span>
          <button type="button" class="notice-dismiss" onClick={() => setNotice(null)} aria-label="Dismiss notice">
            Dismiss
          </button>
        </div>
      )}

      {worker.workerError && (
        <div class="notice-banner notice-error" role="alert">
          <span>Compiler worker error: {worker.workerError}</span>
        </div>
      )}

      <section class="scenario-bar" aria-label="Interactive security scenarios">
        <div class="scenario-group">
          {TOGGLE_SCENARIOS.map((s) => {
            const isSelected = presetId === s.id;
            return (
              <button
                key={s.id}
                type="button"
                class={`scenario-chip ${isSelected ? "active" : ""}`}
                onClick={() => handleSelectScenario(s.id, isSelected ? broken : true)}
              >
                <span>{s.shortLabel}</span>
                <span class={`chip-law ${s.lawBadge.startsWith("v0.2") ? "v02" : ""}`}>{s.lawBadge}</span>
              </button>
            );
          })}

          <select
            class="preset-select"
            aria-label="More Riksu examples"
            value={isToggleScenario(presetId) ? "" : presetId}
            onChange={(e) => {
              const val = (e.currentTarget as HTMLSelectElement).value;
              if (val) handleSelectExtraPreset(val);
            }}
          >
            <option value="">More examples…</option>
            {EXTRA_PRESETS.map((p) => (
              <option key={p.id} value={p.id}>
                {p.label}
              </option>
            ))}
          </select>
        </div>

        {activeScenario && (
          <div class="toggle-group">
            <div class="segmented" role="group" aria-label="Toggle broken or fixed code">
              <button
                type="button"
                class={`seg-btn ${broken && !isCustomEdited ? "active-break" : ""}`}
                onClick={() => handleSelectScenario(activeScenario.id, true)}
              >
                Break It
              </button>
              <button
                type="button"
                class={`seg-btn ${!broken && !isCustomEdited ? "active-fix" : ""}`}
                onClick={() => handleSelectScenario(activeScenario.id, false)}
              >
                Fix It
              </button>
            </div>
            <span class="scenario-caption">
              {isCustomEdited
                ? "Custom edit active — Share creates a compressed #s= link."
                : broken
                  ? activeScenario.brokenCaption
                  : activeScenario.fixedCaption}
            </span>
          </div>
        )}
      </section>

      <main class="workbench">
        <section class="pane editor-pane">
          <div class="pane-header">
            <div class="file-meta">
              <span class="file-name">playground.rk</span>
              {isCustomEdited && <span class="edited-dot" title="Modified from built-in preset">modified</span>}
            </div>
            <div class="pane-header-right">
              <span class="cursor-pos">
                Ln {cursor.line}, Col {cursor.col}
              </span>
              {isCustomEdited && (
                <button type="button" class="btn-link" onClick={handleReset}>
                  Reset
                </button>
              )}
            </div>
          </div>
          <div class="editor-wrap">
            <RiksuEditor
              value={source}
              diagnostics={worker.result?.diagnostics ?? []}
              jumpTarget={jumpTarget}
              onChange={handleEditorChange}
              onCursorChange={(line, col) => setCursor({ line, col })}
            />
          </div>
        </section>

        <section class="pane output-pane">
          {tier === 1 && (
            <>
              <div class="pane-header">
                <div class="tabs" role="tablist" aria-label="Compiler output views">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "diagnostics"}
                    class={`tab ${activeTab === "diagnostics" ? "active" : ""}`}
                    onClick={() => setActiveTab("diagnostics")}
                  >
                    Diagnostics
                    {diagCount > 0 && <span class="tab-badge err">{diagCount}</span>}
                    {isPass && <span class="tab-badge ok">0</span>}
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "typescript"}
                    class={`tab ${activeTab === "typescript" ? "active" : ""}`}
                    onClick={() => setActiveTab("typescript")}
                  >
                    TypeScript
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "manifest"}
                    class={`tab ${activeTab === "manifest" ? "active" : ""}`}
                    onClick={() => setActiveTab("manifest")}
                  >
                    agent.json
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "lockfile"}
                    class={`tab ${activeTab === "lockfile" ? "active" : ""}`}
                    onClick={() => setActiveTab("lockfile")}
                  >
                    riksu.lock
                  </button>
                </div>

                {activeTab !== "diagnostics" && currentOutputText && (
                  <button type="button" class="btn-link" onClick={handleCopyOutput}>
                    {outputCopied ? "Copied!" : "Copy"}
                  </button>
                )}
              </div>

              <div class="output-body">
                {activeTab === "diagnostics" && (
                  <>
                    {!worker.result && !worker.workerError && (
                      <div class="empty-card">
                        <p>Initializing offline WebAssembly compiler…</p>
                      </div>
                    )}

                    {worker.result && worker.result.ok && (
                      <div class="pass-card">
                        <div class="pass-header">
                          <span class="pass-icon" aria-hidden="true">
                            ✓
                          </span>
                          <div>
                            <h2>All 5 Riksu Security Laws Verified</h2>
                            <p>Zero compile-time violations. Ready to emit typed runtime code, A2A manifest, and MCP lockfile.</p>
                          </div>
                        </div>
                        <div class="pass-actions">
                          <button type="button" class="btn btn-secondary" onClick={() => setActiveTab("typescript")}>
                            Inspect TypeScript
                          </button>
                          <button type="button" class="btn btn-secondary" onClick={() => setActiveTab("manifest")}>
                            Inspect agent.json
                          </button>
                          <button type="button" class="btn btn-secondary" onClick={() => setActiveTab("lockfile")}>
                            Inspect riksu.lock
                          </button>
                        </div>
                      </div>
                    )}

                    {worker.result &&
                      !worker.result.ok &&
                      worker.result.diagnostics.map((diag, idx) => {
                        const exp = explainDiagnostic(diag);
                        return (
                          <article key={`${diag.code}-${diag.line}-${diag.col}-${idx}`} class="diag-card">
                            <div class="diag-card-top">
                              <div class="diag-badges">
                                <span class="diag-code">{diag.code}</span>
                                <span class="diag-law">{exp.lawLabel}</span>
                              </div>
                              <button
                                type="button"
                                class="line-jump"
                                onClick={() => handleJumpTo(diag.line, diag.col)}
                              >
                                Line {diag.line}:{diag.col} →
                              </button>
                            </div>

                            <h3 class="diag-headline">{exp.headline}</h3>

                            <dl class="diag-explain">
                              <div>
                                <dt>What happened</dt>
                                <dd>{exp.whatHappened}</dd>
                              </div>
                              <div>
                                <dt>Why blocked</dt>
                                <dd>{exp.whyBlocked}</dd>
                              </div>
                              <div class="fix-row">
                                <dt>How to fix</dt>
                                <dd>{exp.howToFix}</dd>
                              </div>
                            </dl>

                            <details class="diag-raw">
                              <summary>Raw compiler span</summary>
                              <pre>{diag.formatted}</pre>
                            </details>
                          </article>
                        );
                      })}

                    <SafeRegexTester
                      result={worker.regexResult}
                      onCheckNow={worker.checkRegexNow}
                      onCheckDebounced={worker.checkRegexDebounced}
                    />
                  </>
                )}

                {activeTab !== "diagnostics" && (
                  <>
                    {isPass && currentOutputText ? (
                      <pre class="code-out">{currentOutputText}</pre>
                    ) : (
                      <div class="empty-card">
                        <h3>Output blocked until security checks pass</h3>
                        <p>
                          Riksu only emits <code>{activeTab === "typescript" ? "TypeScript" : activeTab === "manifest" ? "agent.json" : "riksu.lock"}</code>{" "}
                          when all 5 compile-time laws succeed.
                        </p>
                        <button type="button" class="btn btn-secondary" onClick={() => setActiveTab("diagnostics")}>
                          View Diagnostics ({diagCount})
                        </button>
                      </div>
                    )}
                  </>
                )}
              </div>
            </>
          )}

          {tier === 2 && (
            <div class="output-body tier-output-body">
              <BudgetSimulator
                graphResult={worker.graphResult}
                compileDiagnostics={worker.result?.diagnostics ?? []}
                onJumpTo={handleJumpTo}
              />
            </div>
          )}

          {tier === 3 && (
            <div class="output-body tier-output-body">
              <McpRugPullLab
                lockResult={worker.lockResult}
                customLockJson={customLockJson}
                hasReadTool={hasReadTool}
                onLockChange={handleLockChange}
                onLoadMultiTierPreset={() => handleSelectExtraPreset("cascade-agent")}
              />
            </div>
          )}

          {tier === 4 && (
            <div class="output-body tier-output-body">
              <TaintGraphInspector
                graphResult={worker.graphResult}
                onJumpTo={handleJumpTo}
                onShareChallenge={handleShare}
                shareLabel={shareLabel}
              />
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
