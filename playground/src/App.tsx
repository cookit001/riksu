import { useCallback, useEffect, useMemo, useRef, useState } from "preact/hooks";
import { RiksuEditor, type EditorJumpTarget } from "./components/RiksuEditor";
import { explainDiagnostic } from "./data/plainEnglish";
import {
  DEFAULT_PRESET_ID,
  getExtraPreset,
  getPresetCode,
  getToggleScenario,
  isToggleScenario,
  matchBuiltInPreset,
} from "./data/presets";
import { useRiksuWorker } from "./hooks/useRiksuWorker";
import { buildShareUrl, loadInitialStateFromUrl } from "./lib/urlState";
import type { OutputTab, PresetId, WasmDiagnostic } from "./types";

const MAX_SOURCE_BYTES = 1024 * 1024; // 1 MiB cap
const UTF8_ENCODER = new TextEncoder();

interface ExampleOption {
  value: string;
  presetId: PresetId;
  broken: boolean;
  label: string;
}

const FAILING_EXAMPLES: ExampleOption[] = [
  { value: "extra:undeclared-tool", presetId: "undeclared-tool", broken: false, label: "L1 · E101 — Undeclared tool call" },
  { value: "extra:missing-budget", presetId: "missing-budget", broken: false, label: "L2 · E201 — Missing agent budget" },
  { value: "toggle:budget-cap:1", presetId: "budget-cap", broken: true, label: "L2 · E202 — Zero budget ceiling" },
  { value: "extra:gate-bypass", presetId: "gate-bypass", broken: false, label: "L3 · E301 — Ungated @destructive call" },
  { value: "toggle:taint-injection:1", presetId: "taint-injection", broken: true, label: "L4 · E401 — Untrusted input to @write sink" },
  { value: "toggle:mcp-return-smuggling:1", presetId: "mcp-return-smuggling", broken: true, label: "L4 · E401 — MCP @read return taint" },
  { value: "extra:secret-leak", presetId: "secret-leak", broken: false, label: "L5 · E501 — Secret leaked to prompt" },
  { value: "toggle:secret-oracle:1", presetId: "secret-oracle", broken: true, label: "L5 · E502 — Secret oracle branch" },
  { value: "toggle:payout-bounds:1", presetId: "payout-bounds", broken: true, label: "ReDoS · E004 — Unsafe regex pattern" },
];

const VALID_EXAMPLES: ExampleOption[] = [
  { value: "extra:support-agent", presetId: "support-agent", broken: false, label: "Support Agent (Stripe refund)" },
  { value: "extra:cascade-agent", presetId: "cascade-agent", broken: false, label: "Cascade Route Agent (local → cloud → frontier)" },
  { value: "toggle:taint-injection:0", presetId: "taint-injection", broken: false, label: "Sanitized Ticket Writer (strip_tags)" },
  { value: "toggle:budget-cap:0", presetId: "budget-cap", broken: false, label: "Bounded Invoice Agent" },
  { value: "toggle:mcp-return-smuggling:0", presetId: "mcp-return-smuggling", broken: false, label: "Sanitized Mail Relay (reject_homoglyphs)" },
  { value: "toggle:payout-bounds:0", presetId: "payout-bounds", broken: false, label: "Bounded Payout Agent (safe regex)" },
];

const ALL_EXAMPLES = [...FAILING_EXAMPLES, ...VALID_EXAMPLES];

interface LawStatus {
  id: string;
  label: string;
  state: "pass" | "fail" | "pending" | "skip";
}

function computeLawStatuses(
  ok: boolean | undefined,
  diagnostics: WasmDiagnostic[],
): LawStatus[] {
  const laws: Array<{ id: string; label: string; prefix: string }> = [
    { id: "L1", label: "Capability", prefix: "E1" },
    { id: "L2", label: "Budget", prefix: "E2" },
    { id: "L3", label: "Human Gate", prefix: "E3" },
    { id: "L4", label: "Taint", prefix: "E4" },
    { id: "L5", label: "Secret", prefix: "E5" },
  ];

  if (ok === undefined) {
    return laws.map((l) => ({ id: l.id, label: l.label, state: "pending" }));
  }

  if (ok) {
    return laws.map((l) => ({ id: l.id, label: l.label, state: "pass" }));
  }

  const hasStructuralError = diagnostics.some((d) => /^E0\d\d$/.test(d.code));

  return laws.map((l) => {
    const failed = diagnostics.some((d) => d.code.startsWith(l.prefix) && d.severity !== "warning");
    if (failed) {
      return { id: l.id, label: l.label, state: "fail" };
    }
    return {
      id: l.id,
      label: l.label,
      state: hasStructuralError ? "skip" : "pass",
    };
  });
}

function formatDuration(ms: number | null): string {
  if (ms === null || !Number.isFinite(ms)) return "—";
  if (ms < 1) {
    const us = Math.max(1, Math.round(ms * 1000));
    return `${us} µs`;
  }
  return `${ms.toFixed(ms < 10 ? 2 : 1)} ms`;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
}

function formatJsonPretty(raw: string): string {
  if (!raw) return "";
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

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

function buildCaretLine(lineText: string, col1: number, endLine: number, line1: number, endCol1: number): {
  padding: string;
  carets: string;
} {
  const safeCol = Math.max(1, Math.min(Math.floor(col1 || 1), Math.max(1, lineText.length + 1)));
  let width = 1;
  if (endLine === line1 && endCol1 > safeCol) {
    width = Math.min(endCol1 - safeCol, Math.max(1, lineText.length - safeCol + 1));
  } else {
    // Span to end of current token if compiler didn't provide an end range
    let cursor = safeCol - 1;
    while (cursor < lineText.length && /[A-Za-z0-9_.\-@"]/.test(lineText[cursor])) {
      cursor += 1;
    }
    width = Math.max(1, cursor - (safeCol - 1));
  }
  return {
    padding: " ".repeat(safeCol - 1),
    carets: "^".repeat(Math.min(width, 64)),
  };
}

function RustcDiagnostic({
  diag,
  sourceLines,
  onJump,
}: {
  diag: WasmDiagnostic;
  sourceLines: string[];
  onJump: (line: number, col: number) => void;
}) {
  const isWarning = diag.severity === "warning";
  const lineIdx = Math.max(0, Math.min((diag.line || 1) - 1, Math.max(0, sourceLines.length - 1)));
  const lineNum = lineIdx + 1;
  const lineText = sourceLines[lineIdx] ?? "";
  const gutterWidth = Math.max(2, String(lineNum).length);
  const gutterPad = " ".repeat(gutterWidth);
  const lineNumStr = String(lineNum).padStart(gutterWidth, " ");
  const { padding, carets } = buildCaretLine(lineText, diag.col, diag.endLine, diag.line, diag.endCol);
  const explanation = explainDiagnostic(diag);
  const helpText = diag.hint || explanation.howToFix;

  return (
    <article
      class={`diag-item ${isWarning ? "is-warning" : "is-error"}`}
      onClick={() => onJump(diag.line, diag.col)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          onJump(diag.line, diag.col);
        }
      }}
      title="Click to jump to line in editor"
    >
      <div class="diag-head">
        <span class={`diag-severity ${isWarning ? "warn" : "err"}`}>
          {isWarning ? "warning" : "error"}[{diag.code}]
        </span>
        <span class="diag-colon">: </span>
        <span class="diag-message">{diag.message}</span>
      </div>

      <div class="diag-snippet">
        <div class="diag-loc">
          <span class="diag-gutter-empty">{gutterPad}</span>
          <span class="diag-arrow">{" --> "}</span>
          <span class="diag-file-ref">
            policy.rk:{diag.line}:{diag.col}
          </span>
          <span class="diag-law-tag">{explanation.lawLabel}</span>
        </div>
        <div class="diag-code-line">
          <span class="diag-gutter-empty">{gutterPad}</span>
          <span class="diag-pipe">{" |"}</span>
        </div>
        <div class="diag-code-line">
          <span class="diag-gutter-num">{lineNumStr}</span>
          <span class="diag-pipe">{" | "}</span>
          <span class="diag-source-text">{lineText}</span>
        </div>
        <div class="diag-code-line">
          <span class="diag-gutter-empty">{gutterPad}</span>
          <span class="diag-pipe">{" | "}</span>
          <span class="diag-caret-pad">{padding}</span>
          <span class={`diag-carets ${isWarning ? "warn" : "err"}`}>{carets}</span>
        </div>
        {helpText && (
          <div class="diag-help">
            <span class="diag-gutter-empty">{gutterPad}</span>
            <span class="diag-pipe">{" = "}</span>
            <span class="diag-help-key">help</span>
            <span class="diag-help-sep">{": "}</span>
            <span class="diag-help-val">{helpText}</span>
          </div>
        )}
      </div>
    </article>
  );
}

function ReadOnlyCodeViewer({ code, emptyMessage }: { code: string; emptyMessage: string }) {
  const lines = useMemo(() => (code ? code.replace(/\r\n/g, "\n").split("\n") : []), [code]);

  if (!code) {
    return (
      <div class="empty-state">
        <p>{emptyMessage}</p>
      </div>
    );
  }

  return (
    <div class="code-viewer" role="region" aria-label="Read-only output code">
      <div class="code-viewer-inner">
        {lines.map((line, i) => (
          <div key={i} class="code-viewer-row">
            <span class="code-viewer-ln" aria-hidden="true">
              {i + 1}
            </span>
            <span class="code-viewer-text">{line || "\u200b"}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function App() {
  const [presetId, setPresetId] = useState<PresetId>(DEFAULT_PRESET_ID);
  const [broken, setBroken] = useState(true);
  const [source, setSource] = useState(() => getPresetCode(DEFAULT_PRESET_ID, true));
  const [activeTab, setActiveTab] = useState<OutputTab>("diagnostics");
  const [cursor, setCursor] = useState({ line: 1, col: 1 });
  const [jumpTarget, setJumpTarget] = useState<EditorJumpTarget | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [shareLabel, setShareLabel] = useState<"Copy Link" | "Copied Link" | "Error">("Copy Link");
  const [copyRkLabel, setCopyRkLabel] = useState<"Copy .rk" | "Copied">("Copy .rk");
  const [copyOutLabel, setCopyOutLabel] = useState<"Copy" | "Copied">("Copy");
  const [splitPercent, setSplitPercent] = useState(50);
  const [isDragging, setIsDragging] = useState(false);

  const workbenchRef = useRef<HTMLElement | null>(null);
  const shareTimerRef = useRef<number | null>(null);
  const copyRkTimerRef = useRef<number | null>(null);
  const copyOutTimerRef = useRef<number | null>(null);
  const sourceRef = useRef(source);
  sourceRef.current = source;

  const isMac = useMemo(
    () => typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent),
    [],
  );
  const shortcutHint = isMac ? "⌘↵" : "Ctrl+↵";

  const worker = useRiksuWorker();

  // Hydrate initial state from query/hash URL once on mount
  useEffect(() => {
    let cancelled = false;
    void loadInitialStateFromUrl().then(({ state, notice: urlNotice }) => {
      if (cancelled) return;
      setPresetId(state.presetId);
      setBroken(state.broken);
      setSource(state.source);
      if (urlNotice) {
        setNotice(urlNotice);
      }
      worker.compileNow(state.source);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  const handleCompileNow = useCallback(() => {
    worker.compileNow(sourceRef.current);
  }, [worker.compileNow]);

  // Global Ctrl/Cmd + Enter shortcut to force immediate compile
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key === "Enter") {
        e.preventDefault();
        handleCompileNow();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [handleCompileNow]);

  // Draggable split pane handlers
  useEffect(() => {
    if (!isDragging) return;
    const onPointerMove = (e: PointerEvent) => {
      const container = workbenchRef.current;
      if (!container) return;
      const rect = container.getBoundingClientRect();
      if (rect.width <= 0) return;
      const pct = ((e.clientX - rect.left) / rect.width) * 100;
      setSplitPercent(Math.min(75, Math.max(25, pct)));
    };
    const onPointerUp = () => setIsDragging(false);
    window.addEventListener("pointermove", onPointerMove);
    window.addEventListener("pointerup", onPointerUp);
    return () => {
      window.removeEventListener("pointermove", onPointerMove);
      window.removeEventListener("pointerup", onPointerUp);
    };
  }, [isDragging]);

  const sourceBytes = useMemo(() => UTF8_ENCODER.encode(source).byteLength, [source]);
  const sourceLines = useMemo(() => source.replace(/\r\n/g, "\n").split("\n"), [source]);
  const matchedPreset = useMemo(() => matchBuiltInPreset(source), [source]);
  const isCustomEdited = matchedPreset === null;

  const selectedExampleValue = useMemo(() => {
    if (!matchedPreset) return "";
    const match = ALL_EXAMPLES.find(
      (ex) => ex.presetId === matchedPreset.presetId && (!isToggleScenario(ex.presetId) || ex.broken === matchedPreset.broken),
    );
    return match?.value ?? "";
  }, [matchedPreset]);

  const diagnostics = worker.result?.diagnostics ?? [];
  const errorCount = useMemo(
    () => diagnostics.filter((d) => d.severity !== "warning").length,
    [diagnostics],
  );
  const warningCount = useMemo(
    () => diagnostics.filter((d) => d.severity === "warning").length,
    [diagnostics],
  );
  const isPass = worker.result?.ok === true;
  const isRejected = worker.result?.ok === false;
  const lawStatuses = useMemo(
    () => computeLawStatuses(worker.result?.ok, diagnostics),
    [worker.result?.ok, diagnostics],
  );

  const manifestFormatted = useMemo(
    () => (isPass && worker.result?.manifest ? formatJsonPretty(worker.result.manifest) : ""),
    [isPass, worker.result?.manifest],
  );

  const activeOutputText = useMemo(() => {
    if (!isPass || !worker.result) return "";
    if (activeTab === "typescript") return worker.result.typescript;
    if (activeTab === "manifest") return manifestFormatted;
    return "";
  }, [isPass, worker.result, activeTab, manifestFormatted]);

  const handleSelectExample = (rawValue: string) => {
    if (!rawValue) return;
    if (rawValue.startsWith("toggle:")) {
      const [, id, brokenFlag] = rawValue.split(":");
      if (isToggleScenario(id)) {
        const scenario = getToggleScenario(id);
        const nextBroken = brokenFlag === "1";
        const nextCode = nextBroken ? scenario.brokenCode : scenario.fixedCode;
        setPresetId(id);
        setBroken(nextBroken);
        setSource(nextCode);
        setNotice(null);
        setActiveTab("diagnostics");
        worker.compileNow(nextCode);
      }
      return;
    }
    if (rawValue.startsWith("extra:")) {
      const id = rawValue.slice(6);
      const extra = getExtraPreset(id);
      if (extra) {
        setPresetId(extra.id);
        setBroken(false);
        setSource(extra.code);
        setNotice(null);
        setActiveTab("diagnostics");
        worker.compileNow(extra.code);
      }
    }
  };

  const handleEditorChange = (nextValue: string) => {
    setSource(nextValue);
    worker.compileDebounced(nextValue);
  };

  const handleCopyRk = async () => {
    const ok = await copyTextToClipboard(source);
    if (ok) {
      setCopyRkLabel("Copied");
      if (copyRkTimerRef.current !== null) window.clearTimeout(copyRkTimerRef.current);
      copyRkTimerRef.current = window.setTimeout(() => setCopyRkLabel("Copy .rk"), 1600);
    }
  };

  const handleCopyLink = async () => {
    try {
      const { url } = await buildShareUrl({
        tier: 1,
        presetId,
        broken,
        source,
        lockJson: null,
      });
      window.history.replaceState(null, "", url);
      const ok = await copyTextToClipboard(url);
      setShareLabel(ok ? "Copied Link" : "Error");
    } catch (err) {
      setShareLabel("Error");
      setNotice(err instanceof Error ? err.message : "Failed to build share URL.");
    }
    if (shareTimerRef.current !== null) window.clearTimeout(shareTimerRef.current);
    shareTimerRef.current = window.setTimeout(() => setShareLabel("Copy Link"), 1800);
  };

  const handleCopyOutput = async () => {
    if (!activeOutputText) return;
    const ok = await copyTextToClipboard(activeOutputText);
    if (ok) {
      setCopyOutLabel("Copied");
      if (copyOutTimerRef.current !== null) window.clearTimeout(copyOutTimerRef.current);
      copyOutTimerRef.current = window.setTimeout(() => setCopyOutLabel("Copy"), 1600);
    }
  };

  const handleJumpTo = (line: number, col: number) => {
    setJumpTarget((prev) => ({ line, col, nonce: (prev?.nonce ?? 0) + 1 }));
  };

  const statusText =
    worker.status === "loading"
      ? "LOADING"
      : worker.status === "error"
        ? "ERROR"
        : isPass
          ? "COMPILED"
          : isRejected
            ? `REJECTED (${errorCount} ${errorCount === 1 ? "error" : "errors"})`
            : "CHECKING";

  const statusClass =
    worker.status === "error" || isRejected
      ? "err"
      : isPass
        ? "ok"
        : "pending";

  const byteRatioWarn = sourceBytes > MAX_SOURCE_BYTES * 0.9;

  return (
    <div class={`ide-shell ${isDragging ? "is-dragging" : ""}`}>
      {/* Single Compact Top Toolbar (44px) */}
      <header class="toolbar">
        <div class="toolbar-left">
          <span class="wordmark">Riksu</span>
          <span class="version-tag">v0.2.2 · wasm32</span>
          <span class="toolbar-divider" aria-hidden="true" />
          <label class="sr-only" for="example-select">
            Load example policy
          </label>
          <select
            id="example-select"
            class="example-select"
            value={selectedExampleValue}
            onChange={(e) => handleSelectExample((e.currentTarget as HTMLSelectElement).value)}
          >
            {isCustomEdited && <option value="">Custom policy.rk (modified)</option>}
            <optgroup label="Compile-Time Law Rejections">
              {FAILING_EXAMPLES.map((ex) => (
                <option key={ex.value} value={ex.value}>
                  {ex.label}
                </option>
              ))}
            </optgroup>
            <optgroup label="Valid Guarded Agents">
              {VALID_EXAMPLES.map((ex) => (
                <option key={ex.value} value={ex.value}>
                  {ex.label}
                </option>
              ))}
            </optgroup>
          </select>
        </div>

        <div class="toolbar-right">
          <button
            type="button"
            class="btn btn-primary"
            onClick={handleCompileNow}
            title="Check & Compile (Ctrl/Cmd + Enter)"
          >
            <span>Check &amp; Compile</span>
            <kbd class="kbd-hint">{shortcutHint}</kbd>
          </button>
          <button type="button" class="btn btn-secondary" onClick={handleCopyLink}>
            {shareLabel}
          </button>
          <button type="button" class="btn btn-secondary" onClick={handleCopyRk}>
            {copyRkLabel}
          </button>
          <span class="toolbar-divider hide-mobile" aria-hidden="true" />
          <a
            class="nav-link hide-mobile"
            href="https://github.com/cookit001/riksu#readme"
            target="_blank"
            rel="noopener noreferrer"
          >
            Docs
          </a>
          <a
            class="nav-link hide-mobile"
            href="https://github.com/cookit001/riksu"
            target="_blank"
            rel="noopener noreferrer"
          >
            GitHub
          </a>
        </div>
      </header>

      {(notice || worker.workerError) && (
        <div class="banner" role="alert">
          <span>{worker.workerError ? `Compiler worker error: ${worker.workerError}` : notice}</span>
          {!worker.workerError && (
            <button type="button" class="banner-close" onClick={() => setNotice(null)}>
              Dismiss
            </button>
          )}
        </div>
      )}

      {/* Full-Viewport Split-Pane Workbench */}
      <main
        ref={workbenchRef}
        class="workbench"
        style={{ "--split-left": `${splitPercent}%` } as Record<string, string>}
      >
        {/* Left Pane: .rk Source Editor */}
        <section class="pane editor-pane" aria-label="Source editor">
          <div class="pane-header">
            <div class="pane-title-group">
              <span class="pane-filename">policy.rk</span>
              {isCustomEdited && <span class="modified-label">modified</span>}
            </div>
            <div class="pane-meta">
              <span class="meta-item">
                Ln {cursor.line}, Col {cursor.col}
              </span>
              <span class="meta-sep" aria-hidden="true">
                ·
              </span>
              <span class={`meta-item ${byteRatioWarn ? "warn" : ""}`}>
                {formatBytes(sourceBytes)} / 1 MiB
              </span>
            </div>
          </div>
          <div class="editor-container">
            <RiksuEditor
              value={source}
              diagnostics={diagnostics}
              jumpTarget={jumpTarget}
              onChange={handleEditorChange}
              onCursorChange={(line, col) => setCursor({ line, col })}
            />
          </div>
        </section>

        {/* Draggable Vertical Divider (Desktop) */}
        <div
          class="split-resizer"
          role="separator"
          aria-orientation="vertical"
          aria-valuenow={Math.round(splitPercent)}
          aria-valuemin={25}
          aria-valuemax={75}
          aria-label="Resize editor and output panes"
          tabIndex={0}
          onPointerDown={(e) => {
            e.preventDefault();
            setIsDragging(true);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowLeft") setSplitPercent((p) => Math.max(25, p - 2));
            if (e.key === "ArrowRight") setSplitPercent((p) => Math.min(75, p + 2));
          }}
        />

        {/* Right Pane: Output & Proof Inspector */}
        <section class="pane output-pane" aria-label="Compiler output and proof inspector">
          <div class="pane-header tab-header">
            <div class="tabs" role="tablist" aria-label="Output views">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "diagnostics"}
                class={`tab ${activeTab === "diagnostics" ? "active" : ""}`}
                onClick={() => setActiveTab("diagnostics")}
              >
                <span>Diagnostics &amp; 5-Law Proof</span>
                {isRejected && <span class="tab-count err">{errorCount}</span>}
                {isPass && warningCount > 0 && <span class="tab-count warn">{warningCount}</span>}
                {isPass && warningCount === 0 && <span class="tab-count ok">0</span>}
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "typescript"}
                class={`tab ${activeTab === "typescript" ? "active" : ""}`}
                onClick={() => setActiveTab("typescript")}
              >
                Compiled TypeScript
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "manifest"}
                class={`tab ${activeTab === "manifest" ? "active" : ""}`}
                onClick={() => setActiveTab("manifest")}
              >
                Agent Manifest (agent.json)
              </button>
            </div>

            {activeTab !== "diagnostics" && activeOutputText && (
              <button type="button" class="btn-inline" onClick={handleCopyOutput}>
                {copyOutLabel}
              </button>
            )}
          </div>

          <div class="output-body">
            {activeTab === "diagnostics" && (
              <div class="diagnostics-view">
                {/* Compact Status + 5-Law Proof Strip */}
                <div class="proof-strip">
                  <div class="proof-summary">
                    <span class={`verdict-badge ${statusClass}`} role="status" aria-live="polite">
                      <span class="verdict-dot" aria-hidden="true" />
                      {statusText}
                    </span>
                    <span class="compile-time" title="WASM compile duration">
                      {formatDuration(worker.durationMs)}
                    </span>
                  </div>

                  <div class="law-strip" aria-label="Five security laws status">
                    {lawStatuses.map((law) => (
                      <span key={law.id} class={`law-item ${law.state}`}>
                        <span class="law-mark" aria-hidden="true">
                          {law.state === "pass" ? "✓" : law.state === "fail" ? "✕" : "–"}
                        </span>
                        <span class="law-id">{law.id}</span>
                        <span class="law-name">{law.label}</span>
                      </span>
                    ))}
                  </div>
                </div>

                {/* Diagnostics List */}
                <div class="diag-list">
                  {!worker.result && !worker.workerError && (
                    <div class="empty-state">
                      <p>Initializing riksu_wasm.wasm in Web Worker…</p>
                    </div>
                  )}

                  {isPass && diagnostics.length === 0 && (
                    <div class="pass-panel">
                      <div class="pass-line">
                        <span class="pass-check" aria-hidden="true">
                          ✓
                        </span>
                        <span>
                          <strong>policy.rk</strong> verified against all 5 Riksu compile-time laws with zero errors.
                        </span>
                      </div>
                      <p class="pass-sub">
                        Deterministic TypeScript wrapper and <code>agent.json</code> manifest are ready to inspect.
                      </p>
                      <div class="pass-links">
                        <button type="button" class="btn-inline" onClick={() => setActiveTab("typescript")}>
                          View Compiled TypeScript →
                        </button>
                        <button type="button" class="btn-inline" onClick={() => setActiveTab("manifest")}>
                          View agent.json →
                        </button>
                      </div>
                    </div>
                  )}

                  {diagnostics.map((diag, idx) => (
                    <RustcDiagnostic
                      key={`${diag.code}-${diag.line}-${diag.col}-${idx}`}
                      diag={diag}
                      sourceLines={sourceLines}
                      onJump={handleJumpTo}
                    />
                  ))}
                </div>
              </div>
            )}

            {activeTab === "typescript" && (
              <ReadOnlyCodeViewer
                code={isPass ? worker.result?.typescript ?? "" : ""}
                emptyMessage={
                  isRejected
                    ? "TypeScript emission is blocked until all compile-time law errors are resolved."
                    : "Waiting for compiler output…"
                }
              />
            )}

            {activeTab === "manifest" && (
              <ReadOnlyCodeViewer
                code={manifestFormatted}
                emptyMessage={
                  isRejected
                    ? "Manifest generation (agent.json) is blocked until all compile-time law errors are resolved."
                    : "Waiting for compiler output…"
                }
              />
            )}
          </div>
        </section>
      </main>

      {/* Compact 28px Bottom Status Bar */}
      <footer class="statusbar">
        <span class="status-left">100% client-side · Zero network calls · Zero external crates</span>
        <span class="status-right">
          {isMac ? "Cmd+Enter to compile" : "Ctrl+Enter to compile"}
        </span>
      </footer>
    </div>
  );
}
