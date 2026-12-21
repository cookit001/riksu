import { defaultKeymap, history, historyKeymap, indentWithTab } from "@codemirror/commands";
import { HighlightStyle, StreamLanguage, syntaxHighlighting } from "@codemirror/language";
import { lintGutter, setDiagnostics, type Diagnostic as CmDiagnostic } from "@codemirror/lint";
import { EditorState } from "@codemirror/state";
import {
  EditorView,
  drawSelection,
  highlightActiveLine,
  highlightActiveLineGutter,
  keymap,
  lineNumbers,
} from "@codemirror/view";
import { tags } from "@lezer/highlight";
import { useEffect, useRef } from "preact/hooks";
import type { WasmDiagnostic } from "../types";

export interface EditorJumpTarget {
  line: number;
  col: number;
  nonce: number;
}

interface RiksuEditorProps {
  value: string;
  diagnostics: WasmDiagnostic[];
  jumpTarget: EditorJumpTarget | null;
  onChange: (nextValue: string) => void;
  onCursorChange: (line: number, col: number) => void;
}

const RIKSU_KEYWORDS = new Set([
  "tool",
  "from",
  "mcp",
  "schema",
  "agent",
  "uses",
  "budget",
  "route",
  "fn",
  "let",
  "if",
  "else",
  "return",
  "prompt",
  "require_human",
  "sanitize",
  "log",
  "true",
  "false",
]);

const RIKSU_TYPES = new Set([
  "string",
  "bool",
  "int",
  "float",
  "void",
  "enum",
  "Untrusted",
  "Secret",
  "List",
]);

const RIKSU_BUILTINS = new Set([
  "local",
  "cloud",
  "frontier",
  "max_cost",
  "max_steps",
  "model",
  "min",
  "max",
  "pattern",
  "strip_tags",
  "non_empty_text",
  "alphanumeric_id",
  "reject_homoglyphs",
  "positive_int",
  "non_negative_int",
  "finite_float",
]);

interface RiksuStreamState {
  inTriple: boolean;
}

const riksuLanguage = StreamLanguage.define<RiksuStreamState>({
  name: "riksu",
  startState: () => ({ inTriple: false }),
  token(stream, state) {
    if (state.inTriple) {
      while (!stream.eol()) {
        if (stream.match('"""')) {
          state.inTriple = false;
          break;
        }
        stream.next();
      }
      return "string";
    }

    if (stream.eatSpace()) {
      return null;
    }

    if (stream.match("//")) {
      stream.skipToEnd();
      return "comment";
    }

    if (stream.match('"""')) {
      state.inTriple = true;
      while (!stream.eol()) {
        if (stream.match('"""')) {
          state.inTriple = false;
          break;
        }
        stream.next();
      }
      return "string";
    }

    if (stream.peek() === '"') {
      stream.next();
      let escaped = false;
      while (!stream.eol()) {
        const ch = stream.next();
        if (escaped) {
          escaped = false;
          continue;
        }
        if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          break;
        }
      }
      return "string";
    }

    if (stream.match(/@[A-Za-z_][A-Za-z0-9_]*/)) {
      return "meta";
    }

    if (stream.match(/\d+(?:\.\d+)?/)) {
      return "number";
    }

    if (stream.match(/[A-Za-z_][A-Za-z0-9_]*/)) {
      const word = stream.current();
      if (RIKSU_KEYWORDS.has(word)) return "keyword";
      if (RIKSU_TYPES.has(word)) return "typeName";
      if (RIKSU_BUILTINS.has(word)) return "variableName.special";
      if (/^[A-Z]/.test(word)) return "typeName";
      return "variableName";
    }

    if (stream.match(/->|==|!=|<=|>=|&&|\|\|/)) {
      return "operator";
    }

    stream.next();
    return null;
  },
});

const riksuHighlight = HighlightStyle.define([
  { tag: tags.keyword, color: "#7dd3fc", fontWeight: "600" },
  { tag: tags.typeName, color: "#c4b5fd" },
  { tag: tags.meta, color: "#fbbf24", fontWeight: "600" },
  { tag: tags.string, color: "#86efac" },
  { tag: tags.number, color: "#fda4af" },
  { tag: tags.comment, color: "#64748b", fontStyle: "italic" },
  { tag: tags.operator, color: "#94a3b8" },
  { tag: tags.special(tags.variableName), color: "#67e8f9" },
  { tag: tags.variableName, color: "#e2e8f0" },
]);

const riksuTheme = EditorView.theme(
  {
    "&": {
      height: "100%",
      backgroundColor: "#0a0e14",
      color: "#e2e8f0",
      fontSize: "13.5px",
      fontFamily:
        'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace',
    },
    ".cm-scroller": {
      overflow: "auto",
      lineHeight: "1.6",
      fontFamily: "inherit",
      WebkitOverflowScrolling: "touch",
    },
    ".cm-content": {
      padding: "12px 0",
      caretColor: "#38bdf8",
    },
    ".cm-line": {
      padding: "0 14px",
    },
    ".cm-gutters": {
      backgroundColor: "#0d121a",
      color: "#64748b",
      borderRight: "1px solid #1e293b",
      minWidth: "46px",
    },
    ".cm-activeLine": {
      backgroundColor: "rgba(56, 189, 248, 0.06)",
    },
    ".cm-activeLineGutter": {
      backgroundColor: "rgba(56, 189, 248, 0.1)",
      color: "#bae6fd",
    },
    ".cm-selectionBackground, ::selection": {
      backgroundColor: "rgba(56, 189, 248, 0.25) !important",
    },
    ".cm-lintRange-error": {
      backgroundImage: "none",
      textDecoration: "underline wavy #f87171",
      textUnderlineOffset: "3px",
      backgroundColor: "rgba(239, 68, 68, 0.12)",
    },
    ".cm-lintRange-warning": {
      backgroundImage: "none",
      textDecoration: "underline wavy #fbbf24",
      textUnderlineOffset: "3px",
    },
    ".cm-gutter-lint": {
      width: "14px",
    },
    ".cm-lint-marker-error": {
      content: '""',
    },
    ".cm-tooltip": {
      backgroundColor: "#111827",
      border: "1px solid #334155",
      borderRadius: "8px",
      color: "#f1f5f9",
      boxShadow: "0 12px 28px rgba(0, 0, 0, 0.45)",
    },
    ".cm-diagnostic-error": {
      borderLeft: "3px solid #ef4444",
      padding: "6px 10px",
    },
  },
  { dark: true },
);

const utf8Encoder = new TextEncoder();

/**
 * Safely converts a 1-based line + 1-based column (treating column defensively
 * as either UTF-8 byte offset or JS code-unit column) into a clamped 0-based
 * UTF-16 document offset inside `[0, doc.length]`.
 */
function safeOffset(doc: EditorState["doc"], line1: number, col1: number): number {
  if (doc.lines === 0 || doc.length === 0) {
    return 0;
  }
  const clampedLine = Math.min(Math.max(1, Math.floor(Number.isFinite(line1) ? line1 : 1)), doc.lines);
  const line = doc.line(clampedLine);
  const rawCol = Math.max(1, Math.floor(Number.isFinite(col1) ? col1 : 1)) - 1;

  // Walk characters defensively so multi-byte UTF-8 characters never throw or overflow.
  let byteCount = 0;
  let utf16Index = 0;
  const text = line.text;
  while (utf16Index < text.length && byteCount < rawCol) {
    const codePoint = text.codePointAt(utf16Index) ?? 0;
    const chLen = codePoint > 0xffff ? 2 : 1;
    const ch = text.slice(utf16Index, utf16Index + chLen);
    const chBytes = utf8Encoder.encode(ch).byteLength;
    // Compiler lexer columns may count chars or bytes; advancing by min ensures bounds safety.
    byteCount += Math.max(1, chBytes);
    utf16Index += chLen;
  }

  return Math.min(Math.max(line.from, line.from + utf16Index), line.to, doc.length);
}

function toCmDiagnostics(state: EditorState, diagnostics: WasmDiagnostic[]): CmDiagnostic[] {
  const doc = state.doc;
  if (doc.length === 0) {
    return [];
  }

  return diagnostics.map((d) => {
    let from = safeOffset(doc, d.line, d.col);
    let to = safeOffset(doc, d.endLine || d.line, d.endCol || d.col + 1);

    if (to <= from) {
      const lineIdx = Math.min(Math.max(1, d.line || 1), doc.lines);
      const line = doc.line(lineIdx);
      if (from < line.to) {
        to = Math.min(line.to, from + 1);
      } else if (from > line.from) {
        from = Math.max(line.from, from - 1);
        to = Math.min(doc.length, from + 1);
      } else {
        to = Math.min(doc.length, from + 1);
      }
    }

    from = Math.min(Math.max(0, from), doc.length);
    to = Math.min(Math.max(from, to), doc.length);

    return {
      from,
      to,
      severity: d.severity === "warning" ? "warning" : "error",
      message: `${d.code}: ${d.message}`,
    };
  });
}

export function RiksuEditor({ value, diagnostics, jumpTarget, onChange, onCursorChange }: RiksuEditorProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const viewRef = useRef<EditorView | null>(null);
  const onChangeRef = useRef(onChange);
  const onCursorChangeRef = useRef(onCursorChange);
  const syncingRef = useRef(false);
  const pendingEchoesRef = useRef<Set<string>>(new Set());

  onChangeRef.current = onChange;
  onCursorChangeRef.current = onCursorChange;

  useEffect(() => {
    const parent = hostRef.current;
    if (!parent) {
      return;
    }

    const startState = EditorState.create({
      doc: value,
      extensions: [
        lineNumbers(),
        lintGutter(),
        highlightActiveLineGutter(),
        highlightActiveLine(),
        drawSelection(),
        history(),
        keymap.of([indentWithTab, ...defaultKeymap, ...historyKeymap]),
        riksuLanguage,
        syntaxHighlighting(riksuHighlight),
        riksuTheme,
        EditorState.tabSize.of(4),
        EditorView.updateListener.of((update) => {
          if (update.docChanged && !syncingRef.current) {
            const nextDoc = update.state.doc.toString();
            pendingEchoesRef.current.add(nextDoc);
            onChangeRef.current(nextDoc);
          }
          if (update.selectionSet || update.docChanged) {
            const head = update.state.selection.main.head;
            const line = update.state.doc.lineAt(head);
            onCursorChangeRef.current(line.number, head - line.from + 1);
          }
        }),
      ],
    });

    const view = new EditorView({ state: startState, parent });
    viewRef.current = view;

    return () => {
      view.destroy();
      viewRef.current = null;
    };
  }, []);

  // Synchronize external value updates (presets / Break It / Fix It / reset)
  useEffect(() => {
    const view = viewRef.current;
    if (!view) {
      return;
    }
    const echoes = pendingEchoesRef.current;
    // Never overwrite the live CodeMirror buffer with an echoed (or batched) snapshot of user typing.
    if (echoes.has(value)) {
      for (const key of echoes) {
        echoes.delete(key);
        if (key === value) break;
      }
      return;
    }
    echoes.clear();
    const current = view.state.doc.toString();
    if (current === value) {
      return;
    }
    syncingRef.current = true;
    try {
      view.dispatch({
        changes: { from: 0, to: current.length, insert: value },
      });
    } finally {
      syncingRef.current = false;
    }
  }, [value]);

  // Push worker diagnostics imperatively (single debounce — zero duplicate linter timer)
  useEffect(() => {
    const view = viewRef.current;
    if (!view) {
      return;
    }
    const cmDiags = toCmDiagnostics(view.state, diagnostics);
    view.dispatch(setDiagnostics(view.state, cmDiags));
  }, [diagnostics]);

  // Jump to diagnostic line when user clicks a card's line pill
  useEffect(() => {
    const view = viewRef.current;
    if (!view || !jumpTarget) {
      return;
    }
    const pos = safeOffset(view.state.doc, jumpTarget.line, jumpTarget.col);
    view.dispatch({
      selection: { anchor: pos },
      effects: EditorView.scrollIntoView(pos, { y: "center" }),
    });
    view.focus();
  }, [jumpTarget]);

  return <div ref={hostRef} class="cm-host" aria-label="Riksu source code editor" />;
}
