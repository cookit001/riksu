import { useEffect, useMemo, useState } from "preact/hooks";
import type { TaintEdge, TaintNode, WasmTaintInspectionResult } from "../types";

interface TaintGraphInspectorProps {
  graphResult: WasmTaintInspectionResult | null;
  onJumpTo: (line: number, col: number) => void;
  onShareChallenge: () => void;
  shareLabel: string;
}

function truncateLabel(text: string, maxLen: number): string {
  return text.length > maxLen ? `${text.slice(0, maxLen - 1)}…` : text;
}

function columnForKind(kind: string): number {
  if (kind === "untrusted" || kind === "secret") return 0;
  if (kind === "sanitized" || kind === "prompt_sink") return 1;
  return 2;
}

function nodeColors(kind: string): { fill: string; stroke: string; badge: string } {
  switch (kind) {
    case "untrusted":
      return { fill: "rgba(251, 191, 36, 0.14)", stroke: "#f59e0b", badge: "UNTRUSTED" };
    case "secret":
      return { fill: "rgba(192, 132, 252, 0.16)", stroke: "#a855f7", badge: "SECRET" };
    case "sanitized":
      return { fill: "rgba(34, 197, 94, 0.14)", stroke: "#22c55e", badge: "SANITIZED" };
    case "prompt_sink":
      return { fill: "rgba(56, 189, 248, 0.14)", stroke: "#38bdf8", badge: "LLM PROMPT" };
    case "tool_sink":
      return { fill: "rgba(248, 113, 113, 0.12)", stroke: "#f87171", badge: "TOOL SINK" };
    case "log_sink":
      return { fill: "rgba(248, 113, 113, 0.12)", stroke: "#f87171", badge: "LOG SINK" };
    case "return_sink":
      return { fill: "rgba(248, 113, 113, 0.12)", stroke: "#f87171", badge: "RETURN SINK" };
    default:
      return { fill: "#111827", stroke: "#475569", badge: kind.toUpperCase() };
  }
}

function edgeColor(kind: string): string {
  switch (kind) {
    case "blocked_edge":
      return "#f87171";
    case "sanitized_flow":
      return "#4ade80";
    default:
      return "#fbbf24";
  }
}

export function TaintGraphInspector({
  graphResult,
  onJumpTo,
  onShareChallenge,
  shareLabel,
}: TaintGraphInspectorProps) {
  const [selectedMethod, setSelectedMethod] = useState<string>("__all__");
  const [isMobile, setIsMobile] = useState<boolean>(() =>
    typeof window !== "undefined" ? window.innerWidth < 640 : false,
  );

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const mq = window.matchMedia("(max-width: 639px)");
    const update = () => setIsMobile(mq.matches);
    update();
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);

  const methods = useMemo(() => {
    const set = new Set<string>();
    for (const n of graphResult?.nodes ?? []) {
      if (n.method) set.add(n.method);
    }
    return Array.from(set);
  }, [graphResult]);

  useEffect(() => {
    if (selectedMethod !== "__all__" && !methods.includes(selectedMethod)) {
      setSelectedMethod("__all__");
    }
  }, [methods, selectedMethod]);

  const filteredNodes: TaintNode[] = useMemo(() => {
    const all = graphResult?.nodes ?? [];
    return selectedMethod === "__all__" ? all : all.filter((n) => n.method === selectedMethod);
  }, [graphResult, selectedMethod]);

  const filteredEdges: TaintEdge[] = useMemo(() => {
    const nodeSet = new Set(filteredNodes.map((n) => n.id));
    return (graphResult?.edges ?? []).filter((e) => nodeSet.has(e.from) && nodeSet.has(e.to));
  }, [graphResult, filteredNodes]);

  const layout = useMemo(() => {
    const cols: [TaintNode[], TaintNode[], TaintNode[]] = [[], [], []];
    for (const node of filteredNodes) {
      cols[columnForKind(node.kind)].push(node);
    }

    const activeCols = cols.filter((c) => c.length > 0);
    const positions = new Map<string, { x: number; y: number; w: number; h: number }>();

    if (isMobile) {
      // Vertical top-to-bottom layout sized cleanly for 390px screens
      const nodeW = 248;
      const nodeH = 54;
      const rowGap = 46;
      const padX = 24;
      const padY = 16;
      const svgW = nodeW + padX * 2;
      let cursorY = padY;

      for (const node of [
        ...cols[0],
        ...cols[1],
        ...cols[2],
      ]) {
        positions.set(node.id, { x: padX, y: cursorY, w: nodeW, h: nodeH });
        cursorY += nodeH + rowGap;
      }

      const svgH = Math.max(120, cursorY - rowGap + padY);
      return { positions, svgW, svgH };
    }

    // Horizontal left-to-right layered SVG for desktop
    const nodeW = 172;
    const nodeH = 58;
    const colGap = 76;
    const rowGap = 24;
    const padX = 22;
    const padY = 22;
    const maxRows = Math.max(1, ...activeCols.map((c) => c.length));
    const svgW = Math.max(
      460,
      padX * 2 + activeCols.length * nodeW + Math.max(0, activeCols.length - 1) * colGap,
    );
    const svgH = Math.max(170, padY * 2 + maxRows * nodeH + Math.max(0, maxRows - 1) * rowGap);

    activeCols.forEach((col, cIdx) => {
      const colHeight = col.length * nodeH + Math.max(0, col.length - 1) * rowGap;
      const startY = (svgH - colHeight) / 2;
      const x = padX + cIdx * (nodeW + colGap);
      col.forEach((node, rIdx) => {
        positions.set(node.id, { x, y: startY + rIdx * (nodeH + rowGap), w: nodeW, h: nodeH });
      });
    });

    return { positions, svgW, svgH };
  }, [filteredNodes, isMobile]);

  const blockedCount = filteredEdges.filter((e) => e.kind === "blocked_edge").length;
  const sanitizedCount = filteredEdges.filter((e) => e.kind === "sanitized_flow").length;
  const ast = graphResult?.astSummary;

  return (
    <div class="graph-panel">
      <div class="graph-toolbar">
        <div class="graph-stats">
          <span class={`graph-pill ${blockedCount > 0 ? "err" : "ok"}`}>
            {blockedCount > 0
              ? `${blockedCount} blocked flow${blockedCount === 1 ? "" : "s"}`
              : sanitizedCount > 0
                ? "Verified sanitized flow"
                : "No tainted flows"}
          </span>
          {methods.length > 1 && (
            <select
              class="preset-select"
              aria-label="Filter taint graph by method"
              value={selectedMethod}
              onChange={(e) => setSelectedMethod((e.currentTarget as HTMLSelectElement).value)}
            >
              <option value="__all__">All methods ({methods.length})</option>
              {methods.map((m) => (
                <option key={m} value={m}>
                  fn {m}()
                </option>
              ))}
            </select>
          )}
        </div>

        <button type="button" class="btn btn-primary btn-sm" onClick={onShareChallenge}>
          {shareLabel === "Share" ? "Share Challenge" : shareLabel}
        </button>
      </div>

      {!graphResult ? (
        <div class="empty-card">
          <p>Running checker taint-flow trace via WASM…</p>
        </div>
      ) : filteredNodes.length === 0 ? (
        <div class="empty-card">
          <h3>No tainted or secret flows detected</h3>
          <p>
            This agent has no <code>Untrusted&lt;T&gt;</code> or <code>Secret&lt;T&gt;</code>{" "}
            sources crossing prompt, tool, log, or return boundaries.
          </p>
        </div>
      ) : (
        <div class="graph-svg-card">
          <svg
            class="taint-svg"
            viewBox={`0 0 ${layout.svgW} ${layout.svgH}`}
            role="img"
            aria-label="Interactive Riksu taint-flow graph"
          >
            <defs>
              <marker id="arrow-blocked" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#f87171" />
              </marker>
              <marker id="arrow-clean" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#4ade80" />
              </marker>
              <marker id="arrow-warn" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
                <path d="M0,0 L8,4 L0,8 Z" fill="#fbbf24" />
              </marker>
            </defs>

            {/* Edges */}
            {filteredEdges.map((edge) => {
              const fromPos = layout.positions.get(edge.from);
              const toPos = layout.positions.get(edge.to);
              if (!fromPos || !toPos) return null;
              const stroke = edgeColor(edge.kind);
              const marker =
                edge.kind === "blocked_edge"
                  ? "url(#arrow-blocked)"
                  : edge.kind === "sanitized_flow"
                    ? "url(#arrow-clean)"
                    : "url(#arrow-warn)";

              let pathD: string;
              let midX: number;
              let midY: number;

              if (isMobile) {
                const x1 = fromPos.x + fromPos.w / 2;
                const y1 = fromPos.y + fromPos.h;
                const x2 = toPos.x + toPos.w / 2;
                const y2 = toPos.y - 2;
                const cy = (y1 + y2) / 2;
                pathD = `M${x1},${y1} C${x1},${cy} ${x2},${cy} ${x2},${y2}`;
                midX = (x1 + x2) / 2;
                midY = cy;
              } else {
                const x1 = fromPos.x + fromPos.w;
                const y1 = fromPos.y + fromPos.h / 2;
                const x2 = toPos.x - 2;
                const y2 = toPos.y + toPos.h / 2;
                const cx = (x1 + x2) / 2;
                pathD = `M${x1},${y1} C${cx},${y1} ${cx},${y2} ${x2},${y2}`;
                midX = cx;
                midY = (y1 + y2) / 2;
              }

              const badgeText = edge.diagnosticCode
                ? `${edge.diagnosticCode}`
                : edge.kind === "sanitized_flow"
                  ? "CLEAN"
                  : truncateLabel(edge.label, 12);

              return (
                <g key={edge.id} class="graph-edge">
                  <path
                    d={pathD}
                    fill="none"
                    stroke={stroke}
                    stroke-width={edge.kind === "blocked_edge" ? 2.6 : 2.1}
                    stroke-dasharray={edge.kind === "blocked_edge" ? "6 4" : undefined}
                    marker-end={marker}
                  />
                  <rect
                    x={midX - 28}
                    y={midY - 9}
                    width="56"
                    height="18"
                    rx="9"
                    fill="#0d121a"
                    stroke={stroke}
                    stroke-width="1"
                  />
                  <text
                    x={midX}
                    y={midY + 3.5}
                    text-anchor="middle"
                    fill={stroke}
                    font-size="9"
                    font-weight="700"
                    font-family="ui-monospace, monospace"
                  >
                    {badgeText}
                  </text>
                  <title>{`${edge.label} (line ${edge.line})`}</title>
                </g>
              );
            })}

            {/* Nodes */}
            {filteredNodes.map((node) => {
              const pos = layout.positions.get(node.id);
              if (!pos) return null;
              const style = nodeColors(node.kind);
              const maxLabel = isMobile ? 30 : 21;
              return (
                <g
                  key={node.id}
                  class="graph-node"
                  role="button"
                  tabIndex={0}
                  aria-label={`${style.badge} ${node.label} at line ${node.line}`}
                  onClick={() => onJumpTo(node.line, node.col)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      onJumpTo(node.line, node.col);
                    }
                  }}
                >
                  <rect
                    x={pos.x}
                    y={pos.y}
                    width={pos.w}
                    height={pos.h}
                    rx="9"
                    fill={style.fill}
                    stroke={style.stroke}
                    stroke-width="1.6"
                  />
                  <text
                    x={pos.x + 11}
                    y={pos.y + 18}
                    fill={style.stroke}
                    font-size="8.5"
                    font-weight="800"
                    letter-spacing="0.06em"
                    font-family="ui-monospace, monospace"
                  >
                    {style.badge} · L{node.line}
                  </text>
                  <text
                    x={pos.x + 11}
                    y={pos.y + 38}
                    fill="#f1f5f9"
                    font-size="11.5"
                    font-weight="600"
                    font-family="ui-monospace, monospace"
                  >
                    {truncateLabel(node.label, maxLabel)}
                  </text>
                  <title>{`${node.label} — ${node.detail} (click to jump to line ${node.line}:${node.col})`}</title>
                </g>
              );
            })}
          </svg>
          <p class="graph-hint">Click any node to jump directly to that line in the editor.</p>
        </div>
      )}

      <details class="ast-details" open>
        <summary>
          AST Summary ({ast?.tools.length ?? 0} tools · {ast?.schemas.length ?? 0} schemas ·{" "}
          {ast?.agents.length ?? 0} agents)
        </summary>
        <div class="ast-grid">
          {ast?.tools.map((tool) => (
            <div key={tool.name} class="ast-card">
              <div class="ast-card-head">
                <strong>tool {tool.name}</strong>
                <button
                  type="button"
                  class="line-jump"
                  onClick={() => onJumpTo(tool.line, 1)}
                >
                  L{tool.line} →
                </button>
              </div>
              <div class="ast-meta">{tool.mcpUrl}</div>
              <ul class="ast-list">
                {tool.functions.map((f) => (
                  <li key={f.name}>
                    <span class={`tier-tag ${f.riskTier}`}>@{f.riskTier}</span>{" "}
                    <code>{f.name}({f.params.join(", ")})</code>
                  </li>
                ))}
              </ul>
            </div>
          ))}

          {ast?.schemas.map((schema) => (
            <div key={schema.name} class="ast-card">
              <div class="ast-card-head">
                <strong>schema {schema.name}</strong>
                <button
                  type="button"
                  class="line-jump"
                  onClick={() => onJumpTo(schema.line, 1)}
                >
                  L{schema.line} →
                </button>
              </div>
              <ul class="ast-list">
                {schema.fields.map((field) => (
                  <li key={field.name}>
                    <code>{field.name}: {field.type}</code>
                  </li>
                ))}
              </ul>
            </div>
          ))}

          {ast?.agents.map((agent) => (
            <div key={agent.name} class="ast-card">
              <div class="ast-card-head">
                <strong>agent {agent.name}</strong>
                <button
                  type="button"
                  class="line-jump"
                  onClick={() => onJumpTo(agent.line, 1)}
                >
                  L{agent.line} →
                </button>
              </div>
              <div class="ast-meta">
                {agent.route.length > 0
                  ? `route: ${agent.route.map((r) => `${r.tier}(${r.model})`).join(" → ")}`
                  : `model: ${agent.model || "default"}`}
              </div>
              <div class="ast-meta">
                budget:{" "}
                {agent.budget
                  ? `max_cost=${agent.budget.maxCost ?? "?"}, max_steps=${agent.budget.maxSteps ?? "?"}`
                  : "missing"}
              </div>
              <div class="ast-meta">uses: [{agent.uses.join(", ")}]</div>
            </div>
          ))}
        </div>
      </details>
    </div>
  );
}
