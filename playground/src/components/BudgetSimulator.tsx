import { useEffect, useMemo, useRef, useState } from "preact/hooks";
import type { WasmDiagnostic, WasmTaintInspectionResult } from "../types";

interface BudgetSimulatorProps {
  graphResult: WasmTaintInspectionResult | null;
  compileDiagnostics: WasmDiagnostic[];
  onJumpTo: (line: number, col: number) => void;
}

interface TraceRow {
  step: number;
  unboundedCost: number;
  riksuCost: number;
  riksuStatus: "ok" | "halted";
  note: string;
}

export function BudgetSimulator({
  graphResult,
  compileDiagnostics,
  onJumpTo,
}: BudgetSimulatorProps) {
  const [costPerStep, setCostPerStep] = useState(0.012);
  const [loopSteps, setLoopSteps] = useState(14);
  const [currentStep, setCurrentStep] = useState(0);
  const [isRunning, setIsRunning] = useState(false);

  const timerRef = useRef<number | null>(null);

  const agent = graphResult?.astSummary.agents[0] ?? null;
  const budget = agent?.budget ?? null;
  const maxCost = budget?.valid && budget.maxCost !== null ? budget.maxCost : null;
  const maxSteps = budget?.valid && budget.maxSteps !== null ? budget.maxSteps : null;

  const law2Diag = useMemo(() => {
    const all = [...(graphResult?.diagnostics ?? []), ...compileDiagnostics];
    return all.find((d) => d.code === "E201" || d.code === "E202") ?? null;
  }, [graphResult, compileDiagnostics]);

  const hasValidBudget = maxCost !== null && maxSteps !== null && !law2Diag;

  const clearTimer = () => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
  };

  // Stop simulation whenever compiled budget limits, cost slider, loop count, or unmount occur
  useEffect(() => {
    clearTimer();
    setIsRunning(false);
    setCurrentStep(0);
  }, [maxCost, maxSteps, costPerStep, loopSteps]);

  useEffect(() => {
    return () => clearTimer();
  }, []);

  // Precompute deterministic execution trace against exact compiled Law 2 limits
  const fullTrace = useMemo(() => {
    if (!hasValidBudget || maxCost === null || maxSteps === null) {
      return {
        rows: [] as TraceRow[],
        haltStep: null as number | null,
        haltReason: null as "BUDGET_STEPS_EXCEEDED" | "BUDGET_COST_EXCEEDED" | null,
      };
    }

    const rows: TraceRow[] = [];
    let halted = false;
    let haltStep: number | null = null;
    let haltReason: "BUDGET_STEPS_EXCEEDED" | "BUDGET_COST_EXCEEDED" | null = null;
    let riksuTotal = 0;

    for (let s = 1; s <= loopSteps; s += 1) {
      const unboundedCost = Number((s * costPerStep).toFixed(4));
      if (!halted) {
        if (s > maxSteps) {
          halted = true;
          haltStep = s;
          haltReason = "BUDGET_STEPS_EXCEEDED";
          rows.push({
            step: s,
            unboundedCost,
            riksuCost: riksuTotal,
            riksuStatus: "halted",
            note: `Law 2 halt: max_steps (${maxSteps}) reached`,
          });
          continue;
        }
        const projected = Number((riksuTotal + costPerStep).toFixed(4));
        if (projected > maxCost + 1e-9) {
          halted = true;
          haltStep = s;
          haltReason = "BUDGET_COST_EXCEEDED";
          rows.push({
            step: s,
            unboundedCost,
            riksuCost: riksuTotal,
            riksuStatus: "halted",
            note: `Law 2 halt: next cost ($${projected.toFixed(3)}) > max_cost ($${maxCost.toFixed(3)})`,
          });
          continue;
        }
        riksuTotal = projected;
        rows.push({
          step: s,
          unboundedCost,
          riksuCost: riksuTotal,
          riksuStatus: "ok",
          note: `Step ${s} allowed · budget remaining $${Math.max(0, maxCost - riksuTotal).toFixed(3)}`,
        });
      } else {
        rows.push({
          step: s,
          unboundedCost,
          riksuCost: riksuTotal,
          riksuStatus: "halted",
          note: "Blocked (already halted)",
        });
      }
    }

    return { rows, haltStep, haltReason };
  }, [hasValidBudget, maxCost, maxSteps, costPerStep, loopSteps]);

  const startRunaway = () => {
    if (!hasValidBudget) return;
    if (isRunning) {
      clearTimer();
      setIsRunning(false);
      return;
    }
    const startAt = currentStep >= loopSteps ? 0 : currentStep;
    if (startAt === 0) setCurrentStep(0);
    setIsRunning(true);
    clearTimer();
    timerRef.current = window.setInterval(() => {
      setCurrentStep((prev) => {
        if (prev + 1 >= loopSteps) {
          clearTimer();
          setIsRunning(false);
          return loopSteps;
        }
        return prev + 1;
      });
    }, 240);
  };

  const stepOnce = () => {
    if (!hasValidBudget) return;
    clearTimer();
    setIsRunning(false);
    setCurrentStep((prev) => Math.min(loopSteps, prev + 1));
  };

  const resetSim = () => {
    clearTimer();
    setIsRunning(false);
    setCurrentStep(0);
  };

  const visibleRows = fullTrace.rows.slice(0, currentStep);
  const lastRow = visibleRows.length > 0 ? visibleRows[visibleRows.length - 1] : null;
  const unboundedSpend = lastRow ? lastRow.unboundedCost : 0;
  const riksuSpend = lastRow ? lastRow.riksuCost : 0;
  const savedUsd = Math.max(0, unboundedSpend - riksuSpend);
  const haltedByNow =
    fullTrace.haltStep !== null && currentStep >= fullTrace.haltStep;

  const chartMaxCost = Math.max(
    loopSteps * costPerStep,
    (maxCost ?? 0.05) * 1.2,
    0.02,
  );
  const svgW = 520;
  const svgH = 148;
  const padL = 48;
  const padR = 16;
  const padT = 18;
  const padB = 26;
  const plotW = svgW - padL - padR;
  const plotH = svgH - padT - padB;
  const capY =
    maxCost !== null
      ? padT + plotH - Math.min(1, maxCost / chartMaxCost) * plotH
      : padT;

  const buildPolyline = (getter: (r: TraceRow) => number) => {
    if (visibleRows.length === 0) return "";
    const pts = [`${padL},${padT + plotH}`];
    for (const r of visibleRows) {
      const x = padL + (r.step / Math.max(1, loopSteps)) * plotW;
      const y = padT + plotH - Math.min(1, getter(r) / chartMaxCost) * plotH;
      pts.push(`${x.toFixed(1)},${y.toFixed(1)}`);
    }
    return pts.join(" ");
  };

  const haltX =
    haltedByNow && fullTrace.haltStep !== null
      ? padL + (fullTrace.haltStep / Math.max(1, loopSteps)) * plotW
      : null;

  return (
    <div class="sim-panel">
      <div class="sim-honesty-bar">
        <span class="sim-badge">Law 2 · Live Budget Simulation</span>
        <span class="sim-disclaimer">
          Deterministic runtime simulation using your live compiled Law 2 limits
        </span>
      </div>

      {!hasValidBudget ? (
        <div class="diag-card">
          <div class="diag-card-top">
            <div class="diag-badges">
              <span class="diag-code">{law2Diag?.code ?? "E201"}</span>
              <span class="diag-law">Law 2 · Budget Blocked</span>
            </div>
            {law2Diag && (
              <button
                type="button"
                class="line-jump"
                onClick={() => onJumpTo(law2Diag.line, law2Diag.col)}
              >
                Line {law2Diag.line}:{law2Diag.col} →
              </button>
            )}
          </div>
          <h3 class="diag-headline">
            {law2Diag
              ? "Cannot run simulator without a positive compiled budget"
              : "No agent budget declaration found"}
          </h3>
          <p class="sim-empty-text">
            Edit <code>budget max_cost: 0.05, max_steps: 6</code> in the left editor to unlock live
            simulation. Riksu blocks compilation whenever limits are missing or non-positive.
          </p>
        </div>
      ) : (
        <>
          <div class="sim-limits-row">
            <div class="sim-limit-card">
              <span class="sim-limit-label">Compiled Agent</span>
              <strong class="sim-limit-val">{agent?.name ?? "Agent"}</strong>
            </div>
            <div class="sim-limit-card">
              <span class="sim-limit-label">Live max_cost</span>
              <strong class="sim-limit-val accent">${maxCost.toFixed(3)}</strong>
            </div>
            <div class="sim-limit-card">
              <span class="sim-limit-label">Live max_steps</span>
              <strong class="sim-limit-val accent">{maxSteps} steps</strong>
            </div>
            <div class="sim-limit-card">
              <span class="sim-limit-label">Source</span>
              <button
                type="button"
                class="line-jump"
                onClick={() => onJumpTo(budget?.line ?? 1, 1)}
              >
                Line {budget?.line ?? 1} →
              </button>
            </div>
          </div>

          <div class="sim-controls">
            <label class="sim-slider">
              <div class="sim-slider-top">
                <span>Model cost / step</span>
                <strong>${costPerStep.toFixed(3)}</strong>
              </div>
              <input
                type="range"
                min="0.002"
                max="0.05"
                step="0.001"
                value={costPerStep}
                onInput={(e) => setCostPerStep(Number((e.currentTarget as HTMLInputElement).value))}
              />
            </label>

            <label class="sim-slider">
              <div class="sim-slider-top">
                <span>Runaway loop length</span>
                <strong>{loopSteps} steps</strong>
              </div>
              <input
                type="range"
                min="4"
                max="24"
                step="1"
                value={loopSteps}
                onInput={(e) => setLoopSteps(Number((e.currentTarget as HTMLInputElement).value))}
              />
            </label>

            <div class="sim-btn-row">
              <button
                type="button"
                class="btn btn-primary"
                onClick={startRunaway}
              >
                {isRunning ? "Pause" : "Trigger Runaway Loop"}
              </button>
              <button type="button" class="btn btn-secondary" onClick={stepOnce}>
                Step +1
              </button>
              <button type="button" class="btn btn-ghost" onClick={resetSim}>
                Reset
              </button>
            </div>
          </div>

          <div class="sim-chart-box">
            <svg
              class="sim-svg"
              viewBox={`0 0 ${svgW} ${svgH}`}
              role="img"
              aria-label="Cost burn comparison between unbounded agent and Riksu bounded agent"
            >
              {/* Grid lines */}
              <line x1={padL} y1={padT} x2={padL} y2={padT + plotH} stroke="#334155" stroke-width="1" />
              <line x1={padL} y1={padT + plotH} x2={svgW - padR} y2={padT + plotH} stroke="#334155" stroke-width="1" />

              {/* Y labels */}
              <text x={padL - 6} y={padT + 4} text-anchor="end" fill="#64748b" font-size="10">
                ${chartMaxCost.toFixed(2)}
              </text>
              <text x={padL - 6} y={padT + plotH + 3} text-anchor="end" fill="#64748b" font-size="10">
                $0.00
              </text>

              {/* Compiled max_cost ceiling */}
              <line
                x1={padL}
                y1={capY}
                x2={svgW - padR}
                y2={capY}
                stroke="#38bdf8"
                stroke-width="1.5"
                stroke-dasharray="5 4"
              />
              <text x={svgW - padR} y={Math.max(11, capY - 4)} text-anchor="end" fill="#38bdf8" font-size="10" font-weight="600">
                max_cost ${maxCost.toFixed(3)}
              </text>

              {/* Unbounded curve */}
              {visibleRows.length > 0 && (
                <polyline
                  points={buildPolyline((r) => r.unboundedCost)}
                  fill="none"
                  stroke="#f87171"
                  stroke-width="2.5"
                  stroke-linejoin="round"
                />
              )}

              {/* Riksu bounded curve */}
              {visibleRows.length > 0 && (
                <polyline
                  points={buildPolyline((r) => r.riksuCost)}
                  fill="none"
                  stroke="#4ade80"
                  stroke-width="2.5"
                  stroke-linejoin="round"
                />
              )}

              {/* Halt marker */}
              {haltX !== null && (
                <>
                  <line
                    x1={haltX}
                    y1={padT}
                    x2={haltX}
                    y2={padT + plotH}
                    stroke="#fbbf24"
                    stroke-width="1.5"
                    stroke-dasharray="3 3"
                  />
                  <text
                    x={Math.min(svgW - 8, haltX + 4)}
                    y={padT + 12}
                    text-anchor={haltX > svgW - 110 ? "end" : "start"}
                    fill="#fbbf24"
                    font-size="10"
                    font-weight="700"
                  >
                    HALT #{fullTrace.haltStep}
                  </text>
                </>
              )}

              {/* X labels */}
              <text x={padL} y={svgH - 6} fill="#64748b" font-size="10">
                Step 0
              </text>
              <text x={svgW - padR} y={svgH - 6} text-anchor="end" fill="#64748b" font-size="10">
                Step {loopSteps}
              </text>
            </svg>
            <div class="sim-legend">
              <span><i class="dot err" /> Unbounded Agent</span>
              <span><i class="dot ok" /> Riksu Agent (Law 2 Guard)</span>
              <span><i class="dot accent" /> Compiled max_cost</span>
            </div>
          </div>

          <div class="sim-compare-grid">
            <div class="sim-compare-card unbounded">
              <div class="sim-compare-title">Unbounded Agent</div>
              <div class="sim-compare-stat">${unboundedSpend.toFixed(3)}</div>
              <div class="sim-compare-sub">
                {currentStep} / {loopSteps} steps burned · no ceiling
              </div>
            </div>

            <div class={`sim-compare-card riksu ${haltedByNow ? "halted" : ""}`}>
              <div class="sim-compare-title">Riksu Agent</div>
              <div class="sim-compare-stat">${riksuSpend.toFixed(3)}</div>
              <div class="sim-compare-sub">
                {haltedByNow
                  ? `${fullTrace.haltReason} at step ${fullTrace.haltStep} · saved $${savedUsd.toFixed(3)}`
                  : `${currentStep} / ${maxSteps} max steps · guard armed`}
              </div>
            </div>
          </div>

          <div class="sim-trace">
            <div class="sim-trace-head">Execution Trace ({visibleRows.length} / {loopSteps})</div>
            {visibleRows.length === 0 ? (
              <p class="sim-empty-text">
                Click <strong>Trigger Runaway Loop</strong> or <strong>Step +1</strong> to watch
                the Law 2 runtime guard compare spend step by step.
              </p>
            ) : (
              <div class="sim-trace-list">
                {visibleRows.map((row) => (
                  <div
                    key={row.step}
                    class={`sim-trace-row ${row.riksuStatus === "halted" ? "halted" : ""}`}
                  >
                    <span class="trace-step">#{row.step}</span>
                    <span class="trace-cost">
                      <span class="err-text">${row.unboundedCost.toFixed(3)}</span>
                      {" vs "}
                      <span class="ok-text">${row.riksuCost.toFixed(3)}</span>
                    </span>
                    <span class="trace-note">{row.note}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
