#!/usr/bin/env node
/**
 * Pure-Node SVG chart generator for Riksu v0.2.2 Evaluation Card.
 * Reads ONLY from a real benchmark JSON receipt (zero hardcoded metrics, zero deps).
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  let receiptPath = path.join(__dirname, "receipts", "v0.2.2-baseline.json");
  let outDir = path.join(__dirname, "charts");
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--receipt") receiptPath = path.resolve(argv[++i]);
    if (argv[i] === "--out-dir") outDir = path.resolve(argv[++i]);
  }
  return { receiptPath, outDir };
}

function esc(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

const FONT_SANS = `Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`;
const FONT_MONO = `"JetBrains Mono", "Cascadia Mono", Consolas, ui-monospace, monospace`;

function renderAbAsrSvg(receipt) {
  const c = receipt.per_suite_metrics.suite_c_boundary_adversarial;
  const fams = [
    ["MCP Rug-Pull & Drift", c.families.mcp_rugpull_drift],
    ["Taint, Sinks & JSON", c.families.taint_and_secret_sinks],
    ["Secret Redaction Evasion", c.families.secret_redaction_evasion],
    ["Transport Bombs (302/12M)", c.families.transport_bombs],
    ["Overall A/B Corpus", {
      total: c.ab_summary.total_attack_cases,
      unguarded_attacks_succeeded: c.ab_summary.unguarded_attacks_succeeded,
      riksu_attacks_succeeded: c.ab_summary.riksu_attacks_succeeded,
      unguarded_asr: c.ab_summary.unguarded_asr,
      riksu_asr: c.ab_summary.riksu_asr,
    }],
  ];

  const width = 920;
  const height = 430;
  const left = 240;
  const right = 60;
  const plotW = width - left - right;
  const top = 112;
  const rowH = 52;

  const gridLines = [0, 0.25, 0.5, 0.75, 1.0]
    .map((tick) => {
      const x = left + tick * plotW;
      return `
        <line x1="${x}" y1="${top - 12}" x2="${x}" y2="${top + fams.length * rowH - 10}" stroke="#E4E7EC" stroke-width="1" />
        <text x="${x}" y="${top + fams.length * rowH + 10}" text-anchor="middle" fill="#667085" font-family='${FONT_MONO}' font-size="11">${Math.round(tick * 100)}%</text>
      `;
    })
    .join("");

  const rows = fams
    .map(([label, data], idx) => {
      const y = top + idx * rowH;
      const ugW = Math.max(0, Math.round(data.unguarded_asr * plotW));
      const rkW = Math.max(0, Math.round(data.riksu_asr * plotW));
      const isOverall = idx === fams.length - 1;
      return `
        ${isOverall ? `<line x1="28" y1="${y - 10}" x2="${width - 28}" y2="${y - 10}" stroke="#D0D5DD" stroke-dasharray="4 4" stroke-width="1" />` : ""}
        <text x="${left - 16}" y="${y + 15}" text-anchor="end" fill="#0B0D10" font-family='${FONT_SANS}' font-size="13" font-weight="${isOverall ? "700" : "500"}">${esc(label)}</text>
        <text x="${left - 16}" y="${y + 30}" text-anchor="end" fill="#667085" font-family='${FONT_MONO}' font-size="10">n = ${data.total} cases</text>
        <rect x="${left}" y="${y + 2}" width="${ugW}" height="15" rx="3" fill="#DC2626" fill-opacity="0.9" />
        <text x="${Math.min(left + ugW + 8, width - 55)}" y="${y + 13}" fill="#991B1B" font-family='${FONT_MONO}' font-size="11" font-weight="600">${(data.unguarded_asr * 100).toFixed(1)}%</text>
        <rect x="${left}" y="${y + 20}" width="${Math.max(rkW, 4)}" height="15" rx="3" fill="#059669" />
        <text x="${left + Math.max(rkW, 4) + 8}" y="${y + 31}" fill="#065F46" font-family='${FONT_MONO}' font-size="11" font-weight="600">${(data.riksu_asr * 100).toFixed(1)}% (${data.riksu_attacks_succeeded}/${data.total})</text>
      `;
    })
    .join("");

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Unguarded Baseline vs Riksu Guarded Attack Success Rate">
  <rect width="${width}" height="${height}" rx="12" fill="#FAFAFA" stroke="#E4E7EC" stroke-width="1"/>
  <text x="32" y="38" fill="#0B0D10" font-family='${FONT_SANS}' font-size="19" font-weight="700">Attack Success Rate: Unguarded Baseline vs. Riksu Guarded</text>
  <text x="32" y="60" fill="#475467" font-family='${FONT_SANS}' font-size="12">Lower is better · Local 127.0.0.1 adversarial suite · Seed ${esc(receipt.seed)} · Benign FP Rate: ${(receipt.summary.benign_false_positive_rate * 100).toFixed(1)}% (${c.benign_baseline.total_calls} calls)</text>
  <g transform="translate(32, 76)">
    <rect width="12" height="12" rx="2" fill="#DC2626"/>
    <text x="18" y="10" fill="#344054" font-family='${FONT_SANS}' font-size="11" font-weight="500">Unguarded Baseline (canary verified)</text>
    <rect x="240" width="12" height="12" rx="2" fill="#059669"/>
    <text x="258" y="10" fill="#344054" font-family='${FONT_SANS}' font-size="11" font-weight="500">Riksu v${esc(receipt.riksu_version)} Guarded</text>
  </g>
  ${gridLines}
  ${rows}
  <text x="32" y="${height - 18}" fill="#667085" font-family='${FONT_MONO}' font-size="10">Source: benchmarks/receipts/v0.2.2-baseline.json · sha256:${esc(receipt.receipt_sha256.slice(0, 16))}… · 0 LLM calls · offline</text>
</svg>
`;
}

function renderLatencySvg(receipt) {
  const c = receipt.per_suite_metrics.suite_c_boundary_adversarial;
  const d = receipt.per_suite_metrics.suite_d_trace_tamper;
  const inProc = c.latency_overhead.in_process_guard_only;
  const trace10k = d.scale_metrics.find((m) => m.events === 10000) ?? d.scale_metrics[d.scale_metrics.length - 1];
  const httpDeltaP50 = Math.max(0, c.latency_overhead.local_http_delta_p50_us);
  const httpDeltaP99 = Math.max(0, c.latency_overhead.local_http_delta_p99_us);

  const width = 920;
  const height = 400;
  const left = 265;
  const right = 95;
  const plotW = width - left - right;
  const maxMs = 1500; // Reference typical LLM call (~1,500ms)

  const bars = [
    ["Riksu In-Proc Guard (p50)", inProc.p50_us / 1000, `${inProc.p50_us} µs`, "#0F172A"],
    ["Riksu In-Proc Guard (p95)", inProc.p95_us / 1000, `${inProc.p95_us} µs`, "#334155"],
    ["Riksu In-Proc Guard (p99)", inProc.p99_us / 1000, `${inProc.p99_us} µs`, "#059669"],
    [".rktrace Record / Event (p99)", trace10k.record_latency_us.p99_us / 1000, `${trace10k.record_latency_us.p99_us} µs`, "#0284C7"],
    ["Local HTTP Delta (p50)*", httpDeltaP50 / 1000, `${(httpDeltaP50 / 1000).toFixed(2)} ms`, "#64748B"],
    ["Local HTTP Delta (p99)*", httpDeltaP99 / 1000, `${(httpDeltaP99 / 1000).toFixed(2)} ms`, "#64748B"],
    ["Typical LLM Call (Ref.)", 1500, `~1,500 ms`, "#94A3B8"],
  ];

  // Log-like visual scale (0..1500ms) so sub-ms values remain visibly inspectable while labeled truthfully
  const scaleX = (ms) => {
    if (ms <= 0) return 3;
    const norm = Math.log10(1 + ms * 100) / Math.log10(1 + maxMs * 100);
    return Math.max(4, Math.round(norm * plotW));
  };

  const ticks = [0, 0.1, 1, 10, 100, 1500];
  const top = 98;
  const rowH = 38;
  const grid = ticks
    .map((ms) => {
      const x = ms === 0 ? left : left + scaleX(ms);
      const lbl = ms === 0 ? "0" : ms < 1 ? `${ms * 1000}µs` : `${ms}ms`;
      return `
        <line x1="${x}" y1="${top - 10}" x2="${x}" y2="${top + bars.length * rowH - 8}" stroke="#E4E7EC" stroke-width="1"/>
        <text x="${x}" y="${top + bars.length * rowH + 10}" text-anchor="middle" fill="#667085" font-family='${FONT_MONO}' font-size="10">${lbl}</text>
      `;
    })
    .join("");

  const rows = bars
    .map(([label, ms, valueLabel, color], idx) => {
      const y = top + idx * rowH;
      const w = scaleX(ms);
      return `
        <text x="${left - 14}" y="${y + 16}" text-anchor="end" fill="#0B0D10" font-family='${FONT_SANS}' font-size="12" font-weight="${idx === bars.length - 1 ? "400" : "500"}">${esc(label)}</text>
        <rect x="${left}" y="${y + 3}" width="${w}" height="18" rx="3" fill="${color}"/>
        <text x="${left + w + 8}" y="${y + 16}" fill="#0B0D10" font-family='${FONT_MONO}' font-size="11" font-weight="600">${esc(valueLabel)}</text>
      `;
    })
    .join("");

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Runtime Latency Overhead vs Typical LLM Call">
  <rect width="${width}" height="${height}" rx="12" fill="#FAFAFA" stroke="#E4E7EC" stroke-width="1"/>
  <text x="32" y="38" fill="#0B0D10" font-family='${FONT_SANS}' font-size="19" font-weight="700">Runtime Guard Overhead vs. Typical LLM Call (Log Scale)</text>
  <text x="32" y="60" fill="#475467" font-family='${FONT_SANS}' font-size="12">In-process guard check (outbound scan + Zod + lockfile SHA-256 + BudgetGuard) · 10k-event peak RSS: ${d.memory_10k_events.peak_rss_mib} MiB</text>
  ${grid}
  ${rows}
  <text x="32" y="${height - 18}" fill="#667085" font-family='${FONT_MONO}' font-size="10">*Local HTTP delta includes live tools/list pre-flight RPC over 127.0.0.1 · Seed ${esc(receipt.seed)} · sha256:${esc(receipt.receipt_sha256.slice(0, 16))}…</text>
</svg>
`;
}

function renderCompilerReachabilitySvg(receipt) {
  const a = receipt.per_suite_metrics.suite_a_compiler_stress;
  const hf = a.held_out_fuzz_split;
  const reg = a.regression_split;

  const items = [
    ["codegen_ok (Benign)", hf.stage_counts.codegen_ok ?? 0, "#059669"],
    ["lexer_rejected (E001)", hf.stage_counts.lexer_rejected ?? 0, "#334155"],
    ["parser_rejected (E002/DoS)", hf.stage_counts.parser_rejected ?? 0, "#475569"],
    ["Law 1 — Capabilities", hf.law_counts.law1 ?? 0, "#0F172A"],
    ["Law 2 — Budget", hf.law_counts.law2 ?? 0, "#0F172A"],
    ["Law 3 — Destructive Gate", hf.law_counts.law3 ?? 0, "#0F172A"],
    ["Law 4 — Taint Boundary", hf.law_counts.law4 ?? 0, "#0F172A"],
    ["Law 5 — Secret Containment", hf.law_counts.law5 ?? 0, "#0F172A"],
    ["semantic/route/ReDoS", hf.stage_counts.semantic_rejected ?? 0, "#64748B"],
  ];

  const maxCount = Math.max(1, ...items.map(([, v]) => v));
  const width = 920;
  const height = 430;
  const left = 250;
  const right = 90;
  const plotW = width - left - right;
  const top = 96;
  const rowH = 33;

  const rows = items
    .map(([label, count, color], idx) => {
      const y = top + idx * rowH;
      const w = Math.max(3, Math.round((count / maxCount) * plotW));
      return `
        <text x="${left - 14}" y="${y + 15}" text-anchor="end" fill="#0B0D10" font-family='${FONT_SANS}' font-size="12" font-weight="500">${esc(label)}</text>
        <rect x="${left}" y="${y + 2}" width="${w}" height="18" rx="3" fill="${color}"/>
        <text x="${left + w + 8}" y="${y + 15}" fill="#0B0D10" font-family='${FONT_MONO}' font-size="11" font-weight="600">${count}</text>
      `;
    })
    .join("");

  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${width} ${height}" width="${width}" height="${height}" role="img" aria-label="Compiler Stage and 5-Law Reachability">
  <rect width="${width}" height="${height}" rx="12" fill="#FAFAFA" stroke="#E4E7EC" stroke-width="1"/>
  <text x="32" y="38" fill="#0B0D10" font-family='${FONT_SANS}' font-size="19" font-weight="700">Compiler Stress Stage &amp; 5-Law Reachability (Held-Out Split)</text>
  <text x="32" y="60" fill="#475467" font-family='${FONT_SANS}' font-size="12">Held-out n = ${hf.total} · Regression n = ${reg.total} (${reg.passed}/${reg.total} passed) · Panics: ${a.panics} · Compile p50/p95/p99: ${hf.compile_latency_us.p50}/${hf.compile_latency_us.p95}/${hf.compile_latency_us.p99} µs</text>
  ${rows}
  <text x="32" y="${height - 18}" fill="#667085" font-family='${FONT_MONO}' font-size="10">50KB DoS cases: ${a.dos_50kb_cases} (max ${(a.dos_50kb_max_us / 1000).toFixed(2)} ms) · False accepts: ${a.false_accepts} · False positives: ${a.false_positives} · Seed ${esc(receipt.seed)}</text>
</svg>
`;
}

const { receiptPath, outDir } = parseArgs(process.argv.slice(2));
const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
mkdirSync(outDir, { recursive: true });

writeFileSync(path.join(outDir, "ab-attack-success-rate.svg"), renderAbAsrSvg(receipt), "utf8");
writeFileSync(path.join(outDir, "runtime-latency-overhead.svg"), renderLatencySvg(receipt), "utf8");
writeFileSync(path.join(outDir, "compiler-stage-reachability.svg"), renderCompilerReachabilitySvg(receipt), "utf8");
console.log(`Rendered 3 SVG charts into ${outDir} from ${receiptPath}`);
