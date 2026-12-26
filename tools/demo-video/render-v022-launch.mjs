import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ffmpegInstaller from "@ffmpeg-installer/ffmpeg";
import { chromium } from "playwright";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

const RECEIPT_PATH = path.join(REPO_ROOT, "benchmarks", "receipts", "v0.2.2-baseline.json");
const MUSIC_CANDIDATES = [
  path.join(__dirname, "launch-music.mp3"),
  path.join(__dirname, "assets", "launch-music.mp3"),
];
const OUT_DIR = path.join(__dirname, "out");
const OUT_SILENT_ROOT = path.join(__dirname, "riksu-v0.2.2-launch.mp4");
const OUT_SILENT_DIR = path.join(OUT_DIR, "riksu-v0.2.2-launch.mp4");
const OUT_MUSIC_ROOT = path.join(__dirname, "riksu-v0.2.2-launch-with-music.mp4");
const OUT_MUSIC_DIR = path.join(OUT_DIR, "riksu-v0.2.2-launch-with-music.mp4");

const WIDTH = 1920;
const HEIGHT = 1080;
const FPS = 60;
const DURATION_SEC = 50.0;
const TOTAL_FRAMES = Math.round(DURATION_SEC * FPS);

const ffmpegPath = ffmpegInstaller.path;

function findCachedChromiumExecutable() {
  const localAppData = process.env.LOCALAPPDATA;
  if (!localAppData) return null;
  const cacheDir = path.join(localAppData, "ms-playwright");
  if (!fs.existsSync(cacheDir)) return null;

  const entries = fs
    .readdirSync(cacheDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^chromium-\d+$/.test(d.name))
    .map((d) => ({ name: d.name, rev: Number(d.name.slice("chromium-".length)) }))
    .sort((a, b) => b.rev - a.rev);

  for (const entry of entries) {
    for (const rel of [
      path.join("chrome-win64", "chrome.exe"),
      path.join("chrome-win", "chrome.exe"),
      path.join("chrome-linux", "chrome"),
    ]) {
      const candidate = path.join(cacheDir, entry.name, rel);
      if (fs.existsSync(candidate)) return candidate;
    }
  }
  return null;
}

async function launchChromium() {
  try {
    return await chromium.launch({ headless: true });
  } catch (err) {
    const fallback = findCachedChromiumExecutable();
    if (!fallback) throw err;
    console.log(`Using cached Chromium binary: ${fallback}`);
    return await chromium.launch({ headless: true, executablePath: fallback });
  }
}

function escapeHtml(s) {
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function buildHtml(data) {
  const dataJson = JSON.stringify(data).replaceAll("</", "<\\/");
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Riksu v${escapeHtml(data.riksuVersion)}</title>
<style>
  :root {
    --dark-bg: #0B0D10;
    --dark-surface: #12171F;
    --dark-border: rgba(255, 255, 255, 0.12);
    --dark-text: #F8FAFC;
    --dark-muted: #CBD5E1;
    --dark-subtle: #94A3B8;

    --light-bg: #FAFAFA;
    --light-card: #FFFFFF;
    --light-border: #CBD5E1;
    --light-divider: #E2E8F0;
    --light-text: #0F172A;
    --light-muted: #334155;

    --green: #10B981;
    --green-bright: #34D399;
    --green-ink: #047857;
    --red: #DC2626;
    --red-ink: #B91C1C;

    --sans: "Segoe UI", "Inter", -apple-system, BlinkMacSystemFont, Roboto, system-ui, sans-serif;
    --mono: "JetBrains Mono", "Cascadia Code", "Consolas", ui-monospace, monospace;
  }

  * { box-sizing: border-box; margin: 0; padding: 0; }

  html, body {
    width: 1920px;
    height: 1080px;
    overflow: hidden;
    font-family: var(--sans);
    background: var(--dark-bg);
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
  }

  .scene {
    position: fixed;
    inset: 0;
    width: 1920px;
    height: 1080px;
    display: flex;
    flex-direction: column;
    align-items: center;
    justify-content: center;
    opacity: 0;
    pointer-events: none;
  }

  .progress-track {
    position: fixed;
    top: 0;
    left: 0;
    right: 0;
    height: 4px;
    background: rgba(148, 163, 184, 0.2);
    z-index: 100;
  }
  .progress-fill {
    height: 100%;
    width: 0%;
    background: var(--green);
  }

  /* Scene 1: Opening Hook (0:00 - 0:06) */
  #s1 {
    background: var(--dark-bg);
    color: var(--dark-text);
    padding: 80px 96px;
  }
  .s1-tag {
    position: absolute;
    top: 68px;
    left: 96px;
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    letter-spacing: 0.04em;
    color: var(--dark-subtle);
  }
  .s1-stack {
    display: flex;
    flex-direction: column;
    align-items: center;
    text-align: center;
    gap: 32px;
    max-width: 1640px;
  }
  .s1-l1 {
    font-size: 76px;
    font-weight: 500;
    letter-spacing: -0.025em;
    line-height: 1.12;
    color: var(--dark-muted);
    opacity: 0;
  }
  .s1-l2 {
    font-size: 82px;
    font-weight: 600;
    letter-spacing: -0.025em;
    line-height: 1.1;
    color: var(--dark-text);
    opacity: 0;
  }
  .s1-l3 {
    margin-top: 12px;
    font-size: 46px;
    font-weight: 500;
    letter-spacing: -0.02em;
    line-height: 1.25;
    color: var(--green-bright);
    opacity: 0;
  }

  /* Scene 2: What's New in v0.2.2 (0:06 - 0:17) */
  #s2 {
    background: var(--dark-bg);
    color: var(--dark-text);
    padding: 76px 96px;
    justify-content: center;
  }
  .s2-wrap {
    width: 100%;
    max-width: 1728px;
    display: flex;
    flex-direction: column;
    gap: 38px;
  }
  .s2-header {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
  }
  .s2-title {
    font-size: 48px;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--dark-text);
  }
  .s2-meta {
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    color: var(--dark-subtle);
  }
  .term-card {
    background: var(--dark-surface);
    border: 1px solid var(--dark-border);
    border-radius: 14px;
    overflow: hidden;
  }
  .term-bar {
    height: 52px;
    padding: 0 32px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    border-bottom: 1px solid var(--dark-border);
    background: rgba(255, 255, 255, 0.025);
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    color: var(--dark-subtle);
  }
  .term-body {
    padding: 40px 44px;
    font-family: var(--mono);
    font-size: 25px;
    line-height: 1.68;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .term-row {
    white-space: pre;
    overflow: hidden;
  }
  .prompt-sym {
    color: var(--green-bright);
    margin-right: 14px;
    font-weight: 600;
  }
  .cmd-txt {
    color: var(--dark-text);
    font-weight: 500;
  }
  .out-txt {
    color: var(--dark-muted);
    font-weight: 400;
    opacity: 0;
  }
  .out-ok {
    color: var(--green-bright);
    font-weight: 500;
    opacity: 0;
  }
  .cursor {
    display: inline-block;
    width: 12px;
    height: 26px;
    background: var(--green-bright);
    vertical-align: -4px;
    margin-left: 4px;
  }
  .pills-grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 28px;
  }
  .pill-card {
    background: var(--dark-surface);
    border: 1px solid var(--dark-border);
    border-radius: 14px;
    padding: 30px 32px;
    display: flex;
    flex-direction: column;
    gap: 10px;
    opacity: 0;
  }
  .pill-title {
    font-size: 24px;
    font-weight: 600;
    letter-spacing: -0.015em;
    color: var(--dark-text);
  }
  .pill-body {
    font-size: 20px;
    font-weight: 400;
    line-height: 1.45;
    color: var(--dark-muted);
  }

  /* Scene 3: Empirical Benchmark Cards (0:17 - 0:33) */
  #s3 {
    background: var(--light-bg);
    color: var(--light-text);
    padding: 76px 96px;
    justify-content: flex-start;
  }
  .s3-top {
    width: 100%;
    max-width: 1728px;
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--light-border);
  }
  .s3-heading {
    font-size: 48px;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--light-text);
  }
  .s3-meta {
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    color: var(--light-muted);
  }
  .cards-grid {
    width: 100%;
    max-width: 1728px;
    margin-top: 40px;
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 28px;
    flex: 1;
    max-height: 760px;
  }
  .data-card {
    background: var(--light-card);
    border: 1px solid var(--light-border);
    border-radius: 16px;
    padding: 40px 38px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    opacity: 0;
  }
  .dc-title {
    font-size: 32px;
    font-weight: 600;
    letter-spacing: -0.02em;
    color: var(--light-text);
    line-height: 1.2;
  }
  .big-metric {
    margin-top: 28px;
    font-family: var(--mono);
    font-size: 62px;
    font-weight: 600;
    letter-spacing: -0.03em;
    line-height: 1.05;
    color: var(--green-ink);
  }
  .dc-sub {
    margin-top: 14px;
    font-size: 22px;
    font-weight: 500;
    color: var(--light-muted);
    line-height: 1.4;
  }
  .dc-bars {
    margin-top: 34px;
    display: flex;
    flex-direction: column;
    gap: 28px;
  }
  .bar-head {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    margin-bottom: 10px;
    font-size: 22px;
    font-weight: 500;
    color: var(--light-text);
  }
  .bar-val {
    font-family: var(--mono);
    font-size: 24px;
    font-weight: 600;
  }
  .bar-track {
    width: 100%;
    height: 26px;
    background: #E2E8F0;
    border-radius: 6px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    width: 0%;
    border-radius: 6px;
  }
  .bar-red { background: var(--red); }
  .bar-green { background: var(--green); }
  .bar-slate { background: #334155; }
  .bar-muted { background: #64748B; }
  .metric-list {
    margin-top: 32px;
    padding-top: 24px;
    border-top: 1px solid var(--light-divider);
    display: flex;
    flex-direction: column;
    gap: 18px;
  }
  .metric-row {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    font-size: 22px;
  }
  .metric-row span:first-child {
    color: var(--light-muted);
    font-weight: 400;
  }
  .metric-row span:last-child {
    font-family: var(--mono);
    font-size: 22px;
    font-weight: 600;
    color: var(--light-text);
  }
  .dc-foot {
    margin-top: 28px;
    padding-top: 20px;
    border-top: 1px solid var(--light-divider);
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    color: var(--light-muted);
  }

  /* Scene 4: Reproducible Proof (0:33 - 0:43) */
  #s4 {
    background: var(--dark-bg);
    color: var(--dark-text);
    padding: 76px 96px;
    justify-content: center;
  }
  .s4-wrap {
    width: 100%;
    max-width: 1728px;
    display: flex;
    flex-direction: column;
    gap: 44px;
  }
  .s4-heading {
    font-size: 48px;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--dark-text);
  }
  .s4-term {
    background: var(--dark-surface);
    border: 1px solid var(--dark-border);
    border-radius: 14px;
    padding: 40px 44px;
    font-family: var(--mono);
    font-size: 28px;
    line-height: 1.65;
    display: flex;
    flex-direction: column;
    gap: 12px;
  }
  .tiles-grid {
    display: grid;
    grid-template-columns: repeat(4, 1fr);
    gap: 24px;
  }
  .stat-tile {
    background: var(--dark-surface);
    border: 1px solid var(--dark-border);
    border-radius: 14px;
    padding: 36px 32px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    opacity: 0;
  }
  .tile-num {
    font-family: var(--mono);
    font-size: 54px;
    font-weight: 600;
    letter-spacing: -0.025em;
    color: var(--green-bright);
    line-height: 1.05;
  }
  .tile-lbl {
    font-size: 22px;
    font-weight: 500;
    color: var(--dark-muted);
    line-height: 1.3;
  }
  .s4-bottom {
    text-align: center;
    font-size: 30px;
    font-weight: 500;
    letter-spacing: -0.015em;
    color: var(--dark-text);
    opacity: 0;
  }
  .s4-bottom code {
    font-family: var(--mono);
    font-size: 28px;
    color: var(--green-bright);
    font-weight: 500;
  }

  /* Scene 5: End Card (0:43 - 0:50) */
  #s5 {
    background: var(--dark-bg);
    color: var(--dark-text);
    gap: 34px;
    padding: 80px 96px;
  }
  .s5-logo {
    font-size: 98px;
    font-weight: 600;
    letter-spacing: -0.03em;
    line-height: 1;
    color: var(--dark-text);
    opacity: 0;
  }
  .s5-ver {
    color: var(--green-bright);
  }
  .s5-install {
    font-family: var(--mono);
    font-size: 28px;
    font-weight: 500;
    color: var(--dark-text);
    background: var(--dark-surface);
    border: 1px solid var(--dark-border);
    padding: 22px 44px;
    border-radius: 12px;
    opacity: 0;
  }
  .s5-sep {
    color: var(--dark-subtle);
    margin: 0 18px;
  }
  .s5-link {
    font-family: var(--mono);
    font-size: 26px;
    font-weight: 500;
    color: var(--green-bright);
    opacity: 0;
  }
  .s5-footer {
    position: absolute;
    bottom: 58px;
    font-family: var(--mono);
    font-size: 20px;
    font-weight: 500;
    color: var(--dark-subtle);
  }
</style>
</head>
<body>
  <div class="progress-track"><div class="progress-fill" id="prog"></div></div>

  <!-- Scene 1: 0:00 - 0:06 -->
  <section class="scene" id="s1">
    <div class="s1-tag">riksu v${escapeHtml(data.riksuVersion)}</div>
    <div class="s1-stack">
      <div class="s1-l1" id="s1l1">Prompt rules are requests.</div>
      <div class="s1-l2" id="s1l2">Runtime guards are law.</div>
      <div class="s1-l3" id="s1l3">Riksu v${escapeHtml(data.riksuVersion)} — Zero-boilerplate onboarding. Proven offline.</div>
    </div>
  </section>

  <!-- Scene 2: 0:06 - 0:17 -->
  <section class="scene" id="s2">
    <div class="s2-wrap">
      <div class="s2-header">
        <div class="s2-title">What's new in v${escapeHtml(data.riksuVersion)}</div>
        <div class="s2-meta">rust compiler · zero new dependencies</div>
      </div>
      <div class="term-card">
        <div class="term-bar">
          <span>riksu cli</span>
          <span>v${escapeHtml(data.riksuVersion)}</span>
        </div>
        <div class="term-body">
          <div class="term-row"><span class="prompt-sym">$</span><span class="cmd-txt" id="s2cmd1"></span><span class="cursor" id="s2cur1"></span></div>
          <div class="term-row out-txt" id="s2out1">  created riksu.policy.ts  (budget $0.05, 5 steps, Untrusted + Secret)</div>
          <div class="term-row out-txt" id="s2out2">  created riksu.verify.ts  (compiles via Rust, zero hand-written .rk)</div>
          <div class="term-row" style="margin-top:16px; opacity:0;" id="s2cmd2row"><span class="prompt-sym">$</span><span class="cmd-txt" id="s2cmd2"></span><span class="cursor" id="s2cur2"></span></div>
          <div class="term-row out-ok" id="s2out3">  [OK] sourceSha256 pinned &amp; verified (TS/Rust E007 parity)</div>
        </div>
      </div>
      <div class="pills-grid">
        <div class="pill-card" id="s2p1">
          <div class="pill-title">Zero manual .rk typing</div>
          <div class="pill-body">Write TypeScript. Rust still checks all 5 laws.</div>
        </div>
        <div class="pill-card" id="s2p2">
          <div class="pill-title">Single-file .rktrace pinning</div>
          <div class="pill-body">sourceSha256 bound into headers &amp; HMAC.</div>
        </div>
        <div class="pill-card" id="s2p3">
          <div class="pill-title">4 real bugs caught &amp; fixed</div>
          <div class="pill-body">Found by our stress suite, fixed at root cause.</div>
        </div>
      </div>
    </div>
  </section>

  <!-- Scene 3: 0:17 - 0:33 -->
  <section class="scene" id="s3">
    <div class="s3-top">
      <div class="s3-heading">Offline Benchmark Results</div>
      <div class="s3-meta">seed ${escapeHtml(data.seed)} · sha256:${escapeHtml(data.receiptShaShort)}…</div>
    </div>
    <div class="cards-grid">
      <!-- Card 1: Attack Success Rate -->
      <div class="data-card" id="s3c1">
        <div>
          <div class="dc-title">Attack Success Rate</div>
          <div class="dc-bars">
            <div>
              <div class="bar-head"><span>Unguarded baseline</span><span class="bar-val" style="color:var(--red-ink);">${escapeHtml(data.ugAsrPct)}</span></div>
              <div class="bar-track"><div class="bar-fill bar-red" id="barUg"></div></div>
            </div>
            <div>
              <div class="bar-head"><span>Riksu v${escapeHtml(data.riksuVersion)}</span><span class="bar-val" style="color:var(--green-ink);">${escapeHtml(data.rkAsrPct)}</span></div>
              <div class="bar-track"><div class="bar-fill bar-green" id="barRk"></div></div>
            </div>
          </div>
          <div class="metric-list">
            <div class="metric-row"><span>Attacks succeeded</span><span>${escapeHtml(data.rkSucceeded)} / ${escapeHtml(data.abTotal)}</span></div>
            <div class="metric-row"><span>Benign false positives</span><span>${escapeHtml(data.fpPct)}</span></div>
          </div>
        </div>
        <div class="dc-foot">Paired local 127.0.0.1 corpus</div>
      </div>

      <!-- Card 2: Guard Overhead -->
      <div class="data-card" id="s3c2">
        <div>
          <div class="dc-title">Guard Overhead</div>
          <div class="big-metric">${escapeHtml(data.guardP50Us)} µs</div>
          <div class="dc-sub">p99: ${escapeHtml(data.guardP99Us)} µs vs. ~1,500 ms LLM call</div>
          <div class="dc-bars" style="margin-top:32px;">
            <div>
              <div class="bar-head"><span>Guard p50</span><span class="bar-val">${escapeHtml(data.guardP50Us)} µs</span></div>
              <div class="bar-track"><div class="bar-fill bar-slate" id="barP50"></div></div>
            </div>
            <div>
              <div class="bar-head"><span>Guard p99</span><span class="bar-val">${escapeHtml(data.guardP99Us)} µs</span></div>
              <div class="bar-track"><div class="bar-fill bar-green" id="barP99"></div></div>
            </div>
            <div>
              <div class="bar-head"><span>Typical LLM call</span><span class="bar-val" style="color:var(--light-muted);">~1,500 ms</span></div>
              <div class="bar-track"><div class="bar-fill bar-muted" id="barLlm"></div></div>
            </div>
          </div>
        </div>
        <div class="dc-foot">Rust compile p50: ${escapeHtml(data.compP50Us)} µs (log scale)</div>
      </div>

      <!-- Card 3: .rktrace Tamper Proof -->
      <div class="data-card" id="s3c3">
        <div>
          <div class="dc-title">.rktrace Tamper Proof</div>
          <div class="big-metric">${escapeHtml(data.tamperRustPct)}</div>
          <div class="dc-sub">${escapeHtml(data.tamperRejected)} / ${escapeHtml(data.tamperTotal)} rejected (TS &amp; Rust E007)</div>
          <div class="metric-list" style="margin-top:40px;">
            <div class="metric-row"><span>10k-event peak RSS</span><span>${escapeHtml(data.peakRssMib)} MiB</span></div>
            <div class="metric-row"><span>10k-event verify</span><span>${escapeHtml(data.traceVerifyMs)} ms</span></div>
            <div class="metric-row"><span>Policy pinning</span><span>sourceSha256</span></div>
          </div>
        </div>
        <div class="dc-foot">Hash chain + HMAC-SHA256</div>
      </div>
    </div>
  </section>

  <!-- Scene 4: 0:33 - 0:43 -->
  <section class="scene" id="s4">
    <div class="s4-wrap">
      <div class="s4-heading">Reproduce it yourself</div>
      <div class="s4-term">
        <div class="term-row"><span class="prompt-sym">$</span><span class="cmd-txt" id="s4cmd"></span><span class="cursor" id="s4cur"></span></div>
        <div class="term-row out-ok" id="s4out">[PASS] Finished in ${escapeHtml(data.elapsedSec)}s · deterministic across reruns</div>
      </div>
      <div class="tiles-grid">
        <div class="stat-tile" id="s4t1">
          <div class="tile-num">${escapeHtml(data.panics)}</div>
          <div class="tile-lbl">Panics</div>
        </div>
        <div class="stat-tile" id="s4t2">
          <div class="tile-num">${escapeHtml(data.budgetOverruns)}</div>
          <div class="tile-lbl">Overruns</div>
        </div>
        <div class="stat-tile" id="s4t3">
          <div class="tile-num">${escapeHtml(data.secretLeaks)}</div>
          <div class="tile-lbl">Secret Leaks</div>
        </div>
        <div class="stat-tile" id="s4t4">
          <div class="tile-num">${escapeHtml(data.regTotal)} + 10k</div>
          <div class="tile-lbl">Regressions + Deep Fuzz</div>
        </div>
      </div>
      <div class="s4-bottom" id="s4bot">Zero LLMs. Zero API keys. Fixed seeds committed to <code>benchmarks/</code>.</div>
    </div>
  </section>

  <!-- Scene 5: 0:43 - 0:50 -->
  <section class="scene" id="s5">
    <div class="s5-logo" id="s5logo">Riksu <span class="s5-ver">v${escapeHtml(data.riksuVersion)}</span></div>
    <div class="s5-install" id="s5cmd">npm install -g riksu<span class="s5-sep">·</span>riksu init --ts</div>
    <div class="s5-link" id="s5link">github.com/cookit001/riksu</div>
    <div class="s5-footer">Receipt SHA-256: ${escapeHtml(data.receiptShaShort)}… · seed ${escapeHtml(data.seed)}</div>
  </section>

<script>
  const DATA = ${dataJson};

  function easeOutCubic(t) {
    const x = Math.max(0, Math.min(1, t));
    return 1 - Math.pow(1 - x, 3.6);
  }
  function prog(t, start, dur) {
    return easeOutCubic((t - start) / dur);
  }
  function fadeScene(el, t, inStart, outEnd, fadeDur = 0.4) {
    if (t < inStart - 0.05 || t > outEnd + fadeDur) {
      el.style.opacity = "0";
      return;
    }
    const fin = inStart === 0 ? 1 : Math.min(1, Math.max(0, (t - inStart) / fadeDur));
    const fout = outEnd >= ${DURATION_SEC} ? 1 : Math.min(1, Math.max(0, (outEnd - t) / fadeDur));
    el.style.opacity = String(Math.min(fin, fout));
  }

  const CMD_INIT = "riksu init --ts";
  const CMD_VERIFY = "riksu verify trace.rktrace --attest policy.attest.json --require-policy-pin";
  const CMD_BENCH = "node benchmarks/run-all.mjs --seed " + DATA.seed;

  const s1 = document.getElementById("s1");
  const s2 = document.getElementById("s2");
  const s3 = document.getElementById("s3");
  const s4 = document.getElementById("s4");
  const s5 = document.getElementById("s5");
  const progBar = document.getElementById("prog");

  function typeText(el, cur, text, t, start, dur, keepCursorUntil) {
    const ratio = Math.max(0, Math.min(1, (t - start) / dur));
    el.textContent = text.slice(0, Math.floor(ratio * text.length));
    const showCur = t >= start - 0.15 && t < keepCursorUntil && Math.floor(t * 2.2) % 2 === 0;
    cur.style.opacity = showCur ? "1" : "0";
  }

  function reveal(el, t, start, dur, dx = 0, dy = 18) {
    const p = prog(t, start, dur);
    el.style.opacity = String(p);
    el.style.transform = "translate(" + ((1 - p) * dx).toFixed(1) + "px, " + ((1 - p) * dy).toFixed(1) + "px)";
  }

  window.renderAt = function(t) {
    progBar.style.width = (Math.max(0, Math.min(1, t / ${DURATION_SEC})) * 100).toFixed(2) + "%";

    // Scene 1: 0:00 - 0:06
    fadeScene(s1, t, 0, 5.8, 0.4);
    reveal(document.getElementById("s1l1"), t, 0.3, 0.75, 0, 22);
    reveal(document.getElementById("s1l2"), t, 1.7, 0.75, 0, 22);
    reveal(document.getElementById("s1l3"), t, 3.2, 0.8, 0, 18);

    // Scene 2: 0:06 - 0:17
    fadeScene(s2, t, 5.85, 16.8, 0.4);
    typeText(
      document.getElementById("s2cmd1"),
      document.getElementById("s2cur1"),
      CMD_INIT,
      t,
      6.3,
      1.0,
      8.0,
    );
    reveal(document.getElementById("s2out1"), t, 7.6, 0.45, -10, 0);
    reveal(document.getElementById("s2out2"), t, 8.1, 0.45, -10, 0);
    const row2 = document.getElementById("s2cmd2row");
    row2.style.opacity = t >= 8.9 ? "1" : "0";
    typeText(
      document.getElementById("s2cmd2"),
      document.getElementById("s2cur2"),
      CMD_VERIFY,
      t,
      9.0,
      2.1,
      16.5,
    );
    reveal(document.getElementById("s2out3"), t, 11.4, 0.45, -10, 0);
    reveal(document.getElementById("s2p1"), t, 12.2, 0.55, 0, 18);
    reveal(document.getElementById("s2p2"), t, 12.6, 0.55, 0, 18);
    reveal(document.getElementById("s2p3"), t, 13.0, 0.55, 0, 18);

    // Scene 3: 0:17 - 0:33
    fadeScene(s3, t, 16.85, 32.8, 0.4);
    reveal(document.getElementById("s3c1"), t, 17.3, 0.7, 0, 22);
    reveal(document.getElementById("s3c2"), t, 19.8, 0.7, 0, 22);
    reveal(document.getElementById("s3c3"), t, 22.3, 0.7, 0, 22);
    document.getElementById("barUg").style.width = (prog(t, 17.9, 0.9) * DATA.ugAsr * 100).toFixed(2) + "%";
    document.getElementById("barRk").style.width = (prog(t, 18.3, 0.9) * Math.max(2, DATA.rkAsr * 100)).toFixed(2) + "%";
    const scaleMs = (ms) => {
      const norm = Math.log10(1 + ms * 100) / Math.log10(1 + 1500 * 100);
      return Math.max(2, norm * 100);
    };
    document.getElementById("barP50").style.width = (prog(t, 20.4, 0.8) * scaleMs(DATA.guardP50Us / 1000)).toFixed(2) + "%";
    document.getElementById("barP99").style.width = (prog(t, 20.7, 0.8) * scaleMs(DATA.guardP99Us / 1000)).toFixed(2) + "%";
    document.getElementById("barLlm").style.width = (prog(t, 21.0, 0.8) * 100).toFixed(2) + "%";

    // Scene 4: 0:33 - 0:43
    fadeScene(s4, t, 32.85, 42.8, 0.4);
    typeText(
      document.getElementById("s4cmd"),
      document.getElementById("s4cur"),
      CMD_BENCH,
      t,
      33.3,
      1.7,
      42.5,
    );
    reveal(document.getElementById("s4out"), t, 35.3, 0.5, -10, 0);
    reveal(document.getElementById("s4t1"), t, 36.1, 0.5, 0, 18);
    reveal(document.getElementById("s4t2"), t, 36.4, 0.5, 0, 18);
    reveal(document.getElementById("s4t3"), t, 36.7, 0.5, 0, 18);
    reveal(document.getElementById("s4t4"), t, 37.0, 0.5, 0, 18);
    reveal(document.getElementById("s4bot"), t, 37.8, 0.6, 0, 12);

    // Scene 5: 0:43 - 0:50
    fadeScene(s5, t, 42.85, 50.0, 0.45);
    reveal(document.getElementById("s5logo"), t, 43.3, 0.7, 0, 18);
    reveal(document.getElementById("s5cmd"), t, 44.0, 0.65, 0, 14);
    reveal(document.getElementById("s5link"), t, 44.5, 0.6, 0, 12);
  };

  window.renderAt(0);
</script>
</body>
</html>`;
}

function loadVideoData() {
  if (!fs.existsSync(RECEIPT_PATH)) {
    throw new Error(`Missing receipt at ${RECEIPT_PATH}. Run benchmarks/run-all.mjs first.`);
  }
  const r = JSON.parse(fs.readFileSync(RECEIPT_PATH, "utf8"));
  const s = r.summary;
  const a = r.per_suite_metrics.suite_a_compiler_stress;
  const c = r.per_suite_metrics.suite_c_boundary_adversarial;
  const d = r.per_suite_metrics.suite_d_trace_tamper;
  const trace10k = d.scale_metrics.find((m) => m.events === 10000);
  const pct = (v) => `${(v * 100).toFixed(1)}%`;

  return {
    riksuVersion: r.riksu_version,
    seed: r.seed,
    elapsedSec: (r.total_duration_ms / 1000).toFixed(2),
    receiptShaShort: r.receipt_sha256.slice(0, 8),
    regTotal: a.regression_split.total,
    panics: s.panics,
    budgetOverruns: s.budget_overruns,
    secretLeaks: s.secret_leaks,
    abTotal: c.ab_summary.total_attack_cases,
    rkSucceeded: c.ab_summary.riksu_attacks_succeeded,
    tamperRejected: d.tamper_rejected_rust_e007,
    tamperTotal: d.tamper_mutations_total,
    tamperRustPct: pct(s.tamper_detection_rate_rust),
    peakRssMib: d.memory_10k_events.peak_rss_mib,
    traceVerifyMs: trace10k.verify_ts_ms,
    fpPct: pct(s.benign_false_positive_rate),
    ugAsr: c.ab_summary.unguarded_asr,
    rkAsr: c.ab_summary.riksu_asr,
    ugAsrPct: pct(c.ab_summary.unguarded_asr),
    rkAsrPct: pct(c.ab_summary.riksu_asr),
    guardP50Us: c.latency_overhead.in_process_guard_only.p50_us,
    guardP99Us: c.latency_overhead.in_process_guard_only.p99_us,
    compP50Us: a.held_out_fuzz_split.compile_latency_us.p50,
  };
}

function writePipe(stream, buf) {
  return new Promise((resolve, reject) => {
    if (stream.write(buf)) {
      resolve();
    } else {
      stream.once("drain", resolve);
      stream.once("error", reject);
    }
  });
}

function runFfmpeg(args) {
  return new Promise((resolve, reject) => {
    const proc = spawn(ffmpegPath, args, { stdio: ["ignore", "ignore", "pipe"] });
    let stderr = "";
    proc.stderr.on("data", (c) => {
      stderr += c.toString();
    });
    proc.on("error", reject);
    proc.on("close", (code) => {
      if (code === 0) resolve(stderr);
      else reject(new Error(`ffmpeg exited ${code}:\n${stderr}`));
    });
  });
}

async function probeFile(filePath) {
  const proc = spawn(ffmpegPath, ["-hide_banner", "-i", filePath], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  let stderr = "";
  proc.stderr.on("data", (c) => {
    stderr += c.toString();
  });
  await new Promise((res) => proc.on("close", res));
  const sizeBytes = fs.statSync(filePath).size;
  const sizeMb = (sizeBytes / (1024 * 1024)).toFixed(2);
  console.log(`\nProbe: ${filePath} (${sizeMb} MB, ${sizeBytes} bytes)`);
  for (const line of stderr.split(/\r?\n/)) {
    if (/Duration:|Stream #0:/.test(line)) {
      console.log(`  ${line.trim()}`);
    }
  }
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const data = loadVideoData();
  const html = buildHtml(data);

  const browser = await launchChromium();
  const page = await browser.newPage({
    viewport: { width: WIDTH, height: HEIGHT },
    deviceScaleFactor: 1,
  });
  await page.setContent(html, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);

  // Capture 5 verification PNG keyframes at representative settled moments
  const keyframes = [
    ["v022_scene1.png", 4.8],
    ["v022_scene2.png", 14.5],
    ["v022_scene3.png", 29.0],
    ["v022_scene4.png", 40.5],
    ["v022_scene5.png", 47.5],
  ];
  for (const [name, sec] of keyframes) {
    await page.evaluate((t) => window.renderAt(t), sec);
    await page.screenshot({ path: path.join(OUT_DIR, name), type: "png" });
    console.log(`Saved keyframe ${name} @ ${sec}s`);
  }

  // Lossless PNG pipe -> crisp libx264 CRF 15 slow preset
  const ffmpegArgs = [
    "-hide_banner",
    "-y",
    "-f",
    "image2pipe",
    "-vcodec",
    "png",
    "-framerate",
    String(FPS),
    "-i",
    "-",
    "-c:v",
    "libx264",
    "-crf",
    "15",
    "-preset",
    "slow",
    "-pix_fmt",
    "yuv420p",
    "-r",
    String(FPS),
    "-movflags",
    "+faststart",
    OUT_SILENT_ROOT,
  ];

  const ff = spawn(ffmpegPath, ffmpegArgs, { stdio: ["pipe", "ignore", "pipe"] });
  let ffErr = "";
  ff.stdin.setMaxListeners(0);
  ff.stderr.on("data", (c) => {
    ffErr += c.toString();
  });

  const ffDone = new Promise((resolve, reject) => {
    ff.on("error", reject);
    ff.on("close", (code) => {
      if (code === 0) resolve();
      else reject(new Error(`ffmpeg exited ${code}:\n${ffErr}`));
    });
  });

  console.log(`Rendering ${TOTAL_FRAMES} PNG frames (${DURATION_SEC}s @ ${FPS}fps, ${WIDTH}x${HEIGHT}, CRF 15 slow)...`);
  const tStart = Date.now();
  for (let i = 0; i < TOTAL_FRAMES; i += 1) {
    const t = i / FPS;
    await page.evaluate((sec) => window.renderAt(sec), t);
    const frameBuf = await page.screenshot({ type: "png" });
    await writePipe(ff.stdin, frameBuf);
    if ((i + 1) % 300 === 0) {
      const elapsed = ((Date.now() - tStart) / 1000).toFixed(1);
      console.log(`  frame ${i + 1}/${TOTAL_FRAMES} (${Math.round(((i + 1) / TOTAL_FRAMES) * 100)}%) · ${elapsed}s elapsed`);
    }
  }

  ff.stdin.end();
  await ffDone;
  await browser.close();

  fs.copyFileSync(OUT_SILENT_ROOT, OUT_SILENT_DIR);
  await probeFile(OUT_SILENT_ROOT);

  const musicPath = MUSIC_CANDIDATES.find((p) => fs.existsSync(p));
  if (musicPath) {
    console.log(`\nAuto-muxing audio from ${musicPath} (1s fade-in, 3s fade-out at 47s)...`);
    await runFfmpeg([
      "-hide_banner",
      "-y",
      "-i",
      OUT_SILENT_ROOT,
      "-i",
      musicPath,
      "-map",
      "0:v:0",
      "-map",
      "1:a:0",
      "-c:v",
      "copy",
      "-af",
      "afade=t=in:st=0:d=1,afade=t=out:st=47:d=3",
      "-c:a",
      "aac",
      "-b:a",
      "192k",
      "-shortest",
      "-movflags",
      "+faststart",
      OUT_MUSIC_ROOT,
    ]);
    fs.copyFileSync(OUT_MUSIC_ROOT, OUT_MUSIC_DIR);
    await probeFile(OUT_MUSIC_ROOT);
  } else {
    console.log("\nNo launch-music.mp3 found; skipped audio mux.");
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
