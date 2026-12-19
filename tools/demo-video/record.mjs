import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import ffmpegInstaller from "@ffmpeg-installer/ffmpeg";
import { chromium } from "playwright";

const ffmpegPath = ffmpegInstaller.path;

function findCachedChromiumExecutable() {
  const localAppData = process.env.LOCALAPPDATA;
  if (!localAppData) return null;
  const cacheDir = path.join(localAppData, "ms-playwright");
  if (!fs.existsSync(cacheDir)) return null;

  const entries = fs
    .readdirSync(cacheDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && /^chromium-\d+$/.test(d.name))
    .map((d) => ({
      name: d.name,
      rev: Number(d.name.slice("chromium-".length)),
    }))
    .sort((a, b) => b.rev - a.rev);

  for (const entry of entries) {
    for (const rel of [
      path.join("chrome-win64", "chrome.exe"),
      path.join("chrome-win", "chrome.exe"),
      path.join("chrome-linux", "chrome"),
    ]) {
      const candidate = path.join(cacheDir, entry.name, rel);
      if (fs.existsSync(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

async function launchChromium() {
  try {
    return await chromium.launch({ headless: true });
  } catch (err) {
    const fallback = findCachedChromiumExecutable();
    if (!fallback) {
      throw err;
    }
    console.log(`Using cached Chromium binary: ${fallback}`);
    return await chromium.launch({ headless: true, executablePath: fallback });
  }
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const DIST_DIR = path.join(REPO_ROOT, "playground", "dist");
const OUT_DIR = path.join(__dirname, "out");

const VIEWPORT = { width: 1280, height: 720 };

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".wasm": "application/wasm",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".woff2": "font/woff2",
  ".ico": "image/x-icon",
};

function parseArgs(argv) {
  const args = {
    mode: "captions", // "captions" | "raw" | "verify"
    url: null,
  };
  for (const arg of argv) {
    if (arg === "--raw") {
      args.mode = "raw";
    } else if (arg === "--captions") {
      args.mode = "captions";
    } else if (arg === "--verify-only") {
      args.mode = "verify";
    } else if (arg.startsWith("--url=")) {
      args.url = arg.slice("--url=".length).trim();
    } else {
      throw new Error(`Unknown CLI flag: ${arg}`);
    }
  }
  return args;
}

function startStaticServer(rootDir, mountPrefix = "/riksu/") {
  if (!fs.existsSync(path.join(rootDir, "index.html"))) {
    throw new Error(`Built playground not found at ${rootDir}. Run "npm run build" in playground/.`);
  }

  const resolvedRoot = path.resolve(rootDir);

  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      try {
        const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
        let pathname = decodeURIComponent(reqUrl.pathname);

        if (pathname === "/" || pathname === mountPrefix.replace(/\/$/, "")) {
          res.writeHead(302, { Location: mountPrefix + reqUrl.search });
          res.end();
          return;
        }

        if (!pathname.startsWith(mountPrefix)) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Not found");
          return;
        }

        let rel = pathname.slice(mountPrefix.length);
        if (rel === "" || rel.endsWith("/")) {
          rel += "index.html";
        }

        const candidate = path.resolve(resolvedRoot, rel);
        if (
          candidate !== resolvedRoot &&
          !candidate.startsWith(resolvedRoot + path.sep)
        ) {
          res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Forbidden");
          return;
        }

        if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Not found");
          return;
        }

        const ext = path.extname(candidate).toLowerCase();
        const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
        res.writeHead(200, {
          "Content-Type": contentType,
          "Cache-Control": "no-store",
        });
        fs.createReadStream(candidate).pipe(res);
      } catch (err) {
        res.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
        res.end(err instanceof Error ? err.message : "Internal server error");
      }
    });

    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind ephemeral port"));
        return;
      }
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}${mountPrefix}`,
      });
    });
  });
}

function runFfmpeg(args) {
  if (!ffmpegPath) {
    throw new Error("@ffmpeg-installer/ffmpeg binary path is unavailable.");
  }
  return new Promise((resolve, reject) => {
    const proc = spawn(ffmpegPath, args, { stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    proc.stdout.on("data", (chunk) => {
      stdout += chunk.toString();
    });
    proc.stderr.on("data", (chunk) => {
      stderr += chunk.toString();
    });
    proc.on("error", reject);
    proc.on("close", (code) => {
      resolve({ code, stdout, stderr });
    });
  });
}

async function probeMedia(filePath) {
  const { stderr } = await runFfmpeg(["-hide_banner", "-i", filePath]);
  const durMatch = stderr.match(/Duration:\s*(\d+):(\d+):(\d+(?:\.\d+)?)/);
  let durationSec = 0;
  if (durMatch) {
    durationSec =
      Number(durMatch[1]) * 3600 +
      Number(durMatch[2]) * 60 +
      Number(durMatch[3]);
  }
  const videoMatch = stderr.match(/Stream #0:\d+.*?Video:\s*([a-zA-Z0-9_]+)(?:.*?\(([a-zA-Z0-9_]+)\))?.*?(\d{2,5}x\d{2,5})/);
  const pixFmtMatch = stderr.match(/Video:\s*[^,]+,\s*([a-zA-Z0-9_]+)/);
  const resMatch = stderr.match(/,\s*(\d{3,5}x\d{3,5})(?:\s|,|\[)/);
  const sizeBytes = fs.existsSync(filePath) ? fs.statSync(filePath).size : 0;
  return {
    durationSec,
    codec: videoMatch?.[1] ?? "unknown",
    pixFmt: pixFmtMatch?.[1] ?? "unknown",
    resolution: resMatch?.[1] ?? videoMatch?.[3] ?? "unknown",
    sizeBytes,
    rawStderr: stderr,
  };
}

function formatBytes(bytes) {
  if (bytes >= 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB (${bytes.toLocaleString()} bytes)`;
  }
  return `${(bytes / 1024).toFixed(1)} KB (${bytes.toLocaleString()} bytes)`;
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForE401(page) {
  await page.waitForSelector(".diag-card .diag-code", { timeout: 20000 });
  await page.waitForFunction(
    () =>
      Array.from(document.querySelectorAll(".diag-card .diag-code")).some(
        (el) => el.textContent?.trim() === "E401",
      ),
    null,
    { timeout: 20000 },
  );
  await page.evaluate(async () => {
    if (document.fonts && document.fonts.ready) {
      await document.fonts.ready;
    }
  });
}

async function buildOverlayInitScript(enableCaptions) {
  return ({ captionsEnabled }) => {
    const style = document.createElement("style");
    style.id = "demo-engine-style";
    style.textContent = `
      html, body {
        overflow: hidden !important;
        background: #070a0f !important;
      }

      #app {
        transform-origin: 0 0;
        will-change: transform;
        transition: transform 340ms cubic-bezier(0.22, 1, 0.36, 1);
      }

      #demo-overlay-root {
        position: fixed;
        inset: 0;
        pointer-events: none;
        z-index: 2147483647;
        overflow: hidden;
      }

      /* Custom smooth cursor */
      #demo-cursor {
        position: fixed;
        left: 0;
        top: 0;
        width: 28px;
        height: 28px;
        transform: translate3d(-100px, -100px, 0);
        filter: drop-shadow(0 3px 6px rgba(0, 0, 0, 0.72));
        z-index: 20;
      }

      /* Click ripple */
      .demo-ripple {
        position: fixed;
        width: 18px;
        height: 18px;
        margin-left: -9px;
        margin-top: -9px;
        border-radius: 999px;
        border: 3px solid #38bdf8;
        background: rgba(56, 189, 248, 0.25);
        box-shadow: 0 0 18px rgba(56, 189, 248, 0.65);
        transform: scale(0.4);
        opacity: 1;
        animation: demoRippleAnim 440ms cubic-bezier(0.16, 1, 0.3, 1) forwards;
        z-index: 15;
      }

      @keyframes demoRippleAnim {
        0% {
          transform: scale(0.4);
          opacity: 0.95;
        }
        100% {
          transform: scale(2.8);
          opacity: 0;
        }
      }

      /* Active card spotlight ring */
      .demo-spotlight-err {
        position: relative;
        z-index: 3;
        box-shadow: 0 0 0 3px #FF453A, 0 0 34px rgba(255, 69, 58, 0.45) !important;
        transition: box-shadow 220ms ease !important;
      }

      .demo-spotlight-ok {
        position: relative;
        z-index: 3;
        box-shadow: 0 0 0 3px #30D158, 0 0 34px rgba(48, 209, 88, 0.42) !important;
        transition: box-shadow 220ms ease !important;
      }

      .demo-spotlight-accent {
        position: relative;
        z-index: 3;
        box-shadow: 0 0 0 3px #FFD60A, 0 0 34px rgba(255, 214, 10, 0.38) !important;
        transition: box-shadow 220ms ease !important;
      }

      /* Hormozi lower-third captions */
      #demo-caption-wrap {
        position: fixed;
        left: 0;
        right: 0;
        bottom: 14px;
        display: flex;
        justify-content: center;
        align-items: center;
        padding: 0 28px;
        z-index: 10;
      }

      #demo-caption {
        font-family: "Arial Black", "Segoe UI Black", Impact, "Helvetica Neue", system-ui, sans-serif;
        font-weight: 900;
        font-size: 34px;
        line-height: 1.04;
        letter-spacing: 0.02em;
        text-transform: uppercase;
        text-align: center;
        color: #FFFFFF;
        max-width: 1180px;
        -webkit-text-stroke: 2.2px #05070b;
        paint-order: stroke fill;
        text-shadow:
          0 3px 0 #05070b,
          0 6px 0 rgba(5, 7, 11, 0.65),
          0 10px 24px rgba(0, 0, 0, 0.9);
        opacity: 0;
        transform: scale(0.86) translateY(8px);
      }

      /* Extra scroll headroom inside Tier panes so cards sit comfortably above lower-third captions */
      .tier-output-body {
        padding-bottom: 190px !important;
      }

      #demo-caption.visible {
        animation: hormoziPop 115ms cubic-bezier(0.18, 0.89, 0.32, 1.28) forwards;
      }

      #demo-caption .w-red {
        color: #FF453A;
      }

      #demo-caption .w-green {
        color: #30D158;
      }

      #demo-caption .w-yellow {
        color: #FFD60A;
      }

      @keyframes hormoziPop {
        0% {
          transform: scale(0.86) translateY(8px);
          opacity: 0;
        }
        65% {
          transform: scale(1.03) translateY(-1px);
          opacity: 1;
        }
        100% {
          transform: scale(1) translateY(0);
          opacity: 1;
        }
      }

      /* End card */
      #demo-endcard {
        position: fixed;
        inset: 0;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 20px;
        background: radial-gradient(circle at 50% 42%, rgba(14, 165, 233, 0.16), rgba(7, 10, 15, 0.95) 62%), rgba(7, 10, 15, 0.94);
        backdrop-filter: blur(12px);
        -webkit-backdrop-filter: blur(12px);
        opacity: 0;
        transition: opacity 240ms ease;
        z-index: 30;
        text-align: center;
        padding: 40px;
      }

      #demo-endcard.visible {
        opacity: 1;
      }

      .ec-eyebrow {
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 16px;
        font-weight: 700;
        letter-spacing: 0.12em;
        text-transform: uppercase;
        color: #38bdf8;
        background: rgba(56, 189, 248, 0.12);
        border: 1px solid rgba(56, 189, 248, 0.35);
        border-radius: 999px;
        padding: 8px 20px;
      }

      .ec-headline {
        font-family: "Arial Black", "Segoe UI Black", Impact, system-ui, sans-serif;
        font-size: 58px;
        font-weight: 900;
        line-height: 1.08;
        letter-spacing: -0.01em;
        text-transform: uppercase;
        color: #f8fafc;
        margin: 0;
        text-shadow: 0 6px 28px rgba(0, 0, 0, 0.75);
      }

      .ec-headline .ec-yellow {
        color: #FFD60A;
      }

      .ec-headline .ec-green {
        color: #30D158;
      }

      .ec-subline {
        font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        font-size: 26px;
        font-weight: 600;
        color: #cbd5e1;
        margin: 0;
      }

      .ec-subline strong {
        color: #38bdf8;
        font-weight: 700;
      }

      .ec-pill {
        margin-top: 8px;
        font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
        font-size: 28px;
        font-weight: 700;
        color: #f8fafc;
        background: #0d121a;
        border: 2px solid #38bdf8;
        border-radius: 14px;
        padding: 16px 34px;
        box-shadow: 0 0 36px rgba(56, 189, 248, 0.25), 0 12px 30px rgba(0, 0, 0, 0.55);
      }

      .ec-pill span {
        color: #30D158;
      }
    `;

    const mount = () => {
      if (!document.head.querySelector("#demo-engine-style")) {
        document.head.appendChild(style);
      }
      if (document.body.querySelector("#demo-overlay-root")) {
        return;
      }

      const root = document.createElement("div");
      root.id = "demo-overlay-root";

      // Custom pointer SVG
      const cursor = document.createElement("div");
      cursor.id = "demo-cursor";
      cursor.innerHTML = `<svg width="26" height="26" viewBox="0 0 24 24" fill="none">
        <path d="M4 2L20 12.2L12.3 13.7L9.2 21L4 2Z" fill="#f8fafc" stroke="#05070b" stroke-width="2" stroke-linejoin="round"/>
      </svg>`;
      root.appendChild(cursor);

      if (captionsEnabled) {
        const capWrap = document.createElement("div");
        capWrap.id = "demo-caption-wrap";
        const cap = document.createElement("div");
        cap.id = "demo-caption";
        capWrap.appendChild(cap);
        root.appendChild(capWrap);

        const endcard = document.createElement("div");
        endcard.id = "demo-endcard";
        endcard.innerHTML = `
          <div class="ec-eyebrow">Riksu v0.1.5 · 5 Compile-Time Security Laws</div>
          <h1 class="ec-headline"><span class="ec-yellow">402 KB</span> Rust WASM.<br/><span class="ec-green">Zero Backend.</span></h1>
          <p class="ec-subline">Try it in 1 click → <strong>cookit001.github.io/riksu</strong></p>
          <div class="ec-pill"><span>$</span> npx riksu init .</div>
        `;
        root.appendChild(endcard);
      }

      document.body.appendChild(root);

      document.addEventListener(
        "mousemove",
        (e) => {
          cursor.style.transform = `translate3d(${e.clientX - 3}px, ${e.clientY - 2}px, 0)`;
        },
        { passive: true, capture: true },
      );

      document.addEventListener(
        "mousedown",
        (e) => {
          const ripple = document.createElement("div");
          ripple.className = "demo-ripple";
          ripple.style.left = `${e.clientX}px`;
          ripple.style.top = `${e.clientY}px`;
          root.appendChild(ripple);
          window.setTimeout(() => ripple.remove(), 460);
        },
        { passive: true, capture: true },
      );
    };

    if (document.body) {
      mount();
    } else {
      document.addEventListener("DOMContentLoaded", mount, { once: true });
    }

    let activeSpotlightEl = null;

    window.__demo = {
      setCaption(tokens) {
        const cap = document.getElementById("demo-caption");
        if (!cap) return;
        cap.classList.remove("visible");
        void cap.offsetWidth;
        if (!tokens || tokens.length === 0) {
          cap.innerHTML = "";
          return;
        }
        const esc = (s) =>
          s
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;");
        cap.innerHTML = tokens
          .map((t) => {
            if (typeof t === "string") return esc(t);
            const cls =
              t.tone === "red"
                ? "w-red"
                : t.tone === "green"
                  ? "w-green"
                  : t.tone === "yellow"
                    ? "w-yellow"
                    : "";
            return cls ? `<span class="${cls}">${esc(t.text)}</span>` : esc(t.text);
          })
          .join(" ");
        cap.classList.add("visible");
      },

      punchZoom(selector, scale = 1.15, tone = "accent") {
        const app = document.getElementById("app");
        const target = document.querySelector(selector);
        if (!app || !target) return false;

        if (activeSpotlightEl) {
          activeSpotlightEl.classList.remove(
            "demo-spotlight-err",
            "demo-spotlight-ok",
            "demo-spotlight-accent",
          );
          activeSpotlightEl = null;
        }

        // Measure cleanly with zoom reset
        const prevTransition = app.style.transition;
        app.style.transition = "none";
        app.style.transform = "translate(0px, 0px) scale(1)";
        const rect = target.getBoundingClientRect();
        app.style.transition = prevTransition;
        void app.offsetWidth;

        const vw = window.innerWidth;
        const vh = window.innerHeight;
        const centerX = rect.left + rect.width / 2;
        const centerY = rect.top + rect.height / 2;

        // Place target comfortably above center so lower-third captions stay completely clear
        const anchorX = Math.max(vw * 0.42, Math.min(vw * 0.66, centerX));
        const anchorY = Math.min(vh * 0.36, Math.max(vh * 0.28, 225));

        let tx = anchorX - centerX * scale;
        let ty = anchorY - centerY * scale;

        // Clamp strictly so zero black void or edge clipping appears
        const minTx = vw * (1 - scale);
        const minTy = vh * (1 - scale);
        tx = Math.min(0, Math.max(minTx, tx));
        ty = Math.min(0, Math.max(minTy, ty));

        app.style.transform = `translate(${tx.toFixed(1)}px, ${ty.toFixed(1)}px) scale(${scale})`;

        const cls =
          tone === "err"
            ? "demo-spotlight-err"
            : tone === "ok"
              ? "demo-spotlight-ok"
              : "demo-spotlight-accent";
        target.classList.add(cls);
        activeSpotlightEl = target;
        return true;
      },

      resetZoom() {
        const app = document.getElementById("app");
        if (activeSpotlightEl) {
          activeSpotlightEl.classList.remove(
            "demo-spotlight-err",
            "demo-spotlight-ok",
            "demo-spotlight-accent",
          );
          activeSpotlightEl = null;
        }
        if (app) {
          app.style.transform = "translate(0px, 0px) scale(1)";
        }
      },

      showEndCard() {
        const ec = document.getElementById("demo-endcard");
        if (ec) ec.classList.add("visible");
      },

      scrollOutputToSelector(selector, topOffset = 20) {
        const out = document.querySelector(".output-body");
        const el = document.querySelector(selector);
        if (!out || !el) return false;
        const outRect = out.getBoundingClientRect();
        const elRect = el.getBoundingClientRect();
        const nextTop = out.scrollTop + elRect.top - outRect.top - topOffset;
        out.scrollTo({ top: Math.max(0, nextTop), behavior: "smooth" });
        return true;
      },

      scrollSelectorIntoOutputCenter(selector) {
        const el = document.querySelector(selector);
        if (!el) return false;
        el.scrollIntoView({ behavior: "smooth", block: "center" });
        return true;
      },

      scrollOutputTop() {
        const out = document.querySelector(".output-body");
        if (out) {
          out.scrollTo({ top: 0, behavior: "smooth" });
        }
      },
    };
  };
}

async function setCaption(page, captionsEnabled, tokens) {
  if (!captionsEnabled) return;
  await page.evaluate((t) => window.__demo?.setCaption(t), tokens);
}

async function punchZoom(page, captionsEnabled, selector, scale = 1.15, tone = "accent") {
  if (!captionsEnabled) return;
  await page.evaluate(
    ([sel, sc, tn]) => window.__demo?.punchZoom(sel, sc, tn),
    [selector, scale, tone],
  );
  await sleep(360);
}

async function resetZoom(page, captionsEnabled) {
  if (!captionsEnabled) return;
  await page.evaluate(() => window.__demo?.resetZoom());
  await sleep(380);
}

async function smoothClick(page, locator, captionsEnabled) {
  // Always ensure zoom is 1.0 before reading bounding boxes
  if (captionsEnabled) {
    const isZoomed = await page.evaluate(() => {
      const app = document.getElementById("app");
      return Boolean(app && app.style.transform && !app.style.transform.includes("scale(1)"));
    });
    if (isZoomed) {
      await resetZoom(page, captionsEnabled);
    }
  }
  await locator.scrollIntoViewIfNeeded();
  const box = await locator.boundingBox();
  if (!box) {
    throw new Error("Target locator has no boundingBox for smoothClick");
  }
  const targetX = box.x + box.width / 2;
  const targetY = box.y + box.height / 2;
  await page.mouse.move(targetX, targetY, { steps: 18 });
  await sleep(65);
  await page.mouse.click(targetX, targetY);
}

async function runVerifyOnly(baseUrl) {
  const browser = await launchChromium();
  const failures = [];

  try {
    // 1. Desktop (1280x800) header GitHub link + zero overflow
    {
      const ctx = await browser.newContext({
        viewport: { width: 1280, height: 800 },
        deviceScaleFactor: 1,
        colorScheme: "dark",
      });
      const page = await ctx.newPage();
      await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
      await waitForE401(page);

      const desktopCheck = await page.evaluate(() => {
        const gh = document.querySelector('header a[href="https://github.com/cookit001/riksu"]');
        const ghRect = gh ? gh.getBoundingClientRect() : null;
        return {
          scrollW: document.documentElement.scrollWidth,
          innerW: window.innerWidth,
          hasGh: Boolean(gh),
          ghTarget: gh?.getAttribute("target"),
          ghRel: gh?.getAttribute("rel"),
          ghVisible: Boolean(ghRect && ghRect.width > 0 && ghRect.height > 0),
          ghRightClipped: Boolean(ghRect && ghRect.right > window.innerWidth + 1),
        };
      });

      console.log("Desktop 1280x800:", JSON.stringify(desktopCheck));
      if (desktopCheck.scrollW > desktopCheck.innerW) {
        failures.push(`Desktop horizontal overflow: ${desktopCheck.scrollW} > ${desktopCheck.innerW}`);
      }
      if (!desktopCheck.hasGh || !desktopCheck.ghVisible || desktopCheck.ghRightClipped) {
        failures.push(`Desktop GitHub link issue: ${JSON.stringify(desktopCheck)}`);
      }
      if (desktopCheck.ghTarget !== "_blank" || !desktopCheck.ghRel?.includes("noopener")) {
        failures.push(`Desktop GitHub link target/rel issue: ${JSON.stringify(desktopCheck)}`);
      }
      await ctx.close();
    }

    // 2. Mobile (390x844) zero overflow + GitHub link visible
    {
      const ctx = await browser.newContext({
        viewport: { width: 390, height: 844 },
        deviceScaleFactor: 2,
        colorScheme: "dark",
      });
      const page = await ctx.newPage();
      await page.goto(baseUrl, { waitUntil: "domcontentloaded" });
      await waitForE401(page);

      const mobileCheck = await page.evaluate(() => {
        const gh = document.querySelector('header a[href="https://github.com/cookit001/riksu"]');
        const header = document.querySelector("header.topbar");
        const ghRect = gh ? gh.getBoundingClientRect() : null;
        const headerRect = header ? header.getBoundingClientRect() : null;
        return {
          scrollW: document.documentElement.scrollWidth,
          innerW: window.innerWidth,
          headerScrollW: header ? header.scrollWidth : 0,
          headerClientW: header ? header.clientWidth : 0,
          ghVisible: Boolean(ghRect && ghRect.width > 0 && ghRect.height > 0),
          ghRight: ghRect ? Math.round(ghRect.right) : null,
          headerRight: headerRect ? Math.round(headerRect.right) : null,
        };
      });

      console.log("Mobile 390x844:", JSON.stringify(mobileCheck));
      if (mobileCheck.scrollW > mobileCheck.innerW) {
        failures.push(`Mobile horizontal overflow: ${mobileCheck.scrollW} > ${mobileCheck.innerW}`);
      }
      if (mobileCheck.headerScrollW > mobileCheck.headerClientW + 1) {
        failures.push(`Mobile header overflow: ${mobileCheck.headerScrollW} > ${mobileCheck.headerClientW}`);
      }
      if (!mobileCheck.ghVisible || (mobileCheck.ghRight ?? 9999) > mobileCheck.innerW + 1) {
        failures.push(`Mobile GitHub link issue: ${JSON.stringify(mobileCheck)}`);
      }
      await ctx.close();
    }

    // 3. Deep-link checks: ?tier=2, ?tier=3, ?preset=taint-injection&broken=1&tier=3, ?tier=4
    const deepLinks = [
      { query: "?tier=2", expectedTierText: "Tier 2 · Budget Sim", selector: ".sim-chart-box" },
      { query: "?tier=3", expectedTierText: "Tier 3 · MCP Rug-Pull", selector: ".rug-verdict" },
      {
        query: "?preset=taint-injection&broken=1&tier=3",
        expectedTierText: "Tier 3 · MCP Rug-Pull",
        selector: ".rug-verdict",
      },
      { query: "?tier=4", expectedTierText: "Tier 4 · Taint Graph", selector: ".graph-svg-card svg.taint-svg" },
    ];

    for (const dl of deepLinks) {
      const ctx = await browser.newContext({
        viewport: { width: 1280, height: 800 },
        colorScheme: "dark",
      });
      const page = await ctx.newPage();
      const targetUrl = `${baseUrl}${dl.query}`;
      await page.goto(targetUrl, { waitUntil: "domcontentloaded" });
      await page.waitForSelector(dl.selector, { timeout: 20000 });
      if (dl.query.includes("tier=3")) {
        await page.waitForSelector(".rug-verdict.ok", { timeout: 15000 });
      }
      const activeTier = await page.locator('.tier-btn.active .tier-label').textContent();
      const statusText = await page.locator('.status-pill').textContent();
      console.log(`Deep link ${dl.query}: active="${activeTier?.trim()}" status="${statusText?.trim()}"`);
      if (activeTier?.trim() !== dl.expectedTierText) {
        failures.push(`Deep link ${dl.query} expected "${dl.expectedTierText}", got "${activeTier}"`);
      }
      await ctx.close();
    }

    if (failures.length > 0) {
      console.error("Verification failed:\n- " + failures.join("\n- "));
      process.exitCode = 1;
    } else {
      console.log("ALL UI & DEEP-LINK CHECKS PASSED.");
    }
  } finally {
    await browser.close();
  }
}

async function recordVideo(baseUrl, mode) {
  const captionsEnabled = mode === "captions";
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "riksu-demo-"));
  const outMp4 = path.join(
    OUT_DIR,
    captionsEnabled ? "riksu-demo-hormozi.mp4" : "riksu-demo-raw.mp4",
  );

  const browser = await launchChromium();
  const context = await browser.newContext({
    viewport: VIEWPORT,
    deviceScaleFactor: 1,
    colorScheme: "dark",
    recordVideo: {
      dir: tmpDir,
      size: VIEWPORT,
    },
  });

  const initFn = await buildOverlayInitScript(captionsEnabled);
  await context.addInitScript(initFn, { captionsEnabled });

  const page = await context.newPage();
  const keyframeTimes = {};
  let navStartEpochMs = Date.now();
  let readyEpochMs = navStartEpochMs;
  let closeEpochMs = readyEpochMs;
  let videoPath = null;

  const mark = (name) => {
    keyframeTimes[name] = Math.max(0, (Date.now() - readyEpochMs) / 1000);
  };

  try {
    // Load start screen and wait until E401 dark studio is fully rendered
    const startUrl = baseUrl.includes("?") ? baseUrl : `${baseUrl}?preset=taint-injection&broken=1`;
    navStartEpochMs = Date.now();
    await page.goto(startUrl, { waitUntil: "domcontentloaded" });
    await waitForE401(page);
    await page.mouse.move(780, 340);
    await sleep(180);

    // Mark frame 0 start right on loaded dark studio catching E401
    readyEpochMs = Date.now();

    // ------------------------------------------------------------------
    // 1. 0:00–0:04.8 · THE HOOK (Tier 1 E401)
    // ------------------------------------------------------------------
    await setCaption(page, captionsEnabled, [
      "PROMPT",
      { text: "INJECTION.", tone: "red" },
    ]);
    await sleep(950);

    await setCaption(page, captionsEnabled, [
      { text: "BLOCKED", tone: "red" },
      "AT",
      { text: "COMPILE TIME.", tone: "yellow" },
    ]);
    await punchZoom(page, captionsEnabled, ".diag-card", 1.15, "err");
    await sleep(550);
    mark("frame1_hook");
    await sleep(750);

    await resetZoom(page, captionsEnabled);
    await setCaption(page, captionsEnabled, ["ONE LINE FIX."]);
    await smoothClick(page, page.getByRole("button", { name: "Fix It" }), captionsEnabled);
    await page.waitForSelector(".pass-card", { timeout: 10000 });
    await sleep(620);
    await setCaption(page, captionsEnabled, [
      { text: "PASS · 5 LAWS.", tone: "green" },
    ]);
    await sleep(1250);

    // ------------------------------------------------------------------
    // 2. 0:04.8–0:11.6 · RUNAWAY COST STOP (Tier 2 Budget Sim)
    // ------------------------------------------------------------------
    await setCaption(page, captionsEnabled, []);
    await smoothClick(
      page,
      page.locator(".tier-btn", { hasText: "Tier 2 · Budget Sim" }),
      captionsEnabled,
    );
    await page.waitForSelector(".sim-chart-box", { timeout: 10000 });
    await sleep(200);

    await smoothClick(
      page,
      page.getByRole("button", { name: "Trigger Runaway Loop" }),
      captionsEnabled,
    );
    await setCaption(page, captionsEnabled, [
      "UNBOUNDED AGENT",
      { text: "BURNS CASH.", tone: "red" },
    ]);
    await sleep(1650);

    await page.evaluate(() =>
      window.__demo?.scrollOutputToSelector(".sim-chart-box", 18),
    );
    await sleep(320);

    await setCaption(page, captionsEnabled, [
      "RIKSU",
      { text: "HARD-HALTS", tone: "green" },
      "AT",
      { text: "$0.05.", tone: "yellow" },
    ]);
    await punchZoom(page, captionsEnabled, ".sim-chart-box", 1.12, "ok");
    await sleep(1250);
    mark("frame2_budget");
    await sleep(750);

    await resetZoom(page, captionsEnabled);

    // ------------------------------------------------------------------
    // 3. 0:11.6–0:21.5 · MCP RUG-PULL MONEY SHOT (Tier 3)
    // ------------------------------------------------------------------
    await setCaption(page, captionsEnabled, []);
    await smoothClick(
      page,
      page.locator(".tier-btn", { hasText: "Tier 3 · MCP Rug-Pull" }),
      captionsEnabled,
    );
    await page.waitForSelector(".rug-verdict.ok", { timeout: 15000 });
    await sleep(700);

    await smoothClick(
      page,
      page.getByRole("button", { name: "Simulate Description Prompt-Injection Rug-Pull" }),
      captionsEnabled,
    );
    await page.waitForFunction(
      () =>
        Array.from(document.querySelectorAll(".rug-diags-wrap .diag-code")).some(
          (el) => el.textContent?.trim() === "E013",
        ),
      null,
      { timeout: 12000 },
    );
    await page.evaluate(() =>
      window.__demo?.scrollOutputToSelector(".rug-diags-wrap .diag-card", 24),
    );
    await sleep(340);

    await setCaption(page, captionsEnabled, [
      "SILENT MCP",
      { text: "RUG-PULL?", tone: "red" },
    ]);
    await punchZoom(page, captionsEnabled, ".rug-diags-wrap .diag-card", 1.10, "err");
    await sleep(800);

    await setCaption(page, captionsEnabled, [
      { text: "HASH CAUGHT IT (E013).", tone: "yellow" },
    ]);
    await sleep(650);
    mark("frame3_rugpull");
    await sleep(850);

    // Clear stale E013 caption BEFORE resetting lockfile so it never sits over the green banner
    await setCaption(page, captionsEnabled, []);
    await resetZoom(page, captionsEnabled);
    await page.evaluate(() => window.__demo?.scrollOutputTop());
    await sleep(300);

    await smoothClick(
      page,
      page.getByRole("button", { name: "Reset to Clean Lockfile" }),
      captionsEnabled,
    );
    await page.waitForSelector(".rug-verdict.ok", { timeout: 10000 });
    await sleep(180);

    await smoothClick(
      page,
      page.getByRole("button", { name: "Escalate @read Tool to Destructive" }),
      captionsEnabled,
    );
    // Wait until the 2-step async WASM hash re-sync finishes (E302 present & E013 cleared)
    await page.waitForFunction(
      () => {
        const codes = Array.from(document.querySelectorAll(".rug-diags-wrap .diag-code")).map((el) =>
          el.textContent?.trim(),
        );
        return codes.includes("E302") && !codes.includes("E013");
      },
      null,
      { timeout: 15000 },
    );
    await page.evaluate(() =>
      window.__demo?.scrollOutputToSelector(".rug-diags-wrap .diag-card", 24),
    );
    await sleep(340);

    await setCaption(page, captionsEnabled, [
      "EVEN AFTER",
      { text: "RE-SYNC...", tone: "yellow" },
    ]);
    await punchZoom(page, captionsEnabled, ".rug-diags-wrap .diag-card", 1.10, "err");
    await sleep(900);

    await setCaption(page, captionsEnabled, [
      { text: "LAW 3 STILL BLOCKS IT.", tone: "red" },
    ]);
    await sleep(1550);

    await setCaption(page, captionsEnabled, []);
    await resetZoom(page, captionsEnabled);

    // ------------------------------------------------------------------
    // 4. 0:21.5–0:29.5 · TAINT-FLOW GRAPH (Tier 4)
    // ------------------------------------------------------------------
    // Switch to Tier 4 FIRST before clicking Break It so Tier 3's green banner never flickers
    await smoothClick(
      page,
      page.locator(".tier-btn", { hasText: "Tier 4 · Taint Graph" }),
      captionsEnabled,
    );
    await page.waitForSelector(".graph-panel", { timeout: 10000 });
    await page.evaluate(() => window.__demo?.scrollOutputTop());

    await smoothClick(page, page.getByRole("button", { name: "Break It" }), captionsEnabled);
    await page.waitForSelector(".status-pill.err", { timeout: 10000 });
    await page.waitForSelector(".graph-svg-card svg.taint-svg", { timeout: 10000 });
    await page.waitForFunction(
      () => document.querySelector(".graph-svg-card svg.taint-svg")?.textContent?.includes("E401"),
      null,
      { timeout: 10000 },
    );

    await setCaption(page, captionsEnabled, [
      "LIVE",
      { text: "TAINT GRAPH.", tone: "yellow" },
    ]);
    await punchZoom(page, captionsEnabled, ".graph-svg-card", 1.15, "err");
    await sleep(650);
    mark("frame4_taint");
    await sleep(900);

    await resetZoom(page, captionsEnabled);
    await smoothClick(page, page.locator(".graph-node").last(), captionsEnabled);
    await sleep(900);

    await smoothClick(page, page.getByRole("button", { name: "Fix It" }), captionsEnabled);
    await page.waitForSelector(".graph-pill.ok", { timeout: 10000 });

    await setCaption(page, captionsEnabled, [
      "UNTRUSTED →",
      { text: "CLEAN.", tone: "green" },
    ]);
    await punchZoom(page, captionsEnabled, ".graph-svg-card", 1.15, "ok");
    await sleep(1750);

    await resetZoom(page, captionsEnabled);

    // ------------------------------------------------------------------
    // 5. 0:29.5–0:32.0 · END CARD (--captions only)
    // ------------------------------------------------------------------
    if (captionsEnabled) {
      await setCaption(page, captionsEnabled, []);
      await page.evaluate(() => window.__demo?.showEndCard());
      await sleep(950);
      mark("frame5_endcard");
      await sleep(1350);
    } else {
      await sleep(5000);
    }

    closeEpochMs = Date.now();
    const video = page.video();
    await page.close();
    await context.close();
    videoPath = await video.path();
  } finally {
    await browser.close();
  }

  if (!videoPath || !fs.existsSync(videoPath)) {
    throw new Error("Playwright did not produce a recorded .webm file.");
  }

  const rawInfo = await probeMedia(videoPath);
  const startupSec = Math.max(0, (readyEpochMs - navStartEpochMs) / 1000);
  const targetActiveSec = Math.max(1, (closeEpochMs - readyEpochMs) / 1000);
  // Trim elapsed startup loading time (from goto until E401 rendered) so frame 0 opens on the dark studio.
  let trimSec = Math.min(startupSec, Math.max(0, rawInfo.durationSec - targetActiveSec));
  if (trimSec >= rawInfo.durationSec - 1) {
    trimSec = 0;
  }

  console.log(
    `[${mode}] Raw WebM: ${rawInfo.durationSec.toFixed(2)}s | Startup: ${startupSec.toFixed(2)}s | Active: ${targetActiveSec.toFixed(2)}s | Trim leading: ${trimSec.toFixed(2)}s`,
  );

  const transcode = await runFfmpeg([
    "-hide_banner",
    "-y",
    "-i",
    videoPath,
    "-ss",
    trimSec.toFixed(3),
    "-c:v",
    "libx264",
    "-preset",
    "slow",
    "-crf",
    "17",
    "-pix_fmt",
    "yuv420p",
    "-movflags",
    "+faststart",
    "-an",
    outMp4,
  ]);
  if (transcode.code !== 0) {
    throw new Error(`ffmpeg transcode failed (code ${transcode.code}):\n${transcode.stderr}`);
  }

  const mp4Info = await probeMedia(outMp4);
  console.log(
    `[${mode}] Output: ${path.relative(REPO_ROOT, outMp4)} | Duration: ${mp4Info.durationSec.toFixed(2)}s | Resolution: ${mp4Info.resolution} | Codec: ${mp4Info.codec} (${mp4Info.pixFmt}) | Size: ${formatBytes(mp4Info.sizeBytes)}`,
  );

  if (captionsEnabled) {
    for (const [name, t] of Object.entries(keyframeTimes)) {
      const safeT = Math.min(Math.max(0, t), Math.max(0, mp4Info.durationSec - 0.1));
      const pngPath = path.join(OUT_DIR, `${name}.png`);
      const extract = await runFfmpeg([
        "-hide_banner",
        "-y",
        "-i",
        outMp4,
        "-ss",
        safeT.toFixed(3),
        "-frames:v",
        "1",
        pngPath,
      ]);
      if (extract.code !== 0) {
        console.warn(`Warning: failed to extract ${name}.png at ${safeT.toFixed(2)}s`);
      } else {
        console.log(`  Keyframe ${name}.png @ ${safeT.toFixed(2)}s`);
      }
    }
  }

  fs.rmSync(tmpDir, { recursive: true, force: true });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  let server = null;
  let baseUrl = args.url;

  try {
    if (!baseUrl) {
      const started = await startStaticServer(DIST_DIR, "/riksu/");
      server = started.server;
      baseUrl = started.baseUrl;
    }

    if (args.mode === "verify") {
      await runVerifyOnly(baseUrl);
    } else {
      await recordVideo(baseUrl, args.mode);
    }
  } finally {
    if (server) {
      await new Promise((r) => server.close(r));
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
