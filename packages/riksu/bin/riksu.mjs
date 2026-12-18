#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { accessSync, constants, existsSync, realpathSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLATFORM_PACKAGES = {
  "win32:x64": { pkg: "@riksu-lang/win32-x64", bin: "bin/riksu.exe" },
  "darwin:arm64": { pkg: "@riksu-lang/darwin-arm64", bin: "bin/riksu" },
  "darwin:x64": { pkg: "@riksu-lang/darwin-x64", bin: "bin/riksu" },
  "linux:x64": { pkg: "@riksu-lang/linux-x64", bin: "bin/riksu" },
  "linux:arm64": { pkg: "@riksu-lang/linux-arm64", bin: "bin/riksu" },
};

const SKIP_EXT = new Set([".mjs", ".js", ".cjs", ".cmd", ".ps1", ".bat"]);

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const pkgRoot = path.resolve(__dirname, "..");

function safeRealpath(p) {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

function normalizeComparePath(p) {
  return process.platform === "win32" ? p.toLowerCase() : p;
}

function isRunnableFile(filePath) {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) {
      return false;
    }
    accessSync(filePath, process.platform === "win32" ? constants.F_OK : constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function findOnPath() {
  const pathEnv = process.env.PATH ?? "";
  const selfReal = normalizeComparePath(safeRealpath(__filename));
  const exeName = process.platform === "win32" ? "riksu.exe" : "riksu";

  for (const rawDir of pathEnv.split(path.delimiter)) {
    const dir = rawDir.trim().replace(/^"(.*)"$/, "$1");
    if (!dir || !path.isAbsolute(dir)) {
      continue;
    }
    const candidate = path.join(dir, exeName);
    if (!isRunnableFile(candidate)) {
      continue;
    }
    const candidateReal = safeRealpath(candidate);
    if (normalizeComparePath(candidateReal) === selfReal) {
      continue;
    }
    const realExt = path.extname(candidateReal).toLowerCase();
    if (SKIP_EXT.has(realExt)) {
      continue;
    }
    return candidate;
  }
  return null;
}

function resolveBinary() {
  const selfReal = normalizeComparePath(safeRealpath(__filename));
  const override = process.env.RIKSU_BIN?.trim();
  if (override) {
    if (!path.isAbsolute(override)) {
      console.error(`riksu: RIKSU_BIN must be an absolute path to a native riksu executable: ${override}`);
      process.exit(1);
    }
    if (!isRunnableFile(override)) {
      console.error(`riksu: RIKSU_BIN does not point to a runnable file: ${override}`);
      process.exit(1);
    }
    const overrideReal = safeRealpath(override);
    if (normalizeComparePath(overrideReal) === selfReal) {
      console.error(`riksu: RIKSU_BIN must not point to the riksu.mjs launcher itself: ${override}`);
      process.exit(1);
    }
    return override;
  }

  const key = `${process.platform}:${process.arch}`;
  const entry = PLATFORM_PACKAGES[key];
  if (entry) {
    try {
      const require = createRequire(import.meta.url);
      const pkgJsonPath = require.resolve(`${entry.pkg}/package.json`);
      const binPath = path.join(path.dirname(pkgJsonPath), entry.bin);
      if (isRunnableFile(binPath)) {
        return binPath;
      }
    } catch {
      // Fall through to PATH lookup
    }
  }

  const pathBin = findOnPath();
  if (pathBin) {
    return pathBin;
  }

  const expectedPkg = entry ? entry.pkg : `unsupported (${process.platform}/${process.arch})`;
  console.error(
    [
      `riksu: could not locate native riksu binary for ${process.platform}/${process.arch}.`,
      `Expected optional package: ${expectedPkg}`,
      `Try reinstalling with optional dependencies enabled (e.g. \`npm install riksu\`),`,
      `installing via Cargo (\`cargo install riksu\`), or setting \`RIKSU_BIN=/path/to/riksu\`.`,
    ].join("\n"),
  );
  process.exit(1);
}

const binaryPath = resolveBinary();
const env = { ...process.env };
const packagedRuntime = path.join(pkgRoot, "runtime");
if (!env.RIKSU_RUNTIME_DIR && existsSync(path.join(packagedRuntime, "index.js"))) {
  env.RIKSU_RUNTIME_DIR = packagedRuntime;
}

const res = spawnSync(binaryPath, process.argv.slice(2), {
  stdio: "inherit",
  env,
  shell: false,
});

if (res.error) {
  console.error(`riksu: failed to launch ${binaryPath}: ${res.error.message}`);
  process.exit(1);
}

if (res.signal) {
  process.kill(process.pid, res.signal);
}

process.exit(res.status ?? 1);
