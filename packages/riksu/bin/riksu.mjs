#!/usr/bin/env node

import { spawn } from "node:child_process";
import { accessSync, constants, existsSync, realpathSync } from "node:fs";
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

function isRunnableFile(filePath) {
  try {
    accessSync(filePath, process.platform === "win32" ? constants.F_OK : constants.X_OK);
    return existsSync(filePath);
  } catch {
    return false;
  }
}

function findOnPath() {
  const pathEnv = process.env.PATH ?? "";
  const selfReal = safeRealpath(__filename);
  const exeName = process.platform === "win32" ? "riksu.exe" : "riksu";
  const skipExt = new Set([".mjs", ".js", ".cjs", ".cmd", ".ps1", ".bat"]);

  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) {
      continue;
    }
    const candidate = path.join(dir, exeName);
    const ext = path.extname(candidate).toLowerCase();
    if (process.platform !== "win32" && skipExt.has(ext)) {
      continue;
    }
    if (!isRunnableFile(candidate)) {
      continue;
    }
    if (safeRealpath(candidate) === selfReal) {
      continue;
    }
    return candidate;
  }
  return null;
}

function resolveBinary() {
  const override = process.env.RIKSU_BIN?.trim();
  if (override) {
    if (!existsSync(override)) {
      console.error(`riksu: RIKSU_BIN points to a missing file: ${override}`);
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

const child = spawn(binaryPath, process.argv.slice(2), {
  stdio: "inherit",
  env,
});

const forwardSignal = (signal) => {
  if (!child.killed) {
    child.kill(signal);
  }
};

process.on("SIGINT", () => forwardSignal("SIGINT"));
process.on("SIGTERM", () => forwardSignal("SIGTERM"));

child.on("error", (err) => {
  console.error(`riksu: failed to launch ${binaryPath}: ${err.message}`);
  process.exit(1);
});

child.on("exit", (code, signal) => {
  if (signal) {
    process.kill(process.pid, signal);
    return;
  }
  process.exit(code ?? 1);
});
