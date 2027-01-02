#!/usr/bin/env node

import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

const PLATFORMS = [
  {
    id: "win32-x64",
    pkgName: "@riksu-lang/win32-x64",
    target: "x86_64-pc-windows-msvc",
    artifactNames: ["riksu-win32-x64.exe", "riksu-x86_64-pc-windows-msvc.exe"],
    destBin: "riksu.exe",
  },
  {
    id: "darwin-arm64",
    pkgName: "@riksu-lang/darwin-arm64",
    target: "aarch64-apple-darwin",
    artifactNames: ["riksu-darwin-arm64", "riksu-aarch64-apple-darwin"],
    destBin: "riksu",
  },
  {
    id: "darwin-x64",
    pkgName: "@riksu-lang/darwin-x64",
    target: "x86_64-apple-darwin",
    artifactNames: ["riksu-darwin-x64", "riksu-x86_64-apple-darwin"],
    destBin: "riksu",
  },
  {
    id: "linux-x64",
    pkgName: "@riksu-lang/linux-x64",
    target: "x86_64-unknown-linux-gnu",
    artifactNames: ["riksu-linux-x64", "riksu-x86_64-unknown-linux-gnu"],
    destBin: "riksu",
  },
  {
    id: "linux-arm64",
    pkgName: "@riksu-lang/linux-arm64",
    target: "aarch64-unknown-linux-gnu",
    artifactNames: ["riksu-linux-arm64", "riksu-aarch64-unknown-linux-gnu"],
    destBin: "riksu",
  },
];

function readCargoVersion(tomlPath) {
  const raw = readFileSync(tomlPath, "utf8");
  const pkgSection = raw.match(/\[package\]([\s\S]*?)(?:\n\[|$)/);
  const body = pkgSection ? pkgSection[1] : raw;
  const verMatch = body.match(/^\s*version\s*=\s*"([^"]+)"/m);
  if (!verMatch) {
    throw new Error(`Could not find package version in ${tomlPath}`);
  }
  return verMatch[1];
}

function updateJsonFile(filePath, mutator) {
  const raw = readFileSync(filePath, "utf8");
  const data = JSON.parse(raw);
  mutator(data);
  writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, "utf8");
}

function parseArgs(argv) {
  let binDir;
  let requireBins = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--bin-dir") {
      binDir = argv[++i];
      if (!binDir) {
        throw new Error("--bin-dir requires a directory path");
      }
    } else if (arg === "--require-bins") {
      requireBins = true;
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { binDir, requireBins };
}

const { binDir, requireBins } = parseArgs(process.argv.slice(2));

const cliCargoPath = path.join(repoRoot, "crates", "riksu-cli", "Cargo.toml");
const compilerCargoPath = path.join(repoRoot, "crates", "riksu-compiler", "Cargo.toml");
const vaultCargoPath = path.join(repoRoot, "crates", "riksu-vault", "Cargo.toml");
const gateCargoPath = path.join(repoRoot, "crates", "riksu-gate", "Cargo.toml");
const wasmCargoPath = path.join(repoRoot, "playground", "wasm", "Cargo.toml");
const rootCargoPath = path.join(repoRoot, "Cargo.toml");
const workspaceVersionMatch = readFileSync(rootCargoPath, "utf8").match(
  /\[workspace\.package\][\s\S]*?^\s*version\s*=\s*"([^"]+)"/m,
);
const readMemberVersion = (p) => {
  const raw = readFileSync(p, "utf8");
  const pkgSection = raw.match(/\[package\]([\s\S]*?)(?:\n\[|$)/);
  const body = pkgSection ? pkgSection[1] : raw;
  if (/^\s*version\.workspace\s*=\s*true/m.test(body) && workspaceVersionMatch) {
    return workspaceVersionMatch[1];
  }
  return readCargoVersion(p);
};
const version = readMemberVersion(cliCargoPath);
for (const [label, p] of [
  ["crates/riksu-compiler/Cargo.toml", compilerCargoPath],
  ["crates/riksu-vault/Cargo.toml", vaultCargoPath],
  ["crates/riksu-gate/Cargo.toml", gateCargoPath],
  ["playground/wasm/Cargo.toml", wasmCargoPath],
]) {
  const memberVersion = readMemberVersion(p);
  if (memberVersion !== version) {
    throw new Error(
      `Version mismatch: crates/riksu-cli/Cargo.toml=${version}, ${label}=${memberVersion}`,
    );
  }
}

// 1. Sync versions from workspace crates
updateJsonFile(path.join(repoRoot, "runtime", "package.json"), (pkg) => {
  pkg.version = version;
});

updateJsonFile(path.join(repoRoot, "packages", "riksu", "package.json"), (pkg) => {
  pkg.version = version;
  if (pkg.optionalDependencies && typeof pkg.optionalDependencies === "object") {
    for (const platform of PLATFORMS) {
      pkg.optionalDependencies[platform.pkgName] = version;
    }
  }
});

for (const platform of PLATFORMS) {
  const platformPkgPath = path.join(
    repoRoot,
    "packages",
    "npm-platforms",
    platform.id,
    "package.json",
  );
  updateJsonFile(platformPkgPath, (pkg) => {
    pkg.version = version;
  });
}

// 2. Stage compiled runtime/dist/* into packages/riksu/runtime/
const runtimeDistDir = path.join(repoRoot, "runtime", "dist");
if (
  !existsSync(path.join(runtimeDistDir, "index.js")) ||
  !existsSync(path.join(runtimeDistDir, "index.d.ts")) ||
  !existsSync(path.join(runtimeDistDir, "builder", "index.js")) ||
  !existsSync(path.join(runtimeDistDir, "builder", "index.d.ts")) ||
  !existsSync(path.join(runtimeDistDir, "builder", "node.js")) ||
  !existsSync(path.join(runtimeDistDir, "builder", "node.d.ts"))
) {
  throw new Error(
    `Missing built runtime/builder artifacts in ${runtimeDistDir}. Run \`npm run build\` in runtime/ first.`,
  );
}

const stagedRuntimeDir = path.join(repoRoot, "packages", "riksu", "runtime");
rmSync(stagedRuntimeDir, { recursive: true, force: true });
mkdirSync(stagedRuntimeDir, { recursive: true });
cpSync(runtimeDistDir, stagedRuntimeDir, { recursive: true });

// 3. Stage license, notice, and README (and enforce strict LF + +x on launcher)
const licenseFile = path.join(repoRoot, "LICENSE");
const noticeFile = path.join(repoRoot, "NOTICE");
const readme = path.join(repoRoot, "README.md");

for (const requiredFile of [licenseFile, noticeFile, readme]) {
  if (!existsSync(requiredFile)) {
    throw new Error(`Missing required root file: ${requiredFile}`);
  }
}

const riksuPkgDir = path.join(repoRoot, "packages", "riksu");
const launcherPath = path.join(riksuPkgDir, "bin", "riksu.mjs");
if (!existsSync(launcherPath)) {
  throw new Error(`Missing launcher entrypoint: ${launcherPath}`);
}
const launcherBytes = readFileSync(launcherPath);
if (launcherBytes.includes(0x0d)) {
  throw new Error(`Launcher entrypoint ${launcherPath} contains CR (\\r) bytes; LF line endings are required`);
}
if (process.platform !== "win32") {
  chmodSync(launcherPath, 0o755);
}

rmSync(path.join(riksuPkgDir, "LICENSE-MIT"), { force: true });
rmSync(path.join(riksuPkgDir, "LICENSE-APACHE"), { force: true });
copyFileSync(licenseFile, path.join(riksuPkgDir, "LICENSE"));
copyFileSync(noticeFile, path.join(riksuPkgDir, "NOTICE"));
copyFileSync(readme, path.join(riksuPkgDir, "README.md"));

for (const platform of PLATFORMS) {
  const platformDir = path.join(repoRoot, "packages", "npm-platforms", platform.id);
  rmSync(path.join(platformDir, "LICENSE-MIT"), { force: true });
  rmSync(path.join(platformDir, "LICENSE-APACHE"), { force: true });
  copyFileSync(licenseFile, path.join(platformDir, "LICENSE"));
  copyFileSync(noticeFile, path.join(platformDir, "NOTICE"));
}

// 4. Optional native binary staging
let stagedBins = 0;
if (binDir) {
  const resolvedBinDir = path.resolve(binDir);
  for (const platform of PLATFORMS) {
    const candidates = [
      ...platform.artifactNames.map((n) => path.join(resolvedBinDir, n)),
      path.join(resolvedBinDir, platform.id, platform.destBin),
      path.join(resolvedBinDir, platform.target, platform.destBin),
      path.join(resolvedBinDir, `riksu-${platform.target}`, platform.destBin),
    ];
    const found = candidates.find((c) => existsSync(c));
    if (!found) {
      if (requireBins) {
        throw new Error(
          `Missing binary for ${platform.id} under ${resolvedBinDir} (checked ${candidates.join(", ")})`,
        );
      }
      continue;
    }

    const destDir = path.join(repoRoot, "packages", "npm-platforms", platform.id, "bin");
    mkdirSync(destDir, { recursive: true });
    const destPath = path.join(destDir, platform.destBin);
    copyFileSync(found, destPath);
    if (!platform.id.startsWith("win32-")) {
      chmodSync(destPath, 0o755);
    }
    stagedBins += 1;
  }
}

console.log(
  `Staged Riksu v${version} npm distribution (runtime -> packages/riksu/runtime, platform binaries staged: ${stagedBins})`,
);
