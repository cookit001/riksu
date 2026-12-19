#!/usr/bin/env node

import { copyFileSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const userHome = os.homedir();
const cargoHome =
  process.env.CARGO_HOME && process.env.CARGO_HOME.trim() !== ""
    ? process.env.CARGO_HOME.trim()
    : path.join(userHome, ".cargo");

const manifestPath = path.join(repoRoot, "playground", "wasm", "Cargo.toml");
const builtWasm = path.join(
  repoRoot,
  "playground",
  "wasm",
  "target",
  "wasm32-unknown-unknown",
  "release",
  "riksu_wasm.wasm",
);
const destWasm = path.join(repoRoot, "playground", "riksu_wasm.wasm");

const encodedFlags = [
  `--remap-path-prefix=${userHome}=/user`,
  `--remap-path-prefix=${cargoHome}=/cargo`,
  `--remap-path-prefix=${repoRoot}=/riksu`,
].join("\x1f");

const env = { ...process.env };
delete env.RUSTFLAGS;
env.CARGO_ENCODED_RUSTFLAGS = encodedFlags;

console.log("Building riksu-wasm (wasm32-unknown-unknown, release, path-remapped)...");
const result = spawnSync(
  "cargo",
  ["build", "--manifest-path", manifestPath, "--target", "wasm32-unknown-unknown", "--release"],
  {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  },
);

if (result.error) {
  console.error(`Failed to run cargo: ${result.error.message}`);
  process.exit(1);
}
if (result.status !== 0) {
  process.exit(result.status ?? 1);
}

copyFileSync(builtWasm, destWasm);

const bytes = readFileSync(destWasm);
const haystack = bytes.toString("latin1").toLowerCase();

const needles = new Set(["c:\\users\\", "/users/", "/home/", "\\desktop\\", "/desktop/"]);

try {
  const username = os.userInfo().username.trim().toLowerCase();
  if (username.length >= 3) {
    needles.add(username);
  }
} catch {
  // Ignore if userInfo is unavailable in minimal container environments
}

const profileLeaf = path.basename(userHome).trim().toLowerCase();
if (profileLeaf.length >= 3) {
  needles.add(profileLeaf);
}

const leaks = [];
for (const needle of needles) {
  if (haystack.includes(needle)) {
    leaks.push(needle);
  }
}

const sizeBytes = bytes.length;
const sizeKb = (sizeBytes / 1024).toFixed(2);

if (leaks.length > 0) {
  console.error(`FAIL: Local path/identity leak(s) detected in ${destWasm}: ${leaks.join(", ")}`);
  process.exit(1);
}

console.log("PASS: 0 path/identity leaks in playground/riksu_wasm.wasm");
console.log(`Size: ${sizeBytes} bytes (${sizeKb} KB)`);
