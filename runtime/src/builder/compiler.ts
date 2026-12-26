import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  accessSync,
  constants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { resolveWorkspaceWritePath } from "../run-cli.js";
import { emitRk } from "./emit.js";
import { RiksuBuilderError } from "./errors.js";
import type { ProgramDecl } from "./types.js";
import { assertValidProgramName } from "./validation.js";

const PLATFORM_PACKAGES: Readonly<Record<string, { readonly pkg: string; readonly bin: string }>> = {
  "win32:x64": { pkg: "@riksu-lang/win32-x64", bin: "bin/riksu.exe" },
  "darwin:arm64": { pkg: "@riksu-lang/darwin-arm64", bin: "bin/riksu" },
  "darwin:x64": { pkg: "@riksu-lang/darwin-x64", bin: "bin/riksu" },
  "linux:x64": { pkg: "@riksu-lang/linux-x64", bin: "bin/riksu" },
  "linux:arm64": { pkg: "@riksu-lang/linux-arm64", bin: "bin/riksu" },
};

const SKIP_EXT: ReadonlySet<string> = new Set([".mjs", ".js", ".cjs", ".cmd", ".ps1", ".bat"]);

const DIAGNOSTIC_RE = /^(.+?):(\d+):(\d+):\s+(error|warning)\[(E\d{3})\]:\s+(.*)$/;

export interface CompilerDiagnostic {
  readonly file: string;
  readonly line: number;
  readonly col: number;
  readonly severity: "error" | "warning";
  readonly code: string;
  readonly message: string;
}

export interface CompilerInvokeOptions {
  /** Logical `.rk` file stem (without `.rk`), defaults to `"program"`. */
  readonly name?: string;
  /** Explicit path to the native `riksu` executable. */
  readonly riksuBin?: string;
  /** Working directory passed to the `riksu` process (defaults to `process.cwd()`). */
  readonly cwd?: string;
}

export interface CheckProgramResult {
  readonly ok: boolean;
  readonly rk: string;
  readonly sourceSha256: string;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly diagnostics: readonly CompilerDiagnostic[];
}

export interface BuildProgramOptions extends CompilerInvokeOptions {
  /** Optional output directory. When omitted, builds in a temp dir and returns in-memory `artifacts`. */
  readonly outDir?: string;
  /** Explicitly pass `--allow-outside-workspace` when `outDir` is outside the workspace. */
  readonly allowOutsideWorkspace?: boolean;
  /** Emit `<stem>.attest.json`. */
  readonly attest?: boolean;
  /** Environment variable name holding HMAC-SHA256 signing key (requires `attest: true`). */
  readonly signingKeyEnv?: string;
  /** Optional lockfile path bound into attestation. */
  readonly lockfile?: string;
  /** Write `<stem>.rk` into `outDir` (always enabled automatically when `attest: true` and `outDir` is valid). */
  readonly emitRkFile?: boolean;
}

export interface BuildArtifacts {
  readonly ts?: string;
  readonly agentJson?: string;
  readonly attestJson?: string;
}

export interface BuildProgramResult {
  readonly ok: boolean;
  readonly rk: string;
  readonly sourceSha256: string;
  readonly exitCode: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly diagnostics: readonly CompilerDiagnostic[];
  readonly artifacts: BuildArtifacts;
  /** Present only when caller supplied `outDir`. */
  readonly outDir?: string;
  /** Present only when caller supplied `outDir` and compilation succeeded. */
  readonly files?: {
    readonly ts?: string;
    readonly agentJson?: string;
    readonly attestJson?: string;
    readonly rk?: string;
  };
}

function safeRealpath(p: string): string {
  try {
    return realpathSync(p);
  } catch {
    return path.resolve(p);
  }
}

function isRunnableFile(filePath: string): boolean {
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

function findRepoDevBinary(startDir: string): string | null {
  const exeName = process.platform === "win32" ? "riksu.exe" : "riksu";
  let cur = path.resolve(startDir);
  for (let i = 0; i < 8; i += 1) {
    for (const rel of [
      path.join("target", "debug", exeName),
      path.join("target", "release", exeName),
    ]) {
      const candidate = path.join(cur, rel);
      if (isRunnableFile(candidate)) {
        return candidate;
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) {
      break;
    }
    cur = parent;
  }
  return null;
}

function findOnPath(): string | null {
  const pathEnv = process.env.PATH ?? "";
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
    const realExt = path.extname(safeRealpath(candidate)).toLowerCase();
    if (SKIP_EXT.has(realExt)) {
      continue;
    }
    return candidate;
  }
  return null;
}

function assertValidCliStringOption(
  value: unknown,
  label: string,
  rejectLeadingDash: boolean,
): string {
  if (typeof value !== "string") {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must be a string`);
  }
  if (value.includes("\0")) {
    throw new RiksuBuilderError(
      "INVALID_ARGUMENT",
      `${label} must not contain NUL (U+0000) characters`,
    );
  }
  if (value.trim().length === 0) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must not be empty`);
  }
  if (rejectLeadingDash && (value.startsWith("-") || value.trimStart().startsWith("-"))) {
    throw new RiksuBuilderError(
      "INVALID_ARGUMENT",
      `${label} must not start with "-": ${JSON.stringify(value)}`,
    );
  }
  return value;
}

export function resolveRiksuBin(override?: string): string {
  if (override !== undefined) {
    assertValidCliStringOption(override, "riksuBin", false);
  }
  const trimmedOverride = override?.trim();
  if (trimmedOverride) {
    if (!isRunnableFile(trimmedOverride)) {
      throw new RiksuBuilderError(
        "RIKSU_BINARY_NOT_FOUND",
        `riksuBin override does not point to a runnable file: ${trimmedOverride}`,
      );
    }
    return path.resolve(trimmedOverride);
  }

  const envOverride = process.env.RIKSU_BIN?.trim();
  if (envOverride && path.isAbsolute(envOverride) && isRunnableFile(envOverride)) {
    return envOverride;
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
      // Fall through to repo dev build and PATH lookup.
    }
  }

  const moduleDir = path.dirname(fileURLToPath(import.meta.url));
  const fromCwd = findRepoDevBinary(process.cwd());
  if (fromCwd) {
    return fromCwd;
  }
  const fromModule = findRepoDevBinary(moduleDir);
  if (fromModule) {
    return fromModule;
  }

  const onPath = findOnPath();
  if (onPath) {
    return onPath;
  }

  throw new RiksuBuilderError(
    "RIKSU_BINARY_NOT_FOUND",
    `Could not locate native riksu binary for ${process.platform}/${process.arch}. Build with \`cargo build\`, install \`riksu\`, or set \`RIKSU_BIN\`.`,
  );
}

export function parseCompilerDiagnostics(stderr: string): readonly CompilerDiagnostic[] {
  const out: CompilerDiagnostic[] = [];
  for (const rawLine of stderr.split(/\r?\n/)) {
    const match = DIAGNOSTIC_RE.exec(rawLine.trim());
    if (!match) {
      continue;
    }
    const [, file, lineStr, colStr, severity, code, message] = match;
    if (!file || !lineStr || !colStr || !severity || !code || message === undefined) {
      continue;
    }
    out.push({
      file,
      line: Number(lineStr),
      col: Number(colStr),
      severity: severity === "warning" ? "warning" : "error",
      code,
      message,
    });
  }
  return out;
}

function readArtifacts(
  dir: string,
  stem: string,
  readAttest: boolean,
): { artifacts: BuildArtifacts; filePaths: { ts?: string; agentJson?: string; attestJson?: string } } {
  const tsPath = path.join(dir, `${stem}.ts`);
  const agentJsonPath = path.join(dir, "agent.json");
  const attestPath = path.join(dir, `${stem}.attest.json`);

  const ts = existsSync(tsPath) ? readFileSync(tsPath, "utf8") : undefined;
  const agentJson = existsSync(agentJsonPath) ? readFileSync(agentJsonPath, "utf8") : undefined;
  const attestJson = readAttest && existsSync(attestPath) ? readFileSync(attestPath, "utf8") : undefined;

  const artifacts: { ts?: string; agentJson?: string; attestJson?: string } = {};
  const filePaths: { ts?: string; agentJson?: string; attestJson?: string } = {};

  if (ts !== undefined) {
    artifacts.ts = ts;
    filePaths.ts = tsPath;
  }
  if (agentJson !== undefined) {
    artifacts.agentJson = agentJson;
    filePaths.agentJson = agentJsonPath;
  }
  if (attestJson !== undefined) {
    artifacts.attestJson = attestJson;
    filePaths.attestJson = attestPath;
  }

  return { artifacts, filePaths };
}

function runRiksu(
  bin: string,
  args: readonly string[],
  cwd: string,
): { exitCode: number; stdout: string; stderr: string } {
  assertValidCliStringOption(bin, "riksu binary path", false);
  assertValidCliStringOption(cwd, "cwd", false);
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (typeof arg !== "string" || arg.includes("\0")) {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `CLI argument at index ${i} must be a string without NUL (U+0000) characters`,
      );
    }
  }
  const res = spawnSync(bin, args, {
    cwd,
    encoding: "utf8",
    shell: false,
  });
  if (res.error) {
    throw new RiksuBuilderError(
      "RIKSU_EXECUTION_FAILED",
      `Failed to invoke riksu binary "${bin}": ${res.error.message}`,
      res.error,
    );
  }
  return {
    exitCode: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

export function checkProgram(
  program: ProgramDecl,
  options?: CompilerInvokeOptions,
): CheckProgramResult {
  const stem = assertValidProgramName(options?.name ?? "program");
  if (options?.cwd !== undefined) {
    assertValidCliStringOption(options.cwd, "cwd", false);
  }
  const rk = emitRk(program);
  const sourceSha256 = createHash("sha256").update(rk, "utf8").digest("hex");
  const bin = resolveRiksuBin(options?.riksuBin);
  const cwd = options?.cwd ?? process.cwd();

  const tempDir = mkdtempSync(path.join(os.tmpdir(), "riksu-builder-check-"));
  try {
    const rkPath = path.join(tempDir, `${stem}.rk`);
    writeFileSync(rkPath, rk, "utf8");
    const res = runRiksu(bin, ["check", rkPath], cwd);
    return {
      ok: res.exitCode === 0,
      rk,
      sourceSha256,
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      diagnostics: parseCompilerDiagnostics(res.stderr),
    };
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}

export function buildProgram(
  program: ProgramDecl,
  options?: BuildProgramOptions,
): BuildProgramResult {
  const stem = assertValidProgramName(options?.name ?? "program");
  if (options?.cwd !== undefined) {
    assertValidCliStringOption(options.cwd, "cwd", false);
  }
  if (options?.outDir !== undefined) {
    assertValidCliStringOption(options.outDir, "outDir", true);
  }
  if (options?.lockfile !== undefined) {
    assertValidCliStringOption(options.lockfile, "lockfile", true);
  }
  if (options?.signingKeyEnv !== undefined) {
    assertValidCliStringOption(options.signingKeyEnv, "signingKeyEnv", true);
  }
  const rk = emitRk(program);
  const sourceSha256 = createHash("sha256").update(rk, "utf8").digest("hex");
  const bin = resolveRiksuBin(options?.riksuBin);
  const cwd = options?.cwd ?? process.cwd();
  const attest = options?.attest === true;

  // Case 1: No caller-supplied `outDir` -> allocate internal temp dir, allow outside workspace
  // solely for that internal temp dir, read artifacts into memory, delete temp dir in `finally`,
  // and omit `outDir` from the return value.
  if (options?.outDir === undefined) {
    const tempDir = mkdtempSync(path.join(os.tmpdir(), "riksu-builder-build-"));
    try {
      const rkPath = path.join(tempDir, `${stem}.rk`);
      writeFileSync(rkPath, rk, "utf8");

      const args: string[] = [
        "build",
        rkPath,
        "--out-dir",
        tempDir,
        "--allow-outside-workspace",
      ];
      if (attest) {
        args.push("--attest");
      }
      if (options?.signingKeyEnv) {
        args.push("--signing-key", options.signingKeyEnv);
      }
      if (options?.lockfile) {
        args.push("--lockfile", options.lockfile);
      }

      const res = runRiksu(bin, args, cwd);
      const ok = res.exitCode === 0;
      const artifacts = ok ? readArtifacts(tempDir, stem, attest).artifacts : {};
      return {
        ok,
        rk,
        sourceSha256,
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        diagnostics: parseCompilerDiagnostics(res.stderr),
        artifacts,
      };
    } finally {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }

  // Case 2: Caller supplied `outDir` -> NEVER silently auto-pass `--allow-outside-workspace`.
  const callerOutDir = options.outDir;
  const allowOutside = options.allowOutsideWorkspace === true;
  const wantsRkInOutDir = attest || options.emitRkFile === true;

  let canWriteRkInOutDir = false;
  let resolvedOutDir: string | undefined;
  let resolvedRkInOutDir: string | undefined;
  if (wantsRkInOutDir) {
    try {
      resolvedOutDir = resolveWorkspaceWritePath(callerOutDir, cwd, allowOutside);
      resolvedRkInOutDir = resolveWorkspaceWritePath(
        path.join(callerOutDir, `${stem}.rk`),
        cwd,
        allowOutside,
      );
      canWriteRkInOutDir = true;
    } catch {
      // Containment failed: do NOT touch `callerOutDir`. Fall through to temp input file
      // and invoke `riksu build` WITHOUT `--allow-outside-workspace` so Rust returns E014.
      canWriteRkInOutDir = false;
    }
  }

  let tempInDir: string | undefined;
  let createdOutDir = false;
  let wroteRkPath: string | undefined;
  let inputRkPath: string;

  try {
    if (canWriteRkInOutDir && resolvedOutDir && resolvedRkInOutDir) {
      if (!existsSync(resolvedOutDir)) {
        mkdirSync(resolvedOutDir, { recursive: true });
        createdOutDir = true;
      }
      writeFileSync(resolvedRkInOutDir, rk, "utf8");
      wroteRkPath = resolvedRkInOutDir;
      inputRkPath = resolvedRkInOutDir;
    } else {
      tempInDir = mkdtempSync(path.join(os.tmpdir(), "riksu-builder-in-"));
      inputRkPath = path.join(tempInDir, `${stem}.rk`);
      writeFileSync(inputRkPath, rk, "utf8");
    }

    const args: string[] = ["build", inputRkPath, "--out-dir", callerOutDir];
    if (allowOutside) {
      args.push("--allow-outside-workspace");
    }
    if (attest) {
      args.push("--attest");
    }
    if (options.signingKeyEnv) {
      args.push("--signing-key", options.signingKeyEnv);
    }
    if (options.lockfile) {
      args.push("--lockfile", options.lockfile);
    }

    const res = runRiksu(bin, args, cwd);
    const ok = res.exitCode === 0;

    if (!ok) {
      if (wroteRkPath) {
        rmSync(wroteRkPath, { force: true });
      }
      if (createdOutDir && resolvedOutDir) {
        rmSync(resolvedOutDir, { recursive: true, force: true });
      }
      return {
        ok: false,
        rk,
        sourceSha256,
        exitCode: res.exitCode,
        stdout: res.stdout,
        stderr: res.stderr,
        diagnostics: parseCompilerDiagnostics(res.stderr),
        artifacts: {},
        outDir: callerOutDir,
      };
    }

    const readDir = resolvedOutDir ?? path.resolve(cwd, callerOutDir);
    const { artifacts, filePaths } = readArtifacts(readDir, stem, attest);
    return {
      ok: true,
      rk,
      sourceSha256,
      exitCode: res.exitCode,
      stdout: res.stdout,
      stderr: res.stderr,
      diagnostics: parseCompilerDiagnostics(res.stderr),
      artifacts,
      outDir: callerOutDir,
      files: {
        ...filePaths,
        ...(wroteRkPath ? { rk: wroteRkPath } : {}),
      },
    };
  } finally {
    if (tempInDir) {
      rmSync(tempInDir, { recursive: true, force: true });
    }
  }
}
