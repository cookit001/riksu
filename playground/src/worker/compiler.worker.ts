/// <reference lib="webworker" />

import { loadRiksuWasm, type RiksuWasmCompiler } from "../../riksu-wasm.js";
import wasmUrl from "../../riksu_wasm.wasm?url";
import type { WorkerRequest, WorkerResponse } from "../types";

let compilerPromise: Promise<RiksuWasmCompiler> | null = null;

function getCompiler(): Promise<RiksuWasmCompiler> {
  if (!compilerPromise) {
    const next = loadRiksuWasm(wasmUrl).catch((err: unknown) => {
      compilerPromise = null;
      throw err;
    });
    compilerPromise = next;
    return next;
  }
  return compilerPromise;
}

self.addEventListener("message", async (event: MessageEvent<WorkerRequest>) => {
  const msg = event.data;
  if (
    !msg ||
    (msg.type !== "compile" &&
      msg.type !== "verifyLock" &&
      msg.type !== "inspectGraph" &&
      msg.type !== "checkRegex")
  ) {
    return;
  }

  try {
    const compiler = await getCompiler();
    const start = performance.now();

    if (msg.type === "compile") {
      const raw = compiler.compileSource(msg.source);
      const durationMs = performance.now() - start;
      const response: WorkerResponse = {
        type: "result",
        requestId: msg.requestId,
        result: {
          ok: raw.ok,
          typescript: raw.typescript,
          manifest: raw.manifest,
          lockfile: raw.lockfile ?? null,
          diagnostics: raw.diagnostics,
        },
        durationMs,
      };
      self.postMessage(response);
      return;
    }

    if (msg.type === "verifyLock") {
      const raw = compiler.verifyMcpLock(msg.source, msg.lockJson);
      const durationMs = performance.now() - start;
      const response: WorkerResponse = {
        type: "verifyLockResult",
        requestId: msg.requestId,
        result: {
          ok: raw.ok,
          expectedLockfile: raw.expectedLockfile ?? null,
          computedHashes: raw.computedHashes ?? {},
          diagnostics: raw.diagnostics,
        },
        durationMs,
      };
      self.postMessage(response);
      return;
    }

    if (msg.type === "checkRegex") {
      const synthetic = `schema __RegexProbe {\n    v: string(min: 1, max: 64, pattern: ${JSON.stringify(msg.pattern)})\n}\n`;
      const raw = compiler.checkSource(synthetic);
      const durationMs = performance.now() - start;
      const response: WorkerResponse = {
        type: "checkRegexResult",
        requestId: msg.requestId,
        result: {
          pattern: msg.pattern,
          ok: raw.ok,
          diagnostics: raw.diagnostics,
          durationMs,
        },
      };
      self.postMessage(response);
      return;
    }

    const raw = compiler.inspectTaintGraph(msg.source);
    const durationMs = performance.now() - start;
    const response: WorkerResponse = {
      type: "inspectGraphResult",
      requestId: msg.requestId,
      result: {
        ok: raw.ok,
        diagnostics: raw.diagnostics,
        astSummary: raw.astSummary,
        nodes: raw.nodes,
        edges: raw.edges,
      },
      durationMs,
    };
    self.postMessage(response);
  } catch (err) {
    const response: WorkerResponse = {
      type: "error",
      channel: msg.type,
      requestId: msg.requestId,
      message: err instanceof Error ? err.message : String(err),
    };
    self.postMessage(response);
  }
});
