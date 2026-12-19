import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type {
  WasmCompileResult,
  WasmTaintInspectionResult,
  WasmVerifyLockResult,
  WorkerRequest,
  WorkerResponse,
} from "../types";

const DEBOUNCE_MS = 120;

export interface UseRiksuWorkerState {
  status: "loading" | "compiling" | "ready" | "error";
  result: WasmCompileResult | null;
  lockResult: WasmVerifyLockResult | null;
  graphResult: WasmTaintInspectionResult | null;
  durationMs: number | null;
  workerError: string | null;
  compileDebounced: (source: string) => void;
  compileNow: (source: string) => void;
  verifyLockDebounced: (source: string, lockJson: string) => void;
  verifyLockNow: (source: string, lockJson: string) => void;
  inspectGraphDebounced: (source: string) => void;
  inspectGraphNow: (source: string) => void;
}

export function useRiksuWorker(): UseRiksuWorkerState {
  const workerRef = useRef<Worker | null>(null);
  const compileReqIdRef = useRef(0);
  const lockReqIdRef = useRef(0);
  const graphReqIdRef = useRef(0);

  const compileTimerRef = useRef<number | null>(null);
  const lockTimerRef = useRef<number | null>(null);
  const graphTimerRef = useRef<number | null>(null);

  const [status, setStatus] = useState<"loading" | "compiling" | "ready" | "error">("loading");
  const [result, setResult] = useState<WasmCompileResult | null>(null);
  const [lockResult, setLockResult] = useState<WasmVerifyLockResult | null>(null);
  const [graphResult, setGraphResult] = useState<WasmTaintInspectionResult | null>(null);
  const [durationMs, setDurationMs] = useState<number | null>(null);
  const [workerError, setWorkerError] = useState<string | null>(null);

  useEffect(() => {
    const worker = new Worker(new URL("../worker/compiler.worker.ts", import.meta.url), {
      type: "module",
    });
    workerRef.current = worker;

    const handleMessage = (event: MessageEvent<WorkerResponse>) => {
      const data = event.data;
      if (!data) {
        return;
      }

      if (data.type === "result") {
        if (data.requestId !== compileReqIdRef.current) return;
        setResult(data.result);
        setDurationMs(data.durationMs);
        setWorkerError(null);
        setStatus("ready");
      } else if (data.type === "verifyLockResult") {
        if (data.requestId !== lockReqIdRef.current) return;
        setLockResult(data.result);
        setDurationMs(data.durationMs);
        setWorkerError(null);
        setStatus("ready");
      } else if (data.type === "inspectGraphResult") {
        if (data.requestId !== graphReqIdRef.current) return;
        setGraphResult(data.result);
        setDurationMs(data.durationMs);
        setWorkerError(null);
        setStatus("ready");
      } else {
        const expectedId =
          data.channel === "compile"
            ? compileReqIdRef.current
            : data.channel === "verifyLock"
              ? lockReqIdRef.current
              : graphReqIdRef.current;
        if (data.requestId !== expectedId) return;
        setWorkerError(data.message);
        setStatus("error");
      }
    };

    const handleError = (event: ErrorEvent) => {
      setWorkerError(event.message || "Compiler Web Worker failed to start.");
      setStatus("error");
    };

    worker.addEventListener("message", handleMessage);
    worker.addEventListener("error", handleError);

    return () => {
      if (compileTimerRef.current !== null) window.clearTimeout(compileTimerRef.current);
      if (lockTimerRef.current !== null) window.clearTimeout(lockTimerRef.current);
      if (graphTimerRef.current !== null) window.clearTimeout(graphTimerRef.current);
      worker.removeEventListener("message", handleMessage);
      worker.removeEventListener("error", handleError);
      worker.terminate();
      workerRef.current = null;
    };
  }, []);

  const dispatchCompile = useCallback((source: string) => {
    const worker = workerRef.current;
    if (!worker) return;
    const nextId = ++compileReqIdRef.current;
    setStatus((prev) => (prev === "loading" ? "loading" : "compiling"));
    const payload: WorkerRequest = { type: "compile", requestId: nextId, source };
    worker.postMessage(payload);
  }, []);

  const dispatchVerifyLock = useCallback((source: string, lockJson: string) => {
    const worker = workerRef.current;
    if (!worker) return;
    const nextId = ++lockReqIdRef.current;
    const payload: WorkerRequest = { type: "verifyLock", requestId: nextId, source, lockJson };
    worker.postMessage(payload);
  }, []);

  const dispatchInspectGraph = useCallback((source: string) => {
    const worker = workerRef.current;
    if (!worker) return;
    const nextId = ++graphReqIdRef.current;
    const payload: WorkerRequest = { type: "inspectGraph", requestId: nextId, source };
    worker.postMessage(payload);
  }, []);

  const compileNow = useCallback(
    (source: string) => {
      if (compileTimerRef.current !== null) {
        window.clearTimeout(compileTimerRef.current);
        compileTimerRef.current = null;
      }
      dispatchCompile(source);
    },
    [dispatchCompile],
  );

  const compileDebounced = useCallback(
    (source: string) => {
      if (compileTimerRef.current !== null) window.clearTimeout(compileTimerRef.current);
      compileTimerRef.current = window.setTimeout(() => {
        compileTimerRef.current = null;
        dispatchCompile(source);
      }, DEBOUNCE_MS);
    },
    [dispatchCompile],
  );

  const verifyLockNow = useCallback(
    (source: string, lockJson: string) => {
      if (lockTimerRef.current !== null) {
        window.clearTimeout(lockTimerRef.current);
        lockTimerRef.current = null;
      }
      dispatchVerifyLock(source, lockJson);
    },
    [dispatchVerifyLock],
  );

  const verifyLockDebounced = useCallback(
    (source: string, lockJson: string) => {
      if (lockTimerRef.current !== null) window.clearTimeout(lockTimerRef.current);
      lockTimerRef.current = window.setTimeout(() => {
        lockTimerRef.current = null;
        dispatchVerifyLock(source, lockJson);
      }, DEBOUNCE_MS);
    },
    [dispatchVerifyLock],
  );

  const inspectGraphNow = useCallback(
    (source: string) => {
      if (graphTimerRef.current !== null) {
        window.clearTimeout(graphTimerRef.current);
        graphTimerRef.current = null;
      }
      dispatchInspectGraph(source);
    },
    [dispatchInspectGraph],
  );

  const inspectGraphDebounced = useCallback(
    (source: string) => {
      if (graphTimerRef.current !== null) window.clearTimeout(graphTimerRef.current);
      graphTimerRef.current = window.setTimeout(() => {
        graphTimerRef.current = null;
        dispatchInspectGraph(source);
      }, DEBOUNCE_MS);
    },
    [dispatchInspectGraph],
  );

  return {
    status,
    result,
    lockResult,
    graphResult,
    durationMs,
    workerError,
    compileDebounced,
    compileNow,
    verifyLockDebounced,
    verifyLockNow,
    inspectGraphDebounced,
    inspectGraphNow,
  };
}
