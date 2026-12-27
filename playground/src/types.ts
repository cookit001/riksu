export interface WasmDiagnostic {
  code: string;
  severity: "error" | "warning" | string;
  message: string;
  line: number;
  col: number;
  endLine: number;
  endCol: number;
  hint: string | null;
  formatted: string;
}

export interface WasmCompileResult {
  ok: boolean;
  typescript: string;
  manifest: string;
  lockfile: string | null;
  diagnostics: WasmDiagnostic[];
}

export interface WasmVerifyLockResult {
  ok: boolean;
  expectedLockfile: string | null;
  computedHashes: Record<string, string>;
  diagnostics: WasmDiagnostic[];
}

export interface AstToolFnSummary {
  name: string;
  riskTier: string;
  params: string[];
  returnType: string;
  line: number;
}

export interface AstToolSummary {
  name: string;
  mcpUrl: string;
  functions: AstToolFnSummary[];
  line: number;
}

export interface AstSchemaFieldSummary {
  name: string;
  type: string;
}

export interface AstSchemaSummary {
  name: string;
  fields: AstSchemaFieldSummary[];
  containsSecret: boolean;
  line: number;
}

export interface AstRouteTierSummary {
  tier: string;
  model: string;
}

export interface AstBudgetSummary {
  maxCost: number | null;
  maxSteps: number | null;
  valid: boolean;
  line: number;
}

export interface AstMethodSummary {
  name: string;
  params: string[];
  returnType: string;
  line: number;
}

export interface AstAgentSummary {
  name: string;
  model: string;
  route: AstRouteTierSummary[];
  budget: AstBudgetSummary | null;
  uses: string[];
  methods: AstMethodSummary[];
  line: number;
}

export interface AstSummary {
  tools: AstToolSummary[];
  schemas: AstSchemaSummary[];
  agents: AstAgentSummary[];
}

export interface TaintNode {
  id: string;
  kind: "untrusted" | "secret" | "sanitized" | "prompt_sink" | "tool_sink" | "log_sink" | "return_sink" | string;
  label: string;
  detail: string;
  method: string;
  line: number;
  col: number;
}

export interface TaintEdge {
  id: string;
  from: string;
  to: string;
  kind: "taint_flow" | "secret_flow" | "sanitized_flow" | "blocked_edge" | string;
  label: string;
  method: string;
  diagnosticCode: string | null;
  line: number;
  col: number;
}

export interface WasmTaintInspectionResult {
  ok: boolean;
  diagnostics: WasmDiagnostic[];
  astSummary: AstSummary;
  nodes: TaintNode[];
  edges: TaintEdge[];
}

export interface WasmRegexCheckResult {
  pattern: string;
  ok: boolean;
  diagnostics: WasmDiagnostic[];
  durationMs: number;
}

export type WorkerRequest =
  | {
      type: "compile";
      requestId: number;
      source: string;
    }
  | {
      type: "verifyLock";
      requestId: number;
      source: string;
      lockJson: string;
    }
  | {
      type: "inspectGraph";
      requestId: number;
      source: string;
    }
  | {
      type: "checkRegex";
      requestId: number;
      pattern: string;
    };

export type WorkerResponse =
  | {
      type: "result";
      requestId: number;
      result: WasmCompileResult;
      durationMs: number;
    }
  | {
      type: "verifyLockResult";
      requestId: number;
      result: WasmVerifyLockResult;
      durationMs: number;
    }
  | {
      type: "inspectGraphResult";
      requestId: number;
      result: WasmTaintInspectionResult;
      durationMs: number;
    }
  | {
      type: "checkRegexResult";
      requestId: number;
      result: WasmRegexCheckResult;
    }
  | {
      type: "error";
      channel: "compile" | "verifyLock" | "inspectGraph" | "checkRegex";
      requestId: number;
      message: string;
    };

export type ToggleScenarioId =
  | "taint-injection"
  | "budget-cap"
  | "mcp-return-smuggling"
  | "payout-bounds"
  | "secret-oracle";

export type PresetId =
  | ToggleScenarioId
  | "undeclared-tool"
  | "missing-budget"
  | "support-agent"
  | "cascade-agent"
  | "gate-bypass"
  | "secret-leak";

export type OutputTab = "diagnostics" | "typescript" | "manifest";

export type TierId = 1 | 2 | 3 | 4;

export interface PlaygroundState {
  tier: TierId;
  presetId: PresetId;
  broken: boolean;
  source: string;
  lockJson: string | null;
}
