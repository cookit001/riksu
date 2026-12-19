export interface RawWasmDiagnostic {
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

export interface RawWasmCheckResult {
  ok: boolean;
  diagnostics: RawWasmDiagnostic[];
}

export interface RawWasmCompileResult {
  ok: boolean;
  typescript: string;
  manifest: string;
  lockfile: string | null;
  diagnostics: RawWasmDiagnostic[];
}

export interface RawWasmVerifyLockResult {
  ok: boolean;
  expectedLockfile: string | null;
  computedHashes: Record<string, string>;
  diagnostics: RawWasmDiagnostic[];
}

export interface RawAstToolFnSummary {
  name: string;
  riskTier: string;
  params: string[];
  returnType: string;
  line: number;
}

export interface RawAstToolSummary {
  name: string;
  mcpUrl: string;
  functions: RawAstToolFnSummary[];
  line: number;
}

export interface RawAstSchemaFieldSummary {
  name: string;
  type: string;
}

export interface RawAstSchemaSummary {
  name: string;
  fields: RawAstSchemaFieldSummary[];
  containsSecret: boolean;
  line: number;
}

export interface RawAstRouteTierSummary {
  tier: string;
  model: string;
}

export interface RawAstBudgetSummary {
  maxCost: number | null;
  maxSteps: number | null;
  valid: boolean;
  line: number;
}

export interface RawAstMethodSummary {
  name: string;
  params: string[];
  returnType: string;
  line: number;
}

export interface RawAstAgentSummary {
  name: string;
  model: string;
  route: RawAstRouteTierSummary[];
  budget: RawAstBudgetSummary | null;
  uses: string[];
  methods: RawAstMethodSummary[];
  line: number;
}

export interface RawAstSummary {
  tools: RawAstToolSummary[];
  schemas: RawAstSchemaSummary[];
  agents: RawAstAgentSummary[];
}

export interface RawTaintNode {
  id: string;
  kind: "untrusted" | "secret" | "sanitized" | "prompt_sink" | "tool_sink" | "log_sink" | "return_sink" | string;
  label: string;
  detail: string;
  method: string;
  line: number;
  col: number;
}

export interface RawTaintEdge {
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

export interface RawWasmTaintInspectionResult {
  ok: boolean;
  diagnostics: RawWasmDiagnostic[];
  astSummary: RawAstSummary;
  nodes: RawTaintNode[];
  edges: RawTaintEdge[];
}

export interface RiksuWasmCompiler {
  checkSource(sourceCode: string): RawWasmCheckResult;
  compileSource(sourceCode: string): RawWasmCompileResult;
  verifyMcpLock(sourceCode: string, lockJson: string): RawWasmVerifyLockResult;
  inspectTaintGraph(sourceCode: string): RawWasmTaintInspectionResult;
}

export function loadRiksuWasm(source?: string | URL | BufferSource): Promise<RiksuWasmCompiler>;
