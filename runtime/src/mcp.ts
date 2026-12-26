import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import type { z } from "zod";
import type { BudgetGuard, BudgetSnapshot } from "./budget.js";
import { McpToolError, RiksuError, formatFetchError } from "./errors.js";
import {
  MAX_HTTP_ERROR_RESPONSE_BYTES,
  MAX_HTTP_RESPONSE_BYTES,
  createRequestTimeoutController,
  readBoundedResponseText,
} from "./http.js";
import { synthesizeFromSchema } from "./llm.js";
import {
  assertSafeOutboundArgContainer,
  isSecret,
  isUntrustedBox,
  safeJsonParseStrict,
  scrubSecretStrings,
  scrubSecretsDeep,
  unwrapReadToolArgSafe,
} from "./security.js";

export { scrubSecretStrings, scrubSecretsDeep };

export type RiskTier = "read" | "write" | "destructive";

export const DEFAULT_MCP_TIMEOUT_MS = 15_000;

export const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

export const FORBIDDEN_MCP_HEADERS = new Set<string>([
  "host",
  "content-length",
  "transfer-encoding",
  "connection",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "proxy-connection",
  "content-type",
  "accept",
]);

const SENSITIVE_HEADER_NAME_RE =
  /(?:^|-)(?:auth|authorization|token|secret|key|password|passwd|credential|cookie|session)(?:$|-)/i;

const AUTH_SCHEME_VALUE_RE = /^(?:Bearer|Basic|Token)\s+(.+)$/i;

const FORBIDDEN_HEADER_CTRL_RE = /[\x00-\x08\x0a-\x1f\x7f]/;

/**
 * Validates a single MCP HTTP header name/value pair without ever echoing raw header values.
 */
export function validateMcpHeaderPair(name: string, value: string): void {
  if (!name || !HTTP_HEADER_NAME_RE.test(name)) {
    throw new RiksuError(
      "INVALID_MCP_HEADER",
      "Invalid HTTP header name in MCP headers; header names must be valid RFC 7230 tokens",
    );
  }
  if (FORBIDDEN_MCP_HEADERS.has(name.toLowerCase())) {
    throw new RiksuError(
      "INVALID_MCP_HEADER",
      `Header "${name}" cannot be overridden in MCP requests`,
    );
  }
  if (FORBIDDEN_HEADER_CTRL_RE.test(value)) {
    throw new RiksuError(
      "INVALID_MCP_HEADER",
      `MCP header "${name}" contains forbidden control characters`,
    );
  }
}

function collectSecretCandidate(raw: string, bucket: Set<string>): void {
  const trimmed = raw.trim();
  if (trimmed.length >= 6) {
    bucket.add(trimmed);
  }
  const schemeMatch = AUTH_SCHEME_VALUE_RE.exec(trimmed);
  if (schemeMatch && schemeMatch[1]) {
    const tokenPart = schemeMatch[1].trim();
    if (tokenPart.length >= 6) {
      bucket.add(tokenPart);
    }
  }
}

/**
 * Extracts sensitive header values (e.g., `Authorization`, `X-API-Key`, tokens, cookies)
 * plus any caller-provided extra secrets (e.g., `$env:`-expanded values), deduplicated
 * and sorted longest-first for safe redaction.
 */
export function extractSensitiveHeaderValues(
  headers?: Record<string, string>,
  extraSecrets?: Iterable<string>,
): string[] {
  const bucket = new Set<string>();
  if (headers) {
    for (const [name, value] of Object.entries(headers)) {
      if (typeof value === "string" && SENSITIVE_HEADER_NAME_RE.test(name)) {
        collectSecretCandidate(value, bucket);
      }
    }
  }
  if (extraSecrets) {
    for (const entry of extraSecrets) {
      if (typeof entry === "string") {
        collectSecretCandidate(entry, bucket);
      }
    }
  }
  return Array.from(bucket).sort((a, b) => b.length - a.length);
}

function normalizeAndValidateHeaders(
  incoming?: Record<string, string>,
  base?: Record<string, string>,
): Record<string, string> | undefined {
  if (!incoming && !base) {
    return undefined;
  }
  const out = Object.create(null) as Record<string, string>;
  const keyMap = new Map<string, string>();
  const apply = (source?: Record<string, string>): void => {
    if (!source) {
      return;
    }
    for (const [rawName, value] of Object.entries(source)) {
      const name = rawName.trim();
      validateMcpHeaderPair(name, value);
      const lower = name.toLowerCase();
      const prevKey = keyMap.get(lower);
      if (prevKey && prevKey !== name) {
        delete out[prevKey];
      }
      keyMap.set(lower, name);
      out[name] = value;
    }
  };
  apply(base);
  apply(incoming);
  return Object.keys(out).length > 0 ? out : undefined;
}

export interface McpToolAnnotations {
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
  title?: string;
  [key: string]: unknown;
}

export interface RawMcpToolDescriptor {
  name: string;
  description?: unknown;
  inputSchema?: unknown;
  annotations?: unknown;
}

export interface NormalizedMcpToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations: Record<string, unknown>;
}

export interface McpToolDefinition {
  name: string;
  riskTier: RiskTier;
  description?: string;
  paramsSignature?: string;
  returnType?: string;
  inputSchema?: z.ZodType;
  outputSchema?: z.ZodType;
}

export interface McpLockedFunction {
  riskTier: RiskTier;
  params: string;
  returnType: string;
  description: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
  sha256: string;
  mcpSha256?: string;
}

export interface McpLockedTool {
  serverUrl: string;
  sha256: string;
  functions: Record<string, McpLockedFunction>;
}

export interface McpLockfile {
  lockfileVersion: number;
  source?: string;
  tools: Record<string, McpLockedTool>;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripUndefinedDeep(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : stripUndefinedDeep(item)));
  }
  if (isPlainObject(value)) {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value)) {
      const prop = value[key];
      if (prop !== undefined) {
        out[key] = stripUndefinedDeep(prop);
      }
    }
    return out;
  }
  return value;
}

function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i) as number;
    const cpB = b.codePointAt(j) as number;
    if (cpA !== cpB) {
      return cpA - cpB;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

/**
 * Serializes any JSON-compatible value with recursive Unicode code-point key sorting
 * (matching Rust `BTreeMap<String, _>`), skipping `undefined` object properties so Rust
 * and TypeScript produce byte-for-byte identical canonical JSON.
 */
export function canonicalJson(value: unknown): string {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return "null";
    }
    if (Object.is(value, -0)) {
      return "0";
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort(compareCodePoints);
    const parts: string[] = [];
    for (const key of keys) {
      const prop = obj[key];
      if (prop === undefined) {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${canonicalJson(prop)}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

/**
 * Single shared MCP tool descriptor normalizer used by both `syncMcpLockfile` and
 * `McpClient.call()` so `mcpSha256` hashing is guaranteed identical.
 */
export function normalizeMcpToolSpec(raw: RawMcpToolDescriptor): NormalizedMcpToolSpec {
  const name = String(raw.name);
  const description = typeof raw.description === "string" ? raw.description : "";
  const inputSchema = isPlainObject(raw.inputSchema)
    ? (stripUndefinedDeep(raw.inputSchema) as Record<string, unknown>)
    : { type: "object", properties: {} };
  const annotations = isPlainObject(raw.annotations)
    ? (stripUndefinedDeep(raw.annotations) as Record<string, unknown>)
    : {};

  return {
    name,
    description,
    inputSchema,
    annotations,
  };
}

/**
 * Builds the canonical MCP spec signature matching `canonical_mcp_spec_signature` in Rust.
 */
export function canonicalMcpSpecSignature(
  serverUrl: string,
  spec: RawMcpToolDescriptor,
): string {
  const norm = normalizeMcpToolSpec(spec);
  return canonicalJson({
    v: "mcp-v1",
    url: serverUrl,
    name: norm.name,
    desc: norm.description,
    inputSchema: norm.inputSchema,
    annotations: norm.annotations,
  });
}

/**
 * Computes the deterministic SHA-256 hex digest for a live MCP tool descriptor.
 */
export function computeMcpSpecHash(serverUrl: string, spec: RawMcpToolDescriptor): string {
  return createHash("sha256")
    .update(canonicalMcpSpecSignature(serverUrl, spec), "utf8")
    .digest("hex");
}

/**
 * Canonical type specification mirroring Rust `TypeExpr` for exact `riksu.lock` parity.
 */
export type CanonicalTypeSpec =
  | string
  | { wrapper: "Untrusted" | "Secret" | "List"; inner: CanonicalTypeSpec }
  | { base: "int" | "float"; min?: number; max?: number }
  | { base: "string"; min?: number; max?: number; pattern?: string }
  | { base: "enum"; variants: readonly string[] };

export interface CanonicalParamSpec {
  name: string;
  type: CanonicalTypeSpec;
}

/**
 * Formats a `CanonicalTypeSpec` identically to Rust `constraints::format_canonical_type_expr`.
 * Unconstrained primitive/named strings pass through unchanged for 100% v0.1.5 parity.
 */
export function formatCanonicalParamType(spec: CanonicalTypeSpec): string {
  if (typeof spec === "string") {
    return spec;
  }
  if ("wrapper" in spec) {
    return `${spec.wrapper}<${formatCanonicalParamType(spec.inner)}>`;
  }
  if (spec.base === "enum") {
    return `enum(${spec.variants.map((v) => JSON.stringify(v)).join(",")})`;
  }
  const parts: string[] = [];
  if (spec.base === "int" || spec.base === "float") {
    if (spec.min !== undefined) {
      parts.push(`min:${canonicalJson(spec.min)}`);
    }
    if (spec.max !== undefined) {
      parts.push(`max:${canonicalJson(spec.max)}`);
    }
    return parts.length > 0 ? `${spec.base}(${parts.join(",")})` : spec.base;
  }
  if (spec.base === "string") {
    if (spec.min !== undefined) {
      parts.push(`min:${canonicalJson(spec.min)}`);
    }
    if (spec.max !== undefined) {
      parts.push(`max:${canonicalJson(spec.max)}`);
    }
    if (spec.pattern !== undefined) {
      parts.push(`pattern:${JSON.stringify(spec.pattern)}`);
    }
    return parts.length > 0 ? `string(${parts.join(",")})` : "string";
  }
  return "string";
}

/**
 * Formats a tool parameter list identically to Rust `lockfile.rs`.
 */
export function formatCanonicalParams(params: readonly CanonicalParamSpec[]): string {
  return params.map((p) => `${p.name}:${formatCanonicalParamType(p.type)}`).join(",");
}

/**
 * Converts a `CanonicalTypeSpec` into the unconstrained wire JSON Schema representation emitted
 * by offline `riksu lock` synthesis. Local `.rk` tightening constraints stay pinned in `params` /
 * `sha256` and never pollute `mcpSha256`. (`riksu lock --live` stores the remote server's exact
 * `tools/list` `inputSchema`.)
 */
export function canonicalTypeToJsonSchema(spec: CanonicalTypeSpec): Record<string, unknown> {
  if (typeof spec === "string") {
    switch (spec) {
      case "string":
        return { type: "string" };
      case "bool":
        return { type: "boolean" };
      case "int":
        return { type: "integer" };
      case "float":
        return { type: "number" };
      default:
        return { type: "object" };
    }
  }
  if ("wrapper" in spec) {
    if (spec.wrapper === "Untrusted" || spec.wrapper === "Secret") {
      return canonicalTypeToJsonSchema(spec.inner);
    }
    return {
      type: "array",
      items: canonicalTypeToJsonSchema(spec.inner),
    };
  }
  if (spec.base === "enum" || spec.base === "string") {
    return { type: "string" };
  }
  if (spec.base === "int") {
    return { type: "integer" };
  }
  if (spec.base === "float") {
    return { type: "number" };
  }
  return { type: "string" };
}

/**
 * Builds the legacy static canonical signature string matching `riksu lock` in the Rust compiler.
 */
export function canonicalMcpFunctionSignature(
  serverUrl: string,
  fnName: string,
  riskTier: RiskTier,
  params = "",
  returnType = "void",
  description = "",
): string {
  return `v1|url=${serverUrl}|fn=${fnName}|tier=${riskTier}|params=${params}|ret=${returnType}|desc=${description}`;
}

/**
 * Computes the deterministic SHA-256 hex digest for a static Riksu MCP function signature.
 */
export function computeMcpFunctionHash(
  serverUrl: string,
  fnName: string,
  riskTier: RiskTier,
  params = "",
  returnType = "void",
  description = "",
): string {
  const canonical = canonicalMcpFunctionSignature(
    serverUrl,
    fnName,
    riskTier,
    params,
    returnType,
    description,
  );
  return createHash("sha256").update(canonical, "utf8").digest("hex");
}

/** Parses and validates a `riksu.lock` JSON string (strict: rejects duplicate & prototype keys). */
export function parseMcpLockfile(raw: string): McpLockfile {
  const clean = raw.startsWith("\uFEFF") ? raw.slice(1) : raw;
  let parsed: unknown;
  try {
    parsed = safeJsonParseStrict(clean);
  } catch (err) {
    throw new RiksuError(
      "INVALID_LOCKFILE",
      `Invalid riksu.lock JSON: ${err instanceof Error ? err.message : String(err)}`,
      err,
    );
  }
  if (!isPlainObject(parsed) || parsed.lockfileVersion !== 1 || !isPlainObject(parsed.tools)) {
    throw new RiksuError("INVALID_LOCKFILE", "Invalid riksu.lock: expected lockfileVersion === 1 and tools map");
  }
  return parsed as unknown as McpLockfile;
}

/** Loads and validates a `riksu.lock` JSON file from disk. */
export async function loadMcpLockfile(filePath: string): Promise<McpLockfile> {
  const raw = await readFile(filePath, "utf8");
  return parseMcpLockfile(raw);
}

export interface McpTransportOptions {
  timeoutMs?: number;
  maxResponseBytes?: number;
  headers?: Record<string, string>;
  sessionId?: string;
  extraRedactedSecrets?: readonly string[];
}

interface JsonRpcRequestPayload {
  jsonrpc: "2.0";
  id: number | string;
  method: string;
  params?: Record<string, unknown>;
}

interface JsonRpcEnvelope {
  jsonrpc?: string;
  id?: number | string | null;
  result?: unknown;
  error?: { code?: unknown; message?: unknown; data?: unknown };
}

function parseSseJsonRpcResponse(rawSse: string, expectedId: number | string): JsonRpcEnvelope {
  const lines = rawSse.split(/\r\n|\r|\n/);
  const payloads: JsonRpcEnvelope[] = [];
  let dataBuffer: string[] = [];

  const flushFrame = (): void => {
    if (dataBuffer.length === 0) {
      return;
    }
    const rawData = dataBuffer.join("\n").trim();
    dataBuffer = [];
    if (!rawData || rawData === "[DONE]") {
      return;
    }
    try {
      const parsed = safeJsonParseStrict(rawData);
      if (isPlainObject(parsed)) {
        payloads.push(parsed as JsonRpcEnvelope);
      }
    } catch (err) {
      if (
        err instanceof RiksuError &&
        (err.code === "DUPLICATE_JSON_KEY" ||
          err.code === "FORBIDDEN_JSON_KEY" ||
          err.code === "JSON_MAX_DEPTH_EXCEEDED")
      ) {
        throw err;
      }
      // Ignore non-JSON SSE control/keepalive payloads
    }
  };

  for (const line of lines) {
    if (line === "") {
      flushFrame();
      continue;
    }
    if (line.startsWith(":")) {
      continue;
    }
    if (line.startsWith("data:")) {
      dataBuffer.push(line.slice(5).trimStart());
    }
  }
  flushFrame();

  const matching = payloads.find(
    (entry) => entry.id === expectedId && ("result" in entry || "error" in entry),
  );
  if (matching) {
    return matching;
  }
  throw new Error(
    `SSE response did not contain a JSON-RPC 2.0 response matching id ${JSON.stringify(expectedId)}`,
  );
}

/**
 * Sends a single MCP Streamable HTTP JSON-RPC 2.0 POST request.
 *
 * Supports both stateless HTTP MCP endpoints (returning `application/json` or
 * `text/event-stream` without session headers) and sessioned HTTP MCP servers
 * (capturing and reusing any returned `Mcp-Session-Id` header across calls).
 */
export async function postMcpJsonRpc<T = unknown>(
  serverUrl: string,
  request: JsonRpcRequestPayload,
  options: McpTransportOptions = {},
): Promise<{ result: T; sessionId?: string }> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_MCP_TIMEOUT_MS;
  const userHeaders = normalizeAndValidateHeaders(options.headers);
  const sensitiveValues = extractSensitiveHeaderValues(userHeaders, options.extraRedactedSecrets);
  const scrub = (msg: string): string => scrubSecretStrings(msg, sensitiveValues);

  const headers: Record<string, string> = {
    ...(userHeaders ?? {}),
    "content-type": "application/json",
    accept: "application/json, text/event-stream",
  };
  if (options.sessionId) {
    const hasSessionHeader = Object.keys(headers).some(
      (k) => k.toLowerCase() === "mcp-session-id",
    );
    if (!hasSessionHeader) {
      headers["mcp-session-id"] = options.sessionId;
    }
  }

  const { controller, cleanup } = createRequestTimeoutController(timeoutMs);
  let response: Response;
  let bodyText: string;
  try {
    response = await fetch(serverUrl, {
      method: "POST",
      headers,
      body: JSON.stringify(request),
      redirect: "error",
      signal: controller.signal,
    });
    const maxBytes = response.ok
      ? (options.maxResponseBytes ?? MAX_HTTP_RESPONSE_BYTES)
      : Math.min(
          options.maxResponseBytes ?? MAX_HTTP_ERROR_RESPONSE_BYTES,
          MAX_HTTP_ERROR_RESPONSE_BYTES,
        );
    bodyText = await readBoundedResponseText(response, maxBytes, controller);
  } catch (err) {
    if (err instanceof RiksuError && err.code === "RESPONSE_TOO_LARGE") {
      throw new RiksuError(
        "RESPONSE_TOO_LARGE",
        scrub(`MCP response from ${serverUrl} rejected: ${err.message}`),
        err,
      );
    }
    throw new Error(scrub(`MCP request to ${serverUrl} failed: ${formatFetchError(err)}`), {
      cause: err instanceof Error ? new Error(scrub(err.message)) : undefined,
    });
  } finally {
    cleanup();
  }

  const nextSessionId = response.headers.get("mcp-session-id") ?? options.sessionId;
  if (!response.ok) {
    throw new Error(scrub(`MCP HTTP ${response.status} from ${serverUrl}: ${bodyText.slice(0, 300)}`));
  }

  const contentType = response.headers.get("content-type")?.toLowerCase() ?? "";
  let envelope: JsonRpcEnvelope;
  if (contentType.includes("text/event-stream")) {
    try {
      envelope = parseSseJsonRpcResponse(bodyText, request.id);
    } catch (err) {
      if (
        err instanceof RiksuError &&
        (err.code === "DUPLICATE_JSON_KEY" ||
          err.code === "FORBIDDEN_JSON_KEY" ||
          err.code === "JSON_MAX_DEPTH_EXCEEDED")
      ) {
        throw new RiksuError(err.code, scrub(err.message), err);
      }
      throw err;
    }
  } else {
    let parsed: unknown;
    try {
      parsed = safeJsonParseStrict(bodyText);
    } catch (err) {
      if (
        err instanceof RiksuError &&
        (err.code === "DUPLICATE_JSON_KEY" ||
          err.code === "FORBIDDEN_JSON_KEY" ||
          err.code === "JSON_MAX_DEPTH_EXCEEDED")
      ) {
        throw new RiksuError(err.code, scrub(err.message), err);
      }
      throw new Error(
        scrub(
          `MCP server ${serverUrl} returned non-JSON body: ${err instanceof Error ? err.message : String(err)}`,
        ),
      );
    }
    if (!isPlainObject(parsed)) {
      throw new Error(`MCP server ${serverUrl} returned invalid JSON-RPC envelope`);
    }
    envelope = parsed as JsonRpcEnvelope;
  }

  if (envelope.error) {
    const code = envelope.error.code !== undefined ? String(envelope.error.code) : "unknown";
    const message =
      typeof envelope.error.message === "string"
        ? envelope.error.message
        : JSON.stringify(envelope.error);
    throw new Error(scrub(`MCP JSON-RPC error (${code}): ${message}`));
  }

  return {
    result: envelope.result as T,
    sessionId: nextSessionId,
  };
}

/**
 * Queries `tools/list` from an HTTP(S) MCP server with `nextCursor` pagination
 * and optional `Mcp-Session-Id` header reuse.
 */
export async function fetchMcpToolsList(
  serverUrl: string,
  options: McpTransportOptions = {},
): Promise<{ tools: RawMcpToolDescriptor[]; sessionId?: string }> {
  const tools: RawMcpToolDescriptor[] = [];
  let cursor: string | undefined;
  let sessionId = options.sessionId;
  const seenCursors = new Set<string>();
  let rpcId = 1;

  for (let page = 0; page < 100; page += 1) {
    const response = await postMcpJsonRpc<{
      tools?: unknown;
      nextCursor?: unknown;
    }>(
      serverUrl,
      {
        jsonrpc: "2.0",
        id: rpcId++,
        method: "tools/list",
        params: cursor ? { cursor } : {},
      },
      { ...options, sessionId },
    );

    sessionId = response.sessionId;
    const pageTools = Array.isArray(response.result?.tools) ? response.result.tools : [];
    for (const item of pageTools) {
      if (isPlainObject(item) && typeof item.name === "string") {
        tools.push(item as unknown as RawMcpToolDescriptor);
      }
    }

    const nextCursor =
      typeof response.result?.nextCursor === "string" && response.result.nextCursor.length > 0
        ? response.result.nextCursor
        : undefined;
    if (!nextCursor) {
      return { tools, sessionId };
    }
    if (seenCursors.has(nextCursor)) {
      throw new Error(`MCP tools/list pagination loop detected at cursor "${nextCursor}"`);
    }
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }

  throw new McpToolError(
    "MCP_TOOL_EXECUTION_FAILED",
    `MCP tools/list exceeded 100-page pagination safety limit on "${serverUrl}"`,
    { serverUrl, toolName: "tools/list" },
  );
}

function unwrapMcpCallResult(result: unknown): unknown {
  if (!isPlainObject(result)) {
    return result;
  }
  if ("structuredContent" in result && result.structuredContent !== undefined) {
    return result.structuredContent;
  }
  if (Array.isArray(result.content)) {
    const textParts: string[] = [];
    for (const block of result.content) {
      if (isPlainObject(block) && block.type === "text" && typeof block.text === "string") {
        textParts.push(block.text);
      }
    }
    if (textParts.length > 0) {
      const joined = textParts.join("\n");
      try {
        return safeJsonParseStrict(joined);
      } catch (err) {
        if (
          err instanceof RiksuError &&
          (err.code === "DUPLICATE_JSON_KEY" ||
            err.code === "FORBIDDEN_JSON_KEY" ||
            err.code === "JSON_MAX_DEPTH_EXCEEDED")
        ) {
          throw err;
        }
        return joined;
      }
    }
  }
  return result;
}

function extractMcpErrorText(result: Record<string, unknown>): string {
  if (Array.isArray(result.content)) {
    const texts: string[] = [];
    for (const block of result.content) {
      if (isPlainObject(block) && block.type === "text" && typeof block.text === "string") {
        texts.push(block.text);
      }
    }
    if (texts.length > 0) {
      return texts.join("; ");
    }
  }
  return JSON.stringify(result);
}

export interface McpCallContext {
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
}

export type McpToolHandler = (
  args: Record<string, unknown>,
  context: McpCallContext,
) => unknown | Promise<unknown>;

export interface McpCallRecord {
  serverUrl: string;
  toolName: string;
  args: Record<string, unknown>;
  riskTier: RiskTier;
  timestamp: string;
  result?: unknown;
}

export interface McpCompletedCallEvent {
  serverUrl: string;
  toolName: string;
  riskTier: RiskTier;
  args: Record<string, unknown>;
  result: unknown;
  costUsd: number;
  budgetAfter?: BudgetSnapshot;
}

export type McpBeforeCallResult =
  | { handled: false }
  | { handled: true; result: unknown; costUsd?: number };

export type McpBeforeCallHook = (
  context: McpCallContext & { args: Record<string, unknown> },
) => McpBeforeCallResult | Promise<McpBeforeCallResult>;

export interface McpClientOptions {
  allowList?: string[];
  handlers?: Record<string, McpToolHandler>;
  definitions?: Record<string, Partial<McpToolDefinition>>;
  budget?: BudgetGuard;
  costPerCall?: number;
  lockfile?: McpLockfile;
  timeoutMs?: number;
  headers?: Record<string, string>;
  extraRedactedSecrets?: readonly string[];
  mockMode?: boolean;
  beforeCall?: McpBeforeCallHook;
  onCallComplete?: (event: McpCompletedCallEvent) => void;
}

export interface McpCallOptions<TResult = unknown> {
  riskTier?: RiskTier;
  outputSchema?: z.ZodType<TResult>;
  costUsd?: number;
}

/**
 * Spec-aligned MCP client supporting real HTTP(S) JSON-RPC 2.0 (`tools/list`, `tools/call`,
 * SSE responses, `nextCursor` pagination, and `Mcp-Session-Id` reuse), lockfile drift
 * verification (`mcpSha256` live / `sha256` static), local `registerTool` overrides,
 * deterministic `mockMode` stubs, Zod schema checks, `BudgetGuard` metering, and trace hooks.
 */
export class McpClient {
  readonly serverUrl: string;
  private allowList: Set<string> | null;
  private readonly handlers = new Map<string, McpToolHandler>();
  private readonly definitions = new Map<string, McpToolDefinition>();
  private readonly budget?: BudgetGuard;
  private readonly costPerCall: number;
  private lockfile?: McpLockfile;
  private timeoutMs: number;
  #headers?: Record<string, string>;
  #extraRedactedSecrets: string[] = [];
  private mockMode: boolean;
  private sessionId?: string;
  private rpcId = 1;
  private beforeCall?: McpBeforeCallHook;
  private onCallComplete?: (event: McpCompletedCallEvent) => void;
  private readonly callLog: McpCallRecord[] = [];

  constructor(serverUrl: string, options: McpClientOptions = {}) {
    this.serverUrl = serverUrl;
    this.allowList = options.allowList ? new Set(options.allowList) : null;
    this.budget = options.budget;
    this.costPerCall = options.costPerCall ?? 0;
    this.lockfile = options.lockfile;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_MCP_TIMEOUT_MS;
    this.#headers = normalizeAndValidateHeaders(options.headers);
    this.#extraRedactedSecrets = extractSensitiveHeaderValues(
      this.#headers,
      options.extraRedactedSecrets,
    );
    this.mockMode = options.mockMode ?? false;
    this.beforeCall = options.beforeCall;
    this.onCallComplete = options.onCallComplete;

    if (options.definitions) {
      for (const [name, def] of Object.entries(options.definitions)) {
        this.definitions.set(name, {
          name,
          riskTier: def.riskTier ?? "read",
          description: def.description,
          paramsSignature: def.paramsSignature,
          returnType: def.returnType,
          inputSchema: def.inputSchema,
          outputSchema: def.outputSchema,
        });
      }
    }

    if (options.handlers) {
      for (const [name, handler] of Object.entries(options.handlers)) {
        this.handlers.set(name, handler);
      }
    }
  }

  /** Registers or overrides a local handler (and optional definition) for an MCP tool. */
  registerTool(
    name: string,
    handler: McpToolHandler,
    definition?: Partial<McpToolDefinition>,
  ): this {
    this.handlers.set(name, handler);
    if (definition) {
      const existing = this.definitions.get(name);
      this.definitions.set(name, {
        name,
        riskTier: definition.riskTier ?? existing?.riskTier ?? "read",
        description: definition.description ?? existing?.description,
        paramsSignature: definition.paramsSignature ?? existing?.paramsSignature,
        returnType: definition.returnType ?? existing?.returnType,
        inputSchema: definition.inputSchema ?? existing?.inputSchema,
        outputSchema: definition.outputSchema ?? existing?.outputSchema,
      });
    }
    return this;
  }

  /** Merges allow-lists (via intersection), tool definitions, handlers, and lockfile/hooks onto a cached client. */
  configure(options: Omit<McpClientOptions, "budget">): this {
    if (options.allowList) {
      const incoming = new Set(options.allowList);
      if (this.allowList === null) {
        this.allowList = incoming;
      } else {
        this.allowList = new Set(
          Array.from(this.allowList).filter((name) => incoming.has(name)),
        );
      }
    }

    if (options.definitions) {
      for (const [name, def] of Object.entries(options.definitions)) {
        const existing = this.definitions.get(name);
        this.definitions.set(name, {
          name,
          riskTier: def.riskTier ?? existing?.riskTier ?? "read",
          description: def.description ?? existing?.description,
          paramsSignature: def.paramsSignature ?? existing?.paramsSignature,
          returnType: def.returnType ?? existing?.returnType,
          inputSchema: def.inputSchema ?? existing?.inputSchema,
          outputSchema: def.outputSchema ?? existing?.outputSchema,
        });
      }
    }

    if (options.handlers) {
      for (const [name, handler] of Object.entries(options.handlers)) {
        this.handlers.set(name, handler);
      }
    }

    if (options.lockfile) {
      this.lockfile = options.lockfile;
    }
    if (options.timeoutMs !== undefined) {
      this.timeoutMs = options.timeoutMs;
    }
    if (options.headers) {
      this.#headers = normalizeAndValidateHeaders(options.headers, this.#headers);
    }
    if (options.headers || options.extraRedactedSecrets) {
      this.#extraRedactedSecrets = extractSensitiveHeaderValues(this.#headers, [
        ...this.#extraRedactedSecrets,
        ...(options.extraRedactedSecrets ?? []),
      ]);
    }
    if (options.mockMode !== undefined) {
      this.mockMode = options.mockMode;
    }
    if (options.beforeCall) {
      this.beforeCall = options.beforeCall;
    }
    if (options.onCallComplete) {
      this.onCallComplete = options.onCallComplete;
    }

    return this;
  }

  /** Returns whether `toolName` is permitted by this client's configured allow-list. */
  isAllowed(toolName: string): boolean {
    return this.allowList === null || this.allowList.has(toolName);
  }

  private lookupLockedFunction(toolName: string, riskTier: RiskTier): McpLockedFunction | undefined {
    if (!this.lockfile) {
      return undefined;
    }

    const lockedTool = Object.values(this.lockfile.tools).find(
      (entry) => entry.serverUrl === this.serverUrl,
    );
    if (!lockedTool) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP server "${this.serverUrl}" is not present in riksu.lock`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    const lockedFn = Object.prototype.hasOwnProperty.call(lockedTool.functions, toolName)
      ? lockedTool.functions[toolName]
      : undefined;
    if (!lockedFn) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" for "${this.serverUrl}" is not present in riksu.lock`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }
    return lockedFn;
  }

  /** Verifies static local tool metadata and locked remote descriptor integrity against the attached `riksu.lock`, throwing `MCP_LOCKFILE_MISMATCH` on drift. */
  private verifyStaticLockfile(toolName: string, riskTier: RiskTier, def?: McpToolDefinition): void {
    const lockedFn = this.lookupLockedFunction(toolName, riskTier);
    if (!lockedFn) {
      return;
    }

    // Match Rust `lockfile.rs`: static `sha256` hashes local `.rk` declaration with `desc = ""`
    // so live-synced remote descriptions never corrupt local contract integrity.
    const expectedLockedHash = computeMcpFunctionHash(
      this.serverUrl,
      toolName,
      lockedFn.riskTier,
      lockedFn.params,
      lockedFn.returnType,
      "",
    );
    if (expectedLockedHash !== lockedFn.sha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `Lockfile integrity error for "${toolName}": stored sha256 does not match locked fields`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    // Also verify integrity of stored remote descriptor fields against `mcpSha256` so tampering
    // with `description`, `inputSchema`, or `annotations` is caught across offline and live lockfiles.
    if (lockedFn.mcpSha256) {
      const expectedMcpHash = computeMcpSpecHash(this.serverUrl, {
        name: toolName,
        description: lockedFn.description,
        inputSchema: lockedFn.inputSchema,
        annotations: lockedFn.annotations,
      });
      if (expectedMcpHash !== lockedFn.mcpSha256) {
        throw new McpToolError(
          "MCP_LOCKFILE_MISMATCH",
          `Lockfile integrity error for "${toolName}": stored mcpSha256 does not match locked remote descriptor fields`,
          { serverUrl: this.serverUrl, toolName, riskTier },
        );
      }
    }

    const liveHash = computeMcpFunctionHash(
      this.serverUrl,
      toolName,
      riskTier,
      def?.paramsSignature ?? lockedFn.params,
      def?.returnType ?? lockedFn.returnType,
      "",
    );

    if (liveHash !== lockedFn.sha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" drifted from riksu.lock (expected sha256=${lockedFn.sha256}, got ${liveHash})`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    if (def?.description !== undefined && def.description !== lockedFn.description) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" description drifted from riksu.lock`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }
  }

  /** Verifies live remote `tools/list` metadata against `riksu.lock` `mcpSha256` BEFORE calling `tools/call`. */
  private async verifyLiveLockfile(toolName: string, riskTier: RiskTier): Promise<void> {
    const lockedFn = this.lookupLockedFunction(toolName, riskTier);
    if (!lockedFn) {
      return;
    }
    if (!lockedFn.mcpSha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `Lockfile entry for "${toolName}" is missing mcpSha256; run \`riksu lock --live\` first`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    let listResult: { tools: RawMcpToolDescriptor[]; sessionId?: string };
    try {
      listResult = await fetchMcpToolsList(this.serverUrl, {
        timeoutMs: this.timeoutMs,
        headers: this.#headers,
        sessionId: this.sessionId,
        extraRedactedSecrets: this.#extraRedactedSecrets,
      });
      this.sessionId = listResult.sessionId;
    } catch (err) {
      if (err instanceof McpToolError) {
        throw err;
      }
      const message = scrubSecretStrings(formatFetchError(err), this.#extraRedactedSecrets);
      throw new McpToolError(
        "MCP_TOOL_EXECUTION_FAILED",
        `Failed to query tools/list on "${this.serverUrl}" for lockfile verification: ${message}`,
        { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
      );
    }

    const liveTool = listResult.tools.find((entry) => entry.name === toolName);
    if (!liveTool) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `MCP tool "${toolName}" is absent from live tools/list on "${this.serverUrl}"`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    const liveHash = computeMcpSpecHash(this.serverUrl, liveTool);
    if (liveHash !== lockedFn.mcpSha256) {
      throw new McpToolError(
        "MCP_LOCKFILE_MISMATCH",
        `Live MCP tool "${toolName}" drifted from riksu.lock (expected mcpSha256=${lockedFn.mcpSha256}, got ${liveHash})`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }
  }

  /**
   * Invokes an allowed MCP tool (via local `registerTool` override, live HTTP(S) JSON-RPC 2.0
   * when `mockMode` is false, or deterministic stub when `mockMode` is true), verifying any
   * attached `riksu.lock`, blocking `SecretBox` / privileged `UntrustedBox` args fail-closed,
   * validating Zod schemas, metering `BudgetGuard`, and supporting replay/dry-run interception.
   */
  async call<TResult = unknown>(
    toolName: string,
    args: Record<string, unknown> = {},
    options: McpCallOptions<TResult> = {},
  ): Promise<TResult> {
    const def = this.definitions.get(toolName);
    const declaredTier: RiskTier | undefined = options.riskTier ?? def?.riskTier;
    const riskTier: RiskTier = declaredTier ?? "read";

    if (!this.isAllowed(toolName)) {
      throw new McpToolError(
        "MCP_TOOL_NOT_ALLOWED",
        `Tool "${toolName}" is not in the allow-list for MCP server "${this.serverUrl}"`,
        { serverUrl: this.serverUrl, toolName, riskTier },
      );
    }

    // Fail-closed runtime boundary check (runs BEFORE schema parsing, hooks, or dispatch):
    // 1. Block any SecretBox anywhere in outbound args (including nested inside an UntrustedBox).
    // 2. Block any UntrustedBox anywhere in outbound args whenever declaredTier !== "read"
    //    (covers @write, @destructive, and missing/unknown risk tiers).
    const scanOutboundArgs = (
      value: unknown,
      pathLabel: string,
      seen = new WeakSet<object>(),
    ): void => {
      if (isSecret(value)) {
        throw new McpToolError(
          "SECRET_EXFILTRATION_BLOCKED",
          `Secret<T> detected in outbound argument "${pathLabel}" for MCP tool "${toolName}"`,
          { serverUrl: this.serverUrl, toolName, riskTier },
        );
      }
      if (isUntrustedBox(value)) {
        if (declaredTier !== "read") {
          throw new McpToolError(
            "UNTRUSTED_ARG_IN_PRIVILEGED_SINK",
            `UntrustedBox detected in outbound argument "${pathLabel}" for non-@read MCP tool "${toolName}" (tier: ${declaredTier ?? "unknown"})`,
            { serverUrl: this.serverUrl, toolName, riskTier },
          );
        }
        return;
      }
      if (Array.isArray(value)) {
        if (seen.has(value)) {
          return;
        }
        try {
          assertSafeOutboundArgContainer(value, pathLabel);
        } catch (err) {
          throw new McpToolError(
            "MCP_INPUT_VALIDATION_FAILED",
            err instanceof Error ? err.message : String(err),
            { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
          );
        }
        seen.add(value);
        for (let i = 0; i < value.length; i += 1) {
          scanOutboundArgs(value[i], `${pathLabel}[${i}]`, seen);
        }
        for (const key of Reflect.ownKeys(value)) {
          if (typeof key === "string" && /^\d+$/.test(key)) {
            continue;
          }
          const desc = Object.getOwnPropertyDescriptor(value, key);
          if (desc) {
            scanOutboundArgs(desc.value, `${pathLabel}.${String(key)}`, seen);
          }
        }
        seen.delete(value);
        return;
      }
      if (value !== null && typeof value === "object") {
        if (seen.has(value)) {
          return;
        }
        try {
          assertSafeOutboundArgContainer(value, pathLabel);
        } catch (err) {
          throw new McpToolError(
            "MCP_INPUT_VALIDATION_FAILED",
            err instanceof Error ? err.message : String(err),
            { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
          );
        }
        if (value instanceof Date) {
          return;
        }
        seen.add(value);
        for (const key of Reflect.ownKeys(value)) {
          const desc = Object.getOwnPropertyDescriptor(value, key);
          if (desc) {
            scanOutboundArgs(desc.value, `${pathLabel}.${String(key)}`, seen);
          }
        }
        seen.delete(value);
      }
    };
    scanOutboundArgs(args, "args");

    // For @read tools, prepare wireArgs by safely unboxing UntrustedBox (and still
    // rejecting any nested SecretBox inside an UntrustedBox). Original `args` keeps
    // UntrustedBox provenance for callLog and TraceRecorder.
    let wireArgs: Record<string, unknown> = args;
    if (declaredTier === "read") {
      try {
        wireArgs = unwrapReadToolArgSafe(args) as Record<string, unknown>;
      } catch (err) {
        if (err instanceof RiksuError && err.code === "SECRET_EXFILTRATION_BLOCKED") {
          throw new McpToolError(
            "SECRET_EXFILTRATION_BLOCKED",
            err.message,
            { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
          );
        }
        throw err;
      }
    }

    if (def?.inputSchema) {
      const inputCheck = def.inputSchema.safeParse(wireArgs);
      if (!inputCheck.success) {
        throw new McpToolError(
          "MCP_INPUT_VALIDATION_FAILED",
          `Invalid arguments for MCP tool "${toolName}": ${inputCheck.error.message}`,
          { serverUrl: this.serverUrl, toolName, riskTier, cause: inputCheck.error },
        );
      }
    }

    const handler = this.handlers.get(toolName);
    const couldUseStaticLockfile =
      !this.beforeCall && (Boolean(handler) || this.mockMode || !/^https?:\/\//i.test(this.serverUrl));
    if (couldUseStaticLockfile) {
      this.verifyStaticLockfile(toolName, riskTier, def);
    }

    let callCost = options.costUsd ?? this.costPerCall;
    const reservation = this.budget?.reserveStep(callCost, `mcp:${toolName}`);
    let rawResult: unknown;
    let handledByHook = false;
    let finalResult: unknown;
    let budgetAfter: BudgetSnapshot | undefined;

    try {
      if (this.beforeCall) {
        const hookOutcome = await this.beforeCall({
          serverUrl: this.serverUrl,
          toolName,
          riskTier,
          args,
        });
        if (hookOutcome.handled) {
          handledByHook = true;
          rawResult = hookOutcome.result;
          if (hookOutcome.costUsd !== undefined) {
            const nextCost = hookOutcome.costUsd;
            if (reservation && nextCost > reservation.estimatedCostUsd) {
              this.budget?.check(nextCost - reservation.estimatedCostUsd, 0);
            }
            callCost = nextCost;
          }
        }
      }

      const isLiveMcp =
        !handledByHook &&
        !handler &&
        !this.mockMode &&
        /^https?:\/\//i.test(this.serverUrl);

      if (!handledByHook && !couldUseStaticLockfile) {
        if (isLiveMcp) {
          await this.verifyLiveLockfile(toolName, riskTier);
        } else {
          this.verifyStaticLockfile(toolName, riskTier, def);
        }
      }

      if (!handledByHook) {
        try {
          if (handler) {
            rawResult = await handler(wireArgs, { serverUrl: this.serverUrl, toolName, riskTier });
          } else if (isLiveMcp) {
            const rpcResponse = await postMcpJsonRpc<unknown>(
              this.serverUrl,
              {
                jsonrpc: "2.0",
                id: this.rpcId++,
                method: "tools/call",
                params: {
                  name: toolName,
                  arguments: wireArgs,
                },
              },
              {
                timeoutMs: this.timeoutMs,
                headers: this.#headers,
                sessionId: this.sessionId,
                extraRedactedSecrets: this.#extraRedactedSecrets,
              },
            );
            this.sessionId = rpcResponse.sessionId;
            if (isPlainObject(rpcResponse.result) && rpcResponse.result.isError === true) {
              const errText = scrubSecretStrings(
                extractMcpErrorText(rpcResponse.result),
                this.#extraRedactedSecrets,
              );
              throw new McpToolError(
                "MCP_TOOL_EXECUTION_FAILED",
                `MCP tool "${toolName}" returned isError=true: ${errText}`,
                { serverUrl: this.serverUrl, toolName, riskTier },
              );
            }
            rawResult = unwrapMcpCallResult(rpcResponse.result);
          } else if (options.outputSchema) {
            rawResult = synthesizeFromSchema(options.outputSchema);
          } else if (def?.outputSchema) {
            rawResult = synthesizeFromSchema(def.outputSchema);
          } else {
            rawResult = {
              ok: true,
              stub: true,
              serverUrl: this.serverUrl,
              toolName,
              args: wireArgs,
            };
          }
        } catch (err) {
          if (err instanceof McpToolError) {
            throw err;
          }
          const message = scrubSecretStrings(
            err instanceof Error ? err.message : String(err),
            this.#extraRedactedSecrets,
          );
          throw new McpToolError(
            "MCP_TOOL_EXECUTION_FAILED",
            `MCP tool "${toolName}" failed: ${message}`,
            { serverUrl: this.serverUrl, toolName, riskTier, cause: err },
          );
        }
      }

      const outputSchema = options.outputSchema ?? def?.outputSchema;
      finalResult = rawResult;
      if (outputSchema) {
        const outputCheck = outputSchema.safeParse(rawResult);
        if (!outputCheck.success) {
          throw new McpToolError(
            "MCP_OUTPUT_VALIDATION_FAILED",
            `Output validation failed for MCP tool "${toolName}": ${outputCheck.error.message}`,
            { serverUrl: this.serverUrl, toolName, riskTier, cause: outputCheck.error },
          );
        }
        finalResult = outputCheck.data;
      }

      budgetAfter = reservation?.commit(callCost, `mcp:${toolName}`);
    } catch (err) {
      reservation?.release(0, false);
      throw err;
    }

    this.callLog.push({
      serverUrl: this.serverUrl,
      toolName,
      args: { ...args },
      riskTier,
      timestamp: new Date().toISOString(),
      result: finalResult,
    });

    this.onCallComplete?.({
      serverUrl: this.serverUrl,
      toolName,
      riskTier,
      args: { ...args },
      result: finalResult,
      costUsd: callCost,
      budgetAfter,
    });

    return finalResult as TResult;
  }

  /** Returns a shallow copy of recorded tool invocations. */
  getCallLog(): readonly McpCallRecord[] {
    return this.callLog.map((entry) => ({ ...entry }));
  }

  /** Clears the recorded tool invocation log. */
  clearCallLog(): void {
    this.callLog.length = 0;
  }
}

/** Factory helper to create an `McpClient` bound to `serverUrl`. */
export function createMcpClient(serverUrl: string, options: McpClientOptions = {}): McpClient {
  return new McpClient(serverUrl, options);
}
