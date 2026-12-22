import { RiksuBuilderError } from "./errors.js";
import type {
  AgentDecl,
  AnySchemaDecl,
  AnyTypeNode,
  BlockNode,
  ExprNode,
  ParamDef,
  ProgramDecl,
  StmtNode,
  TemplatePartNode,
  ToolDef,
} from "./types.js";
import {
  assertFiniteNumber,
  assertNoUnsafeTripleQuotes,
  assertSafeInteger,
  assertValidEnumVariants,
  assertValidIdentifier,
  assertValidRouteTier,
  assertValidString,
  assertValidToolFnRef,
} from "./validation.js";

const VALID_RISK_TIERS: ReadonlySet<string> = new Set(["read", "write", "destructive"]);
const VALID_UNARY_OPS: ReadonlySet<string> = new Set(["!", "-"]);
const VALID_BINARY_OPS: ReadonlySet<string> = new Set([
  "+",
  "-",
  "*",
  "/",
  "==",
  "!=",
  "<",
  "<=",
  ">",
  ">=",
  "&&",
  "||",
]);

const INDENT_UNIT = "    ";

function indent(level: number): string {
  return INDENT_UNIT.repeat(level);
}

/**
 * Escapes a literal segment for a single-quoted `.rk` string literal (`"..."`).
 * Matches the escape sequences supported by `compiler/src/lexer/mod.rs`.
 */
export function escapeSingleString(text: string): string {
  assertValidString(text, "string literal");
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i] ?? "";
    switch (ch) {
      case "\\":
        out += "\\\\";
        break;
      case '"':
        out += '\\"';
        break;
      case "\n":
        out += "\\n";
        break;
      case "\r":
        out += "\\r";
        break;
      case "\t":
        out += "\\t";
        break;
      case "{":
        out += "\\{";
        break;
      case "}":
        out += "\\}";
        break;
      default:
        out += ch;
        break;
    }
  }
  return out;
}

/**
 * Escapes a literal segment for a triple-quoted `.rk` prompt literal (`"""..."""`).
 *
 * Ensures:
 * - No NUL or forbidden BiDi control chars
 * - Backslashes, `{`, `}`, and `\r` are escaped
 * - Any run of 3+ quotes (`"""`) is escaped so it cannot close the prompt early
 * - When `isLastSegment` is true, any trailing quote run (`"+$`) is escaped so it
 *   cannot merge with the closing `"""` delimiter to form `""""`.
 */
export function escapeTripleStringSegment(text: string, isLastSegment: boolean): string {
  assertValidString(text, "prompt literal segment");
  let out = "";
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i] ?? "";
    switch (ch) {
      case "\\":
        out += "\\\\";
        break;
      case "{":
        out += "\\{";
        break;
      case "}":
        out += "\\}";
        break;
      case "\r":
        out += "\\r";
        break;
      default:
        out += ch;
        break;
    }
  }

  // Run in a single non-overlapping pass so escaped trailing quotes are never re-escaped.
  const quoteRe = isLastSegment ? /("{3,}|"+$)/g : /"{3,}/g;
  out = out.replace(quoteRe, (match) => '\\"'.repeat(match.length));

  return out;
}

function formatNumber(value: number, label: string): string {
  assertFiniteNumber(value, label);
  return Object.is(value, -0) ? "0" : String(value);
}

export function emitType(node: AnyTypeNode): string {
  if (!node || typeof node !== "object" || Array.isArray(node)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Type node must be an object");
  }
  const anyNode = node as {
    readonly kind: string;
    readonly constraints?: { readonly min?: number; readonly max?: number; readonly pattern?: string };
    readonly variants?: readonly string[];
    readonly inner?: AnyTypeNode;
    readonly name?: string;
  };

  switch (anyNode.kind) {
    case "string": {
      const c = anyNode.constraints;
      if (!c || (c.min === undefined && c.max === undefined && c.pattern === undefined)) {
        return "string";
      }
      const parts: string[] = [];
      if (c.min !== undefined) {
        parts.push(`min: ${formatNumber(assertSafeInteger(c.min, "string min constraint"), "string min constraint")}`);
      }
      if (c.max !== undefined) {
        parts.push(`max: ${formatNumber(assertSafeInteger(c.max, "string max constraint"), "string max constraint")}`);
      }
      if (c.pattern !== undefined) {
        parts.push(`pattern: "${escapeSingleString(c.pattern)}"`);
      }
      return `string(${parts.join(", ")})`;
    }
    case "int": {
      const c = anyNode.constraints;
      if (!c || (c.min === undefined && c.max === undefined)) {
        return "int";
      }
      const parts: string[] = [];
      if (c.min !== undefined) {
        parts.push(`min: ${formatNumber(assertSafeInteger(c.min, "int min constraint"), "int min constraint")}`);
      }
      if (c.max !== undefined) {
        parts.push(`max: ${formatNumber(assertSafeInteger(c.max, "int max constraint"), "int max constraint")}`);
      }
      return `int(${parts.join(", ")})`;
    }
    case "float": {
      const c = anyNode.constraints;
      if (!c || (c.min === undefined && c.max === undefined)) {
        return "float";
      }
      const parts: string[] = [];
      if (c.min !== undefined) {
        parts.push(`min: ${formatNumber(c.min, "float min constraint")}`);
      }
      if (c.max !== undefined) {
        parts.push(`max: ${formatNumber(c.max, "float max constraint")}`);
      }
      return `float(${parts.join(", ")})`;
    }
    case "bool":
      return "bool";
    case "void":
      return "void";
    case "enum": {
      const variants = assertValidEnumVariants(anyNode.variants as readonly unknown[]);
      return `enum(${variants.map((v) => `"${escapeSingleString(v)}"`).join(", ")})`;
    }
    case "untrusted":
      if (!anyNode.inner) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", "Untrusted type is missing inner type");
      }
      return `Untrusted<${emitType(anyNode.inner)}>`;
    case "secret":
      if (!anyNode.inner) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", "Secret type is missing inner type");
      }
      return `Secret<${emitType(anyNode.inner)}>`;
    case "list":
      if (!anyNode.inner) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", "List type is missing inner type");
      }
      return `List<${emitType(anyNode.inner)}>`;
    case "opaque":
    case "schema":
      return assertValidIdentifier(anyNode.name, `${anyNode.kind} type name`);
    default:
      throw new RiksuBuilderError("INVALID_ARGUMENT", `Unknown type node kind: "${anyNode.kind}"`);
  }
}

function emitParams(params: readonly ParamDef[]): string {
  return params
    .map((p) => `${assertValidIdentifier(p.name, "Parameter name")}: ${emitType(p.type)}`)
    .join(", ");
}

function emitTemplateParts(parts: readonly TemplatePartNode[], isTriple: boolean): string {
  let body = "";
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (!part) {
      continue;
    }
    if (part.kind === "literal") {
      if (isTriple) {
        const isLast = i === parts.length - 1;
        body += escapeTripleStringSegment(part.text, isLast);
      } else {
        body += escapeSingleString(part.text);
      }
    } else {
      body += `{${emitExpr(part.expr)}}`;
    }
  }
  return body;
}

export function emitExpr(expr: ExprNode): string {
  switch (expr.kind) {
    case "string_template": {
      const body = emitTemplateParts(expr.parts, expr.isTriple);
      if (expr.isTriple) {
        assertNoUnsafeTripleQuotes(body);
        return `"""${body}"""`;
      }
      return `"${body}"`;
    }
    case "int":
      return formatNumber(expr.value, "int literal");
    case "float":
      return formatNumber(expr.value, "float literal");
    case "bool":
      return expr.value ? "true" : "false";
    case "ident":
      return assertValidIdentifier(expr.name, "Identifier expression");
    case "field_access":
      return `${emitExpr(expr.object)}.${assertValidIdentifier(expr.field, "Field access name")}`;
    case "call":
      return `${emitExpr(expr.callee)}(${expr.args.map(emitExpr).join(", ")})`;
    case "prompt": {
      const body = emitTemplateParts(expr.parts, true);
      assertNoUnsafeTripleQuotes(body);
      return `prompt """${body}"""`;
    }
    case "unary":
      if (!VALID_UNARY_OPS.has(expr.op)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Invalid unary operator: ${JSON.stringify(expr.op)}`);
      }
      return `${expr.op}${emitExpr(expr.expr)}`;
    case "binary":
      if (!VALID_BINARY_OPS.has(expr.op)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Invalid binary operator: ${JSON.stringify(expr.op)}`);
      }
      return `(${emitExpr(expr.left)} ${expr.op} ${emitExpr(expr.right)})`;
  }
}

function emitBlock(block: BlockNode, level: number): string {
  if (block.stmts.length === 0) {
    return "{}";
  }
  const lines = block.stmts.map((stmt) => emitStmt(stmt, level + 1));
  return `{\n${lines.join("\n")}\n${indent(level)}}`;
}

function emitStmt(stmt: StmtNode, level: number): string {
  const pad = indent(level);
  switch (stmt.kind) {
    case "let": {
      const letName = assertValidIdentifier(stmt.name, "let variable name");
      const typeAnn = stmt.type !== undefined ? `: ${emitType(stmt.type)}` : "";
      return `${pad}let ${letName}${typeAnn} = ${emitExpr(stmt.value)}`;
    }
    case "if": {
      const thenStr = emitBlock(stmt.thenBranch, level);
      if (stmt.elseBranch) {
        const elseStr = emitBlock(stmt.elseBranch, level);
        return `${pad}if ${emitExpr(stmt.condition)} ${thenStr} else ${elseStr}`;
      }
      return `${pad}if ${emitExpr(stmt.condition)} ${thenStr}`;
    }
    case "require_human":
      return `${pad}require_human(${emitExpr(stmt.message)})`;
    case "return":
      if (stmt.value === undefined) {
        return `${pad}return`;
      }
      return `${pad}return ${emitExpr(stmt.value)}`;
    case "expr":
      return `${pad}${emitExpr(stmt.expr)}`;
  }
}

function emitTool(tool: ToolDef): string {
  const toolName = assertValidIdentifier(tool.name, "Tool name");
  const lines: string[] = [`tool ${toolName} from mcp("${escapeSingleString(tool.mcp)}") {`];
  for (const fn of tool.functions) {
    if (!VALID_RISK_TIERS.has(fn.tier)) {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `Invalid risk tier on "${toolName}.${String(fn.name)}": ${JSON.stringify(fn.tier)}`,
      );
    }
    const fnName = assertValidIdentifier(fn.name, `Tool "${toolName}" function name`);
    const ret =
      fn.returnType !== undefined && fn.returnType.kind !== "void"
        ? ` -> ${emitType(fn.returnType)}`
        : "";
    lines.push(`${indent(1)}@${fn.tier} fn ${fnName}(${emitParams(fn.params)})${ret}`);
  }
  lines.push("}");
  return lines.join("\n");
}

function emitSchema(schema: AnySchemaDecl): string {
  const schemaName = assertValidIdentifier(schema.name, "Schema name");
  const lines: string[] = [`schema ${schemaName} {`];
  for (const field of schema.fields) {
    const fieldName = assertValidIdentifier(field.name, `Schema "${schemaName}" field name`);
    lines.push(`${indent(1)}${fieldName}: ${emitType(field.type)}`);
  }
  lines.push("}");
  return lines.join("\n");
}

function emitAgent(agent: AgentDecl): string {
  const agentName = assertValidIdentifier(agent.name, "Agent name");
  const header =
    agent.model !== undefined
      ? `agent ${agentName}(model: "${escapeSingleString(agent.model)}") {`
      : `agent ${agentName} {`;
  const lines: string[] = [header];

  if (agent.route && agent.route.length > 0) {
    lines.push(`${indent(1)}route: [`);
    for (let i = 0; i < agent.route.length; i += 1) {
      const tier = agent.route[i];
      if (!tier) {
        continue;
      }
      const validTier = assertValidRouteTier(tier.tier);
      const comma = i < agent.route.length - 1 ? "," : "";
      lines.push(`${indent(2)}${validTier}("${escapeSingleString(tier.model)}")${comma}`);
    }
    lines.push(`${indent(1)}]`);
  } else if (agent.route) {
    lines.push(`${indent(1)}route: []`);
  }

  if (!Array.isArray(agent.uses)) {
    throw new RiksuBuilderError(
      "INVALID_ARGUMENT",
      `Agent "${agentName}" uses must be an array of tool_fn_ref objects`,
    );
  }
  const usesList = agent.uses
    .map((u, idx) => {
      const validRef = assertValidToolFnRef(u, `Agent "${agentName}" uses[${idx}]`);
      return `${validRef.tool}.${validRef.name}`;
    })
    .join(", ");
  lines.push(`${indent(1)}uses [${usesList}]`);

  if (agent.budget !== undefined) {
    const costStr = formatNumber(agent.budget.maxCost, "budget.maxCost");
    const stepsStr = formatNumber(agent.budget.maxSteps, "budget.maxSteps");
    lines.push(`${indent(1)}budget max_cost: ${costStr}, max_steps: ${stepsStr}`);
  }

  for (const entry of agent.methods) {
    lines.push("");
    const methodName = assertValidIdentifier(entry.name, `Agent "${agentName}" method name`);
    const ret =
      entry.decl.returnType !== undefined && entry.decl.returnType.kind !== "void"
        ? ` -> ${emitType(entry.decl.returnType)}`
        : "";
    const body = emitBlock(entry.decl.body, 1);
    lines.push(`${indent(1)}fn ${methodName}(${emitParams(entry.decl.params)})${ret} ${body}`);
  }

  lines.push("}");
  return lines.join("\n");
}

/**
 * Lowers a declarative `ProgramDecl` into deterministic canonical `.rk` source (LF line endings).
 */
export function emitRk(program: ProgramDecl): string {
  const blocks: string[] = [];

  for (const tool of program.tools) {
    blocks.push(emitTool(tool));
  }
  for (const schema of program.schemas) {
    blocks.push(emitSchema(schema));
  }
  for (const agent of program.agents) {
    blocks.push(emitAgent(agent));
  }

  return blocks.length > 0 ? `${blocks.join("\n\n")}\n` : "";
}
