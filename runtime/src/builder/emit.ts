import { RiksuBuilderError } from "./errors.js";
import type {
  AnyTypeNode,
  ExprNode,
  ProgramDecl,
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

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function enterCycleGuard(value: object, seen: Set<object>, label: string): void {
  if (seen.has(value)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must not contain circular references`);
  }
  seen.add(value);
}

function formatNumber(value: number, label: string): string {
  assertFiniteNumber(value, label);
  return Object.is(value, -0) ? "0" : String(value);
}

function emitTypeInternal(node: unknown, seen: Set<object>): string {
  if (!isPlainRecord(node)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Type node must be an object");
  }
  enterCycleGuard(node, seen, "Type node");
  try {
    const kind = node.kind;
    if (typeof kind !== "string") {
      throw new RiksuBuilderError("INVALID_ARGUMENT", "Type node is missing a valid kind string");
    }

    switch (kind) {
      case "string": {
        const c = node.constraints;
        if (c === undefined) {
          return "string";
        }
        if (!isPlainRecord(c)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "string constraints must be an object");
        }
        if (c.min === undefined && c.max === undefined && c.pattern === undefined) {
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
          parts.push(`pattern: "${escapeSingleString(c.pattern as string)}"`);
        }
        return `string(${parts.join(", ")})`;
      }
      case "int": {
        const c = node.constraints;
        if (c === undefined) {
          return "int";
        }
        if (!isPlainRecord(c)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "int constraints must be an object");
        }
        if (c.min === undefined && c.max === undefined) {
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
        const c = node.constraints;
        if (c === undefined) {
          return "float";
        }
        if (!isPlainRecord(c)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "float constraints must be an object");
        }
        if (c.min === undefined && c.max === undefined) {
          return "float";
        }
        const parts: string[] = [];
        if (c.min !== undefined) {
          parts.push(`min: ${formatNumber(c.min as number, "float min constraint")}`);
        }
        if (c.max !== undefined) {
          parts.push(`max: ${formatNumber(c.max as number, "float max constraint")}`);
        }
        return `float(${parts.join(", ")})`;
      }
      case "bool":
        return "bool";
      case "void":
        return "void";
      case "enum": {
        const variants = assertValidEnumVariants(node.variants as readonly unknown[]);
        return `enum(${variants.map((v) => `"${escapeSingleString(v)}"`).join(", ")})`;
      }
      case "untrusted":
        if (node.inner === undefined) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "Untrusted type is missing inner type");
        }
        return `Untrusted<${emitTypeInternal(node.inner, seen)}>`;
      case "secret":
        if (node.inner === undefined) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "Secret type is missing inner type");
        }
        return `Secret<${emitTypeInternal(node.inner, seen)}>`;
      case "list":
        if (node.inner === undefined) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "List type is missing inner type");
        }
        return `List<${emitTypeInternal(node.inner, seen)}>`;
      case "opaque":
      case "schema":
        return assertValidIdentifier(node.name, `${kind} type name`);
      default:
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Unknown type node kind: "${kind}"`);
    }
  } finally {
    seen.delete(node);
  }
}

export function emitType(node: AnyTypeNode): string {
  return emitTypeInternal(node, new Set<object>());
}

function emitParams(params: unknown, seen: Set<object>, label: string): string {
  if (!Array.isArray(params)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", `${label} must be an array`);
  }
  return params
    .map((p, idx) => {
      if (!isPlainRecord(p)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `${label}[${idx}] must be an object`);
      }
      return `${assertValidIdentifier(p.name, "Parameter name")}: ${emitTypeInternal(p.type, seen)}`;
    })
    .join(", ");
}

function emitTemplateParts(parts: unknown, isTriple: boolean, seen: Set<object>): string {
  if (!Array.isArray(parts)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Template parts must be an array");
  }
  enterCycleGuard(parts, seen, "Template parts");
  try {
    let body = "";
    for (let i = 0; i < parts.length; i += 1) {
      const part: unknown = parts[i];
      if (!isPlainRecord(part)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Template part at index ${i} must be an object`);
      }
      if (part.kind === "literal") {
        if (isTriple) {
          const isLast = i === parts.length - 1;
          body += escapeTripleStringSegment(part.text as string, isLast);
        } else {
          body += escapeSingleString(part.text as string);
        }
      } else if (part.kind === "expr") {
        body += `{${emitExprInternal(part.expr, seen)}}`;
      } else {
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          `Unknown template part kind at index ${i}: ${JSON.stringify(part.kind)}`,
        );
      }
    }
    return body;
  } finally {
    seen.delete(parts);
  }
}

function emitExprInternal(expr: unknown, seen: Set<object>): string {
  if (!isPlainRecord(expr)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Expression node must be an object");
  }
  enterCycleGuard(expr, seen, "Expression node");
  try {
    const kind = expr.kind;
    if (typeof kind !== "string") {
      throw new RiksuBuilderError("INVALID_ARGUMENT", "Expression node is missing a valid kind string");
    }
    switch (kind) {
      case "string_template": {
        if (typeof expr.isTriple !== "boolean") {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "string_template.isTriple must be a boolean");
        }
        const body = emitTemplateParts(expr.parts, expr.isTriple, seen);
        if (expr.isTriple) {
          assertNoUnsafeTripleQuotes(body);
          return `"""${body}"""`;
        }
        return `"${body}"`;
      }
      case "int":
        return formatNumber(expr.value as number, "int literal");
      case "float":
        return formatNumber(expr.value as number, "float literal");
      case "bool":
        if (typeof expr.value !== "boolean") {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "bool literal value must be a boolean");
        }
        return expr.value ? "true" : "false";
      case "ident":
        return assertValidIdentifier(expr.name, "Identifier expression");
      case "field_access":
        return `${emitExprInternal(expr.object, seen)}.${assertValidIdentifier(expr.field, "Field access name")}`;
      case "call": {
        if (!Array.isArray(expr.args)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", "call expression args must be an array");
        }
        return `${emitExprInternal(expr.callee, seen)}(${expr.args.map((arg) => emitExprInternal(arg, seen)).join(", ")})`;
      }
      case "prompt": {
        const body = emitTemplateParts(expr.parts, true, seen);
        assertNoUnsafeTripleQuotes(body);
        return `prompt """${body}"""`;
      }
      case "unary":
        if (typeof expr.op !== "string" || !VALID_UNARY_OPS.has(expr.op)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", `Invalid unary operator: ${JSON.stringify(expr.op)}`);
        }
        return `${expr.op}${emitExprInternal(expr.expr, seen)}`;
      case "binary":
        if (typeof expr.op !== "string" || !VALID_BINARY_OPS.has(expr.op)) {
          throw new RiksuBuilderError("INVALID_ARGUMENT", `Invalid binary operator: ${JSON.stringify(expr.op)}`);
        }
        return `(${emitExprInternal(expr.left, seen)} ${expr.op} ${emitExprInternal(expr.right, seen)})`;
      default:
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Unknown expression node kind: "${kind}"`);
    }
  } finally {
    seen.delete(expr);
  }
}

export function emitExpr(expr: ExprNode): string {
  return emitExprInternal(expr, new Set<object>());
}

function emitBlock(block: unknown, level: number, seen: Set<object>): string {
  if (!isPlainRecord(block)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Block node must be an object");
  }
  enterCycleGuard(block, seen, "Block node");
  try {
    if (!Array.isArray(block.stmts)) {
      throw new RiksuBuilderError("INVALID_ARGUMENT", "Block stmts must be an array");
    }
    if (block.stmts.length === 0) {
      return "{}";
    }
    const lines = block.stmts.map((stmt) => emitStmt(stmt, level + 1, seen));
    return `{\n${lines.join("\n")}\n${indent(level)}}`;
  } finally {
    seen.delete(block);
  }
}

function emitStmt(stmt: unknown, level: number, seen: Set<object>): string {
  if (!isPlainRecord(stmt)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Statement node must be an object");
  }
  enterCycleGuard(stmt, seen, "Statement node");
  try {
    const kind = stmt.kind;
    if (typeof kind !== "string") {
      throw new RiksuBuilderError("INVALID_ARGUMENT", "Statement node is missing a valid kind string");
    }
    const pad = indent(level);
    switch (kind) {
      case "let": {
        const letName = assertValidIdentifier(stmt.name, "let variable name");
        const typeAnn = stmt.type !== undefined ? `: ${emitTypeInternal(stmt.type, seen)}` : "";
        return `${pad}let ${letName}${typeAnn} = ${emitExprInternal(stmt.value, seen)}`;
      }
      case "if": {
        const thenStr = emitBlock(stmt.thenBranch, level, seen);
        if (stmt.elseBranch !== undefined) {
          const elseStr = emitBlock(stmt.elseBranch, level, seen);
          return `${pad}if ${emitExprInternal(stmt.condition, seen)} ${thenStr} else ${elseStr}`;
        }
        return `${pad}if ${emitExprInternal(stmt.condition, seen)} ${thenStr}`;
      }
      case "require_human":
        return `${pad}require_human(${emitExprInternal(stmt.message, seen)})`;
      case "return":
        if (stmt.value === undefined) {
          return `${pad}return`;
        }
        return `${pad}return ${emitExprInternal(stmt.value, seen)}`;
      case "expr":
        return `${pad}${emitExprInternal(stmt.expr, seen)}`;
      default:
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Unknown statement node kind: "${kind}"`);
    }
  } finally {
    seen.delete(stmt);
  }
}

function emitTool(tool: unknown, seen: Set<object>): string {
  if (!isPlainRecord(tool)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Tool declaration must be an object");
  }
  enterCycleGuard(tool, seen, "Tool declaration");
  try {
    const toolName = assertValidIdentifier(tool.name, "Tool name");
    if (!Array.isArray(tool.functions)) {
      throw new RiksuBuilderError("INVALID_ARGUMENT", `Tool "${toolName}" functions must be an array`);
    }
    const lines: string[] = [`tool ${toolName} from mcp("${escapeSingleString(tool.mcp as string)}") {`];
    for (let i = 0; i < tool.functions.length; i += 1) {
      const fn: unknown = tool.functions[i];
      if (!isPlainRecord(fn)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Tool "${toolName}" function at index ${i} must be an object`);
      }
      if (typeof fn.tier !== "string" || !VALID_RISK_TIERS.has(fn.tier)) {
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          `Invalid risk tier on "${toolName}.${String(fn.name)}": ${JSON.stringify(fn.tier)}`,
        );
      }
      const fnName = assertValidIdentifier(fn.name, `Tool "${toolName}" function name`);
      let ret = "";
      if (fn.returnType !== undefined) {
        if (!isPlainRecord(fn.returnType)) {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            `Tool "${toolName}.${fnName}" returnType must be an object`,
          );
        }
        if (fn.returnType.kind !== "void") {
          ret = ` -> ${emitTypeInternal(fn.returnType, seen)}`;
        }
      }
      lines.push(`${indent(1)}@${fn.tier} fn ${fnName}(${emitParams(fn.params, seen, `Tool "${toolName}.${fnName}" params`)})${ret}`);
    }
    lines.push("}");
    return lines.join("\n");
  } finally {
    seen.delete(tool);
  }
}

function emitSchema(schema: unknown, seen: Set<object>): string {
  if (!isPlainRecord(schema)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Schema declaration must be an object");
  }
  enterCycleGuard(schema, seen, "Schema declaration");
  try {
    const schemaName = assertValidIdentifier(schema.name, "Schema name");
    if (!Array.isArray(schema.fields)) {
      throw new RiksuBuilderError("INVALID_ARGUMENT", `Schema "${schemaName}" fields must be an array`);
    }
    const lines: string[] = [`schema ${schemaName} {`];
    for (let i = 0; i < schema.fields.length; i += 1) {
      const field: unknown = schema.fields[i];
      if (!isPlainRecord(field)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Schema "${schemaName}" field at index ${i} must be an object`);
      }
      const fieldName = assertValidIdentifier(field.name, `Schema "${schemaName}" field name`);
      lines.push(`${indent(1)}${fieldName}: ${emitTypeInternal(field.type, seen)}`);
    }
    lines.push("}");
    return lines.join("\n");
  } finally {
    seen.delete(schema);
  }
}

function emitAgent(agent: unknown, seen: Set<object>): string {
  if (!isPlainRecord(agent)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Agent declaration must be an object");
  }
  enterCycleGuard(agent, seen, "Agent declaration");
  try {
    const agentName = assertValidIdentifier(agent.name, "Agent name");
    const header =
      agent.model !== undefined
        ? `agent ${agentName}(model: "${escapeSingleString(agent.model as string)}") {`
        : `agent ${agentName} {`;
    const lines: string[] = [header];

    if (agent.route !== undefined) {
      if (!Array.isArray(agent.route)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Agent "${agentName}" route must be an array`);
      }
      if (agent.route.length > 0) {
        lines.push(`${indent(1)}route: [`);
        for (let i = 0; i < agent.route.length; i += 1) {
          const tier: unknown = agent.route[i];
          if (!isPlainRecord(tier)) {
            throw new RiksuBuilderError("INVALID_ARGUMENT", `Agent "${agentName}" route[${i}] must be an object`);
          }
          const validTier = assertValidRouteTier(tier.tier);
          const comma = i < agent.route.length - 1 ? "," : "";
          lines.push(`${indent(2)}${validTier}("${escapeSingleString(tier.model as string)}")${comma}`);
        }
        lines.push(`${indent(1)}]`);
      } else {
        lines.push(`${indent(1)}route: []`);
      }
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
      if (!isPlainRecord(agent.budget)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Agent "${agentName}" budget must be an object`);
      }
      const costStr = formatNumber(agent.budget.maxCost as number, "budget.maxCost");
      const stepsStr = formatNumber(agent.budget.maxSteps as number, "budget.maxSteps");
      lines.push(`${indent(1)}budget max_cost: ${costStr}, max_steps: ${stepsStr}`);
    }

    if (!Array.isArray(agent.methods)) {
      throw new RiksuBuilderError("INVALID_ARGUMENT", `Agent "${agentName}" methods must be an array`);
    }
    for (let i = 0; i < agent.methods.length; i += 1) {
      const entry: unknown = agent.methods[i];
      if (!isPlainRecord(entry) || !isPlainRecord(entry.decl)) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `Agent "${agentName}" method at index ${i} must have a decl object`);
      }
      lines.push("");
      const methodName = assertValidIdentifier(entry.name, `Agent "${agentName}" method name`);
      let ret = "";
      if (entry.decl.returnType !== undefined) {
        if (!isPlainRecord(entry.decl.returnType)) {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            `Agent "${agentName}.${methodName}" returnType must be an object`,
          );
        }
        if (entry.decl.returnType.kind !== "void") {
          ret = ` -> ${emitTypeInternal(entry.decl.returnType, seen)}`;
        }
      }
      const body = emitBlock(entry.decl.body, 1, seen);
      lines.push(`${indent(1)}fn ${methodName}(${emitParams(entry.decl.params, seen, `Agent "${agentName}.${methodName}" params`)})${ret} ${body}`);
    }

    lines.push("}");
    return lines.join("\n");
  } finally {
    seen.delete(agent);
  }
}

/**
 * Lowers a declarative `ProgramDecl` into deterministic canonical `.rk` source (LF line endings).
 */
export function emitRk(program: ProgramDecl): string {
  if (!isPlainRecord(program)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Program declaration must be an object");
  }
  if (!Array.isArray(program.tools)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Program tools must be an array");
  }
  if (!Array.isArray(program.schemas)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Program schemas must be an array");
  }
  if (!Array.isArray(program.agents)) {
    throw new RiksuBuilderError("INVALID_ARGUMENT", "Program agents must be an array");
  }

  const seen = new Set<object>();
  enterCycleGuard(program, seen, "Program declaration");
  try {
    const blocks: string[] = [];

    for (const tool of program.tools) {
      blocks.push(emitTool(tool, seen));
    }
    for (const schema of program.schemas) {
      blocks.push(emitSchema(schema, seen));
    }
    for (const agent of program.agents) {
      blocks.push(emitAgent(agent, seen));
    }

    return blocks.length > 0 ? `${blocks.join("\n\n")}\n` : "";
  } finally {
    seen.delete(program);
  }
}
