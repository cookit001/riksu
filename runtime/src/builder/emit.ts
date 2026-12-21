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
  assertValidString,
} from "./validation.js";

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
        parts.push(`min: ${formatNumber(c.min, "string min constraint")}`);
      }
      if (c.max !== undefined) {
        parts.push(`max: ${formatNumber(c.max, "string max constraint")}`);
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
        parts.push(`min: ${formatNumber(c.min, "int min constraint")}`);
      }
      if (c.max !== undefined) {
        parts.push(`max: ${formatNumber(c.max, "int max constraint")}`);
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
      const variants = anyNode.variants ?? [];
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
      if (!anyNode.name) {
        throw new RiksuBuilderError("INVALID_ARGUMENT", `${anyNode.kind} type is missing name`);
      }
      return anyNode.name;
    default:
      throw new RiksuBuilderError("INVALID_ARGUMENT", `Unknown type node kind: "${anyNode.kind}"`);
  }
}

function emitParams(params: readonly ParamDef[]): string {
  return params.map((p) => `${p.name}: ${emitType(p.type)}`).join(", ");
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
      return expr.name;
    case "field_access":
      return `${emitExpr(expr.object)}.${expr.field}`;
    case "call":
      return `${emitExpr(expr.callee)}(${expr.args.map(emitExpr).join(", ")})`;
    case "prompt": {
      const body = emitTemplateParts(expr.parts, true);
      assertNoUnsafeTripleQuotes(body);
      return `prompt """${body}"""`;
    }
    case "unary":
      return `${expr.op}${emitExpr(expr.expr)}`;
    case "binary":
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
      const typeAnn = stmt.type !== undefined ? `: ${emitType(stmt.type)}` : "";
      return `${pad}let ${stmt.name}${typeAnn} = ${emitExpr(stmt.value)}`;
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
  const lines: string[] = [`tool ${tool.name} from mcp("${escapeSingleString(tool.mcp)}") {`];
  for (const fn of tool.functions) {
    const ret =
      fn.returnType !== undefined && fn.returnType.kind !== "void"
        ? ` -> ${emitType(fn.returnType)}`
        : "";
    lines.push(`${indent(1)}@${fn.tier} fn ${fn.name}(${emitParams(fn.params)})${ret}`);
  }
  lines.push("}");
  return lines.join("\n");
}

function emitSchema(schema: AnySchemaDecl): string {
  const lines: string[] = [`schema ${schema.name} {`];
  for (const field of schema.fields) {
    lines.push(`${indent(1)}${field.name}: ${emitType(field.type)}`);
  }
  lines.push("}");
  return lines.join("\n");
}

function emitAgent(agent: AgentDecl): string {
  const header =
    agent.model !== undefined
      ? `agent ${agent.name}(model: "${escapeSingleString(agent.model)}") {`
      : `agent ${agent.name} {`;
  const lines: string[] = [header];

  if (agent.route && agent.route.length > 0) {
    lines.push(`${indent(1)}route: [`);
    for (let i = 0; i < agent.route.length; i += 1) {
      const tier = agent.route[i];
      if (!tier) {
        continue;
      }
      const comma = i < agent.route.length - 1 ? "," : "";
      lines.push(`${indent(2)}${tier.tier}("${escapeSingleString(tier.model)}")${comma}`);
    }
    lines.push(`${indent(1)}]`);
  } else if (agent.route) {
    lines.push(`${indent(1)}route: []`);
  }

  const usesList = agent.uses.map((u) => `${u.tool}.${u.name}`).join(", ");
  lines.push(`${indent(1)}uses [${usesList}]`);

  if (agent.budget !== undefined) {
    const costStr = formatNumber(agent.budget.maxCost, "budget.maxCost");
    const stepsStr = formatNumber(agent.budget.maxSteps, "budget.maxSteps");
    lines.push(`${indent(1)}budget max_cost: ${costStr}, max_steps: ${stepsStr}`);
  }

  for (const entry of agent.methods) {
    lines.push("");
    const ret =
      entry.decl.returnType !== undefined && entry.decl.returnType.kind !== "void"
        ? ` -> ${emitType(entry.decl.returnType)}`
        : "";
    const body = emitBlock(entry.decl.body, 1);
    lines.push(`${indent(1)}fn ${entry.name}(${emitParams(entry.decl.params)})${ret} ${body}`);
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
