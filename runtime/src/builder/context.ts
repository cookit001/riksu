import { RiksuBuilderError } from "./errors.js";
import {
  EXPR_BRAND_KEY,
  PROMPT_TARGET_KEY,
  type AnyExprInput,
  type AnyTypeNode,
  type BaseExprHandle,
  type BinaryOp,
  type BlockNode,
  type BlockState,
  type BlockStmtEntry,
  type CallExpr,
  type ExprHandle,
  type ExprNode,
  type FieldAccessor,
  type MethodContext,
  type PendingCallToken,
  type PromptExprHandle,
  type ReturnArgs,
  type SanitizedResult,
  type StmtNode,
  type StringTypeNode,
  type TemplatePartNode,
  type ToolFnRef,
  type UnaryOp,
  type ValidatorRef,
} from "./types.js";
import {
  assertFiniteNumber,
  assertValidIdentifier,
  assertValidString,
  assertValidTypeNode,
  deepFreeze,
} from "./validation.js";

export function createBlockState(): BlockState {
  return {
    stmts: [],
    locked: false,
    closed: false,
  };
}

export function finalizeBlockState(state: BlockState): BlockNode {
  return deepFreeze({
    stmts: state.stmts.map((entry) => entry.stmt),
  });
}

function assertBlockActive(block: BlockState, op: string): void {
  if (block.closed) {
    throw new RiksuBuilderError(
      "INACTIVE_BLOCK_CONTEXT",
      `Cannot call ctx.${op}() on a closed block context`,
    );
  }
  if (block.locked) {
    throw new RiksuBuilderError(
      "INACTIVE_BLOCK_CONTEXT",
      `Cannot call ctx.${op}() on an outer block context while a child block is executing`,
    );
  }
}

export function isExprHandle(value: unknown): value is BaseExprHandle {
  return (
    typeof value === "object" &&
    value !== null &&
    EXPR_BRAND_KEY in value &&
    (value as Record<symbol, unknown>)[EXPR_BRAND_KEY] === true
  );
}

function mergePendingCalls(groups: readonly (readonly PendingCallToken[])[]): PendingCallToken[] {
  const seen = new Set<PendingCallToken>();
  const out: PendingCallToken[] = [];
  for (const group of groups) {
    for (const token of group) {
      if (token.consumed) {
        throw new RiksuBuilderError(
          "CALL_ALREADY_CONSUMED",
          `Call expression "${token.calleeLabel}" has already been consumed`,
        );
      }
      if (seen.has(token)) {
        throw new RiksuBuilderError(
          "CALL_ALREADY_CONSUMED",
          `Call expression "${token.calleeLabel}" cannot be used more than once`,
        );
      }
      seen.add(token);
      out.push(token);
    }
  }
  return out;
}

function consumePendingCalls(block: BlockState, tokens: readonly PendingCallToken[]): void {
  if (tokens.length === 0) {
    return;
  }

  const seen = new Set<PendingCallToken>();
  for (const token of tokens) {
    if (seen.has(token)) {
      throw new RiksuBuilderError(
        "CALL_ALREADY_CONSUMED",
        `Call expression "${token.calleeLabel}" cannot be consumed more than once`,
      );
    }
    seen.add(token);

    if (token.consumed) {
      throw new RiksuBuilderError(
        "CALL_ALREADY_CONSUMED",
        `Call expression "${token.calleeLabel}" has already been consumed`,
      );
    }
    if (token.originBlock !== block) {
      throw new RiksuBuilderError(
        "CALL_CROSS_BLOCK_CONSUME",
        `Call expression "${token.calleeLabel}" cannot be consumed across a different block scope`,
      );
    }
  }

  const startIdx = block.stmts.length - tokens.length;
  if (startIdx < 0) {
    const first = tokens[0];
    throw new RiksuBuilderError(
      "CALL_CONSUMED_OUT_OF_ORDER",
      `Call expression "${first?.calleeLabel ?? "call"}" cannot be consumed after other statements`,
    );
  }

  for (let i = 0; i < tokens.length; i += 1) {
    const token = tokens[i];
    const entry = block.stmts[startIdx + i];
    if (!token || !entry || entry !== token.stmtEntry) {
      throw new RiksuBuilderError(
        "CALL_CONSUMED_OUT_OF_ORDER",
        `Call expression "${token?.calleeLabel ?? "call"}" cannot be consumed out of order or after another statement was emitted`,
      );
    }
  }

  for (const token of tokens) {
    token.consumed = true;
  }
  block.stmts.splice(startIdx, tokens.length);
}

function normalizeInput(input: unknown, label: string): { node: ExprNode; pendingCalls: readonly PendingCallToken[] } {
  if (isExprHandle(input)) {
    return {
      node: input.node,
      pendingCalls: input.pendingCalls,
    };
  }
  if (typeof input === "string") {
    assertValidString(input, label);
    return {
      node: {
        kind: "string_template",
        parts: [{ kind: "literal", text: input }],
        isTriple: false,
      },
      pendingCalls: [],
    };
  }
  if (typeof input === "number") {
    assertFiniteNumber(input, label);
    return {
      node: Number.isInteger(input)
        ? { kind: "int", value: input }
        : { kind: "float", value: input },
      pendingCalls: [],
    };
  }
  if (typeof input === "boolean") {
    return {
      node: { kind: "bool", value: input },
      pendingCalls: [],
    };
  }
  throw new RiksuBuilderError(
    "INVALID_ARGUMENT",
    `${label} must be an expression handle, string, finite number, or boolean`,
  );
}

export function createExprHandle<T>(
  node: ExprNode,
  pendingCalls: readonly PendingCallToken[] = [],
  extra?: { promptTarget?: AnyTypeNode; isCallExpr?: boolean },
): ExprHandle<T> {
  const frozenNode = deepFreeze(node);
  // Only shallow-freeze a copy of pendingCalls: PendingCallToken.consumed and originBlock stay mutable.
  const frozenPending = Object.freeze([...pendingCalls]);
  const fieldFn = (fieldName: string): ExprHandle<unknown> => {
    const validField = assertValidIdentifier(fieldName, "Field access name");
    return createExprHandle<unknown>(
      { kind: "field_access", object: frozenNode, field: validField },
      frozenPending,
    );
  };

  const base: Record<PropertyKey, unknown> = {
    [EXPR_BRAND_KEY]: true,
    node: frozenNode,
    pendingCalls: frozenPending,
    field: fieldFn as FieldAccessor<T>,
  };

  if (extra?.isCallExpr) {
    base.kind = "call_expr";
  }
  if (extra?.promptTarget !== undefined) {
    assertValidTypeNode(extra.promptTarget, "prompt targetType");
    base[PROMPT_TARGET_KEY] = deepFreeze(extra.promptTarget);
  }

  return Object.freeze(base) as unknown as ExprHandle<T>;
}

function makeBinary(op: BinaryOp, leftInput: AnyExprInput, rightInput: AnyExprInput): ExprHandle<unknown> {
  const left = normalizeInput(leftInput, `left operand of "${op}"`);
  const right = normalizeInput(rightInput, `right operand of "${op}"`);
  const pending = mergePendingCalls([left.pendingCalls, right.pendingCalls]);
  return createExprHandle<unknown>(
    { kind: "binary", left: left.node, op, right: right.node },
    pending,
  );
}

function makeUnary(op: UnaryOp, input: AnyExprInput): ExprHandle<unknown> {
  const operand = normalizeInput(input, `operand of "${op}"`);
  return createExprHandle<unknown>(
    { kind: "unary", op, expr: operand.node },
    operand.pendingCalls,
  );
}

function pushStmt(block: BlockState, stmt: StmtNode): BlockStmtEntry {
  const entry: BlockStmtEntry = { stmt };
  block.stmts.push(entry);
  return entry;
}

function isToolFnRef(value: unknown): value is ToolFnRef {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { kind?: unknown }).kind === "tool_fn_ref" &&
    typeof (value as { tool?: unknown }).tool === "string" &&
    typeof (value as { name?: unknown }).name === "string"
  );
}

export function createMethodContext<Ret = void>(block: BlockState): MethodContext<Ret> {
  const ctx = {
    let(name: string, value: unknown, type?: AnyTypeNode): ExprHandle<unknown> {
      assertBlockActive(block, "let");
      const validName = assertValidIdentifier(name, "Variable name");
      const normalized = normalizeInput(value, `value for let "${validName}"`);
      consumePendingCalls(block, normalized.pendingCalls);

      let explicitType = type;
      if (explicitType !== undefined) {
        assertValidTypeNode(explicitType, `let "${validName}" type`);
      } else if (isExprHandle(value)) {
        const promptTarget = (value as unknown as Record<symbol, unknown>)[PROMPT_TARGET_KEY];
        if (promptTarget !== undefined) {
          assertValidTypeNode(promptTarget, `prompt targetType for let "${validName}"`);
          explicitType = promptTarget as AnyTypeNode;
        }
      }

      const stmt: StmtNode =
        explicitType !== undefined
          ? { kind: "let", name: validName, type: explicitType, value: normalized.node }
          : { kind: "let", name: validName, value: normalized.node };
      pushStmt(block, stmt);
      return createExprHandle<unknown>({ kind: "ident", name: validName }, []);
    },

    call(target: unknown, ...args: readonly AnyExprInput[]): CallExpr<unknown> {
      assertBlockActive(block, "call");

      let callee: ExprNode;
      let calleeLabel: string;
      if (isToolFnRef(target)) {
        const toolName = assertValidIdentifier(target.tool, "Tool name");
        const fnName = assertValidIdentifier(target.name, "Tool function name");
        callee = {
          kind: "field_access",
          object: { kind: "ident", name: toolName },
          field: fnName,
        };
        calleeLabel = `${toolName}.${fnName}`;
      } else if (typeof target === "string") {
        const fnName = assertValidIdentifier(target, "Function call name");
        callee = { kind: "ident", name: fnName };
        calleeLabel = fnName;
      } else {
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          "ctx.call() target must be a tool function reference or a valid identifier string",
        );
      }

      const normalizedArgs = args.map((arg, idx) =>
        normalizeInput(arg, `argument ${idx} of call "${calleeLabel}"`),
      );
      const argPending = mergePendingCalls(normalizedArgs.map((a) => a.pendingCalls));
      consumePendingCalls(block, argPending);

      const callNode: ExprNode = {
        kind: "call",
        callee,
        args: normalizedArgs.map((a) => a.node),
      };
      const stmtEntry = pushStmt(block, { kind: "expr", expr: callNode });
      const token: PendingCallToken = {
        originBlock: block,
        stmtEntry,
        consumed: false,
        calleeLabel,
      };
      return createExprHandle<unknown>(callNode, [token], { isCallExpr: true }) as CallExpr<unknown>;
    },

    prompt<R extends AnyTypeNode = StringTypeNode>(
      template: string | BaseExprHandle,
      targetType?: R,
    ): PromptExprHandle<unknown> {
      assertBlockActive(block, "prompt");
      let parts: readonly TemplatePartNode[];
      let pendingCalls: readonly PendingCallToken[] = [];

      if (typeof template === "string") {
        assertValidString(template, "prompt template");
        parts = [{ kind: "literal", text: template }];
      } else if (isExprHandle(template)) {
        pendingCalls = template.pendingCalls;
        if (template.node.kind === "string_template") {
          parts = template.node.parts;
        } else {
          parts = [{ kind: "expr", expr: template.node }];
        }
      } else {
        throw new RiksuBuilderError(
          "INVALID_PROMPT",
          "ctx.prompt() expects a string or expression handle (e.g. ctx.tpl`...`)",
        );
      }

      if (targetType !== undefined) {
        assertValidTypeNode(targetType, "ctx.prompt targetType");
      }

      return createExprHandle<unknown>(
        { kind: "prompt", parts },
        pendingCalls,
        targetType !== undefined ? { promptTarget: targetType } : undefined,
      ) as PromptExprHandle<unknown>;
    },

    tpl(strings: TemplateStringsArray, ...values: readonly AnyExprInput[]): ExprHandle<string> {
      assertBlockActive(block, "tpl");
      const parts: TemplatePartNode[] = [];
      const pendingGroups: (readonly PendingCallToken[])[] = [];

      for (let i = 0; i < strings.length; i += 1) {
        const raw = strings[i] ?? "";
        assertValidString(raw, "template literal segment");
        if (raw.length > 0) {
          parts.push({ kind: "literal", text: raw });
        }
        if (i < values.length) {
          const val = normalizeInput(values[i], `template interpolation ${i}`);
          pendingGroups.push(val.pendingCalls);
          parts.push({ kind: "expr", expr: val.node });
        }
      }

      const pending = mergePendingCalls(pendingGroups);
      return createExprHandle<string>(
        { kind: "string_template", parts, isTriple: false },
        pending,
      );
    },

    sanitize<T, V extends ValidatorRef>(
      value: unknown,
      validator: V,
    ): ExprHandle<SanitizedResult<V, T>> {
      assertBlockActive(block, "sanitize");
      const validValidator = assertValidIdentifier(validator, "sanitize validator");
      const normalized = normalizeInput(value, "sanitize value");
      return createExprHandle<SanitizedResult<V, T>>(
        {
          kind: "call",
          callee: { kind: "ident", name: "sanitize" },
          args: [normalized.node, { kind: "ident", name: validValidator }],
        },
        normalized.pendingCalls,
      );
    },

    log(message: AnyExprInput): void {
      assertBlockActive(block, "log");
      const normalized = normalizeInput(message, "log message");
      consumePendingCalls(block, normalized.pendingCalls);
      pushStmt(block, {
        kind: "expr",
        expr: {
          kind: "call",
          callee: { kind: "ident", name: "log" },
          args: [normalized.node],
        },
      });
    },

    requireHuman(message: AnyExprInput): void {
      assertBlockActive(block, "requireHuman");
      const normalized = normalizeInput(message, "requireHuman message");
      consumePendingCalls(block, normalized.pendingCalls);
      pushStmt(block, {
        kind: "require_human",
        message: normalized.node,
      });
    },

    if(
      condition: unknown,
      thenBody: (childCtx: MethodContext<Ret>) => void,
      elseBody?: (childCtx: MethodContext<Ret>) => void,
    ): void {
      assertBlockActive(block, "if");
      if (typeof thenBody !== "function") {
        throw new RiksuBuilderError("INVALID_ARGUMENT", "ctx.if() requires a thenBody callback");
      }
      if (elseBody !== undefined && typeof elseBody !== "function") {
        throw new RiksuBuilderError("INVALID_ARGUMENT", "ctx.if() elseBody must be a callback");
      }

      const normCond = normalizeInput(condition, "if condition");
      consumePendingCalls(block, normCond.pendingCalls);

      const thenState = createBlockState();
      const elseState = elseBody ? createBlockState() : undefined;

      block.locked = true;
      try {
        try {
          thenBody(createMethodContext<Ret>(thenState));
        } finally {
          thenState.closed = true;
        }
        if (elseBody && elseState) {
          try {
            elseBody(createMethodContext<Ret>(elseState));
          } finally {
            elseState.closed = true;
          }
        }
      } finally {
        block.locked = false;
      }

      const stmt: StmtNode = elseState
        ? {
            kind: "if",
            condition: normCond.node,
            thenBranch: finalizeBlockState(thenState),
            elseBranch: finalizeBlockState(elseState),
          }
        : {
            kind: "if",
            condition: normCond.node,
            thenBranch: finalizeBlockState(thenState),
          };
      pushStmt(block, stmt);
    },

    return(...args: ReturnArgs<Ret>): void {
      assertBlockActive(block, "return");
      if (args.length === 0) {
        pushStmt(block, { kind: "return" });
        return;
      }
      const normalized = normalizeInput(args[0], "return value");
      consumePendingCalls(block, normalized.pendingCalls);
      pushStmt(block, { kind: "return", value: normalized.node });
    },

    lit(value: string | number | boolean): ExprHandle<unknown> {
      const normalized = normalizeInput(value, "literal");
      return createExprHandle<unknown>(normalized.node, []);
    },

    not(expr: unknown): ExprHandle<boolean> {
      return makeUnary("!", expr as AnyExprInput) as ExprHandle<boolean>;
    },

    neg(expr: unknown): ExprHandle<number> {
      return makeUnary("-", expr as AnyExprInput) as ExprHandle<number>;
    },

    eq: (l: AnyExprInput, r: AnyExprInput) => makeBinary("==", l, r) as ExprHandle<boolean>,
    neq: (l: AnyExprInput, r: AnyExprInput) => makeBinary("!=", l, r) as ExprHandle<boolean>,
    lt: (l: AnyExprInput, r: AnyExprInput) => makeBinary("<", l, r) as ExprHandle<boolean>,
    lte: (l: AnyExprInput, r: AnyExprInput) => makeBinary("<=", l, r) as ExprHandle<boolean>,
    gt: (l: AnyExprInput, r: AnyExprInput) => makeBinary(">", l, r) as ExprHandle<boolean>,
    gte: (l: AnyExprInput, r: AnyExprInput) => makeBinary(">=", l, r) as ExprHandle<boolean>,
    and: (l: AnyExprInput, r: AnyExprInput) => makeBinary("&&", l, r) as ExprHandle<boolean>,
    or: (l: AnyExprInput, r: AnyExprInput) => makeBinary("||", l, r) as ExprHandle<boolean>,
    add: (l: AnyExprInput, r: AnyExprInput) => makeBinary("+", l, r) as ExprHandle<number>,
    sub: (l: AnyExprInput, r: AnyExprInput) => makeBinary("-", l, r) as ExprHandle<number>,
    mul: (l: AnyExprInput, r: AnyExprInput) => makeBinary("*", l, r) as ExprHandle<number>,
    div: (l: AnyExprInput, r: AnyExprInput) => makeBinary("/", l, r) as ExprHandle<number>,
  };

  return ctx as unknown as MethodContext<Ret>;
}
