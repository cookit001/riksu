import {
  createBlockState,
  createExprHandle,
  createMethodContext,
  finalizeBlockState,
} from "./context.js";
import { RiksuBuilderError } from "./errors.js";
import {
  TOOL_DEF_KEY,
  type AgentDecl,
  type AgentMethodEntry,
  type AgentOptions,
  type AnySchemaDecl,
  type AnyToolDecl,
  type AnyTypeNode,
  type BoolTypeNode,
  type EmptyParams,
  type EnumTypeNode,
  type FloatConstraints,
  type FloatTypeNode,
  type InferType,
  type IntConstraints,
  type IntTypeNode,
  type ListTypeNode,
  type MethodDecl,
  type MethodOptions,
  type OpaqueTypeNode,
  type ParamDef,
  type ParamHandles,
  type ParamMap,
  type ProgramDecl,
  type ProgramOptions,
  type RiskTier,
  type RouteTierName,
  type RouteTierSpec,
  type SchemaDecl,
  type SchemaFieldDef,
  type SchemaFields,
  type SecretTypeNode,
  type StringConstraints,
  type StringTypeNode,
  type ToolDecl,
  type ToolFnDef,
  type ToolFnRef,
  type ToolFnSpec,
  type ToolFunctionsMap,
  type ToolOptions,
  type UntrustedTypeNode,
  type VoidTypeNode,
} from "./types.js";
import {
  assertFiniteNumber,
  assertSafeInteger,
  assertValidEnumVariants,
  assertValidIdentifier,
  assertValidMcpUrl,
  assertValidRouteTier,
  assertValidString,
  assertValidToolFnRef,
  assertValidTypeNode,
  deepFreeze,
} from "./validation.js";

function validateStringConstraints(constraints?: StringConstraints): StringConstraints | undefined {
  if (!constraints) {
    return undefined;
  }
  const out: { min?: number; max?: number; pattern?: string } = {};
  if (constraints.min !== undefined) {
    out.min = assertSafeInteger(constraints.min, "string min constraint");
  }
  if (constraints.max !== undefined) {
    out.max = assertSafeInteger(constraints.max, "string max constraint");
  }
  if (constraints.pattern !== undefined) {
    out.pattern = assertValidString(constraints.pattern, "string pattern constraint");
  }
  return Object.freeze(out);
}

function validateIntConstraints(constraints?: IntConstraints): IntConstraints | undefined {
  if (!constraints) {
    return undefined;
  }
  const out: { min?: number; max?: number } = {};
  if (constraints.min !== undefined) {
    out.min = assertSafeInteger(constraints.min, "int min constraint");
  }
  if (constraints.max !== undefined) {
    out.max = assertSafeInteger(constraints.max, "int max constraint");
  }
  return Object.freeze(out);
}

function validateFloatConstraints(constraints?: FloatConstraints): FloatConstraints | undefined {
  if (!constraints) {
    return undefined;
  }
  const out: { min?: number; max?: number } = {};
  if (constraints.min !== undefined) {
    out.min = assertFiniteNumber(constraints.min, "float min constraint");
  }
  if (constraints.max !== undefined) {
    out.max = assertFiniteNumber(constraints.max, "float max constraint");
  }
  return Object.freeze(out);
}

function normalizeParams(params?: ParamMap): readonly ParamDef[] {
  if (!params) {
    return Object.freeze([]);
  }
  const out: ParamDef[] = [];
  for (const [paramName, paramType] of Object.entries(params)) {
    const validName = assertValidIdentifier(paramName, "Parameter name");
    assertValidTypeNode(paramType, `Parameter "${validName}" type`);
    out.push(deepFreeze({ name: validName, type: paramType }));
  }
  return Object.freeze(out);
}

function makeToolFn<
  Tier extends RiskTier,
  P extends ParamMap,
  R extends AnyTypeNode = VoidTypeNode,
>(tier: Tier, params: P, returnType?: R): ToolFnSpec<Tier, P, R> {
  const normalizedParams = normalizeParams(params);
  if (returnType !== undefined) {
    assertValidTypeNode(returnType, `Tool function (@${tier}) returnType`);
  }
  return deepFreeze({
    kind: "tool_fn_spec" as const,
    tier,
    params: normalizedParams,
    ...(returnType !== undefined ? { returnType } : {}),
  });
}

function makeRouteTier(tier: RouteTierName, model: string): RouteTierSpec {
  const validTier = assertValidRouteTier(tier);
  const validModel = assertValidString(model, `route.${validTier} model name`);
  if (validModel.trim().length === 0) {
    throw new RiksuBuilderError(
      "INVALID_ROUTE",
      `route.${validTier}(model) requires a non-empty model name`,
    );
  }
  return Object.freeze({ tier: validTier, model: validModel });
}

export const r = Object.freeze({
  string(constraints?: StringConstraints): StringTypeNode {
    const validated = validateStringConstraints(constraints);
    return Object.freeze(
      validated ? { kind: "string" as const, constraints: validated } : { kind: "string" as const },
    );
  },

  int(constraints?: IntConstraints): IntTypeNode {
    const validated = validateIntConstraints(constraints);
    return Object.freeze(
      validated ? { kind: "int" as const, constraints: validated } : { kind: "int" as const },
    );
  },

  float(constraints?: FloatConstraints): FloatTypeNode {
    const validated = validateFloatConstraints(constraints);
    return Object.freeze(
      validated ? { kind: "float" as const, constraints: validated } : { kind: "float" as const },
    );
  },

  bool(): BoolTypeNode {
    return Object.freeze({ kind: "bool" as const });
  },

  void(): VoidTypeNode {
    return Object.freeze({ kind: "void" as const });
  },

  enum<const V extends readonly [string, ...string[]]>(...variants: V): EnumTypeNode<V[number]> {
    const validated = assertValidEnumVariants(variants);
    return Object.freeze({
      kind: "enum" as const,
      variants: Object.freeze([...validated]) as readonly V[number][],
    });
  },

  untrusted<T extends AnyTypeNode>(inner: T): UntrustedTypeNode<InferType<T>> {
    assertValidTypeNode(inner, "r.untrusted inner type");
    return deepFreeze({
      kind: "untrusted" as const,
      inner,
    });
  },

  secret<T extends AnyTypeNode>(inner: T): SecretTypeNode<InferType<T>> {
    assertValidTypeNode(inner, "r.secret inner type");
    return deepFreeze({
      kind: "secret" as const,
      inner,
    });
  },

  list<T extends AnyTypeNode>(inner: T): ListTypeNode<InferType<T>> {
    assertValidTypeNode(inner, "r.list inner type");
    return deepFreeze({
      kind: "list" as const,
      inner,
    });
  },

  opaque<const Name extends string>(name: Name): OpaqueTypeNode<Name> {
    const validName = assertValidIdentifier(name, "Opaque type name") as Name;
    return deepFreeze({
      kind: "opaque" as const,
      name: validName,
    });
  },

  schema<const Name extends string, F extends SchemaFields>(
    name: Name,
    fields: F,
  ): SchemaDecl<Name, F> {
    const validName = assertValidIdentifier(name, "Schema name") as Name;
    if (!fields || typeof fields !== "object" || Array.isArray(fields)) {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.schema("${validName}", fields) expects a fields object`,
      );
    }
    const fieldDefs: SchemaFieldDef[] = [];
    for (const [fieldName, fieldType] of Object.entries(fields)) {
      const validField = assertValidIdentifier(fieldName, `Schema "${validName}" field name`);
      assertValidTypeNode(fieldType, `Schema "${validName}" field "${validField}" type`);
      fieldDefs.push(deepFreeze({ name: validField, type: fieldType }));
    }
    return deepFreeze({
      kind: "schema" as const,
      name: validName,
      fields: Object.freeze(fieldDefs),
    }) as SchemaDecl<Name, F>;
  },

  fn: Object.freeze({
    read<P extends ParamMap, R extends AnyTypeNode = VoidTypeNode>(
      params: P,
      returnType?: R,
    ): ToolFnSpec<"read", P, R> {
      return makeToolFn("read", params, returnType);
    },
    write<P extends ParamMap, R extends AnyTypeNode = VoidTypeNode>(
      params: P,
      returnType?: R,
    ): ToolFnSpec<"write", P, R> {
      return makeToolFn("write", params, returnType);
    },
    destructive<P extends ParamMap, R extends AnyTypeNode = VoidTypeNode>(
      params: P,
      returnType?: R,
    ): ToolFnSpec<"destructive", P, R> {
      return makeToolFn("destructive", params, returnType);
    },
  }),

  tool<const Name extends string, Fns extends ToolFunctionsMap>(
    name: Name,
    options: ToolOptions<Fns>,
  ): ToolDecl<Name, Fns> {
    const validName = assertValidIdentifier(name, "Tool name") as Name;
    if (!options || typeof options !== "object") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.tool("${validName}", options) expects an options object`,
      );
    }
    const mcp = assertValidMcpUrl(options.mcp);
    if (!options.functions || typeof options.functions !== "object") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.tool("${validName}") requires a functions object`,
      );
    }

    const fnDefs: ToolFnDef[] = [];
    const handle = Object.create(null) as Record<PropertyKey, unknown>;

    for (const [fnName, spec] of Object.entries(options.functions)) {
      const validFnName = assertValidIdentifier(fnName, `Tool "${validName}" function name`);
      if (!spec || spec.kind !== "tool_fn_spec") {
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          `Tool function "${validName}.${validFnName}" must be created with r.fn.read/write/destructive`,
        );
      }
      fnDefs.push(
        deepFreeze({
          tier: spec.tier,
          name: validFnName,
          params: spec.params,
          ...(spec.returnType !== undefined ? { returnType: spec.returnType } : {}),
        }),
      );
      const ref: ToolFnRef = deepFreeze({
        kind: "tool_fn_ref" as const,
        tool: validName,
        name: validFnName,
        tier: spec.tier,
        params: spec.params,
        ...(spec.returnType !== undefined ? { returnType: spec.returnType } : {}),
      });
      handle[validFnName] = ref;
    }

    handle[TOOL_DEF_KEY] = deepFreeze({
      name: validName,
      mcp,
      functions: Object.freeze(fnDefs),
    });

    return deepFreeze(handle) as ToolDecl<Name, Fns>;
  },

  route: Object.freeze({
    local: (model: string): RouteTierSpec => makeRouteTier("local", model),
    cloud: (model: string): RouteTierSpec => makeRouteTier("cloud", model),
    frontier: (model: string): RouteTierSpec => makeRouteTier("frontier", model),
  }),

  validators: Object.freeze({
    strip_tags: "strip_tags" as const,
    non_empty_text: "non_empty_text" as const,
    alphanumeric_id: "alphanumeric_id" as const,
    reject_homoglyphs: "reject_homoglyphs" as const,
    positive_int: "positive_int" as const,
    non_negative_int: "non_negative_int" as const,
    finite_float: "finite_float" as const,
  }),

  method<P extends ParamMap = EmptyParams, R extends AnyTypeNode = VoidTypeNode>(
    options: MethodOptions<P, R>,
  ): MethodDecl<P, R> {
    if (!options || typeof options !== "object" || typeof options.body !== "function") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        "r.method({ params?, returns?, body }) requires a body callback",
      );
    }

    const params = normalizeParams(options.params);
    const returnType = options.returns;
    if (returnType !== undefined) {
      assertValidTypeNode(returnType, "r.method returns type");
    }

    const blockState = createBlockState();
    const ctx = createMethodContext<InferType<R>>(blockState);
    const paramHandlesObj = Object.create(null) as Record<string, unknown>;
    for (const p of params) {
      paramHandlesObj[p.name] = createExprHandle<unknown>({ kind: "ident", name: p.name }, []);
    }

    try {
      options.body(ctx, Object.freeze(paramHandlesObj) as ParamHandles<P>);
    } finally {
      blockState.closed = true;
    }

    return deepFreeze({
      kind: "method" as const,
      params,
      ...(returnType !== undefined ? { returnType } : {}),
      body: finalizeBlockState(blockState),
    }) as MethodDecl<P, R>;
  },

  agent(name: string, options: AgentOptions): AgentDecl {
    const validName = assertValidIdentifier(name, "Agent name");
    if (!options || typeof options !== "object") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.agent("${validName}", options) expects an options object`,
      );
    }

    const model =
      options.model !== undefined
        ? assertValidString(options.model, `Agent "${validName}" model`)
        : undefined;

    const route =
      options.route !== undefined
        ? Object.freeze(
            options.route.map((tier) => makeRouteTier(tier.tier, tier.model)),
          )
        : undefined;

    if (options.uses !== undefined && !Array.isArray(options.uses)) {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.agent("${validName}") uses must be an array of tool function references`,
      );
    }
    const uses = Object.freeze(
      (options.uses ?? []).map((entry, idx) => {
        assertValidToolFnRef(entry, `Agent "${validName}" uses[${idx}]`);
        return deepFreeze(entry);
      }),
    );

    let budget: { readonly maxCost: number; readonly maxSteps: number } | undefined;
    if (options.budget !== undefined) {
      budget = Object.freeze({
        maxCost: assertFiniteNumber(options.budget.maxCost, `Agent "${validName}" budget.maxCost`),
        maxSteps: assertSafeInteger(options.budget.maxSteps, `Agent "${validName}" budget.maxSteps`),
      });
    }

    if (!options.methods || typeof options.methods !== "object") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        `r.agent("${validName}") requires a methods object`,
      );
    }

    const methods: AgentMethodEntry[] = [];
    for (const [methodName, decl] of Object.entries(options.methods)) {
      const validMethodName = assertValidIdentifier(
        methodName,
        `Agent "${validName}" method name`,
      );
      if (!decl || decl.kind !== "method") {
        throw new RiksuBuilderError(
          "INVALID_ARGUMENT",
          `Agent method "${validName}.${validMethodName}" must be created with r.method(...)`,
        );
      }
      methods.push(Object.freeze({ name: validMethodName, decl }));
    }

    return deepFreeze({
      kind: "agent" as const,
      name: validName,
      ...(model !== undefined ? { model } : {}),
      ...(route !== undefined ? { route } : {}),
      uses,
      ...(budget !== undefined ? { budget } : {}),
      methods: Object.freeze(methods),
    });
  },

  program(options: ProgramOptions): ProgramDecl {
    if (!options || typeof options !== "object") {
      throw new RiksuBuilderError(
        "INVALID_ARGUMENT",
        "r.program(options) expects an options object",
      );
    }

    const tools = Object.freeze(
      (options.tools ?? []).map((t: AnyToolDecl) => {
        const def = t?.[TOOL_DEF_KEY];
        if (!def) {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            "r.program({ tools }) entries must be created with r.tool(...)",
          );
        }
        return def;
      }),
    );

    const schemas = Object.freeze(
      (options.schemas ?? []).map((s: AnySchemaDecl) => {
        if (!s || s.kind !== "schema") {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            "r.program({ schemas }) entries must be created with r.schema(...)",
          );
        }
        assertValidIdentifier(s.name, "Program schema name");
        if (!Array.isArray(s.fields)) {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            `Program schema "${s.name}" fields must be an array`,
          );
        }
        for (const field of s.fields) {
          assertValidIdentifier(field.name, `Program schema "${s.name}" field name`);
          assertValidTypeNode(field.type, `Program schema "${s.name}" field "${field.name}" type`);
        }
        return s;
      }),
    );

    const agents = Object.freeze(
      (options.agents ?? []).map((a: AgentDecl) => {
        if (!a || a.kind !== "agent") {
          throw new RiksuBuilderError(
            "INVALID_ARGUMENT",
            "r.program({ agents }) entries must be created with r.agent(...)",
          );
        }
        return a;
      }),
    );

    return deepFreeze({
      kind: "program" as const,
      tools,
      schemas,
      agents,
    });
  },
});
