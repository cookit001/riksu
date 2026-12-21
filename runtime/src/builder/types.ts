export declare const TYPE_PHANTOM: unique symbol;
export declare const EXPR_BRAND: unique symbol;
export declare const UNTRUSTED_BRAND: unique symbol;
export declare const SECRET_BRAND: unique symbol;
export declare const OPAQUE_BRAND: unique symbol;
export declare const TOOL_DEF: unique symbol;
export declare const METHOD_PARAMS_PHANTOM: unique symbol;
export declare const METHOD_RETURN_PHANTOM: unique symbol;
export declare const PROMPT_TARGET: unique symbol;

export const EXPR_BRAND_KEY: unique symbol = Symbol("riksu.builder.expr");
export const TOOL_DEF_KEY: unique symbol = Symbol("riksu.builder.toolDef");
export const PROMPT_TARGET_KEY: unique symbol = Symbol("riksu.builder.promptTarget");

export interface UntrustedValue<T> {
  readonly [UNTRUSTED_BRAND]: true;
  readonly value: T;
}

export interface SecretValue<T> {
  readonly [SECRET_BRAND]: true;
  readonly value: T;
}

export interface OpaqueValue<Name extends string = string> {
  readonly [OPAQUE_BRAND]: Name;
}

export type WrapUntrusted<T> = [T] extends [void]
  ? void
  : [T] extends [UntrustedValue<unknown>]
    ? T
    : UntrustedValue<T>;

export type WrapSecret<T> = [T] extends [SecretValue<unknown>] ? T : SecretValue<T>;

export type UnwrapUntrusted<T> = [T] extends [UntrustedValue<infer U>] ? U : T;

// ---------------------------------------------------------------------------
// Type Nodes
// ---------------------------------------------------------------------------

export interface TypeNode<T = unknown> {
  readonly kind: string;
  readonly [TYPE_PHANTOM]?: () => T;
}

export type AnyTypeNode = TypeNode<unknown>;

export interface StringConstraints {
  readonly min?: number;
  readonly max?: number;
  readonly pattern?: string;
}

export interface IntConstraints {
  readonly min?: number;
  readonly max?: number;
}

export interface FloatConstraints {
  readonly min?: number;
  readonly max?: number;
}

export interface StringTypeNode extends TypeNode<string> {
  readonly kind: "string";
  readonly constraints?: StringConstraints;
}

export interface IntTypeNode extends TypeNode<number> {
  readonly kind: "int";
  readonly constraints?: IntConstraints;
}

export interface FloatTypeNode extends TypeNode<number> {
  readonly kind: "float";
  readonly constraints?: FloatConstraints;
}

export interface BoolTypeNode extends TypeNode<boolean> {
  readonly kind: "bool";
}

export interface VoidTypeNode extends TypeNode<void> {
  readonly kind: "void";
}

export interface EnumTypeNode<V extends string = string> extends TypeNode<V> {
  readonly kind: "enum";
  readonly variants: readonly V[];
}

export interface UntrustedTypeNode<T = unknown> extends TypeNode<WrapUntrusted<T>> {
  readonly kind: "untrusted";
  readonly inner: AnyTypeNode;
}

export interface SecretTypeNode<T = unknown> extends TypeNode<WrapSecret<T>> {
  readonly kind: "secret";
  readonly inner: AnyTypeNode;
}

export interface ListTypeNode<T = unknown> extends TypeNode<readonly T[]> {
  readonly kind: "list";
  readonly inner: AnyTypeNode;
}

export interface OpaqueTypeNode<Name extends string = string> extends TypeNode<OpaqueValue<Name>> {
  readonly kind: "opaque";
  readonly name: Name;
}

export type InferType<N> = N extends TypeNode<infer T> ? T : never;

export type SchemaFields = Record<string, AnyTypeNode>;

export type SchemaObject<F extends SchemaFields> = {
  readonly [K in keyof F]: InferType<F[K]>;
};

export interface SchemaFieldDef {
  readonly name: string;
  readonly type: AnyTypeNode;
}

export interface AnySchemaDecl {
  readonly kind: "schema";
  readonly name: string;
  readonly fields: readonly SchemaFieldDef[];
}

export interface SchemaDecl<
  Name extends string = string,
  F extends SchemaFields = SchemaFields,
> extends AnySchemaDecl, TypeNode<SchemaObject<F>> {
  readonly kind: "schema";
  readonly name: Name;
  readonly fields: readonly SchemaFieldDef[];
}

// ---------------------------------------------------------------------------
// Tools, Routes, Budgets
// ---------------------------------------------------------------------------

export type RiskTier = "read" | "write" | "destructive";

export type ParamMap = Record<string, AnyTypeNode>;

export interface ParamDef {
  readonly name: string;
  readonly type: AnyTypeNode;
}

export interface ToolFnDef {
  readonly tier: RiskTier;
  readonly name: string;
  readonly params: readonly ParamDef[];
  readonly returnType?: AnyTypeNode;
}

export interface ToolDef {
  readonly name: string;
  readonly mcp: string;
  readonly functions: readonly ToolFnDef[];
}

export interface ToolFnSpec<
  Tier extends RiskTier = RiskTier,
  P extends ParamMap = ParamMap,
  R extends AnyTypeNode = VoidTypeNode,
> {
  readonly kind: "tool_fn_spec";
  readonly tier: Tier;
  readonly params: readonly ParamDef[];
  readonly returnType?: AnyTypeNode;
  readonly [METHOD_PARAMS_PHANTOM]?: () => P;
  readonly [METHOD_RETURN_PHANTOM]?: () => R;
}

export interface AnyToolFnRef {
  readonly kind: "tool_fn_ref";
  readonly tool: string;
  readonly name: string;
  readonly tier: RiskTier;
  readonly params: readonly ParamDef[];
  readonly returnType?: AnyTypeNode;
}

export interface ToolFnRef<
  ToolName extends string = string,
  FnName extends string = string,
  P extends ParamMap = ParamMap,
  R extends AnyTypeNode = VoidTypeNode,
> extends AnyToolFnRef {
  readonly tool: ToolName;
  readonly name: FnName;
  readonly [METHOD_PARAMS_PHANTOM]?: () => P;
  readonly [METHOD_RETURN_PHANTOM]?: () => R;
}

export type ToolFunctionsMap = Record<string, ToolFnSpec<RiskTier, ParamMap, AnyTypeNode>>;

export interface AnyToolDecl {
  readonly [TOOL_DEF_KEY]: ToolDef;
  readonly [TOOL_DEF]?: ToolDef;
}

export type ToolDecl<
  Name extends string = string,
  Fns extends ToolFunctionsMap = ToolFunctionsMap,
> = AnyToolDecl & {
  readonly [K in keyof Fns]: Fns[K] extends ToolFnSpec<RiskTier, infer P, infer R>
    ? ToolFnRef<Name, K & string, P, R>
    : AnyToolFnRef;
};

export interface ToolOptions<Fns extends ToolFunctionsMap = ToolFunctionsMap> {
  readonly mcp: string;
  readonly functions: Fns;
}

export type RouteTierName = "local" | "cloud" | "frontier";

export interface RouteTierSpec {
  readonly tier: RouteTierName;
  readonly model: string;
}

export interface BudgetSpec {
  readonly maxCost: number;
  readonly maxSteps: number;
}

// ---------------------------------------------------------------------------
// Validators
// ---------------------------------------------------------------------------

export type BuiltinValidatorName =
  | "strip_tags"
  | "non_empty_text"
  | "alphanumeric_id"
  | "reject_homoglyphs"
  | "positive_int"
  | "non_negative_int"
  | "finite_float";

export type ValidatorRef = BuiltinValidatorName | (string & {});

export type SanitizedResult<V extends string, T> = V extends
  | "strip_tags"
  | "non_empty_text"
  | "alphanumeric_id"
  | "reject_homoglyphs"
  ? string
  : V extends "positive_int" | "non_negative_int" | "finite_float"
    ? number
    : UnwrapUntrusted<T>;

// ---------------------------------------------------------------------------
// AST Nodes for Method Bodies
// ---------------------------------------------------------------------------

export type UnaryOp = "!" | "-";

export type BinaryOp =
  | "+"
  | "-"
  | "*"
  | "/"
  | "=="
  | "!="
  | "<"
  | "<="
  | ">"
  | ">="
  | "&&"
  | "||";

export type TemplatePartNode =
  | { readonly kind: "literal"; readonly text: string }
  | { readonly kind: "expr"; readonly expr: ExprNode };

export type ExprNode =
  | {
      readonly kind: "string_template";
      readonly parts: readonly TemplatePartNode[];
      readonly isTriple: boolean;
    }
  | { readonly kind: "int"; readonly value: number }
  | { readonly kind: "float"; readonly value: number }
  | { readonly kind: "bool"; readonly value: boolean }
  | { readonly kind: "ident"; readonly name: string }
  | { readonly kind: "field_access"; readonly object: ExprNode; readonly field: string }
  | { readonly kind: "call"; readonly callee: ExprNode; readonly args: readonly ExprNode[] }
  | { readonly kind: "prompt"; readonly parts: readonly TemplatePartNode[] }
  | { readonly kind: "unary"; readonly op: UnaryOp; readonly expr: ExprNode }
  | { readonly kind: "binary"; readonly left: ExprNode; readonly op: BinaryOp; readonly right: ExprNode };

export type StmtNode =
  | {
      readonly kind: "let";
      readonly name: string;
      readonly type?: AnyTypeNode;
      readonly value: ExprNode;
    }
  | {
      readonly kind: "if";
      readonly condition: ExprNode;
      readonly thenBranch: BlockNode;
      readonly elseBranch?: BlockNode;
    }
  | { readonly kind: "require_human"; readonly message: ExprNode }
  | { readonly kind: "return"; readonly value?: ExprNode }
  | { readonly kind: "expr"; readonly expr: ExprNode };

export interface BlockNode {
  readonly stmts: readonly StmtNode[];
}

export interface BlockStmtEntry {
  readonly stmt: StmtNode;
}

export interface BlockState {
  readonly stmts: BlockStmtEntry[];
  locked: boolean;
  closed: boolean;
}

export interface PendingCallToken {
  readonly originBlock: BlockState;
  readonly stmtEntry: BlockStmtEntry;
  consumed: boolean;
  readonly calleeLabel: string;
}

// ---------------------------------------------------------------------------
// Expression Handles & Contextual Method Types
// ---------------------------------------------------------------------------

export interface BaseExprHandle {
  readonly [EXPR_BRAND_KEY]: true;
  readonly [EXPR_BRAND]?: true;
  readonly node: ExprNode;
  readonly pendingCalls: readonly PendingCallToken[];
}

type IsPlainRecord<T> = T extends readonly unknown[]
  ? false
  : T extends (...args: never[]) => unknown
    ? false
    : T extends OpaqueValue<string>
      ? false
      : T extends UntrustedValue<unknown>
        ? false
        : T extends SecretValue<unknown>
          ? false
          : T extends object
            ? true
            : false;

export type FieldAccessor<T> = [T] extends [UntrustedValue<infer U>]
  ? [U] extends [OpaqueValue<string>]
    ? (name: string) => ExprHandle<UntrustedValue<unknown>>
    : IsPlainRecord<U> extends true
      ? <K extends keyof U & string>(name: K) => ExprHandle<WrapUntrusted<U[K]>>
      : never
  : [T] extends [SecretValue<infer U>]
    ? [U] extends [OpaqueValue<string>]
      ? (name: string) => ExprHandle<SecretValue<unknown>>
      : IsPlainRecord<U> extends true
        ? <K extends keyof U & string>(name: K) => ExprHandle<WrapSecret<U[K]>>
        : never
    : [T] extends [OpaqueValue<string>]
      ? (name: string) => ExprHandle<unknown>
      : IsPlainRecord<T> extends true
        ? <K extends keyof T & string>(name: K) => ExprHandle<T[K]>
        : never;

export interface ExprHandle<T = unknown> extends BaseExprHandle {
  readonly [TYPE_PHANTOM]?: () => T;
  readonly field: FieldAccessor<T>;
}

export interface CallExpr<T = unknown> extends ExprHandle<T> {
  readonly kind: "call_expr";
}

export interface PromptExprHandle<T = string> extends ExprHandle<T> {
  readonly [PROMPT_TARGET_KEY]?: AnyTypeNode;
  readonly [PROMPT_TARGET]?: AnyTypeNode;
}

export type ExprInput<T> =
  | ExprHandle<T>
  | (T extends string ? string : never)
  | (T extends number ? number : never)
  | (T extends boolean ? boolean : never);

export type AnyExprInput = BaseExprHandle | string | number | boolean;

export type ParamHandles<P extends ParamMap> = {
  readonly [K in keyof P]: ExprHandle<InferType<P[K]>>;
};

export type ReturnArgs<Ret> = [Ret] extends [void]
  ? []
  : [value: ExprInput<Ret> | ExprHandle<UntrustedValue<Ret>>];

export interface MethodContext<Ret = void> {
  let<T>(name: string, value: ExprHandle<T>, type?: AnyTypeNode): ExprHandle<T>;
  let(name: string, value: string, type?: AnyTypeNode): ExprHandle<string>;
  let(name: string, value: number, type?: AnyTypeNode): ExprHandle<number>;
  let(name: string, value: boolean, type?: AnyTypeNode): ExprHandle<boolean>;

  call<
    ToolName extends string,
    FnName extends string,
    P extends ParamMap,
    R extends AnyTypeNode,
  >(
    target: ToolFnRef<ToolName, FnName, P, R>,
    ...args: readonly AnyExprInput[]
  ): CallExpr<WrapUntrusted<InferType<R>>>;
  call(target: string, ...args: readonly AnyExprInput[]): CallExpr<unknown>;

  prompt<R extends AnyTypeNode = StringTypeNode>(
    template: string | BaseExprHandle,
    targetType?: R,
  ): PromptExprHandle<InferType<R>>;

  tpl(strings: TemplateStringsArray, ...values: readonly AnyExprInput[]): ExprHandle<string>;

  sanitize<T, V extends ValidatorRef>(
    value: ExprInput<T>,
    validator: V,
  ): ExprHandle<SanitizedResult<V, T>>;

  log(message: AnyExprInput): void;
  requireHuman(message: AnyExprInput): void;
  if(
    condition: ExprInput<boolean> | ExprHandle<UntrustedValue<boolean>>,
    thenBody: (ctx: MethodContext<Ret>) => void,
    elseBody?: (ctx: MethodContext<Ret>) => void,
  ): void;
  return(...args: ReturnArgs<Ret>): void;

  lit(value: string): ExprHandle<string>;
  lit(value: number): ExprHandle<number>;
  lit(value: boolean): ExprHandle<boolean>;

  not(expr: ExprInput<boolean> | ExprHandle<UntrustedValue<boolean>>): ExprHandle<boolean>;
  neg(expr: ExprInput<number> | ExprHandle<UntrustedValue<number>>): ExprHandle<number>;

  eq(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  neq(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  lt(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  lte(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  gt(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  gte(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  and(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  or(left: AnyExprInput, right: AnyExprInput): ExprHandle<boolean>;
  add(left: AnyExprInput, right: AnyExprInput): ExprHandle<number>;
  sub(left: AnyExprInput, right: AnyExprInput): ExprHandle<number>;
  mul(left: AnyExprInput, right: AnyExprInput): ExprHandle<number>;
  div(left: AnyExprInput, right: AnyExprInput): ExprHandle<number>;
}

// ---------------------------------------------------------------------------
// Method, Agent, Program Declarations
// ---------------------------------------------------------------------------

export type EmptyParams = Record<never, never>;

export interface MethodOptions<
  P extends ParamMap = EmptyParams,
  R extends AnyTypeNode = VoidTypeNode,
> {
  readonly params?: P;
  readonly returns?: R;
  readonly body: (ctx: MethodContext<InferType<R>>, params: ParamHandles<P>) => void;
}

export interface AnyMethodDecl {
  readonly kind: "method";
  readonly params: readonly ParamDef[];
  readonly returnType?: AnyTypeNode;
  readonly body: BlockNode;
}

export interface MethodDecl<
  P extends ParamMap = EmptyParams,
  R extends AnyTypeNode = VoidTypeNode,
> extends AnyMethodDecl {
  readonly [METHOD_PARAMS_PHANTOM]?: () => P;
  readonly [METHOD_RETURN_PHANTOM]?: () => R;
}

export interface AgentOptions {
  readonly model?: string;
  readonly route?: readonly RouteTierSpec[];
  readonly uses?: readonly AnyToolFnRef[];
  readonly budget: BudgetSpec;
  readonly methods: Record<string, AnyMethodDecl>;
}

export interface AgentMethodEntry {
  readonly name: string;
  readonly decl: AnyMethodDecl;
}

export interface AgentDecl {
  readonly kind: "agent";
  readonly name: string;
  readonly model?: string;
  readonly route?: readonly RouteTierSpec[];
  readonly uses: readonly AnyToolFnRef[];
  readonly budget?: BudgetSpec;
  readonly methods: readonly AgentMethodEntry[];
}

export interface ProgramOptions {
  readonly tools?: readonly AnyToolDecl[];
  readonly schemas?: readonly AnySchemaDecl[];
  readonly agents?: readonly AgentDecl[];
}

export interface ProgramDecl {
  readonly kind: "program";
  readonly tools: readonly ToolDef[];
  readonly schemas: readonly AnySchemaDecl[];
  readonly agents: readonly AgentDecl[];
}
