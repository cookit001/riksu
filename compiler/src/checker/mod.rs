use std::collections::{BTreeSet, HashMap, HashSet};

use crate::diagnostics::{
    Diagnostic, Span, ERR_ARITY, ERR_LAW1_UNKNOWN_USE, ERR_LAW1_UNLISTED_TOOL,
    ERR_LAW2_INVALID_BUDGET, ERR_LAW2_MISSING_BUDGET, ERR_LAW3_UNGATED_DESTRUCTIVE,
    ERR_LAW4_UNTRUSTED_SINK, ERR_LAW5_SECRET_LOG, ERR_LAW5_SECRET_PROMPT,
    ERR_LAW5_SECRET_RETURN, ERR_LAW5_SECRET_TOOL, ERR_TYPE, ERR_UNDEFINED,
};
use crate::parser::ast::{
    AgentDecl, BinaryOp, Block, Expr, FnDecl, Item, Program, RiskTier, SchemaDecl, Stmt,
    TemplatePart, ToolDecl, ToolFnDecl, TypeExpr,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BaseType {
    String,
    Bool,
    Int,
    Float,
    Void,
    Schema(String),
    Opaque(String),
    List(Box<BaseType>),
    Any,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityType {
    pub base: BaseType,
    pub is_untrusted: bool,
    pub is_secret: bool,
}

impl SecurityType {
    pub fn trusted(base: BaseType) -> Self {
        Self {
            base,
            is_untrusted: false,
            is_secret: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ToolInfo {
    pub decl: ToolDecl,
    pub functions: HashMap<String, ToolFnDecl>,
}

#[derive(Debug, Clone)]
pub struct SchemaInfo {
    pub decl: SchemaDecl,
    pub fields: HashMap<String, SecurityType>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptMeta {
    pub target_schema: Option<String>,
    pub untrusted_parts: Vec<bool>,
}

#[derive(Debug, Clone)]
pub struct CheckedProgram {
    pub file: String,
    pub program: Program,
    pub tools: HashMap<String, ToolInfo>,
    pub schemas: HashMap<String, SchemaInfo>,
    pub opaque_types: Vec<String>,
    pub prompt_meta: HashMap<(usize, usize), PromptMeta>,
}

#[derive(Debug, Clone, Copy)]
struct FlowState {
    human_gated: bool,
    always_returns: bool,
}

pub fn check(file: &str, program: Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
    let mut checker = Checker::new(file);
    checker.check_program(program)
}

struct Checker<'a> {
    file: &'a str,
    tools: HashMap<String, ToolInfo>,
    schemas: HashMap<String, SchemaInfo>,
    opaque_types: BTreeSet<String>,
    prompt_meta: HashMap<(usize, usize), PromptMeta>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Checker<'a> {
    fn new(file: &'a str) -> Self {
        Self {
            file,
            tools: HashMap::new(),
            schemas: HashMap::new(),
            opaque_types: BTreeSet::new(),
            prompt_meta: HashMap::new(),
            diagnostics: Vec::new(),
        }
    }

    fn resolve_type(&mut self, ty: &TypeExpr, record_opaque: bool) -> SecurityType {
        match ty {
            TypeExpr::Untrusted(inner, _) => {
                let mut resolved = self.resolve_type(inner, record_opaque);
                resolved.is_untrusted = true;
                resolved
            }
            TypeExpr::Secret(inner, _) => {
                let mut resolved = self.resolve_type(inner, record_opaque);
                resolved.is_secret = true;
                resolved
            }
            TypeExpr::List(inner, _) => {
                let resolved = self.resolve_type(inner, record_opaque);
                SecurityType {
                    base: BaseType::List(Box::new(resolved.base)),
                    is_untrusted: resolved.is_untrusted,
                    is_secret: resolved.is_secret,
                }
            }
            TypeExpr::Named(name, span) => {
                let base = match name.as_str() {
                    "string" => BaseType::String,
                    "bool" => BaseType::Bool,
                    "int" => BaseType::Int,
                    "float" => BaseType::Float,
                    "void" => BaseType::Void,
                    _ if self.schemas.contains_key(name) => BaseType::Schema(name.clone()),
                    _ => {
                        if record_opaque {
                            self.opaque_types.insert(name.clone());
                            BaseType::Opaque(name.clone())
                        } else {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_TYPE,
                                format!("unknown type `{}`", name),
                                self.file,
                                *span,
                            ));
                            BaseType::Any
                        }
                    }
                };
                SecurityType::trusted(base)
            }
        }
    }

    fn check_program(&mut self, program: Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
        // Pass 1: Register schemas first so tool signatures can reference them.
        for item in &program.items {
            if let Item::Schema(schema) = item {
                if self.schemas.contains_key(&schema.name) {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_TYPE,
                        format!("duplicate schema `{}`", schema.name),
                        self.file,
                        schema.span,
                    ));
                    continue;
                }
                self.schemas.insert(
                    schema.name.clone(),
                    SchemaInfo {
                        decl: schema.clone(),
                        fields: HashMap::new(),
                    },
                );
            }
        }

        // Resolve schema field types.
        let schema_decls: Vec<SchemaDecl> = self
            .schemas
            .values()
            .map(|info| info.decl.clone())
            .collect();
        for schema in schema_decls {
            let mut field_map = HashMap::new();
            for f in &schema.fields {
                let resolved = self.resolve_type(&f.ty, false);
                field_map.insert(f.name.clone(), resolved);
            }
            if let Some(info) = self.schemas.get_mut(&schema.name) {
                info.fields = field_map;
            }
        }

        // Register tools and their functions.
        for item in &program.items {
            if let Item::Tool(tool) = item {
                if self.tools.contains_key(&tool.name) {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_TYPE,
                        format!("duplicate tool `{}`", tool.name),
                        self.file,
                        tool.span,
                    ));
                    continue;
                }
                let mut fn_map = HashMap::new();
                for f in &tool.functions {
                    for p in &f.params {
                        let _ = self.resolve_type(&p.ty, true);
                    }
                    if let Some(ret) = &f.return_type {
                        let _ = self.resolve_type(ret, true);
                    }
                    if fn_map.contains_key(&f.name) {
                        self.diagnostics.push(Diagnostic::error(
                            ERR_TYPE,
                            format!("duplicate tool function `{}.{}`", tool.name, f.name),
                            self.file,
                            f.span,
                        ));
                    } else {
                        fn_map.insert(f.name.clone(), f.clone());
                    }
                }
                self.tools.insert(
                    tool.name.clone(),
                    ToolInfo {
                        decl: tool.clone(),
                        functions: fn_map,
                    },
                );
            }
        }

        // Pass 2: Check all agents.
        for item in &program.items {
            if let Item::Agent(agent) = item {
                self.check_agent(agent);
            }
        }

        if self.diagnostics.is_empty() {
            Ok(CheckedProgram {
                file: self.file.to_string(),
                program,
                tools: std::mem::take(&mut self.tools),
                schemas: std::mem::take(&mut self.schemas),
                opaque_types: self.opaque_types.iter().cloned().collect(),
                prompt_meta: std::mem::take(&mut self.prompt_meta),
            })
        } else {
            Err(std::mem::take(&mut self.diagnostics))
        }
    }

    fn check_agent(&mut self, agent: &AgentDecl) {
        // Law 2: No Unbounded Agents (Budget Law)
        match &agent.budget {
            None => {
                self.diagnostics.push(
                    Diagnostic::error(
                        ERR_LAW2_MISSING_BUDGET,
                        format!(
                            "Law 2 (Budget Law): agent `{}` is missing a required `budget max_cost: <float>, max_steps: <int>` declaration",
                            agent.name
                        ),
                        self.file,
                        agent.span,
                    )
                    .with_hint("add e.g. `budget max_cost: 0.05, max_steps: 6` inside the agent block"),
                );
            }
            Some(budget) => match (budget.max_cost, budget.max_steps) {
                (None, _) | (_, None) => {
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW2_MISSING_BUDGET,
                            format!(
                                "Law 2 (Budget Law): agent `{}` must specify both `max_cost` and `max_steps`",
                                agent.name
                            ),
                            self.file,
                            budget.span,
                        )
                        .with_hint("provide both `max_cost: <float>` and `max_steps: <int>`"),
                    );
                }
                (Some(cost), Some(steps)) => {
                    if !cost.is_finite() || cost <= 0.0 || steps == 0 {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW2_INVALID_BUDGET,
                                format!(
                                    "Law 2 (Budget Law): agent `{}` has invalid budget (max_cost={}, max_steps={}); both must be positive",
                                    agent.name, cost, steps
                                ),
                                self.file,
                                budget.span,
                            )
                            .with_hint("set `max_cost > 0.0` and `max_steps >= 1`"),
                        );
                    }
                }
            },
        }

        // Law 1: Validate `uses [...]` references declared tools.
        let mut allowed_tools: HashSet<(String, String)> = HashSet::new();
        if let Some(uses) = &agent.uses {
            for tool_ref in uses {
                match self.tools.get(&tool_ref.tool) {
                    None => {
                        self.diagnostics.push(Diagnostic::error(
                            ERR_LAW1_UNKNOWN_USE,
                            format!(
                                "Law 1 (Capability Law): `uses` references undeclared tool `{}`",
                                tool_ref.tool
                            ),
                            self.file,
                            tool_ref.span,
                        ));
                    }
                    Some(info) => {
                        if !info.functions.contains_key(&tool_ref.function) {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_LAW1_UNKNOWN_USE,
                                format!(
                                    "Law 1 (Capability Law): `uses` references undeclared function `{}.{}`",
                                    tool_ref.tool, tool_ref.function
                                ),
                                self.file,
                                tool_ref.span,
                            ));
                        } else {
                            allowed_tools
                                .insert((tool_ref.tool.clone(), tool_ref.function.clone()));
                        }
                    }
                }
            }
        }

        let agent_methods: HashMap<String, FnDecl> = agent
            .methods
            .iter()
            .map(|m| (m.name.clone(), m.clone()))
            .collect();

        for method in &agent.methods {
            self.check_method(method, &allowed_tools, &agent_methods);
        }
    }

    fn check_method(
        &mut self,
        method: &FnDecl,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
    ) {
        let mut scopes: Vec<HashMap<String, SecurityType>> = vec![HashMap::new()];
        for param in &method.params {
            let ty = self.resolve_type(&param.ty, true);
            if let Some(root) = scopes.first_mut() {
                root.insert(param.name.clone(), ty);
            }
        }

        let expected_return_schema = match &method.return_type {
            Some(ret) => {
                let resolved = self.resolve_type(ret, true);
                match resolved.base {
                    BaseType::Schema(name) => Some(name),
                    _ => None,
                }
            }
            None => None,
        };

        let mut flow = FlowState {
            human_gated: false,
            always_returns: false,
        };

        self.check_block(
            &method.body,
            &mut scopes,
            &mut flow,
            allowed_tools,
            agent_methods,
            expected_return_schema.as_deref(),
        );
    }

    fn check_block(
        &mut self,
        block: &Block,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        expected_return_schema: Option<&str>,
    ) {
        scopes.push(HashMap::new());
        for stmt in &block.stmts {
            self.check_stmt(
                stmt,
                scopes,
                flow,
                allowed_tools,
                agent_methods,
                expected_return_schema,
            );
        }
        scopes.pop();
    }

    fn check_stmt(
        &mut self,
        stmt: &Stmt,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        expected_return_schema: Option<&str>,
    ) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span: _,
            } => {
                let annotated = ty.as_ref().map(|t| self.resolve_type(t, true));
                let schema_hint = annotated.as_ref().and_then(|st| match &st.base {
                    BaseType::Schema(s) => Some(s.as_str()),
                    _ => None,
                });

                let val_ty = self.check_expr(value, scopes, flow, allowed_tools, agent_methods, schema_hint);
                let final_ty = match annotated {
                    Some(ann) => SecurityType {
                        base: if matches!(val_ty.base, BaseType::Any) {
                            ann.base
                        } else {
                            ann.base
                        },
                        is_untrusted: ann.is_untrusted || val_ty.is_untrusted,
                        is_secret: ann.is_secret || val_ty.is_secret,
                    },
                    None => val_ty,
                };

                if let Some(current_scope) = scopes.last_mut() {
                    current_scope.insert(name.clone(), final_ty);
                }
            }
            Stmt::RequireHuman { message, span: _ } => {
                // Evaluate message expression BEFORE gating so nested @destructive calls cannot self-gate.
                let _ = self.check_expr(message, scopes, flow, allowed_tools, agent_methods, None);
                flow.human_gated = true;
            }
            Stmt::If {
                condition,
                then_branch,
                else_branch,
                span: _,
            } => {
                let _ =
                    self.check_expr(condition, scopes, flow, allowed_tools, agent_methods, None);

                let mut then_flow = *flow;
                self.check_block(
                    then_branch,
                    scopes,
                    &mut then_flow,
                    allowed_tools,
                    agent_methods,
                    expected_return_schema,
                );

                let mut else_flow = FlowState {
                    human_gated: flow.human_gated,
                    always_returns: false,
                };
                if let Some(else_blk) = else_branch {
                    self.check_block(
                        else_blk,
                        scopes,
                        &mut else_flow,
                        allowed_tools,
                        agent_methods,
                        expected_return_schema,
                    );
                }

                if then_flow.always_returns && else_flow.always_returns {
                    flow.always_returns = true;
                    flow.human_gated = then_flow.human_gated && else_flow.human_gated;
                } else if then_flow.always_returns {
                    flow.human_gated = else_flow.human_gated;
                } else if else_flow.always_returns {
                    flow.human_gated = then_flow.human_gated;
                } else {
                    flow.human_gated = then_flow.human_gated && else_flow.human_gated;
                }
            }
            Stmt::Return { value, span } => {
                if let Some(expr) = value {
                    let ret_ty = self.check_expr(
                        expr,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        expected_return_schema,
                    );
                    // Law 5: Secret<T> cannot be returned from an agent function.
                    if ret_ty.is_secret {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW5_SECRET_RETURN,
                                "Law 5 (Secret Containment Law): `Secret<T>` value cannot be returned from an agent function",
                                self.file,
                                expr.span(),
                            )
                            .with_hint("strip or omit secret fields before returning a response"),
                        );
                    }
                }
                let _ = span;
                flow.always_returns = true;
            }
            Stmt::ExprStmt { expr, span: _ } => {
                let _ = self.check_expr(expr, scopes, flow, allowed_tools, agent_methods, None);
            }
        }
    }

    fn lookup_var(scopes: &[HashMap<String, SecurityType>], name: &str) -> Option<SecurityType> {
        for scope in scopes.iter().rev() {
            if let Some(ty) = scope.get(name) {
                return Some(ty.clone());
            }
        }
        None
    }

    fn check_expr(
        &mut self,
        expr: &Expr,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        schema_hint: Option<&str>,
    ) -> SecurityType {
        match expr {
            Expr::Int(_, _) => SecurityType::trusted(BaseType::Int),
            Expr::Float(_, _) => SecurityType::trusted(BaseType::Float),
            Expr::Bool(_, _) => SecurityType::trusted(BaseType::Bool),
            Expr::Ident(name, span) => match Self::lookup_var(scopes, name) {
                Some(ty) => ty,
                None => {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_UNDEFINED,
                        format!("undefined identifier `{}`", name),
                        self.file,
                        *span,
                    ));
                    SecurityType::trusted(BaseType::Any)
                }
            },
            Expr::StringTemplate { parts, .. } => {
                let mut is_untrusted = false;
                let mut is_secret = false;
                for part in parts {
                    if let TemplatePart::Expr(inner) = part {
                        let inner_ty = self.check_expr(
                            inner,
                            scopes,
                            flow,
                            allowed_tools,
                            agent_methods,
                            None,
                        );
                        is_untrusted |= inner_ty.is_untrusted;
                        is_secret |= inner_ty.is_secret;
                    }
                }
                SecurityType {
                    base: BaseType::String,
                    is_untrusted,
                    is_secret,
                }
            }
            Expr::Prompt { parts, span } => {
                let mut untrusted_parts = Vec::with_capacity(parts.len());
                for part in parts {
                    match part {
                        TemplatePart::Literal(_, _) => untrusted_parts.push(false),
                        TemplatePart::Expr(inner) => {
                            let inner_ty = self.check_expr(
                                inner,
                                scopes,
                                flow,
                                allowed_tools,
                                agent_methods,
                                None,
                            );
                            // Law 5: Secret<T> can never be interpolated into a prompt.
                            if inner_ty.is_secret {
                                self.diagnostics.push(
                                    Diagnostic::error(
                                        ERR_LAW5_SECRET_PROMPT,
                                        "Law 5 (Secret Containment Law): `Secret<T>` value cannot be interpolated into a `prompt`",
                                        self.file,
                                        inner.span(),
                                    )
                                    .with_hint("remove the secret expression from the prompt template"),
                                );
                            }
                            untrusted_parts.push(inner_ty.is_untrusted);
                        }
                    }
                }

                let target_schema = schema_hint.map(|s| s.to_string());
                self.prompt_meta.insert(
                    (span.start_line, span.start_col),
                    PromptMeta {
                        target_schema: target_schema.clone(),
                        untrusted_parts,
                    },
                );

                let base = match target_schema {
                    Some(name) => BaseType::Schema(name),
                    None => BaseType::String,
                };
                SecurityType::trusted(base)
            }
            Expr::FieldAccess {
                object,
                field,
                span,
            } => {
                let obj_ty =
                    self.check_expr(object, scopes, flow, allowed_tools, agent_methods, None);
                match &obj_ty.base {
                    BaseType::Schema(schema_name) => {
                        if let Some(info) = self.schemas.get(schema_name) {
                            if let Some(field_ty) = info.fields.get(field) {
                                SecurityType {
                                    base: field_ty.base.clone(),
                                    is_untrusted: obj_ty.is_untrusted || field_ty.is_untrusted,
                                    is_secret: obj_ty.is_secret || field_ty.is_secret,
                                }
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    ERR_TYPE,
                                    format!(
                                        "schema `{}` has no field named `{}`",
                                        schema_name, field
                                    ),
                                    self.file,
                                    *span,
                                ));
                                SecurityType {
                                    base: BaseType::Any,
                                    is_untrusted: obj_ty.is_untrusted,
                                    is_secret: obj_ty.is_secret,
                                }
                            }
                        } else {
                            SecurityType {
                                base: BaseType::Any,
                                is_untrusted: obj_ty.is_untrusted,
                                is_secret: obj_ty.is_secret,
                            }
                        }
                    }
                    BaseType::Opaque(_) | BaseType::Any => SecurityType {
                        base: BaseType::Any,
                        is_untrusted: obj_ty.is_untrusted,
                        is_secret: obj_ty.is_secret,
                    },
                    other => {
                        self.diagnostics.push(Diagnostic::error(
                            ERR_TYPE,
                            format!("cannot access field `{}` on `{:?}`", field, other),
                            self.file,
                            *span,
                        ));
                        SecurityType {
                            base: BaseType::Any,
                            is_untrusted: obj_ty.is_untrusted,
                            is_secret: obj_ty.is_secret,
                        }
                    }
                }
            }
            Expr::Call { callee, args, span } => {
                self.check_call(callee, args, *span, scopes, flow, allowed_tools, agent_methods)
            }
            Expr::Unary { op: _, expr: inner, .. } => {
                self.check_expr(inner, scopes, flow, allowed_tools, agent_methods, None)
            }
            Expr::Binary {
                left,
                op,
                right,
                span: _,
            } => {
                let l_ty = self.check_expr(left, scopes, flow, allowed_tools, agent_methods, None);
                let r_ty =
                    self.check_expr(right, scopes, flow, allowed_tools, agent_methods, None);
                let base = match op {
                    BinaryOp::Eq
                    | BinaryOp::Neq
                    | BinaryOp::Lt
                    | BinaryOp::Lte
                    | BinaryOp::Gt
                    | BinaryOp::Gte
                    | BinaryOp::And
                    | BinaryOp::Or => BaseType::Bool,
                    BinaryOp::Add => {
                        if matches!(l_ty.base, BaseType::String)
                            || matches!(r_ty.base, BaseType::String)
                        {
                            BaseType::String
                        } else if matches!(l_ty.base, BaseType::Float)
                            || matches!(r_ty.base, BaseType::Float)
                        {
                            BaseType::Float
                        } else {
                            l_ty.base
                        }
                    }
                    BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                        if matches!(l_ty.base, BaseType::Float)
                            || matches!(r_ty.base, BaseType::Float)
                        {
                            BaseType::Float
                        } else {
                            l_ty.base
                        }
                    }
                };
                SecurityType {
                    base,
                    is_untrusted: l_ty.is_untrusted || r_ty.is_untrusted,
                    is_secret: l_ty.is_secret || r_ty.is_secret,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_call(
        &mut self,
        callee: &Expr,
        args: &[Expr],
        call_span: Span,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
    ) -> SecurityType {
        // Case A & B: Built-ins `sanitize(...)` and `log(...)`
        if let Expr::Ident(fn_name, _) = callee {
            if fn_name == "sanitize" {
                let mut arg_types = Vec::with_capacity(args.len());
                for a in args {
                    arg_types.push(self.check_expr(
                        a,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        None,
                    ));
                }
                if args.len() != 1 {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_ARITY,
                        format!("`sanitize` expects 1 argument, got {}", args.len()),
                        self.file,
                        call_span,
                    ));
                    return SecurityType::trusted(BaseType::Any);
                }
                if let Some(first) = arg_types.into_iter().next() {
                    // Law 4 & Law 5: `sanitize` clears `Untrusted` but NEVER clears `Secret`!
                    return SecurityType {
                        base: first.base,
                        is_untrusted: false,
                        is_secret: first.is_secret,
                    };
                }
                return SecurityType::trusted(BaseType::Any);
            }

            if fn_name == "log" {
                for a in args {
                    let arg_ty =
                        self.check_expr(a, scopes, flow, allowed_tools, agent_methods, None);
                    // Law 5: Secret<T> can never be passed to `log(...)`.
                    if arg_ty.is_secret {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW5_SECRET_LOG,
                                "Law 5 (Secret Containment Law): `Secret<T>` value cannot be passed to `log(...)`",
                                self.file,
                                a.span(),
                            )
                            .with_hint("remove or redact the secret value before logging"),
                        );
                    }
                }
                if args.len() != 1 {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_ARITY,
                        format!("`log` expects 1 argument, got {}", args.len()),
                        self.file,
                        call_span,
                    ));
                }
                return SecurityType::trusted(BaseType::Void);
            }

            if let Some(sibling) = agent_methods.get(fn_name).cloned() {
                let mut arg_types = Vec::with_capacity(args.len());
                for a in args {
                    arg_types.push(self.check_expr(
                        a,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        None,
                    ));
                }
                if args.len() != sibling.params.len() {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_ARITY,
                        format!(
                            "function `{}` expects {} arguments, got {}",
                            fn_name,
                            sibling.params.len(),
                            args.len()
                        ),
                        self.file,
                        call_span,
                    ));
                }
                let mut ret = sibling
                    .return_type
                    .as_ref()
                    .map(|t| self.resolve_type(t, true))
                    .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                if arg_types.iter().any(|t| t.is_untrusted) {
                    ret.is_untrusted = true;
                }
                if arg_types.iter().any(|t| t.is_secret) {
                    ret.is_secret = true;
                }
                return ret;
            }
        }

        // Case C: Tool call `<tool>.<fn>(...)`
        if let Expr::FieldAccess {
            object,
            field: fn_name,
            span: _,
        } = callee
        {
            if let Expr::Ident(tool_name, _) = object.as_ref() {
                if let Some(tool_info) = self.tools.get(tool_name).cloned() {
                    // Evaluate arguments first so nested violations are reported accurately.
                    let mut arg_types = Vec::with_capacity(args.len());
                    for a in args {
                        arg_types.push((
                            a.span(),
                            self.check_expr(a, scopes, flow, allowed_tools, agent_methods, None),
                        ));
                    }

                    // Law 1: Tool function must be listed in agent's `uses [...]`.
                    let is_allowed =
                        allowed_tools.contains(&(tool_name.clone(), fn_name.clone()));

                    match tool_info.functions.get(fn_name) {
                        None => {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_LAW1_UNLISTED_TOOL,
                                format!(
                                    "Law 1 (Capability Law): tool `{}` has no function named `{}`",
                                    tool_name, fn_name
                                ),
                                self.file,
                                call_span,
                            ));
                            return SecurityType::trusted(BaseType::Any);
                        }
                        Some(tool_fn) => {
                            if !is_allowed {
                                self.diagnostics.push(
                                    Diagnostic::error(
                                        ERR_LAW1_UNLISTED_TOOL,
                                        format!(
                                            "Law 1 (Capability Law): tool `{}.{}` is not declared in this agent's `uses [...]` list",
                                            tool_name, fn_name
                                        ),
                                        self.file,
                                        call_span,
                                    )
                                    .with_hint(format!(
                                        "add `{}.{}` to the agent's `uses [...]` block if intentional",
                                        tool_name, fn_name
                                    )),
                                );
                            }

                            if args.len() != tool_fn.params.len() {
                                self.diagnostics.push(Diagnostic::error(
                                    ERR_ARITY,
                                    format!(
                                        "tool `{}.{}` expects {} argument(s), got {}",
                                        tool_name,
                                        fn_name,
                                        tool_fn.params.len(),
                                        args.len()
                                    ),
                                    self.file,
                                    call_span,
                                ));
                            }

                            // Law 3: @destructive tool calls must be dominated by require_human(...)
                            if tool_fn.tier == RiskTier::Destructive && !flow.human_gated {
                                self.diagnostics.push(
                                    Diagnostic::error(
                                        ERR_LAW3_UNGATED_DESTRUCTIVE,
                                        format!(
                                            "Law 3 (Destructive Gate Law): `@destructive` tool `{}.{}` must be dominated by a `require_human(...)` call on every control-flow path",
                                            tool_name, fn_name
                                        ),
                                        self.file,
                                        call_span,
                                    )
                                    .with_hint("add `require_human(\"...\")` before calling this destructive tool on all paths"),
                                );
                            }

                            for (arg_span, arg_ty) in arg_types {
                                // Law 5: Secret<T> cannot leave via external tool calls.
                                if arg_ty.is_secret {
                                    self.diagnostics.push(
                                        Diagnostic::error(
                                            ERR_LAW5_SECRET_TOOL,
                                            format!(
                                                "Law 5 (Secret Containment Law): `Secret<T>` value cannot be passed to external tool `{}.{}`",
                                                tool_name, fn_name
                                            ),
                                            self.file,
                                            arg_span,
                                        )
                                        .with_hint("never pass `Secret<T>` values to external MCP tools"),
                                    );
                                }

                                // Law 4: Untrusted<T> cannot touch @write or @destructive without sanitize(...).
                                if arg_ty.is_untrusted
                                    && matches!(tool_fn.tier, RiskTier::Write | RiskTier::Destructive)
                                {
                                    self.diagnostics.push(
                                        Diagnostic::error(
                                            ERR_LAW4_UNTRUSTED_SINK,
                                            format!(
                                                "Law 4 (Taint Boundary Law): `Untrusted<T>` value cannot be passed to `@{}` tool `{}.{}` without `sanitize(...)`",
                                                tool_fn.tier.as_str(),
                                                tool_name,
                                                fn_name
                                            ),
                                            self.file,
                                            arg_span,
                                        )
                                        .with_hint("wrap or transform the value with `sanitize(...)` first"),
                                    );
                                }
                            }

                            return tool_fn
                                .return_type
                                .as_ref()
                                .map(|t| self.resolve_type(t, true))
                                .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                        }
                    }
                }
            }
        }

        // Fallback: evaluate callee & args for any non-tool call
        let _ = self.check_expr(callee, scopes, flow, allowed_tools, agent_methods, None);
        for a in args {
            let _ = self.check_expr(a, scopes, flow, allowed_tools, agent_methods, None);
        }
        SecurityType::trusted(BaseType::Any)
    }
}
