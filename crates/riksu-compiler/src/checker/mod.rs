use std::collections::{BTreeSet, HashMap, HashSet};

use crate::constraints::{
    format_canonical_type_expr, validate_constrained_type, validate_enum_type,
};
use crate::diagnostics::{
    Diagnostic, Span, ERR_ARITY, ERR_LAW1_UNKNOWN_USE, ERR_LAW1_UNLISTED_TOOL,
    ERR_LAW2_INVALID_BUDGET, ERR_LAW2_MISSING_BUDGET, ERR_LAW3_UNGATED_DESTRUCTIVE,
    ERR_LAW4_LLM_TAINT_LAUNDERING, ERR_LAW4_NOOP_SANITIZE, ERR_LAW4_UNTRUSTED_SINK,
    ERR_LAW5_SECRET_LOG, ERR_LAW5_SECRET_PROMPT, ERR_LAW5_SECRET_RETURN, ERR_LAW5_SECRET_TOOL,
    ERR_ROUTE, ERR_TYPE, ERR_UNDEFINED,
};
use crate::parser::ast::{
    AgentDecl, BinaryOp, Block, Expr, FnDecl, Item, Program, RiskTier, SchemaDecl, Stmt,
    TemplatePart, ToolDecl, ToolFnDecl, TypeExpr, UnaryOp,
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
    pub has_tainted_prompt_fields: bool,
    pub from_llm_prompt: bool,
}

impl SecurityType {
    pub fn trusted(base: BaseType) -> Self {
        Self {
            base,
            is_untrusted: false,
            is_secret: false,
            has_tainted_prompt_fields: false,
            from_llm_prompt: false,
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
    pub contains_secret: bool,
    pub contains_untrusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptMeta {
    pub target_schema: Option<String>,
    pub untrusted_parts: Vec<bool>,
    pub any_untrusted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityWitness {
    pub tool: String,
    pub function: String,
    pub mcp_url: String,
    pub risk_tier: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BudgetWitness {
    pub max_cost: f64,
    pub max_steps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestructiveGateWitness {
    pub method: String,
    pub tool: String,
    pub function: String,
    pub call_line: usize,
    pub call_col: usize,
    pub gate_line: usize,
    pub gate_col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SanitizeValidatorKind {
    Builtin(String),
    CustomHelper(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizeSite {
    pub method: String,
    pub line: usize,
    pub col: usize,
    pub validator: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintParamWitness {
    pub method: String,
    pub param: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintIsolationWitness {
    pub untrusted_params: Vec<TaintParamWitness>,
    pub sanitize_calls: Vec<SanitizeSite>,
    pub wrapped_prompt_interpolations: usize,
    pub llm_taint_laundering_checked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretContainmentWitness {
    pub secret_params: Vec<TaintParamWitness>,
    pub prompt_leaks: usize,
    pub log_leaks: usize,
    pub return_leaks: usize,
    pub external_tool_leaks: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentProof {
    pub agent_name: String,
    pub law1_capabilities: Vec<CapabilityWitness>,
    pub law2_budget: BudgetWitness,
    pub law3_destructive_gates: Vec<DestructiveGateWitness>,
    pub law4_taint_isolation: TaintIsolationWitness,
    pub law5_secret_containment: SecretContainmentWitness,
}

#[derive(Debug, Clone)]
pub struct CheckedProgram {
    pub file: String,
    pub source_sha256: String,
    pub program: Program,
    pub tools: HashMap<String, ToolInfo>,
    pub schemas: HashMap<String, SchemaInfo>,
    pub opaque_types: Vec<String>,
    pub prompt_meta: HashMap<(usize, usize), PromptMeta>,
    pub sanitize_meta: HashMap<(usize, usize), SanitizeValidatorKind>,
    pub untrusted_field_accesses: HashSet<(usize, usize)>,
    pub untrusted_let_stmts: HashSet<(usize, usize)>,
    pub untrusted_return_methods: HashSet<(String, String)>,
    pub untrusted_return_exprs: HashSet<(usize, usize)>,
    pub template_untrusted_parts: HashMap<(usize, usize), Vec<bool>>,
    pub untrusted_concats: HashSet<(usize, usize)>,
    pub untrusted_audit_exprs: HashSet<(usize, usize)>,
    pub proofs: Vec<AgentProof>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstToolFnSummary {
    pub name: String,
    pub risk_tier: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstToolSummary {
    pub name: String,
    pub mcp_url: String,
    pub functions: Vec<AstToolFnSummary>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstSchemaFieldSummary {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstSchemaSummary {
    pub name: String,
    pub fields: Vec<AstSchemaFieldSummary>,
    pub contains_secret: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstRouteTierSummary {
    pub tier: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AstBudgetSummary {
    pub max_cost: Option<f64>,
    pub max_steps: Option<u64>,
    pub valid: bool,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AstMethodSummary {
    pub name: String,
    pub params: Vec<String>,
    pub return_type: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AstAgentSummary {
    pub name: String,
    pub model: String,
    pub route: Vec<AstRouteTierSummary>,
    pub budget: Option<AstBudgetSummary>,
    pub uses: Vec<String>,
    pub methods: Vec<AstMethodSummary>,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AstSummary {
    pub tools: Vec<AstToolSummary>,
    pub schemas: Vec<AstSchemaSummary>,
    pub agents: Vec<AstAgentSummary>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintNode {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub detail: String,
    pub method: String,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaintEdge {
    pub id: String,
    pub from: String,
    pub to: String,
    pub kind: String,
    pub label: String,
    pub method: String,
    pub diagnostic_code: Option<String>,
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Clone)]
pub struct TaintInspection {
    pub ok: bool,
    pub diagnostics: Vec<Diagnostic>,
    pub ast_summary: AstSummary,
    pub nodes: Vec<TaintNode>,
    pub edges: Vec<TaintEdge>,
}

struct TaintTraceCollector {
    nodes: Vec<TaintNode>,
    edges: Vec<TaintEdge>,
    next_node_id: usize,
    next_edge_id: usize,
    node_kinds: HashMap<String, String>,
    var_origins: Vec<HashMap<String, Vec<String>>>,
    expr_origins: HashMap<Span, Vec<String>>,
    edge_dedup: HashSet<(String, String, String, Option<String>)>,
    mcp_return_nodes: HashSet<String>,
}

impl TaintTraceCollector {
    fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            next_node_id: 1,
            next_edge_id: 1,
            node_kinds: HashMap::new(),
            var_origins: Vec::new(),
            expr_origins: HashMap::new(),
            edge_dedup: HashSet::new(),
            mcp_return_nodes: HashSet::new(),
        }
    }

    fn prune_unused_mcp_return_nodes(&mut self) {
        if self.mcp_return_nodes.is_empty() {
            return;
        }
        let used_from: HashSet<&str> = self.edges.iter().map(|e| e.from.as_str()).collect();
        let to_remove: HashSet<String> = self
            .mcp_return_nodes
            .iter()
            .filter(|id| !used_from.contains(id.as_str()))
            .cloned()
            .collect();
        if !to_remove.is_empty() {
            self.nodes.retain(|n| !to_remove.contains(&n.id));
        }
    }

    fn push_scope(&mut self) {
        self.var_origins.push(HashMap::new());
    }

    fn pop_scope(&mut self) {
        self.var_origins.pop();
    }

    fn set_var_origins(&mut self, name: String, origins: Vec<String>) {
        if origins.is_empty() {
            return;
        }
        if let Some(scope) = self.var_origins.last_mut() {
            scope.insert(name, origins);
        }
    }

    fn lookup_var_origins(&self, name: &str) -> Vec<String> {
        for scope in self.var_origins.iter().rev() {
            if let Some(ids) = scope.get(name) {
                return ids.clone();
            }
        }
        Vec::new()
    }

    fn set_expr_origins(&mut self, span: Span, origins: Vec<String>) {
        if !origins.is_empty() {
            self.expr_origins.insert(span, origins);
        }
    }

    fn get_expr_origins(&self, span: Span) -> Vec<String> {
        self.expr_origins.get(&span).cloned().unwrap_or_default()
    }

    fn merge_origins(groups: impl IntoIterator<Item = Vec<String>>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for group in groups {
            for id in group {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        out
    }

    fn add_node(
        &mut self,
        kind: &str,
        label: impl Into<String>,
        detail: impl Into<String>,
        method: &str,
        span: Span,
    ) -> String {
        let id = format!("n{}", self.next_node_id);
        self.next_node_id += 1;
        self.node_kinds.insert(id.clone(), kind.to_string());
        self.nodes.push(TaintNode {
            id: id.clone(),
            kind: kind.to_string(),
            label: label.into(),
            detail: detail.into(),
            method: method.to_string(),
            line: span.start_line,
            col: span.start_col,
        });
        id
    }

    fn node_kind(&self, id: &str) -> Option<&str> {
        self.node_kinds.get(id).map(|s| s.as_str())
    }

    #[allow(clippy::too_many_arguments)]
    fn add_edge(
        &mut self,
        from: &str,
        to: &str,
        kind: &str,
        label: impl Into<String>,
        method: &str,
        diagnostic_code: Option<&str>,
        span: Span,
    ) {
        let diag_owned = diagnostic_code.map(|s| s.to_string());
        let key = (
            from.to_string(),
            to.to_string(),
            kind.to_string(),
            diag_owned.clone(),
        );
        if !self.edge_dedup.insert(key) {
            return;
        }
        let id = format!("e{}", self.next_edge_id);
        self.next_edge_id += 1;
        self.edges.push(TaintEdge {
            id,
            from: from.to_string(),
            to: to.to_string(),
            kind: kind.to_string(),
            label: label.into(),
            method: method.to_string(),
            diagnostic_code: diag_owned,
            line: span.start_line,
            col: span.start_col,
        });
    }
}

#[derive(Debug, Clone, Copy)]
struct FlowState {
    human_gated: bool,
    last_gate: Option<(usize, usize)>,
    always_returns: bool,
}

#[derive(Debug, Clone, Copy)]
struct PurityFlow {
    validated: bool,
    always_returns: bool,
}

struct AgentProofBuilder {
    agent_name: String,
    law1_capabilities: Vec<CapabilityWitness>,
    law2_budget: BudgetWitness,
    law3_destructive_gates: Vec<DestructiveGateWitness>,
    untrusted_params: Vec<TaintParamWitness>,
    sanitize_calls: Vec<SanitizeSite>,
    wrapped_prompt_interpolations: usize,
    secret_params: Vec<TaintParamWitness>,
}

impl AgentProofBuilder {
    fn build(self) -> AgentProof {
        AgentProof {
            agent_name: self.agent_name,
            law1_capabilities: self.law1_capabilities,
            law2_budget: self.law2_budget,
            law3_destructive_gates: self.law3_destructive_gates,
            law4_taint_isolation: TaintIsolationWitness {
                untrusted_params: self.untrusted_params,
                sanitize_calls: self.sanitize_calls,
                wrapped_prompt_interpolations: self.wrapped_prompt_interpolations,
                llm_taint_laundering_checked: true,
            },
            law5_secret_containment: SecretContainmentWitness {
                secret_params: self.secret_params,
                prompt_leaks: 0,
                log_leaks: 0,
                return_leaks: 0,
                external_tool_leaks: 0,
            },
        }
    }
}

pub fn check(file: &str, program: Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
    let mut checker = Checker::new(file, false);
    checker.check_program(program)
}

pub fn inspect_taint_graph(file: &str, program: Program) -> TaintInspection {
    let mut checker = Checker::new(file, true);
    let ast_summary_source = program.clone();
    let result = checker.check_program(program);
    let (ok, diagnostics) = match result {
        Ok(_) => (true, Vec::new()),
        Err(diags) => (false, diags),
    };
    let ast_summary = Checker::build_ast_summary(&ast_summary_source, &checker.schemas);
    let (nodes, edges) = match checker.trace {
        Some(mut t) => {
            t.prune_unused_mcp_return_nodes();
            (t.nodes, t.edges)
        }
        None => (Vec::new(), Vec::new()),
    };
    TaintInspection {
        ok,
        diagnostics,
        ast_summary,
        nodes,
        edges,
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct MethodReturnTaint {
    untrusted: bool,
    llm_taint: bool,
}

impl MethodReturnTaint {
    fn clean() -> Self {
        Self {
            untrusted: false,
            llm_taint: false,
        }
    }

    fn union(self, other: Self) -> Self {
        Self {
            untrusted: self.untrusted || other.untrusted,
            llm_taint: self.llm_taint || other.llm_taint,
        }
    }
}

struct Checker<'a> {
    file: &'a str,
    tools: HashMap<String, ToolInfo>,
    schemas: HashMap<String, SchemaInfo>,
    opaque_types: BTreeSet<String>,
    prompt_meta: HashMap<(usize, usize), PromptMeta>,
    sanitize_meta: HashMap<(usize, usize), SanitizeValidatorKind>,
    untrusted_field_accesses: HashSet<(usize, usize)>,
    untrusted_let_stmts: HashSet<(usize, usize)>,
    untrusted_return_methods: HashSet<(String, String)>,
    untrusted_return_exprs: HashSet<(usize, usize)>,
    template_untrusted_parts: HashMap<(usize, usize), Vec<bool>>,
    untrusted_concats: HashSet<(usize, usize)>,
    untrusted_audit_exprs: HashSet<(usize, usize)>,
    current_agent_return_taint: HashMap<String, MethodReturnTaint>,
    proofs: Vec<AgentProof>,
    diagnostics: Vec<Diagnostic>,
    trace: Option<TaintTraceCollector>,
}

impl<'a> Checker<'a> {
    fn new(file: &'a str, collect_trace: bool) -> Self {
        Self {
            file,
            tools: HashMap::new(),
            schemas: HashMap::new(),
            opaque_types: BTreeSet::new(),
            prompt_meta: HashMap::new(),
            sanitize_meta: HashMap::new(),
            untrusted_field_accesses: HashSet::new(),
            untrusted_let_stmts: HashSet::new(),
            untrusted_return_methods: HashSet::new(),
            untrusted_return_exprs: HashSet::new(),
            template_untrusted_parts: HashMap::new(),
            untrusted_concats: HashSet::new(),
            untrusted_audit_exprs: HashSet::new(),
            current_agent_return_taint: HashMap::new(),
            proofs: Vec::new(),
            diagnostics: Vec::new(),
            trace: if collect_trace {
                Some(TaintTraceCollector::new())
            } else {
                None
            },
        }
    }

    fn build_ast_summary(program: &Program, schemas_map: &HashMap<String, SchemaInfo>) -> AstSummary {
        let mut tools = Vec::new();
        let mut schemas = Vec::new();
        let mut agents = Vec::new();

        for item in &program.items {
            match item {
                Item::Tool(tool) => {
                    let functions = tool
                        .functions
                        .iter()
                        .map(|f| AstToolFnSummary {
                            name: f.name.clone(),
                            risk_tier: f.tier.as_str().to_string(),
                            params: f
                                .params
                                .iter()
                                .map(|p| format!("{}: {}", p.name, Self::format_type_expr(&p.ty)))
                                .collect(),
                            return_type: f
                                .return_type
                                .as_ref()
                                .map(Self::format_type_expr)
                                .unwrap_or_else(|| "void".to_string()),
                            line: f.span.start_line,
                        })
                        .collect();
                    tools.push(AstToolSummary {
                        name: tool.name.clone(),
                        mcp_url: tool.mcp_url.clone(),
                        functions,
                        line: tool.span.start_line,
                    });
                }
                Item::Schema(schema) => {
                    let contains_secret = schemas_map
                        .get(&schema.name)
                        .map(|s| s.contains_secret)
                        .unwrap_or(false);
                    schemas.push(AstSchemaSummary {
                        name: schema.name.clone(),
                        fields: schema
                            .fields
                            .iter()
                            .map(|f| AstSchemaFieldSummary {
                                name: f.name.clone(),
                                ty: Self::format_type_expr(&f.ty),
                            })
                            .collect(),
                        contains_secret,
                        line: schema.span.start_line,
                    });
                }
                Item::Agent(agent) => {
                    let model = Self::extract_model_arg(agent).unwrap_or_default();
                    let route = agent
                        .route
                        .as_ref()
                        .map(|r| {
                            r.tiers
                                .iter()
                                .map(|t| AstRouteTierSummary {
                                    tier: t.tier.clone(),
                                    model: t.model.clone(),
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let budget = agent.budget.as_ref().map(|b| {
                        let valid = match (b.max_cost, b.max_steps) {
                            (Some(cost), Some(steps)) => {
                                cost.is_finite()
                                    && cost > 0.0
                                    && steps > 0
                                    && steps <= Self::MAX_SAFE_JS_INT
                            }
                            _ => false,
                        };
                        AstBudgetSummary {
                            max_cost: b.max_cost,
                            max_steps: b.max_steps,
                            valid,
                            line: b.span.start_line,
                        }
                    });
                    let uses = agent
                        .uses
                        .as_ref()
                        .map(|u| u.iter().map(|r| format!("{}.{}", r.tool, r.function)).collect())
                        .unwrap_or_default();
                    let methods = agent
                        .methods
                        .iter()
                        .map(|m| AstMethodSummary {
                            name: m.name.clone(),
                            params: m
                                .params
                                .iter()
                                .map(|p| format!("{}: {}", p.name, Self::format_type_expr(&p.ty)))
                                .collect(),
                            return_type: m
                                .return_type
                                .as_ref()
                                .map(Self::format_type_expr)
                                .unwrap_or_else(|| "void".to_string()),
                            line: m.span.start_line,
                        })
                        .collect();
                    agents.push(AstAgentSummary {
                        name: agent.name.clone(),
                        model,
                        route,
                        budget,
                        uses,
                        methods,
                        line: agent.span.start_line,
                    });
                }
            }
        }

        AstSummary {
            tools,
            schemas,
            agents,
        }
    }

    fn resolve_type_readonly(&self, ty: &TypeExpr) -> SecurityType {
        match ty {
            TypeExpr::Untrusted(inner, _) => {
                let mut resolved = self.resolve_type_readonly(inner);
                resolved.is_untrusted = true;
                resolved
            }
            TypeExpr::Secret(inner, _) => {
                let mut resolved = self.resolve_type_readonly(inner);
                resolved.is_secret = true;
                resolved
            }
            TypeExpr::List(inner, _) => {
                let resolved = self.resolve_type_readonly(inner);
                SecurityType {
                    base: BaseType::List(Box::new(resolved.base)),
                    is_untrusted: resolved.is_untrusted,
                    is_secret: resolved.is_secret,
                    has_tainted_prompt_fields: resolved.has_tainted_prompt_fields,
                    from_llm_prompt: resolved.from_llm_prompt,
                }
            }
            TypeExpr::Constrained(c) => {
                let base_ty = match c.base.as_str() {
                    "string" => BaseType::String,
                    "int" => BaseType::Int,
                    "float" => BaseType::Float,
                    _ => BaseType::Any,
                };
                SecurityType::trusted(base_ty)
            }
            TypeExpr::Enum(_) => SecurityType::trusted(BaseType::String),
            TypeExpr::Named(name, _) => {
                let (base, is_secret, is_untrusted) = match name.as_str() {
                    "string" => (BaseType::String, false, false),
                    "bool" => (BaseType::Bool, false, false),
                    "int" => (BaseType::Int, false, false),
                    "float" => (BaseType::Float, false, false),
                    "void" => (BaseType::Void, false, false),
                    _ => match self.schemas.get(name) {
                        Some(info) => (
                            BaseType::Schema(name.clone()),
                            info.contains_secret,
                            info.contains_untrusted,
                        ),
                        None => (BaseType::Opaque(name.clone()), false, false),
                    },
                };
                SecurityType {
                    base,
                    is_untrusted,
                    is_secret,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                }
            }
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
                    has_tainted_prompt_fields: resolved.has_tainted_prompt_fields,
                    from_llm_prompt: resolved.from_llm_prompt,
                }
            }
            TypeExpr::Constrained(c) => {
                let _ = validate_constrained_type(
                    self.file,
                    &c.base,
                    &c.constraints,
                    c.span,
                    &mut self.diagnostics,
                );
                let base_ty = match c.base.as_str() {
                    "string" => BaseType::String,
                    "int" => BaseType::Int,
                    "float" => BaseType::Float,
                    _ => BaseType::Any,
                };
                SecurityType::trusted(base_ty)
            }
            TypeExpr::Enum(e) => {
                let _ = validate_enum_type(self.file, &e.variants, e.span, &mut self.diagnostics);
                SecurityType::trusted(BaseType::String)
            }
            TypeExpr::Named(name, span) => {
                let (base, is_secret, is_untrusted) = match name.as_str() {
                    "string" => (BaseType::String, false, false),
                    "bool" => (BaseType::Bool, false, false),
                    "int" => (BaseType::Int, false, false),
                    "float" => (BaseType::Float, false, false),
                    "void" => (BaseType::Void, false, false),
                    _ => match self.schemas.get(name) {
                        Some(info) => (
                            BaseType::Schema(name.clone()),
                            info.contains_secret,
                            info.contains_untrusted,
                        ),
                        None => {
                            if record_opaque {
                                self.opaque_types.insert(name.clone());
                                (BaseType::Opaque(name.clone()), false, false)
                            } else {
                                self.diagnostics.push(Diagnostic::error(
                                    ERR_TYPE,
                                    format!("unknown type `{}`", name),
                                    self.file,
                                    *span,
                                ));
                                (BaseType::Any, false, false)
                            }
                        }
                    },
                };
                SecurityType {
                    base,
                    is_untrusted,
                    is_secret,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                }
            }
        }
    }

    const MAX_SAFE_JS_INT: u64 = 9_007_199_254_740_991;

    fn is_reserved_js_ident(name: &str) -> bool {
        matches!(
            name,
            "class"
                | "export"
                | "constructor"
                | "eval"
                | "arguments"
                | "__proto__"
                | "prototype"
                | "default"
                | "delete"
                | "function"
                | "import"
                | "new"
                | "super"
                | "this"
                | "typeof"
                | "var"
                | "void"
                | "with"
                | "yield"
                | "await"
                | "async"
                | "break"
                | "case"
                | "catch"
                | "const"
                | "continue"
                | "debugger"
                | "do"
                | "enum"
                | "extends"
                | "finally"
                | "for"
                | "implements"
                | "in"
                | "instanceof"
                | "interface"
                | "let"
                | "null"
                | "package"
                | "private"
                | "protected"
                | "public"
                | "static"
                | "switch"
                | "throw"
                | "try"
                | "while"
                | "BudgetGuard"
                | "RiksuRuntime"
                | "McpClient"
                | "Untrusted"
                | "Secret"
                | "markUntrusted"
                | "markUntrustedList"
                | "untrustedField"
                | "untrustedTemplate"
                | "untrustedConcat"
                | "wrapUntrusted"
                | "formatUntrustedForAudit"
                | "sanitize"
                | "sanitizeAsync"
                | "providers"
                | "z"
        )
    }

    fn is_reserved_agent_member(name: &str) -> bool {
        matches!(name, "budget" | "runtime")
    }

    fn to_upper_snake_key(name: &str) -> String {
        let mut out = String::new();
        for (idx, ch) in name.chars().enumerate() {
            if ch.is_uppercase() && idx > 0 {
                out.push('_');
            }
            out.extend(ch.to_uppercase());
        }
        out
    }

    fn check_ident_name(
        &mut self,
        name: &str,
        kind: &str,
        span: Span,
        check_agent_member: bool,
    ) {
        if Self::is_reserved_js_ident(name) {
            self.diagnostics.push(Diagnostic::error(
                ERR_TYPE,
                format!(
                    "reserved JavaScript/TypeScript identifier `{}` cannot be used as {}",
                    name, kind
                ),
                self.file,
                span,
            ));
        } else if check_agent_member && Self::is_reserved_agent_member(name) {
            self.diagnostics.push(Diagnostic::error(
                ERR_TYPE,
                format!(
                    "reserved agent member name `{}` cannot be used as {}",
                    name, kind
                ),
                self.file,
                span,
            ));
        }
    }

    fn format_base_type(base: &BaseType) -> String {
        match base {
            BaseType::String => "string".to_string(),
            BaseType::Bool => "bool".to_string(),
            BaseType::Int => "int".to_string(),
            BaseType::Float => "float".to_string(),
            BaseType::Void => "void".to_string(),
            BaseType::Schema(s) | BaseType::Opaque(s) => s.clone(),
            BaseType::List(inner) => format!("List<{}>", Self::format_base_type(inner)),
            BaseType::Any => "any".to_string(),
        }
    }

    fn base_types_compatible(expected: &BaseType, actual: &BaseType) -> bool {
        if matches!(expected, BaseType::Any) || matches!(actual, BaseType::Any) {
            return true;
        }
        match (expected, actual) {
            (BaseType::String, BaseType::String)
            | (BaseType::Bool, BaseType::Bool)
            | (BaseType::Int, BaseType::Int)
            | (BaseType::Float, BaseType::Float)
            | (BaseType::Float, BaseType::Int)
            | (BaseType::Void, BaseType::Void) => true,
            (BaseType::Schema(a), BaseType::Schema(b)) => a == b,
            (BaseType::Opaque(a), BaseType::Opaque(b)) => a == b,
            (BaseType::List(a), BaseType::List(b)) => Self::base_types_compatible(a, b),
            _ => false,
        }
    }

    fn base_contains_secret(&self, base: &BaseType) -> bool {
        match base {
            BaseType::Schema(name) => self
                .schemas
                .get(name)
                .map(|info| info.contains_secret)
                .unwrap_or(false),
            BaseType::List(inner) => self.base_contains_secret(inner),
            _ => false,
        }
    }

    fn base_contains_untrusted(&self, base: &BaseType) -> bool {
        match base {
            BaseType::Schema(name) => self
                .schemas
                .get(name)
                .map(|info| info.contains_untrusted)
                .unwrap_or(false),
            BaseType::List(inner) => self.base_contains_untrusted(inner),
            _ => false,
        }
    }

    fn check_program(&mut self, program: Program) -> Result<CheckedProgram, Vec<Diagnostic>> {
        // Pass 1: Register schemas first so tool signatures can reference them.
        for item in &program.items {
            if let Item::Schema(schema) = item {
                self.check_ident_name(&schema.name, "a schema name", schema.span, false);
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
                        contains_secret: false,
                        contains_untrusted: false,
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
                self.check_ident_name(&f.name, "a schema field name", f.span, false);
                let resolved = self.resolve_type(&f.ty, false);
                field_map.insert(f.name.clone(), resolved);
            }
            if let Some(info) = self.schemas.get_mut(&schema.name) {
                info.fields = field_map;
            }
        }

        // Transitively compute SchemaInfo.contains_secret and contains_untrusted across nested schemas and lists.
        let schema_names: Vec<String> = self.schemas.keys().cloned().collect();
        loop {
            let mut changed = false;
            for name in &schema_names {
                let (already_secret, already_untrusted) = self
                    .schemas
                    .get(name)
                    .map(|info| (info.contains_secret, info.contains_untrusted))
                    .unwrap_or((false, false));
                if !already_secret {
                    let has_secret_field = self
                        .schemas
                        .get(name)
                        .map(|info| {
                            info.fields
                                .values()
                                .any(|fty| fty.is_secret || self.base_contains_secret(&fty.base))
                        })
                        .unwrap_or(false);
                    if has_secret_field {
                        if let Some(info) = self.schemas.get_mut(name) {
                            info.contains_secret = true;
                            changed = true;
                        }
                    }
                }
                if !already_untrusted {
                    let has_untrusted_field = self
                        .schemas
                        .get(name)
                        .map(|info| {
                            info.fields
                                .values()
                                .any(|fty| fty.is_untrusted || self.base_contains_untrusted(&fty.base))
                        })
                        .unwrap_or(false);
                    if has_untrusted_field {
                        if let Some(info) = self.schemas.get_mut(name) {
                            info.contains_untrusted = true;
                            changed = true;
                        }
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let secret_schema_names: HashSet<String> = self
            .schemas
            .iter()
            .filter_map(|(name, info)| if info.contains_secret { Some(name.clone()) } else { None })
            .collect();
        let untrusted_schema_names: HashSet<String> = self
            .schemas
            .iter()
            .filter_map(|(name, info)| if info.contains_untrusted { Some(name.clone()) } else { None })
            .collect();
        for info in self.schemas.values_mut() {
            for fty in info.fields.values_mut() {
                fn base_has_flag(base: &BaseType, names: &HashSet<String>) -> bool {
                    match base {
                        BaseType::Schema(s) => names.contains(s),
                        BaseType::List(inner) => base_has_flag(inner, names),
                        _ => false,
                    }
                }
                if base_has_flag(&fty.base, &secret_schema_names) {
                    fty.is_secret = true;
                }
                if base_has_flag(&fty.base, &untrusted_schema_names) {
                    fty.is_untrusted = true;
                }
            }
        }

        // Register tools and their functions (also rejecting *_MCP_URL constant collisions).
        let mut tool_upper_names: HashMap<String, String> = HashMap::new();
        for item in &program.items {
            if let Item::Tool(tool) = item {
                self.check_ident_name(&tool.name, "a tool name", tool.span, true);
                if self.tools.contains_key(&tool.name) {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_TYPE,
                        format!("duplicate tool `{}`", tool.name),
                        self.file,
                        tool.span,
                    ));
                    continue;
                }
                let upper_key = Self::to_upper_snake_key(&tool.name);
                if let Some(prev_tool) = tool_upper_names.get(&upper_key) {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_TYPE,
                        format!(
                            "tool name `{}` collides with `{}` in generated constant `{}_MCP_URL`",
                            tool.name, prev_tool, upper_key
                        ),
                        self.file,
                        tool.span,
                    ));
                } else {
                    tool_upper_names.insert(upper_key, tool.name.clone());
                }
                let mut fn_map = HashMap::new();
                for f in &tool.functions {
                    self.check_ident_name(&f.name, "a tool function name", f.span, false);
                    for p in &f.params {
                        self.check_ident_name(&p.name, "a tool parameter name", p.span, false);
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
                source_sha256: String::new(),
                program,
                tools: std::mem::take(&mut self.tools),
                schemas: std::mem::take(&mut self.schemas),
                opaque_types: self.opaque_types.iter().cloned().collect(),
                prompt_meta: std::mem::take(&mut self.prompt_meta),
                sanitize_meta: std::mem::take(&mut self.sanitize_meta),
                untrusted_field_accesses: std::mem::take(&mut self.untrusted_field_accesses),
                untrusted_let_stmts: std::mem::take(&mut self.untrusted_let_stmts),
                untrusted_return_methods: std::mem::take(&mut self.untrusted_return_methods),
                untrusted_return_exprs: std::mem::take(&mut self.untrusted_return_exprs),
                template_untrusted_parts: std::mem::take(&mut self.template_untrusted_parts),
                untrusted_concats: std::mem::take(&mut self.untrusted_concats),
                untrusted_audit_exprs: std::mem::take(&mut self.untrusted_audit_exprs),
                proofs: std::mem::take(&mut self.proofs),
            })
        } else {
            Err(std::mem::take(&mut self.diagnostics))
        }
    }

    fn extract_model_arg(agent: &AgentDecl) -> Option<String> {
        for arg in &agent.config {
            if arg.name == "model" {
                if let Expr::StringTemplate { parts, .. } = &arg.value {
                    let mut s = String::new();
                    for p in parts {
                        if let TemplatePart::Literal(t, _) = p {
                            s.push_str(t);
                        }
                    }
                    return Some(s);
                }
            }
        }
        None
    }

    fn format_type_expr(ty: &TypeExpr) -> String {
        format_canonical_type_expr(ty)
    }

    fn check_agent(&mut self, agent: &AgentDecl) {
        self.check_ident_name(&agent.name, "an agent name", agent.span, false);
        // Model / Cascade route validation
        let has_model = Self::extract_model_arg(agent)
            .map(|m| !m.trim().is_empty())
            .unwrap_or(false);

        if let Some(route) = &agent.route {
            if route.tiers.is_empty() {
                self.diagnostics.push(
                    Diagnostic::error(
                        ERR_ROUTE,
                        format!(
                            "agent `{}` has an empty `route: []` declaration",
                            agent.name
                        ),
                        self.file,
                        route.span,
                    )
                    .with_hint("specify at least one tier, e.g. `route: [local(\"llama3.2\"), cloud(\"gemini-2.5-flash\")]`"),
                );
            }
            for tier in &route.tiers {
                if !matches!(tier.tier.as_str(), "local" | "cloud" | "frontier") {
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_ROUTE,
                            format!(
                                "invalid cascade tier `{}` in `route` for agent `{}`",
                                tier.tier, agent.name
                            ),
                            self.file,
                            tier.span,
                        )
                        .with_hint("expected one of `local`, `cloud`, or `frontier`"),
                    );
                }
                if tier.model.trim().is_empty() {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_ROUTE,
                        format!(
                            "cascade tier `{}` in agent `{}` must specify a non-empty model name",
                            tier.tier, agent.name
                        ),
                        self.file,
                        tier.span,
                    ));
                }
            }
        } else if !has_model {
            self.diagnostics.push(
                Diagnostic::error(
                    ERR_ROUTE,
                    format!(
                        "agent `{}` must declare either `(model: \"...\")` or a non-empty `route: [...]`",
                        agent.name
                    ),
                    self.file,
                    agent.span,
                )
                .with_hint("add `(model: \"fast\")` or `route: [local(\"llama3.2\"), cloud(\"gemini-2.5-flash\")]`"),
            );
        }

        // Law 2: No Unbounded Agents (Budget Law)
        let mut budget_witness = BudgetWitness {
            max_cost: 0.0,
            max_steps: 0,
        };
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
                    if !cost.is_finite() || cost <= 0.0 || steps == 0 || steps > Self::MAX_SAFE_JS_INT {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW2_INVALID_BUDGET,
                                format!(
                                    "Law 2 (Budget Law): agent `{}` has invalid budget (max_cost={}, max_steps={}); max_cost must be positive finite and max_steps must be in 1..={}",
                                    agent.name, cost, steps, Self::MAX_SAFE_JS_INT
                                ),
                                self.file,
                                budget.span,
                            )
                            .with_hint("set `max_cost > 0.0` and `1 <= max_steps <= 9007199254740991`"),
                        );
                    } else {
                        budget_witness = BudgetWitness {
                            max_cost: cost,
                            max_steps: steps,
                        };
                    }
                }
            },
        }

        // Law 1: Validate `uses [...]` references declared tools.
        let mut allowed_tools: HashSet<(String, String)> = HashSet::new();
        let mut cap_witnesses: Vec<CapabilityWitness> = Vec::new();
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
                    Some(info) => match info.functions.get(&tool_ref.function) {
                        None => {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_LAW1_UNKNOWN_USE,
                                format!(
                                    "Law 1 (Capability Law): `uses` references undeclared function `{}.{}`",
                                    tool_ref.tool, tool_ref.function
                                ),
                                self.file,
                                tool_ref.span,
                            ));
                        }
                        Some(tfn) => {
                            if allowed_tools
                                .insert((tool_ref.tool.clone(), tool_ref.function.clone()))
                            {
                                cap_witnesses.push(CapabilityWitness {
                                    tool: tool_ref.tool.clone(),
                                    function: tool_ref.function.clone(),
                                    mcp_url: info.decl.mcp_url.clone(),
                                    risk_tier: tfn.tier.as_str().to_string(),
                                });
                            }
                        }
                    },
                }
            }
        }

        let mut proof_builder = AgentProofBuilder {
            agent_name: agent.name.clone(),
            law1_capabilities: cap_witnesses,
            law2_budget: budget_witness,
            law3_destructive_gates: Vec::new(),
            untrusted_params: Vec::new(),
            sanitize_calls: Vec::new(),
            wrapped_prompt_interpolations: 0,
            secret_params: Vec::new(),
        };

        let used_tool_names: HashSet<String> = allowed_tools
            .iter()
            .map(|(tool_name, _)| tool_name.clone())
            .collect();
        let mut agent_methods: HashMap<String, FnDecl> = HashMap::new();
        for m in &agent.methods {
            self.check_ident_name(&m.name, "an agent method name", m.span, true);
            if used_tool_names.contains(&m.name) {
                self.diagnostics.push(Diagnostic::error(
                    ERR_TYPE,
                    format!(
                        "method `{}` in agent `{}` collides with tool field `this.{}`",
                        m.name, agent.name, m.name
                    ),
                    self.file,
                    m.span,
                ));
            }
            if agent_methods.contains_key(&m.name) {
                self.diagnostics.push(Diagnostic::error(
                    ERR_TYPE,
                    format!("duplicate method `{}` in agent `{}`", m.name, agent.name),
                    self.file,
                    m.span,
                ));
            } else {
                agent_methods.insert(m.name.clone(), m.clone());
            }
        }

        // Compute monotonic interprocedural return taint summaries across sibling methods
        // so `fn fetch(id) -> T { let x = mcp.get(id); return x }` cannot launder MCP/LLM taint.
        self.current_agent_return_taint =
            self.compute_method_return_taint(&agent.methods, &agent_methods);

        for method in &agent.methods {
            let summary = self
                .current_agent_return_taint
                .get(&method.name)
                .copied()
                .unwrap_or_default();
            if let Some(ret) = &method.return_type {
                let resolved_ret = self.resolve_type_readonly(ret);
                let is_void = matches!(resolved_ret.base, BaseType::Void);
                let is_schema = matches!(resolved_ret.base, BaseType::Schema(_));
                let returns_untrusted = summary.untrusted || (summary.llm_taint && !is_schema);
                if returns_untrusted && !is_void && !resolved_ret.is_untrusted {
                    self.untrusted_return_methods
                        .insert((agent.name.clone(), method.name.clone()));
                }
            }
            self.check_method(method, &allowed_tools, &agent_methods, &mut proof_builder);
        }

        self.current_agent_return_taint.clear();
        self.proofs.push(proof_builder.build());
    }

    fn compute_method_return_taint(
        &self,
        methods: &[FnDecl],
        agent_methods: &HashMap<String, FnDecl>,
    ) -> HashMap<String, MethodReturnTaint> {
        let mut summaries: HashMap<String, MethodReturnTaint> = HashMap::new();
        for m in methods {
            summaries.insert(m.name.clone(), MethodReturnTaint::clean());
        }

        let max_iters = methods.len().saturating_add(1);
        for _ in 0..max_iters {
            let mut changed = false;
            for method in methods {
                let mut scopes: Vec<HashMap<String, (BaseType, MethodReturnTaint)>> =
                    vec![HashMap::new()];
                if let Some(root) = scopes.first_mut() {
                    for p in &method.params {
                        let resolved = self.resolve_type_readonly(&p.ty);
                        root.insert(
                            p.name.clone(),
                            (
                                resolved.base,
                                MethodReturnTaint {
                                    untrusted: resolved.is_untrusted,
                                    llm_taint: false,
                                },
                            ),
                        );
                    }
                }
                let ret_acc = self.eval_return_taint_block(
                    &method.body,
                    &mut scopes,
                    agent_methods,
                    &summaries,
                );
                let prev = summaries.get(&method.name).copied().unwrap_or_default();
                let next = prev.union(ret_acc);
                if next != prev {
                    summaries.insert(method.name.clone(), next);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        summaries
    }

    fn eval_return_taint_block(
        &self,
        block: &Block,
        scopes: &mut Vec<HashMap<String, (BaseType, MethodReturnTaint)>>,
        agent_methods: &HashMap<String, FnDecl>,
        summaries: &HashMap<String, MethodReturnTaint>,
    ) -> MethodReturnTaint {
        scopes.push(HashMap::new());
        let mut acc = MethodReturnTaint::clean();
        for stmt in &block.stmts {
            match stmt {
                Stmt::Let {
                    name, ty, value, ..
                } => {
                    let (mut v_base, mut v_taint) =
                        self.eval_return_taint_expr(value, scopes, agent_methods, summaries);
                    if let Some(ann_ty) = ty {
                        let ann = self.resolve_type_readonly(ann_ty);
                        v_base = ann.base;
                        v_taint.untrusted |= ann.is_untrusted;
                    }
                    if let Some(top) = scopes.last_mut() {
                        top.insert(name.clone(), (v_base, v_taint));
                    }
                }
                Stmt::If {
                    condition,
                    then_branch,
                    else_branch,
                    ..
                } => {
                    let _ = self.eval_return_taint_expr(condition, scopes, agent_methods, summaries);
                    let mut then_scopes = scopes.clone();
                    let then_taint = self.eval_return_taint_block(
                        then_branch,
                        &mut then_scopes,
                        agent_methods,
                        summaries,
                    );
                    acc = acc.union(then_taint);
                    if let Some(eb) = else_branch {
                        let mut else_scopes = scopes.clone();
                        let else_taint = self.eval_return_taint_block(
                            eb,
                            &mut else_scopes,
                            agent_methods,
                            summaries,
                        );
                        acc = acc.union(else_taint);
                    }
                }
                Stmt::Return { value, .. } => {
                    if let Some(expr) = value {
                        let (_, r_taint) =
                            self.eval_return_taint_expr(expr, scopes, agent_methods, summaries);
                        acc = acc.union(r_taint);
                    }
                }
                Stmt::RequireHuman { message, .. } => {
                    let _ = self.eval_return_taint_expr(message, scopes, agent_methods, summaries);
                }
                Stmt::ExprStmt { expr, .. } => {
                    let _ = self.eval_return_taint_expr(expr, scopes, agent_methods, summaries);
                }
            }
        }
        scopes.pop();
        acc
    }

    fn eval_return_taint_expr(
        &self,
        expr: &Expr,
        scopes: &[HashMap<String, (BaseType, MethodReturnTaint)>],
        agent_methods: &HashMap<String, FnDecl>,
        summaries: &HashMap<String, MethodReturnTaint>,
    ) -> (BaseType, MethodReturnTaint) {
        match expr {
            Expr::Int(_, _) => (BaseType::Int, MethodReturnTaint::clean()),
            Expr::Float(_, _) => (BaseType::Float, MethodReturnTaint::clean()),
            Expr::Bool(_, _) => (BaseType::Bool, MethodReturnTaint::clean()),
            Expr::Ident(name, _) => {
                for scope in scopes.iter().rev() {
                    if let Some(entry) = scope.get(name) {
                        return entry.clone();
                    }
                }
                (BaseType::Any, MethodReturnTaint::clean())
            }
            Expr::StringTemplate { parts, .. } => {
                let mut acc = MethodReturnTaint::clean();
                for part in parts {
                    if let TemplatePart::Expr(inner) = part {
                        let (_, t) =
                            self.eval_return_taint_expr(inner, scopes, agent_methods, summaries);
                        acc = acc.union(t);
                    }
                }
                (BaseType::String, acc)
            }
            Expr::Prompt { parts, .. } => {
                let mut any_tainted = false;
                for part in parts {
                    if let TemplatePart::Expr(inner) = part {
                        let (_, t) =
                            self.eval_return_taint_expr(inner, scopes, agent_methods, summaries);
                        if t.untrusted || t.llm_taint {
                            any_tainted = true;
                        }
                    }
                }
                let taint = if any_tainted {
                    MethodReturnTaint {
                        untrusted: false,
                        llm_taint: true,
                    }
                } else {
                    MethodReturnTaint::clean()
                };
                (BaseType::Any, taint)
            }
            Expr::FieldAccess { object, field, .. } => {
                let (obj_base, obj_taint) =
                    self.eval_return_taint_expr(object, scopes, agent_methods, summaries);
                match &obj_base {
                    BaseType::Schema(schema_name) => {
                        if let Some(info) = self.schemas.get(schema_name) {
                            if let Some(ft) = info.fields.get(field) {
                                let mut out_taint = obj_taint;
                                if ft.is_untrusted {
                                    out_taint.untrusted = true;
                                }
                                if ft.from_llm_prompt || ft.has_tainted_prompt_fields {
                                    out_taint.llm_taint = true;
                                }
                                if out_taint.llm_taint
                                    && matches!(ft.base, BaseType::Bool)
                                    && !obj_taint.untrusted
                                    && !ft.is_untrusted
                                {
                                    return (BaseType::Bool, MethodReturnTaint::clean());
                                }
                                return (ft.base.clone(), out_taint);
                            }
                        }
                        (BaseType::Any, obj_taint)
                    }
                    _ => (BaseType::Any, obj_taint),
                }
            }
            Expr::Unary { expr: inner, .. } => {
                self.eval_return_taint_expr(inner, scopes, agent_methods, summaries)
            }
            Expr::Binary {
                left, op, right, ..
            } => {
                let (lb, lt) = self.eval_return_taint_expr(left, scopes, agent_methods, summaries);
                let (rb, rt) = self.eval_return_taint_expr(right, scopes, agent_methods, summaries);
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
                        if matches!(lb, BaseType::String) || matches!(rb, BaseType::String) {
                            BaseType::String
                        } else if matches!(lb, BaseType::Float) || matches!(rb, BaseType::Float) {
                            BaseType::Float
                        } else {
                            lb
                        }
                    }
                    BinaryOp::Sub | BinaryOp::Mul | BinaryOp::Div => {
                        if matches!(lb, BaseType::Float) || matches!(rb, BaseType::Float) {
                            BaseType::Float
                        } else {
                            lb
                        }
                    }
                };
                (base, lt.union(rt))
            }
            Expr::Call { callee, args, .. } => {
                if let Expr::Ident(fn_name, _) = callee.as_ref() {
                    if fn_name == "sanitize" {
                        let out_base = args
                            .first()
                            .map(|a| {
                                self.eval_return_taint_expr(a, scopes, agent_methods, summaries).0
                            })
                            .unwrap_or(BaseType::Any);
                        return (out_base, MethodReturnTaint::clean());
                    }
                    if fn_name == "log" {
                        return (BaseType::Void, MethodReturnTaint::clean());
                    }
                    if let Some(sibling) = agent_methods.get(fn_name) {
                        let mut acc = summaries.get(fn_name).copied().unwrap_or_default();
                        for a in args {
                            let (_, t) =
                                self.eval_return_taint_expr(a, scopes, agent_methods, summaries);
                            acc = acc.union(t);
                        }
                        let ret_base = sibling
                            .return_type
                            .as_ref()
                            .map(|t| self.resolve_type_readonly(t).base)
                            .unwrap_or(BaseType::Void);
                        return (ret_base, acc);
                    }
                }
                if let Expr::FieldAccess {
                    object,
                    field: fn_name,
                    ..
                } = callee.as_ref()
                {
                    if let Expr::Ident(tool_name, _) = object.as_ref() {
                        if let Some(tool_fn) = self
                            .tools
                            .get(tool_name)
                            .and_then(|info| info.functions.get(fn_name))
                        {
                            let ret_base = tool_fn
                                .return_type
                                .as_ref()
                                .map(|t| self.resolve_type_readonly(t).base)
                                .unwrap_or(BaseType::Void);
                            let taint = if !matches!(ret_base, BaseType::Void) {
                                MethodReturnTaint {
                                    untrusted: true,
                                    llm_taint: false,
                                }
                            } else {
                                MethodReturnTaint::clean()
                            };
                            return (ret_base, taint);
                        }
                    }
                }
                let (_, mut acc) =
                    self.eval_return_taint_expr(callee, scopes, agent_methods, summaries);
                for a in args {
                    let (_, t) =
                        self.eval_return_taint_expr(a, scopes, agent_methods, summaries);
                    acc = acc.union(t);
                }
                (BaseType::Any, acc)
            }
        }
    }

    fn check_method(
        &mut self,
        method: &FnDecl,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        proof_builder: &mut AgentProofBuilder,
    ) {
        let mut scopes: Vec<HashMap<String, SecurityType>> = vec![HashMap::new()];
        if let Some(t) = self.trace.as_mut() {
            t.push_scope();
        }
        for param in &method.params {
            self.check_ident_name(&param.name, "a parameter name", param.span, false);
            let ty = self.resolve_type(&param.ty, true);
            let formatted_ty = Self::format_type_expr(&param.ty);
            let mut param_origins = Vec::new();
            if ty.is_untrusted {
                proof_builder.untrusted_params.push(TaintParamWitness {
                    method: method.name.clone(),
                    param: param.name.clone(),
                    ty: formatted_ty.clone(),
                });
                if let Some(t) = self.trace.as_mut() {
                    let nid = t.add_node(
                        "untrusted",
                        param.name.clone(),
                        formatted_ty.clone(),
                        &method.name,
                        param.span,
                    );
                    param_origins.push(nid);
                }
            }
            if ty.is_secret {
                proof_builder.secret_params.push(TaintParamWitness {
                    method: method.name.clone(),
                    param: param.name.clone(),
                    ty: formatted_ty.clone(),
                });
                if let Some(t) = self.trace.as_mut() {
                    let nid = t.add_node(
                        "secret",
                        param.name.clone(),
                        formatted_ty.clone(),
                        &method.name,
                        param.span,
                    );
                    param_origins.push(nid);
                }
            }
            if let Some(t) = self.trace.as_mut() {
                t.set_var_origins(param.name.clone(), param_origins);
            }
            if let Some(root) = scopes.first_mut() {
                root.insert(param.name.clone(), ty);
            }
        }

        let expected_return_base: Option<BaseType> = method
            .return_type
            .as_ref()
            .map(|ret| self.resolve_type(ret, true).base);
        let expected_return_schema = match &expected_return_base {
            Some(BaseType::Schema(name)) => Some(name.clone()),
            _ => None,
        };

        let mut flow = FlowState {
            human_gated: false,
            last_gate: None,
            always_returns: false,
        };

        self.check_block(
            &method.name,
            &method.body,
            &mut scopes,
            &mut flow,
            allowed_tools,
            agent_methods,
            expected_return_schema.as_deref(),
            expected_return_base.as_ref(),
            proof_builder,
        );
        if let Some(t) = self.trace.as_mut() {
            t.pop_scope();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_block(
        &mut self,
        method_name: &str,
        block: &Block,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        expected_return_schema: Option<&str>,
        expected_return_base: Option<&BaseType>,
        proof_builder: &mut AgentProofBuilder,
    ) {
        scopes.push(HashMap::new());
        if let Some(t) = self.trace.as_mut() {
            t.push_scope();
        }
        for stmt in &block.stmts {
            self.check_stmt(
                method_name,
                stmt,
                scopes,
                flow,
                allowed_tools,
                agent_methods,
                expected_return_schema,
                expected_return_base,
                proof_builder,
            );
        }
        if let Some(t) = self.trace.as_mut() {
            t.pop_scope();
        }
        scopes.pop();
    }

    #[allow(clippy::too_many_arguments)]
    fn check_stmt(
        &mut self,
        method_name: &str,
        stmt: &Stmt,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        expected_return_schema: Option<&str>,
        expected_return_base: Option<&BaseType>,
        proof_builder: &mut AgentProofBuilder,
    ) {
        match stmt {
            Stmt::Let {
                name,
                ty,
                value,
                span,
            } => {
                self.check_ident_name(name, "a variable name", *span, false);
                let annotated = ty.as_ref().map(|t| self.resolve_type(t, true));
                let schema_hint = annotated.as_ref().and_then(|st| match &st.base {
                    BaseType::Schema(s) => Some(s.as_str()),
                    _ => None,
                });

                let val_ty = self.check_expr(
                    method_name,
                    value,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    schema_hint,
                    proof_builder,
                );
                let final_ty = match annotated {
                    Some(ann) => {
                        if !matches!(ty.as_ref(), Some(TypeExpr::Untrusted(_, _)))
                            && val_ty.is_untrusted
                        {
                            self.untrusted_let_stmts
                                .insert((span.start_line, span.start_col));
                        }
                        SecurityType {
                            base: if matches!(val_ty.base, BaseType::Any) {
                                ann.base
                            } else {
                                ann.base
                            },
                            is_untrusted: ann.is_untrusted || val_ty.is_untrusted,
                            is_secret: ann.is_secret || val_ty.is_secret,
                            has_tainted_prompt_fields: ann.has_tainted_prompt_fields
                                || val_ty.has_tainted_prompt_fields,
                            from_llm_prompt: ann.from_llm_prompt || val_ty.from_llm_prompt,
                        }
                    }
                    None => val_ty,
                };

                if let Some(t) = self.trace.as_mut() {
                    let origins = t.get_expr_origins(value.span());
                    t.set_var_origins(name.clone(), origins);
                }

                if let Some(current_scope) = scopes.last_mut() {
                    current_scope.insert(name.clone(), final_ty);
                }
            }
            Stmt::RequireHuman { message, span } => {
                // Evaluate message expression BEFORE gating so nested @destructive calls cannot self-gate.
                let msg_ty = self.check_expr(
                    method_name,
                    message,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                if msg_ty.is_untrusted || msg_ty.has_tainted_prompt_fields || msg_ty.from_llm_prompt {
                    let mspan = message.span();
                    self.untrusted_audit_exprs
                        .insert((mspan.start_line, mspan.start_col));
                }
                if msg_ty.is_secret {
                    if let Some(t) = self.trace.as_mut() {
                        let origins = t.get_expr_origins(message.span());
                        if !origins.is_empty() {
                            let sink_id = t.add_node(
                                "log_sink",
                                "require_human(...)",
                                "Human approval prompt",
                                method_name,
                                *span,
                            );
                            for src in origins {
                                if t.node_kind(&src) == Some("secret") {
                                    t.add_edge(
                                        &src,
                                        &sink_id,
                                        "blocked_edge",
                                        "secret blocked",
                                        method_name,
                                        Some(ERR_LAW5_SECRET_LOG),
                                        message.span(),
                                    );
                                }
                            }
                        }
                    }
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW5_SECRET_LOG,
                            "Law 5 (Secret Containment Law): `Secret<T>` value cannot be passed to `require_human(...)`",
                            self.file,
                            message.span(),
                        )
                        .with_hint("remove or redact the secret value from the human approval message"),
                    );
                }
                flow.human_gated = true;
                flow.last_gate = Some((span.start_line, span.start_col));
            }
            Stmt::If {
                condition,
                then_branch,
                else_branch,
                span,
            } => {
                let cond_ty = self.check_expr(
                    method_name,
                    condition,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                if cond_ty.is_secret {
                    if let Some(t) = self.trace.as_mut() {
                        let origins = t.get_expr_origins(condition.span());
                        if !origins.is_empty() {
                            let sink_id = t.add_node(
                                "log_sink",
                                "if (...)",
                                "Conditional branch",
                                method_name,
                                *span,
                            );
                            for src in origins {
                                if t.node_kind(&src) == Some("secret") {
                                    t.add_edge(
                                        &src,
                                        &sink_id,
                                        "blocked_edge",
                                        "secret branch blocked",
                                        method_name,
                                        Some(ERR_LAW5_SECRET_LOG),
                                        condition.span(),
                                    );
                                }
                            }
                        }
                    }
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW5_SECRET_LOG,
                            "Law 5 (Secret Containment Law): `Secret<T>` value cannot be used in an `if` condition (implicit flow)",
                            self.file,
                            condition.span(),
                        )
                        .with_hint("avoid branching on `Secret<T>` values; implicit control flow leaks secrets via observable side effects or return values"),
                    );
                }

                let mut then_flow = *flow;
                self.check_block(
                    method_name,
                    then_branch,
                    scopes,
                    &mut then_flow,
                    allowed_tools,
                    agent_methods,
                    expected_return_schema,
                    expected_return_base,
                    proof_builder,
                );

                let mut else_flow = FlowState {
                    human_gated: flow.human_gated,
                    last_gate: flow.last_gate,
                    always_returns: false,
                };
                if let Some(else_blk) = else_branch {
                    self.check_block(
                        method_name,
                        else_blk,
                        scopes,
                        &mut else_flow,
                        allowed_tools,
                        agent_methods,
                        expected_return_schema,
                        expected_return_base,
                        proof_builder,
                    );
                }

                if then_flow.always_returns && else_flow.always_returns {
                    flow.always_returns = true;
                    flow.human_gated = then_flow.human_gated && else_flow.human_gated;
                    flow.last_gate = then_flow.last_gate.or(else_flow.last_gate);
                } else if then_flow.always_returns {
                    flow.human_gated = else_flow.human_gated;
                    flow.last_gate = else_flow.last_gate;
                } else if else_flow.always_returns {
                    flow.human_gated = then_flow.human_gated;
                    flow.last_gate = then_flow.last_gate;
                } else {
                    flow.human_gated = then_flow.human_gated && else_flow.human_gated;
                    flow.last_gate = if flow.human_gated {
                        then_flow.last_gate.or(else_flow.last_gate)
                    } else {
                        None
                    };
                }
            }
            Stmt::Return { value, span } => {
                if let Some(expr) = value {
                    let ret_ty = self.check_expr(
                        method_name,
                        expr,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        expected_return_schema,
                        proof_builder,
                    );
                    if let Some(exp_base) = expected_return_base {
                        if matches!(exp_base, BaseType::Void) {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_TYPE,
                                format!(
                                    "method `{}` has `void` return type and cannot return a value",
                                    method_name
                                ),
                                self.file,
                                expr.span(),
                            ));
                        } else if !Self::base_types_compatible(exp_base, &ret_ty.base) {
                            self.diagnostics.push(Diagnostic::error(
                                ERR_TYPE,
                                format!(
                                    "return type mismatch in method `{}`: expected `{}`, got `{}`",
                                    method_name,
                                    Self::format_base_type(exp_base),
                                    Self::format_base_type(&ret_ty.base)
                                ),
                                self.file,
                                expr.span(),
                            ));
                        }
                    }
                    if ret_ty.is_untrusted {
                        let expr_span = expr.span();
                        self.untrusted_return_exprs
                            .insert((expr_span.start_line, expr_span.start_col));
                    }
                    // Law 5: Secret<T> cannot be returned from an agent function.
                    if ret_ty.is_secret {
                        if let Some(t) = self.trace.as_mut() {
                            let origins = t.get_expr_origins(expr.span());
                            if !origins.is_empty() {
                                let sink_id = t.add_node(
                                    "return_sink",
                                    "return ...",
                                    format!("{}() return", method_name),
                                    method_name,
                                    *span,
                                );
                                for src in origins {
                                    t.add_edge(
                                        &src,
                                        &sink_id,
                                        "blocked_edge",
                                        "secret return",
                                        method_name,
                                        Some(ERR_LAW5_SECRET_RETURN),
                                        expr.span(),
                                    );
                                }
                            }
                        }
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
                } else if let Some(exp_base) = expected_return_base {
                    if !matches!(exp_base, BaseType::Void | BaseType::Any) {
                        self.diagnostics.push(Diagnostic::error(
                            ERR_TYPE,
                            format!(
                                "return type mismatch in method `{}`: expected `{}`, got `void`",
                                method_name,
                                Self::format_base_type(exp_base)
                            ),
                            self.file,
                            *span,
                        ));
                    }
                }
                let _ = span;
                flow.always_returns = true;
            }
            Stmt::ExprStmt { expr, span: _ } => {
                let _ = self.check_expr(
                    method_name,
                    expr,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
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

    #[allow(clippy::too_many_arguments)]
    fn check_expr(
        &mut self,
        method_name: &str,
        expr: &Expr,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        schema_hint: Option<&str>,
        proof_builder: &mut AgentProofBuilder,
    ) -> SecurityType {
        match expr {
            Expr::Int(_, _) => SecurityType::trusted(BaseType::Int),
            Expr::Float(_, _) => SecurityType::trusted(BaseType::Float),
            Expr::Bool(_, _) => SecurityType::trusted(BaseType::Bool),
            Expr::Ident(name, span) => match Self::lookup_var(scopes, name) {
                Some(ty) => {
                    if let Some(t) = self.trace.as_mut() {
                        let origins = t.lookup_var_origins(name);
                        t.set_expr_origins(*span, origins);
                    }
                    ty
                }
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
            Expr::StringTemplate { parts, span, .. } => {
                let mut is_untrusted = false;
                let mut is_secret = false;
                let mut from_llm_prompt = false;
                let mut origin_groups = Vec::new();
                let mut part_untrusted = Vec::with_capacity(parts.len());
                for part in parts {
                    match part {
                        TemplatePart::Literal(_, _) => part_untrusted.push(false),
                        TemplatePart::Expr(inner) => {
                            let inner_ty = self.check_expr(
                                method_name,
                                inner,
                                scopes,
                                flow,
                                allowed_tools,
                                agent_methods,
                                None,
                                proof_builder,
                            );
                            if let Some(t) = self.trace.as_ref() {
                                origin_groups.push(t.get_expr_origins(inner.span()));
                            }
                            let p_u = inner_ty.is_untrusted
                                || inner_ty.has_tainted_prompt_fields
                                || inner_ty.from_llm_prompt;
                            part_untrusted.push(p_u);
                            is_untrusted |= p_u;
                            is_secret |= inner_ty.is_secret;
                            from_llm_prompt |=
                                inner_ty.from_llm_prompt || inner_ty.has_tainted_prompt_fields;
                        }
                    }
                }
                if is_untrusted {
                    self.template_untrusted_parts
                        .insert((span.start_line, span.start_col), part_untrusted);
                }
                if let Some(t) = self.trace.as_mut() {
                    let merged = TaintTraceCollector::merge_origins(origin_groups);
                    t.set_expr_origins(*span, merged);
                }
                SecurityType {
                    base: BaseType::String,
                    is_untrusted,
                    is_secret,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt,
                }
            }
            Expr::Prompt { parts, span } => {
                let mut untrusted_parts = Vec::with_capacity(parts.len());
                let mut prompt_inputs: Vec<(Span, bool, bool, Vec<String>)> = Vec::new();
                let mut any_secret = false;
                for part in parts {
                    match part {
                        TemplatePart::Literal(_, _) => untrusted_parts.push(false),
                        TemplatePart::Expr(inner) => {
                            let inner_ty = self.check_expr(
                                method_name,
                                inner,
                                scopes,
                                flow,
                                allowed_tools,
                                agent_methods,
                                None,
                                proof_builder,
                            );
                            // Law 5: Secret<T> can never be interpolated into a prompt.
                            if inner_ty.is_secret {
                                any_secret = true;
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
                            let inner_untrusted = inner_ty.is_untrusted
                                || inner_ty.has_tainted_prompt_fields
                                || inner_ty.from_llm_prompt;
                            if inner_untrusted {
                                proof_builder.wrapped_prompt_interpolations += 1;
                            }
                            if let Some(t) = self.trace.as_ref() {
                                let origins = t.get_expr_origins(inner.span());
                                if !origins.is_empty() {
                                    prompt_inputs.push((
                                        inner.span(),
                                        inner_ty.is_secret,
                                        inner_untrusted,
                                        origins,
                                    ));
                                }
                            }
                            untrusted_parts.push(inner_untrusted);
                        }
                    }
                }

                let any_untrusted = untrusted_parts.iter().any(|b| *b);
                let target_schema = schema_hint.map(|s| s.to_string());
                self.prompt_meta.insert(
                    (span.start_line, span.start_col),
                    PromptMeta {
                        target_schema: target_schema.clone(),
                        untrusted_parts,
                        any_untrusted,
                    },
                );

                if let Some(t) = self.trace.as_mut() {
                    if !prompt_inputs.is_empty() {
                        let label = match &target_schema {
                            Some(s) => format!("prompt → {}", s),
                            None => "prompt → string".to_string(),
                        };
                        let prompt_node_id = t.add_node(
                            "prompt_sink",
                            label,
                            "LLM prompt boundary",
                            method_name,
                            *span,
                        );
                        for (in_span, in_secret, in_untrusted, origins) in prompt_inputs {
                            for src in origins {
                                if in_secret && t.node_kind(&src) == Some("secret") {
                                    t.add_edge(
                                        &src,
                                        &prompt_node_id,
                                        "blocked_edge",
                                        "secret leak",
                                        method_name,
                                        Some(ERR_LAW5_SECRET_PROMPT),
                                        in_span,
                                    );
                                } else if in_untrusted {
                                    t.add_edge(
                                        &src,
                                        &prompt_node_id,
                                        "taint_flow",
                                        "wrapped untrusted",
                                        method_name,
                                        None,
                                        in_span,
                                    );
                                } else if t.node_kind(&src) == Some("sanitized") {
                                    t.add_edge(
                                        &src,
                                        &prompt_node_id,
                                        "sanitized_flow",
                                        "clean input",
                                        method_name,
                                        None,
                                        in_span,
                                    );
                                }
                            }
                        }
                        if any_untrusted {
                            t.set_expr_origins(*span, vec![prompt_node_id]);
                        }
                    }
                }

                match target_schema {
                    Some(name) => {
                        let schema_secret = self
                            .schemas
                            .get(&name)
                            .map(|info| info.contains_secret)
                            .unwrap_or(false);
                        SecurityType {
                            base: BaseType::Schema(name),
                            is_untrusted: false,
                            is_secret: schema_secret || any_secret,
                            has_tainted_prompt_fields: any_untrusted,
                            from_llm_prompt: false,
                        }
                    }
                    None => SecurityType {
                        base: BaseType::String,
                        is_untrusted: any_untrusted,
                        is_secret: any_secret,
                        has_tainted_prompt_fields: false,
                        from_llm_prompt: any_untrusted,
                    },
                }
            }
            Expr::FieldAccess {
                object,
                field,
                span,
            } => {
                let obj_ty = self.check_expr(
                    method_name,
                    object,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                if obj_ty.is_untrusted {
                    self.untrusted_field_accesses
                        .insert((span.start_line, span.start_col));
                }
                match &obj_ty.base {
                    BaseType::Schema(schema_name) => {
                        if let Some(info) = self.schemas.get(schema_name) {
                            if let Some(field_ty) = info.fields.get(field) {
                                let base_untrusted = obj_ty.is_untrusted || field_ty.is_untrusted;
                                let base_secret = obj_ty.is_secret || field_ty.is_secret;
                                // Field-level Law 4 LLM tainting:
                                // Only `bool` from an untrusted prompt is safe without sanitize();
                                // `string`, `int`, `float`, `List`, `Opaque`, `Any` stay tainted (`E403`).
                                let (field_untrusted, nested_prompt_fields, from_prompt) =
                                    if obj_ty.has_tainted_prompt_fields {
                                        match &field_ty.base {
                                            BaseType::Bool => (base_untrusted, false, obj_ty.from_llm_prompt),
                                            BaseType::Schema(_) => (base_untrusted, true, obj_ty.from_llm_prompt),
                                            _ => (true, false, true),
                                        }
                                    } else {
                                        (
                                            base_untrusted,
                                            field_ty.has_tainted_prompt_fields,
                                            obj_ty.from_llm_prompt || field_ty.from_llm_prompt,
                                        )
                                    };
                                if let Some(t) = self.trace.as_mut() {
                                    let obj_origins = t.get_expr_origins(object.span());
                                    let kept: Vec<String> = if obj_ty.has_tainted_prompt_fields
                                        && matches!(&field_ty.base, BaseType::Bool)
                                    {
                                        obj_origins
                                            .into_iter()
                                            .filter(|id| t.node_kind(id) == Some("secret"))
                                            .collect()
                                    } else {
                                        obj_origins
                                    };
                                    t.set_expr_origins(*span, kept);
                                }
                                SecurityType {
                                    base: field_ty.base.clone(),
                                    is_untrusted: field_untrusted,
                                    is_secret: base_secret,
                                    has_tainted_prompt_fields: nested_prompt_fields,
                                    from_llm_prompt: from_prompt,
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
                                    is_untrusted: obj_ty.is_untrusted || obj_ty.has_tainted_prompt_fields,
                                    is_secret: obj_ty.is_secret,
                                    has_tainted_prompt_fields: false,
                                    from_llm_prompt: obj_ty.from_llm_prompt || obj_ty.has_tainted_prompt_fields,
                                }
                            }
                        } else {
                            SecurityType {
                                base: BaseType::Any,
                                is_untrusted: obj_ty.is_untrusted || obj_ty.has_tainted_prompt_fields,
                                is_secret: obj_ty.is_secret,
                                has_tainted_prompt_fields: false,
                                from_llm_prompt: obj_ty.from_llm_prompt || obj_ty.has_tainted_prompt_fields,
                            }
                        }
                    }
                    BaseType::Opaque(_) | BaseType::Any => {
                        if let Some(t) = self.trace.as_mut() {
                            let obj_origins = t.get_expr_origins(object.span());
                            t.set_expr_origins(*span, obj_origins);
                        }
                        SecurityType {
                            base: BaseType::Any,
                            is_untrusted: obj_ty.is_untrusted || obj_ty.has_tainted_prompt_fields,
                            is_secret: obj_ty.is_secret,
                            has_tainted_prompt_fields: false,
                            from_llm_prompt: obj_ty.from_llm_prompt
                                || obj_ty.has_tainted_prompt_fields,
                        }
                    }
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
                            has_tainted_prompt_fields: false,
                            from_llm_prompt: obj_ty.from_llm_prompt,
                        }
                    }
                }
            }
            Expr::Call { callee, args, span } => self.check_call(
                method_name,
                callee,
                args,
                *span,
                scopes,
                flow,
                allowed_tools,
                agent_methods,
                proof_builder,
            ),
            Expr::Unary { op, expr: inner, span } => {
                let ty = self.check_expr(
                    method_name,
                    inner,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                if let Some(t) = self.trace.as_mut() {
                    let origins = t.get_expr_origins(inner.span());
                    t.set_expr_origins(*span, origins);
                }
                SecurityType {
                    base: match op {
                        UnaryOp::Not => BaseType::Bool,
                        UnaryOp::Neg => ty.base,
                    },
                    ..ty
                }
            }
            Expr::Binary {
                left,
                op,
                right,
                span,
            } => {
                let l_ty = self.check_expr(
                    method_name,
                    left,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                let r_ty = self.check_expr(
                    method_name,
                    right,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );
                if let Some(t) = self.trace.as_mut() {
                    let merged = TaintTraceCollector::merge_origins([
                        t.get_expr_origins(left.span()),
                        t.get_expr_origins(right.span()),
                    ]);
                    t.set_expr_origins(*span, merged);
                }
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
                let out_untrusted = l_ty.is_untrusted
                    || r_ty.is_untrusted
                    || l_ty.has_tainted_prompt_fields
                    || r_ty.has_tainted_prompt_fields;
                let out_from_llm = l_ty.from_llm_prompt
                    || r_ty.from_llm_prompt
                    || l_ty.has_tainted_prompt_fields
                    || r_ty.has_tainted_prompt_fields;
                if matches!(op, BinaryOp::Add)
                    && matches!(base, BaseType::String)
                    && (out_untrusted || out_from_llm)
                {
                    self.untrusted_concats
                        .insert((span.start_line, span.start_col));
                }
                SecurityType {
                    base,
                    is_untrusted: out_untrusted,
                    is_secret: l_ty.is_secret || r_ty.is_secret,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: out_from_llm,
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_call(
        &mut self,
        method_name: &str,
        callee: &Expr,
        args: &[Expr],
        call_span: Span,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &FlowState,
        allowed_tools: &HashSet<(String, String)>,
        agent_methods: &HashMap<String, FnDecl>,
        proof_builder: &mut AgentProofBuilder,
    ) -> SecurityType {
        // Case A & B: Built-ins `sanitize(...)` and `log(...)`
        if let Expr::Ident(fn_name, _) = callee {
            if fn_name == "sanitize" {
                const SANITIZE_HINT: &str = "pass a built-in validator (strip_tags, non_empty_text, alphanumeric_id, reject_homoglyphs, positive_int, non_negative_int, finite_float) or a pure 1-argument agent helper method";

                let Some(first_arg) = args.first() else {
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW4_NOOP_SANITIZE,
                            format!(
                                "Law 4 (Taint Boundary Law): `sanitize` expects 2 arguments (value, validator), got {}",
                                args.len()
                            ),
                            self.file,
                            call_span,
                        )
                        .with_hint(SANITIZE_HINT),
                    );
                    return SecurityType::trusted(BaseType::Any);
                };

                let first = self.check_expr(
                    method_name,
                    first_arg,
                    scopes,
                    flow,
                    allowed_tools,
                    agent_methods,
                    None,
                    proof_builder,
                );

                let first_origins = self
                    .trace
                    .as_ref()
                    .map(|t| t.get_expr_origins(first_arg.span()))
                    .unwrap_or_default();

                // Law 4 & Law 5: `sanitize` clears `Untrusted` and LLM prompt taint, but NEVER clears `Secret`!
                // Preserve `is_secret` even on `E402` recovery so downstream Law 5 checks (`E501`..`E504`) still fire.
                let recover_ty = SecurityType {
                    base: first.base.clone(),
                    is_untrusted: false,
                    is_secret: first.is_secret,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                };

                if args.len() != 2 {
                    if let Some(t) = self.trace.as_mut() {
                        if !first_origins.is_empty() {
                            let sid = t.add_node(
                                "sanitized",
                                "sanitize(?)",
                                "Invalid sanitize call",
                                method_name,
                                call_span,
                            );
                            for src in &first_origins {
                                t.add_edge(
                                    src,
                                    &sid,
                                    "blocked_edge",
                                    "invalid sanitizer",
                                    method_name,
                                    Some(ERR_LAW4_NOOP_SANITIZE),
                                    call_span,
                                );
                            }
                            let mut out_origins = vec![sid];
                            for src in first_origins {
                                if t.node_kind(&src) == Some("secret") {
                                    out_origins.push(src);
                                }
                            }
                            t.set_expr_origins(call_span, out_origins);
                        }
                    }
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW4_NOOP_SANITIZE,
                            format!(
                                "Law 4 (Taint Boundary Law): `sanitize` expects 2 arguments (value, validator), got {}",
                                args.len()
                            ),
                            self.file,
                            call_span,
                        )
                        .with_hint(SANITIZE_HINT),
                    );
                    return recover_ty;
                }

                let Some(second_arg) = args.get(1) else {
                    return recover_ty;
                };

                let Expr::Ident(validator_name, val_span) = second_arg else {
                    if let Some(t) = self.trace.as_mut() {
                        if !first_origins.is_empty() {
                            let sid = t.add_node(
                                "sanitized",
                                "sanitize(?)",
                                "Invalid validator expression",
                                method_name,
                                call_span,
                            );
                            for src in &first_origins {
                                t.add_edge(
                                    src,
                                    &sid,
                                    "blocked_edge",
                                    "invalid sanitizer",
                                    method_name,
                                    Some(ERR_LAW4_NOOP_SANITIZE),
                                    call_span,
                                );
                            }
                        }
                    }
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW4_NOOP_SANITIZE,
                            "Law 4 (Taint Boundary Law): `sanitize` requires an unshadowed validator function name as its 2nd argument",
                            self.file,
                            second_arg.span(),
                        )
                        .with_hint(SANITIZE_HINT),
                    );
                    return recover_ty;
                };

                if Self::lookup_var(scopes, validator_name).is_some() {
                    if let Some(t) = self.trace.as_mut() {
                        if !first_origins.is_empty() {
                            let sid = t.add_node(
                                "sanitized",
                                format!("sanitize({})", validator_name),
                                "Shadowed validator",
                                method_name,
                                call_span,
                            );
                            for src in &first_origins {
                                t.add_edge(
                                    src,
                                    &sid,
                                    "blocked_edge",
                                    "shadowed validator",
                                    method_name,
                                    Some(ERR_LAW4_NOOP_SANITIZE),
                                    call_span,
                                );
                            }
                        }
                    }
                    self.diagnostics.push(
                        Diagnostic::error(
                            ERR_LAW4_NOOP_SANITIZE,
                            format!(
                                "Law 4 (Taint Boundary Law): local variable or parameter `{}` cannot be passed as a `sanitize` validator",
                                validator_name
                            ),
                            self.file,
                            *val_span,
                        )
                        .with_hint(SANITIZE_HINT),
                    );
                    return recover_ty;
                }

                if Self::is_builtin_validator_name(validator_name) {
                    match Self::resolve_builtin_validator(validator_name, &first.base) {
                        Ok(out_base) => {
                            self.sanitize_meta.insert(
                                (call_span.start_line, call_span.start_col),
                                SanitizeValidatorKind::Builtin(validator_name.clone()),
                            );
                            proof_builder.sanitize_calls.push(SanitizeSite {
                                method: method_name.to_string(),
                                line: call_span.start_line,
                                col: call_span.start_col,
                                validator: format!("builtin:{}", validator_name),
                            });
                            if let Some(t) = self.trace.as_mut() {
                                if !first_origins.is_empty() {
                                    let sid = t.add_node(
                                        "sanitized",
                                        format!("sanitize({})", validator_name),
                                        format!("builtin:{}", validator_name),
                                        method_name,
                                        call_span,
                                    );
                                    let mut out_origins = vec![sid.clone()];
                                    for src in first_origins {
                                        if t.node_kind(&src) == Some("secret") {
                                            out_origins.push(src);
                                        } else {
                                            t.add_edge(
                                                &src,
                                                &sid,
                                                "sanitized_flow",
                                                "taint cleared",
                                                method_name,
                                                None,
                                                call_span,
                                            );
                                        }
                                    }
                                    t.set_expr_origins(call_span, out_origins);
                                }
                            }
                            return SecurityType {
                                base: out_base,
                                is_untrusted: false,
                                is_secret: first.is_secret,
                                has_tainted_prompt_fields: false,
                                from_llm_prompt: false,
                            };
                        }
                        Err(req) => {
                            if let Some(t) = self.trace.as_mut() {
                                if !first_origins.is_empty() {
                                    let sid = t.add_node(
                                        "sanitized",
                                        format!("sanitize({})", validator_name),
                                        req,
                                        method_name,
                                        call_span,
                                    );
                                    for src in &first_origins {
                                        t.add_edge(
                                            src,
                                            &sid,
                                            "blocked_edge",
                                            "type mismatch",
                                            method_name,
                                            Some(ERR_LAW4_NOOP_SANITIZE),
                                            call_span,
                                        );
                                    }
                                }
                            }
                            self.diagnostics.push(
                                Diagnostic::error(
                                    ERR_LAW4_NOOP_SANITIZE,
                                    format!(
                                        "Law 4 (Taint Boundary Law): built-in validator `{}` {} (got `{:?}`)",
                                        validator_name, req, first.base
                                    ),
                                    self.file,
                                    call_span,
                                )
                                .with_hint(SANITIZE_HINT),
                            );
                            return recover_ty;
                        }
                    }
                }

                if let Some(helper) = agent_methods.get(validator_name).cloned() {
                    if helper.params.len() != 1 {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW4_NOOP_SANITIZE,
                                format!(
                                    "Law 4 (Taint Boundary Law): sanitizer helper `{}` must accept exactly 1 parameter, found {}",
                                    validator_name,
                                    helper.params.len()
                                ),
                                self.file,
                                *val_span,
                            )
                            .with_hint(SANITIZE_HINT),
                        );
                        return recover_ty;
                    }

                    let Some(helper_param) = helper.params.first() else {
                        return recover_ty;
                    };
                    let param_ty = self.resolve_type_readonly(&helper_param.ty);
                    if param_ty.is_secret {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW4_NOOP_SANITIZE,
                                format!(
                                    "Law 4 (Taint Boundary Law): sanitizer helper `{}` cannot accept a `Secret<T>` parameter",
                                    validator_name
                                ),
                                self.file,
                                *val_span,
                            )
                            .with_hint(SANITIZE_HINT),
                        );
                        return recover_ty;
                    }
                    if param_ty.base != first.base {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW4_NOOP_SANITIZE,
                                format!(
                                    "Law 4 (Taint Boundary Law): sanitizer helper `{}` expects `{:?}`, got `{:?}`",
                                    validator_name, param_ty.base, first.base
                                ),
                                self.file,
                                call_span,
                            )
                            .with_hint(SANITIZE_HINT),
                        );
                        return recover_ty;
                    }

                    let ret_ty = match &helper.return_type {
                        Some(ret) => self.resolve_type_readonly(ret),
                        None => SecurityType::trusted(BaseType::Void),
                    };
                    if matches!(ret_ty.base, BaseType::Void)
                        || ret_ty.is_untrusted
                        || ret_ty.is_secret
                    {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW4_NOOP_SANITIZE,
                                format!(
                                    "Law 4 (Taint Boundary Law): sanitizer helper `{}` must return a non-void, trusted, non-secret value",
                                    validator_name
                                ),
                                self.file,
                                *val_span,
                            )
                            .with_hint(SANITIZE_HINT),
                        );
                        return recover_ty;
                    }

                    let mut visiting = HashSet::new();
                    let mut pure_cache = HashSet::new();
                    let mut sanitizer_cache = HashSet::new();
                    if let Err(reason) = self.check_helper_purity(
                        validator_name,
                        true,
                        agent_methods,
                        &mut visiting,
                        &mut pure_cache,
                        &mut sanitizer_cache,
                    ) {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW4_NOOP_SANITIZE,
                                format!(
                                    "Law 4 (Taint Boundary Law): helper `{}` is not a valid pure sanitizer: {}",
                                    validator_name, reason
                                ),
                                self.file,
                                *val_span,
                            )
                            .with_hint(SANITIZE_HINT),
                        );
                        return recover_ty;
                    }

                    self.sanitize_meta.insert(
                        (call_span.start_line, call_span.start_col),
                        SanitizeValidatorKind::CustomHelper(validator_name.clone()),
                    );
                    proof_builder.sanitize_calls.push(SanitizeSite {
                        method: method_name.to_string(),
                        line: call_span.start_line,
                        col: call_span.start_col,
                        validator: format!("custom:{}", validator_name),
                    });
                    if let Some(t) = self.trace.as_mut() {
                        if !first_origins.is_empty() {
                            let sid = t.add_node(
                                "sanitized",
                                format!("sanitize({})", validator_name),
                                format!("custom:{}", validator_name),
                                method_name,
                                call_span,
                            );
                            let mut out_origins = vec![sid.clone()];
                            for src in first_origins {
                                if t.node_kind(&src) == Some("secret") {
                                    out_origins.push(src);
                                } else {
                                    t.add_edge(
                                        &src,
                                        &sid,
                                        "sanitized_flow",
                                        "taint cleared",
                                        method_name,
                                        None,
                                        call_span,
                                    );
                                }
                            }
                            t.set_expr_origins(call_span, out_origins);
                        }
                    }
                    return SecurityType {
                        base: ret_ty.base,
                        is_untrusted: false,
                        is_secret: first.is_secret,
                        has_tainted_prompt_fields: false,
                        from_llm_prompt: false,
                    };
                }

                if let Some(t) = self.trace.as_mut() {
                    if !first_origins.is_empty() {
                        let sid = t.add_node(
                            "sanitized",
                            format!("sanitize({})", validator_name),
                            "Unknown validator",
                            method_name,
                            call_span,
                        );
                        for src in &first_origins {
                            t.add_edge(
                                src,
                                &sid,
                                "blocked_edge",
                                "unknown validator",
                                method_name,
                                Some(ERR_LAW4_NOOP_SANITIZE),
                                call_span,
                            );
                        }
                    }
                }
                self.diagnostics.push(
                    Diagnostic::error(
                        ERR_LAW4_NOOP_SANITIZE,
                        format!(
                            "Law 4 (Taint Boundary Law): unknown `sanitize` validator `{}`",
                            validator_name
                        ),
                        self.file,
                        *val_span,
                    )
                    .with_hint(SANITIZE_HINT),
                );
                return recover_ty;
            }

            if fn_name == "log" {
                for a in args {
                    let arg_ty = self.check_expr(
                        method_name,
                        a,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        None,
                        proof_builder,
                    );
                    if arg_ty.is_untrusted
                        || arg_ty.has_tainted_prompt_fields
                        || arg_ty.from_llm_prompt
                    {
                        let aspan = a.span();
                        self.untrusted_audit_exprs
                            .insert((aspan.start_line, aspan.start_col));
                    }
                    // Law 5: Secret<T> can never be passed to `log(...)`.
                    if arg_ty.is_secret {
                        if let Some(t) = self.trace.as_mut() {
                            let origins = t.get_expr_origins(a.span());
                            if !origins.is_empty() {
                                let sink_id = t.add_node(
                                    "log_sink",
                                    "log(...)",
                                    "Log output sink",
                                    method_name,
                                    call_span,
                                );
                                for src in origins {
                                    if t.node_kind(&src) == Some("secret") {
                                        t.add_edge(
                                            &src,
                                            &sink_id,
                                            "blocked_edge",
                                            "secret leak",
                                            method_name,
                                            Some(ERR_LAW5_SECRET_LOG),
                                            a.span(),
                                        );
                                    }
                                }
                            }
                        }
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
                let mut origin_groups = Vec::new();
                for a in args {
                    arg_types.push(self.check_expr(
                        method_name,
                        a,
                        scopes,
                        flow,
                        allowed_tools,
                        agent_methods,
                        None,
                        proof_builder,
                    ));
                    if let Some(t) = self.trace.as_ref() {
                        origin_groups.push(t.get_expr_origins(a.span()));
                    }
                }
                if let Some(t) = self.trace.as_mut() {
                    let merged = TaintTraceCollector::merge_origins(origin_groups);
                    t.set_expr_origins(call_span, merged);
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
                for ((arg_expr, arg_ty), param) in args
                    .iter()
                    .zip(arg_types.iter())
                    .zip(sibling.params.iter())
                {
                    let param_ty = self.resolve_type_readonly(&param.ty);
                    if arg_ty.is_secret && !param_ty.is_secret {
                        self.diagnostics.push(
                            Diagnostic::error(
                                ERR_LAW5_SECRET_TOOL,
                                format!(
                                    "Law 5 (Secret Containment Law): `Secret<T>` value cannot be passed to non-`Secret` parameter `{}` of `{}`",
                                    param.name, fn_name
                                ),
                                self.file,
                                arg_expr.span(),
                            )
                            .with_hint(format!(
                                "declare parameter `{}` as `Secret<...>` or remove the secret argument",
                                param.name
                            )),
                        );
                    }
                    if (arg_ty.is_untrusted
                        || arg_ty.from_llm_prompt
                        || arg_ty.has_tainted_prompt_fields)
                        && !param_ty.is_untrusted
                    {
                        if arg_ty.from_llm_prompt || arg_ty.has_tainted_prompt_fields {
                            self.diagnostics.push(
                                Diagnostic::error(
                                    ERR_LAW4_LLM_TAINT_LAUNDERING,
                                    format!(
                                        "Law 4 (LLM Taint Laundering): LLM-derived value cannot be passed to non-`Untrusted` parameter `{}` of `{}` without `sanitize(...)`",
                                        param.name, fn_name
                                    ),
                                    self.file,
                                    arg_expr.span(),
                                )
                                .with_hint("pass the value through `sanitize(...)` or mark the parameter as `Untrusted<...>`"),
                            );
                        } else {
                            self.diagnostics.push(
                                Diagnostic::error(
                                    ERR_LAW4_UNTRUSTED_SINK,
                                    format!(
                                        "Law 4 (Taint Boundary Law): `Untrusted<T>` value cannot be passed to non-`Untrusted` parameter `{}` of `{}` without `sanitize(...)`",
                                        param.name, fn_name
                                    ),
                                    self.file,
                                    arg_expr.span(),
                                )
                                .with_hint("pass the value through `sanitize(...)` or mark the parameter as `Untrusted<...>`"),
                            );
                        }
                    }
                }
                let mut ret = sibling
                    .return_type
                    .as_ref()
                    .map(|t| self.resolve_type_readonly(t))
                    .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                if let Some(summary) = self.current_agent_return_taint.get(fn_name).copied() {
                    if summary.untrusted {
                        ret.is_untrusted = true;
                    }
                    if summary.llm_taint {
                        ret.from_llm_prompt = true;
                        if matches!(ret.base, BaseType::Schema(_)) {
                            ret.has_tainted_prompt_fields = true;
                        } else {
                            ret.is_untrusted = true;
                        }
                    }
                }
                if arg_types.iter().any(|t| t.is_untrusted) {
                    ret.is_untrusted = true;
                }
                if arg_types.iter().any(|t| t.is_secret) {
                    ret.is_secret = true;
                }
                if arg_types
                    .iter()
                    .any(|t| t.from_llm_prompt || t.has_tainted_prompt_fields)
                {
                    ret.from_llm_prompt = true;
                    if matches!(ret.base, BaseType::Schema(_)) {
                        ret.has_tainted_prompt_fields = true;
                    } else {
                        ret.is_untrusted = true;
                    }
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
                            self.check_expr(
                                method_name,
                                a,
                                scopes,
                                flow,
                                allowed_tools,
                                agent_methods,
                                None,
                                proof_builder,
                            ),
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
                            if tool_fn.tier == RiskTier::Destructive {
                                if !flow.human_gated {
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
                                } else if let Some((gate_line, gate_col)) = flow.last_gate {
                                    proof_builder.law3_destructive_gates.push(
                                        DestructiveGateWitness {
                                            method: method_name.to_string(),
                                            tool: tool_name.clone(),
                                            function: fn_name.clone(),
                                            call_line: call_span.start_line,
                                            call_col: call_span.start_col,
                                            gate_line,
                                            gate_col,
                                        },
                                    );
                                }
                            }

                            let mut tool_sink_id: Option<String> = None;
                            for (arg_span, arg_ty) in arg_types {
                                let origins = self
                                    .trace
                                    .as_ref()
                                    .map(|t| t.get_expr_origins(arg_span))
                                    .unwrap_or_default();
                                if !origins.is_empty() {
                                    if let Some(t) = self.trace.as_mut() {
                                        let sink_id = match &tool_sink_id {
                                            Some(existing) => existing.clone(),
                                            None => {
                                                let created = t.add_node(
                                                    "tool_sink",
                                                    format!(
                                                        "{}.{} (@{})",
                                                        tool_name,
                                                        fn_name,
                                                        tool_fn.tier.as_str()
                                                    ),
                                                    tool_info.decl.mcp_url.clone(),
                                                    method_name,
                                                    call_span,
                                                );
                                                tool_sink_id = Some(created.clone());
                                                created
                                            }
                                        };
                                        let is_priv = matches!(
                                            tool_fn.tier,
                                            RiskTier::Write | RiskTier::Destructive
                                        );
                                        for src in origins {
                                            let src_kind = t.node_kind(&src);
                                            if arg_ty.is_secret && src_kind == Some("secret") {
                                                t.add_edge(
                                                    &src,
                                                    &sink_id,
                                                    "blocked_edge",
                                                    "secret leak",
                                                    method_name,
                                                    Some(ERR_LAW5_SECRET_TOOL),
                                                    arg_span,
                                                );
                                            } else if (arg_ty.is_untrusted
                                                || arg_ty.has_tainted_prompt_fields)
                                                && is_priv
                                            {
                                                let is_llm = arg_ty.from_llm_prompt
                                                    || arg_ty.has_tainted_prompt_fields;
                                                let diag_code = if is_llm {
                                                    ERR_LAW4_LLM_TAINT_LAUNDERING
                                                } else {
                                                    ERR_LAW4_UNTRUSTED_SINK
                                                };
                                                let edge_label = if is_llm {
                                                    "LLM taint blocked"
                                                } else {
                                                    "untrusted blocked"
                                                };
                                                t.add_edge(
                                                    &src,
                                                    &sink_id,
                                                    "blocked_edge",
                                                    edge_label,
                                                    method_name,
                                                    Some(diag_code),
                                                    arg_span,
                                                );
                                            } else if src_kind == Some("sanitized") {
                                                t.add_edge(
                                                    &src,
                                                    &sink_id,
                                                    "sanitized_flow",
                                                    "verified clean",
                                                    method_name,
                                                    None,
                                                    arg_span,
                                                );
                                            } else {
                                                t.add_edge(
                                                    &src,
                                                    &sink_id,
                                                    "taint_flow",
                                                    format!("@{} allowed", tool_fn.tier.as_str()),
                                                    method_name,
                                                    None,
                                                    arg_span,
                                                );
                                            }
                                        }
                                    }
                                }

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

                                // Law 4: Untrusted<T> and tainted LLM prompt outputs cannot touch @write/@destructive without sanitize(...)
                                if (arg_ty.is_untrusted || arg_ty.has_tainted_prompt_fields)
                                    && matches!(tool_fn.tier, RiskTier::Write | RiskTier::Destructive)
                                {
                                    if arg_ty.from_llm_prompt || arg_ty.has_tainted_prompt_fields {
                                        self.diagnostics.push(
                                            Diagnostic::error(
                                                ERR_LAW4_LLM_TAINT_LAUNDERING,
                                                format!(
                                                    "Law 4 (LLM Taint Laundering): value derived from a `prompt` that read `Untrusted<T>` cannot be passed to `@{}` tool `{}.{}` without `sanitize(...)`",
                                                    tool_fn.tier.as_str(),
                                                    tool_name,
                                                    fn_name
                                                ),
                                                self.file,
                                                arg_span,
                                            )
                                            .with_hint("pass non-boolean LLM outputs through `sanitize(...)` before passing to privileged tools"),
                                        );
                                    } else {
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
                            }

                            // Law 4 (v0.2.0): All non-void external MCP tool returns default to Untrusted<T>
                            // without double-wrapping if already declared as Untrusted<T>.
                            let mut ret = tool_fn
                                .return_type
                                .as_ref()
                                .map(|t| self.resolve_type_readonly(t))
                                .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                            if !matches!(ret.base, BaseType::Void) {
                                ret.is_untrusted = true;
                                if let Some(t) = self.trace.as_mut() {
                                    let detail = match &tool_fn.return_type {
                                        Some(TypeExpr::Untrusted(_, _)) => {
                                            tool_fn
                                                .return_type
                                                .as_ref()
                                                .map(Self::format_type_expr)
                                                .unwrap_or_else(|| "Untrusted<any>".to_string())
                                        }
                                        Some(other) => {
                                            format!(
                                                "Untrusted<{}> (MCP default)",
                                                Self::format_type_expr(other)
                                            )
                                        }
                                        None => "Untrusted<any> (MCP default)".to_string(),
                                    };
                                    let nid = t.add_node(
                                        "untrusted",
                                        format!("{}.{}()", tool_name, fn_name),
                                        detail,
                                        method_name,
                                        call_span,
                                    );
                                    t.mcp_return_nodes.insert(nid.clone());
                                    t.set_expr_origins(call_span, vec![nid]);
                                }
                            }
                            return ret;
                        }
                    }
                }
            }
        }

        // Reject unknown method/function calls and propagate qualifiers from callee and args.
        let callee_ty = self.check_expr(
            method_name,
            callee,
            scopes,
            flow,
            allowed_tools,
            agent_methods,
            None,
            proof_builder,
        );
        let mut arg_tys = Vec::with_capacity(args.len());
        for a in args {
            arg_tys.push(self.check_expr(
                method_name,
                a,
                scopes,
                flow,
                allowed_tools,
                agent_methods,
                None,
                proof_builder,
            ));
        }

        match callee {
            Expr::FieldAccess { field, .. } => {
                self.diagnostics.push(Diagnostic::error(
                    ERR_UNDEFINED,
                    format!(
                        "unknown method call `.{}` (only declared tool functions, agent methods, `sanitize`, and `log` may be called)",
                        field
                    ),
                    self.file,
                    call_span,
                ));
            }
            Expr::Ident(name, _) => {
                if Self::lookup_var(scopes, name).is_some() {
                    self.diagnostics.push(Diagnostic::error(
                        ERR_UNDEFINED,
                        format!("cannot call local variable `{}` as a function", name),
                        self.file,
                        call_span,
                    ));
                }
            }
            _ => {
                self.diagnostics.push(Diagnostic::error(
                    ERR_UNDEFINED,
                    "non-callable expression in function call",
                    self.file,
                    call_span,
                ));
            }
        }

        let mut out = SecurityType {
            base: BaseType::Any,
            is_untrusted: callee_ty.is_untrusted || callee_ty.has_tainted_prompt_fields,
            is_secret: callee_ty.is_secret,
            has_tainted_prompt_fields: callee_ty.has_tainted_prompt_fields,
            from_llm_prompt: callee_ty.from_llm_prompt || callee_ty.has_tainted_prompt_fields,
        };
        for aty in arg_tys {
            out.is_untrusted |= aty.is_untrusted || aty.has_tainted_prompt_fields;
            out.is_secret |= aty.is_secret;
            out.has_tainted_prompt_fields |= aty.has_tainted_prompt_fields;
            out.from_llm_prompt |= aty.from_llm_prompt || aty.has_tainted_prompt_fields;
        }
        out
    }

    fn is_builtin_validator_name(name: &str) -> bool {
        matches!(
            name,
            "strip_tags"
                | "non_empty_text"
                | "alphanumeric_id"
                | "reject_homoglyphs"
                | "positive_int"
                | "non_negative_int"
                | "finite_float"
        )
    }

    fn resolve_builtin_validator(name: &str, input_base: &BaseType) -> Result<BaseType, &'static str> {
        match name {
            "strip_tags" | "non_empty_text" | "alphanumeric_id" | "reject_homoglyphs" => {
                if matches!(input_base, BaseType::String) {
                    Ok(BaseType::String)
                } else {
                    Err("requires `string` input")
                }
            }
            "positive_int" | "non_negative_int" => {
                if matches!(input_base, BaseType::Int | BaseType::String) {
                    Ok(BaseType::Int)
                } else {
                    Err("requires `int` or `string` input")
                }
            }
            "finite_float" => {
                if matches!(input_base, BaseType::Float | BaseType::Int | BaseType::String) {
                    Ok(BaseType::Float)
                } else {
                    Err("requires `float`, `int`, or `string` input")
                }
            }
            _ => Err("is not a known built-in validator"),
        }
    }

    fn check_helper_purity(
        &self,
        helper_name: &str,
        require_sanitization: bool,
        agent_methods: &HashMap<String, FnDecl>,
        visiting: &mut HashSet<String>,
        pure_cache: &mut HashSet<String>,
        sanitizer_cache: &mut HashSet<String>,
    ) -> Result<(), String> {
        if require_sanitization {
            if sanitizer_cache.contains(helper_name) {
                return Ok(());
            }
        } else if pure_cache.contains(helper_name) {
            return Ok(());
        }
        if !visiting.insert(helper_name.to_string()) {
            return Err(format!(
                "contains a recursive or cyclic call involving `{}`",
                helper_name
            ));
        }

        let res = (|| -> Result<(), String> {
            let helper = agent_methods.get(helper_name).ok_or_else(|| {
                format!("unknown helper `{}`", helper_name)
            })?;

            if require_sanitization && helper.params.len() != 1 {
                return Err(format!(
                    "sanitizer helper `{}` must accept exactly 1 parameter, found {}",
                    helper_name,
                    helper.params.len()
                ));
            }

            let mut scopes: Vec<HashMap<String, SecurityType>> = vec![HashMap::new()];
            for param in &helper.params {
                let mut pty = self.resolve_type_readonly(&param.ty);
                if pty.is_secret {
                    return Err(format!(
                        "`{}` accepts a `Secret<T>` parameter",
                        helper_name
                    ));
                }
                if require_sanitization {
                    pty.is_untrusted = true;
                }
                if let Some(root) = scopes.first_mut() {
                    root.insert(param.name.clone(), pty);
                }
            }

            if let Some(ret) = &helper.return_type {
                let rty = self.resolve_type_readonly(ret);
                if rty.is_secret {
                    return Err(format!(
                        "`{}` returns a `Secret<T>` value",
                        helper_name
                    ));
                }
            }

            let mut flow = PurityFlow {
                validated: false,
                always_returns: false,
            };
            self.check_purity_block(
                &helper.body,
                &mut scopes,
                &mut flow,
                require_sanitization,
                agent_methods,
                visiting,
                pure_cache,
                sanitizer_cache,
            )?;
            if require_sanitization && !flow.always_returns {
                return Err(format!(
                    "sanitizer helper `{}` must return a validated value on every control-flow path",
                    helper_name
                ));
            }
            Ok(())
        })();

        visiting.remove(helper_name);
        if res.is_ok() {
            pure_cache.insert(helper_name.to_string());
            if require_sanitization {
                sanitizer_cache.insert(helper_name.to_string());
            }
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn check_purity_block(
        &self,
        block: &Block,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut PurityFlow,
        require_sanitization: bool,
        agent_methods: &HashMap<String, FnDecl>,
        visiting: &mut HashSet<String>,
        pure_cache: &mut HashSet<String>,
        sanitizer_cache: &mut HashSet<String>,
    ) -> Result<(), String> {
        scopes.push(HashMap::new());
        let mut res = Ok(());
        for stmt in &block.stmts {
            if let Err(e) = self.check_purity_stmt(
                stmt,
                scopes,
                flow,
                require_sanitization,
                agent_methods,
                visiting,
                pure_cache,
                sanitizer_cache,
            ) {
                res = Err(e);
                break;
            }
        }
        scopes.pop();
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn check_purity_stmt(
        &self,
        stmt: &Stmt,
        scopes: &mut Vec<HashMap<String, SecurityType>>,
        flow: &mut PurityFlow,
        require_sanitization: bool,
        agent_methods: &HashMap<String, FnDecl>,
        visiting: &mut HashSet<String>,
        pure_cache: &mut HashSet<String>,
        sanitizer_cache: &mut HashSet<String>,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Let { name, ty, value, .. } => {
                let annotated = ty.as_ref().map(|t| self.resolve_type_readonly(t));
                if let Some(ann) = &annotated {
                    if ann.is_secret {
                        return Err("`Secret<T>` bindings are not allowed inside a sanitizer helper".to_string());
                    }
                }
                let val_ty = self.check_purity_expr(
                    value,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                if val_ty.is_secret {
                    return Err("`Secret<T>` values are not allowed inside a sanitizer helper".to_string());
                }
                let final_ty = match annotated {
                    Some(ann) => SecurityType {
                        base: ann.base,
                        is_untrusted: ann.is_untrusted || val_ty.is_untrusted,
                        is_secret: ann.is_secret || val_ty.is_secret,
                        has_tainted_prompt_fields: ann.has_tainted_prompt_fields
                            || val_ty.has_tainted_prompt_fields,
                        from_llm_prompt: ann.from_llm_prompt || val_ty.from_llm_prompt,
                    },
                    None => val_ty,
                };
                if let Some(curr) = scopes.last_mut() {
                    curr.insert(name.clone(), final_ty);
                }
                Ok(())
            }
            Stmt::If {
                condition,
                then_branch,
                else_branch,
                ..
            } => {
                let cond_ty = self.check_purity_expr(
                    condition,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                if cond_ty.is_secret {
                    return Err("branching on `Secret<T>` is not allowed inside a sanitizer helper".to_string());
                }
                let mut then_flow = *flow;
                self.check_purity_block(
                    then_branch,
                    scopes,
                    &mut then_flow,
                    require_sanitization,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                let mut else_flow = PurityFlow {
                    validated: flow.validated,
                    always_returns: false,
                };
                if let Some(else_blk) = else_branch {
                    self.check_purity_block(
                        else_blk,
                        scopes,
                        &mut else_flow,
                        require_sanitization,
                        agent_methods,
                        visiting,
                        pure_cache,
                        sanitizer_cache,
                    )?;
                }
                if then_flow.always_returns && else_flow.always_returns {
                    flow.always_returns = true;
                    flow.validated = then_flow.validated && else_flow.validated;
                } else if then_flow.always_returns {
                    flow.validated = else_flow.validated;
                } else if else_flow.always_returns {
                    flow.validated = then_flow.validated;
                } else {
                    flow.validated = then_flow.validated && else_flow.validated;
                }
                Ok(())
            }
            Stmt::RequireHuman { .. } => {
                Err("`require_human` is not allowed inside a sanitizer helper".to_string())
            }
            Stmt::Return { value, .. } => {
                match value {
                    Some(expr) => {
                        let ret_ty = self.check_purity_expr(
                            expr,
                            scopes,
                            flow,
                            agent_methods,
                            visiting,
                            pure_cache,
                            sanitizer_cache,
                        )?;
                        if ret_ty.is_secret {
                            return Err("returning `Secret<T>` is not allowed inside a sanitizer helper".to_string());
                        }
                        if require_sanitization {
                            if ret_ty.is_untrusted {
                                return Err("returns unsanitized input without passing it through a built-in validator or verified sanitizer helper".to_string());
                            }
                            if !flow.validated {
                                return Err("must invoke at least one built-in validator or verified sanitizer helper on its input parameter along every return path".to_string());
                            }
                        }
                    }
                    None => {
                        if require_sanitization {
                            return Err("sanitizer helper must return a validated value".to_string());
                        }
                    }
                }
                flow.always_returns = true;
                Ok(())
            }
            Stmt::ExprStmt { expr, .. } => {
                let _ = self.check_purity_expr(
                    expr,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                Ok(())
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn check_purity_expr(
        &self,
        expr: &Expr,
        scopes: &[HashMap<String, SecurityType>],
        flow: &mut PurityFlow,
        agent_methods: &HashMap<String, FnDecl>,
        visiting: &mut HashSet<String>,
        pure_cache: &mut HashSet<String>,
        sanitizer_cache: &mut HashSet<String>,
    ) -> Result<SecurityType, String> {
        match expr {
            Expr::Int(_, _) => Ok(SecurityType::trusted(BaseType::Int)),
            Expr::Float(_, _) => Ok(SecurityType::trusted(BaseType::Float)),
            Expr::Bool(_, _) => Ok(SecurityType::trusted(BaseType::Bool)),
            Expr::Ident(name, _) => match Self::lookup_var(scopes, name) {
                Some(ty) => {
                    if ty.is_secret {
                        return Err(format!("reading `Secret<T>` identifier `{}` is not allowed", name));
                    }
                    Ok(ty)
                }
                None => Err(format!("undefined identifier `{}` inside sanitizer helper", name)),
            },
            Expr::StringTemplate { parts, .. } => {
                let mut is_untrusted = false;
                for part in parts {
                    if let TemplatePart::Expr(inner) = part {
                        let inner_ty = self.check_purity_expr(
                            inner,
                            scopes,
                            flow,
                            agent_methods,
                            visiting,
                            pure_cache,
                            sanitizer_cache,
                        )?;
                        if inner_ty.is_secret {
                            return Err("interpolating `Secret<T>` in string template is not allowed inside a sanitizer helper".to_string());
                        }
                        is_untrusted |= inner_ty.is_untrusted;
                    }
                }
                Ok(SecurityType {
                    base: BaseType::String,
                    is_untrusted,
                    is_secret: false,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                })
            }
            Expr::Prompt { .. } => {
                Err("`prompt` is not allowed inside a sanitizer helper".to_string())
            }
            Expr::FieldAccess { object, field, .. } => {
                let obj_ty = self.check_purity_expr(
                    object,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                if obj_ty.is_secret {
                    return Err("reading fields on `Secret<T>` is not allowed inside a sanitizer helper".to_string());
                }
                if let BaseType::Schema(schema_name) = &obj_ty.base {
                    if let Some(info) = self.schemas.get(schema_name) {
                        if let Some(field_ty) = info.fields.get(field) {
                            if field_ty.is_secret {
                                return Err(format!(
                                    "reading `Secret<T>` field `{}.{}` is not allowed inside a sanitizer helper",
                                    schema_name, field
                                ));
                            }
                            let mut resolved = field_ty.clone();
                            resolved.is_untrusted |= obj_ty.is_untrusted;
                            return Ok(resolved);
                        }
                    }
                }
                Ok(SecurityType {
                    base: BaseType::Any,
                    is_untrusted: obj_ty.is_untrusted,
                    is_secret: false,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                })
            }
            Expr::Unary { expr: inner, .. } => self.check_purity_expr(
                inner,
                scopes,
                flow,
                agent_methods,
                visiting,
                pure_cache,
                sanitizer_cache,
            ),
            Expr::Binary { left, op, right, .. } => {
                let l_ty = self.check_purity_expr(
                    left,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                let r_ty = self.check_purity_expr(
                    right,
                    scopes,
                    flow,
                    agent_methods,
                    visiting,
                    pure_cache,
                    sanitizer_cache,
                )?;
                if l_ty.is_secret || r_ty.is_secret {
                    return Err("`Secret<T>` operands are not allowed inside a sanitizer helper".to_string());
                }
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
                Ok(SecurityType {
                    base,
                    is_untrusted: l_ty.is_untrusted || r_ty.is_untrusted,
                    is_secret: false,
                    has_tainted_prompt_fields: false,
                    from_llm_prompt: false,
                })
            }
            Expr::Call { callee, args, .. } => match callee.as_ref() {
                Expr::Ident(called_name, _) => {
                    if called_name == "log" {
                        return Err("`log(...)` is not allowed inside a sanitizer helper".to_string());
                    }
                    if called_name == "sanitize" {
                        if args.len() != 2 {
                            return Err("nested `sanitize(...)` inside a sanitizer helper must have 2 arguments".to_string());
                        }
                        let Some(first_arg) = args.first() else {
                            return Err("missing first argument to `sanitize(...)`".to_string());
                        };
                        let Some(second_arg) = args.get(1) else {
                            return Err("missing second argument to `sanitize(...)`".to_string());
                        };
                        let first_ty = self.check_purity_expr(
                            first_arg,
                            scopes,
                            flow,
                            agent_methods,
                            visiting,
                            pure_cache,
                            sanitizer_cache,
                        )?;
                        if first_ty.is_secret {
                            return Err("`Secret<T>` cannot be sanitized inside a sanitizer helper".to_string());
                        }
                        let Expr::Ident(vname, _) = second_arg else {
                            return Err("nested `sanitize(...)` requires a validator name".to_string());
                        };
                        if Self::lookup_var(scopes, vname).is_some() {
                            return Err(format!("local variable `{}` cannot be used as a validator", vname));
                        }
                        if Self::is_builtin_validator_name(vname) {
                            let out_base = Self::resolve_builtin_validator(vname, &first_ty.base)
                                .map_err(|req| format!("built-in validator `{}` {}", vname, req))?;
                            if first_ty.is_untrusted {
                                flow.validated = true;
                            }
                            return Ok(SecurityType::trusted(out_base));
                        }
                        if let Some(nested_helper) = agent_methods.get(vname) {
                            if nested_helper.params.len() != 1 {
                                return Err(format!("sanitizer helper `{}` must accept 1 parameter", vname));
                            }
                            let Some(p) = nested_helper.params.first() else {
                                return Err(format!("sanitizer helper `{}` must accept 1 parameter", vname));
                            };
                            let pty = self.resolve_type_readonly(&p.ty);
                            if pty.is_secret || pty.base != first_ty.base {
                                return Err(format!("sanitizer helper `{}` parameter type mismatch", vname));
                            }
                            let rty = nested_helper
                                .return_type
                                .as_ref()
                                .map(|t| self.resolve_type_readonly(t))
                                .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                            if matches!(rty.base, BaseType::Void) || rty.is_untrusted || rty.is_secret {
                                return Err(format!("sanitizer helper `{}` must return a non-void trusted value", vname));
                            }
                            self.check_helper_purity(
                                vname,
                                true,
                                agent_methods,
                                visiting,
                                pure_cache,
                                sanitizer_cache,
                            )?;
                            if first_ty.is_untrusted {
                                flow.validated = true;
                            }
                            return Ok(SecurityType::trusted(rty.base));
                        }
                        return Err(format!("unknown validator `{}` inside sanitizer helper", vname));
                    }

                    if Self::lookup_var(scopes, called_name).is_some() {
                        return Err(format!("local identifier `{}` is not a pure helper function", called_name));
                    }

                    if let Some(target_helper) = agent_methods.get(called_name) {
                        let mut any_untrusted = false;
                        for a in args {
                            let aty = self.check_purity_expr(
                                a,
                                scopes,
                                flow,
                                agent_methods,
                                visiting,
                                pure_cache,
                                sanitizer_cache,
                            )?;
                            if aty.is_secret {
                                return Err("passing `Secret<T>` to a helper is not allowed inside a sanitizer helper".to_string());
                            }
                            any_untrusted |= aty.is_untrusted;
                        }
                        let rty = target_helper
                            .return_type
                            .as_ref()
                            .map(|t| self.resolve_type_readonly(t))
                            .unwrap_or_else(|| SecurityType::trusted(BaseType::Void));
                        if rty.is_secret {
                            return Err(format!("helper `{}` returns `Secret<T>`", called_name));
                        }
                        if any_untrusted && target_helper.params.len() == 1 && args.len() == 1 {
                            if self
                                .check_helper_purity(
                                    called_name,
                                    true,
                                    agent_methods,
                                    visiting,
                                    pure_cache,
                                    sanitizer_cache,
                                )
                                .is_ok()
                            {
                                flow.validated = true;
                                return Ok(SecurityType::trusted(rty.base));
                            }
                        }
                        self.check_helper_purity(
                            called_name,
                            false,
                            agent_methods,
                            visiting,
                            pure_cache,
                            sanitizer_cache,
                        )?;
                        return Ok(SecurityType {
                            base: rty.base,
                            is_untrusted: rty.is_untrusted || any_untrusted,
                            is_secret: false,
                            has_tainted_prompt_fields: false,
                            from_llm_prompt: false,
                        });
                    }

                    Err(format!("non-pure function call `{}` is not allowed inside a sanitizer helper", called_name))
                }
                Expr::FieldAccess { object, field, .. } => {
                    if let Expr::Ident(tool_name, _) = object.as_ref() {
                        if self.tools.contains_key(tool_name) {
                            return Err(format!(
                                "tool call `{}.{}` is not allowed inside a sanitizer helper",
                                tool_name, field
                            ));
                        }
                    }
                    Err(format!(
                        "method or tool call `.{}` is not allowed inside a sanitizer helper",
                        field
                    ))
                }
                _ => Err("arbitrary call expressions are not allowed inside a sanitizer helper".to_string()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inspect_taint_graph_source;

    #[test]
    fn inspect_taint_graph_highlights_e401_and_extracts_budget_even_on_error() {
        let src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(ticket_id: string, note: string) -> bool
}

agent TicketWriter(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 6

    fn save_note(ticket_id: string, msg: Untrusted<string>) -> bool {
        return crm.update_note(ticket_id, msg)
    }
}
"#;
        let report = inspect_taint_graph_source("playground.rk", src);
        assert!(!report.ok);
        assert!(report.diagnostics.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK));
        assert!(report.nodes.iter().any(|n| n.kind == "untrusted" && n.label == "msg"));
        assert!(report.nodes.iter().any(|n| n.kind == "tool_sink" && n.label.contains("crm.update_note")));
        assert!(report.edges.iter().any(|e| {
            e.kind == "blocked_edge" && e.diagnostic_code.as_deref() == Some(ERR_LAW4_UNTRUSTED_SINK)
        }));
        assert_eq!(report.ast_summary.agents.len(), 1);
        let budget = report.ast_summary.agents[0]
            .budget
            .as_ref()
            .expect("budget should be extracted even when E401 fails");
        assert!(budget.valid);
        assert_eq!(budget.max_cost, Some(0.05));
        assert_eq!(budget.max_steps, Some(6));
    }

    #[test]
    fn inspect_taint_graph_shows_green_sanitized_path_after_fix() {
        let src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(ticket_id: string, note: string) -> bool
}

agent TicketWriter(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 6

    fn save_note(ticket_id: string, msg: Untrusted<string>) -> bool {
        let clean = sanitize(msg, strip_tags)
        return crm.update_note(ticket_id, clean)
    }
}
"#;
        let report = inspect_taint_graph_source("playground.rk", src);
        assert!(report.ok);
        assert!(report.diagnostics.is_empty());
        assert!(report.nodes.iter().any(|n| n.kind == "sanitized"));
        assert!(!report.edges.iter().any(|e| e.kind == "blocked_edge"));
        assert!(report.edges.iter().filter(|e| e.kind == "sanitized_flow").count() >= 2);
    }

    #[test]
    fn inspect_taint_graph_traces_llm_taint_laundering_and_secret_leaks() {
        let llm_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(id: string, note: string) -> bool
}

schema Draft {
    summary: string
}

agent DraftAgent(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 4

    fn run(id: string, msg: Untrusted<string>) -> bool {
        let draft: Draft = prompt """
            Summarize: {msg}
        """
        return crm.update_note(id, draft.summary)
    }
}
"#;
        let llm_report = inspect_taint_graph_source("llm.rk", llm_src);
        assert!(!llm_report.ok);
        assert!(llm_report.nodes.iter().any(|n| n.kind == "prompt_sink"));
        assert!(llm_report.edges.iter().any(|e| {
            e.kind == "blocked_edge" && e.diagnostic_code.as_deref() == Some(ERR_LAW4_LLM_TAINT_LAUNDERING)
        }));

        let sec_src = r#"
agent Leaker(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn leak(api_key: Secret<string>) -> string {
        return prompt """
            Key: {api_key}
        """
    }
}
"#;
        let sec_report = inspect_taint_graph_source("sec.rk", sec_src);
        assert!(!sec_report.ok);
        assert!(sec_report.nodes.iter().any(|n| n.kind == "secret"));
        assert!(sec_report.nodes.iter().any(|n| n.kind == "prompt_sink"));
        assert!(sec_report.edges.iter().any(|e| {
            e.kind == "blocked_edge" && e.diagnostic_code.as_deref() == Some(ERR_LAW5_SECRET_PROMPT)
        }));
    }
}
