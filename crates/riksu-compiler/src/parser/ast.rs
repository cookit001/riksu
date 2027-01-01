use crate::diagnostics::Span;

#[derive(Debug, Clone, PartialEq)]
pub struct Program {
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Item {
    Tool(ToolDecl),
    Schema(SchemaDecl),
    Agent(AgentDecl),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskTier {
    Read,
    Write,
    Destructive,
}

impl RiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            RiskTier::Read => "read",
            RiskTier::Write => "write",
            RiskTier::Destructive => "destructive",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolDecl {
    pub name: String,
    pub mcp_url: String,
    pub functions: Vec<ToolFnDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolFnDecl {
    pub tier: RiskTier,
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<TypeExpr>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SchemaDecl {
    pub name: String,
    pub fields: Vec<SchemaField>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SchemaField {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteTier {
    pub tier: String,
    pub model: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RouteSpec {
    pub tiers: Vec<RouteTier>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AgentDecl {
    pub name: String,
    pub config: Vec<NamedArg>,
    pub route: Option<RouteSpec>,
    pub uses: Option<Vec<ToolRef>>,
    pub budget: Option<BudgetSpec>,
    pub methods: Vec<FnDecl>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NamedArg {
    pub name: String,
    pub value: Expr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ToolRef {
    pub tool: String,
    pub function: String,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BudgetSpec {
    pub max_cost: Option<f64>,
    pub max_steps: Option<u64>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct FnDecl {
    pub name: String,
    pub params: Vec<Param>,
    pub return_type: Option<TypeExpr>,
    pub body: Block,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    pub name: String,
    pub ty: TypeExpr,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ConstraintValue {
    Int(i64, Span),
    Float(f64, Span),
    String(String, Span),
    Bool(bool, Span),
    Other(Span),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TypeConstraint {
    pub key: String,
    pub key_span: Span,
    pub value: ConstraintValue,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum EnumVariant {
    String(String, Span),
    Invalid(Span),
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConstrainedType {
    pub base: String,
    pub constraints: Vec<TypeConstraint>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EnumType {
    pub variants: Vec<EnumVariant>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum TypeExpr {
    Named(String, Span),
    Constrained(Box<ConstrainedType>),
    Enum(Box<EnumType>),
    Untrusted(Box<TypeExpr>, Span),
    Secret(Box<TypeExpr>, Span),
    List(Box<TypeExpr>, Span),
}

impl TypeExpr {
    pub fn span(&self) -> Span {
        match self {
            TypeExpr::Named(_, s)
            | TypeExpr::Untrusted(_, s)
            | TypeExpr::Secret(_, s)
            | TypeExpr::List(_, s) => *s,
            TypeExpr::Constrained(c) => c.span,
            TypeExpr::Enum(e) => e.span,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub stmts: Vec<Stmt>,
    pub span: Span,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Let {
        name: String,
        ty: Option<TypeExpr>,
        value: Expr,
        span: Span,
    },
    If {
        condition: Expr,
        then_branch: Block,
        else_branch: Option<Block>,
        span: Span,
    },
    RequireHuman {
        message: Expr,
        span: Span,
    },
    Return {
        value: Option<Expr>,
        span: Span,
    },
    ExprStmt {
        expr: Expr,
        span: Span,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum TemplatePart {
    Literal(String, Span),
    Expr(Expr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Neq,
    Lt,
    Lte,
    Gt,
    Gte,
    And,
    Or,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    StringTemplate {
        parts: Vec<TemplatePart>,
        is_triple: bool,
        span: Span,
    },
    Int(i64, Span),
    Float(f64, Span),
    Bool(bool, Span),
    Ident(String, Span),
    FieldAccess {
        object: Box<Expr>,
        field: String,
        span: Span,
    },
    Call {
        callee: Box<Expr>,
        args: Vec<Expr>,
        span: Span,
    },
    Prompt {
        parts: Vec<TemplatePart>,
        span: Span,
    },
    Unary {
        op: UnaryOp,
        expr: Box<Expr>,
        span: Span,
    },
    Binary {
        left: Box<Expr>,
        op: BinaryOp,
        right: Box<Expr>,
        span: Span,
    },
}

impl Expr {
    pub fn span(&self) -> Span {
        match self {
            Expr::StringTemplate { span, .. }
            | Expr::Int(_, span)
            | Expr::Float(_, span)
            | Expr::Bool(_, span)
            | Expr::Ident(_, span)
            | Expr::FieldAccess { span, .. }
            | Expr::Call { span, .. }
            | Expr::Prompt { span, .. }
            | Expr::Unary { span, .. }
            | Expr::Binary { span, .. } => *span,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::TypeExpr;

    #[test]
    fn type_expr_size_is_bounded() {
        let size = std::mem::size_of::<TypeExpr>();
        #[cfg(target_pointer_width = "64")]
        assert!(
            size <= 64,
            "TypeExpr grew beyond 64 bytes on 64-bit target (got {} bytes)",
            size
        );
        #[cfg(target_pointer_width = "32")]
        assert!(
            size <= 32,
            "TypeExpr grew beyond 32 bytes on 32-bit target (got {} bytes)",
            size
        );
    }
}
