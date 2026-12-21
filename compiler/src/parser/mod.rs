pub mod ast;

use crate::diagnostics::{Diagnostic, Span, ERR_PARSER};
use crate::lexer::{self, RawTemplateSegment, Token, TokenKind};
use ast::{
    AgentDecl, BinaryOp, Block, BudgetSpec, ConstrainedType, ConstraintValue, EnumType,
    EnumVariant, Expr, FnDecl, Item, NamedArg, Param, Program, RiskTier, RouteSpec, RouteTier,
    SchemaDecl, SchemaField, Stmt, TemplatePart, ToolDecl, ToolFnDecl, ToolRef, TypeConstraint,
    TypeExpr, UnaryOp,
};

const MAX_RECURSION_DEPTH: usize = 128;

pub fn parse(file: &str, tokens: Vec<Token>) -> Result<Program, Vec<Diagnostic>> {
    let mut parser = Parser::new(file, tokens);
    parser.parse_program()
}

struct Parser<'a> {
    file: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(file: &'a str, tokens: Vec<Token>) -> Self {
        Self::new_with_depth(file, tokens, 0)
    }

    fn new_with_depth(file: &'a str, tokens: Vec<Token>, depth: usize) -> Self {
        Self {
            file,
            tokens,
            pos: 0,
            depth,
        }
    }

    fn enter_recursion(&mut self, span: Span) -> Result<(), Diagnostic> {
        if self.depth >= MAX_RECURSION_DEPTH {
            return Err(Diagnostic::error(
                ERR_PARSER,
                format!("maximum nesting depth ({}) exceeded", MAX_RECURSION_DEPTH),
                self.file,
                span,
            ));
        }
        self.depth += 1;
        Ok(())
    }

    fn current(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn peek_kind(&self) -> Option<&TokenKind> {
        self.current().map(|t| &t.kind)
    }

    fn current_span(&self) -> Span {
        if let Some(tok) = self.current() {
            tok.span
        } else if let Some(last) = self.tokens.last() {
            last.span
        } else {
            Span::point(1, 1)
        }
    }

    fn at_eof(&self) -> bool {
        matches!(self.peek_kind(), Some(TokenKind::Eof) | None)
    }

    fn advance(&mut self) -> Option<&Token> {
        if self.pos < self.tokens.len() {
            let tok = self.tokens.get(self.pos);
            self.pos += 1;
            tok
        } else {
            None
        }
    }

    fn check(&self, kind: &TokenKind) -> bool {
        self.peek_kind() == Some(kind)
    }

    fn match_kind(&mut self, kind: &TokenKind) -> bool {
        if self.check(kind) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, kind: &TokenKind, expected_desc: &str) -> Result<Span, Diagnostic> {
        let span = self.current_span();
        if self.check(kind) {
            self.advance();
            Ok(span)
        } else {
            Err(Diagnostic::error(
                ERR_PARSER,
                format!("expected {}", expected_desc),
                self.file,
                span,
            ))
        }
    }

    fn expect_ident(&mut self, context: &str) -> Result<(String, Span), Diagnostic> {
        let span = self.current_span();
        match self.peek_kind().cloned() {
            Some(TokenKind::Ident(name)) => {
                self.advance();
                Ok((name, span))
            }
            _ => Err(Diagnostic::error(
                ERR_PARSER,
                format!("expected identifier {}", context),
                self.file,
                span,
            )),
        }
    }

    fn parse_program(&mut self) -> Result<Program, Vec<Diagnostic>> {
        let mut items = Vec::new();
        let mut errors = Vec::new();

        while !self.at_eof() {
            match self.parse_item() {
                Ok(item) => items.push(item),
                Err(err) => {
                    errors.push(err);
                    self.synchronize_top_level();
                }
            }
        }

        if errors.is_empty() {
            Ok(Program { items })
        } else {
            Err(errors)
        }
    }

    fn synchronize_top_level(&mut self) {
        self.advance();
        while !self.at_eof() {
            if matches!(
                self.peek_kind(),
                Some(TokenKind::Tool) | Some(TokenKind::Schema) | Some(TokenKind::Agent)
            ) {
                break;
            }
            self.advance();
        }
    }

    fn parse_item(&mut self) -> Result<Item, Diagnostic> {
        let span = self.current_span();
        match self.peek_kind() {
            Some(TokenKind::Tool) => Ok(Item::Tool(self.parse_tool()?)),
            Some(TokenKind::Schema) => Ok(Item::Schema(self.parse_schema()?)),
            Some(TokenKind::Agent) => Ok(Item::Agent(self.parse_agent()?)),
            _ => Err(Diagnostic::error(
                ERR_PARSER,
                "expected top-level `tool`, `schema`, or `agent` declaration",
                self.file,
                span,
            )),
        }
    }

    fn parse_tool(&mut self) -> Result<ToolDecl, Diagnostic> {
        let start_span = self.expect(&TokenKind::Tool, "`tool`")?;
        let (name, _) = self.expect_ident("for tool name")?;
        self.expect(&TokenKind::From, "`from` after tool name")?;
        self.expect(&TokenKind::Mcp, "`mcp` after `from`")?;
        self.expect(&TokenKind::LParen, "`(` after `mcp`")?;
        let mcp_url = self.expect_plain_string("MCP endpoint URL")?;
        self.expect(&TokenKind::RParen, "`)` after MCP URL")?;
        self.expect(&TokenKind::LBrace, "`{` to open tool block")?;

        let mut functions = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RBrace) {
            functions.push(self.parse_tool_fn()?);
            self.match_kind(&TokenKind::Semi);
        }

        let end_span = self.expect(&TokenKind::RBrace, "`}` to close tool block")?;
        Ok(ToolDecl {
            name,
            mcp_url,
            functions,
            span: start_span.merge(end_span),
        })
    }

    fn parse_tool_fn(&mut self) -> Result<ToolFnDecl, Diagnostic> {
        let start_span = self.current_span();
        let tier = match self.peek_kind() {
            Some(TokenKind::AtRead) => {
                self.advance();
                RiskTier::Read
            }
            Some(TokenKind::AtWrite) => {
                self.advance();
                RiskTier::Write
            }
            Some(TokenKind::AtDestructive) => {
                self.advance();
                RiskTier::Destructive
            }
            _ => {
                return Err(Diagnostic::error(
                    ERR_PARSER,
                    "expected risk tier annotation (`@read`, `@write`, or `@destructive`) before tool function",
                    self.file,
                    start_span,
                ));
            }
        };

        self.expect(&TokenKind::Fn, "`fn` after risk tier annotation")?;
        let (name, _) = self.expect_ident("for tool function name")?;
        self.expect(&TokenKind::LParen, "`(` after tool function name")?;
        let params = self.parse_param_list()?;
        let mut end_span = self.expect(&TokenKind::RParen, "`)` after parameter list")?;

        let return_type = if self.match_kind(&TokenKind::Arrow) {
            let ty = self.parse_type_expr()?;
            end_span = ty.span();
            Some(ty)
        } else {
            None
        };

        Ok(ToolFnDecl {
            tier,
            name,
            params,
            return_type,
            span: start_span.merge(end_span),
        })
    }

    fn parse_schema(&mut self) -> Result<SchemaDecl, Diagnostic> {
        let start_span = self.expect(&TokenKind::Schema, "`schema`")?;
        let (name, _) = self.expect_ident("for schema name")?;
        self.expect(&TokenKind::LBrace, "`{` to open schema block")?;

        let mut fields = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RBrace) {
            let (field_name, field_span) = self.expect_ident("for schema field name")?;
            self.expect(&TokenKind::Colon, "`:` after schema field name")?;
            let ty = self.parse_type_expr()?;
            let merged = field_span.merge(ty.span());
            fields.push(SchemaField {
                name: field_name,
                ty,
                span: merged,
            });
            self.match_kind(&TokenKind::Comma);
            self.match_kind(&TokenKind::Semi);
        }

        let end_span = self.expect(&TokenKind::RBrace, "`}` to close schema block")?;
        Ok(SchemaDecl {
            name,
            fields,
            span: start_span.merge(end_span),
        })
    }

    fn parse_agent(&mut self) -> Result<AgentDecl, Diagnostic> {
        let start_span = self.expect(&TokenKind::Agent, "`agent`")?;
        let (name, _) = self.expect_ident("for agent name")?;

        let mut config = Vec::new();
        if self.match_kind(&TokenKind::LParen) {
            while !self.at_eof() && !self.check(&TokenKind::RParen) {
                let (key, key_span) = self.expect_ident("for agent configuration key")?;
                self.expect(&TokenKind::Colon, "`:` after agent configuration key")?;
                let value = self.parse_expr()?;
                let arg_span = key_span.merge(value.span());
                config.push(NamedArg {
                    name: key,
                    value,
                    span: arg_span,
                });
                if !self.match_kind(&TokenKind::Comma) {
                    break;
                }
            }
            self.expect(&TokenKind::RParen, "`)` after agent configuration")?;
        }

        self.expect(&TokenKind::LBrace, "`{` to open agent block")?;

        let mut route: Option<RouteSpec> = None;
        let mut uses: Option<Vec<ToolRef>> = None;
        let mut budget: Option<BudgetSpec> = None;
        let mut methods: Vec<FnDecl> = Vec::new();

        while !self.at_eof() && !self.check(&TokenKind::RBrace) {
            match self.peek_kind() {
                Some(TokenKind::Ident(kw)) if kw == "route" => {
                    if route.is_some() {
                        return Err(Diagnostic::error(
                            ERR_PARSER,
                            "duplicate `route` clause in agent block",
                            self.file,
                            self.current_span(),
                        ));
                    }
                    route = Some(self.parse_route_clause()?);
                    self.match_kind(&TokenKind::Semi);
                }
                Some(TokenKind::Uses) => {
                    if uses.is_some() {
                        return Err(Diagnostic::error(
                            ERR_PARSER,
                            "duplicate `uses` clause in agent block",
                            self.file,
                            self.current_span(),
                        ));
                    }
                    uses = Some(self.parse_uses_clause()?);
                    self.match_kind(&TokenKind::Semi);
                }
                Some(TokenKind::Budget) => {
                    if budget.is_some() {
                        return Err(Diagnostic::error(
                            ERR_PARSER,
                            "duplicate `budget` clause in agent block",
                            self.file,
                            self.current_span(),
                        ));
                    }
                    budget = Some(self.parse_budget_clause()?);
                    self.match_kind(&TokenKind::Semi);
                }
                Some(TokenKind::Fn) => {
                    methods.push(self.parse_fn_decl()?);
                }
                _ => {
                    return Err(Diagnostic::error(
                        ERR_PARSER,
                        "expected `route`, `uses`, `budget`, or `fn` inside agent block",
                        self.file,
                        self.current_span(),
                    ));
                }
            }
        }

        let end_span = self.expect(&TokenKind::RBrace, "`}` to close agent block")?;
        Ok(AgentDecl {
            name,
            config,
            route,
            uses,
            budget,
            methods,
            span: start_span.merge(end_span),
        })
    }

    fn parse_route_clause(&mut self) -> Result<RouteSpec, Diagnostic> {
        let (_, start_span) = self.expect_ident("`route`")?;
        self.expect(&TokenKind::Colon, "`:` after `route`")?;
        self.expect(&TokenKind::LBracket, "`[` after `route:`")?;
        let mut tiers = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RBracket) {
            let (tier, tier_span) = self.expect_ident("for route tier (`local`, `cloud`, or `frontier`)")?;
            self.expect(&TokenKind::LParen, "`(` after route tier")?;
            let model = self.expect_plain_string("route model name")?;
            let end_paren = self.expect(&TokenKind::RParen, "`)` after route model name")?;
            tiers.push(RouteTier {
                tier,
                model,
                span: tier_span.merge(end_paren),
            });
            if !self.match_kind(&TokenKind::Comma) {
                break;
            }
        }
        let end_span = self.expect(&TokenKind::RBracket, "`]` to close `route` list")?;
        Ok(RouteSpec {
            tiers,
            span: start_span.merge(end_span),
        })
    }

    fn parse_uses_clause(&mut self) -> Result<Vec<ToolRef>, Diagnostic> {
        self.expect(&TokenKind::Uses, "`uses`")?;
        self.expect(&TokenKind::LBracket, "`[` after `uses`")?;
        let mut refs = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RBracket) {
            let (tool, tool_span) = self.expect_ident("for tool namespace in `uses`")?;
            self.expect(&TokenKind::Dot, "`.` between tool and function name")?;
            let (function, fn_span) = self.expect_ident("for tool function name in `uses`")?;
            refs.push(ToolRef {
                tool,
                function,
                span: tool_span.merge(fn_span),
            });
            if !self.match_kind(&TokenKind::Comma) {
                break;
            }
        }
        self.expect(&TokenKind::RBracket, "`]` to close `uses` list")?;
        Ok(refs)
    }

    fn parse_budget_clause(&mut self) -> Result<BudgetSpec, Diagnostic> {
        let start_span = self.expect(&TokenKind::Budget, "`budget`")?;
        let mut max_cost: Option<f64> = None;
        let mut max_steps: Option<u64> = None;
        let mut end_span;

        loop {
            let (key, key_span) = self.expect_ident("for budget field (`max_cost` or `max_steps`)")?;
            self.expect(&TokenKind::Colon, "`:` after budget field")?;

            match key.as_str() {
                "max_cost" => {
                    let (val, val_span) = self.parse_signed_float("`max_cost`")?;
                    max_cost = Some(val);
                    end_span = val_span;
                }
                "max_steps" => {
                    let (val, val_span) = self.parse_budget_steps()?;
                    max_steps = Some(val);
                    end_span = val_span;
                }
                other => {
                    return Err(Diagnostic::error(
                        ERR_PARSER,
                        format!("unknown budget parameter `{}`", other),
                        self.file,
                        key_span,
                    )
                    .with_hint("expected `max_cost` or `max_steps`"));
                }
            }

            if !self.match_kind(&TokenKind::Comma) {
                break;
            }
        }

        Ok(BudgetSpec {
            max_cost,
            max_steps,
            span: start_span.merge(end_span),
        })
    }

    fn parse_signed_float(&mut self, field_name: &str) -> Result<(f64, Span), Diagnostic> {
        let neg = self.match_kind(&TokenKind::Minus);
        let span = self.current_span();
        let val = match self.peek_kind().cloned() {
            Some(TokenKind::FloatLit(f)) => {
                self.advance();
                f
            }
            Some(TokenKind::IntLit(i)) => {
                self.advance();
                i as f64
            }
            _ => {
                return Err(Diagnostic::error(
                    ERR_PARSER,
                    format!("expected numeric literal for {}", field_name),
                    self.file,
                    span,
                ));
            }
        };
        Ok((if neg { -val } else { val }, span))
    }

    fn parse_budget_steps(&mut self) -> Result<(u64, Span), Diagnostic> {
        let neg = self.match_kind(&TokenKind::Minus);
        let span = self.current_span();
        match self.peek_kind().cloned() {
            Some(TokenKind::IntLit(i)) => {
                self.advance();
                if neg || i < 0 {
                    Ok((0, span))
                } else {
                    Ok((i as u64, span))
                }
            }
            _ => Err(Diagnostic::error(
                ERR_PARSER,
                "expected integer literal for `max_steps`",
                self.file,
                span,
            )),
        }
    }

    fn parse_fn_decl(&mut self) -> Result<FnDecl, Diagnostic> {
        let start_span = self.expect(&TokenKind::Fn, "`fn`")?;
        let (name, _) = self.expect_ident("for function name")?;
        self.expect(&TokenKind::LParen, "`(` after function name")?;
        let params = self.parse_param_list()?;
        self.expect(&TokenKind::RParen, "`)` after parameters")?;

        let return_type = if self.match_kind(&TokenKind::Arrow) {
            Some(self.parse_type_expr()?)
        } else {
            None
        };

        let body = self.parse_block()?;
        let end_span = body.span;
        Ok(FnDecl {
            name,
            params,
            return_type,
            body,
            span: start_span.merge(end_span),
        })
    }

    fn parse_param_list(&mut self) -> Result<Vec<Param>, Diagnostic> {
        let mut params = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RParen) {
            let (name, name_span) = self.expect_ident("for parameter name")?;
            self.expect(&TokenKind::Colon, "`:` after parameter name")?;
            let ty = self.parse_type_expr()?;
            let merged = name_span.merge(ty.span());
            params.push(Param {
                name,
                ty,
                span: merged,
            });
            if !self.match_kind(&TokenKind::Comma) {
                break;
            }
        }
        Ok(params)
    }

    fn parse_type_expr(&mut self) -> Result<TypeExpr, Diagnostic> {
        let span = self.current_span();
        self.enter_recursion(span)?;
        let res = self.parse_type_expr_inner();
        self.depth -= 1;
        res
    }

    fn parse_type_expr_inner(&mut self) -> Result<TypeExpr, Diagnostic> {
        let (name, start_span) = self.expect_ident("for type name")?;
        match name.as_str() {
            "Untrusted" => {
                self.expect(&TokenKind::LAngle, "`<` after `Untrusted`")?;
                let inner = self.parse_type_expr()?;
                let end_span = self.expect(&TokenKind::RAngle, "`>` to close `Untrusted<...>`")?;
                Ok(TypeExpr::Untrusted(
                    Box::new(inner),
                    start_span.merge(end_span),
                ))
            }
            "Secret" => {
                self.expect(&TokenKind::LAngle, "`<` after `Secret`")?;
                let inner = self.parse_type_expr()?;
                let end_span = self.expect(&TokenKind::RAngle, "`>` to close `Secret<...>`")?;
                Ok(TypeExpr::Secret(
                    Box::new(inner),
                    start_span.merge(end_span),
                ))
            }
            "List" => {
                self.expect(&TokenKind::LAngle, "`<` after `List`")?;
                let inner = self.parse_type_expr()?;
                let end_span = self.expect(&TokenKind::RAngle, "`>` to close `List<...>`")?;
                Ok(TypeExpr::List(Box::new(inner), start_span.merge(end_span)))
            }
            "enum" => {
                self.expect(&TokenKind::LParen, "`(` after `enum`")?;
                let mut variants = Vec::new();
                while !self.at_eof() && !self.check(&TokenKind::RParen) {
                    let var_span = self.current_span();
                    match self.peek_kind().cloned() {
                        Some(TokenKind::StringTemplate(raw_parts, _)) => {
                            self.advance();
                            let mut buf = String::new();
                            for seg in raw_parts {
                                match seg {
                                    RawTemplateSegment::Literal(t, _) => buf.push_str(&t),
                                    RawTemplateSegment::Interpolation(_, interp_span) => {
                                        return Err(Diagnostic::error(
                                            ERR_PARSER,
                                            "interpolations are not allowed in enum variant literals",
                                            self.file,
                                            interp_span,
                                        ));
                                    }
                                }
                            }
                            variants.push(EnumVariant::String(buf, var_span));
                        }
                        Some(TokenKind::Comma) | Some(TokenKind::RParen) | None => break,
                        _ => {
                            let mut end_sp = var_span;
                            if self.match_kind(&TokenKind::Minus) {
                                if !self.at_eof()
                                    && !self.check(&TokenKind::RParen)
                                    && !self.check(&TokenKind::Comma)
                                {
                                    end_sp = self.current_span();
                                    self.advance();
                                }
                            } else {
                                self.advance();
                            }
                            variants.push(EnumVariant::Invalid(var_span.merge(end_sp)));
                        }
                    }
                    if !self.match_kind(&TokenKind::Comma) {
                        break;
                    }
                }
                let end_span = self.expect(&TokenKind::RParen, "`)` to close `enum(...)`")?;
                Ok(TypeExpr::Enum(Box::new(EnumType {
                    variants,
                    span: start_span.merge(end_span),
                })))
            }
            _ => {
                if self.match_kind(&TokenKind::LParen) {
                    let mut constraints = Vec::new();
                    while !self.at_eof() && !self.check(&TokenKind::RParen) {
                        let (key, key_span) = self.expect_ident("for type constraint key")?;
                        self.expect(&TokenKind::Colon, "`:` after constraint key")?;
                        let is_pattern = key == "pattern";
                        let (value, val_span) = self.parse_constraint_value(is_pattern)?;
                        constraints.push(TypeConstraint {
                            key,
                            key_span,
                            value,
                            span: key_span.merge(val_span),
                        });
                        if !self.match_kind(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let end_span =
                        self.expect(&TokenKind::RParen, "`)` to close type constraints")?;
                    Ok(TypeExpr::Constrained(Box::new(ConstrainedType {
                        base: name,
                        constraints,
                        span: start_span.merge(end_span),
                    })))
                } else {
                    Ok(TypeExpr::Named(name, start_span))
                }
            }
        }
    }

    fn parse_constraint_value(
        &mut self,
        is_pattern: bool,
    ) -> Result<(ConstraintValue, Span), Diagnostic> {
        let start_span = self.current_span();
        let neg = self.match_kind(&TokenKind::Minus);
        let tok_span = self.current_span();
        let merged = start_span.merge(tok_span);

        match self.peek_kind().cloned() {
            Some(TokenKind::IntLit(i)) => {
                self.advance();
                let val = if neg {
                    i.checked_neg().ok_or_else(|| {
                        Diagnostic::error(
                            ERR_PARSER,
                            format!("integer literal `-{}` overflows i64 range", i),
                            self.file,
                            merged,
                        )
                    })?
                } else {
                    i
                };
                Ok((ConstraintValue::Int(val, merged), merged))
            }
            Some(TokenKind::FloatLit(f)) => {
                self.advance();
                let val = if neg { -f } else { f };
                Ok((ConstraintValue::Float(val, merged), merged))
            }
            Some(TokenKind::Ident(ref s)) if s == "NaN" || s == "nan" => {
                self.advance();
                Ok((ConstraintValue::Float(f64::NAN, merged), merged))
            }
            Some(TokenKind::Ident(ref s))
                if s == "Infinity" || s == "infinity" || s == "inf" || s == "Inf" =>
            {
                self.advance();
                let val = if neg {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                };
                Ok((ConstraintValue::Float(val, merged), merged))
            }
            _ if neg => Ok((ConstraintValue::Other(start_span), start_span)),
            Some(TokenKind::StringTemplate(raw_parts, _)) => {
                self.advance();
                let mut buf = String::new();
                for seg in raw_parts {
                    match seg {
                        RawTemplateSegment::Literal(t, _) => buf.push_str(&t),
                        RawTemplateSegment::Interpolation(raw, interp_span) => {
                            if is_pattern {
                                buf.push('{');
                                buf.push_str(&raw);
                                buf.push('}');
                            } else {
                                return Err(Diagnostic::error(
                                    ERR_PARSER,
                                    "interpolations are not allowed in type constraint string literals",
                                    self.file,
                                    interp_span,
                                ));
                            }
                        }
                    }
                }
                Ok((ConstraintValue::String(buf, tok_span), tok_span))
            }
            Some(TokenKind::True) => {
                self.advance();
                Ok((ConstraintValue::Bool(true, tok_span), tok_span))
            }
            Some(TokenKind::False) => {
                self.advance();
                Ok((ConstraintValue::Bool(false, tok_span), tok_span))
            }
            Some(TokenKind::RParen) | Some(TokenKind::Comma) | Some(TokenKind::Eof) | None => {
                Err(Diagnostic::error(
                    ERR_PARSER,
                    "expected constraint value literal",
                    self.file,
                    tok_span,
                ))
            }
            _ => {
                self.advance();
                Ok((ConstraintValue::Other(tok_span), tok_span))
            }
        }
    }

    fn parse_block(&mut self) -> Result<Block, Diagnostic> {
        let span = self.current_span();
        self.enter_recursion(span)?;
        let res = self.parse_block_inner();
        self.depth -= 1;
        res
    }

    fn parse_block_inner(&mut self) -> Result<Block, Diagnostic> {
        let start_span = self.expect(&TokenKind::LBrace, "`{` to start block")?;
        let mut stmts = Vec::new();
        while !self.at_eof() && !self.check(&TokenKind::RBrace) {
            stmts.push(self.parse_stmt()?);
            self.match_kind(&TokenKind::Semi);
        }
        let end_span = self.expect(&TokenKind::RBrace, "`}` to close block")?;
        Ok(Block {
            stmts,
            span: start_span.merge(end_span),
        })
    }

    fn parse_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        match self.peek_kind() {
            Some(TokenKind::Let) => self.parse_let_stmt(),
            Some(TokenKind::If) => self.parse_if_stmt(),
            Some(TokenKind::RequireHuman) => self.parse_require_human_stmt(),
            Some(TokenKind::Return) => self.parse_return_stmt(),
            _ => {
                let expr = self.parse_expr()?;
                let span = expr.span();
                Ok(Stmt::ExprStmt { expr, span })
            }
        }
    }

    fn parse_let_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start_span = self.expect(&TokenKind::Let, "`let`")?;
        let (name, _) = self.expect_ident("for variable name after `let`")?;
        let ty = if self.match_kind(&TokenKind::Colon) {
            Some(self.parse_type_expr()?)
        } else {
            None
        };
        self.expect(&TokenKind::Eq, "`=` in `let` binding")?;
        let value = self.parse_expr()?;
        let end_span = value.span();
        Ok(Stmt::Let {
            name,
            ty,
            value,
            span: start_span.merge(end_span),
        })
    }

    fn parse_if_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let span = self.current_span();
        self.enter_recursion(span)?;
        let res = self.parse_if_stmt_inner();
        self.depth -= 1;
        res
    }

    fn parse_if_stmt_inner(&mut self) -> Result<Stmt, Diagnostic> {
        let start_span = self.expect(&TokenKind::If, "`if`")?;
        let condition = self.parse_expr()?;
        let then_branch = self.parse_block()?;
        let mut end_span = then_branch.span;

        let else_branch = if self.match_kind(&TokenKind::Else) {
            if self.check(&TokenKind::If) {
                let nested_if = self.parse_if_stmt()?;
                let nested_span = match &nested_if {
                    Stmt::If { span, .. } => *span,
                    _ => end_span,
                };
                end_span = nested_span;
                Some(Block {
                    stmts: vec![nested_if],
                    span: nested_span,
                })
            } else {
                let blk = self.parse_block()?;
                end_span = blk.span;
                Some(blk)
            }
        } else {
            None
        };

        Ok(Stmt::If {
            condition,
            then_branch,
            else_branch,
            span: start_span.merge(end_span),
        })
    }

    fn parse_require_human_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start_span = self.expect(&TokenKind::RequireHuman, "`require_human`")?;
        self.expect(&TokenKind::LParen, "`(` after `require_human`")?;
        let message = self.parse_expr()?;
        let end_span = self.expect(&TokenKind::RParen, "`)` after `require_human` message")?;
        Ok(Stmt::RequireHuman {
            message,
            span: start_span.merge(end_span),
        })
    }

    fn parse_return_stmt(&mut self) -> Result<Stmt, Diagnostic> {
        let start_span = self.expect(&TokenKind::Return, "`return`")?;
        if self.check(&TokenKind::RBrace) || self.check(&TokenKind::Semi) {
            return Ok(Stmt::Return {
                value: None,
                span: start_span,
            });
        }
        let value = self.parse_expr()?;
        let end_span = value.span();
        Ok(Stmt::Return {
            value: Some(value),
            span: start_span.merge(end_span),
        })
    }

    fn parse_expr(&mut self) -> Result<Expr, Diagnostic> {
        let span = self.current_span();
        self.enter_recursion(span)?;
        let res = self.parse_binary(1);
        self.depth -= 1;
        res
    }

    fn peek_binary_op(&self) -> Option<(BinaryOp, u8)> {
        match self.peek_kind() {
            Some(TokenKind::OrOr) => Some((BinaryOp::Or, 1)),
            Some(TokenKind::AndAnd) => Some((BinaryOp::And, 2)),
            Some(TokenKind::EqEq) => Some((BinaryOp::Eq, 3)),
            Some(TokenKind::BangEq) => Some((BinaryOp::Neq, 3)),
            Some(TokenKind::LAngle) => Some((BinaryOp::Lt, 4)),
            Some(TokenKind::LtEq) => Some((BinaryOp::Lte, 4)),
            Some(TokenKind::RAngle) => Some((BinaryOp::Gt, 4)),
            Some(TokenKind::GtEq) => Some((BinaryOp::Gte, 4)),
            Some(TokenKind::Plus) => Some((BinaryOp::Add, 5)),
            Some(TokenKind::Minus) => Some((BinaryOp::Sub, 5)),
            Some(TokenKind::Star) => Some((BinaryOp::Mul, 6)),
            Some(TokenKind::Slash) => Some((BinaryOp::Div, 6)),
            _ => None,
        }
    }

    fn parse_binary(&mut self, min_prec: u8) -> Result<Expr, Diagnostic> {
        let mut left = self.parse_unary()?;
        let mut added: usize = 0;
        let res = (|| {
            while let Some((op, prec)) = self.peek_binary_op() {
                if prec < min_prec {
                    break;
                }
                let op_span = self.current_span();
                self.enter_recursion(op_span)?;
                added += 1;
                self.advance();
                let right = self.parse_binary(prec + 1)?;
                let span = left.span().merge(right.span());
                left = Expr::Binary {
                    left: Box::new(left),
                    op,
                    right: Box::new(right),
                    span,
                };
            }
            Ok(left)
        })();
        self.depth = self.depth.saturating_sub(added);
        res
    }

    fn parse_unary(&mut self) -> Result<Expr, Diagnostic> {
        let mut ops: Vec<(UnaryOp, Span)> = Vec::new();
        loop {
            let op_span = self.current_span();
            let op = if self.match_kind(&TokenKind::Bang) {
                UnaryOp::Not
            } else if self.match_kind(&TokenKind::Minus) {
                UnaryOp::Neg
            } else {
                break;
            };
            if self.depth + ops.len() >= MAX_RECURSION_DEPTH {
                return Err(Diagnostic::error(
                    ERR_PARSER,
                    format!("maximum nesting depth ({}) exceeded", MAX_RECURSION_DEPTH),
                    self.file,
                    op_span,
                ));
            }
            ops.push((op, op_span));
        }

        let mut expr = self.parse_postfix()?;
        for (op, op_span) in ops.into_iter().rev() {
            let span = op_span.merge(expr.span());
            expr = Expr::Unary {
                op,
                expr: Box::new(expr),
                span,
            };
        }
        Ok(expr)
    }

    fn parse_postfix(&mut self) -> Result<Expr, Diagnostic> {
        let mut expr = self.parse_primary()?;
        let mut added: usize = 0;
        let res = (|| {
            loop {
                if self.check(&TokenKind::Dot) {
                    let dot_span = self.current_span();
                    self.enter_recursion(dot_span)?;
                    added += 1;
                    self.advance();
                    let (field, field_span) = self.expect_ident("for field or method name after `.`")?;
                    let span = expr.span().merge(field_span);
                    expr = Expr::FieldAccess {
                        object: Box::new(expr),
                        field,
                        span,
                    };
                } else if self.check(&TokenKind::LParen) {
                    let paren_span = self.current_span();
                    self.enter_recursion(paren_span)?;
                    added += 1;
                    self.advance();
                    let mut args = Vec::new();
                    while !self.at_eof() && !self.check(&TokenKind::RParen) {
                        args.push(self.parse_expr()?);
                        if !self.match_kind(&TokenKind::Comma) {
                            break;
                        }
                    }
                    let end_span = self.expect(&TokenKind::RParen, "`)` after call arguments")?;
                    let span = expr.span().merge(end_span);
                    expr = Expr::Call {
                        callee: Box::new(expr),
                        args,
                        span,
                    };
                } else {
                    break;
                }
            }
            Ok(expr)
        })();
        self.depth = self.depth.saturating_sub(added);
        res
    }

    fn parse_primary(&mut self) -> Result<Expr, Diagnostic> {
        let span = self.current_span();
        match self.peek_kind().cloned() {
            Some(TokenKind::Prompt) => {
                self.advance();
                let str_span = self.current_span();
                match self.peek_kind().cloned() {
                    Some(TokenKind::StringTemplate(raw_parts, _)) => {
                        self.advance();
                        let parts = self.compile_template_parts(raw_parts)?;
                        Ok(Expr::Prompt {
                            parts,
                            span: span.merge(str_span),
                        })
                    }
                    _ => Err(Diagnostic::error(
                        ERR_PARSER,
                        "expected string literal (`\"...\"` or `\"\"\"...\"\"\"`) after `prompt`",
                        self.file,
                        str_span,
                    )),
                }
            }
            Some(TokenKind::StringTemplate(raw_parts, is_triple)) => {
                self.advance();
                let parts = self.compile_template_parts(raw_parts)?;
                Ok(Expr::StringTemplate {
                    parts,
                    is_triple,
                    span,
                })
            }
            Some(TokenKind::IntLit(v)) => {
                self.advance();
                Ok(Expr::Int(v, span))
            }
            Some(TokenKind::FloatLit(v)) => {
                self.advance();
                Ok(Expr::Float(v, span))
            }
            Some(TokenKind::True) => {
                self.advance();
                Ok(Expr::Bool(true, span))
            }
            Some(TokenKind::False) => {
                self.advance();
                Ok(Expr::Bool(false, span))
            }
            Some(TokenKind::Ident(name)) => {
                self.advance();
                Ok(Expr::Ident(name, span))
            }
            Some(TokenKind::LParen) => {
                self.advance();
                let inner = self.parse_expr()?;
                self.expect(&TokenKind::RParen, "`)` after parenthesized expression")?;
                Ok(inner)
            }
            _ => Err(Diagnostic::error(
                ERR_PARSER,
                "expected expression",
                self.file,
                span,
            )),
        }
    }

    fn compile_template_parts(
        &self,
        raw_parts: Vec<RawTemplateSegment>,
    ) -> Result<Vec<TemplatePart>, Diagnostic> {
        let mut out = Vec::new();
        for seg in raw_parts {
            match seg {
                RawTemplateSegment::Literal(text, span) => {
                    out.push(TemplatePart::Literal(text, span));
                }
                RawTemplateSegment::Interpolation(src, span) => {
                    let sub_tokens =
                        lexer::lex_with_offset(self.file, &src, span.start_line, span.start_col)
                            .map_err(|mut errs| {
                                errs.drain(..).next().unwrap_or_else(|| {
                                    Diagnostic::error(
                                        ERR_PARSER,
                                        "invalid interpolation expression",
                                        self.file,
                                        span,
                                    )
                                })
                            })?;
                    let mut sub_parser = Parser::new_with_depth(self.file, sub_tokens, self.depth);
                    let expr = sub_parser.parse_expr()?;
                    if !sub_parser.at_eof() {
                        return Err(Diagnostic::error(
                            ERR_PARSER,
                            "unexpected trailing tokens inside string interpolation `{...}`",
                            self.file,
                            sub_parser.current_span(),
                        ));
                    }
                    out.push(TemplatePart::Expr(expr));
                }
            }
        }
        Ok(out)
    }

    fn expect_plain_string(&mut self, context: &str) -> Result<String, Diagnostic> {
        let span = self.current_span();
        match self.peek_kind().cloned() {
            Some(TokenKind::StringTemplate(raw_parts, _)) => {
                self.advance();
                let mut buf = String::new();
                for seg in raw_parts {
                    match seg {
                        RawTemplateSegment::Literal(text, _) => buf.push_str(&text),
                        RawTemplateSegment::Interpolation(_, interp_span) => {
                            return Err(Diagnostic::error(
                                ERR_PARSER,
                                format!("interpolations are not allowed in {}", context),
                                self.file,
                                interp_span,
                            ));
                        }
                    }
                }
                Ok(buf)
            }
            _ => Err(Diagnostic::error(
                ERR_PARSER,
                format!("expected string literal for {}", context),
                self.file,
                span,
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lexer;

    #[test]
    fn parses_canonical_support_agent() {
        let src = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund_charge(id: string) -> bool
}

schema RefundDecision {
    approved: bool
    reason: string
}

agent SupportAgent(model: "fast") {
    uses [stripe.get_invoice, stripe.refund_charge]
    budget max_cost: 0.05, max_steps: 6

    fn handle_refund(invoice_id: string, msg: Untrusted<string>) -> RefundDecision {
        let inv = stripe.get_invoice(invoice_id)

        let decision: RefundDecision = prompt """
            Evaluate refund for invoice {inv.id}.
            Customer message: {msg}
        """

        if decision.approved {
            require_human("Approve refund for {invoice_id}?")
            stripe.refund_charge(invoice_id)
        }

        return decision
    }
}
"#;
        let tokens = lexer::lex("support.rk", src);
        assert!(tokens.is_ok());
        if let Ok(toks) = tokens {
            let parsed = parse("support.rk", toks);
            assert!(parsed.is_ok());
            if let Ok(prog) = parsed {
                assert_eq!(prog.items.len(), 3);
            }
        }
    }
}
