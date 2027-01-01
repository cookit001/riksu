use crate::diagnostics::{Diagnostic, Span, ERR_LEXER};

#[derive(Debug, Clone, PartialEq)]
pub enum RawTemplateSegment {
    Literal(String, Span),
    Interpolation(String, Span),
}

#[derive(Debug, Clone, PartialEq)]
pub enum TokenKind {
    // Keywords
    Tool,
    From,
    Mcp,
    Fn,
    Schema,
    Agent,
    Uses,
    Budget,
    Let,
    If,
    Else,
    Return,
    Prompt,
    RequireHuman,
    True,
    False,

    // Risk annotations
    AtRead,
    AtWrite,
    AtDestructive,

    // Identifiers and literals
    Ident(String),
    IntLit(i64),
    FloatLit(f64),
    StringTemplate(Vec<RawTemplateSegment>, bool),

    // Punctuation and operators
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Colon,
    Comma,
    Dot,
    Arrow,
    Eq,
    EqEq,
    BangEq,
    LtEq,
    GtEq,
    Plus,
    Minus,
    Star,
    Slash,
    AndAnd,
    OrOr,
    Bang,
    Semi,

    Eof,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

struct Scanner<'a> {
    file: &'a str,
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> Scanner<'a> {
    fn new(file: &'a str, source: &str, start_line: usize, start_col: usize) -> Self {
        let clean = source.strip_prefix('\u{FEFF}').unwrap_or(source);
        Self {
            file,
            chars: clean.chars().collect(),
            pos: 0,
            line: start_line.max(1),
            col: start_col.max(1),
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn peek_n(&self, offset: usize) -> Option<char> {
        self.chars.get(self.pos + offset).copied()
    }

    fn advance(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        if ch == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(ch)
    }

    fn skip_whitespace_and_comments(&mut self) -> Result<(), Diagnostic> {
        loop {
            while let Some(ch) = self.peek() {
                if ch.is_whitespace() {
                    self.advance();
                } else {
                    break;
                }
            }

            if self.peek() == Some('/') && self.peek_n(1) == Some('/') {
                while let Some(ch) = self.peek() {
                    if ch == '\n' {
                        break;
                    }
                    self.advance();
                }
                continue;
            }

            if self.peek() == Some('/') && self.peek_n(1) == Some('*') {
                let start_line = self.line;
                let start_col = self.col;
                self.advance();
                self.advance();
                let mut closed = false;
                while let Some(ch) = self.peek() {
                    if ch == '*' && self.peek_n(1) == Some('/') {
                        self.advance();
                        self.advance();
                        closed = true;
                        break;
                    }
                    self.advance();
                }
                if !closed {
                    return Err(Diagnostic::error(
                        ERR_LEXER,
                        "unterminated block comment",
                        self.file,
                        Span::point(start_line, start_col),
                    ));
                }
                continue;
            }

            break;
        }
        Ok(())
    }

    fn lex_escape(&mut self, start_line: usize, start_col: usize) -> Result<char, Diagnostic> {
        let esc = match self.advance() {
            Some(c) => c,
            None => {
                return Err(Diagnostic::error(
                    ERR_LEXER,
                    "unterminated escape sequence in string literal",
                    self.file,
                    Span::point(start_line, start_col),
                ));
            }
        };
        match esc {
            'n' => Ok('\n'),
            'r' => Ok('\r'),
            't' => Ok('\t'),
            '\\' => Ok('\\'),
            '"' => Ok('"'),
            '{' => Ok('{'),
            '}' => Ok('}'),
            other => Err(Diagnostic::error(
                ERR_LEXER,
                format!("unsupported escape sequence '\\{}'", other),
                self.file,
                Span::point(start_line, start_col),
            )),
        }
    }

    fn lex_string_template(&mut self) -> Result<Token, Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        let is_triple = self.peek() == Some('"')
            && self.peek_n(1) == Some('"')
            && self.peek_n(2) == Some('"');

        if is_triple {
            self.advance();
            self.advance();
            self.advance();
        } else {
            self.advance();
        }

        let mut segments: Vec<RawTemplateSegment> = Vec::new();
        let mut lit_buf = String::new();
        let mut lit_start_line = self.line;
        let mut lit_start_col = self.col;

        loop {
            if is_triple {
                if self.peek() == Some('"')
                    && self.peek_n(1) == Some('"')
                    && self.peek_n(2) == Some('"')
                {
                    let end_line = self.line;
                    let end_col = self.col + 2;
                    self.advance();
                    self.advance();
                    self.advance();
                    if !lit_buf.is_empty() {
                        segments.push(RawTemplateSegment::Literal(
                            lit_buf,
                            Span::new(lit_start_line, lit_start_col, end_line, end_col),
                        ));
                    }
                    return Ok(Token {
                        kind: TokenKind::StringTemplate(segments, true),
                        span: Span::new(start_line, start_col, end_line, end_col),
                    });
                }
            } else if self.peek() == Some('"') {
                let end_line = self.line;
                let end_col = self.col;
                self.advance();
                if !lit_buf.is_empty() {
                    segments.push(RawTemplateSegment::Literal(
                        lit_buf,
                        Span::new(lit_start_line, lit_start_col, end_line, end_col),
                    ));
                }
                return Ok(Token {
                    kind: TokenKind::StringTemplate(segments, false),
                    span: Span::new(start_line, start_col, end_line, end_col),
                });
            }

            let ch = match self.peek() {
                Some(c) => c,
                None => {
                    return Err(Diagnostic::error(
                        ERR_LEXER,
                        if is_triple {
                            "unterminated triple-quoted string literal"
                        } else {
                            "unterminated string literal"
                        },
                        self.file,
                        Span::point(start_line, start_col),
                    ));
                }
            };

            if ch == '\0' {
                let err_line = self.line;
                let err_col = self.col;
                self.advance();
                return Err(Diagnostic::error(
                    ERR_LEXER,
                    "forbidden NUL (U+0000) character in string literal",
                    self.file,
                    Span::point(err_line, err_col),
                ));
            }

            if !is_triple && ch == '\n' {
                return Err(Diagnostic::error(
                    ERR_LEXER,
                    "newline in single-quoted string literal (use \"\"\"...\"\"\" for multiline prompts)",
                    self.file,
                    Span::point(self.line, self.col),
                ));
            }

            if ch == '\\' {
                let esc_line = self.line;
                let esc_col = self.col;
                self.advance();
                let resolved = self.lex_escape(esc_line, esc_col)?;
                lit_buf.push(resolved);
                continue;
            }

            if ch == '{' {
                if !lit_buf.is_empty() {
                    let lit_end_line = self.line;
                    let lit_end_col = self.col.saturating_sub(1).max(1);
                    segments.push(RawTemplateSegment::Literal(
                        std::mem::take(&mut lit_buf),
                        Span::new(lit_start_line, lit_start_col, lit_end_line, lit_end_col),
                    ));
                }
                let brace_line = self.line;
                let brace_col = self.col;
                self.advance(); // consume '{'
                let expr_start_line = self.line;
                let expr_start_col = self.col;
                let mut expr_buf = String::new();
                let mut depth: usize = 1;
                let mut in_inner_str = false;

                while let Some(c) = self.peek() {
                    if in_inner_str {
                        if c == '\\' {
                            expr_buf.push(c);
                            self.advance();
                            if let Some(next_c) = self.peek() {
                                expr_buf.push(next_c);
                                self.advance();
                            }
                            continue;
                        }
                        if c == '"' {
                            in_inner_str = false;
                        }
                        expr_buf.push(c);
                        self.advance();
                        continue;
                    }

                    if c == '"' {
                        in_inner_str = true;
                        expr_buf.push(c);
                        self.advance();
                        continue;
                    }
                    if c == '{' {
                        depth += 1;
                        expr_buf.push(c);
                        self.advance();
                        continue;
                    }
                    if c == '}' {
                        depth -= 1;
                        if depth == 0 {
                            let expr_end_line = self.line;
                            let expr_end_col = self.col.saturating_sub(1).max(expr_start_col);
                            self.advance(); // consume '}'
                            if expr_buf.trim().is_empty() {
                                return Err(Diagnostic::error(
                                    ERR_LEXER,
                                    "empty interpolation `{}` in string template",
                                    self.file,
                                    Span::point(brace_line, brace_col),
                                ));
                            }
                            segments.push(RawTemplateSegment::Interpolation(
                                expr_buf,
                                Span::new(
                                    expr_start_line,
                                    expr_start_col,
                                    expr_end_line,
                                    expr_end_col,
                                ),
                            ));
                            lit_start_line = self.line;
                            lit_start_col = self.col;
                            break;
                        }
                        expr_buf.push(c);
                        self.advance();
                        continue;
                    }

                    expr_buf.push(c);
                    self.advance();
                }

                if depth != 0 {
                    return Err(Diagnostic::error(
                        ERR_LEXER,
                        "unterminated `{...}` interpolation in string literal",
                        self.file,
                        Span::point(brace_line, brace_col),
                    ));
                }
                continue;
            }

            if ch == '\r' && self.peek_n(1) == Some('\n') {
                self.advance();
                continue;
            }

            lit_buf.push(ch);
            self.advance();
        }
    }

    fn lex_number(&mut self) -> Result<Token, Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        let mut raw = String::new();
        let mut is_float = false;

        while let Some(ch) = self.peek() {
            if ch.is_ascii_digit() {
                raw.push(ch);
                self.advance();
            } else if ch == '.'
                && !is_float
                && self.peek_n(1).map(|c| c.is_ascii_digit()).unwrap_or(false)
            {
                is_float = true;
                raw.push(ch);
                self.advance();
            } else {
                break;
            }
        }

        let end_col = self.col.saturating_sub(1).max(start_col);
        let span = Span::new(start_line, start_col, start_line, end_col);

        if is_float {
            let val = raw.parse::<f64>().map_err(|_| {
                Diagnostic::error(
                    ERR_LEXER,
                    format!("invalid float literal `{}`", raw),
                    self.file,
                    span,
                )
            })?;
            if !val.is_finite() {
                return Err(Diagnostic::error(
                    ERR_LEXER,
                    format!("float literal `{}` overflows finite f64 range", raw),
                    self.file,
                    span,
                ));
            }
            Ok(Token {
                kind: TokenKind::FloatLit(val),
                span,
            })
        } else {
            let val = raw.parse::<i64>().map_err(|_| {
                Diagnostic::error(
                    ERR_LEXER,
                    format!("invalid integer literal `{}`", raw),
                    self.file,
                    span,
                )
            })?;
            Ok(Token {
                kind: TokenKind::IntLit(val),
                span,
            })
        }
    }

    fn lex_ident_or_keyword(&mut self) -> Token {
        let start_line = self.line;
        let start_col = self.col;
        let mut ident = String::new();

        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                ident.push(ch);
                self.advance();
            } else {
                break;
            }
        }

        let end_col = self.col.saturating_sub(1).max(start_col);
        let span = Span::new(start_line, start_col, start_line, end_col);

        let kind = match ident.as_str() {
            "tool" => TokenKind::Tool,
            "from" => TokenKind::From,
            "mcp" => TokenKind::Mcp,
            "fn" => TokenKind::Fn,
            "schema" => TokenKind::Schema,
            "agent" => TokenKind::Agent,
            "uses" => TokenKind::Uses,
            "budget" => TokenKind::Budget,
            "let" => TokenKind::Let,
            "if" => TokenKind::If,
            "else" => TokenKind::Else,
            "return" => TokenKind::Return,
            "prompt" => TokenKind::Prompt,
            "require_human" => TokenKind::RequireHuman,
            "true" => TokenKind::True,
            "false" => TokenKind::False,
            _ => TokenKind::Ident(ident),
        };

        Token { kind, span }
    }

    fn lex_annotation(&mut self) -> Result<Token, Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        self.advance(); // consume '@'
        let mut name = String::new();
        while let Some(ch) = self.peek() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                name.push(ch);
                self.advance();
            } else {
                break;
            }
        }
        let end_col = self.col.saturating_sub(1).max(start_col);
        let span = Span::new(start_line, start_col, start_line, end_col);

        match name.as_str() {
            "read" => Ok(Token {
                kind: TokenKind::AtRead,
                span,
            }),
            "write" => Ok(Token {
                kind: TokenKind::AtWrite,
                span,
            }),
            "destructive" => Ok(Token {
                kind: TokenKind::AtDestructive,
                span,
            }),
            _ => Err(Diagnostic::error(
                ERR_LEXER,
                format!("unknown risk annotation `@{}`", name),
                self.file,
                span,
            )
            .with_hint("expected one of `@read`, `@write`, or `@destructive`")),
        }
    }

    fn next_token(&mut self) -> Result<Token, Diagnostic> {
        self.skip_whitespace_and_comments()?;
        let start_line = self.line;
        let start_col = self.col;

        let ch = match self.peek() {
            Some(c) => c,
            None => {
                return Ok(Token {
                    kind: TokenKind::Eof,
                    span: Span::point(start_line, start_col),
                });
            }
        };

        if ch == '"' {
            return self.lex_string_template();
        }
        if ch == '@' {
            return self.lex_annotation();
        }
        if ch.is_ascii_digit() {
            return self.lex_number();
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            return Ok(self.lex_ident_or_keyword());
        }

        // Two-character tokens
        let next = self.peek_n(1);
        let two_char = match (ch, next) {
            ('-', Some('>')) => Some(TokenKind::Arrow),
            ('=', Some('=')) => Some(TokenKind::EqEq),
            ('!', Some('=')) => Some(TokenKind::BangEq),
            ('<', Some('=')) => Some(TokenKind::LtEq),
            ('>', Some('=')) => Some(TokenKind::GtEq),
            ('&', Some('&')) => Some(TokenKind::AndAnd),
            ('|', Some('|')) => Some(TokenKind::OrOr),
            _ => None,
        };
        if let Some(kind) = two_char {
            self.advance();
            self.advance();
            return Ok(Token {
                kind,
                span: Span::new(start_line, start_col, start_line, start_col + 1),
            });
        }

        let single = match ch {
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '<' => TokenKind::LAngle,
            '>' => TokenKind::RAngle,
            ':' => TokenKind::Colon,
            ',' => TokenKind::Comma,
            '.' => TokenKind::Dot,
            '=' => TokenKind::Eq,
            '+' => TokenKind::Plus,
            '-' => TokenKind::Minus,
            '*' => TokenKind::Star,
            '/' => TokenKind::Slash,
            '!' => TokenKind::Bang,
            ';' => TokenKind::Semi,
            other => {
                self.advance();
                return Err(Diagnostic::error(
                    ERR_LEXER,
                    format!("unexpected character `{}`", other),
                    self.file,
                    Span::point(start_line, start_col),
                ));
            }
        };

        self.advance();
        Ok(Token {
            kind: single,
            span: Span::point(start_line, start_col),
        })
    }
}

fn is_bidi_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

pub fn lex(file: &str, source: &str) -> Result<Vec<Token>, Vec<Diagnostic>> {
    lex_with_offset(file, source, 1, 1)
}

pub fn lex_with_offset(
    file: &str,
    source: &str,
    start_line: usize,
    start_col: usize,
) -> Result<Vec<Token>, Vec<Diagnostic>> {
    if source.len() > crate::io_safety::MAX_SOURCE_FILE_BYTES {
        return Err(vec![Diagnostic::error(
            ERR_LEXER,
            format!(
                "source input `{}` exceeds maximum size of {} bytes (got {} bytes)",
                file,
                crate::io_safety::MAX_SOURCE_FILE_BYTES,
                source.len()
            ),
            file,
            Span::point(start_line.max(1), start_col.max(1)),
        )
        .with_hint("Split the `.rk` file into smaller modules within the 1 MiB source cap.")]);
    }
    let clean = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let mut bidi_errors = Vec::new();
    let mut line = start_line.max(1);
    let mut col = start_col.max(1);
    for ch in clean.chars() {
        if ch == '\0' {
            bidi_errors.push(Diagnostic::error(
                ERR_LEXER,
                "forbidden NUL (U+0000) character in source",
                file,
                Span::point(line, col),
            ));
        } else if is_bidi_control(ch) {
            bidi_errors.push(Diagnostic::error(
                ERR_LEXER,
                format!("forbidden Unicode bidirectional control character U+{:04X}", ch as u32),
                file,
                Span::point(line, col),
            ));
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    if !bidi_errors.is_empty() {
        return Err(bidi_errors);
    }

    let mut scanner = Scanner::new(file, source, start_line, start_col);
    let mut tokens = Vec::new();
    let mut errors = Vec::new();

    loop {
        match scanner.next_token() {
            Ok(tok) => {
                let is_eof = tok.kind == TokenKind::Eof;
                tokens.push(tok);
                if is_eof {
                    break;
                }
            }
            Err(diag) => {
                errors.push(diag);
                if scanner.peek().is_none() {
                    break;
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(tokens)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_annotations_strings_and_interpolations() {
        let src = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund_charge(id: string) -> bool
}
"#;
        let tokens = lex("test.rk", src);
        assert!(tokens.is_ok());
        if let Ok(toks) = tokens {
            assert!(toks.iter().any(|t| t.kind == TokenKind::AtRead));
            assert!(toks.iter().any(|t| t.kind == TokenKind::AtDestructive));
        }
    }

    #[test]
    fn rejects_unknown_annotation_with_span() {
        let src = "@admin fn nuke() -> bool";
        let res = lex("bad.rk", src);
        assert!(res.is_err());
        if let Err(errs) = res {
            assert_eq!(errs.len(), 1);
            if let Some(first) = errs.first() {
                assert_eq!(first.code, ERR_LEXER);
                assert_eq!(first.span.start_line, 1);
                assert_eq!(first.span.start_col, 1);
            }
        }
    }

    #[test]
    fn strips_leading_utf8_bom() {
        let src = "\u{FEFF}schema Foo { ok: bool }";
        let res = lex("bom.rk", src);
        assert!(res.is_ok());
        if let Ok(toks) = res {
            if let Some(first) = toks.first() {
                assert_eq!(first.kind, TokenKind::Schema);
                assert_eq!(first.span.start_line, 1);
                assert_eq!(first.span.start_col, 1);
            } else {
                panic!("expected tokens");
            }
        }
    }
}
