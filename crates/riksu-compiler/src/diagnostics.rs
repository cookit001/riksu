use std::fmt;

pub const ERR_LEXER: &str = "E001";
pub const ERR_PARSER: &str = "E002";
pub const ERR_UNDEFINED: &str = "E003";
pub const ERR_TYPE: &str = "E004";
pub const ERR_ARITY: &str = "E005";
pub const ERR_PROMPT_TARGET: &str = "E006";
pub const ERR_REPLAY: &str = "E007";
pub const ERR_ATTEST: &str = "E008";
pub const ERR_ROUTE: &str = "E009";
pub const ERR_LOCKFILE_JSON: &str = "E010";
pub const ERR_LOCKFILE_MISSING: &str = "E011";
pub const ERR_LOCKFILE_DRIFT: &str = "E012";
pub const ERR_LOCKFILE_HASH: &str = "E013";
pub const ERR_IO_SAFETY: &str = "E014";

pub const ERR_LAW1_UNLISTED_TOOL: &str = "E101";
pub const ERR_LAW1_UNKNOWN_USE: &str = "E102";
pub const ERR_LAW2_MISSING_BUDGET: &str = "E201";
pub const ERR_LAW2_INVALID_BUDGET: &str = "E202";
pub const ERR_LAW3_UNGATED_DESTRUCTIVE: &str = "E301";
pub const ERR_LAW3_ANNOTATION: &str = "E302";
pub const ERR_LAW4_UNTRUSTED_SINK: &str = "E401";
pub const ERR_LAW4_NOOP_SANITIZE: &str = "E402";
pub const ERR_LAW4_LLM_TAINT_LAUNDERING: &str = "E403";
pub const ERR_LAW5_SECRET_PROMPT: &str = "E501";
pub const ERR_LAW5_SECRET_LOG: &str = "E502";
pub const ERR_LAW5_SECRET_RETURN: &str = "E503";
pub const ERR_LAW5_SECRET_TOOL: &str = "E504";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Span {
    pub start_line: usize,
    pub start_col: usize,
    pub end_line: usize,
    pub end_col: usize,
}

impl Span {
    pub fn new(start_line: usize, start_col: usize, end_line: usize, end_col: usize) -> Self {
        Self {
            start_line: start_line.max(1),
            start_col: start_col.max(1),
            end_line: end_line.max(1),
            end_col: end_col.max(1),
        }
    }

    pub fn point(line: usize, col: usize) -> Self {
        Self::new(line, col, line, col)
    }

    pub fn merge(self, other: Span) -> Self {
        Self {
            start_line: self.start_line,
            start_col: self.start_col,
            end_line: other.end_line,
            end_col: other.end_col,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Error => write!(f, "error"),
            Severity::Warning => write!(f, "warning"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: String,
    pub severity: Severity,
    pub message: String,
    pub file: String,
    pub span: Span,
    pub hint: Option<String>,
}

impl Diagnostic {
    pub fn error(
        code: impl Into<String>,
        message: impl Into<String>,
        file: impl Into<String>,
        span: Span,
    ) -> Self {
        Self {
            code: code.into(),
            severity: Severity::Error,
            message: message.into(),
            file: file.into(),
            span,
            hint: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn format_with_source(&self, source: &str) -> String {
        let mut out = format!(
            "{}:{}:{}: {}[{}]: {}",
            self.file,
            self.span.start_line,
            self.span.start_col,
            self.severity,
            self.code,
            self.message
        );

        let line_idx = self.span.start_line.saturating_sub(1);
        if let Some(line_text) = source.lines().nth(line_idx) {
            let line_num = self.span.start_line.to_string();
            let pad = " ".repeat(line_num.len());
            let caret_offset = self.span.start_col.saturating_sub(1);
            let caret_len = if self.span.end_line == self.span.start_line
                && self.span.end_col > self.span.start_col
            {
                self.span.end_col - self.span.start_col
            } else {
                1
            };
            let spaces = " ".repeat(caret_offset);
            let carets = "^".repeat(caret_len);

            out.push('\n');
            out.push_str(&format!(" {} |\n", pad));
            out.push_str(&format!(" {} | {}\n", line_num, line_text));
            out.push_str(&format!(" {} | {}{}", pad, spaces, carets));
        }

        if let Some(hint) = &self.hint {
            out.push('\n');
            out.push_str(&format!(" = hint: {}", hint));
        }

        out
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}: {}[{}]: {}",
            self.file,
            self.span.start_line,
            self.span.start_col,
            self.severity,
            self.code,
            self.message
        )?;
        if let Some(hint) = &self.hint {
            write!(f, " (hint: {})", hint)?;
        }
        Ok(())
    }
}
