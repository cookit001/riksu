use std::collections::BTreeMap;

use crate::diagnostics::{Diagnostic, Span, ERR_REPLAY};

#[derive(Debug, Clone, PartialEq)]
enum JsonVal {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<(JsonVal, Span)>),
    Object(BTreeMap<String, (JsonVal, Span)>),
}

struct JsonParser<'a> {
    file: &'a str,
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> JsonParser<'a> {
    fn new(file: &'a str, src: &str) -> Self {
        let clean = src.strip_prefix('\u{FEFF}').unwrap_or(src);
        Self {
            file,
            chars: clean.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
        }
    }

    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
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

    fn skip_ws(&mut self) {
        while let Some(c) = self.peek() {
            if c.is_whitespace() {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn err(&self, msg: impl Into<String>, span: Span) -> Diagnostic {
        Diagnostic::error(ERR_REPLAY, msg, self.file, span)
    }

    fn parse_value(&mut self) -> Result<(JsonVal, Span), Diagnostic> {
        self.skip_ws();
        let line = self.line;
        let col = self.col;
        let ch = match self.peek() {
            Some(c) => c,
            None => {
                return Err(self.err("unexpected end of `.rktrace` JSON", Span::point(line, col)));
            }
        };

        match ch {
            '{' => self.parse_object(),
            '[' => self.parse_array(),
            '"' => {
                let s = self.parse_string()?;
                Ok((JsonVal::String(s), Span::point(line, col)))
            }
            't' => {
                self.expect_literal("true", Span::point(line, col))?;
                Ok((JsonVal::Bool(true), Span::point(line, col)))
            }
            'f' => {
                self.expect_literal("false", Span::point(line, col))?;
                Ok((JsonVal::Bool(false), Span::point(line, col)))
            }
            'n' => {
                self.expect_literal("null", Span::point(line, col))?;
                Ok((JsonVal::Null, Span::point(line, col)))
            }
            '-' | '0'..='9' => self.parse_number(),
            other => Err(self.err(
                format!("unexpected character `{}` in `.rktrace` JSON", other),
                Span::point(line, col),
            )),
        }
    }

    fn expect_literal(&mut self, expected: &str, span: Span) -> Result<(), Diagnostic> {
        for exp_ch in expected.chars() {
            if self.advance() != Some(exp_ch) {
                return Err(self.err(format!("expected `{}` in JSON", expected), span));
            }
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<String, Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        if self.advance() != Some('"') {
            return Err(self.err("expected string literal", Span::point(start_line, start_col)));
        }
        let mut out = String::new();
        while let Some(ch) = self.advance() {
            if ch == '"' {
                return Ok(out);
            }
            if ch == '\\' {
                let esc = match self.advance() {
                    Some(c) => c,
                    None => {
                        return Err(self.err(
                            "unterminated escape in JSON string",
                            Span::point(start_line, start_col),
                        ));
                    }
                };
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'b' => out.push('\u{0008}'),
                    'f' => out.push('\u{000C}'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'u' => {
                        let mut hex = String::with_capacity(4);
                        for _ in 0..4 {
                            match self.advance() {
                                Some(h) => hex.push(h),
                                None => {
                                    return Err(self.err(
                                        "incomplete unicode escape in JSON string",
                                        Span::point(start_line, start_col),
                                    ));
                                }
                            }
                        }
                        let code = u32::from_str_radix(&hex, 16).map_err(|_| {
                            self.err("invalid unicode escape in JSON string", Span::point(start_line, start_col))
                        })?;
                        let ch_u = char::from_u32(code).ok_or_else(|| {
                            self.err("invalid unicode scalar in JSON string", Span::point(start_line, start_col))
                        })?;
                        out.push(ch_u);
                    }
                    other => {
                        return Err(self.err(
                            format!("invalid JSON escape `\\{}`", other),
                            Span::point(start_line, start_col),
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        Err(self.err(
            "unterminated JSON string literal",
            Span::point(start_line, start_col),
        ))
    }

    fn parse_number(&mut self) -> Result<(JsonVal, Span), Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        let mut raw = String::new();
        while let Some(c) = self.peek() {
            if c.is_ascii_digit() || matches!(c, '-' | '+' | '.' | 'e' | 'E') {
                raw.push(c);
                self.advance();
            } else {
                break;
            }
        }
        let span = Span::point(start_line, start_col);
        let num = raw
            .parse::<f64>()
            .map_err(|_| self.err(format!("invalid JSON number `{}`", raw), span))?;
        Ok((JsonVal::Number(num), span))
    }

    fn parse_array(&mut self) -> Result<(JsonVal, Span), Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        self.advance(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(']') {
            self.advance();
            return Ok((JsonVal::Array(items), Span::point(start_line, start_col)));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.advance();
                }
                Some(']') => {
                    self.advance();
                    return Ok((JsonVal::Array(items), Span::point(start_line, start_col)));
                }
                _ => {
                    return Err(self.err(
                        "expected `,` or `]` in JSON array",
                        Span::point(self.line, self.col),
                    ));
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<(JsonVal, Span), Diagnostic> {
        let start_line = self.line;
        let start_col = self.col;
        self.advance(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some('}') {
            self.advance();
            return Ok((JsonVal::Object(map), Span::point(start_line, start_col)));
        }
        loop {
            self.skip_ws();
            let key_line = self.line;
            let key_col = self.col;
            if self.peek() != Some('"') {
                return Err(self.err(
                    "expected string key in JSON object",
                    Span::point(key_line, key_col),
                ));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.advance() != Some(':') {
                return Err(self.err(
                    "expected `:` after JSON object key",
                    Span::point(self.line, self.col),
                ));
            }
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(',') => {
                    self.advance();
                }
                Some('}') => {
                    self.advance();
                    return Ok((JsonVal::Object(map), Span::point(start_line, start_col)));
                }
                _ => {
                    return Err(self.err(
                        "expected `,` or `}` in JSON object",
                        Span::point(self.line, self.col),
                    ));
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEventKind {
    Llm,
    Mcp {
        tool_name: String,
        risk_tier: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceEventSummary {
    pub step: usize,
    pub kind: TraceEventKind,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceSummary {
    pub trace_version: u64,
    pub agent_name: String,
    pub model: String,
    pub events: Vec<TraceEventSummary>,
}

impl TraceSummary {
    pub fn format_plan(&self, from_step: usize, dry_run: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Riksu Replay Plan: agent={} model={} total_steps={} from_step={} dry_run={}\n",
            self.agent_name,
            self.model,
            self.events.len(),
            from_step,
            dry_run
        ));
        for ev in &self.events {
            let mode = if ev.step < from_step {
                "[CACHED $0.00]".to_string()
            } else if dry_run {
                match &ev.kind {
                    TraceEventKind::Mcp { risk_tier, .. } if risk_tier == "destructive" => {
                        "[DRY-RUN MOCKED @destructive]".to_string()
                    }
                    TraceEventKind::Mcp { risk_tier, .. } if risk_tier == "write" => {
                        "[DRY-RUN MOCKED @write]".to_string()
                    }
                    _ => "[DRY-RUN LIVE]".to_string(),
                }
            } else {
                "[LIVE]".to_string()
            };

            let desc = match &ev.kind {
                TraceEventKind::Llm => "llm.prompt".to_string(),
                TraceEventKind::Mcp {
                    tool_name,
                    risk_tier,
                } => format!("mcp.{} (@{})", tool_name, risk_tier),
            };
            out.push_str(&format!("  step {}: {} {}\n", ev.step, desc, mode));
        }
        out
    }
}

pub fn parse_and_validate_trace(
    file: &str,
    content: &str,
    from_step: usize,
) -> Result<TraceSummary, Vec<Diagnostic>> {
    if from_step == 0 {
        return Err(vec![Diagnostic::error(
            ERR_REPLAY,
            "`--from-step` must be >= 1",
            file,
            Span::point(1, 1),
        )]);
    }

    let mut parser = JsonParser::new(file, content);
    let (root, root_span) = parser.parse_value().map_err(|d| vec![d])?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err(vec![Diagnostic::error(
            ERR_REPLAY,
            "unexpected trailing characters after `.rktrace` JSON root",
            file,
            Span::point(parser.line, parser.col),
        )]);
    }

    let obj = match root {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_REPLAY,
                "`.rktrace` root must be a JSON object",
                file,
                root_span,
            )]);
        }
    };

    let mut errors = Vec::new();

    let trace_version = match obj.get("traceVersion") {
        Some((JsonVal::Number(n), span)) => {
            if *n == 1.0 {
                1
            } else {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    format!("unsupported `traceVersion`: {}; expected 1", n),
                    file,
                    *span,
                ));
                0
            }
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`traceVersion` must be a number",
                file,
                *span,
            ));
            0
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `traceVersion` field in `.rktrace`",
                file,
                root_span,
            ));
            0
        }
    };

    let agent_name = match obj.get("agentName") {
        Some((JsonVal::String(s), span)) => {
            if s.trim().is_empty() {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "`agentName` cannot be empty",
                    file,
                    *span,
                ));
            }
            s.clone()
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`agentName` must be a string",
                file,
                *span,
            ));
            String::new()
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `agentName` field in `.rktrace`",
                file,
                root_span,
            ));
            String::new()
        }
    };

    let model = match obj.get("model") {
        Some((JsonVal::String(s), _)) => s.clone(),
        _ => "default".to_string(),
    };

    let mut events = Vec::new();
    match obj.get("events") {
        Some((JsonVal::Array(arr), _)) => {
            let mut prev_step = 0usize;
            for (ev_val, ev_span) in arr {
                let ev_obj = match ev_val {
                    JsonVal::Object(m) => m,
                    _ => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "each `.rktrace` event must be a JSON object",
                            file,
                            *ev_span,
                        ));
                        continue;
                    }
                };

                let step = match ev_obj.get("step") {
                    Some((JsonVal::Number(n), sp))
                        if *n >= 1.0 && n.fract() == 0.0 && (*n as usize) > prev_step =>
                    {
                        let s = *n as usize;
                        prev_step = s;
                        s
                    }
                    Some((_, sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event `step` must be a strictly ascending positive integer",
                            file,
                            *sp,
                        ));
                        continue;
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event is missing required `step` field",
                            file,
                            *ev_span,
                        ));
                        continue;
                    }
                };

                let cost_usd = match ev_obj.get("costUsd") {
                    Some((JsonVal::Number(c), _)) => *c,
                    _ => 0.0,
                };

                match ev_obj.get("kind") {
                    Some((JsonVal::String(kind), sp)) if kind == "llm" => {
                        events.push(TraceEventSummary {
                            step,
                            kind: TraceEventKind::Llm,
                            cost_usd,
                        });
                    }
                    Some((JsonVal::String(kind), sp)) if kind == "mcp" => {
                        let tool_name = match ev_obj.get("toolName") {
                            Some((JsonVal::String(t), _)) if !t.is_empty() => t.clone(),
                            _ => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`mcp` event must include non-empty `toolName`",
                                    file,
                                    *ev_span,
                                ));
                                continue;
                            }
                        };
                        let risk_tier = match ev_obj.get("riskTier") {
                            Some((JsonVal::String(tier), tsp))
                                if matches!(tier.as_str(), "read" | "write" | "destructive") =>
                            {
                                tier.clone()
                            }
                            Some((_, tsp)) => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`riskTier` must be `read`, `write`, or `destructive`",
                                    file,
                                    *tsp,
                                ));
                                continue;
                            }
                            None => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`mcp` event is missing `riskTier`",
                                    file,
                                    *sp,
                                ));
                                continue;
                            }
                        };
                        events.push(TraceEventSummary {
                            step,
                            kind: TraceEventKind::Mcp {
                                tool_name,
                                risk_tier,
                            },
                            cost_usd,
                        });
                    }
                    Some((JsonVal::String(other), sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("unknown event kind `{}`; expected `llm` or `mcp`", other),
                            file,
                            *sp,
                        ));
                    }
                    _ => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event is missing string `kind` (`llm` or `mcp`)",
                            file,
                            *ev_span,
                        ));
                    }
                }
            }
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`events` must be an array",
                file,
                *span,
            ));
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `events` array in `.rktrace`",
                file,
                root_span,
            ));
        }
    }

    if errors.is_empty() {
        Ok(TraceSummary {
            trace_version,
            agent_name,
            model,
            events,
        })
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_trace_and_formats_dry_run_plan() {
        let trace = r#"{
  "traceVersion": 1,
  "agentName": "SupportAgent",
  "model": "fast",
  "events": [
    { "step": 1, "kind": "mcp", "toolName": "get_invoice", "riskTier": "read", "costUsd": 0.0 },
    { "step": 2, "kind": "llm", "costUsd": 0.001 },
    { "step": 3, "kind": "mcp", "toolName": "refund_charge", "riskTier": "destructive", "costUsd": 0.0 }
  ]
}"#;
        let summary = parse_and_validate_trace("demo.rktrace", trace, 3);
        assert!(summary.is_ok());
        if let Ok(s) = summary {
            let plan = s.format_plan(3, true);
            assert!(plan.contains("step 1: mcp.get_invoice (@read) [CACHED $0.00]"));
            assert!(plan.contains("step 2: llm.prompt [CACHED $0.00]"));
            assert!(plan.contains("step 3: mcp.refund_charge (@destructive) [DRY-RUN MOCKED @destructive]"));
        }
    }

    #[test]
    fn rejects_invalid_trace_with_line_and_col() {
        let bad_trace = "{\n  \"traceVersion\": 99,\n  \"agentName\": \"SupportAgent\",\n  \"events\": []\n}";
        let res = parse_and_validate_trace("bad.rktrace", bad_trace, 1);
        assert!(res.is_err());
        if let Err(errs) = res {
            if let Some(first) = errs.first() {
                assert_eq!(first.code, ERR_REPLAY);
                assert_eq!(first.span.start_line, 2);
                assert!(first.span.start_col >= 1);
            } else {
                panic!("expected diagnostic");
            }
        }
    }
}
