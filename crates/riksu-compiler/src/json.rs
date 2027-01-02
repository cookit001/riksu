use std::collections::BTreeMap;

use crate::codegen::typescript::json_quote;
use crate::diagnostics::{Diagnostic, Span};
use crate::sha256::sha256_hex;

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<(JsonVal, Span)>),
    Object(BTreeMap<String, (JsonVal, Span)>),
}

impl JsonVal {
    pub fn obj(entries: Vec<(impl Into<String>, JsonVal)>) -> Self {
        let mut map = BTreeMap::new();
        let sp = Span::point(1, 1);
        for (k, v) in entries {
            map.insert(k.into(), (v, sp));
        }
        JsonVal::Object(map)
    }

    pub fn arr(items: Vec<JsonVal>) -> Self {
        let sp = Span::point(1, 1);
        JsonVal::Array(items.into_iter().map(|v| (v, sp)).collect())
    }
}

pub fn canonical_json(val: &JsonVal) -> String {
    match val {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => if *b { "true" } else { "false" }.to_string(),
        JsonVal::Number(n) => format_json_number(*n),
        JsonVal::String(s) => json_quote(s),
        JsonVal::Array(items) => {
            let mut out = String::from("[");
            for (idx, (item, _)) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&canonical_json(item));
            }
            out.push(']');
            out
        }
        JsonVal::Object(map) => {
            let mut out = String::from("{");
            for (idx, (k, (v, _))) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(k));
                out.push(':');
                out.push_str(&canonical_json(v));
            }
            out.push('}');
            out
        }
    }
}

pub fn canonical_mcp_spec_signature(
    server_url: &str,
    name: &str,
    description: &str,
    input_schema: &JsonVal,
    annotations: &JsonVal,
) -> String {
    let envelope = JsonVal::obj(vec![
        ("v", JsonVal::String("mcp-v1".to_string())),
        ("url", JsonVal::String(server_url.to_string())),
        ("name", JsonVal::String(name.to_string())),
        ("desc", JsonVal::String(description.to_string())),
        ("inputSchema", input_schema.clone()),
        ("annotations", annotations.clone()),
    ]);
    canonical_json(&envelope)
}

pub fn compute_mcp_spec_hash(
    server_url: &str,
    name: &str,
    description: &str,
    input_schema: &JsonVal,
    annotations: &JsonVal,
) -> String {
    let sig = canonical_mcp_spec_signature(server_url, name, description, input_schema, annotations);
    sha256_hex(sig.as_bytes())
}

pub fn pretty_json(val: &JsonVal) -> String {
    let mut out = String::new();
    write_pretty(val, 0, &mut out);
    out.push('\n');
    out
}

fn write_pretty(val: &JsonVal, indent: usize, out: &mut String) {
    match val {
        JsonVal::Null => out.push_str("null"),
        JsonVal::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonVal::Number(n) => out.push_str(&format_json_number(*n)),
        JsonVal::String(s) => out.push_str(&json_quote(s)),
        JsonVal::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_pad = "  ".repeat(indent + 1);
            for (idx, (item, _)) in items.iter().enumerate() {
                out.push_str(&child_pad);
                write_pretty(item, indent + 1, out);
                if idx + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push(']');
        }
        JsonVal::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let child_pad = "  ".repeat(indent + 1);
            let len = map.len();
            for (idx, (k, (v, _))) in map.iter().enumerate() {
                out.push_str(&child_pad);
                out.push_str(&json_quote(k));
                out.push_str(": ");
                write_pretty(v, indent + 1, out);
                if idx + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(indent));
            out.push('}');
        }
    }
}

pub fn format_json_number(n: f64) -> String {
    if !n.is_finite() {
        return "null".to_string();
    }
    if n == 0.0 {
        return "0".to_string();
    }

    let neg = n.is_sign_negative();
    let sci = format!("{:e}", n.abs());
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return if neg { format!("-{}", sci) } else { sci };
    };
    let Ok(exp) = exp_str.parse::<i32>() else {
        return if neg { format!("-{}", sci) } else { sci };
    };

    let mut digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    let k = digits.len() as i32;
    let n_exp = exp + 1;

    let mut out = String::new();
    if neg {
        out.push('-');
    }

    if k <= n_exp && n_exp <= 21 {
        out.push_str(&digits);
        for _ in 0..(n_exp - k) {
            out.push('0');
        }
    } else if 0 < n_exp && n_exp <= 21 {
        let split = n_exp as usize;
        if let (Some(int_part), Some(frac_part)) = (digits.get(..split), digits.get(split..)) {
            out.push_str(int_part);
            out.push('.');
            out.push_str(frac_part);
        }
    } else if -6 < n_exp && n_exp <= 0 {
        out.push_str("0.");
        for _ in 0..(-n_exp) {
            out.push('0');
        }
        out.push_str(&digits);
    } else {
        if let Some(first) = digits.get(..1) {
            out.push_str(first);
        }
        if let Some(rest) = digits.get(1..) {
            if !rest.is_empty() {
                out.push('.');
                out.push_str(rest);
            }
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
        }
        out.push_str(&exp.to_string());
    }

    out
}

pub fn parse_json(file: &str, src: &str, err_code: &str) -> Result<(JsonVal, Span), Diagnostic> {
    if src.len() > crate::io_safety::MAX_JSON_FILE_BYTES {
        return Err(Diagnostic::error(
            err_code,
            format!(
                "JSON input `{}` exceeds maximum size of {} bytes (got {} bytes)",
                file,
                crate::io_safety::MAX_JSON_FILE_BYTES,
                src.len()
            ),
            file,
            Span::point(1, 1),
        )
        .with_hint("Reduce the JSON document size to at most 4 MiB."));
    }
    let mut parser = JsonParser::new(file, src, err_code);
    let (val, span) = parser.parse_value()?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err(Diagnostic::error(
            err_code,
            "unexpected trailing characters after JSON root",
            file,
            Span::point(parser.line, parser.col),
        ));
    }
    Ok((val, span))
}

const MAX_RECURSION_DEPTH: usize = 128;

fn is_valid_rfc8259_number(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;

    if b.get(i) == Some(&b'-') {
        i += 1;
    }

    match b.get(i) {
        Some(b'0') => {
            i += 1;
        }
        Some(b'1'..=b'9') => {
            i += 1;
            while let Some(d) = b.get(i) {
                if d.is_ascii_digit() {
                    i += 1;
                } else {
                    break;
                }
            }
        }
        _ => return false,
    }

    if b.get(i) == Some(&b'.') {
        i += 1;
        let frac_start = i;
        while let Some(d) = b.get(i) {
            if d.is_ascii_digit() {
                i += 1;
            } else {
                break;
            }
        }
        if i == frac_start {
            return false;
        }
    }

    if matches!(b.get(i), Some(b'e' | b'E')) {
        i += 1;
        if matches!(b.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        let exp_start = i;
        while let Some(d) = b.get(i) {
            if d.is_ascii_digit() {
                i += 1;
            } else {
                break;
            }
        }
        if i == exp_start {
            return false;
        }
    }

    i == b.len()
}

struct JsonParser<'a> {
    file: &'a str,
    err_code: &'a str,
    chars: Vec<char>,
    pos: usize,
    line: usize,
    col: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    fn new(file: &'a str, src: &str, err_code: &'a str) -> Self {
        let clean = src.strip_prefix('\u{FEFF}').unwrap_or(src);
        Self {
            file,
            err_code,
            chars: clean.chars().collect(),
            pos: 0,
            line: 1,
            col: 1,
            depth: 0,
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
            if matches!(c, ' ' | '\t' | '\n' | '\r') {
                self.advance();
            } else {
                break;
            }
        }
    }

    fn err(&self, msg: impl Into<String>, span: Span) -> Diagnostic {
        Diagnostic::error(self.err_code, msg, self.file, span)
    }

    fn parse_value(&mut self) -> Result<(JsonVal, Span), Diagnostic> {
        self.skip_ws();
        let line = self.line;
        let col = self.col;
        if self.depth >= MAX_RECURSION_DEPTH {
            return Err(self.err(
                format!("maximum JSON nesting depth ({}) exceeded", MAX_RECURSION_DEPTH),
                Span::point(line, col),
            ));
        }
        let ch = match self.peek() {
            Some(c) => c,
            None => {
                return Err(self.err("unexpected end of JSON", Span::point(line, col)));
            }
        };

        self.depth += 1;
        let res = match ch {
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
                format!("unexpected character `{}` in JSON", other),
                Span::point(line, col),
            )),
        };
        self.depth -= 1;
        res
    }

    fn expect_literal(&mut self, expected: &str, span: Span) -> Result<(), Diagnostic> {
        for exp_ch in expected.chars() {
            if self.advance() != Some(exp_ch) {
                return Err(self.err(format!("expected `{}` in JSON", expected), span));
            }
        }
        Ok(())
    }

    fn parse_hex4(&mut self, start_line: usize, start_col: usize) -> Result<u16, Diagnostic> {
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
        u16::from_str_radix(&hex, 16).map_err(|_| {
            self.err(
                "invalid unicode escape in JSON string",
                Span::point(start_line, start_col),
            )
        })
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
                        let unit = self.parse_hex4(start_line, start_col)?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if self.advance() != Some('\\') || self.advance() != Some('u') {
                                return Err(self.err(
                                    "unpaired high surrogate in JSON string",
                                    Span::point(start_line, start_col),
                                ));
                            }
                            let low = self.parse_hex4(start_line, start_col)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(self.err(
                                    "invalid low surrogate in JSON string",
                                    Span::point(start_line, start_col),
                                ));
                            }
                            let combined =
                                0x10000 + (((unit as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                            let ch_u = char::from_u32(combined).ok_or_else(|| {
                                self.err(
                                    "invalid unicode scalar in JSON string",
                                    Span::point(start_line, start_col),
                                )
                            })?;
                            out.push(ch_u);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err(self.err(
                                "unpaired low surrogate in JSON string",
                                Span::point(start_line, start_col),
                            ));
                        } else {
                            let ch_u = char::from_u32(unit as u32).ok_or_else(|| {
                                self.err(
                                    "invalid unicode scalar in JSON string",
                                    Span::point(start_line, start_col),
                                )
                            })?;
                            out.push(ch_u);
                        }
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
        if !is_valid_rfc8259_number(&raw) {
            return Err(self.err(format!("invalid JSON number `{}`", raw), span));
        }
        let num = raw
            .parse::<f64>()
            .map_err(|_| self.err(format!("invalid JSON number `{}`", raw), span))?;
        if !num.is_finite() {
            return Err(self.err(format!("invalid JSON number `{}`", raw), span));
        }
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
            if matches!(key.as_str(), "__proto__" | "constructor" | "prototype") {
                return Err(self.err(
                    format!("forbidden prototype-pollution key `{}` in JSON object", key),
                    Span::point(key_line, key_col),
                ));
            }
            self.skip_ws();
            if self.advance() != Some(':') {
                return Err(self.err(
                    "expected `:` after JSON object key",
                    Span::point(self.line, self.col),
                ));
            }
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(self.err(
                    format!("duplicate JSON object key `{}`", key),
                    Span::point(key_line, key_col),
                ));
            }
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
