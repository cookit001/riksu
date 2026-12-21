use std::fmt::Write as _;

use crate::codegen::typescript::json_quote;
use crate::diagnostics::{Diagnostic, Span, ERR_TYPE};
use crate::json::{format_json_number, JsonVal};
use crate::parser::ast::{ConstraintValue, EnumVariant, TypeConstraint, TypeExpr};

pub const MAX_REGEX_PATTERN_BYTES: usize = 256;
pub const MAX_PATTERN_STRING_LEN: u64 = 4096;
const MAX_REGEX_GROUP_DEPTH: usize = 32;
const MAX_REGEX_QUANTIFIER_BOUND: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClassAtom {
    Single(u32),
    ClassShorthand(char),
}

fn push_type_err(diagnostics: &mut Vec<Diagnostic>, msg: impl Into<String>, file: &str, span: Span) {
    diagnostics.push(Diagnostic::error(ERR_TYPE, msg, file, span));
}

fn push_type_err_hint(
    diagnostics: &mut Vec<Diagnostic>,
    msg: impl Into<String>,
    file: &str,
    span: Span,
    hint: impl Into<String>,
) {
    diagnostics.push(Diagnostic::error(ERR_TYPE, msg, file, span).with_hint(hint));
}

#[derive(Debug, Clone, PartialEq)]
pub enum ResolvedConstraints {
    Int {
        min: Option<i64>,
        max: Option<i64>,
    },
    Float {
        min: Option<f64>,
        max: Option<f64>,
    },
    String {
        min: Option<u64>,
        max: Option<u64>,
        pattern: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct BranchState {
    atom_count: usize,
    wildcard_count: usize,
    starts_with_repeating: bool,
    last_atom_was_repeating: bool,
    last_closed_was_repeating: bool,
}

impl BranchState {
    fn new() -> Self {
        Self {
            atom_count: 0,
            wildcard_count: 0,
            starts_with_repeating: false,
            last_atom_was_repeating: false,
            last_closed_was_repeating: false,
        }
    }

    fn begin_atom(&mut self) {
        self.atom_count += 1;
        self.last_closed_was_repeating = self.last_atom_was_repeating;
        self.last_atom_was_repeating = false;
    }

    fn reset(&mut self) {
        *self = Self::new();
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct GroupFrame {
    has_quantifier: bool,
    has_alternation: bool,
    max_branch_wildcards: usize,
    any_branch_starts_repeating: bool,
    any_branch_ends_repeating: bool,
    saved_closed_was_repeating: bool,
    saved_parent_atom_count: usize,
}

impl GroupFrame {
    fn new(saved_closed_was_repeating: bool, saved_parent_atom_count: usize) -> Self {
        Self {
            has_quantifier: false,
            has_alternation: false,
            max_branch_wildcards: 0,
            any_branch_starts_repeating: false,
            any_branch_ends_repeating: false,
            saved_closed_was_repeating,
            saved_parent_atom_count,
        }
    }

    fn fold_branch(&mut self, branch: &BranchState) {
        if branch.wildcard_count > self.max_branch_wildcards {
            self.max_branch_wildcards = branch.wildcard_count;
        }
        self.any_branch_starts_repeating |= branch.starts_with_repeating;
        self.any_branch_ends_repeating |= branch.last_atom_was_repeating;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AtomKind {
    None,
    Atom,
    Wildcard,
    Group {
        had_inner_quantifier: bool,
        had_inner_alternation: bool,
        ends_with_repeating: bool,
        wildcard_count: usize,
    },
    Quantified,
    LazyQuantified,
    Anchor,
}

/// Validates a regex pattern against Riksu's zero-dependency safe-regex subset.
/// Enforces max length, BMP-only/no-lone-surrogate UTF-16 safety, balanced groups/classes,
/// valid character ranges and escapes, and rejects backreferences, lookarounds, `\u{...}`
/// without `/u`, nested quantifiers, quantified alternations, adjacent variable quantifiers,
/// and multiple repeating match-all wildcards in the same branch (ReDoS).
pub fn validate_safe_regex(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("regex pattern cannot be empty".to_string());
    }
    if pattern.len() > MAX_REGEX_PATTERN_BYTES {
        return Err(format!(
            "regex pattern length ({} bytes) exceeds maximum ({} bytes)",
            pattern.len(),
            MAX_REGEX_PATTERN_BYTES
        ));
    }

    for ch in pattern.chars() {
        let code = ch as u32;
        if ch < '\x20' || ch == '\x7F' || ch == '\u{2028}' || ch == '\u{2029}' {
            return Err(format!(
                "control or line-separator character U+{:04X} is forbidden in safe regex patterns",
                code
            ));
        }
        if code > 0xFFFF {
            return Err(format!(
                "non-BMP Unicode character U+{:04X} is forbidden in safe regex patterns without JS /u mode",
                code
            ));
        }
    }

    let chars: Vec<char> = pattern.chars().collect();
    let mut pos: usize = 0;
    let mut group_stack: Vec<GroupFrame> = Vec::new();
    let mut branch_stack: Vec<BranchState> = vec![BranchState::new()];
    let mut last_atom = AtomKind::None;

    while let Some(&ch) = chars.get(pos) {
        match ch {
            '\\' => {
                let next = chars.get(pos + 1).copied();
                pos += 1;
                let _ = validate_escape(&chars, &mut pos, false)?;
                let is_anchor = matches!(next, Some('b') | Some('B'));
                if let Some(branch) = branch_stack.last_mut() {
                    if is_anchor {
                        branch.last_closed_was_repeating = branch.last_atom_was_repeating;
                        branch.last_atom_was_repeating = false;
                    } else {
                        branch.begin_atom();
                    }
                }
                last_atom = if is_anchor {
                    AtomKind::Anchor
                } else {
                    AtomKind::Atom
                };
            }
            '[' => {
                pos += 1;
                let is_match_all = parse_char_class(&chars, &mut pos)?;
                if let Some(branch) = branch_stack.last_mut() {
                    branch.begin_atom();
                }
                last_atom = if is_match_all {
                    AtomKind::Wildcard
                } else {
                    AtomKind::Atom
                };
            }
            ']' => {
                return Err("unmatched ']' in regex pattern".to_string());
            }
            '(' => {
                if group_stack.len() >= MAX_REGEX_GROUP_DEPTH {
                    return Err(format!(
                        "regex group nesting depth exceeds maximum ({})",
                        MAX_REGEX_GROUP_DEPTH
                    ));
                }
                pos += 1;
                if chars.get(pos) == Some(&'?') {
                    let next1 = chars.get(pos + 1).copied();
                    let next2 = chars.get(pos + 2).copied();
                    match (next1, next2) {
                        (Some('='), _) | (Some('!'), _) => {
                            return Err(
                                "lookaround assertions ((?=, (?!, (?<=, (?<!) are forbidden in safe regex patterns"
                                    .to_string(),
                            );
                        }
                        (Some('<'), Some('=')) | (Some('<'), Some('!')) => {
                            return Err(
                                "lookaround assertions ((?=, (?!, (?<=, (?<!) are forbidden in safe regex patterns"
                                    .to_string(),
                            );
                        }
                        (Some(':'), _) => {
                            pos += 2;
                        }
                        _ => {
                            return Err(
                                "unsupported group construct '(?...' in safe regex patterns"
                                    .to_string(),
                            );
                        }
                    }
                }
                let (saved_closed, saved_parent_atoms) = if let Some(parent_branch) = branch_stack.last_mut() {
                    parent_branch.begin_atom();
                    (parent_branch.last_closed_was_repeating, parent_branch.atom_count)
                } else {
                    (false, 1)
                };
                group_stack.push(GroupFrame::new(saved_closed, saved_parent_atoms));
                branch_stack.push(BranchState::new());
                last_atom = AtomKind::None;
            }
            ')' => {
                let Some(mut frame) = group_stack.pop() else {
                    return Err("unmatched ')' in regex pattern".to_string());
                };
                if let Some(inner_branch) = branch_stack.pop() {
                    frame.fold_branch(&inner_branch);
                }
                if frame.saved_closed_was_repeating && frame.any_branch_starts_repeating {
                    return Err(
                        "adjacent repeating quantifiers (potential ReDoS) are forbidden in safe regex patterns"
                            .to_string(),
                    );
                }
                if let Some(parent_group) = group_stack.last_mut() {
                    if frame.has_quantifier {
                        parent_group.has_quantifier = true;
                    }
                    if frame.has_alternation {
                        parent_group.has_alternation = true;
                    }
                }
                if let Some(parent_branch) = branch_stack.last_mut() {
                    if frame.max_branch_wildcards > 0 {
                        parent_branch.wildcard_count += frame.max_branch_wildcards;
                        if parent_branch.wildcard_count > 1 {
                            return Err(
                                "multiple repeating match-all wildcards in the same branch (potential ReDoS) are forbidden in safe regex patterns"
                                    .to_string(),
                            );
                        }
                    }
                    if frame.saved_parent_atom_count == 1 && frame.any_branch_starts_repeating {
                        parent_branch.starts_with_repeating = true;
                    }
                    parent_branch.last_atom_was_repeating = frame.any_branch_ends_repeating;
                }
                pos += 1;
                last_atom = AtomKind::Group {
                    had_inner_quantifier: frame.has_quantifier,
                    had_inner_alternation: frame.has_alternation,
                    ends_with_repeating: frame.any_branch_ends_repeating,
                    wildcard_count: frame.max_branch_wildcards,
                };
            }
            '|' => {
                if let (Some(group), Some(branch)) = (group_stack.last_mut(), branch_stack.last_mut()) {
                    group.has_alternation = true;
                    group.fold_branch(branch);
                    branch.reset();
                } else if let Some(branch) = branch_stack.last_mut() {
                    branch.reset();
                }
                pos += 1;
                last_atom = AtomKind::None;
            }
            '^' | '$' => {
                if let Some(branch) = branch_stack.last_mut() {
                    branch.last_closed_was_repeating = branch.last_atom_was_repeating;
                    branch.last_atom_was_repeating = false;
                }
                pos += 1;
                last_atom = AtomKind::Anchor;
            }
            '*' | '+' | '?' => {
                if ch == '?' && last_atom == AtomKind::Quantified {
                    pos += 1;
                    last_atom = AtomKind::LazyQuantified;
                    continue;
                }
                let (prev_inner_bad, is_wildcard, group_wc) = match last_atom {
                    AtomKind::Atom => (false, false, 0),
                    AtomKind::Wildcard => (false, true, 0),
                    AtomKind::Group {
                        had_inner_quantifier,
                        had_inner_alternation,
                        wildcard_count,
                        ..
                    } => (had_inner_quantifier || had_inner_alternation, false, wildcard_count),
                    _ => {
                        return Err(format!(
                            "quantifier '{}' must immediately follow a valid atom or group",
                            ch
                        ));
                    }
                };
                let is_repeating = ch == '*' || ch == '+';
                if is_repeating {
                    if prev_inner_bad {
                        return Err(
                            "nested quantifier or quantified alternation (potential ReDoS) is forbidden in safe regex patterns"
                                .to_string(),
                        );
                    }
                    if let Some(branch) = branch_stack.last_mut() {
                        if branch.last_closed_was_repeating {
                            return Err(
                                "adjacent repeating quantifiers (potential ReDoS) are forbidden in safe regex patterns"
                                    .to_string(),
                            );
                        }
                        if is_wildcard || group_wc > 0 {
                            let added = if is_wildcard { 1 } else { 0 };
                            branch.wildcard_count += added;
                            if branch.wildcard_count > 1 {
                                return Err(
                                    "multiple repeating match-all wildcards in the same branch (potential ReDoS) are forbidden in safe regex patterns"
                                        .to_string(),
                                );
                            }
                        }
                        if branch.atom_count == 1 {
                            branch.starts_with_repeating = true;
                        }
                        branch.last_atom_was_repeating = true;
                        branch.last_closed_was_repeating = false;
                    }
                } else if let Some(branch) = branch_stack.last_mut() {
                    branch.last_closed_was_repeating = false;
                }
                if let Some(top) = group_stack.last_mut() {
                    top.has_quantifier = true;
                }
                pos += 1;
                last_atom = AtomKind::Quantified;
            }
            '{' => {
                let (prev_inner_bad, is_wildcard, group_wc) = match last_atom {
                    AtomKind::Atom => (false, false, 0),
                    AtomKind::Wildcard => (false, true, 0),
                    AtomKind::Group {
                        had_inner_quantifier,
                        had_inner_alternation,
                        wildcard_count,
                        ..
                    } => (had_inner_quantifier || had_inner_alternation, false, wildcard_count),
                    _ => {
                        return Err(
                            "quantifier '{...}' must immediately follow a valid atom or group"
                                .to_string(),
                        );
                    }
                };
                pos += 1;
                let (min_q, max_q) = parse_brace_quantifier(&chars, &mut pos)?;
                let is_repeating = match max_q {
                    None => true,
                    Some(n) => n > 1,
                };
                let is_variable_repeat = match max_q {
                    None => true,
                    Some(n) => min_q != n,
                };
                let counts_as_inner_quantifier = match max_q {
                    None => true,
                    Some(n) => min_q != n || n > 1,
                };
                if prev_inner_bad && is_repeating {
                    return Err(
                        "nested quantifier or quantified alternation (potential ReDoS) is forbidden in safe regex patterns"
                            .to_string(),
                    );
                }
                if is_variable_repeat {
                    if let Some(branch) = branch_stack.last_mut() {
                        if branch.last_closed_was_repeating {
                            return Err(
                                "adjacent repeating quantifiers (potential ReDoS) are forbidden in safe regex patterns"
                                    .to_string(),
                            );
                        }
                        if is_wildcard || group_wc > 0 {
                            let added = if is_wildcard { 1 } else { 0 };
                            branch.wildcard_count += added;
                            if branch.wildcard_count > 1 {
                                return Err(
                                    "multiple repeating match-all wildcards in the same branch (potential ReDoS) are forbidden in safe regex patterns"
                                        .to_string(),
                                );
                            }
                        }
                        if branch.atom_count == 1 {
                            branch.starts_with_repeating = true;
                        }
                        branch.last_atom_was_repeating = true;
                        branch.last_closed_was_repeating = false;
                    }
                } else if let Some(branch) = branch_stack.last_mut() {
                    branch.last_closed_was_repeating = false;
                }
                if counts_as_inner_quantifier {
                    if let Some(top) = group_stack.last_mut() {
                        top.has_quantifier = true;
                    }
                }
                last_atom = AtomKind::Quantified;
            }
            '}' => {
                return Err("unmatched '}' in regex pattern".to_string());
            }
            '.' => {
                if let Some(branch) = branch_stack.last_mut() {
                    branch.begin_atom();
                }
                pos += 1;
                last_atom = AtomKind::Wildcard;
            }
            _ => {
                if let Some(branch) = branch_stack.last_mut() {
                    branch.begin_atom();
                }
                pos += 1;
                last_atom = AtomKind::Atom;
            }
        }
    }

    if !group_stack.is_empty() {
        return Err("unclosed '(' in regex pattern".to_string());
    }

    Ok(())
}

fn validate_escape(
    chars: &[char],
    pos: &mut usize,
    in_char_class: bool,
) -> Result<ClassAtom, String> {
    let Some(&esc) = chars.get(*pos) else {
        return Err("trailing '\\' escape at end of regex pattern".to_string());
    };
    *pos += 1;

    match esc {
        '1'..='9' => {
            Err("backreferences (\\1..\\9) are forbidden in safe regex patterns".to_string())
        }
        '0' => Err("octal/null escapes (\\0) are forbidden in safe regex patterns".to_string()),
        'd' | 'D' | 'w' | 'W' | 's' | 'S' => Ok(ClassAtom::ClassShorthand(esc)),
        'b' => Ok(ClassAtom::Single(0x08)),
        'B' if !in_char_class => Ok(ClassAtom::Single(0)),
        'n' => Ok(ClassAtom::Single(0x0A)),
        'r' => Ok(ClassAtom::Single(0x0D)),
        't' => Ok(ClassAtom::Single(0x09)),
        'f' => Ok(ClassAtom::Single(0x0C)),
        'v' => Ok(ClassAtom::Single(0x0B)),
        '\\' | '/' | '.' | '^' | '$' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}'
        | '|' | '-' | '"' | '\'' | ':' | ',' | ';' | '!' | '=' | '<' | '>' => {
            Ok(ClassAtom::Single(esc as u32))
        }
        'x' => {
            let mut hex = String::with_capacity(2);
            for _ in 0..2 {
                let Some(&h) = chars.get(*pos) else {
                    return Err("incomplete '\\x' hex escape in regex pattern".to_string());
                };
                if !h.is_ascii_hexdigit() {
                    return Err(format!(
                        "invalid hex digit '{}' in '\\x' escape in regex pattern",
                        h
                    ));
                }
                hex.push(h);
                *pos += 1;
            }
            let code = u32::from_str_radix(&hex, 16)
                .map_err(|_| "invalid '\\x' hex escape in regex pattern".to_string())?;
            Ok(ClassAtom::Single(code))
        }
        'u' => {
            if chars.get(*pos) == Some(&'{') {
                Err(
                    "\\u{...} unicode code point escapes are unsupported without JS /u mode in safe regex patterns (use \\uXXXX instead)"
                        .to_string(),
                )
            } else {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(&h) = chars.get(*pos) else {
                        return Err("incomplete '\\u' unicode escape in regex pattern".to_string());
                    };
                    if !h.is_ascii_hexdigit() {
                        return Err(format!(
                            "invalid hex digit '{}' in '\\u' escape in regex pattern",
                            h
                        ));
                    }
                    hex.push(h);
                    *pos += 1;
                }
                let code = u32::from_str_radix(&hex, 16)
                    .map_err(|_| "invalid '\\u' unicode escape in regex pattern".to_string())?;
                if (0xD800..=0xDFFF).contains(&code) {
                    return Err(format!(
                        "lone UTF-16 surrogate escape '\\u{:04X}' is forbidden in safe regex patterns",
                        code
                    ));
                }
                Ok(ClassAtom::Single(code))
            }
        }
        other => Err(format!(
            "unsupported escape sequence '\\{}' in regex pattern",
            other
        )),
    }
}

fn parse_char_class(chars: &[char], pos: &mut usize) -> Result<bool, String> {
    let negated = chars.get(*pos) == Some(&'^');
    if negated {
        *pos += 1;
    }
    let mut has_item = false;
    let mut has_d = false;
    let mut has_big_d = false;
    let mut has_w = false;
    let mut has_big_w = false;
    let mut has_s = false;
    let mut has_big_s = false;
    let mut prev_atom: Option<ClassAtom> = None;
    while let Some(&ch) = chars.get(*pos) {
        if ch == ']' {
            *pos += 1;
            if !has_item {
                return Err("empty character class '[]' is forbidden in regex pattern".to_string());
            }
            let is_match_all = !negated
                && ((has_d && has_big_d) || (has_w && has_big_w) || (has_s && has_big_s));
            return Ok(is_match_all);
        }
        if ch == '-'
            && prev_atom.is_some()
            && matches!(chars.get(*pos + 1), Some(&next) if next != ']')
        {
            *pos += 1;
            let end_atom = match chars.get(*pos).copied() {
                Some('\\') => {
                    *pos += 1;
                    validate_escape(chars, pos, true)?
                }
                Some(end_ch) => {
                    *pos += 1;
                    ClassAtom::Single(end_ch as u32)
                }
                None => {
                    return Err("unclosed '[' character class in regex pattern".to_string());
                }
            };
            match (prev_atom.take(), end_atom) {
                (Some(ClassAtom::Single(lo)), ClassAtom::Single(hi)) => {
                    if lo > hi {
                        return Err(format!(
                            "inverted character class range in '[...]' (U+{:04X} > U+{:04X})",
                            lo, hi
                        ));
                    }
                }
                _ => {
                    return Err(
                        "character class shorthand (\\d, \\w, \\s) cannot be used as a range endpoint in '[...]'"
                            .to_string(),
                    );
                }
            }
            has_item = true;
            continue;
        }
        if ch == '\\' {
            *pos += 1;
            let atom = validate_escape(chars, pos, true)?;
            if let ClassAtom::ClassShorthand(sc) = atom {
                match sc {
                    'd' => has_d = true,
                    'D' => has_big_d = true,
                    'w' => has_w = true,
                    'W' => has_big_w = true,
                    's' => has_s = true,
                    'S' => has_big_s = true,
                    _ => {}
                }
            }
            prev_atom = Some(atom);
            has_item = true;
            continue;
        }
        *pos += 1;
        prev_atom = Some(ClassAtom::Single(ch as u32));
        has_item = true;
    }
    Err("unclosed '[' character class in regex pattern".to_string())
}

fn parse_brace_quantifier(chars: &[char], pos: &mut usize) -> Result<(u32, Option<u32>), String> {
    let mut min_buf = String::new();
    while let Some(&ch) = chars.get(*pos) {
        if ch.is_ascii_digit() {
            min_buf.push(ch);
            *pos += 1;
        } else {
            break;
        }
    }
    if min_buf.is_empty() {
        return Err("invalid '{...}' quantifier: expected minimum repeat count".to_string());
    }
    let min_val = min_buf
        .parse::<u32>()
        .map_err(|_| "invalid '{...}' quantifier bound".to_string())?;
    if min_val > MAX_REGEX_QUANTIFIER_BOUND {
        return Err(format!(
            "regex quantifier bound {} exceeds maximum ({})",
            min_val, MAX_REGEX_QUANTIFIER_BOUND
        ));
    }

    match chars.get(*pos).copied() {
        Some('}') => {
            *pos += 1;
            Ok((min_val, Some(min_val)))
        }
        Some(',') => {
            *pos += 1;
            let mut max_buf = String::new();
            while let Some(&ch) = chars.get(*pos) {
                if ch.is_ascii_digit() {
                    max_buf.push(ch);
                    *pos += 1;
                } else {
                    break;
                }
            }
            if chars.get(*pos) != Some(&'}') {
                return Err("unclosed or invalid '{...}' quantifier in regex pattern".to_string());
            }
            *pos += 1;
            if max_buf.is_empty() {
                Ok((min_val, None))
            } else {
                let max_val = max_buf
                    .parse::<u32>()
                    .map_err(|_| "invalid '{...}' quantifier bound".to_string())?;
                if max_val > MAX_REGEX_QUANTIFIER_BOUND {
                    return Err(format!(
                        "regex quantifier bound {} exceeds maximum ({})",
                        max_val, MAX_REGEX_QUANTIFIER_BOUND
                    ));
                }
                if min_val > max_val {
                    return Err(format!(
                        "regex quantifier min ({}) cannot exceed max ({})",
                        min_val, max_val
                    ));
                }
                Ok((min_val, Some(max_val)))
            }
        }
        _ => Err("unclosed or invalid '{...}' quantifier in regex pattern".to_string()),
    }
}

pub fn validate_constrained_type(
    file: &str,
    base: &str,
    constraints: &[TypeConstraint],
    span: Span,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<ResolvedConstraints> {
    if !matches!(base, "int" | "float" | "string") {
        diagnostics.push(
            Diagnostic::error(
                ERR_TYPE,
                format!("type `{}` does not support parameter constraints", base),
                file,
                span,
            )
            .with_hint("constraints are supported on `int`, `float`, `string`, and `enum(...)`"),
        );
        return None;
    }

    if constraints.is_empty() {
        diagnostics.push(
            Diagnostic::error(
                ERR_TYPE,
                format!("constrained type `{}()` must specify at least one constraint", base),
                file,
                span,
            )
            .with_hint(match base {
                "int" => "specify `min: <int>` and/or `max: <int>`",
                "float" => "specify `min: <float>` and/or `max: <float>`",
                _ => "specify `min: <int>`, `max: <int>`, and/or `pattern: \"<regex>\"`",
            }),
        );
        return None;
    }

    let mut seen_keys: Vec<&str> = Vec::with_capacity(constraints.len());
    match base {
        "int" => {
            let mut min_v: Option<i64> = None;
            let mut max_v: Option<i64> = None;
            let mut valid = true;

            for c in constraints {
                if seen_keys.contains(&c.key.as_str()) {
                    push_type_err(
                        diagnostics,
                        format!("duplicate constraint `{}` on `int`", c.key),
                        file,
                        c.key_span,
                    );
                    valid = false;
                    continue;
                }
                seen_keys.push(c.key.as_str());
                match c.key.as_str() {
                    "min" => match &c.value {
                        ConstraintValue::Int(v, _) => min_v = Some(*v),
                        _ => {
                            push_type_err(
                                diagnostics,
                                "constraint `min` on `int` must be an integer literal",
                                file,
                                c.span,
                            );
                            valid = false;
                        }
                    },
                    "max" => match &c.value {
                        ConstraintValue::Int(v, _) => max_v = Some(*v),
                        _ => {
                            push_type_err(
                                diagnostics,
                                "constraint `max` on `int` must be an integer literal",
                                file,
                                c.span,
                            );
                            valid = false;
                        }
                    },
                    other => {
                        push_type_err_hint(
                            diagnostics,
                            format!("unknown constraint `{}` on `int`", other),
                            file,
                            c.key_span,
                            "expected `min` or `max`",
                        );
                        valid = false;
                    }
                }
            }

            if let (Some(lo), Some(hi)) = (min_v, max_v) {
                if lo > hi {
                    push_type_err(
                        diagnostics,
                        format!("invalid `int` bounds: `min` ({}) cannot exceed `max` ({})", lo, hi),
                        file,
                        span,
                    );
                    valid = false;
                }
            }

            if valid {
                Some(ResolvedConstraints::Int {
                    min: min_v,
                    max: max_v,
                })
            } else {
                None
            }
        }
        "float" => {
            let mut min_v: Option<f64> = None;
            let mut max_v: Option<f64> = None;
            let mut valid = true;

            for c in constraints {
                if seen_keys.contains(&c.key.as_str()) {
                    push_type_err(
                        diagnostics,
                        format!("duplicate constraint `{}` on `float`", c.key),
                        file,
                        c.key_span,
                    );
                    valid = false;
                    continue;
                }
                seen_keys.push(c.key.as_str());
                match c.key.as_str() {
                    "min" | "max" => {
                        let parsed = match &c.value {
                            ConstraintValue::Float(f, _) => Some(*f),
                            ConstraintValue::Int(i, _) => Some(*i as f64),
                            _ => None,
                        };
                        match parsed {
                            Some(f) if f.is_finite() => {
                                if c.key == "min" {
                                    min_v = Some(f);
                                } else {
                                    max_v = Some(f);
                                }
                            }
                            Some(_) => {
                                push_type_err(
                                    diagnostics,
                                    format!("constraint `{}` on `float` must be finite", c.key),
                                    file,
                                    c.span,
                                );
                                valid = false;
                            }
                            None => {
                                push_type_err(
                                    diagnostics,
                                    format!(
                                        "constraint `{}` on `float` must be a numeric literal",
                                        c.key
                                    ),
                                    file,
                                    c.span,
                                );
                                valid = false;
                            }
                        }
                    }
                    other => {
                        push_type_err_hint(
                            diagnostics,
                            format!("unknown constraint `{}` on `float`", other),
                            file,
                            c.key_span,
                            "expected `min` or `max`",
                        );
                        valid = false;
                    }
                }
            }

            if let (Some(lo), Some(hi)) = (min_v, max_v) {
                if lo > hi {
                    push_type_err(
                        diagnostics,
                        format!(
                            "invalid `float` bounds: `min` ({}) cannot exceed `max` ({})",
                            format_json_number(lo),
                            format_json_number(hi)
                        ),
                        file,
                        span,
                    );
                    valid = false;
                }
            }

            if valid {
                Some(ResolvedConstraints::Float {
                    min: min_v,
                    max: max_v,
                })
            } else {
                None
            }
        }
        "string" => {
            let mut min_v: Option<u64> = None;
            let mut max_v: Option<u64> = None;
            let mut pattern_v: Option<String> = None;
            let mut has_pattern = false;
            let mut valid = true;

            for c in constraints {
                if seen_keys.contains(&c.key.as_str()) {
                    push_type_err(
                        diagnostics,
                        format!("duplicate constraint `{}` on `string`", c.key),
                        file,
                        c.key_span,
                    );
                    valid = false;
                    continue;
                }
                seen_keys.push(c.key.as_str());
                match c.key.as_str() {
                    "min" | "max" => match &c.value {
                        ConstraintValue::Int(v, _) => {
                            if *v < 0 {
                                push_type_err(
                                    diagnostics,
                                    format!(
                                        "constraint `{}` on `string` cannot be negative (got {})",
                                        c.key, v
                                    ),
                                    file,
                                    c.span,
                                );
                                valid = false;
                            } else if c.key == "min" {
                                min_v = Some(*v as u64);
                            } else {
                                max_v = Some(*v as u64);
                            }
                        }
                        _ => {
                            push_type_err(
                                diagnostics,
                                format!(
                                    "constraint `{}` on `string` must be a non-negative integer literal",
                                    c.key
                                ),
                                file,
                                c.span,
                            );
                            valid = false;
                        }
                    },
                    "pattern" => {
                        has_pattern = true;
                        match &c.value {
                            ConstraintValue::String(pat, pat_span) => {
                                if let Err(reason) = validate_safe_regex(pat) {
                                    push_type_err_hint(
                                        diagnostics,
                                        format!("invalid `string` regex pattern: {}", reason),
                                        file,
                                        *pat_span,
                                        "use a safe regex (<=256 bytes, balanced groups/classes, valid ranges, no backreferences, lookarounds, \\u{...}, or nested quantifiers)",
                                    );
                                    valid = false;
                                } else {
                                    pattern_v = Some(pat.clone());
                                }
                            }
                            _ => {
                                push_type_err(
                                    diagnostics,
                                    "constraint `pattern` on `string` must be a string literal",
                                    file,
                                    c.span,
                                );
                                valid = false;
                            }
                        }
                    }
                    other => {
                        push_type_err_hint(
                            diagnostics,
                            format!("unknown constraint `{}` on `string`", other),
                            file,
                            c.key_span,
                            "expected `min`, `max`, or `pattern`",
                        );
                        valid = false;
                    }
                }
            }

            if has_pattern {
                match max_v {
                    None => {
                        push_type_err_hint(
                            diagnostics,
                            "constrained `string` with `pattern` requires an explicit `max` length bound (1..=4096) to prevent polynomial ReDoS",
                            file,
                            span,
                            "add `max: <1..=4096>`, e.g. `string(max: 256, pattern: \"...\")`",
                        );
                        valid = false;
                    }
                    Some(m) if m < 1 || m > MAX_PATTERN_STRING_LEN => {
                        push_type_err_hint(
                            diagnostics,
                            format!(
                                "constrained `string` with `pattern` requires `max` in 1..={} (got {})",
                                MAX_PATTERN_STRING_LEN, m
                            ),
                            file,
                            span,
                            "choose a `max` length between 1 and 4096",
                        );
                        valid = false;
                    }
                    Some(_) => {}
                }
            }

            if let (Some(lo), Some(hi)) = (min_v, max_v) {
                if lo > hi {
                    push_type_err(
                        diagnostics,
                        format!(
                            "invalid `string` length bounds: `min` ({}) cannot exceed `max` ({})",
                            lo, hi
                        ),
                        file,
                        span,
                    );
                    valid = false;
                }
            }

            if valid {
                Some(ResolvedConstraints::String {
                    min: min_v,
                    max: max_v,
                    pattern: pattern_v,
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

pub fn validate_enum_type(
    file: &str,
    variants: &[EnumVariant],
    span: Span,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<String> {
    if variants.is_empty() {
        push_type_err_hint(
            diagnostics,
            "`enum()` must declare at least one string literal variant",
            file,
            span,
            "example: `enum(\"USD\", \"EUR\", \"GBP\")`",
        );
        return Vec::new();
    }

    let mut seen: Vec<&str> = Vec::with_capacity(variants.len());
    let mut out = Vec::with_capacity(variants.len());
    for v in variants {
        match v {
            EnumVariant::String(s, v_span) => {
                if seen.contains(&s.as_str()) {
                    push_type_err(
                        diagnostics,
                        format!("duplicate enum variant `{}`", s),
                        file,
                        *v_span,
                    );
                } else {
                    seen.push(s.as_str());
                    out.push(s.clone());
                }
            }
            EnumVariant::Invalid(v_span) => {
                push_type_err(
                    diagnostics,
                    "enum variants must be string literals",
                    file,
                    *v_span,
                );
            }
        }
    }
    out
}

pub fn extract_resolved_constraints_lossy(
    base: &str,
    constraints: &[TypeConstraint],
) -> Option<ResolvedConstraints> {
    match base {
        "int" => {
            let mut min = None;
            let mut max = None;
            for c in constraints {
                match (c.key.as_str(), &c.value) {
                    ("min", ConstraintValue::Int(v, _)) => min = Some(*v),
                    ("max", ConstraintValue::Int(v, _)) => max = Some(*v),
                    _ => {}
                }
            }
            Some(ResolvedConstraints::Int { min, max })
        }
        "float" => {
            let mut min = None;
            let mut max = None;
            for c in constraints {
                let val = match &c.value {
                    ConstraintValue::Float(f, _) if f.is_finite() => Some(*f),
                    ConstraintValue::Int(i, _) => Some(*i as f64),
                    _ => None,
                };
                match (c.key.as_str(), val) {
                    ("min", Some(f)) => min = Some(f),
                    ("max", Some(f)) => max = Some(f),
                    _ => {}
                }
            }
            Some(ResolvedConstraints::Float { min, max })
        }
        "string" => {
            let mut min = None;
            let mut max = None;
            let mut pattern = None;
            for c in constraints {
                match (c.key.as_str(), &c.value) {
                    ("min", ConstraintValue::Int(v, _)) if *v >= 0 => min = Some(*v as u64),
                    ("max", ConstraintValue::Int(v, _)) if *v >= 0 => max = Some(*v as u64),
                    ("pattern", ConstraintValue::String(s, _)) => pattern = Some(s.clone()),
                    _ => {}
                }
            }
            Some(ResolvedConstraints::String { min, max, pattern })
        }
        _ => None,
    }
}

pub fn extract_enum_variants_lossy(variants: &[EnumVariant]) -> Vec<String> {
    variants
        .iter()
        .filter_map(|v| match v {
            EnumVariant::String(s, _) => Some(s.clone()),
            EnumVariant::Invalid(_) => None,
        })
        .collect()
}

pub fn type_has_constraints(ty: &TypeExpr) -> bool {
    match ty {
        TypeExpr::Constrained(_) | TypeExpr::Enum(_) => true,
        TypeExpr::Untrusted(inner, _) | TypeExpr::Secret(inner, _) | TypeExpr::List(inner, _) => {
            type_has_constraints(inner)
        }
        TypeExpr::Named(_, _) => false,
    }
}

/// Returns true when a tool parameter type requires a generated `.strict()` Zod `ParamsSchema`
/// (either inline refinement constraints/enum, or a declared `Schema` / `List<Schema>`).
pub fn type_needs_zod_param_schema(
    ty: &TypeExpr,
    schemas: &std::collections::HashMap<String, crate::checker::SchemaInfo>,
) -> bool {
    match ty {
        TypeExpr::Constrained(_) | TypeExpr::Enum(_) => true,
        TypeExpr::Untrusted(inner, _) | TypeExpr::Secret(inner, _) | TypeExpr::List(inner, _) => {
            type_needs_zod_param_schema(inner, schemas)
        }
        TypeExpr::Named(name, _) => schemas.contains_key(name),
    }
}

/// Formats a `TypeExpr` in canonical cross-language (Rust <-> TS) form.
/// Unconstrained types remain 100% byte-identical to v0.1.5.
pub fn format_canonical_type_expr(ty: &TypeExpr) -> String {
    match ty {
        TypeExpr::Named(name, _) => name.clone(),
        TypeExpr::Untrusted(inner, _) => {
            format!("Untrusted<{}>", format_canonical_type_expr(inner))
        }
        TypeExpr::Secret(inner, _) => format!("Secret<{}>", format_canonical_type_expr(inner)),
        TypeExpr::List(inner, _) => format!("List<{}>", format_canonical_type_expr(inner)),
        TypeExpr::Enum(e) => {
            let mut out = String::from("enum(");
            for (idx, v) in extract_enum_variants_lossy(&e.variants).iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&json_quote(v));
            }
            out.push(')');
            out
        }
        TypeExpr::Constrained(c) => {
            let mut out = String::new();
            let mut wrote_any = false;
            let push_sep = |buf: &mut String, wrote: &mut bool, base: &str| {
                if *wrote {
                    buf.push(',');
                } else {
                    buf.push_str(base);
                    buf.push('(');
                    *wrote = true;
                }
            };
            match extract_resolved_constraints_lossy(&c.base, &c.constraints) {
                Some(ResolvedConstraints::Int { min, max }) => {
                    if let Some(m) = min {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "min:{}", m);
                    }
                    if let Some(m) = max {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "max:{}", m);
                    }
                }
                Some(ResolvedConstraints::Float { min, max }) => {
                    if let Some(m) = min {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "min:{}", format_json_number(m));
                    }
                    if let Some(m) = max {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "max:{}", format_json_number(m));
                    }
                }
                Some(ResolvedConstraints::String { min, max, pattern }) => {
                    if let Some(m) = min {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "min:{}", m);
                    }
                    if let Some(m) = max {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "max:{}", m);
                    }
                    if let Some(p) = pattern {
                        push_sep(&mut out, &mut wrote_any, &c.base);
                        let _ = write!(&mut out, "pattern:{}", json_quote(&p));
                    }
                }
                None => {}
            }
            if wrote_any {
                out.push(')');
                out
            } else {
                c.base.clone()
            }
        }
    }
}

pub fn constraint_metadata_json(ty: &TypeExpr) -> Option<JsonVal> {
    match ty {
        TypeExpr::Untrusted(inner, _) | TypeExpr::Secret(inner, _) => {
            constraint_metadata_json(inner)
        }
        TypeExpr::List(inner, _) => {
            constraint_metadata_json(inner).map(|meta| JsonVal::obj(vec![("items", meta)]))
        }
        TypeExpr::Enum(e) => {
            let vals: Vec<JsonVal> = extract_enum_variants_lossy(&e.variants)
                .into_iter()
                .map(JsonVal::String)
                .collect();
            Some(JsonVal::obj(vec![("enum", JsonVal::arr(vals))]))
        }
        TypeExpr::Constrained(c) => {
            let mut entries: Vec<(&str, JsonVal)> = Vec::new();
            match extract_resolved_constraints_lossy(&c.base, &c.constraints)? {
                ResolvedConstraints::Int { min, max } => {
                    if let Some(m) = min {
                        entries.push(("min", JsonVal::Number(m as f64)));
                    }
                    if let Some(m) = max {
                        entries.push(("max", JsonVal::Number(m as f64)));
                    }
                }
                ResolvedConstraints::Float { min, max } => {
                    if let Some(m) = min {
                        entries.push(("min", JsonVal::Number(m)));
                    }
                    if let Some(m) = max {
                        entries.push(("max", JsonVal::Number(m)));
                    }
                }
                ResolvedConstraints::String { min, max, pattern } => {
                    if let Some(m) = min {
                        entries.push(("min", JsonVal::Number(m as f64)));
                    }
                    if let Some(m) = max {
                        entries.push(("max", JsonVal::Number(m as f64)));
                    }
                    if let Some(p) = pattern {
                        entries.push(("pattern", JsonVal::String(p)));
                    }
                }
            }
            if entries.is_empty() {
                None
            } else {
                Some(JsonVal::obj(entries))
            }
        }
        TypeExpr::Named(_, _) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_regex_accepts_common_patterns_and_rejects_redos() {
        for ok in [
            "^inv_[A-Za-z0-9]{1,12}$",
            "^[a-z0-9._%+-]+@[a-z0-9.-]+\\.[a-z]{2,10}$",
            "^(?:USD|EUR|GBP)$",
            "^\\d{4}-\\d{2}-\\d{2}$",
            "^https:\\/\\/example\\.com\\/api\\/[a-z]+$",
            "^https://api.stripe.com/v1/[a-z0-9_]+$",
            "^[a-z0-9-]+/[a-z0-9._-]+$",
            "^application/json$",
            "/; process.exit(1); //",
            "\" + process.exit(1) + \"",
            "^[a-z0-9_-]+$",
            "^[-a-z]+$",
            "^[a-z-]+$",
            "^[a-z-0]+$",
            "^(foo)?bar$",
            "^[a-z]+?$",
            "^https://api.stripe.com/v1/[a-z0-9_]+/[a-z0-9_]+$",
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            "^\\d+\\.\\d+\\.\\d+$",
            "^.*$",
        ] {
            assert!(validate_safe_regex(ok).is_ok(), "expected valid regex: {}", ok);
        }

        for bad in [
            "",
            "(a+)+",
            "(a*)*",
            "(.+)+",
            "(a{1,5})+",
            "((a+))+",
            "(a)\\1",
            "(?=foo)bar",
            "(?!foo)bar",
            "(?<=foo)bar",
            "(?<!foo)bar",
            "abc[def",
            "(abc",
            "abc)",
            "a\\q",
            "abc\\",
            "a++",
            "a+?+",
            "+abc",
            "^+",
            "(*a)",
            "\\b+",
            "[]",
            "[^]",
            "[z-a]",
            "[9-0]",
            "[\\x7a-\\x61]",
            "[\\u007a-\\u0061]",
            "[\\u{61}-\\u{7a}]",
            "[a--]",
            "[a-\\-]",
            "[\\d-a]",
            "[a-\\w]",
            "a{5,2}",
            "a{4097}",
            "a{9999}",
            "a\nb",
            // Wave 4C: F-04 (quantified alternation, adjacent repeats, multi-wildcard)
            "^(a|a)+$",
            "^(a|ab)*$",
            "^(?:\\w|\\d){1,50}$",
            "^((a|b))+$",
            "^.*a.*a.*b$",
            "^[\\s\\S]*a[\\s\\S]*b$",
            "^(?:.*)a(?:.*)$",
            "^a+a+$",
            "^[a-z]+[a-z]+$",
            "^\\w+\\w+$",
            "^(?:a+)(?:a+)$",
            // Wave 4C: F-05 (non-BMP & lone UTF-16 surrogates)
            "^[😀-😁]+$",
            "^[\\uDF00-😀]+$",
            "^😀$",
            "^\\uD800$",
            "^\\uDFFF$",
        ] {
            assert!(
                validate_safe_regex(bad).is_err(),
                "expected invalid regex: {:?}",
                bad
            );
        }

        let too_long = "a".repeat(MAX_REGEX_PATTERN_BYTES + 1);
        assert!(validate_safe_regex(&too_long).is_err());
    }
}
