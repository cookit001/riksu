pub mod attest;
pub mod checker;
pub mod codegen;
pub mod constraints;
pub mod diagnostics;
pub mod io_safety;
pub mod json;
pub mod lexer;
pub mod lockfile;
pub mod parser;
pub mod replay;
pub mod sha256;

use checker::CheckedProgram;
use codegen::CompileOutput;
use diagnostics::Diagnostic;

pub fn check_source(file: &str, source: &str) -> Result<CheckedProgram, Vec<Diagnostic>> {
    let tokens = lexer::lex(file, source)?;
    let program = parser::parse(file, tokens)?;
    let mut checked = checker::check(file, program)?;
    checked.source_sha256 = sha256::sha256_hex(source.as_bytes());
    Ok(checked)
}

pub fn compile_source_checked(
    file: &str,
    source: &str,
) -> Result<(CheckedProgram, CompileOutput), Vec<Diagnostic>> {
    let checked = check_source(file, source)?;
    let output = codegen::generate(&checked);
    Ok((checked, output))
}

pub fn compile_source(file: &str, source: &str) -> Result<CompileOutput, Vec<Diagnostic>> {
    let checked = check_source(file, source)?;
    Ok(codegen::generate(&checked))
}

pub fn lock_source(file: &str, source: &str) -> Result<String, Vec<Diagnostic>> {
    let checked = check_source(file, source)?;
    Ok(lockfile::generate_lockfile(&checked))
}

/// Verifies a `riksu.lock` JSON payload against a parsed `.rk` program's tools and schemas.
/// Decoupled from agent-body Law 2 / Law 4 errors so lockfile verification works independently.
pub fn verify_lockfile_source(
    file: &str,
    source: &str,
    lock_json: &str,
) -> Result<lockfile::LockfileVerification, Vec<Diagnostic>> {
    let tokens = lexer::lex(file, source)?;
    let program = parser::parse(file, tokens)?;
    Ok(lockfile::verify_lockfile_for_program(file, &program, lock_json))
}

/// Runs the real checker with taint-flow tracing enabled, returning AST summaries,
/// security-meaningful taint nodes/edges, and diagnostics even when compilation fails.
pub fn inspect_taint_graph_source(file: &str, source: &str) -> checker::TaintInspection {
    let tokens = match lexer::lex(file, source) {
        Ok(t) => t,
        Err(diags) => {
            return checker::TaintInspection {
                ok: false,
                diagnostics: diags,
                ast_summary: checker::AstSummary {
                    tools: Vec::new(),
                    schemas: Vec::new(),
                    agents: Vec::new(),
                },
                nodes: Vec::new(),
                edges: Vec::new(),
            };
        }
    };
    let program = match parser::parse(file, tokens) {
        Ok(p) => p,
        Err(diags) => {
            return checker::TaintInspection {
                ok: false,
                diagnostics: diags,
                ast_summary: checker::AstSummary {
                    tools: Vec::new(),
                    schemas: Vec::new(),
                    agents: Vec::new(),
                },
                nodes: Vec::new(),
                edges: Vec::new(),
            };
        }
    };
    checker::inspect_taint_graph(file, program)
}

/// Extracts the canonical lowercase pinned hostnames allowed by a compiled `.rk` policy.
/// Strictly zero-dependency and panic-free.
/// Rejects URLs with userinfo (`@`), non-http(s) schemes, control/whitespace bytes, or empty hosts.
pub fn extract_policy_allowed_hosts(checked: &CheckedProgram) -> std::collections::BTreeSet<String> {
    let mut hosts = std::collections::BTreeSet::new();
    if !checked.proofs.is_empty() {
        for proof in &checked.proofs {
            for cap in &proof.law1_capabilities {
                if let Some(host) = extract_strict_url_host(&cap.mcp_url) {
                    hosts.insert(host);
                }
            }
        }
    } else {
        for tool in checked.tools.values() {
            if let Some(host) = extract_strict_url_host(&tool.decl.mcp_url) {
                hosts.insert(host);
            }
        }
    }
    hosts
}

fn extract_strict_url_host(raw_url: &str) -> Option<String> {
    let s = raw_url.trim();
    if s.is_empty() || s.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return None;
    }
    let lower_prefix_ok = s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://")
        || s.len() >= 7 && s[..7].eq_ignore_ascii_case("http://");
    if !lower_prefix_ok {
        return None;
    }
    let after_scheme = if s.len() >= 8 && s[..8].eq_ignore_ascii_case("https://") {
        &s[8..]
    } else {
        &s[7..]
    };
    let authority_end = after_scheme
        .find(|c| c == '/' || c == '?' || c == '#')
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }
    let host_raw = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let inner = &rest[..close];
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let port_str = after.strip_prefix(':')?;
            if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.') {
            return None;
        }
        inner.to_ascii_lowercase()
    } else {
        let (h, port_opt) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if let Some(p) = port_opt {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        let h_trimmed = h.trim_end_matches('.');
        if h_trimmed.is_empty()
            || !h_trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return None;
        }
        h_trimmed.to_ascii_lowercase()
    };
    Some(host_raw)
}

