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
