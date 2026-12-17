pub mod attest;
pub mod checker;
pub mod codegen;
pub mod diagnostics;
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
    checker::check(file, program)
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
