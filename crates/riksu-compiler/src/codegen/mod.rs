pub mod manifest;
pub mod typescript;

use crate::checker::CheckedProgram;

#[derive(Debug, Clone)]
pub struct CompileOutput {
    pub typescript: String,
    pub manifest_json: String,
}

pub fn generate(checked: &CheckedProgram) -> CompileOutput {
    CompileOutput {
        typescript: typescript::emit_typescript(checked),
        manifest_json: manifest::emit_manifest(checked),
    }
}
