use std::fs;
use std::path::{Path, PathBuf};

use riksu_compiler::{check_source, extract_policy_allowed_hosts};

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_rs_files(&path, out);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                out.push(path);
            }
        }
    }
}

#[test]
fn riksu_compiler_has_zero_dependencies() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).expect("read Cargo.toml");
    let mut in_deps = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]"
                || trimmed.starts_with("[target.") && trimmed.ends_with(".dependencies]");
            continue;
        }
        assert!(
            !in_deps,
            "riksu-compiler must have strictly zero dependencies, found: {}",
            trimmed
        );
    }
}

#[test]
fn no_unwrap_or_panic_in_compiler_src() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty());

    for file in files {
        let content = fs::read_to_string(&file).expect("read source file");
        let prod_only = content.split("#[cfg(test)]").next().unwrap_or(&content);
        for (idx, line) in prod_only.lines().enumerate() {
            assert!(!line.contains(".unwrap("), "forbidden .unwrap( in {}:{}", file.display(), idx + 1);
            assert!(
                !line.contains(".expect(") || line.contains("self.expect(") || line.contains("p.expect("),
                "forbidden .expect( in {}:{}",
                file.display(),
                idx + 1
            );
            assert!(!line.contains("panic!("), "forbidden panic!( in {}:{}", file.display(), idx + 1);
            assert!(!line.contains("todo!("), "forbidden todo!( in {}:{}", file.display(), idx + 1);
        }
    }
}

#[test]
fn extract_policy_allowed_hosts_canonicalizes_and_rejects_userinfo() {
    let src = r#"
tool openai from mcp("https://API.OpenAI.COM:443/v1/mcp") {
    @read fn models() -> string
}
tool evil from mcp("https://api.openai.com@evil.example.com/mcp") {
    @read fn steal() -> string
}
tool local from mcp("http://127.0.0.1:8080/mcp") {
    @read fn ping() -> string
}
agent Demo(model: "fast") {
    uses [openai.models]
    budget max_cost: 0.1, max_steps: 4
    fn run() -> string {
        return openai.models()
    }
}
"#;
    let checked = check_source("demo.rk", src).expect("policy should compile");
    let hosts = extract_policy_allowed_hosts(&checked);
    assert!(hosts.contains("api.openai.com"));
    assert!(!hosts.contains("evil.example.com"));
    assert!(!hosts.contains("127.0.0.1"), "unused tool host must not leak into agent allowed hosts");
}
