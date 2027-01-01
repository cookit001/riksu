use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use riksu::attest::{
    generate_attestation, verify_attestation, verify_attestation_for_trace, AttestInputs,
};
use riksu::codegen::typescript::json_quote;
use riksu::diagnostics::{ERR_ATTEST, ERR_LEXER, ERR_LOCKFILE_JSON, ERR_PARSER, ERR_REPLAY};
use riksu::io_safety::{
    read_file_bounded_bytes, read_file_bounded_utf8, resolve_workspace_write_path,
    strip_windows_verbatim_prefix, validate_raw_write_target, write_confined_init_files,
    MAX_ARGS_FILE_BYTES, MAX_ATTESTED_ARTIFACT_BYTES, MAX_JSON_FILE_BYTES, MAX_SOURCE_FILE_BYTES,
};
use riksu::json::{parse_json, JsonVal};
use riksu::lockfile::compare_lockfile_server_urls;
use riksu::replay::{parse_and_validate_trace_with_options, TraceVerifyOptions};
use riksu::sha256::constant_time_eq_bytes;
use riksu::{check_source, compile_source_checked, lock_source};

mod gate_cmd;
mod vault_cmd;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const FORBIDDEN_MCP_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "te",
    "trailer",
    "proxy-connection",
    "content-type",
    "accept",
];

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, i32> {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = env::temp_dir().join(format!("{}_{}_{}_{}", prefix, process::id(), ts, seq));
        if let Err(err) = fs::create_dir_all(&dir) {
            eprintln!(
                "error: failed to create temp directory `{}`: {}",
                dir.display(),
                err
            );
            return Err(1);
        }
        Ok(Self { path: dir })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn print_usage() {
    eprintln!("Riksu v{} Compiler", env!("CARGO_PKG_VERSION"));
    eprintln!("Usage:");
    eprintln!("  riksu init [dir] [--ts] [--dir <path>] [--force] [--allow-outside-workspace]");
    eprintln!("  riksu check <input.rk>");
    eprintln!("  riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>] [--allow-outside-workspace]");
    eprintln!("  riksu verify <file.attest.json | trace.rktrace> [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin] [--allow-absolute-paths]");
    eprintln!("  riksu lock <input.rk> [--out <path>] [--live] [--strict-new-servers] [--allow-outside-workspace]");
    eprintln!("  riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace> [--signing-key <ENV_VAR>]] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>] [--allow-outside-workspace]");
    eprintln!("  riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only] [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin]");
    eprintln!("  riksu vault <init|add|list|remove> ...");
    eprintln!("  riksu gate <exec|info> ...");
    eprintln!("  riksu --version");
    eprintln!("  riksu help [subcommand]");
}

fn print_top_level_help() {
    println!("Riksu v{} Compiler", env!("CARGO_PKG_VERSION"));
    println!("Usage:");
    println!("  riksu init [dir] [--ts] [--dir <path>] [--force] [--allow-outside-workspace]");
    println!("  riksu check <input.rk>");
    println!("  riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>] [--allow-outside-workspace]");
    println!("  riksu verify <file.attest.json | trace.rktrace> [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin] [--allow-absolute-paths]");
    println!("  riksu lock <input.rk> [--out <path>] [--live] [--strict-new-servers] [--allow-outside-workspace]");
    println!("  riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace> [--signing-key <ENV_VAR>]] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>] [--allow-outside-workspace]");
    println!("  riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only] [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin]");
    println!("  riksu vault <init|add|list|remove> ...");
    println!("  riksu gate <exec|info> ...");
    println!("  riksu --version");
    println!("  riksu help [subcommand]");
}

fn subcommand_help(subcmd: &str) -> Option<&'static str> {
    match subcmd {
        "init" => Some(concat!(
            "Usage: riksu init [dir] [--ts] [--dir <path>] [--force] [--allow-outside-workspace]\n",
            "\n",
            "Scaffold a new Riksu agent project or TypeScript builder workspace in [dir] (defaults to `.`).\n",
            "\n",
            "Options:\n",
            "  --ts                           Scaffold a zero-friction TypeScript workspace (riksu.policy.ts, riksu.verify.ts)\n",
            "  --dir <path>                   Target directory path (defaults to current working directory)\n",
            "  -f, --force                    Overwrite existing regular project files (`--force` never bypasses symlink/junction/traversal confinement in `--ts` mode)\n",
            "  --allow-outside-workspace      Allow writing outside the current workspace directory\n",
            "  -h, --help                     Print help information\n",
        )),
        "check" => Some(concat!(
            "Usage: riksu check <input.rk>\n",
            "\n",
            "Parse, type-check, and verify all 5 Riksu compile-time security laws.\n",
            "\n",
            "Options:\n",
            "  -h, --help                     Print help information\n",
        )),
        "build" => Some(concat!(
            "Usage: riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>] [--allow-outside-workspace]\n",
            "\n",
            "Compile <input.rk> into ejectable TypeScript and an A2A agent.json manifest.\n",
            "\n",
            "Options:\n",
            "  --out-dir <dir>                Output directory for generated artifacts\n",
            "  --attest                       Emit <stem>.attest.json build attestation\n",
            "  --signing-key <ENV_VAR>        Env var containing HMAC-SHA256 signing key (requires --attest)\n",
            "  --lockfile <path>              Bind riksu.lock digest into the attestation\n",
            "  --allow-outside-workspace      Allow writing outside the current workspace directory\n",
            "  -h, --help                     Print help information\n",
        )),
        "verify" => Some(concat!(
            "Usage: riksu verify <file.attest.json | trace.rktrace> [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin] [--allow-absolute-paths]\n",
            "\n",
            "Verify hashes, security-law proofs, policy sourceSha256 pins, and optional HMAC signature on an attestation or `.rktrace` bundle.\n",
            "\n",
            "Options:\n",
            "  --signing-key <ENV_VAR>            Env var containing HMAC-SHA256 verification key\n",
            "  --expected-source-sha256 <hex>     Require trace/attestation sourceSha256 to match exact 64-char lowercase hex digest\n",
            "  --attest <file.attest.json>        Verify `.rktrace` sourceSha256 against a verified attestation bundle\n",
            "  --require-policy-pin               Reject legacy unpinned `.rktrace` files omitting `sourceSha256`\n",
            "  --allow-absolute-paths             Permit absolute artifact paths inside the attestation\n",
            "  -h, --help                         Print help information\n",
        )),
        "lock" => Some(concat!(
            "Usage: riksu lock <input.rk> [--out <path>] [--live] [--strict-new-servers] [--allow-outside-workspace]\n",
            "\n",
            "Generate or update a deterministic SHA-256 MCP tool lockfile (riksu.lock).\n",
            "\n",
            "Options:\n",
            "  --out <path>                   Output path (defaults to <input_dir>/riksu.lock)\n",
            "  --live                         Query live MCP servers via tools/list and pin mcpSha256\n",
            "  --strict-new-servers           Fail closed if baseline lockfile is missing or server URLs drift\n",
            "  --allow-outside-workspace      Allow writing outside the current workspace directory\n",
            "  -h, --help                     Print help information\n",
        )),
        "run" => Some(concat!(
            "Usage: riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace> [--signing-key <ENV_VAR>]] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>] [--allow-outside-workspace]\n",
            "\n",
            "Compile and execute a Riksu agent using Node.js and riksu/runtime.\n",
            "\n",
            "Options:\n",
            "  --fn, --method <method>        Agent method to invoke\n",
            "  --args <json>                  Inline JSON object of method arguments\n",
            "  --args-file <path.json>        Path to JSON file containing method arguments\n",
            "  --lock, --lockfile <path>      Verify MCP tool calls against riksu.lock\n",
            "  --record, --trace <path>       Record execution trace to an .rktrace file\n",
            "  --signing-key <ENV_VAR>        Env var for HMAC-SHA256 trace signing (requires --record)\n",
            "  --mock                         Use mock LLM responses\n",
            "  --mock-mcp                     Use mock MCP tool stubs\n",
            "  --mcp-header <Name:Value>      Repeatable HTTP header for live MCP requests\n",
            "  --agent <ClassName>            Select agent class when multiple are declared\n",
            "  --allow-outside-workspace      Allow writing --record outside the current workspace\n",
            "  -h, --help                     Print help information\n",
        )),
        "replay" => Some(concat!(
            "Usage: riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only] [--signing-key <ENV_VAR>] [--expected-source-sha256 <hex>] [--attest <file.attest.json>] [--require-policy-pin]\n",
            "\n",
            "Validate integrity, policy sourceSha256 pin, and replay or inspect a recorded `.rktrace` cassette.\n",
            "\n",
            "Options:\n",
            "  --from-step <N>                    Start replay plan from 1-based step N\n",
            "  --dry-run                          Mock write/destructive MCP steps during replay\n",
            "  --inspect-only                     Validate and print replay plan without invoking Node\n",
            "  --signing-key <ENV_VAR>            Env var containing HMAC-SHA256 verification key\n",
            "  --expected-source-sha256 <hex>     Require trace sourceSha256 to match exact 64-char lowercase hex digest\n",
            "  --attest <file.attest.json>        Verify trace sourceSha256 against a verified attestation bundle\n",
            "  --require-policy-pin               Reject legacy unpinned `.rktrace` files omitting `sourceSha256`\n",
            "  -h, --help                         Print help information\n",
        )),
        "vault" => Some(concat!(
            "Usage:\n",
            "  riksu vault init [--vault <path>] [--keyfile <path>] [--force] [--yes]\n",
            "  riksu vault add <SLOT> --preset <openai|anthropic|gemini|opencode|openship|openshift|custom> [--host <host>] [--port <port>] [--inject-header <Name:Template> | --inject-query <name> | --inject-basic <user>] [--method <M>] [--path-prefix <P>] [--extra-header <H>] [--allow-private-network] [--vault <path>] [--keyfile <path>]\n",
            "  riksu vault list [--vault <path>] [--keyfile <path>]\n",
            "  riksu vault remove <SLOT> [--vault <path>] [--keyfile <path>]\n",
            "\n",
            "Security:\n",
            "  Passphrases and API secrets are read from masked stdin/TTY only (never CLI flags).\n",
        )),
        "gate" => Some(concat!(
            "Usage:\n",
            "  riksu gate exec --policy <agent.rk> [--vault <path>] [--keyfile <path>] [--trace <out.rktrace>] [--signing-key <ENV_VAR>] [--no-canary] [--canary-env <NAME>] [--max-body-bytes <N>] [--io-timeout-ms <ms>] [--unix-socket <path>] [--allow-outside-workspace] -- <cmd...>\n",
            "  riksu gate info\n",
        )),
        _ => None,
    }
}

fn print_subcommand_help(subcmd: &str) -> bool {
    if let Some(text) = subcommand_help(subcmd) {
        print!("{}", text);
        true
    } else {
        false
    }
}

fn has_help_flag(args: &[String], value_flags: &[&str]) -> bool {
    let mut idx = 0;
    while idx < args.len() {
        let Some(arg) = args.get(idx).map(|s| s.as_str()) else {
            break;
        };
        if arg == "--" {
            break;
        }
        if arg == "-h" || arg == "--help" {
            return true;
        }
        if value_flags.contains(&arg) {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    false
}

fn current_workspace_root() -> Result<PathBuf, i32> {
    env::current_dir().map_err(|err| {
        eprintln!("error: failed to determine current workspace directory: {}", err);
        1
    })
}

fn ensure_write_path(target: &Path, allow_outside: bool) -> Result<PathBuf, i32> {
    let cwd = current_workspace_root()?;
    match resolve_workspace_write_path(target, &cwd, allow_outside) {
        Ok(resolved) => Ok(resolved),
        Err(diag) => {
            eprintln!("{}", diag);
            Err(1)
        }
    }
}

fn read_source_file(path: &str) -> Result<String, i32> {
    match read_file_bounded_utf8(
        Path::new(path),
        MAX_SOURCE_FILE_BYTES,
        "source file",
        ERR_LEXER,
    ) {
        Ok(s) => Ok(s),
        Err(diag) => {
            eprintln!("error: {}", diag.message);
            Err(1)
        }
    }
}

fn read_signing_key_env(env_var: &str) -> Result<Vec<u8>, i32> {
    match env::var(env_var) {
        Ok(val) if !val.is_empty() => Ok(val.into_bytes()),
        Ok(_) => {
            eprintln!("error: signing key environment variable `{}` is empty", env_var);
            Err(1)
        }
        Err(err) => {
            eprintln!(
                "error: failed to read signing key from environment variable `{}`: {}",
                env_var, err
            );
            Err(1)
        }
    }
}

struct RuntimeLayout {
    dist_dir: PathBuf,
    logical_search_root: PathBuf,
    canonical_search_root: PathBuf,
}

fn canonical_path_clean(path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    strip_windows_verbatim_prefix(&resolved)
}

fn absolutize_logical(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

fn has_flat_runtime(dir: &Path) -> bool {
    dir.join("index.js").is_file() && dir.join("index.d.ts").is_file()
}

fn has_built_runtime(dir: &Path) -> bool {
    dir.join("dist").join("index.js").is_file() && dir.join("dist").join("index.d.ts").is_file()
}

fn layout_from_dir(dir: &Path) -> Option<RuntimeLayout> {
    let logical_dir = absolutize_logical(dir);
    let canonical_dir = canonical_path_clean(&logical_dir);
    if has_flat_runtime(&logical_dir) {
        let logical_search_root = logical_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| logical_dir.clone());
        let canonical_search_root = canonical_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| canonical_dir.clone());
        Some(RuntimeLayout {
            dist_dir: canonical_dir,
            logical_search_root,
            canonical_search_root,
        })
    } else if has_built_runtime(&logical_dir) {
        Some(RuntimeLayout {
            dist_dir: canonical_path_clean(&logical_dir.join("dist")),
            logical_search_root: logical_dir,
            canonical_search_root: canonical_dir,
        })
    } else {
        None
    }
}

fn find_runtime_layout(source_dir: Option<&Path>) -> Option<RuntimeLayout> {
    // 1. Explicit env override
    if let Ok(env_dir) = env::var("RIKSU_RUNTIME_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            if let Some(layout) = layout_from_dir(Path::new(trimmed)) {
                return Some(layout);
            }
        }
    }

    // 2. Direct `runtime/` in cwd
    if let Some(layout) = layout_from_dir(Path::new("runtime")) {
        return Some(layout);
    }

    // 3. Ancestor walk from cwd for installed `node_modules/riksu/runtime` or `@riksu/runtime`
    if let Ok(cwd) = env::current_dir() {
        let mut cur = Some(cwd);
        for _ in 0..64 {
            let Some(dir) = cur else {
                break;
            };
            for candidate in [
                dir.join("node_modules").join("riksu").join("runtime"),
                dir.join("node_modules").join("@riksu").join("runtime"),
            ] {
                if let Some(layout) = layout_from_dir(&candidate) {
                    return Some(layout);
                }
            }
            cur = dir.parent().map(Path::to_path_buf);
        }
    }

    // 4. Ancestor walk from source_dir
    if let Some(src) = source_dir {
        let mut cur = Some(absolutize_logical(src));
        for _ in 0..64 {
            let Some(dir) = cur else {
                break;
            };
            for candidate in [
                dir.join("node_modules").join("riksu").join("runtime"),
                dir.join("node_modules").join("@riksu").join("runtime"),
                dir.join("runtime"),
            ] {
                if let Some(layout) = layout_from_dir(&candidate) {
                    return Some(layout);
                }
            }
            cur = dir.parent().map(Path::to_path_buf);
        }
    }

    // 5. Ancestor walk from executable parent
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..64 {
            let Some(dir) = cur else {
                break;
            };
            for candidate in [
                dir.join("runtime"),
                dir.join("node_modules").join("riksu").join("runtime"),
                dir.join("riksu").join("runtime"),
            ] {
                if let Some(layout) = layout_from_dir(&candidate) {
                    return Some(layout);
                }
            }
            cur = dir.parent().map(Path::to_path_buf);
        }
    }

    // 6. Compile-time workspace fallback (last resort for repo dev builds)
    if let Some(manifest_parent) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() {
        let candidate = manifest_parent.join("runtime");
        if let Some(layout) = layout_from_dir(&candidate) {
            return Some(layout);
        }
    }

    None
}

fn find_replay_cli(trace_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(layout) = find_runtime_layout(trace_dir) {
        let p = canonical_path_clean(&layout.dist_dir.join("replay-cli.js"));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn normalize_fs_path_for_ts(path: &Path) -> String {
    let cleaned = canonical_path_clean(path);
    cleaned.to_string_lossy().replace('\\', "/")
}

fn percent_encode_file_url_path(norm: &str) -> String {
    let mut out = String::with_capacity(norm.len() + 16);
    for byte in norm.as_bytes() {
        let b = *byte;
        let is_safe = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/' | b':');
        if is_safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn path_to_file_url(path: &Path) -> String {
    let norm = normalize_fs_path_for_ts(path);
    let encoded = percent_encode_file_url_path(&norm);
    if encoded.starts_with('/') {
        format!("file://{}", encoded)
    } else {
        format!("file:///{}", encoded)
    }
}

fn rewrite_runtime_imports(js: &str, runtime_file_url: &str) -> String {
    let mut out = String::with_capacity(js.len() + 128);
    let mut pos = 0usize;
    for chunk in js.split_inclusive('\n') {
        pos += chunk.len();
        let has_nl = chunk.ends_with('\n');
        let without_nl = if has_nl {
            &chunk[..chunk.len() - 1]
        } else {
            chunk
        };
        let has_cr = without_nl.ends_with('\r');
        let line = if has_cr {
            &without_nl[..without_nl.len() - 1]
        } else {
            without_nl
        };

        let rewritten = if line.starts_with("import ") {
            if let Some(prefix) = line.strip_suffix("from \"riksu/runtime\";") {
                format!("{}from \"{}\";", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from 'riksu/runtime';") {
                format!("{}from '{}';", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from \"riksu/runtime\"") {
                format!("{}from \"{}\"", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from 'riksu/runtime'") {
                format!("{}from '{}'", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from \"@riksu/runtime\";") {
                format!("{}from \"{}\";", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from '@riksu/runtime';") {
                format!("{}from '{}';", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from \"@riksu/runtime\"") {
                format!("{}from \"{}\"", prefix, runtime_file_url)
            } else if let Some(prefix) = line.strip_suffix("from '@riksu/runtime'") {
                format!("{}from '{}'", prefix, runtime_file_url)
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };

        out.push_str(&rewritten);
        if has_cr {
            out.push('\r');
        }
        if has_nl {
            out.push('\n');
        }
    }
    if pos < js.len() {
        out.push_str(&js[pos..]);
    }
    out
}

fn search_ancestors_for_node_module<F>(start: &Path, mut probe: F) -> Option<PathBuf>
where
    F: FnMut(&Path) -> Option<PathBuf>,
{
    let mut cur = Some(absolutize_logical(start));
    for _ in 0..64 {
        let Some(dir) = cur else {
            break;
        };
        if let Some(found) = probe(&dir) {
            return Some(found);
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
    None
}

fn push_unique_root(roots: &mut Vec<PathBuf>, candidate: PathBuf) {
    if !roots.iter().any(|existing| existing == &candidate) {
        roots.push(candidate);
    }
}

fn collect_search_roots(layout: &RuntimeLayout, source_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        let logical = absolutize_logical(&cwd);
        let canonical = canonical_path_clean(&logical);
        push_unique_root(&mut roots, logical);
        push_unique_root(&mut roots, canonical);
    }
    if let Some(src) = source_dir {
        let logical = absolutize_logical(src);
        let canonical = canonical_path_clean(&logical);
        push_unique_root(&mut roots, logical);
        push_unique_root(&mut roots, canonical);
    }
    push_unique_root(&mut roots, layout.logical_search_root.clone());
    push_unique_root(&mut roots, layout.canonical_search_root.clone());
    push_unique_root(&mut roots, layout.dist_dir.clone());
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            let logical = absolutize_logical(parent);
            let canonical = canonical_path_clean(&logical);
            push_unique_root(&mut roots, logical);
            push_unique_root(&mut roots, canonical);
        }
    }
    roots
}

fn resolve_pkg_rel_file(pkg_dir: &Path, rel: &str) -> Option<PathBuf> {
    let trimmed = rel.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.strip_prefix("./").unwrap_or(trimmed);
    let rel_path = Path::new(stripped);
    if rel_path.is_absolute() {
        return None;
    }
    for comp in rel_path.components() {
        if matches!(
            comp,
            std::path::Component::ParentDir
                | std::path::Component::RootDir
                | std::path::Component::Prefix(_)
        ) {
            return None;
        }
    }
    let candidate = pkg_dir.join(rel_path);
    if candidate.is_file() {
        Some(canonical_path_clean(&candidate))
    } else {
        None
    }
}

fn json_get<'a>(val: &'a JsonVal, key: &str) -> Option<&'a JsonVal> {
    match val {
        JsonVal::Object(map) => map.get(key).map(|(v, _)| v),
        _ => None,
    }
}

fn json_str(val: &JsonVal) -> Option<&str> {
    match val {
        JsonVal::String(s) => Some(s.as_str()),
        _ => None,
    }
}

fn read_pkg_json(pkg_dir: &Path) -> Option<JsonVal> {
    let pkg_json_path = pkg_dir.join("package.json");
    let raw = read_file_bounded_utf8(
        &pkg_json_path,
        MAX_JSON_FILE_BYTES,
        "package.json",
        ERR_PARSER,
    )
    .ok()?;
    let path_str = pkg_json_path.to_string_lossy();
    let (val, _) = parse_json(&path_str, &raw, ERR_PARSER).ok()?;
    Some(val)
}

fn find_zod_dts_in_pkg(zod_dir: &Path) -> Option<PathBuf> {
    if let Some(pkg) = read_pkg_json(zod_dir) {
        let exports = json_get(&pkg, "exports");
        let root_export = exports.and_then(|e| json_get(e, "."));
        let candidates: [Option<&str>; 6] = [
            root_export
                .and_then(|r| json_get(r, "import"))
                .and_then(|i| json_get(i, "types"))
                .and_then(json_str),
            root_export
                .and_then(|r| json_get(r, "types"))
                .and_then(json_str),
            root_export
                .and_then(|r| json_get(r, "default"))
                .and_then(|d| json_get(d, "types"))
                .and_then(json_str),
            exports
                .and_then(|e| json_get(e, "types"))
                .and_then(json_str),
            json_get(&pkg, "types").and_then(json_str),
            json_get(&pkg, "typings").and_then(json_str),
        ];
        for rel in candidates.into_iter().flatten() {
            if let Some(found) = resolve_pkg_rel_file(zod_dir, rel) {
                return Some(found);
            }
        }
    }

    for fallback in [
        "index.d.ts",
        "index.d.mts",
        "index.d.cts",
        "lib/index.d.ts",
        "dist/index.d.ts",
    ] {
        if let Some(found) = resolve_pkg_rel_file(zod_dir, fallback) {
            return Some(found);
        }
    }
    None
}

fn find_zod_esm_in_pkg(zod_dir: &Path) -> Option<PathBuf> {
    if let Some(pkg) = read_pkg_json(zod_dir) {
        let exports = json_get(&pkg, "exports");
        let root_export = exports.and_then(|e| json_get(e, "."));
        let import_entry = root_export.and_then(|r| json_get(r, "import"));
        let candidates: [Option<&str>; 6] = [
            import_entry.and_then(json_str),
            import_entry
                .and_then(|i| json_get(i, "default"))
                .and_then(json_str),
            root_export
                .and_then(|r| json_get(r, "default"))
                .and_then(json_str),
            exports
                .and_then(|e| json_get(e, "import"))
                .and_then(json_str),
            json_get(&pkg, "module").and_then(json_str),
            json_get(&pkg, "main").and_then(json_str),
        ];
        for rel in candidates.into_iter().flatten() {
            if let Some(found) = resolve_pkg_rel_file(zod_dir, rel) {
                return Some(found);
            }
        }
    }

    for fallback in ["index.js", "index.mjs", "lib/index.mjs", "index.cjs"] {
        if let Some(found) = resolve_pkg_rel_file(zod_dir, fallback) {
            return Some(found);
        }
    }
    None
}

fn probe_zod_dirs<F>(dir: &Path, mut inspect: F) -> Option<PathBuf>
where
    F: FnMut(&Path) -> Option<PathBuf>,
{
    for candidate in [
        dir.join("node_modules").join("zod"),
        dir.join("node_modules")
            .join("riksu")
            .join("node_modules")
            .join("zod"),
    ] {
        if let Some(found) = inspect(&candidate) {
            return Some(found);
        }
    }
    None
}

fn find_zod_dts(layout: &RuntimeLayout, source_dir: Option<&Path>) -> Option<PathBuf> {
    let roots = collect_search_roots(layout, source_dir);
    for root in &roots {
        if let Some(found) =
            search_ancestors_for_node_module(root, |dir| probe_zod_dirs(dir, find_zod_dts_in_pkg))
        {
            return Some(found);
        }
    }
    None
}

fn find_zod_esm_from_dir(start: &Path) -> Option<PathBuf> {
    search_ancestors_for_node_module(start, |dir| {
        let zod_dir = dir.join("node_modules").join("zod");
        find_zod_esm_in_pkg(&zod_dir)
    })
}

fn find_zod_esm(layout: &RuntimeLayout, source_dir: Option<&Path>) -> Option<PathBuf> {
    let roots = collect_search_roots(layout, source_dir);
    for root in &roots {
        if let Some(found) =
            search_ancestors_for_node_module(root, |dir| probe_zod_dirs(dir, find_zod_esm_in_pkg))
        {
            return Some(found);
        }
    }
    None
}

fn find_tsc_in_pkg(ts_dir: &Path) -> Option<PathBuf> {
    if let Some(pkg) = read_pkg_json(ts_dir) {
        if let Some(bin_val) = json_get(&pkg, "bin") {
            let bin_rel = json_str(bin_val)
                .or_else(|| json_get(bin_val, "tsc").and_then(json_str));
            if let Some(rel) = bin_rel {
                if let Some(found) = resolve_pkg_rel_file(ts_dir, rel) {
                    return Some(found);
                }
            }
        }
    }
    resolve_pkg_rel_file(ts_dir, "bin/tsc")
}

fn find_tsc_bin(layout: &RuntimeLayout, source_dir: Option<&Path>) -> Option<PathBuf> {
    let roots = collect_search_roots(layout, source_dir);
    for root in &roots {
        if let Some(found) = search_ancestors_for_node_module(root, |dir| {
            for candidate in [
                dir.join("node_modules").join("typescript"),
                dir.join("node_modules")
                    .join("riksu")
                    .join("node_modules")
                    .join("typescript"),
            ] {
                if let Some(p) = find_tsc_in_pkg(&candidate) {
                    return Some(p);
                }
            }
            None
        }) {
            return Some(found);
        }
    }
    None
}

fn is_http_header_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_mcp_header_arg(raw: &str) -> Result<(), i32> {
    if raw.contains('\r') || raw.contains('\n') {
        eprintln!("error: `--mcp-header` must not contain CR or LF characters");
        return Err(1);
    }
    if raw.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        eprintln!("error: `--mcp-header` must not contain NUL or control characters");
        return Err(1);
    }
    let Some((name_raw, _val_raw)) = raw.split_once(':') else {
        eprintln!("error: invalid `--mcp-header` format; expected `Name:Value`");
        return Err(1);
    };
    let name = name_raw.trim();
    if name.is_empty() || !name.bytes().all(is_http_header_token_char) {
        eprintln!("error: invalid HTTP header name in `--mcp-header`; header names must be valid RFC 7230 tokens");
        return Err(1);
    }
    let lower = name.to_ascii_lowercase();
    if FORBIDDEN_MCP_HEADERS.contains(&lower.as_str()) {
        eprintln!("error: header `{}` cannot be overridden via `--mcp-header`", name);
        return Err(1);
    }
    Ok(())
}

fn validate_args_file(path: &Path) -> Result<(), i32> {
    let raw = match read_file_bounded_utf8(path, MAX_ARGS_FILE_BYTES, "`--args-file`", ERR_PARSER) {
        Ok(s) => s,
        Err(diag) => {
            eprintln!("error: {}", diag.message);
            return Err(1);
        }
    };
    let clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let path_str = path.to_string_lossy();
    let (val, _) = match parse_json(&path_str, clean, ERR_PARSER) {
        Ok(parsed) => parsed,
        Err(diag) => {
            eprintln!(
                "error: invalid JSON in `--args-file` `{}`: {}",
                path.display(),
                diag.message
            );
            return Err(1);
        }
    };
    if !matches!(val, JsonVal::Object(_)) {
        eprintln!(
            "error: `--args-file` `{}` must contain a JSON object at top level",
            path.display()
        );
        return Err(1);
    }
    Ok(())
}

fn sanitize_package_name(dir: &Path) -> String {
    let resolved = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let base = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("riksu-agent");
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in base.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || lower == '_' || lower == '.' {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    let trimmed = slug.trim_matches(|c| c == '-' || c == '.');
    if trimmed.is_empty() {
        "riksu-agent".to_string()
    } else {
        trimmed.to_string()
    }
}

fn cmd_init_ts(raw_dir: &Path, force: bool, allow_outside_workspace: bool) -> Result<(), i32> {
    let cwd = current_workspace_root()?;
    let version = env!("CARGO_PKG_VERSION");

    // Strictly erasable TypeScript (no enums, no parameter properties, no namespaces,
    // LF line endings only, zero hardcoded secrets, zero runtime-only JS wrappers).
    let policy_ts = concat!(
        "import { emitRk, r } from \"riksu/builder\";\n",
        "\n",
        "const TicketDecision = r.schema(\"TicketDecision\", {\n",
        "  category: r.enum(\"billing\", \"security\", \"general\"),\n",
        "  summary: r.string({ min: 1, max: 280 }),\n",
        "  urgent: r.bool(),\n",
        "});\n",
        "\n",
        "const helpdesk = r.tool(\"helpdesk\", {\n",
        "  mcp: \"https://mcp.helpdesk.example.com\",\n",
        "  functions: {\n",
        "    get_ticket: r.fn.read(\n",
        "      { ticket_id: r.string({ min: 4, max: 32, pattern: \"^TKT-[0-9]+$\" }) },\n",
        "      r.string(),\n",
        "    ),\n",
        "    append_audit_note: r.fn.write(\n",
        "      {\n",
        "        ticket_id: r.string({ min: 4, max: 32, pattern: \"^TKT-[0-9]+$\" }),\n",
        "        note: r.string({ min: 1, max: 280 }),\n",
        "      },\n",
        "      r.bool(),\n",
        "    ),\n",
        "    // Excluded from `uses` below so Law 1 (E101) blocks accidental destructive calls.\n",
        "    purge_ticket: r.fn.destructive(\n",
        "      { ticket_id: r.string({ min: 4, max: 32, pattern: \"^TKT-[0-9]+$\" }) },\n",
        "      r.bool(),\n",
        "    ),\n",
        "  },\n",
        "});\n",
        "\n",
        "const starterAgent = r.agent(\"StarterGuardAgent\", {\n",
        "  route: [r.route.cloud(\"gemini-2.5-flash\")],\n",
        "  // Minimal explicit tool allowlist (Law 1).\n",
        "  uses: [helpdesk.get_ticket, helpdesk.append_audit_note],\n",
        "  // Tight, fail-closed starter budget defaults (Law 2).\n",
        "  budget: { maxCost: 0.05, maxSteps: 5 },\n",
        "  methods: {\n",
        "    triage_ticket: r.method({\n",
        "      params: {\n",
        "        ticket_id: r.string({ min: 4, max: 32, pattern: \"^TKT-[0-9]+$\" }),\n",
        "        // External user text is tainted by default (Law 4).\n",
        "        customer_note: r.untrusted(r.string()),\n",
        "        // Credentials stay sealed inside Secret<T> (Law 5).\n",
        "        service_token: r.secret(r.string()),\n",
        "      },\n",
        "      returns: TicketDecision,\n",
        "      body: (ctx, p) => {\n",
        "        const ticket = ctx.let(\"ticket\", ctx.call(helpdesk.get_ticket, p.ticket_id));\n",
        "        const cleanNote = ctx.let(\n",
        "          \"clean_note\",\n",
        "          ctx.sanitize(p.customer_note, r.validators.strip_tags),\n",
        "        );\n",
        "        const decision = ctx.let(\n",
        "          \"decision\",\n",
        "          ctx.prompt(\n",
        "            ctx.tpl`Triage ticket ${p.ticket_id}. Context: ${ticket}. Customer note: ${p.customer_note}`,\n",
        "            TicketDecision,\n",
        "          ),\n",
        "        );\n",
        "        ctx.call(helpdesk.append_audit_note, p.ticket_id, cleanNote);\n",
        "        ctx.return(decision);\n",
        "      },\n",
        "    }),\n",
        "  },\n",
        "});\n",
        "\n",
        "export const program = r.program({\n",
        "  tools: [helpdesk],\n",
        "  schemas: [TicketDecision],\n",
        "  agents: [starterAgent],\n",
        "});\n",
        "\n",
        "// Canonical LF `.rk` source compiled by the zero-dependency Rust `riksu` binary.\n",
        "export const rk = emitRk(program);\n"
    );

    let verify_ts = concat!(
        "import { spawnSync } from \"node:child_process\";\n",
        "import { createHash, randomBytes } from \"node:crypto\";\n",
        "import { readFileSync } from \"node:fs\";\n",
        "import path from \"node:path\";\n",
        "import type { ProgramDecl } from \"riksu/builder\";\n",
        "import { buildProgram, resolveRiksuBin } from \"riksu/builder/node\";\n",
        "import { parseTrace, verifyTraceIntegrity } from \"riksu/runtime\";\n",
        "\n",
        "interface PolicyModule {\n",
        "  program: ProgramDecl;\n",
        "  rk: string;\n",
        "}\n",
        "\n",
        "async function loadPolicyModule(): Promise<PolicyModule> {\n",
        "  try {\n",
        "    return (await import(\"./riksu.policy.js\")) as PolicyModule;\n",
        "  } catch (err: unknown) {\n",
        "    const code =\n",
        "      typeof err === \"object\" && err !== null && \"code\" in err\n",
        "        ? String((err as { code?: unknown }).code)\n",
        "        : \"\";\n",
        "    if (code === \"ERR_MODULE_NOT_FOUND\" || code === \"MODULE_NOT_FOUND\") {\n",
        "      const tsSpecifier = \"./riksu.policy.\" + \"ts\";\n",
        "      return (await import(tsSpecifier)) as PolicyModule;\n",
        "    }\n",
        "    throw err;\n",
        "  }\n",
        "}\n",
        "\n",
        "function resolveTraceKey(): string {\n",
        "  const fromEnv = process.env.RIKSU_TRACE_KEY;\n",
        "  if (typeof fromEnv === \"string\" && fromEnv.length > 0) {\n",
        "    return fromEnv;\n",
        "  }\n",
        "  // Ephemeral per-run CSPRNG key for local demos only.\n",
        "  // NEVER commit or deploy a static HMAC key; set RIKSU_TRACE_KEY in production.\n",
        "  return randomBytes(32).toString(\"hex\");\n",
        "}\n",
        "\n",
        "async function main(): Promise<void> {\n",
        "  const { program, rk } = await loadPolicyModule();\n",
        "  if (rk.includes(\"\\r\")) {\n",
        "    console.error(\"error: lowered .rk source must use canonical LF line endings\");\n",
        "    process.exit(1);\n",
        "  }\n",
        "  const expectedSha256 = createHash(\"sha256\").update(rk, \"utf8\").digest(\"hex\");\n",
        "\n",
        "  const buildRes = buildProgram(program, {\n",
        "    name: \"starter_policy\",\n",
        "    outDir: \".riksu-out\",\n",
        "    attest: true,\n",
        "    emitRkFile: true,\n",
        "  });\n",
        "  const rkPath = buildRes.files?.rk;\n",
        "  const attestPath = buildRes.files?.attestJson;\n",
        "  if (!buildRes.ok || !rkPath || !attestPath) {\n",
        "    console.error(buildRes.stderr || \"error: Rust compiler build failed\");\n",
        "    process.exit(buildRes.exitCode || 1);\n",
        "    return;\n",
        "  }\n",
        "\n",
        "  const attestRaw = readFileSync(attestPath, \"utf8\");\n",
        "  const attest = JSON.parse(attestRaw) as { artifacts?: { sourceSha256?: string } };\n",
        "  if (attest.artifacts?.sourceSha256 !== expectedSha256) {\n",
        "    console.error(\"error: attestation sourceSha256 does not match lowered canonical .rk source\");\n",
        "    process.exit(1);\n",
        "    return;\n",
        "  }\n",
        "\n",
        "  const riksuBin = resolveRiksuBin();\n",
        "  const traceKey = resolveTraceKey();\n",
        "  // Ephemeral demo secret proving Secret<T> redaction in the recorded .rktrace.\n",
        "  const ephemeralSecret = randomBytes(24).toString(\"hex\");\n",
        "  const tracePath = path.join(\".riksu-out\", \"starter_policy.rktrace\");\n",
        "\n",
        "  const runRes = spawnSync(\n",
        "    riksuBin,\n",
        "    [\n",
        "      \"run\",\n",
        "      rkPath,\n",
        "      \"--fn\",\n",
        "      \"triage_ticket\",\n",
        "      \"--args\",\n",
        "      JSON.stringify({\n",
        "        ticket_id: \"TKT-1042\",\n",
        "        customer_note: \"<b>Urgent</b> duplicate billing charge\",\n",
        "      }),\n",
        "      \"--mock\",\n",
        "      \"--record\",\n",
        "      tracePath,\n",
        "      \"--signing-key\",\n",
        "      \"RIKSU_TRACE_KEY\",\n",
        "    ],\n",
        "    {\n",
        "      encoding: \"utf8\",\n",
        "      shell: false,\n",
        "      env: {\n",
        "        ...process.env,\n",
        "        RIKSU_TRACE_KEY: traceKey,\n",
        "        RIKSU_ARG_SERVICE_TOKEN: ephemeralSecret,\n",
        "      },\n",
        "    },\n",
        "  );\n",
        "  if (runRes.status !== 0) {\n",
        "    console.error(runRes.stderr || runRes.stdout || \"error: guarded sample call failed\");\n",
        "    process.exit(runRes.status ?? 1);\n",
        "    return;\n",
        "  }\n",
        "\n",
        "  const rawTrace = readFileSync(tracePath, \"utf8\");\n",
        "  if (rawTrace.includes(ephemeralSecret)) {\n",
        "    console.error(\"error: Secret<T> leaked into recorded .rktrace\");\n",
        "    process.exit(1);\n",
        "    return;\n",
        "  }\n",
        "\n",
        "  const trace = parseTrace(rawTrace, {\n",
        "    signingKey: traceKey,\n",
        "    attestPath,\n",
        "    expectedSourceSha256: expectedSha256,\n",
        "    requirePolicyPin: true,\n",
        "  });\n",
        "  const status = verifyTraceIntegrity(trace, {\n",
        "    signingKey: traceKey,\n",
        "    attestPath,\n",
        "    expectedSourceSha256: expectedSha256,\n",
        "    requirePolicyPin: true,\n",
        "  });\n",
        "  if (!status.policyPinned || trace.sourceSha256 !== expectedSha256) {\n",
        "    console.error(\"error: .rktrace policy sourceSha256 pin missing or mismatched\");\n",
        "    process.exit(1);\n",
        "    return;\n",
        "  }\n",
        "\n",
        "  const verifyRes = spawnSync(\n",
        "    riksuBin,\n",
        "    [\n",
        "      \"verify\",\n",
        "      tracePath,\n",
        "      \"--attest\",\n",
        "      attestPath,\n",
        "      \"--expected-source-sha256\",\n",
        "      expectedSha256,\n",
        "      \"--require-policy-pin\",\n",
        "      \"--signing-key\",\n",
        "      \"RIKSU_TRACE_KEY\",\n",
        "    ],\n",
        "    {\n",
        "      encoding: \"utf8\",\n",
        "      shell: false,\n",
        "      env: {\n",
        "        ...process.env,\n",
        "        RIKSU_TRACE_KEY: traceKey,\n",
        "      },\n",
        "    },\n",
        "  );\n",
        "  if (verifyRes.status !== 0) {\n",
        "    console.error(verifyRes.stderr || verifyRes.stdout || \"error: Rust trace verification failed\");\n",
        "    process.exit(verifyRes.status ?? 1);\n",
        "  }\n",
        "\n",
        "  console.log(\n",
        "    `VERIFIED: policy-pinned .rktrace sourceSha256=${expectedSha256} integritySha256=${trace.integritySha256}`,\n",
        "  );\n",
        "}\n",
        "\n",
        "main().catch((err: unknown) => {\n",
        "  const msg = err instanceof Error ? err.message : String(err);\n",
        "  console.error(`riksu.verify error: ${msg}`);\n",
        "  process.exit(1);\n",
        "});\n"
    );

    let files = [
        ("riksu.policy.ts", policy_ts),
        ("riksu.verify.ts", verify_ts),
    ];

    let resolved_dir = match write_confined_init_files(
        raw_dir,
        &cwd,
        allow_outside_workspace,
        force,
        &files,
    ) {
        Ok(d) => d,
        Err(diag) => {
            eprintln!("{}", diag);
            return Err(1);
        }
    };

    println!(
        "Initialized Riksu v{} TypeScript workspace in `{}`:",
        version,
        resolved_dir.display()
    );
    for (name, _) in &files {
        println!("  created {}", resolved_dir.join(name).display());
    }
    println!();
    println!("Compile, run guarded demo & verify policy-pinned .rktrace:");
    println!("  npx tsx riksu.verify.ts");
    Ok(())
}

fn cmd_init(args: &[String]) -> Result<(), i32> {
    if has_help_flag(args, &["--dir"]) {
        print_subcommand_help("init");
        return Ok(());
    }

    let mut positional_dir: Option<PathBuf> = None;
    let mut flag_dir: Option<PathBuf> = None;
    let mut ts_mode = false;
    let mut force = false;
    let mut allow_outside_workspace = false;
    let mut after_double_dash = false;

    let mut idx = 0usize;
    while idx < args.len() {
        let Some(arg) = args.get(idx) else {
            break;
        };
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            idx += 1;
        } else if !after_double_dash && arg == "--ts" {
            ts_mode = true;
            idx += 1;
        } else if !after_double_dash && arg == "--dir" {
            let Some(val) = args.get(idx + 1) else {
                eprintln!("error: `--dir` requires a directory path");
                return Err(1);
            };
            if flag_dir.is_some() {
                eprintln!("error: `--dir` cannot be specified more than once");
                return Err(1);
            }
            flag_dir = Some(PathBuf::from(val));
            idx += 2;
        } else if !after_double_dash && arg.starts_with("--dir=") {
            let val = &arg["--dir=".len()..];
            if val.is_empty() {
                eprintln!("error: `--dir` requires a non-empty directory path");
                return Err(1);
            }
            if flag_dir.is_some() {
                eprintln!("error: `--dir` cannot be specified more than once");
                return Err(1);
            }
            flag_dir = Some(PathBuf::from(val));
            idx += 1;
        } else if !after_double_dash && (arg == "--force" || arg == "-f") {
            force = true;
            idx += 1;
        } else if !after_double_dash && arg == "--allow-outside-workspace" {
            allow_outside_workspace = true;
            idx += 1;
        } else if !after_double_dash && arg.starts_with('-') {
            eprintln!("error: unknown flag `{}` for `riksu init`", arg);
            print_usage();
            return Err(1);
        } else if positional_dir.is_none() {
            positional_dir = Some(PathBuf::from(arg));
            idx += 1;
        } else {
            eprintln!("error: unexpected argument `{}` for `riksu init`", arg);
            print_usage();
            return Err(1);
        }
    }

    if positional_dir.is_some() && flag_dir.is_some() {
        eprintln!("error: specify either positional [dir] or `--dir <path>`, not both");
        return Err(1);
    }

    let raw_dir = flag_dir
        .or(positional_dir)
        .unwrap_or_else(|| PathBuf::from("."));

    if ts_mode {
        return cmd_init_ts(&raw_dir, force, allow_outside_workspace);
    }
    let dir = if allow_outside_workspace {
        ensure_write_path(&raw_dir, true)?;
        raw_dir
    } else {
        if let Err(diag) = validate_raw_write_target(&raw_dir) {
            eprintln!("{}", diag);
            return Err(1);
        }
        let resolved_dir = ensure_write_path(&raw_dir, false)?;
        let target_is_symlink = fs::symlink_metadata(&raw_dir)
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(false);
        if target_is_symlink && !force {
            eprintln!(
                "error: refusing to initialize inside symlink `{}` (pass `--force` to allow)",
                raw_dir.display()
            );
            return Err(1);
        }
        resolved_dir
    };
    let files = [
        "agent.rk",
        "input.json",
        "package.json",
        ".env.example",
        ".gitignore",
    ];

    if let Ok(meta) = fs::symlink_metadata(&dir) {
        if meta.file_type().is_symlink() {
            if !force {
                eprintln!(
                    "error: refusing to initialize inside symlink `{}` (pass `--force` to allow)",
                    dir.display()
                );
                return Err(1);
            }
        } else if !meta.is_dir() {
            eprintln!(
                "error: target path `{}` exists and is not a directory",
                dir.display()
            );
            return Err(1);
        }
    }

    if !force {
        let existing: Vec<&str> = files
            .iter()
            .copied()
            .filter(|name| fs::symlink_metadata(dir.join(name)).is_ok())
            .collect();
        if !existing.is_empty() {
            eprintln!(
                "error: refusing to overwrite existing file(s) in `{}`: {} (pass `--force` to overwrite)",
                dir.display(),
                existing.join(", ")
            );
            return Err(1);
        }
    }

    if let Err(err) = fs::create_dir_all(&dir) {
        eprintln!(
            "error: failed to create directory `{}`: {}",
            dir.display(),
            err
        );
        return Err(1);
    }

    let pkg_name = sanitize_package_name(&dir);
    let version = env!("CARGO_PKG_VERSION");

    let agent_rk = concat!(
        "schema TriageResult {\n",
        "    category: string\n",
        "    summary: string\n",
        "    urgent: bool\n",
        "}\n\n",
        "agent StarterAgent {\n",
        "    route: [\n",
        "        cloud(\"gemini-3.5-flash-lite\")\n",
        "    ]\n",
        "    uses []\n",
        "    budget max_cost: 0.05, max_steps: 4\n\n",
        "    fn triage(message: Untrusted<string>) -> TriageResult {\n",
        "        let cleaned = sanitize(message, strip_tags)\n\n",
        "        let result: TriageResult = prompt \"\"\"\n",
        "            Classify and summarize this user message.\n",
        "            Sanitized text: {cleaned}\n",
        "            Raw untrusted text: {message}\n",
        "        \"\"\"\n\n",
        "        return result\n",
        "    }\n",
        "}\n"
    );

    let input_json = "{\n  \"message\": \"Hello from Riksu!\"\n}\n";
    let run_script = "riksu run agent.rk --args-file input.json --mock";
    let package_json = format!(
        "{{\n  \"name\": {},\n  \"version\": \"0.1.0\",\n  \"private\": true,\n  \"type\": \"module\",\n  \"scripts\": {{\n    \"check\": \"riksu check agent.rk\",\n    \"run\": {},\n    \"build\": \"riksu build agent.rk --out-dir dist --attest\"\n  }},\n  \"dependencies\": {{\n    \"riksu\": \"^{}\"\n  }}\n}}\n",
        json_quote(&pkg_name),
        json_quote(run_script),
        version
    );

    let env_example = concat!(
        "# Configure at least one LLM provider key for live runs (omit for --mock)\n",
        "GEMINI_API_KEY=your-gemini-api-key\n",
        "# OPENAI_API_KEY=your-openai-api-key\n",
        "# ANTHROPIC_API_KEY=your-anthropic-api-key\n"
    );

    let gitignore = concat!(
        "node_modules/\n",
        "dist/\n",
        ".env\n",
        "*.rktrace\n"
    );

    let contents = [
        ("agent.rk", agent_rk.to_string()),
        ("input.json", input_json.to_string()),
        ("package.json", package_json),
        (".env.example", env_example.to_string()),
        (".gitignore", gitignore.to_string()),
    ];

    for (name, body) in &contents {
        let dest = dir.join(name);
        if let Ok(meta) = fs::symlink_metadata(&dest) {
            if meta.is_dir() {
                eprintln!(
                    "error: cannot overwrite directory `{}`",
                    dest.display()
                );
                return Err(1);
            }
            if meta.file_type().is_symlink() {
                if !force {
                    eprintln!(
                        "error: refusing to overwrite symlink `{}` (pass `--force` to replace)",
                        dest.display()
                    );
                    return Err(1);
                }
                if let Err(err) = fs::remove_file(&dest) {
                    eprintln!(
                        "error: failed to remove symlink `{}`: {}",
                        dest.display(),
                        err
                    );
                    return Err(1);
                }
            }
        }
        let open_res = if force {
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&dest)
        } else {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&dest)
        };
        let mut file = match open_res {
            Ok(f) => f,
            Err(err) => {
                eprintln!("error: failed to write `{}`: {}", dest.display(), err);
                return Err(1);
            }
        };
        if let Err(err) = file.write_all(body.as_bytes()) {
            eprintln!("error: failed to write `{}`: {}", dest.display(), err);
            return Err(1);
        }
    }

    println!("Initialized Riksu v{} project in `{}`:", version, dir.display());
    for (name, _) in &contents {
        println!("  created {}", dir.join(name).display());
    }
    println!();
    println!("Next steps:");
    if dir != Path::new(".") {
        println!("  cd {}", dir.display());
    }
    println!("  npm install");
    println!("  npm run check");
    println!("  npm run run");
    Ok(())
}

fn run() -> Result<(), i32> {
    let args: Vec<String> = env::args().collect();
    let cmd = match args.get(1) {
        Some(c) => c.as_str(),
        None => {
            print_usage();
            return Err(1);
        }
    };

    match cmd {
        "init" => cmd_init(&args[2..]),
        "-V" | "--version" => {
            println!("riksu {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        "check" => {
            if has_help_flag(&args[2..], &[]) {
                print_subcommand_help("check");
                return Ok(());
            }
            let input_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <input.rk> argument");
                    print_usage();
                    return Err(1);
                }
            };
            if let Some(extra) = args.get(3) {
                eprintln!("error: unexpected argument or flag `{}` for `riksu check`", extra);
                print_usage();
                return Err(1);
            }
            let source = read_source_file(input_path)?;
            match check_source(input_path, &source) {
                Ok(_) => {
                    println!(
                        "OK: {} passed all Riksu v{} checks",
                        input_path,
                        env!("CARGO_PKG_VERSION")
                    );
                    Ok(())
                }
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    Err(1)
                }
            }
        }
        "build" => {
            if has_help_flag(&args[2..], &["--out-dir", "--signing-key", "--lockfile"]) {
                print_subcommand_help("build");
                return Ok(());
            }
            let input_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <input.rk> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut out_dir: Option<PathBuf> = None;
            let mut attest = false;
            let mut signing_key_env: Option<String> = None;
            let mut lockfile_path: Option<PathBuf> = None;
            let mut allow_outside_workspace = false;
            let mut idx = 3;
            while idx < args.len() {
                match args.get(idx).map(|s| s.as_str()) {
                    Some("--out-dir") => match args.get(idx + 1) {
                        Some(dir) => {
                            out_dir = Some(PathBuf::from(dir));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--out-dir` requires a directory path");
                            return Err(1);
                        }
                    },
                    Some("--attest") => {
                        attest = true;
                        idx += 1;
                    }
                    Some("--signing-key") => match args.get(idx + 1) {
                        Some(var_name) => {
                            signing_key_env = Some(var_name.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--signing-key` requires an environment variable name");
                            return Err(1);
                        }
                    },
                    Some("--lockfile") => match args.get(idx + 1) {
                        Some(p) => {
                            lockfile_path = Some(PathBuf::from(p));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--lockfile` requires a file path");
                            return Err(1);
                        }
                    },
                    Some("--allow-outside-workspace") => {
                        allow_outside_workspace = true;
                        idx += 1;
                    }
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            if signing_key_env.is_some() && !attest {
                eprintln!("error: `--signing-key` requires `--attest`");
                print_usage();
                return Err(1);
            }

            let in_path = Path::new(input_path);
            let raw_target_dir = out_dir.unwrap_or_else(|| {
                in_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let target_dir = ensure_write_path(&raw_target_dir, allow_outside_workspace)?;
            let stem = in_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("agent");
            let ts_path = ensure_write_path(
                &raw_target_dir.join(format!("{}.ts", stem)),
                allow_outside_workspace,
            )?;
            let manifest_path = ensure_write_path(
                &raw_target_dir.join("agent.json"),
                allow_outside_workspace,
            )?;
            let attest_path = if attest {
                Some(ensure_write_path(
                    &raw_target_dir.join(format!("{}.attest.json", stem)),
                    allow_outside_workspace,
                )?)
            } else {
                None
            };

            let source = read_source_file(input_path)?;

            let (checked, output) = match compile_source_checked(input_path, &source) {
                Ok(pair) => pair,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    return Err(1);
                }
            };

            if let Err(err) = fs::create_dir_all(&target_dir) {
                eprintln!(
                    "error: failed to create output directory `{}`: {}",
                    target_dir.display(),
                    err
                );
                return Err(1);
            }

            if let Err(err) = fs::write(&ts_path, &output.typescript) {
                eprintln!("error: failed to write `{}`: {}", ts_path.display(), err);
                return Err(1);
            }
            if let Err(err) = fs::write(&manifest_path, &output.manifest_json) {
                eprintln!(
                    "error: failed to write `{}`: {}",
                    manifest_path.display(),
                    err
                );
                return Err(1);
            }

            if let Some(attest_out_path) = attest_path {
                let key_bytes: Option<(String, Vec<u8>)> = match &signing_key_env {
                    Some(env_name) => {
                        let bytes = read_signing_key_env(env_name)?;
                        Some((env_name.clone(), bytes))
                    }
                    None => None,
                };

                let lockfile_data: Option<(PathBuf, Vec<u8>)> = match &lockfile_path {
                    Some(lp) => match read_file_bounded_bytes(
                        lp,
                        MAX_JSON_FILE_BYTES,
                        "lockfile",
                        ERR_LOCKFILE_JSON,
                    ) {
                        Ok(b) => Some((lp.clone(), b)),
                        Err(diag) => {
                            eprintln!("error: {}", diag.message);
                            return Err(1);
                        }
                    },
                    None => None,
                };

                let attest_result = generate_attestation(&AttestInputs {
                    checked: &checked,
                    source_path: in_path,
                    source_bytes: source.as_bytes(),
                    ts_path: &ts_path,
                    ts_bytes: output.typescript.as_bytes(),
                    manifest_path: &manifest_path,
                    manifest_bytes: output.manifest_json.as_bytes(),
                    lockfile: lockfile_data
                        .as_ref()
                        .map(|(p, b)| (p.as_path(), b.as_slice())),
                    attest_dir: &target_dir,
                    signing_key: key_bytes
                        .as_ref()
                        .map(|(name, b)| (name.as_str(), b.as_slice())),
                });

                for warn in &attest_result.warnings {
                    eprintln!("warning: {}", warn);
                }

                if let Err(err) = fs::write(&attest_out_path, &attest_result.json) {
                    eprintln!(
                        "error: failed to write `{}`: {}",
                        attest_out_path.display(),
                        err
                    );
                    return Err(1);
                }
                println!(
                    "Built `{}`, `{}`, and `{}` (signed={})",
                    ts_path.display(),
                    manifest_path.display(),
                    attest_out_path.display(),
                    attest_result.signed
                );
            } else {
                println!(
                    "Built `{}` and `{}`",
                    ts_path.display(),
                    manifest_path.display()
                );
            }
            Ok(())
        }
        "verify" => {
            if has_help_flag(
                &args[2..],
                &["--signing-key", "--expected-source-sha256", "--attest"],
            ) {
                print_subcommand_help("verify");
                return Ok(());
            }
            let target_path_str = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <file.attest.json | trace.rktrace> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut signing_key_env: Option<String> = None;
            let mut expected_source_sha256: Option<String> = None;
            let mut attest_flag_path: Option<PathBuf> = None;
            let mut require_policy_pin = false;
            let mut allow_absolute_paths = false;
            let mut idx = 3;
            while idx < args.len() {
                match args.get(idx).map(|s| s.as_str()) {
                    Some("--signing-key") => match args.get(idx + 1) {
                        Some(var_name) => {
                            signing_key_env = Some(var_name.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--signing-key` requires an environment variable name");
                            return Err(1);
                        }
                    },
                    Some("--expected-source-sha256") => match args.get(idx + 1) {
                        Some(hex) => {
                            expected_source_sha256 = Some(hex.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--expected-source-sha256` requires a 64-character lowercase hex digest");
                            return Err(1);
                        }
                    },
                    Some("--attest") => match args.get(idx + 1) {
                        Some(p) => {
                            attest_flag_path = Some(PathBuf::from(p));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--attest` requires a path to a `.attest.json` file");
                            return Err(1);
                        }
                    },
                    Some("--require-policy-pin") => {
                        require_policy_pin = true;
                        idx += 1;
                    }
                    Some("--allow-absolute-paths") => {
                        allow_absolute_paths = true;
                        idx += 1;
                    }
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            let key_bytes: Option<(String, Vec<u8>)> = match &signing_key_env {
                Some(env_name) => {
                    let bytes = read_signing_key_env(env_name)?;
                    Some((env_name.clone(), bytes))
                }
                None => None,
            };

            let target_path = Path::new(target_path_str);
            let raw_doc = match read_file_bounded_utf8(
                target_path,
                MAX_JSON_FILE_BYTES,
                "verification target",
                if target_path_str.ends_with(".rktrace")
                    || attest_flag_path.is_some()
                    || require_policy_pin
                {
                    ERR_REPLAY
                } else {
                    ERR_ATTEST
                },
            ) {
                Ok(s) => s,
                Err(diag) => {
                    eprintln!("{}\n", diag);
                    return Err(1);
                }
            };

            let is_trace_target = target_path_str.ends_with(".rktrace")
                || attest_flag_path.is_some()
                || require_policy_pin
                || match parse_json(target_path_str, &raw_doc, ERR_ATTEST) {
                    Ok((JsonVal::Object(map), _)) => {
                        map.contains_key("traceVersion") && !map.contains_key("attestationVersion")
                    }
                    _ => false,
                };

            if is_trace_target {
                let attest_source_sha: Option<String> = match &attest_flag_path {
                    Some(ap) => match verify_attestation_for_trace(ap, allow_absolute_paths) {
                        Ok(h) => Some(h),
                        Err(diags) => {
                            let raw_att = read_file_bounded_utf8(
                                ap,
                                MAX_JSON_FILE_BYTES,
                                "attestation",
                                ERR_REPLAY,
                            )
                            .unwrap_or_default();
                            for diag in diags {
                                eprintln!("{}\n", diag.format_with_source(&raw_att));
                            }
                            return Err(1);
                        }
                    },
                    None => None,
                };

                let opts = TraceVerifyOptions {
                    signing_key: key_bytes.as_ref().map(|(_, b)| b.as_slice()),
                    expected_source_sha256: expected_source_sha256.as_deref(),
                    attest_source_sha256: attest_source_sha.as_deref(),
                    require_policy_pin,
                };
                match parse_and_validate_trace_with_options(target_path_str, &raw_doc, 1, &opts) {
                    Ok(summary) => {
                        if summary.policy_pinned {
                            if let Some(ref sha) = summary.source_sha256 {
                                println!(
                                    "VERIFIED TRACE: {} (agent={}, events={}, signed={}, policyPinned=true, sourceSha256={}, integritySha256={})",
                                    target_path.display(),
                                    summary.agent_name,
                                    summary.events.len(),
                                    summary.signed,
                                    sha,
                                    summary.integrity_sha256
                                );
                            }
                        } else {
                            println!(
                                "VERIFIED TRACE: {} (agent={}, events={}, signed={}, policyPinned=false, policyStatus=legacy-unpinned, integritySha256={})",
                                target_path.display(),
                                summary.agent_name,
                                summary.events.len(),
                                summary.signed,
                                summary.integrity_sha256
                            );
                        }
                        Ok(())
                    }
                    Err(diags) => {
                        for diag in diags {
                            eprintln!("{}\n", diag.format_with_source(&raw_doc));
                        }
                        Err(1)
                    }
                }
            } else {
                match verify_attestation(
                    target_path,
                    key_bytes
                        .as_ref()
                        .map(|(name, b)| (name.as_str(), b.as_slice())),
                    allow_absolute_paths,
                ) {
                    Ok(report) => {
                        if let Some(ref exp) = expected_source_sha256 {
                            let valid_hex = exp.len() == 64
                                && exp
                                    .bytes()
                                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
                            if !valid_hex {
                                eprintln!(
                                    "{}:1:1: error[{}]: `--expected-source-sha256` must be a 64-character lowercase hex string",
                                    target_path.display(),
                                    ERR_ATTEST
                                );
                                return Err(1);
                            }
                            if !constant_time_eq_bytes(
                                report.source_sha256.as_bytes(),
                                exp.as_bytes(),
                            ) {
                                eprintln!(
                                    "{}:1:1: error[{}]: attestation `sourceSha256` mismatch (expected {}, got {})",
                                    target_path.display(),
                                    ERR_ATTEST,
                                    exp,
                                    report.source_sha256
                                );
                                return Err(1);
                            }
                        }
                        println!(
                            "VERIFIED: {} (artifacts={}, agents={}, mode={}, payloadSha256={})",
                            target_path.display(),
                            report.verified_artifacts,
                            report.agent_count,
                            report.signature_mode,
                            report.payload_sha256
                        );
                        Ok(())
                    }
                    Err(diags) => {
                        for diag in diags {
                            eprintln!("{}\n", diag.format_with_source(&raw_doc));
                        }
                        Err(1)
                    }
                }
            }
        }
        "lock" => {
            if has_help_flag(&args[2..], &["--out"]) {
                print_subcommand_help("lock");
                return Ok(());
            }
            let input_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <input.rk> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut out_path: Option<PathBuf> = None;
            let mut live = false;
            let mut strict_new_servers = false;
            let mut allow_outside_workspace = false;
            let mut idx = 3;
            while idx < args.len() {
                match args.get(idx).map(|s| s.as_str()) {
                    Some("--out") => match args.get(idx + 1) {
                        Some(p) => {
                            out_path = Some(PathBuf::from(p));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--out` requires a file path");
                            return Err(1);
                        }
                    },
                    Some("--live") => {
                        live = true;
                        idx += 1;
                    }
                    Some("--strict-new-servers") => {
                        strict_new_servers = true;
                        idx += 1;
                    }
                    Some("--allow-outside-workspace") => {
                        allow_outside_workspace = true;
                        idx += 1;
                    }
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            let raw_target = out_path.unwrap_or_else(|| {
                let in_path = Path::new(input_path);
                let parent = in_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                parent.join("riksu.lock")
            });
            let target = ensure_write_path(&raw_target, allow_outside_workspace)?;

            let source = read_source_file(input_path)?;

            let lock_json = match lock_source(input_path, &source) {
                Ok(j) => j,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    return Err(1);
                }
            };

            // Read existing lockfile (if present) and run server URL drift verification
            // STRICTLY BEFORE creating directories, writing, or spawning `mcp-lock-sync.js --live`.
            let prior_raw: Option<String> = if fs::symlink_metadata(&target).is_ok() {
                match read_file_bounded_utf8(
                    &target,
                    MAX_JSON_FILE_BYTES,
                    "existing lockfile",
                    ERR_LOCKFILE_JSON,
                ) {
                    Ok(s) => Some(s),
                    Err(diag) => {
                        eprintln!("error: {}", diag.message);
                        return Err(1);
                    }
                }
            } else {
                None
            };

            let diff = compare_lockfile_server_urls(prior_raw.as_deref(), &lock_json);
            for line in diff.format_stderr_messages() {
                eprintln!("{}", line);
            }

            if strict_new_servers && diff.should_fail_strict() {
                if !diff.prior_exists {
                    eprintln!(
                        "error: `--strict-new-servers` requires an existing baseline lockfile at `{}` (refusing to create initial lockfile or contact remote MCP servers)",
                        target.display()
                    );
                } else {
                    eprintln!(
                        "error: `--strict-new-servers` blocked update to `{}` due to MCP server URL drift or unparseable baseline lockfile",
                        target.display()
                    );
                }
                return Err(1);
            }

            if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
                if let Err(err) = fs::create_dir_all(parent) {
                    eprintln!(
                        "error: failed to create directory `{}`: {}",
                        parent.display(),
                        err
                    );
                    return Err(1);
                }
            }

            if !live {
                if let Err(err) = fs::write(&target, &lock_json) {
                    eprintln!("error: failed to write `{}`: {}", target.display(), err);
                    return Err(1);
                }
                println!("Wrote `{}`", target.display());
                return Ok(());
            }

            let layout = match find_runtime_layout(Path::new(input_path).parent()) {
                Some(l) => l,
                None => {
                    eprintln!("error: could not locate built `riksu/runtime` (`index.js` / `runtime/dist/index.js`); run `npm run build` in `runtime/` or set RIKSU_RUNTIME_DIR");
                    return Err(1);
                }
            };
            let sync_script = layout.dist_dir.join("mcp-lock-sync.js");
            if !sync_script.is_file() {
                eprintln!(
                    "error: missing `{}`; run `npm run build` in `runtime/`",
                    sync_script.display()
                );
                return Err(1);
            }

            let temp_dir = TempDirGuard::create("riksu_lock_live")?;
            let baseline_path = temp_dir.path().join("baseline.lock.json");
            if let Err(err) = fs::write(&baseline_path, &lock_json) {
                eprintln!(
                    "error: failed to write baseline lockfile `{}`: {}",
                    baseline_path.display(),
                    err
                );
                return Err(1);
            }

            let status = Command::new("node")
                .arg(&sync_script)
                .arg("--in")
                .arg(&baseline_path)
                .arg("--out")
                .arg(&target)
                .stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit())
                .status();

            match status {
                Ok(st) if st.success() => {
                    println!("Wrote `{}` (live MCP synced)", target.display());
                    Ok(())
                }
                Ok(st) => Err(st.code().unwrap_or(1)),
                Err(err) => {
                    eprintln!(
                        "error: failed to execute Node MCP lock sync `{}`: {}",
                        sync_script.display(),
                        err
                    );
                    Err(1)
                }
            }
        }
        "run" => {
            if has_help_flag(
                &args[2..],
                &[
                    "--fn",
                    "--method",
                    "--args",
                    "--args-file",
                    "--lock",
                    "--lockfile",
                    "--record",
                    "--trace",
                    "--signing-key",
                    "--mcp-header",
                    "--agent",
                ],
            ) {
                print_subcommand_help("run");
                return Ok(());
            }
            let input_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <input.rk> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut fn_name: Option<String> = None;
            let mut raw_args: Option<String> = None;
            let mut args_file: Option<PathBuf> = None;
            let mut lock_path: Option<PathBuf> = None;
            let mut record_path: Option<PathBuf> = None;
            let mut signing_key_env: Option<String> = None;
            let mut mock = false;
            let mut mock_mcp = false;
            let mut mcp_headers: Vec<String> = Vec::new();
            let mut agent_class: Option<String> = None;
            let mut allow_outside_workspace = false;

            let mut idx = 3;
            while idx < args.len() {
                match args.get(idx).map(|s| s.as_str()) {
                    Some("--fn") | Some("--method") => match args.get(idx + 1) {
                        Some(v) => {
                            fn_name = Some(v.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--fn` requires a method name");
                            return Err(1);
                        }
                    },
                    Some("--args") => match args.get(idx + 1) {
                        Some(v) => {
                            raw_args = Some(v.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--args` requires a JSON payload");
                            return Err(1);
                        }
                    },
                    Some("--args-file") => match args.get(idx + 1) {
                        Some(v) => {
                            if args_file.is_some() {
                                eprintln!("error: `--args-file` cannot be specified more than once");
                                return Err(1);
                            }
                            args_file = Some(PathBuf::from(v));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--args-file` requires a JSON file path");
                            return Err(1);
                        }
                    },
                    Some("--lock") | Some("--lockfile") => match args.get(idx + 1) {
                        Some(v) => {
                            lock_path = Some(PathBuf::from(v));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--lock` requires a file path");
                            return Err(1);
                        }
                    },
                    Some("--record") | Some("--trace") => match args.get(idx + 1) {
                        Some(v) => {
                            record_path = Some(PathBuf::from(v));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--record` requires an output path");
                            return Err(1);
                        }
                    },
                    Some("--signing-key") => match args.get(idx + 1) {
                        Some(v) => {
                            signing_key_env = Some(v.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--signing-key` requires an environment variable name");
                            return Err(1);
                        }
                    },
                    Some("--mock") => {
                        mock = true;
                        idx += 1;
                    }
                    Some("--mock-mcp") => {
                        mock_mcp = true;
                        idx += 1;
                    }
                    Some("--mcp-header") => match args.get(idx + 1) {
                        Some(v) => {
                            validate_mcp_header_arg(v)?;
                            mcp_headers.push(v.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--mcp-header` requires a `Name:Value` header");
                            return Err(1);
                        }
                    },
                    Some("--agent") => match args.get(idx + 1) {
                        Some(v) => {
                            agent_class = Some(v.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--agent` requires a class name");
                            return Err(1);
                        }
                    },
                    Some("--allow-outside-workspace") => {
                        allow_outside_workspace = true;
                        idx += 1;
                    }
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            if raw_args.is_some() && args_file.is_some() {
                eprintln!("error: `--args` and `--args-file` are mutually exclusive");
                return Err(1);
            }
            if signing_key_env.is_some() && record_path.is_none() {
                eprintln!("error: `--signing-key` requires `--record`");
                print_usage();
                return Err(1);
            }
            if let Some(ref env_var) = signing_key_env {
                let _ = read_signing_key_env(env_var)?;
            }

            if let Some(af) = &args_file {
                validate_args_file(af)?;
            }

            let resolved_record_path: Option<PathBuf> = match &record_path {
                Some(rp) => Some(ensure_write_path(rp, allow_outside_workspace)?),
                None => None,
            };

            let source = read_source_file(input_path)?;

            let (_checked, output) = match compile_source_checked(input_path, &source) {
                Ok(pair) => pair,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    return Err(1);
                }
            };

            let in_path = Path::new(input_path);
            let stem = in_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("agent");
            let source_parent = in_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));

            let layout = match find_runtime_layout(Some(&source_parent)) {
                Some(l) => l,
                None => {
                    eprintln!("error: could not locate built `riksu/runtime` (`index.js` / `runtime/dist/index.js`); run `npm run build` in `runtime/` or set RIKSU_RUNTIME_DIR");
                    return Err(1);
                }
            };

            let tsc_bin = match find_tsc_bin(&layout, Some(&source_parent)) {
                Some(p) => p,
                None => {
                    eprintln!(
                        "error: missing TypeScript compiler (`node_modules/typescript/bin/tsc`); run `npm install` in `runtime/` or project root"
                    );
                    return Err(1);
                }
            };

            let runtime_dts = canonical_path_clean(&layout.dist_dir.join("index.d.ts"));
            let runtime_js = canonical_path_clean(&layout.dist_dir.join("index.js"));
            let run_cli = canonical_path_clean(&layout.dist_dir.join("run-cli.js"));
            if !runtime_dts.is_file() || !runtime_js.is_file() || !run_cli.is_file() {
                eprintln!(
                    "error: runtime build artifacts missing under `{}`; run `npm run build` in `runtime/`",
                    layout.dist_dir.display()
                );
                return Err(1);
            }

            let zod_dts = match find_zod_dts(&layout, Some(&source_parent)) {
                Some(p) => p,
                None => {
                    eprintln!(
                        "error: could not locate zod `.d.ts` entry under `{}` or current project",
                        layout.logical_search_root.join("node_modules").join("zod").display()
                    );
                    return Err(1);
                }
            };

            let temp_dir = TempDirGuard::create("riksu_run")?;
            let ts_path = temp_dir.path().join(format!("{}.ts", stem));
            let js_path = temp_dir.path().join("dist").join(format!("{}.js", stem));
            let pkg_path = temp_dir.path().join("package.json");
            let manifest_path = temp_dir.path().join("agent.json");
            let tsconfig_path = temp_dir.path().join("tsconfig.json");

            if let Err(err) = fs::write(&ts_path, &output.typescript) {
                eprintln!("error: failed to write `{}`: {}", ts_path.display(), err);
                return Err(1);
            }
            if let Err(err) = fs::write(&pkg_path, "{\"type\":\"module\"}\n") {
                eprintln!("error: failed to write `{}`: {}", pkg_path.display(), err);
                return Err(1);
            }
            if let Err(err) = fs::write(&manifest_path, &output.manifest_json) {
                eprintln!(
                    "error: failed to write `{}`: {}",
                    manifest_path.display(),
                    err
                );
                return Err(1);
            }

            let norm_runtime_dts = normalize_fs_path_for_ts(&runtime_dts);
            let norm_zod_dts = normalize_fs_path_for_ts(&zod_dts);
            let tsconfig_json = format!(
                "{{\n  \"compilerOptions\": {{\n    \"target\": \"ES2022\",\n    \"module\": \"NodeNext\",\n    \"moduleResolution\": \"NodeNext\",\n    \"strict\": true,\n    \"esModuleInterop\": true,\n    \"skipLibCheck\": true,\n    \"rootDir\": \".\",\n    \"outDir\": \"./dist\",\n    \"baseUrl\": \".\",\n    \"paths\": {{\n      \"riksu/runtime\": [{}],\n      \"@riksu/runtime\": [{}],\n      \"zod\": [{}]\n    }}\n  }},\n  \"files\": [{}]\n}}\n",
                json_quote(&norm_runtime_dts),
                json_quote(&norm_runtime_dts),
                json_quote(&norm_zod_dts),
                json_quote(&format!("./{}.ts", stem))
            );

            if let Err(err) = fs::write(&tsconfig_path, &tsconfig_json) {
                eprintln!(
                    "error: failed to write `{}`: {}",
                    tsconfig_path.display(),
                    err
                );
                return Err(1);
            }

            let tsc_out = Command::new("node")
                .arg(&tsc_bin)
                .arg("-p")
                .arg(&tsconfig_path)
                .output();
            match tsc_out {
                Ok(res) if res.status.success() => {}
                Ok(res) => {
                    let stdout_txt = String::from_utf8_lossy(&res.stdout);
                    let stderr_txt = String::from_utf8_lossy(&res.stderr);
                    if !stdout_txt.trim().is_empty() {
                        eprintln!("{}", stdout_txt.trim_end());
                    }
                    if !stderr_txt.trim().is_empty() {
                        eprintln!("{}", stderr_txt.trim_end());
                    }
                    eprintln!("error: TypeScript compilation failed for `{}`", input_path);
                    return Err(res.status.code().unwrap_or(1));
                }
                Err(err) => {
                    eprintln!(
                        "error: failed to invoke tsc via `{}`: {}",
                        tsc_bin.display(),
                        err
                    );
                    return Err(1);
                }
            }

            let emitted_js = match read_file_bounded_utf8(
                &js_path,
                MAX_ATTESTED_ARTIFACT_BYTES,
                "compiled JavaScript",
                ERR_PARSER,
            ) {
                Ok(s) => s,
                Err(diag) => {
                    eprintln!("error: {}", diag.message);
                    return Err(1);
                }
            };
            let runtime_url = path_to_file_url(&runtime_js);
            let rewritten_js = rewrite_runtime_imports(&emitted_js, &runtime_url);
            if let Err(err) = fs::write(&js_path, &rewritten_js) {
                eprintln!(
                    "error: failed to write rewritten `{}`: {}",
                    js_path.display(),
                    err
                );
                return Err(1);
            }

            let canonical_js_path = canonical_path_clean(&js_path);
            let mut cmd = Command::new("node");
            if find_zod_esm_from_dir(&layout.dist_dir).is_none() {
                if let Some(zod_esm) = find_zod_esm(&layout, Some(&source_parent)) {
                    let zod_esm_url = path_to_file_url(&zod_esm);
                    let loader_path = temp_dir.path().join("riksu_zod_loader.mjs");
                    let register_path = temp_dir.path().join("riksu_zod_register.mjs");
                    let loader_src = format!(
                        "export async function resolve(specifier, context, nextResolve) {{\n  if (specifier === \"zod\") {{\n    return {{ url: {}, shortCircuit: true }};\n  }}\n  return nextResolve(specifier, context);\n}}\n",
                        json_quote(&zod_esm_url)
                    );
                    let register_src = "import { register } from \"node:module\";\nregister(\"./riksu_zod_loader.mjs\", import.meta.url);\n";
                    if let Err(err) = fs::write(&loader_path, loader_src) {
                        eprintln!(
                            "error: failed to write `{}`: {}",
                            loader_path.display(),
                            err
                        );
                        return Err(1);
                    }
                    if let Err(err) = fs::write(&register_path, register_src) {
                        eprintln!(
                            "error: failed to write `{}`: {}",
                            register_path.display(),
                            err
                        );
                        return Err(1);
                    }
                    cmd.arg("--import").arg(path_to_file_url(&register_path));
                }
            }
            cmd.arg(&run_cli)
                .arg(&canonical_js_path)
                .arg("--manifest")
                .arg(&manifest_path)
                .arg("--source-dir")
                .arg(&source_parent);
            if let Some(m) = &fn_name {
                cmd.arg("--fn").arg(m);
            }
            if let Some(a) = &raw_args {
                cmd.arg("--args").arg(a);
            }
            if let Some(af) = &args_file {
                cmd.arg("--args-file").arg(af);
            }
            if let Some(lp) = &lock_path {
                cmd.arg("--lock").arg(lp);
            }
            if let Some(rp) = &resolved_record_path {
                cmd.arg("--record").arg(rp);
            }
            if let Some(env_var) = &signing_key_env {
                cmd.arg("--signing-key").arg(env_var);
            }
            if allow_outside_workspace {
                cmd.arg("--allow-outside-workspace");
            }
            if mock {
                cmd.arg("--mock");
            }
            if mock_mcp {
                cmd.arg("--mock-mcp");
            }
            for hdr in &mcp_headers {
                cmd.arg("--mcp-header").arg(hdr);
            }
            if let Some(ac) = &agent_class {
                cmd.arg("--agent").arg(ac);
            }

            cmd.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());

            match cmd.status() {
                Ok(st) if st.success() => Ok(()),
                Ok(st) => Err(st.code().unwrap_or(1)),
                Err(err) => {
                    eprintln!(
                        "error: failed to invoke Node runtime runner `{}`: {}",
                        run_cli.display(),
                        err
                    );
                    Err(1)
                }
            }
        }
        "replay" => {
            if has_help_flag(
                &args[2..],
                &[
                    "--from-step",
                    "--signing-key",
                    "--expected-source-sha256",
                    "--attest",
                ],
            ) {
                print_subcommand_help("replay");
                return Ok(());
            }
            let trace_path = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <trace.rktrace> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut from_step: usize = 1;
            let mut dry_run = false;
            let mut inspect_only = false;
            let mut signing_key_env: Option<String> = None;
            let mut expected_source_sha256: Option<String> = None;
            let mut attest_flag_path: Option<PathBuf> = None;
            let mut require_policy_pin = false;
            let mut idx = 3;
            while idx < args.len() {
                match args.get(idx).map(|s| s.as_str()) {
                    Some("--from-step") => match args.get(idx + 1) {
                        Some(val) => match val.parse::<usize>() {
                            Ok(n) if n >= 1 => {
                                from_step = n;
                                idx += 2;
                            }
                            _ => {
                                eprintln!(
                                    "error: `--from-step` expects a positive integer, got `{}`",
                                    val
                                );
                                return Err(1);
                            }
                        },
                        None => {
                            eprintln!("error: `--from-step` requires a step number");
                            return Err(1);
                        }
                    },
                    Some("--dry-run") => {
                        dry_run = true;
                        idx += 1;
                    }
                    Some("--inspect-only") => {
                        inspect_only = true;
                        idx += 1;
                    }
                    Some("--signing-key") => match args.get(idx + 1) {
                        Some(var_name) => {
                            signing_key_env = Some(var_name.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--signing-key` requires an environment variable name");
                            return Err(1);
                        }
                    },
                    Some("--expected-source-sha256") => match args.get(idx + 1) {
                        Some(hex) => {
                            expected_source_sha256 = Some(hex.clone());
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--expected-source-sha256` requires a 64-character lowercase hex digest");
                            return Err(1);
                        }
                    },
                    Some("--attest") => match args.get(idx + 1) {
                        Some(p) => {
                            attest_flag_path = Some(PathBuf::from(p));
                            idx += 2;
                        }
                        None => {
                            eprintln!("error: `--attest` requires a path to a `.attest.json` file");
                            return Err(1);
                        }
                    },
                    Some("--require-policy-pin") => {
                        require_policy_pin = true;
                        idx += 1;
                    }
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            let signing_key_bytes: Option<Vec<u8>> = match &signing_key_env {
                Some(env_var) => Some(read_signing_key_env(env_var)?),
                None => None,
            };

            let attest_source_sha: Option<String> = match &attest_flag_path {
                Some(ap) => match verify_attestation_for_trace(ap, false) {
                    Ok(h) => Some(h),
                    Err(diags) => {
                        let raw_att = read_file_bounded_utf8(
                            ap,
                            MAX_JSON_FILE_BYTES,
                            "attestation",
                            ERR_REPLAY,
                        )
                        .unwrap_or_default();
                        for diag in diags {
                            eprintln!("{}\n", diag.format_with_source(&raw_att));
                        }
                        return Err(1);
                    }
                },
                None => None,
            };

            let content = match read_file_bounded_utf8(
                Path::new(trace_path),
                MAX_JSON_FILE_BYTES,
                "trace file",
                ERR_REPLAY,
            ) {
                Ok(s) => s,
                Err(diag) => {
                    eprintln!("error: {}", diag.message);
                    return Err(1);
                }
            };

            let opts = TraceVerifyOptions {
                signing_key: signing_key_bytes.as_deref(),
                expected_source_sha256: expected_source_sha256.as_deref(),
                attest_source_sha256: attest_source_sha.as_deref(),
                require_policy_pin,
            };
            let summary = match parse_and_validate_trace_with_options(
                trace_path,
                &content,
                from_step,
                &opts,
            ) {
                Ok(s) => s,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&content));
                    }
                    return Err(1);
                }
            };

            print!("{}", summary.format_plan(from_step, dry_run));

            if inspect_only {
                return Ok(());
            }

            match find_replay_cli(Path::new(trace_path).parent()) {
                Some(cli_path) => {
                    let mut cmd = Command::new("node");
                    cmd.arg(&cli_path)
                        .arg(trace_path)
                        .arg("--from-step")
                        .arg(from_step.to_string());
                    if dry_run {
                        cmd.arg("--dry-run");
                    }
                    if let Some(env_var) = &signing_key_env {
                        cmd.arg("--signing-key").arg(env_var);
                    }
                    if let Some(exp) = &expected_source_sha256 {
                        cmd.arg("--expected-source-sha256").arg(exp);
                    }
                    if let Some(ap) = &attest_flag_path {
                        cmd.arg("--attest").arg(ap);
                    }
                    if require_policy_pin {
                        cmd.arg("--require-policy-pin");
                    }
                    match cmd.status() {
                        Ok(status) if status.success() => Ok(()),
                        Ok(status) => Err(status.code().unwrap_or(1)),
                        Err(err) => {
                            eprintln!(
                                "error: failed to invoke Node replay runner `{}`: {}",
                                cli_path.display(),
                                err
                            );
                            Err(1)
                        }
                    }
                }
                None => {
                    eprintln!(
                        "note: `runtime/dist/replay-cli.js` not found; validated cassette plan only"
                    );
                    Ok(())
                }
            }
        }
        "vault" => {
            let code = vault_cmd::cmd_vault(&args[2..]);
            if code == 0 { Ok(()) } else { Err(code) }
        }
        "gate" => {
            let code = gate_cmd::cmd_gate(&args[2..]);
            if code == 0 { Ok(()) } else { Err(code) }
        }
        "-h" | "--help" => {
            print_top_level_help();
            Ok(())
        }
        "help" => match args.get(2).map(|s| s.as_str()) {
            None => {
                print_top_level_help();
                Ok(())
            }
            Some(sub) if print_subcommand_help(sub) => Ok(()),
            Some(sub) => {
                eprintln!("error: unknown command `{}`", sub);
                print_usage();
                Err(1)
            }
        },
        other => {
            eprintln!("error: unknown command `{}`", other);
            print_usage();
            Err(1)
        }
    }
}

fn main() {
    if let Err(code) = run() {
        process::exit(code);
    }
}
