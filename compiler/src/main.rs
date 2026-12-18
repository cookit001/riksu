use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::codegen::typescript::json_quote;
use riksu::diagnostics::ERR_PARSER;
use riksu::json::{parse_json, JsonVal};
use riksu::replay::parse_and_validate_trace;
use riksu::{check_source, compile_source_checked, lock_source};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);
const MAX_ARGS_FILE_BYTES: u64 = 1_048_576; // 1 MiB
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
    eprintln!("  riksu init [dir] [--force]");
    eprintln!("  riksu check <input.rk>");
    eprintln!("  riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>]");
    eprintln!("  riksu verify <file.attest.json> [--signing-key <ENV_VAR>] [--allow-absolute-paths]");
    eprintln!("  riksu lock <input.rk> [--out <path>] [--live]");
    eprintln!("  riksu run <input.rk> [--fn <method>] [--args <json> | --args-file <path.json>] [--lock <riksu.lock>] [--record <out.rktrace>] [--mock] [--mock-mcp] [--mcp-header <Name:Value>] [--agent <ClassName>]");
    eprintln!("  riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only]");
    eprintln!("  riksu --version");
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

fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix("\\\\?\\UNC\\") {
        PathBuf::from(format!("\\\\{}", unc))
    } else if let Some(local) = raw.strip_prefix("\\\\?\\") {
        PathBuf::from(local)
    } else {
        path.to_path_buf()
    }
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
    let raw = fs::read_to_string(&pkg_json_path).ok()?;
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
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) => {
            eprintln!("error: failed to read `--args-file` `{}`: {}", path.display(), err);
            return Err(1);
        }
    };
    if !meta.is_file() {
        eprintln!("error: `--args-file` `{}` must be a regular file", path.display());
        return Err(1);
    }
    if meta.len() > MAX_ARGS_FILE_BYTES {
        eprintln!(
            "error: `--args-file` `{}` exceeds maximum size of {} bytes",
            path.display(),
            MAX_ARGS_FILE_BYTES
        );
        return Err(1);
    }
    let file = match fs::File::open(path) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("error: failed to read `--args-file` `{}`: {}", path.display(), err);
            return Err(1);
        }
    };
    let mut buf = Vec::new();
    if let Err(err) = file.take(MAX_ARGS_FILE_BYTES + 1).read_to_end(&mut buf) {
        eprintln!("error: failed to read `--args-file` `{}`: {}", path.display(), err);
        return Err(1);
    }
    if (buf.len() as u64) > MAX_ARGS_FILE_BYTES {
        eprintln!(
            "error: `--args-file` `{}` exceeds maximum size of {} bytes",
            path.display(),
            MAX_ARGS_FILE_BYTES
        );
        return Err(1);
    }
    let raw = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: `--args-file` `{}` is not valid UTF-8: {}", path.display(), err);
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

fn cmd_init(args: &[String]) -> Result<(), i32> {
    let mut target_dir: Option<PathBuf> = None;
    let mut force = false;

    for arg in args {
        if arg == "--force" || arg == "-f" {
            force = true;
        } else if arg == "-h" || arg == "--help" {
            eprintln!("Usage: riksu init [dir] [--force]");
            return Ok(());
        } else if arg.starts_with('-') {
            eprintln!("error: unknown flag `{}` for `riksu init`", arg);
            print_usage();
            return Err(1);
        } else if target_dir.is_none() {
            target_dir = Some(PathBuf::from(arg));
        } else {
            eprintln!("error: unexpected argument `{}` for `riksu init`", arg);
            print_usage();
            return Err(1);
        }
    }

    let dir = target_dir.unwrap_or_else(|| PathBuf::from("."));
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
            let source = match fs::read_to_string(input_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {}", input_path, err);
                    return Err(1);
                }
            };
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

            let source = match fs::read_to_string(input_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {}", input_path, err);
                    return Err(1);
                }
            };

            let (checked, output) = match compile_source_checked(input_path, &source) {
                Ok(pair) => pair,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    return Err(1);
                }
            };

            let in_path = Path::new(input_path);
            let target_dir = out_dir.unwrap_or_else(|| {
                in_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            });

            if let Err(err) = fs::create_dir_all(&target_dir) {
                eprintln!(
                    "error: failed to create output directory `{}`: {}",
                    target_dir.display(),
                    err
                );
                return Err(1);
            }

            let stem = in_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("agent");
            let ts_path = target_dir.join(format!("{}.ts", stem));
            let manifest_path = target_dir.join("agent.json");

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

            if attest {
                let key_bytes: Option<(String, Vec<u8>)> = match &signing_key_env {
                    Some(env_name) => {
                        let bytes = read_signing_key_env(env_name)?;
                        Some((env_name.clone(), bytes))
                    }
                    None => None,
                };

                let lockfile_data: Option<(PathBuf, Vec<u8>)> = match &lockfile_path {
                    Some(lp) => match fs::read(lp) {
                        Ok(b) => Some((lp.clone(), b)),
                        Err(err) => {
                            eprintln!("error: failed to read lockfile `{}`: {}", lp.display(), err);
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

                let attest_path = target_dir.join(format!("{}.attest.json", stem));
                if let Err(err) = fs::write(&attest_path, &attest_result.json) {
                    eprintln!(
                        "error: failed to write `{}`: {}",
                        attest_path.display(),
                        err
                    );
                    return Err(1);
                }
                println!(
                    "Built `{}`, `{}`, and `{}` (signed={})",
                    ts_path.display(),
                    manifest_path.display(),
                    attest_path.display(),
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
            let attest_path_str = match args.get(2) {
                Some(p) => p,
                None => {
                    eprintln!("error: missing <file.attest.json> argument");
                    print_usage();
                    return Err(1);
                }
            };

            let mut signing_key_env: Option<String> = None;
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

            let attest_path = Path::new(attest_path_str);
            let raw_attest = fs::read_to_string(attest_path).unwrap_or_default();
            match verify_attestation(
                attest_path,
                key_bytes
                    .as_ref()
                    .map(|(name, b)| (name.as_str(), b.as_slice())),
                allow_absolute_paths,
            ) {
                Ok(report) => {
                    println!(
                        "VERIFIED: {} (artifacts={}, agents={}, mode={}, payloadSha256={})",
                        attest_path.display(),
                        report.verified_artifacts,
                        report.agent_count,
                        report.signature_mode,
                        report.payload_sha256
                    );
                    Ok(())
                }
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&raw_attest));
                    }
                    Err(1)
                }
            }
        }
        "lock" => {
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
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            let source = match fs::read_to_string(input_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {}", input_path, err);
                    return Err(1);
                }
            };

            let lock_json = match lock_source(input_path, &source) {
                Ok(j) => j,
                Err(diags) => {
                    for diag in diags {
                        eprintln!("{}\n", diag.format_with_source(&source));
                    }
                    return Err(1);
                }
            };

            let target = out_path.unwrap_or_else(|| {
                let in_path = Path::new(input_path);
                let parent = in_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                parent.join("riksu.lock")
            });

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
            let mut mock = false;
            let mut mock_mcp = false;
            let mut mcp_headers: Vec<String> = Vec::new();
            let mut agent_class: Option<String> = None;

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

            if let Some(af) = &args_file {
                validate_args_file(af)?;
            }

            let source = match fs::read_to_string(input_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {}", input_path, err);
                    return Err(1);
                }
            };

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

            let emitted_js = match fs::read_to_string(&js_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read compiled `{}`: {}", js_path.display(), err);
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
            if let Some(rp) = &record_path {
                cmd.arg("--record").arg(rp);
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
                    Some(other) => {
                        eprintln!("error: unknown flag `{}`", other);
                        print_usage();
                        return Err(1);
                    }
                    None => break,
                }
            }

            let content = match fs::read_to_string(trace_path) {
                Ok(s) => s,
                Err(err) => {
                    eprintln!("error: failed to read `{}`: {}", trace_path, err);
                    return Err(1);
                }
            };

            let summary = match parse_and_validate_trace(trace_path, &content, from_step) {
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
        "-h" | "--help" | "help" => {
            print_usage();
            Ok(())
        }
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
