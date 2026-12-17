use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::codegen::typescript::json_quote;
use riksu::replay::parse_and_validate_trace;
use riksu::{check_source, compile_source_checked, lock_source};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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
    eprintln!("  riksu check <input.rk>");
    eprintln!("  riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>]");
    eprintln!("  riksu verify <file.attest.json> [--signing-key <ENV_VAR>] [--allow-absolute-paths]");
    eprintln!("  riksu lock <input.rk> [--out <path>] [--live]");
    eprintln!("  riksu run <input.rk> [--fn <method>] [--args <json>] [--lock <riksu.lock>] [--record <out.rktrace>] [--mock] [--agent <ClassName>]");
    eprintln!("  riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only]");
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

fn has_built_runtime(dir: &Path) -> bool {
    dir.join("dist").join("index.js").is_file()
}

fn find_runtime_dir() -> Option<PathBuf> {
    if let Ok(env_dir) = env::var("RIKSU_RUNTIME_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if has_built_runtime(&p) {
                return Some(p);
            }
        }
    }

    let direct = Path::new("runtime");
    if has_built_runtime(direct) {
        return Some(direct.to_path_buf());
    }

    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..6 {
            if let Some(dir) = cur {
                let candidate = dir.join("runtime");
                if has_built_runtime(&candidate) {
                    return Some(candidate);
                }
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
        }
    }

    if let Some(manifest_parent) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() {
        let candidate = manifest_parent.join("runtime");
        if has_built_runtime(&candidate) {
            return Some(candidate);
        }
    }

    None
}

fn find_replay_cli() -> Option<PathBuf> {
    if let Some(rt) = find_runtime_dir() {
        let p = rt.join("dist").join("replay-cli.js");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn normalize_fs_path_for_ts(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = if let Some(unc) = raw.strip_prefix("\\\\?\\UNC\\") {
        format!("//{}", unc)
    } else if let Some(local) = raw.strip_prefix("\\\\?\\") {
        local.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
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
            if let Some(prefix) = line.strip_suffix("from \"@riksu/runtime\";") {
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

fn find_zod_dts(runtime_dir: &Path) -> Option<PathBuf> {
    let zod_dir = runtime_dir.join("node_modules").join("zod");
    for candidate in ["index.d.ts", "index.d.cts"] {
        let p = zod_dir.join(candidate);
        if p.is_file() {
            return Some(p);
        }
    }
    None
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
                    println!("OK: {} passed all Riksu v0.1 checks", input_path);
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

            let runtime_dir = match find_runtime_dir() {
                Some(dir) => dir,
                None => {
                    eprintln!("error: could not locate built `@riksu/runtime` (`runtime/dist/index.js`); run `npm run build` in `runtime/` or set RIKSU_RUNTIME_DIR");
                    return Err(1);
                }
            };
            let sync_script = runtime_dir.join("dist").join("mcp-lock-sync.js");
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
            let mut lock_path: Option<PathBuf> = None;
            let mut record_path: Option<PathBuf> = None;
            let mut mock = false;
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

            let runtime_dir = match find_runtime_dir() {
                Some(dir) => dir,
                None => {
                    eprintln!("error: could not locate built `@riksu/runtime` (`runtime/dist/index.js`); run `npm run build` in `runtime/` or set RIKSU_RUNTIME_DIR");
                    return Err(1);
                }
            };

            let tsc_bin = runtime_dir
                .join("node_modules")
                .join("typescript")
                .join("bin")
                .join("tsc");
            if !tsc_bin.is_file() {
                eprintln!(
                    "error: missing TypeScript compiler `{}`; run `npm install` in `runtime/`",
                    tsc_bin.display()
                );
                return Err(1);
            }

            let runtime_dts = runtime_dir.join("dist").join("index.d.ts");
            let runtime_js = runtime_dir.join("dist").join("index.js");
            let run_cli = runtime_dir.join("dist").join("run-cli.js");
            if !runtime_dts.is_file() || !runtime_js.is_file() || !run_cli.is_file() {
                eprintln!(
                    "error: runtime build artifacts missing under `{}`; run `npm run build` in `runtime/`",
                    runtime_dir.join("dist").display()
                );
                return Err(1);
            }

            let zod_dts = match find_zod_dts(&runtime_dir) {
                Some(p) => p,
                None => {
                    eprintln!(
                        "error: could not locate zod `.d.ts` entry under `{}`",
                        runtime_dir.join("node_modules").join("zod").display()
                    );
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
                "{{\n  \"compilerOptions\": {{\n    \"target\": \"ES2022\",\n    \"module\": \"NodeNext\",\n    \"moduleResolution\": \"NodeNext\",\n    \"strict\": true,\n    \"esModuleInterop\": true,\n    \"skipLibCheck\": true,\n    \"rootDir\": \".\",\n    \"outDir\": \"./dist\",\n    \"baseUrl\": \".\",\n    \"paths\": {{\n      \"@riksu/runtime\": [{}],\n      \"zod\": [{}]\n    }}\n  }},\n  \"files\": [{}]\n}}\n",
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

            let mut cmd = Command::new("node");
            cmd.arg(&run_cli)
                .arg(&js_path)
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
            if let Some(lp) = &lock_path {
                cmd.arg("--lock").arg(lp);
            }
            if let Some(rp) = &record_path {
                cmd.arg("--record").arg(rp);
            }
            if mock {
                cmd.arg("--mock");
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

            match find_replay_cli() {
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
