use std::env;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use riksu::io_safety::{read_file_bounded_utf8, resolve_workspace_write_path, MAX_SOURCE_FILE_BYTES};
use riksu::{check_source, extract_policy_allowed_hosts};
use riksu_gate::{active_tls_provider, run_gate_exec, GateConfig, DEFAULT_MAX_BODY_BYTES};
use riksu_vault::{read_secret_from_stdin, AnchorBackend, VaultStore, DEFAULT_VAULT_REL_PATH};
use zeroize::Zeroizing;

const FORBIDDEN_SECRET_FLAGS: &[&str] = &[
    "--secret",
    "--value",
    "--passphrase",
    "--api-key",
    "--token",
    "--key",
];

fn reject_secret_flag(arg: &str) -> bool {
    let flag_name = arg.split('=').next().unwrap_or(arg);
    FORBIDDEN_SECRET_FLAGS.contains(&flag_name)
}

pub fn cmd_gate(args: &[String]) -> i32 {
    if args.is_empty() || matches!(args[0].as_str(), "-h" | "--help" | "help") {
        print_gate_help();
        return if args.is_empty() { 1 } else { 0 };
    }

    match args[0].as_str() {
        "exec" => cmd_gate_exec(&args[1..]),
        "info" => {
            println!("riksu-gate TLS provider: {}", active_tls_provider());
            0
        }
        other => {
            eprintln!("error: unknown gate subcommand `{}`", other);
            print_gate_help();
            1
        }
    }
}

pub fn print_gate_help() {
    println!("Usage:");
    println!("  riksu gate exec --policy <agent.rk> [--vault <path>] [--keyfile <path>] [--trace <out.rktrace>] [--signing-key <ENV_VAR>] [--no-canary] [--canary-env <NAME>] [--max-body-bytes <N>] [--io-timeout-ms <ms>] [--unix-socket <path>] [--allow-outside-workspace] -- <cmd...>");
    println!("  riksu gate info");
}

fn cmd_gate_exec(args: &[String]) -> i32 {
    for arg in args {
        if arg == "--" {
            break;
        }
        if reject_secret_flag(arg) {
            eprintln!(
                "error: raw secrets/passphrases are NEVER accepted via CLI flag `{}`; use masked stdin/TTY",
                arg.split('=').next().unwrap_or(arg)
            );
            return 1;
        }
    }

    let mut policy_path: Option<String> = None;
    let mut vault_path = PathBuf::from(DEFAULT_VAULT_REL_PATH);
    let mut keyfile: Option<PathBuf> = None;
    let mut trace_path: Option<PathBuf> = None;
    let mut signing_key_env: Option<String> = None;
    let mut enable_canary = true;
    let mut canary_env_name = "OPENAI_ADMIN_BACKUP_KEY".to_string();
    let mut max_body_bytes = DEFAULT_MAX_BODY_BYTES;
    let mut io_timeout_ms: Option<u64> = None;
    let mut unix_socket: Option<PathBuf> = None;
    let mut allow_outside = false;
    let mut cmd_parts: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                cmd_parts = args[i + 1..].to_vec();
                break;
            }
            "--policy" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --policy requires a `.rk` path");
                    return 1;
                };
                policy_path = Some(v.clone());
                i += 2;
            }
            "--vault" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --vault requires a path");
                    return 1;
                };
                vault_path = PathBuf::from(v);
                i += 2;
            }
            "--keyfile" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --keyfile requires a path");
                    return 1;
                };
                keyfile = Some(PathBuf::from(v));
                i += 2;
            }
            "--trace" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --trace requires an output path");
                    return 1;
                };
                trace_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--signing-key" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --signing-key requires an env var name");
                    return 1;
                };
                signing_key_env = Some(v.clone());
                i += 2;
            }
            "--no-canary" => {
                enable_canary = false;
                i += 1;
            }
            "--canary-env" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --canary-env requires an env var name");
                    return 1;
                };
                canary_env_name = v.clone();
                i += 2;
            }
            "--max-body-bytes" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --max-body-bytes requires a byte count");
                    return 1;
                };
                match v.parse::<usize>() {
                    Ok(n) if n > 0 => max_body_bytes = n,
                    _ => {
                        eprintln!("error: invalid --max-body-bytes `{}`", v);
                        return 1;
                    }
                }
                i += 2;
            }
            "--io-timeout-ms" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --io-timeout-ms requires milliseconds (100..=300000)");
                    return 1;
                };
                match v.parse::<u64>() {
                    Ok(ms) if (100..=300_000).contains(&ms) => io_timeout_ms = Some(ms),
                    _ => {
                        eprintln!("error: invalid --io-timeout-ms `{}` (expected 100..=300000)", v);
                        return 1;
                    }
                }
                i += 2;
            }
            "--unix-socket" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --unix-socket requires a path");
                    return 1;
                };
                unix_socket = Some(PathBuf::from(v));
                i += 2;
            }
            "--allow-outside-workspace" => {
                allow_outside = true;
                i += 1;
            }
            "-h" | "--help" => {
                print_gate_help();
                return 0;
            }
            other => {
                let safe_name = other.split('=').next().unwrap_or(other);
                eprintln!("error: unknown option `{}` for `riksu gate exec`", safe_name);
                return 1;
            }
        }
    }

    let Some(policy_file) = policy_path else {
        eprintln!("error: `riksu gate exec` requires --policy <agent.rk>");
        return 1;
    };
    if cmd_parts.is_empty() {
        eprintln!("error: `riksu gate exec` requires `-- <cmd...>`");
        return 1;
    }

    // Validate workspace containment for --trace path.
    let resolved_trace = if let Some(tp) = trace_path {
        let cwd = match env::current_dir() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("error: failed determining cwd: {}", e);
                return 1;
            }
        };
        match resolve_workspace_write_path(&tp, &cwd, allow_outside) {
            Ok(r) => Some(r),
            Err(diag) => {
                eprintln!("{}", diag);
                return 1;
            }
        }
    } else {
        None
    };

    // Compile & verify `.rk` policy first (all 5 Compile-Time Laws apply!).
    let source = match read_file_bounded_utf8(Path::new(&policy_file), MAX_SOURCE_FILE_BYTES, "policy file", "E001") {
        Ok(s) => s,
        Err(diag) => {
            eprintln!("{}", diag);
            return 1;
        }
    };
    let checked = match check_source(&policy_file, &source) {
        Ok(c) => c,
        Err(diags) => {
            for d in diags {
                eprintln!("{}", d.format_with_source(&source));
            }
            return 1;
        }
    };
    let policy_hosts = extract_policy_allowed_hosts(&checked);
    let agent_name = checked
        .proofs
        .first()
        .map(|p| p.agent_name.clone())
        .unwrap_or_else(|| "GateAgent".to_string());

    // Optional trace HMAC signing key from env var.
    let trace_signing_key = match signing_key_env {
        Some(env_name) => match env::var(&env_name) {
            Ok(val) if !val.is_empty() => Some((env_name, Zeroizing::new(val.into_bytes()))),
            _ => {
                eprintln!("error: signing key env var `{}` is unset or empty", env_name);
                return 1;
            }
        },
        None => None,
    };

    // Unlock vault from masked stdin/TTY and re-seal under ephemeral in-memory key immediately.
    let passphrase = match read_secret_from_stdin("Vault passphrase: ") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    let anchor = match keyfile {
        Some(kf) => AnchorBackend::Keyfile(kf),
        None => AnchorBackend::OsKeystore,
    };
    let store = VaultStore::new(vault_path, anchor);
    let sealed_vault = match store.open_sealed_runtime(passphrase.as_bytes(), None) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("error: {}", e);
            return 1;
        }
    };
    drop(passphrase);

    let mut cfg = GateConfig::new(sealed_vault, policy_hosts);
    cfg.policy_source_sha256 = Some(checked.source_sha256);
    cfg.agent_name = agent_name;
    cfg.trace_path = resolved_trace;
    cfg.trace_signing_key = trace_signing_key;
    cfg.enable_canary = enable_canary;
    cfg.canary_env_name = canary_env_name;
    cfg.max_body_bytes = max_body_bytes;
    if let Some(ms) = io_timeout_ms {
        cfg.io_timeout = Duration::from_millis(ms);
    }
    cfg.unix_socket = unix_socket;

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed starting async runtime: {}", e);
            return 1;
        }
    };

    let program = cmd_parts[0].clone();
    let prog_args = cmd_parts[1..].to_vec();
    match rt.block_on(run_gate_exec(cfg, &program, &prog_args)) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e);
            1
        }
    }
}
