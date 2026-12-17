use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::replay::parse_and_validate_trace;
use riksu::{check_source, compile_source_checked, lock_source};

fn print_usage() {
    eprintln!("Riksu v0.1.3 Compiler");
    eprintln!("Usage:");
    eprintln!("  riksu check <input.rk>");
    eprintln!("  riksu build <input.rk> [--out-dir <dir>] [--attest] [--signing-key <ENV_VAR>] [--lockfile <path>]");
    eprintln!("  riksu verify <file.attest.json> [--signing-key <ENV_VAR>] [--allow-absolute-paths]");
    eprintln!("  riksu lock <input.rk> [--out <path>]");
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

fn find_replay_cli() -> Option<PathBuf> {
    let direct = Path::new("runtime/dist/replay-cli.js");
    if direct.is_file() {
        return Some(direct.to_path_buf());
    }
    if let Ok(exe) = env::current_exe() {
        let mut cur = exe.parent().map(Path::to_path_buf);
        for _ in 0..4 {
            if let Some(dir) = cur {
                let candidate = dir.join("runtime").join("dist").join("replay-cli.js");
                if candidate.is_file() {
                    return Some(candidate);
                }
                cur = dir.parent().map(Path::to_path_buf);
            } else {
                break;
            }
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

            if let Err(err) = fs::write(&target, &lock_json) {
                eprintln!("error: failed to write `{}`: {}", target.display(), err);
                return Err(1);
            }

            println!("Wrote `{}`", target.display());
            Ok(())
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
