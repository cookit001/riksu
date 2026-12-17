use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{self, Command};

use riksu::replay::parse_and_validate_trace;
use riksu::{check_source, compile_source, lock_source};

fn print_usage() {
    eprintln!("Riksu v0.1.1 Compiler");
    eprintln!("Usage:");
    eprintln!("  riksu check <input.rk>");
    eprintln!("  riksu build <input.rk> [--out-dir <dir>]");
    eprintln!("  riksu lock <input.rk> [--out <path>]");
    eprintln!("  riksu replay <trace.rktrace> [--from-step <N>] [--dry-run] [--inspect-only]");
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

            let output = match compile_source(input_path, &source) {
                Ok(out) => out,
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

            println!(
                "Built `{}` and `{}`",
                ts_path.display(),
                manifest_path.display()
            );
            Ok(())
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
