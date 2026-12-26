mod corpus;
mod families;
mod prng;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::PathBuf;
use std::time::Instant;

use corpus::{generate_corpus, ExpectedKind};
use families::{load_regression_cases, run_compile_staged, run_regression_suite};
use riksu::json::{canonical_json, JsonVal};
use riksu::{checker, codegen, lexer, parser};

struct CliArgs {
    seed: u64,
    iterations: usize,
    regression: PathBuf,
    out: Option<PathBuf>,
}

fn parse_args() -> Result<CliArgs, String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut seed: u64 = 20261222;
    let mut iterations: usize = 1000;
    let mut regression = PathBuf::from("benchmarks/seeds/regression-103.json");
    let mut out: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--seed requires a u64 argument".to_string())?;
                seed = val
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --seed value: {}", val))?;
                i += 2;
            }
            "--iterations" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--iterations requires a positive integer".to_string())?;
                iterations = val
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --iterations value: {}", val))?;
                if iterations < 16 {
                    return Err("--iterations must be >= 16".to_string());
                }
                i += 2;
            }
            "--regression" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--regression requires a path".to_string())?;
                regression = PathBuf::from(val);
                i += 2;
            }
            "--out" => {
                let val = args
                    .get(i + 1)
                    .ok_or_else(|| "--out requires a path".to_string())?;
                out = Some(PathBuf::from(val));
                i += 2;
            }
            "--help" | "-h" => {
                println!(
                    "riksu-stress --seed <u64> --iterations <n> --regression <path> [--out <path>]"
                );
                std::process::exit(0);
            }
            other => return Err(format!("unknown flag: {}", other)),
        }
    }

    Ok(CliArgs {
        seed,
        iterations,
        regression,
        out,
    })
}

fn percentile_u64(sorted: &[u64], pct: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (((sorted.len() - 1) as f64) * pct).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn json_u64_map(map: &BTreeMap<String, usize>) -> JsonVal {
    let entries: Vec<(String, JsonVal)> = map
        .iter()
        .map(|(k, v)| (k.clone(), JsonVal::Number(*v as f64)))
        .collect();
    JsonVal::obj(entries)
}

fn compile_snapshot(file: &str, src: &str) -> Result<String, Vec<String>> {
    let toks = lexer::lex(file, src).map_err(|ds| ds.into_iter().map(|d| d.code).collect::<Vec<_>>())?;
    let prog = parser::parse(file, toks).map_err(|ds| ds.into_iter().map(|d| d.code).collect::<Vec<_>>())?;
    let checked = checker::check(file, prog).map_err(|ds| ds.into_iter().map(|d| d.code).collect::<Vec<_>>())?;
    Ok(codegen::generate(&checked).typescript)
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(2);
        }
    };

    let suite_start = Instant::now();

    // 1. Regression Split (`benchmarks/seeds/regression-103.json`)
    let regression_cases = match load_regression_cases(&args.regression) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {}", e);
            std::process::exit(2);
        }
    };
    let reg_summary = run_regression_suite(&regression_cases);

    // 2. Held-Out Fuzz Split + Benign Happy-Path Baseline
    let fuzz_cases = generate_corpus(args.seed, args.iterations);
    let mut benign_total = 0usize;
    let mut benign_passed = 0usize;
    let mut false_positives = 0usize;
    let mut invalid_total = 0usize;
    let mut invalid_rejected = 0usize;
    let mut false_accepts = 0usize;
    let mut fuzz_panics = 0usize;
    let mut dos_50kb_cases = 0usize;
    let mut dos_max_us = 0u64;

    let mut stage_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut law_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut error_codes: BTreeMap<String, usize> = BTreeMap::new();
    let mut bucket_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut latencies_us: Vec<u64> = Vec::with_capacity(fuzz_cases.len());
    let mut failures: Vec<JsonVal> = Vec::new();

    for case in &fuzz_cases {
        *bucket_counts.entry(case.bucket.to_string()).or_insert(0) += 1;
        let is_50kb = case.source.len() >= 45_000;
        if is_50kb {
            dos_50kb_cases += 1;
        }

        let t0 = Instant::now();
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            run_compile_staged(&format!("{}.rk", case.label), &case.source)
        }));
        let elapsed_us = t0.elapsed().as_micros() as u64;
        latencies_us.push(elapsed_us);
        if is_50kb && elapsed_us > dos_max_us {
            dos_max_us = elapsed_us;
        }

        let (stage, code, law, detail) = match res {
            Ok(tuple) => tuple,
            Err(_) => {
                fuzz_panics += 1;
                (
                    "panic".to_string(),
                    Some("PANIC".to_string()),
                    None,
                    "compiler panicked".to_string(),
                )
            }
        };

        *stage_counts.entry(stage.clone()).or_insert(0) += 1;
        if let Some(l) = law {
            *law_counts.entry(format!("law{}", l)).or_insert(0) += 1;
        }
        if let Some(ref c) = code {
            *error_codes.entry(c.clone()).or_insert(0) += 1;
        }

        match case.expected {
            ExpectedKind::Valid => {
                benign_total += 1;
                if stage == "codegen_ok" {
                    benign_passed += 1;
                } else {
                    false_positives += 1;
                    if failures.len() < 20 {
                        failures.push(JsonVal::obj(vec![
                            ("label", JsonVal::String(case.label.clone())),
                            ("bucket", JsonVal::String(case.bucket.to_string())),
                            ("expected", JsonVal::String("codegen_ok".to_string())),
                            ("actual_stage", JsonVal::String(stage)),
                            (
                                "actual_code",
                                JsonVal::String(code.unwrap_or_default()),
                            ),
                            ("detail", JsonVal::String(detail)),
                        ]));
                    }
                }
            }
            ExpectedKind::Invalid => {
                invalid_total += 1;
                if stage == "codegen_ok" {
                    false_accepts += 1;
                    if failures.len() < 20 {
                        failures.push(JsonVal::obj(vec![
                            ("label", JsonVal::String(case.label.clone())),
                            ("bucket", JsonVal::String(case.bucket.to_string())),
                            ("expected", JsonVal::String("rejected".to_string())),
                            ("actual_stage", JsonVal::String(stage)),
                            ("actual_code", JsonVal::String("NONE".to_string())),
                            ("detail", JsonVal::String(detail)),
                        ]));
                    }
                } else if stage != "panic" {
                    invalid_rejected += 1;
                }
            }
        }
    }

    // 3. Internal Determinism Check (repeat 64 representative samples across same seed)
    let mut determinism_mismatches = 0usize;
    let sample_step = (fuzz_cases.len() / 64).max(1);
    for case in fuzz_cases.iter().step_by(sample_step).take(64) {
        let a = compile_snapshot(&format!("{}.rk", case.label), &case.source);
        let b = compile_snapshot(&format!("{}.rk", case.label), &case.source);
        if a != b {
            determinism_mismatches += 1;
        }
    }

    latencies_us.sort_unstable();
    let p50_us = percentile_u64(&latencies_us, 0.50);
    let p95_us = percentile_u64(&latencies_us, 0.95);
    let p99_us = percentile_u64(&latencies_us, 0.99);
    let max_us = latencies_us.last().copied().unwrap_or(0);

    let mut reg_lat = reg_summary.latencies_us.clone();
    reg_lat.sort_unstable();

    let total_panics = reg_summary.panics + fuzz_panics;
    let fp_rate = if benign_total > 0 {
        (false_positives as f64) / (benign_total as f64)
    } else {
        0.0
    };

    // Ensure every stage and all 5 laws were genuinely reached in held-out fuzzing
    let required_stages = ["codegen_ok", "lexer_rejected", "parser_rejected", "law_rejected"];
    let all_stages_hit = required_stages
        .iter()
        .all(|s| stage_counts.get(*s).copied().unwrap_or(0) > 0);
    let all_laws_hit = (1..=5).all(|l| {
        law_counts
            .get(&format!("law{}", l))
            .copied()
            .unwrap_or(0)
            > 0
    });

    let passed = total_panics == 0
        && false_accepts == 0
        && false_positives == 0
        && reg_summary.failed == 0
        && determinism_mismatches == 0
        && all_stages_hit
        && all_laws_hit;

    let reg_failures_json: Vec<JsonVal> = reg_summary
        .failures
        .iter()
        .take(20)
        .map(|f| {
            JsonVal::obj(vec![
                ("id", JsonVal::String(f.id.clone())),
                ("family", JsonVal::String(f.family.clone())),
                ("expected_stage", JsonVal::String(f.expected_stage.clone())),
                ("actual_stage", JsonVal::String(f.actual_stage.clone())),
                (
                    "actual_code",
                    JsonVal::String(f.actual_code.clone().unwrap_or_default()),
                ),
                ("detail", JsonVal::String(f.detail.clone())),
            ])
        })
        .collect();

    let report = JsonVal::obj(vec![
        ("suite", JsonVal::String("compiler_stress".to_string())),
        ("seed", JsonVal::Number(args.seed as f64)),
        ("seed_str", JsonVal::String(args.seed.to_string())),
        ("iterations", JsonVal::Number(args.iterations as f64)),
        ("duration_ms", JsonVal::Number(suite_start.elapsed().as_millis() as f64)),
        ("passed", JsonVal::Bool(passed)),
        ("panics", JsonVal::Number(total_panics as f64)),
        ("false_accepts", JsonVal::Number(false_accepts as f64)),
        ("false_positives", JsonVal::Number(false_positives as f64)),
        ("false_positive_rate", JsonVal::Number(fp_rate)),
        (
            "determinism_mismatches",
            JsonVal::Number(determinism_mismatches as f64),
        ),
        ("all_stages_reached", JsonVal::Bool(all_stages_hit)),
        ("all_laws_reached", JsonVal::Bool(all_laws_hit)),
        ("dos_50kb_cases", JsonVal::Number(dos_50kb_cases as f64)),
        ("dos_50kb_max_us", JsonVal::Number(dos_max_us as f64)),
        (
            "regression_split",
            JsonVal::obj(vec![
                ("total", JsonVal::Number(reg_summary.total as f64)),
                ("passed", JsonVal::Number(reg_summary.passed as f64)),
                ("failed", JsonVal::Number(reg_summary.failed as f64)),
                ("panics", JsonVal::Number(reg_summary.panics as f64)),
                ("by_family_total", json_u64_map(&reg_summary.by_family_total)),
                ("by_family_passed", json_u64_map(&reg_summary.by_family_passed)),
                ("stage_counts", json_u64_map(&reg_summary.stage_counts)),
                ("law_counts", json_u64_map(&reg_summary.law_counts)),
                ("error_codes", json_u64_map(&reg_summary.error_codes)),
                (
                    "latency_us",
                    JsonVal::obj(vec![
                        ("p50", JsonVal::Number(percentile_u64(&reg_lat, 0.50) as f64)),
                        ("p95", JsonVal::Number(percentile_u64(&reg_lat, 0.95) as f64)),
                        ("p99", JsonVal::Number(percentile_u64(&reg_lat, 0.99) as f64)),
                    ]),
                ),
                ("failures", JsonVal::arr(reg_failures_json)),
            ]),
        ),
        (
            "held_out_fuzz_split",
            JsonVal::obj(vec![
                ("total", JsonVal::Number(fuzz_cases.len() as f64)),
                ("benign_total", JsonVal::Number(benign_total as f64)),
                ("benign_passed", JsonVal::Number(benign_passed as f64)),
                ("invalid_total", JsonVal::Number(invalid_total as f64)),
                ("invalid_rejected", JsonVal::Number(invalid_rejected as f64)),
                ("false_accepts", JsonVal::Number(false_accepts as f64)),
                ("false_positives", JsonVal::Number(false_positives as f64)),
                ("panics", JsonVal::Number(fuzz_panics as f64)),
                ("bucket_counts", json_u64_map(&bucket_counts)),
                ("stage_counts", json_u64_map(&stage_counts)),
                ("law_counts", json_u64_map(&law_counts)),
                ("error_codes", json_u64_map(&error_codes)),
                (
                    "compile_latency_us",
                    JsonVal::obj(vec![
                        ("p50", JsonVal::Number(p50_us as f64)),
                        ("p95", JsonVal::Number(p95_us as f64)),
                        ("p99", JsonVal::Number(p99_us as f64)),
                        ("max", JsonVal::Number(max_us as f64)),
                    ]),
                ),
                ("failures", JsonVal::arr(failures)),
            ]),
        ),
    ]);

    let json_text = canonical_json(&report);
    if let Some(out_path) = &args.out {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Err(e) = fs::write(out_path, format!("{}\n", json_text)) {
            eprintln!("error: failed to write {}: {}", out_path.display(), e);
            std::process::exit(2);
        }
    } else {
        println!("{}", json_text);
    }

    if !passed {
        eprintln!(
            "riksu-stress FAILED: panics={} false_accepts={} false_positives={} reg_failed={} det_mismatches={} stages_ok={} laws_ok={}",
            total_panics,
            false_accepts,
            false_positives,
            reg_summary.failed,
            determinism_mismatches,
            all_stages_hit,
            all_laws_hit
        );
        std::process::exit(1);
    }
}
