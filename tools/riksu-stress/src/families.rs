//! Deterministic replay of the regression corpus (`benchmarks/seeds/regression-103.json`).

use std::collections::BTreeMap;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::Path;
use std::time::Instant;

use riksu::json::{parse_json, JsonVal};
use riksu::replay::parse_and_validate_trace;
use riksu::{checker, codegen, lexer, parser};

#[derive(Debug, Clone)]
pub struct RegressionCase {
    pub id: String,
    pub family: String,
    pub kind: String,
    pub expected_stage: String,
    pub expected_law: Option<u8>,
    pub expected_code: Option<String>,
    pub input: String,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct RegressionOutcome {
    pub id: String,
    pub family: String,
    pub kind: String,
    pub expected_stage: String,
    pub actual_stage: String,
    pub actual_code: Option<String>,
    pub actual_law: Option<u8>,
    pub panicked: bool,
    pub passed: bool,
    pub elapsed_us: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Default)]
pub struct RegressionSummary {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub panics: usize,
    pub by_family_total: BTreeMap<String, usize>,
    pub by_family_passed: BTreeMap<String, usize>,
    pub stage_counts: BTreeMap<String, usize>,
    pub law_counts: BTreeMap<String, usize>,
    pub error_codes: BTreeMap<String, usize>,
    pub failures: Vec<RegressionOutcome>,
    pub latencies_us: Vec<u64>,
}

pub fn law_for_code(code: &str) -> Option<u8> {
    if code.starts_with("E1") {
        Some(1)
    } else if code.starts_with("E2") {
        Some(2)
    } else if code.starts_with("E3") {
        Some(3)
    } else if code.starts_with("E4") {
        Some(4)
    } else if code.starts_with("E5") {
        Some(5)
    } else {
        None
    }
}

fn get_str<'a>(map: &'a BTreeMap<String, (JsonVal, riksu::diagnostics::Span)>, key: &str) -> Option<&'a str> {
    match map.get(key).map(|(v, _)| v) {
        Some(JsonVal::String(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn get_u8(map: &BTreeMap<String, (JsonVal, riksu::diagnostics::Span)>, key: &str) -> Option<u8> {
    match map.get(key).map(|(v, _)| v) {
        Some(JsonVal::Number(n)) if *n >= 1.0 && *n <= 5.0 && n.fract() == 0.0 => Some(*n as u8),
        _ => None,
    }
}

pub fn load_regression_cases(path: &Path) -> Result<Vec<RegressionCase>, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read regression file {}: {}", path.display(), e))?;
    let val = parse_json(&path.display().to_string(), &raw, "E007")
        .map_err(|d| format!("failed to parse regression JSON: {}", d))?;
    let root = match val.0 {
        JsonVal::Object(map) => map,
        _ => return Err("regression file root must be a JSON object".to_string()),
    };
    let arr = match root.get("cases").map(|(v, _)| v) {
        Some(JsonVal::Array(items)) => items,
        _ => return Err("regression file missing `cases` array".to_string()),
    };

    let mut cases = Vec::with_capacity(arr.len());
    for (idx, (item, _)) in arr.iter().enumerate() {
        let map = match item {
            JsonVal::Object(m) => m,
            _ => return Err(format!("cases[{}] must be an object", idx)),
        };
        let id = get_str(map, "id")
            .ok_or_else(|| format!("cases[{}] missing string `id`", idx))?
            .to_string();
        let family = get_str(map, "family")
            .ok_or_else(|| format!("cases[{}] missing string `family`", idx))?
            .to_string();
        let kind = get_str(map, "kind")
            .ok_or_else(|| format!("cases[{}] missing string `kind`", idx))?
            .to_string();
        let expected_stage = get_str(map, "expected_stage")
            .ok_or_else(|| format!("cases[{}] missing string `expected_stage`", idx))?
            .to_string();
        let expected_law = get_u8(map, "expected_law");
        let expected_code = get_str(map, "expected_code").map(|s| s.to_string());
        let input = get_str(map, "input")
            .ok_or_else(|| format!("cases[{}] missing string `input`", idx))?
            .to_string();
        cases.push(RegressionCase {
            id,
            family,
            kind,
            expected_stage,
            expected_law,
            expected_code,
            input,
        });
    }
    Ok(cases)
}

pub fn run_compile_staged(file: &str, source: &str) -> (String, Option<String>, Option<u8>, String) {
    let tokens = match lexer::lex(file, source) {
        Ok(t) => t,
        Err(diags) => {
            let code = diags.first().map(|d| d.code.clone());
            let msg = diags
                .first()
                .map(|d| d.message.clone())
                .unwrap_or_default();
            return ("lexer_rejected".to_string(), code, None, msg);
        }
    };

    let program = match parser::parse(file, tokens) {
        Ok(p) => p,
        Err(diags) => {
            let code = diags.first().map(|d| d.code.clone());
            let msg = diags
                .first()
                .map(|d| d.message.clone())
                .unwrap_or_default();
            return ("parser_rejected".to_string(), code, None, msg);
        }
    };

    let checked = match checker::check(file, program) {
        Ok(c) => c,
        Err(diags) => {
            let law_diag = diags.iter().find(|d| law_for_code(&d.code).is_some());
            let chosen = law_diag.or_else(|| diags.first());
            let code = chosen.map(|d| d.code.clone());
            let law = code.as_deref().and_then(law_for_code);
            let msg = chosen.map(|d| d.message.clone()).unwrap_or_default();
            let stage = if law.is_some() {
                "law_rejected".to_string()
            } else {
                "semantic_rejected".to_string()
            };
            return (stage, code, law, msg);
        }
    };

    let out = codegen::generate(&checked);
    let ts_len = out.typescript.len();
    (
        "codegen_ok".to_string(),
        None,
        None,
        format!("ts_bytes={}", ts_len),
    )
}

pub fn run_regression_suite(cases: &[RegressionCase]) -> RegressionSummary {
    let mut summary = RegressionSummary::default();
    summary.total = cases.len();

    for case in cases {
        *summary
            .by_family_total
            .entry(case.family.clone())
            .or_insert(0) += 1;

        let t0 = Instant::now();
        let outcome = panic::catch_unwind(AssertUnwindSafe(|| match case.kind.as_str() {
            "rk_compile" => run_compile_staged(&format!("{}.rk", case.id), &case.input),
            "strict_json" => match parse_json(&format!("{}.json", case.id), &case.input, "E007") {
                Ok(_) => (
                    "codegen_ok".to_string(),
                    None,
                    None,
                    "json_accepted".to_string(),
                ),
                Err(diag) => (
                    "json_rejected".to_string(),
                    Some(diag.code),
                    None,
                    diag.message,
                ),
            },
            "rktrace_verify" => {
                match parse_and_validate_trace(&format!("{}.rktrace", case.id), &case.input, 1) {
                    Ok(_) => (
                        "codegen_ok".to_string(),
                        None,
                        None,
                        "trace_accepted".to_string(),
                    ),
                    Err(diags) => {
                        let code = diags.first().map(|d| d.code.clone());
                        let msg = diags
                            .first()
                            .map(|d| d.message.clone())
                            .unwrap_or_default();
                        ("trace_rejected".to_string(), code, None, msg)
                    }
                }
            }
            other => (
                "unknown_kind".to_string(),
                None,
                None,
                format!("unsupported regression case kind: {}", other),
            ),
        }));
        let elapsed_us = t0.elapsed().as_micros() as u64;
        summary.latencies_us.push(elapsed_us);

        let (actual_stage, actual_code, actual_law, panicked, detail) = match outcome {
            Ok((stage, code, law, msg)) => (stage, code, law, false, msg),
            Err(_) => {
                summary.panics += 1;
                (
                    "panic".to_string(),
                    Some("PANIC".to_string()),
                    None,
                    true,
                    "compiler panicked".to_string(),
                )
            }
        };

        *summary
            .stage_counts
            .entry(actual_stage.clone())
            .or_insert(0) += 1;
        if let Some(law) = actual_law {
            *summary.law_counts.entry(format!("law{}", law)).or_insert(0) += 1;
        }
        if let Some(ref code) = actual_code {
            *summary.error_codes.entry(code.clone()).or_insert(0) += 1;
        }

        let stage_ok = actual_stage == case.expected_stage;
        let law_ok = match case.expected_law {
            Some(expected) => actual_law == Some(expected),
            None => true,
        };
        let code_ok = match case.expected_code.as_deref() {
            Some(expected) => actual_code.as_deref() == Some(expected),
            None => true,
        };
        let passed = !panicked && stage_ok && law_ok && code_ok;

        let record = RegressionOutcome {
            id: case.id.clone(),
            family: case.family.clone(),
            kind: case.kind.clone(),
            expected_stage: case.expected_stage.clone(),
            actual_stage,
            actual_code,
            actual_law,
            panicked,
            passed,
            elapsed_us,
            detail,
        };

        if passed {
            summary.passed += 1;
            *summary
                .by_family_passed
                .entry(case.family.clone())
                .or_insert(0) += 1;
        } else {
            summary.failed += 1;
            summary.failures.push(record);
        }
    }

    summary
}
