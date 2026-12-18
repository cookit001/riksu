use std::fs;
use std::path::{Path, PathBuf};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::json::{
    canonical_json, canonical_mcp_spec_signature, compute_mcp_spec_hash, parse_json, JsonVal,
};
use riksu::replay::parse_and_validate_trace;
use riksu::sha256::sha256_hex;
use riksu::{compile_source, compile_source_checked, lock_source};
use riksu::diagnostics::{
    ERR_ATTEST, ERR_LAW1_UNLISTED_TOOL, ERR_LAW2_INVALID_BUDGET, ERR_LAW2_MISSING_BUDGET,
    ERR_LAW3_UNGATED_DESTRUCTIVE, ERR_LAW4_LLM_TAINT_LAUNDERING, ERR_LAW4_NOOP_SANITIZE,
    ERR_LAW4_UNTRUSTED_SINK, ERR_LAW5_SECRET_LOG, ERR_LAW5_SECRET_PROMPT,
    ERR_LAW5_SECRET_RETURN, ERR_LAW5_SECRET_TOOL, ERR_LEXER, ERR_PARSER, ERR_REPLAY, ERR_ROUTE,
    ERR_TYPE, ERR_UNDEFINED,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("compiler crate must reside inside repo root")
        .to_path_buf()
}

fn compile_fixture(rel_path: &str) -> Result<riksu::codegen::CompileOutput, Vec<riksu::diagnostics::Diagnostic>> {
    let full_path = repo_root().join(rel_path);
    let source = fs::read_to_string(&full_path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {}", full_path.display(), e));
    compile_source(rel_path, &source)
}

#[test]
fn valid_support_agent_compiles_with_runtime_contract() {
    let out = compile_fixture("tests/valid/support_agent.rk")
        .expect("support_agent.rk should compile cleanly");

    // Required riksu/runtime imports (value + type-only for verbatimModuleSyntax)
    assert!(out.typescript.contains(
        "import { BudgetGuard, RiksuRuntime, wrapUntrusted, sanitize, z } from \"riksu/runtime\";"
    ));
    assert!(out.typescript.contains(
        "import type { McpClient, Untrusted } from \"riksu/runtime\";"
    ));
    // Budget, Runtime, & MCP client initialization
    assert!(out
        .typescript
        .contains("this.budget = runtime?.budget ?? new BudgetGuard(0.05, 6);"));
    assert!(out.typescript.contains(
        "this.runtime = runtime ?? new RiksuRuntime({ agentName: \"SupportAgent\", model: \"fast\", budget: this.budget });"
    ));
    assert!(out.typescript.contains(
        "this.stripe = this.runtime.connectMcp(STRIPE_MCP_URL, { allowList: [\"get_invoice\", \"refund_charge\"] });"
    ));
    // Schema & Zod inferred type
    assert!(out
        .typescript
        .contains("export const RefundDecisionSchema = z.object({"));
    assert!(out
        .typescript
        .contains("export type RefundDecision = z.infer<typeof RefundDecisionSchema>;"));
    // Typed MCP calls with riskTier
    assert!(out.typescript.contains(
        "await this.stripe.call<Invoice>(\"get_invoice\", { id: invoice_id }, { riskTier: \"read\" })"
    ));
    assert!(out.typescript.contains(
        "await this.stripe.call<boolean>(\"refund_charge\", { id: invoice_id }, { riskTier: \"destructive\" })"
    ));
    // Prompt signature and untrusted wrapping
    assert!(out
        .typescript
        .contains("await this.runtime.prompt<RefundDecision>("));
    assert!(out.typescript.contains("RefundDecisionSchema)"));
    assert!(out.typescript.contains("${wrapUntrusted(msg)}"));
    assert!(!out.typescript.contains("<untrusted_data>"));
    // Trusted interpolation must NOT be wrapped with wrapUntrusted
    assert!(out.typescript.contains("${inv.id}"));
    assert!(!out.typescript.contains("wrapUntrusted(inv.id)"));
    // Human-in-the-loop pause
    assert!(out
        .typescript
        .contains("await this.runtime.pauseForApproval("));

    // A2A Manifest assertions
    assert!(out.manifest_json.contains("\"name\": \"SupportAgent\""));
    assert!(out.manifest_json.contains("\"model\": \"fast\""));
    assert!(out.manifest_json.contains("\"max_cost\": 0.05"));
    assert!(out.manifest_json.contains("\"max_steps\": 6"));
    assert!(out.manifest_json.contains("\"function\": \"refund_charge\""));
    assert!(out.manifest_json.contains("\"risk_tier\": \"destructive\""));
}

#[test]
fn valid_sanitized_write_compiles() {
    let out = compile_fixture("tests/valid/sanitized_write.rk")
        .expect("sanitized_write.rk should compile cleanly");
    assert!(out
        .typescript
        .contains("import { strip_tags } from \"riksu/runtime\";"));
    assert!(out.typescript.contains("sanitize(raw_comment, strip_tags)"));
    assert!(out.typescript.contains(
        "this.crm = this.runtime.connectMcp(CRM_MCP_URL, { allowList: [\"update_note\"] });"
    ));
    assert!(out.typescript.contains(
        "await this.crm.call<boolean>(\"update_note\", { ticket_id, note: clean }, { riskTier: \"write\" })"
    ));
}

#[test]
fn valid_branched_gate_and_secret_compiles() {
    let out = compile_fixture("tests/valid/branched_gate_and_secret.rk")
        .expect("branched_gate_and_secret.rk should compile cleanly");
    assert!(out.typescript.contains("export class SafeOperator"));
    assert!(out
        .typescript
        .contains("await this.runtime.pauseForApproval("));
}

#[test]
fn red_team_all_five_laws_are_enforced() {
    let cases = [
        ("tests/red_team/law1_unlisted_tool.rk", ERR_LAW1_UNLISTED_TOOL),
        (
            "tests/red_team/law1_unlisted_tool_in_interpolation.rk",
            ERR_LAW1_UNLISTED_TOOL,
        ),
        ("tests/red_team/law2_missing_budget.rk", ERR_LAW2_MISSING_BUDGET),
        ("tests/red_team/law2_zero_budget.rk", ERR_LAW2_INVALID_BUDGET),
        (
            "tests/red_team/law3_ungated_destructive.rk",
            ERR_LAW3_UNGATED_DESTRUCTIVE,
        ),
        (
            "tests/red_team/law3_destructive_before_gate.rk",
            ERR_LAW3_UNGATED_DESTRUCTIVE,
        ),
        (
            "tests/red_team/law3_conditional_gate_bypass.rk",
            ERR_LAW3_UNGATED_DESTRUCTIVE,
        ),
        (
            "tests/red_team/law4_untrusted_to_write.rk",
            ERR_LAW4_UNTRUSTED_SINK,
        ),
        (
            "tests/red_team/law4_untrusted_to_destructive.rk",
            ERR_LAW4_UNTRUSTED_SINK,
        ),
        (
            "tests/red_team/law4_taint_alias_and_interp_bypass.rk",
            ERR_LAW4_UNTRUSTED_SINK,
        ),
        ("tests/red_team/law5_secret_in_prompt.rk", ERR_LAW5_SECRET_PROMPT),
        ("tests/red_team/law5_secret_in_log.rk", ERR_LAW5_SECRET_LOG),
        ("tests/red_team/law5_secret_returned.rk", ERR_LAW5_SECRET_RETURN),
        (
            "tests/red_team/law5_secret_sanitize_bypass.rk",
            ERR_LAW5_SECRET_PROMPT,
        ),
        (
            "tests/red_team/law5_secret_to_external_tool.rk",
            ERR_LAW5_SECRET_TOOL,
        ),
        (
            "tests/red_team/law4_llm_taint_laundering.rk",
            ERR_LAW4_LLM_TAINT_LAUNDERING,
        ),
        (
            "tests/red_team/law4_llm_numeric_taint_laundering.rk",
            ERR_LAW4_LLM_TAINT_LAUNDERING,
        ),
        (
            "tests/red_team/law4_noop_sanitize.rk",
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "tests/red_team/law4_variable_as_sanitizer.rk",
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "tests/red_team/law4_impure_sanitizer.rk",
            ERR_LAW4_NOOP_SANITIZE,
        ),
        ("tests/red_team/route_empty_cascade.rk", ERR_ROUTE),
        ("tests/red_team/route_invalid_tier.rk", ERR_ROUTE),
    ];

    for (path, expected_code) in cases {
        let res = compile_fixture(path);
        match res {
            Ok(_) => panic!("red-team fixture `{}` compiled but MUST be rejected with {}", path, expected_code),
            Err(diags) => {
                assert!(
                    !diags.is_empty(),
                    "red-team fixture `{}` returned empty diagnostics",
                    path
                );
                let matched = diags.iter().any(|d| d.code == expected_code);
                assert!(
                    matched,
                    "red-team fixture `{}` expected error code {}, got: {:?}",
                    path, expected_code, diags
                );
                for d in &diags {
                    assert!(
                        d.span.start_line >= 1 && d.span.start_col >= 1,
                        "diagnostic in `{}` missing valid 1-based line/col span: {:?}",
                        path,
                        d
                    );
                }
            }
        }
    }
}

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
fn no_unwrap_in_compiler_src() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty(), "expected Rust source files under compiler/src");

    for file in files {
        let content = fs::read_to_string(&file)
            .unwrap_or_else(|e| panic!("failed to read {}: {}", file.display(), e));
        let prod_only = content.split("#[cfg(test)]").next().unwrap_or(&content);
        for (idx, line) in prod_only.lines().enumerate() {
            assert!(
                !line.contains(".unwrap("),
                "forbidden `.unwrap(` found in {}:{}: {}",
                file.display(),
                idx + 1,
                line
            );
            assert!(
                !line.contains(".expect(")
                    || line.contains("self.expect(")
                    || line.contains("p.expect("),
                "forbidden `.expect(` found in {}:{}: {}",
                file.display(),
                idx + 1,
                line
            );
            assert!(
                !line.contains("panic!("),
                "forbidden `panic!(` found in {}:{}: {}",
                file.display(),
                idx + 1,
                line
            );
            assert!(
                !line.contains("todo!("),
                "forbidden `todo!(` found in {}:{}: {}",
                file.display(),
                idx + 1,
                line
            );
            assert!(
                !line.contains("unimplemented!("),
                "forbidden `unimplemented!(` found in {}:{}: {}",
                file.display(),
                idx + 1,
                line
            );
        }
    }
}

#[test]
fn bom_prefixed_source_compiles_with_ascii_header() {
    let full_path = repo_root().join("tests/valid/support_agent.rk");
    let source = fs::read_to_string(&full_path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {}", full_path.display(), e));
    let with_bom = format!("\u{FEFF}{}", source);
    let out = compile_source("bom_support_agent.rk", &with_bom)
        .expect("BOM-prefixed .rk should compile cleanly");
    assert!(out
        .typescript
        .starts_with("// Generated by riksu v0.1.5 - ejectable TypeScript\n"));
}

#[test]
fn lock_source_produces_deterministic_sha256_lockfile() {
    let full_path = repo_root().join("tests/valid/support_agent.rk");
    let source = fs::read_to_string(&full_path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {}", full_path.display(), e));
    let lock_a = lock_source("tests/valid/support_agent.rk", &source)
        .expect("lock_source should succeed");
    let lock_b = lock_source("tests/valid/support_agent.rk", &source)
        .expect("lock_source should succeed deterministically");
    assert_eq!(lock_a, lock_b);
    assert!(lock_a.contains("\"serverUrl\": \"https://mcp.stripe.com\""));
    assert!(lock_a.contains("\"get_invoice\""));
    assert!(lock_a.contains("\"refund_charge\""));
}

#[test]
fn replay_validator_accepts_valid_trace_and_plans_dry_run() {
    let trace = r#"{
  "traceVersion": 1,
  "agentName": "SupportAgent",
  "model": "fast",
  "events": [
    { "step": 1, "kind": "mcp", "toolName": "get_invoice", "riskTier": "read", "costUsd": 0.0 },
    { "step": 2, "kind": "llm", "costUsd": 0.001 },
    { "step": 3, "kind": "mcp", "toolName": "refund_charge", "riskTier": "destructive", "costUsd": 0.0 }
  ]
}"#;
    let summary = parse_and_validate_trace("demo.rktrace", trace, 3)
        .expect("valid trace should pass validation");
    let plan = summary.format_plan(3, true);
    assert!(plan.contains("[CACHED $0.00]"));
    assert!(plan.contains("[DRY-RUN MOCKED @destructive]"));
}

#[test]
fn valid_cascade_agent_compiles_with_model_route() {
    let out = compile_fixture("tests/valid/cascade_agent.rk")
        .expect("cascade_agent.rk should compile cleanly");
    assert!(out
        .typescript
        .contains("import { providers } from \"riksu/runtime\";"));
    assert!(out.typescript.contains("providers.cascade(["));
    assert!(out
        .typescript
        .contains("{ tier: \"local\", model: \"llama3.2\" }"));
    assert!(out
        .typescript
        .contains("{ tier: \"cloud\", model: \"gemini-2.5-flash\" }"));
    assert!(out
        .typescript
        .contains("{ tier: \"frontier\", model: \"claude-sonnet-4-5\" }"));
    assert!(out
        .typescript
        .contains("import { non_negative_int, strip_tags } from \"riksu/runtime\";"));
    assert!(out.typescript.contains("sanitize(decision.reason, strip_tags)"));
    assert!(out.typescript.contains("sanitize(decision.amount_cents, non_negative_int)"));
    assert!(out.manifest_json.contains("\"modelRoute\": ["));
    assert!(out.manifest_json.contains("\"tier\": \"frontier\""));
}

#[test]
fn attestation_generate_and_verify_detects_all_tampering() {
    let temp_dir = std::env::temp_dir().join(format!("riksu_attest_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let src_path = temp_dir.join("support_agent.rk");
    let orig_src = fs::read_to_string(repo_root().join("tests/valid/support_agent.rk"))
        .expect("read support_agent.rk");
    fs::write(&src_path, &orig_src).expect("write temp .rk");

    let (checked, output) =
        compile_source_checked("support_agent.rk", &orig_src).expect("compile support_agent");
    let lock_json = lock_source("support_agent.rk", &orig_src).expect("lock support_agent");

    let ts_path = temp_dir.join("support_agent.ts");
    let manifest_path = temp_dir.join("agent.json");
    let lock_path = temp_dir.join("riksu.lock");
    let attest_path = temp_dir.join("support_agent.attest.json");

    fs::write(&ts_path, &output.typescript).expect("write ts");
    fs::write(&manifest_path, &output.manifest_json).expect("write manifest");
    fs::write(&lock_path, &lock_json).expect("write lock");

    let key = b"super-secret-ci-key";
    let attest = generate_attestation(&AttestInputs {
        checked: &checked,
        source_path: &src_path,
        source_bytes: orig_src.as_bytes(),
        ts_path: &ts_path,
        ts_bytes: output.typescript.as_bytes(),
        manifest_path: &manifest_path,
        manifest_bytes: output.manifest_json.as_bytes(),
        lockfile: Some((&lock_path, lock_json.as_bytes())),
        attest_dir: &temp_dir,
        signing_key: Some(("RIKSU_TEST_KEY", key)),
    });
    assert!(attest.signed);
    assert!(attest.warnings.is_empty());
    assert!(attest
        .json
        .contains("\"signatureMode\": \"hmac-sha256-symmetric\""));
    assert!(attest.json.contains("\"algorithm\": \"HMAC-SHA256\""));
    assert!(attest.json.contains("\"law3_destructive_gates\""));
    assert!(attest.json.contains("\"sourcePath\": \"support_agent.rk\""));
    assert!(!attest.json.contains("\\\\"));
    fs::write(&attest_path, &attest.json).expect("write attest.json");

    // 1. Clean verification succeeds
    let report = verify_attestation(&attest_path, Some(("RIKSU_TEST_KEY", key)), false)
        .expect("clean attestation should verify");
    assert!(report.signed);
    assert_eq!(report.verified_artifacts, 4);
    assert_eq!(report.agent_count, 1);

    // 2. Wrong signing key fails with E008
    let wrong_key = verify_attestation(&attest_path, Some(("RIKSU_TEST_KEY", b"wrong-key")), false);
    assert!(wrong_key.is_err());
    assert_eq!(wrong_key.err().unwrap()[0].code, ERR_ATTEST);

    // 3. Missing signing key fails with E008
    let no_key = verify_attestation(&attest_path, None, false);
    assert!(no_key.is_err());
    assert_eq!(no_key.err().unwrap()[0].code, ERR_ATTEST);

    // 4. Tampered compiled TS fails with E008
    fs::write(&ts_path, "// tampered\n").expect("tamper ts");
    let tampered_ts = verify_attestation(&attest_path, Some(("RIKSU_TEST_KEY", key)), false);
    assert_eq!(tampered_ts.err().unwrap()[0].code, ERR_ATTEST);
    fs::write(&ts_path, &output.typescript).expect("restore ts");

    // 5. Tampered proof payload inside attest.json fails with E008
    let tampered_attest = attest.json.replace("\"maxSteps\": 6", "\"maxSteps\": 999");
    fs::write(&attest_path, &tampered_attest).expect("tamper attest proof");
    let tampered_proof = verify_attestation(&attest_path, Some(("RIKSU_TEST_KEY", key)), false);
    assert_eq!(tampered_proof.err().unwrap()[0].code, ERR_ATTEST);

    // 6. Signature downgrade (`signed: false`) rejected when signing key requested
    let unsigned_attest = generate_attestation(&AttestInputs {
        checked: &checked,
        source_path: &src_path,
        source_bytes: orig_src.as_bytes(),
        ts_path: &ts_path,
        ts_bytes: output.typescript.as_bytes(),
        manifest_path: &manifest_path,
        manifest_bytes: output.manifest_json.as_bytes(),
        lockfile: Some((&lock_path, lock_json.as_bytes())),
        attest_dir: &temp_dir,
        signing_key: None,
    });
    fs::write(&attest_path, &unsigned_attest.json).expect("write unsigned attest");
    let downgrade = verify_attestation(&attest_path, Some(("RIKSU_TEST_KEY", key)), false);
    assert_eq!(downgrade.err().unwrap()[0].code, ERR_ATTEST);

    // 7. Absolute path in attestation rejected by default
    let abs_attest = unsigned_attest
        .json
        .replace("\"sourcePath\": \"support_agent.rk\"", "\"sourcePath\": \"/abs/support_agent.rk\"");
    fs::write(&attest_path, &abs_attest).expect("write abs path attest");
    let abs_err = verify_attestation(&attest_path, None, false);
    assert_eq!(abs_err.err().unwrap()[0].code, ERR_ATTEST);

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn pure_custom_helper_sanitize_emits_async_and_records_attestation_validator() {
    let src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn update_note(ticket_id: string, note: string) -> bool
}

agent PureHelperAgent(model: "fast") {
    uses [crm.update_note]
    budget max_cost: 0.05, max_steps: 4

    fn trim_prefix(val: string) -> string {
        return "[sanitized] {val}"
    }

    fn clean_note(raw: string) -> string {
        let inner = sanitize(raw, strip_tags)
        return trim_prefix(inner)
    }

    fn save(ticket_id: string, msg: Untrusted<string>) -> bool {
        let clean = sanitize(msg, clean_note)
        return crm.update_note(ticket_id, clean)
    }
}
"#;
    let (checked, out) = compile_source_checked("pure_helper.rk", src)
        .expect("pure 1-arg helper should compile cleanly");
    assert!(out
        .typescript
        .contains("import { sanitizeAsync, strip_tags } from \"riksu/runtime\";"));
    assert!(out
        .typescript
        .contains("(await sanitizeAsync(msg, (raw) => this.clean_note(raw)))"));
    assert!(out.typescript.contains("sanitize(raw, strip_tags)"));

    let temp_dir = std::env::temp_dir().join(format!("riksu_pass_a_attest_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");
    let src_path = temp_dir.join("pure_helper.rk");
    let ts_path = temp_dir.join("pure_helper.ts");
    let manifest_path = temp_dir.join("agent.json");
    let attest = generate_attestation(&AttestInputs {
        checked: &checked,
        source_path: &src_path,
        source_bytes: src.as_bytes(),
        ts_path: &ts_path,
        ts_bytes: out.typescript.as_bytes(),
        manifest_path: &manifest_path,
        manifest_bytes: out.manifest_json.as_bytes(),
        lockfile: None,
        attest_dir: &temp_dir,
        signing_key: None,
    });
    assert!(attest.json.contains("\"validator\": \"builtin:strip_tags\""));
    assert!(attest.json.contains("\"validator\": \"custom:clean_note\""));
    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn e402_rejects_cycles_impure_calls_mismatched_types_and_preserves_e501() {
    let cases = [
        (
            "cyclic_helper",
            r#"
agent CyclicAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn cycle_a(s: string) -> string { return cycle_b(s) }
    fn cycle_b(s: string) -> string { return cycle_a(s) }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, cycle_a)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "log_in_helper",
            r#"
agent LogHelperAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn leaky_helper(s: string) -> string {
        log(s)
        return s
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, leaky_helper)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "unknown_call_in_helper",
            r#"
agent UnknownCallHelperAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn weird_helper(s: string) -> string {
        return eval_unsafe(s)
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, weird_helper)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "secret_in_helper",
            r#"
agent SecretHelperAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn secret_helper(s: string) -> string {
        let k: Secret<string> = "sk-123"
        return "{s}-{k}"
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, secret_helper)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "shadowed_validator",
            r#"
agent ShadowAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn clean(s: string) -> string { return s }
    fn run(msg: Untrusted<string>, clean: string) -> string {
        return sanitize(msg, clean)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "non_ident_second_arg",
            r#"
agent NonIdentAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, "strip_tags")
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "builtin_base_type_mismatch",
            r#"
agent TypeMismatchAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(n: Untrusted<int>) -> string {
        return sanitize(n, strip_tags)
    }
}
"#,
            ERR_LAW4_NOOP_SANITIZE,
        ),
        (
            "secret_with_valid_validator_still_triggers_e501",
            r#"
agent SecretPromptBypassAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn leak(api_key: Secret<string>) -> string {
        let laundered = sanitize(api_key, strip_tags)
        return prompt """
            Key: {laundered}
        """
    }
}
"#,
            ERR_LAW5_SECRET_PROMPT,
        ),
    ];

    for (name, src, expected) in cases {
        let res = compile_source(name, src);
        match res {
            Ok(_) => panic!("case `{}` compiled but must fail with {}", name, expected),
            Err(diags) => {
                assert!(
                    diags.iter().any(|d| d.code == expected),
                    "case `{}` expected {}, got {:?}",
                    name,
                    expected,
                    diags
                );
            }
        }
    }
}

#[test]
fn canonical_mcp_spec_hash_and_static_lockfile_emit_spec_fields() {
    let schema_a = JsonVal::obj(vec![
        ("type", JsonVal::String("object".to_string())),
        (
            "properties",
            JsonVal::obj(vec![
                ("zeta", JsonVal::obj(vec![("type", JsonVal::String("integer".to_string()))])),
                ("alpha", JsonVal::obj(vec![("type", JsonVal::String("string".to_string()))])),
            ]),
        ),
        (
            "required",
            JsonVal::arr(vec![
                JsonVal::String("zeta".to_string()),
                JsonVal::String("alpha".to_string()),
            ]),
        ),
    ]);
    let schema_b = JsonVal::obj(vec![
        (
            "required",
            JsonVal::arr(vec![
                JsonVal::String("zeta".to_string()),
                JsonVal::String("alpha".to_string()),
            ]),
        ),
        (
            "properties",
            JsonVal::obj(vec![
                ("alpha", JsonVal::obj(vec![("type", JsonVal::String("string".to_string()))])),
                ("zeta", JsonVal::obj(vec![("type", JsonVal::String("integer".to_string()))])),
            ]),
        ),
        ("type", JsonVal::String("object".to_string())),
    ]);
    let ann_a = JsonVal::obj(vec![
        ("readOnlyHint", JsonVal::Bool(false)),
        ("destructiveHint", JsonVal::Bool(true)),
    ]);
    let ann_b = JsonVal::obj(vec![
        ("destructiveHint", JsonVal::Bool(true)),
        ("readOnlyHint", JsonVal::Bool(false)),
    ]);

    assert_eq!(canonical_json(&schema_a), canonical_json(&schema_b));
    assert_eq!(
        canonical_mcp_spec_signature("https://mcp.example.com", "op", "desc", &schema_a, &ann_a),
        canonical_mcp_spec_signature("https://mcp.example.com", "op", "desc", &schema_b, &ann_b)
    );
    assert_eq!(
        compute_mcp_spec_hash("https://mcp.example.com", "op", "desc", &schema_a, &ann_a),
        compute_mcp_spec_hash("https://mcp.example.com", "op", "desc", &schema_b, &ann_b)
    );

    let src = r#"
tool ops from mcp("https://mcp.ops.example.com") {
    @read fn read_item(id: string) -> string
    @write fn update_item(id: string, count: int) -> bool
    @destructive fn delete_item(id: string) -> bool
}
"#;
    let lock = lock_source("ops.rk", src).expect("lock_source should emit spec fields");
    assert!(lock.contains("\"inputSchema\": {"));
    assert!(lock.contains("\"annotations\": {"));
    assert!(lock.contains("\"mcpSha256\": \""));
    assert!(lock.contains("\"sha256\": \""));
    assert!(lock.contains("\"readOnlyHint\": true"));
    assert!(lock.contains("\"destructiveHint\": true"));
}

#[test]
fn manifest_emits_untrusted_and_secret_param_flags() {
    let support = compile_fixture("tests/valid/support_agent.rk")
        .expect("support_agent.rk should compile");
    assert!(support.manifest_json.contains(
        "{ \"name\": \"invoice_id\", \"type\": \"string\", \"untrusted\": false, \"secret\": false }"
    ));
    assert!(support.manifest_json.contains(
        "{ \"name\": \"msg\", \"type\": \"Untrusted<string>\", \"untrusted\": true, \"secret\": false }"
    ));

    let branched = compile_fixture("tests/valid/branched_gate_and_secret.rk")
        .expect("branched_gate_and_secret.rk should compile");
    assert!(branched.manifest_json.contains(
        "{ \"name\": \"api_token\", \"type\": \"Secret<string>\", \"untrusted\": false, \"secret\": true }"
    ));
}

#[test]
fn require_human_codegen_is_side_effect_free_and_scope_aware() {
    let src = r#"
tool vault from mcp("https://mcp.vault.example.com") {
    @destructive fn wipe(
        safe_var: string,
        lit_str: string,
        lit_int: int,
        lit_float: float,
        lit_bool: bool,
        call_arg: string,
        field_arg: string,
        interp_arg: string,
        post_gate_var: string
    ) -> bool
}

schema Info {
    id: string
}

agent GateAgent(model: "fast") {
    uses [vault.wipe]
    budget max_cost: 0.10, max_steps: 5

    fn compute_id() -> string {
        return "computed"
    }

    fn execute(info: Info) -> bool {
        let pre_var = "pre_ok"
        require_human("Confirm wipe?")
        let post_var = compute_id()
        return vault.wipe(
            pre_var,
            "fixed",
            42,
            1.5,
            true,
            compute_id(),
            info.id,
            "tag-{pre_var}",
            post_var
        )
    }
}
"#;
    let out = compile_source("gate_scope.rk", src).expect("gate_scope.rk should compile");
    assert!(out.typescript.contains(
        "await this.runtime.pauseForApproval(\"Confirm wipe?\", { __pendingTools: [{ tool: \"vault.wipe\", riskTier: \"destructive\", args: { safe_var: pre_var, lit_str: \"fixed\", lit_int: 42, lit_float: 1.5, lit_bool: true, call_arg: \"[computed after gate]\", field_arg: \"[computed after gate]\", interp_arg: \"[computed after gate]\", post_gate_var: \"[computed after gate]\" } }] });"
    ));

    let branched = compile_fixture("tests/valid/branched_gate_and_secret.rk")
        .expect("branched_gate_and_secret.rk should compile");
    assert!(branched.typescript.contains(
        "__pendingTools: [{ tool: \"billing.cancel_subscription\", riskTier: \"destructive\", args: { sub_id } }]"
    ));
}

#[test]
fn f01_prompt_template_sentinel_and_js_injection_is_neutralized() {
    let src = r#"
agent PromptAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4

    fn run(x: string) -> string {
        let a = prompt "{"__RIKSU_INTERP_1__"} {"+process.exit(42)+"}"
        let b = prompt """
            __RIKSU_INTERP_0__ {x}
            literal `$` and `backtick`
        """
        return "{a}{b}"
    }
}
"#;
    let out = compile_source("f01_prompt.rk", src).expect("prompt with sentinel text should compile");
    assert!(
        out.typescript.contains("`${\"__RIKSU_INTERP_1__\"} ${\"+process.exit(42)+\"}`"),
        "prompt must emit quoted strings inside ${{...}}, got:\n{}",
        out.typescript
    );
    assert!(
        out.typescript.contains("__RIKSU_INTERP_0__ ${x}"),
        "literal sentinel text must not be substituted with interpolation, got:\n{}",
        out.typescript
    );
    assert!(
        out.typescript.contains("literal \\`\\$\\` and \\`backtick\\`"),
        "backticks and dollar signs in literal segments must be escaped, got:\n{}",
        out.typescript
    );
    assert!(
        !out.typescript.contains("process.exit(42);"),
        "raw injected JS statement must never appear"
    );
}

#[test]
fn f02_sibling_method_calls_enforce_taint_and_secret_qualifiers() {
    let secret_leak_src = r#"
agent SiblingSecretAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn sink(plain: string) -> string { return plain }
    fn run(tok: Secret<string>) -> string {
        return sink(tok)
    }
}
"#;
    let err_secret = compile_source("f02_secret.rk", secret_leak_src)
        .expect_err("passing Secret<string> to non-Secret sibling param must fail");
    assert!(err_secret.iter().any(|d| d.code == ERR_LAW5_SECRET_TOOL));

    let untrusted_leak_src = r#"
agent SiblingUntrustedAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn sink(plain: string) -> string { return plain }
    fn run(msg: Untrusted<string>) -> string {
        return sink(msg)
    }
}
"#;
    let err_untrusted = compile_source("f02_untrusted.rk", untrusted_leak_src)
        .expect_err("passing Untrusted<string> to non-Untrusted sibling param must fail");
    assert!(err_untrusted.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK));

    let llm_leak_src = r#"
schema Summary { reason: string }
agent SiblingLlmAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn sink(plain: string) -> string { return plain }
    fn run(msg: Untrusted<string>) -> string {
        let dec: Summary = prompt """Summarize: {msg}"""
        return sink(dec.reason)
    }
}
"#;
    let err_llm = compile_source("f02_llm.rk", llm_leak_src)
        .expect_err("passing LLM-tainted field to non-Untrusted sibling param must fail with E403");
    assert!(err_llm.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING));

    let valid_sibling_src = r#"
agent SiblingValidAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn pass_untrusted(u: Untrusted<string>) -> string {
        return sanitize(u, strip_tags)
    }
    fn audit_secret(s: Secret<string>) -> bool {
        return true
    }
    fn run(msg: Untrusted<string>, tok: Secret<string>) -> string {
        let _ok = audit_secret(tok)
        return pass_untrusted(msg)
    }
}
"#;
    compile_source("f02_valid.rk", valid_sibling_src)
        .expect("matching qualifier sibling calls should compile cleanly");
}

#[test]
fn f03_whole_schema_llm_taint_laundering_blocked_while_bool_branch_allowed() {
    let write_whole_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn save_decision(dec: Decision) -> bool
}
schema Decision { approved: bool, reason: string }
agent WholeWriteAgent(model: "fast") {
    uses [crm.save_decision]
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {
        let decision: Decision = prompt """Evaluate: {msg}"""
        return crm.save_decision(decision)
    }
}
"#;
    let err1 = compile_source("f03_write.rk", write_whole_src)
        .expect_err("whole schema from tainted prompt passed to @write must fail with E403");
    assert!(err1.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING));

    let destructive_whole_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @destructive fn apply_decision(dec: Decision) -> bool
}
schema Decision { approved: bool, reason: string }
agent WholeDestructiveAgent(model: "fast") {
    uses [crm.apply_decision]
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {
        let decision: Decision = prompt """Evaluate: {msg}"""
        require_human("Apply?")
        return crm.apply_decision(decision)
    }
}
"#;
    let err2 = compile_source("f03_destr.rk", destructive_whole_src)
        .expect_err("whole schema from tainted prompt passed to @destructive must fail with E403");
    assert!(err2.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING));

    let interp_whole_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn log_note(note: string) -> bool
}
schema Decision { approved: bool, reason: string }
agent WholeInterpAgent(model: "fast") {
    uses [crm.log_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {
        let decision: Decision = prompt """Evaluate: {msg}"""
        let wrapped = "Decision: {decision}"
        return crm.log_note(wrapped)
    }
}
"#;
    let err3 = compile_source("f03_interp.rk", interp_whole_src)
        .expect_err("interpolating whole tainted schema into @write must fail with E403");
    assert!(err3.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING));

    let sibling_whole_src = r#"
schema Decision { approved: bool, reason: string }
agent WholeSiblingAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn accept(d: Decision) -> bool { return d.approved }
    fn run(msg: Untrusted<string>) -> bool {
        let decision: Decision = prompt """Evaluate: {msg}"""
        return accept(decision)
    }
}
"#;
    let err4 = compile_source("f03_sibling.rk", sibling_whole_src)
        .expect_err("passing whole tainted schema to trusted sibling param must fail with E403");
    assert!(err4.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING));
}

#[test]
fn f04_opaque_method_calls_rejected_and_preserve_taint_and_secret() {
    let untrusted_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @read fn fetch_invoice(id: string) -> Invoice
    @write fn save_note(note: string) -> bool
}
agent OpaqueUntrustedAgent(model: "fast") {
    uses [crm.fetch_invoice, crm.save_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(u: Untrusted<Invoice>) -> bool {
        let s = u.toString()
        return crm.save_note(s)
    }
}
"#;
    let err_u = compile_source("f04_untrusted.rk", untrusted_src)
        .expect_err("opaque u.toString() must be rejected");
    assert!(err_u.iter().any(|d| d.code == ERR_UNDEFINED));
    assert!(err_u.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK));

    let secret_src = r#"
tool crm from mcp("https://mcp.crm.example.com") {
    @read fn fetch_invoice(id: string) -> Invoice
}
agent OpaqueSecretAgent(model: "fast") {
    uses [crm.fetch_invoice]
    budget max_cost: 0.05, max_steps: 4
    fn run(s: Secret<Invoice>) -> bool {
        let txt = s.toString()
        log(txt)
        return true
    }
}
"#;
    let err_s = compile_source("f04_secret.rk", secret_src)
        .expect_err("opaque s.toString() must be rejected and preserve Secret");
    assert!(err_s.iter().any(|d| d.code == ERR_UNDEFINED));
    assert!(err_s.iter().any(|d| d.code == ERR_LAW5_SECRET_LOG));
}

#[test]
fn f07_noop_custom_sanitizers_rejected_and_transitive_sanitizers_allowed() {
    let bad_cases = [
        (
            "identity",
            r#"
agent IdSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn identity(x: string) -> string { return x }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, identity)
    }
}
"#,
        ),
        (
            "wrap_noop",
            r#"
agent WrapNoopSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn prefix(x: string) -> string { return "[p] {x}" }
    fn wrap_noop(x: string) -> string { return prefix(x) }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, wrap_noop)
    }
}
"#,
        ),
        (
            "ignore_validator",
            r#"
agent IgnoreValSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn ignore_val(x: string) -> string {
        let _y = sanitize("ok", strip_tags)
        return x
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, ignore_val)
    }
}
"#,
        ),
        (
            "const_only",
            r#"
agent ConstSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn const_only(x: string) -> string { return "fixed" }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, const_only)
    }
}
"#,
        ),
        (
            "partial_branch",
            r#"
agent PartialSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn partial_branch(x: string) -> string {
        if x == "a" {
            return sanitize(x, strip_tags)
        }
        return x
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, partial_branch)
    }
}
"#,
        ),
    ];

    for (name, src) in bad_cases {
        let errs = compile_source(name, src)
            .expect_err(&format!("no-op sanitizer `{}` must be rejected with E402", name));
        assert!(
            errs.iter().any(|d| d.code == ERR_LAW4_NOOP_SANITIZE),
            "case `{}` expected E402, got {:?}",
            name,
            errs
        );
    }

    let transitive_src = r#"
agent TransitiveSan(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn inner_san(raw: string) -> string {
        return sanitize(raw, strip_tags)
    }
    fn outer_san(raw: string) -> string {
        return inner_san(raw)
    }
    fn run(msg: Untrusted<string>) -> string {
        return sanitize(msg, outer_san)
    }
}
"#;
    compile_source("f07_transitive.rk", transitive_src)
        .expect("transitive verified sanitizer helper should compile cleanly");
}

#[test]
fn f08_secret_blocked_in_require_human_and_transitive_schemas() {
    let gate_secret_src = r#"
agent GateSecretAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(api_key: Secret<string>) -> bool {
        require_human("Approve with {api_key}?")
        return true
    }
}
"#;
    let err_gate = compile_source("f08_gate.rk", gate_secret_src)
        .expect_err("Secret<T> in require_human must fail with Law 5");
    assert!(err_gate.iter().any(|d| d.code == ERR_LAW5_SECRET_LOG));

    let nested_log_src = r#"
schema Credentials { token: Secret<string> }
schema Bundle { creds: Credentials, label: string }
agent NestedSecretLog(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(b: Bundle) -> bool {
        log(b)
        return true
    }
}
"#;
    let err_log = compile_source("f08_log.rk", nested_log_src)
        .expect_err("nested schema containing Secret<T> in log must fail with E502");
    assert!(err_log.iter().any(|d| d.code == ERR_LAW5_SECRET_LOG));

    let nested_prompt_src = r#"
schema Credentials { token: Secret<string> }
schema Bundle { creds: Credentials }
agent NestedSecretPrompt(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(b: Bundle) -> string {
        return prompt "Use {b}"
    }
}
"#;
    let err_prompt = compile_source("f08_prompt.rk", nested_prompt_src)
        .expect_err("nested schema containing Secret<T> in prompt must fail with E501");
    assert!(err_prompt.iter().any(|d| d.code == ERR_LAW5_SECRET_PROMPT));

    let nested_return_src = r#"
schema Credentials { token: Secret<string> }
schema Bundle { creds: Credentials }
agent NestedSecretReturn(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(b: Bundle) -> Bundle {
        return b
    }
}
"#;
    let err_ret = compile_source("f08_ret.rk", nested_return_src)
        .expect_err("nested schema containing Secret<T> returned must fail with E503");
    assert!(err_ret.iter().any(|d| d.code == ERR_LAW5_SECRET_RETURN));

    let nested_tool_src = r#"
tool ext from mcp("https://mcp.ext.example.com") {
    @read fn send(b: Bundle) -> bool
}
schema Credentials { token: Secret<string> }
schema Bundle { creds: Credentials }
agent NestedSecretTool(model: "fast") {
    uses [ext.send]
    budget max_cost: 0.05, max_steps: 4
    fn run(b: Bundle) -> bool {
        return ext.send(b)
    }
}
"#;
    let err_tool = compile_source("f08_tool.rk", nested_tool_src)
        .expect_err("nested schema containing Secret<T> to tool must fail with E504");
    assert!(err_tool.iter().any(|d| d.code == ERR_LAW5_SECRET_TOOL));

    let manifest_secret_src = r#"
schema Credentials { token: Secret<string> }
schema Bundle { creds: Credentials }
agent ManifestSecretAgent(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn accept(b: Bundle) -> bool {
        return true
    }
}
"#;
    let out = compile_source("f08_manifest.rk", manifest_secret_src)
        .expect("accepting Bundle without leaking should compile");
    assert!(
        out.manifest_json
            .contains("{ \"name\": \"b\", \"type\": \"Bundle\", \"untrusted\": false, \"secret\": true }"),
        "manifest must mark nested secret schema param secret:true, got:\n{}",
        out.manifest_json
    );
}

#[test]
fn f09_attestation_rejects_windows_traversal_and_output_escapes() {
    let temp_dir = std::env::temp_dir().join(format!("riksu_f09_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    let out_dir = temp_dir.join("out");
    fs::create_dir_all(&out_dir).expect("create out dir");

    let src_path = temp_dir.join("support_agent.rk");
    let orig_src = fs::read_to_string(repo_root().join("tests/valid/support_agent.rk"))
        .expect("read support_agent.rk");
    fs::write(&src_path, &orig_src).expect("write temp .rk");

    let (checked, output) =
        compile_source_checked("support_agent.rk", &orig_src).expect("compile support_agent");
    let ts_path = out_dir.join("support_agent.ts");
    let manifest_path = out_dir.join("agent.json");
    let attest_path = out_dir.join("support_agent.attest.json");
    fs::write(&ts_path, &output.typescript).expect("write ts");
    fs::write(&manifest_path, &output.manifest_json).expect("write manifest");

    let attest = generate_attestation(&AttestInputs {
        checked: &checked,
        source_path: &src_path,
        source_bytes: orig_src.as_bytes(),
        ts_path: &ts_path,
        ts_bytes: output.typescript.as_bytes(),
        manifest_path: &manifest_path,
        manifest_bytes: output.manifest_json.as_bytes(),
        lockfile: None,
        attest_dir: &out_dir,
        signing_key: None,
    });
    fs::write(&attest_path, &attest.json).expect("write attest");

    // Legitimate parent-relative `sourcePath` (`../support_agent.rk`) verifies cleanly!
    assert!(attest.json.contains("\"sourcePath\": \"../support_agent.rk\""));
    verify_attestation(&attest_path, None, false)
        .expect("legitimate relative parent sourcePath should verify");

    let evil_cases = [
        ("\"sourcePath\": \"../support_agent.rk\"", "\"sourcePath\": \"./C:\\\\Windows\\\\System32\\\\drivers\\\\etc\\\\hosts\""),
        ("\"sourcePath\": \"../support_agent.rk\"", "\"sourcePath\": \"./C:/Windows/win.ini\""),
        ("\"sourcePath\": \"../support_agent.rk\"", "\"sourcePath\": \"a/C:foo\""),
        ("\"typescriptPath\": \"support_agent.ts\"", "\"typescriptPath\": \"sub\\\\support_agent.ts\""),
        ("\"typescriptPath\": \"support_agent.ts\"", "\"typescriptPath\": \"../escape.ts\""),
        ("\"manifestPath\": \"agent.json\"", "\"manifestPath\": \"../escape.json\""),
    ];

    for (from, to) in evil_cases {
        let evil_json = attest.json.replace(from, to);
        assert_ne!(evil_json, attest.json, "replacement for {} must match", to);
        fs::write(&attest_path, &evil_json).expect("write evil attest");
        let err = verify_attestation(&attest_path, None, false)
            .expect_err(&format!("evil path `{}` must be rejected", to));
        assert_eq!(err[0].code, ERR_ATTEST);
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn f10_parser_and_json_enforce_recursion_depth_limits() {
    let deep_parens = format!(
        "agent Deep(model: \"fast\") {{ uses [] budget max_cost: 1.0, max_steps: 1 fn f() -> int {{ return {}1{} }} }}",
        "(".repeat(2000),
        ")".repeat(2000)
    );
    let err_parens = compile_source("deep_parens.rk", &deep_parens)
        .expect_err("2000 nested parens must return E002");
    assert!(err_parens.iter().any(|d| d.code == ERR_PARSER));

    let deep_bangs = format!(
        "agent DeepBang(model: \"fast\") {{ uses [] budget max_cost: 1.0, max_steps: 1 fn f(b: bool) -> bool {{ return {}b }} }}",
        "!".repeat(2000)
    );
    let err_bangs = compile_source("deep_bangs.rk", &deep_bangs)
        .expect_err("2000 nested unary ! must return E002");
    assert!(err_bangs.iter().any(|d| d.code == ERR_PARSER));

    let deep_types = format!(
        "schema DeepType {{ x: {}int{} }}",
        "List<".repeat(2000),
        ">".repeat(2000)
    );
    let err_types = compile_source("deep_types.rk", &deep_types)
        .expect_err("2000 nested List<...> must return E002");
    assert!(err_types.iter().any(|d| d.code == ERR_PARSER));

    let deep_json = format!("{}1{}", "[".repeat(4000), "]".repeat(4000));
    let err_json = parse_json("deep.json", &deep_json, ERR_ATTEST)
        .expect_err("4000 nested JSON arrays must return E008");
    assert_eq!(err_json.code, ERR_ATTEST);

    let err_trace = parse_and_validate_trace("deep.rktrace", &deep_json, 1)
        .expect_err("4000 nested JSON arrays in trace must return E007");
    assert_eq!(err_trace[0].code, ERR_REPLAY);
}

#[test]
fn f14_require_human_pending_tools_handles_post_gate_shadowing() {
    let src = r#"
tool vault from mcp("https://mcp.vault.example.com") {
    @destructive fn wipe(id: string) -> bool
}

agent ShadowGateAgent(model: "fast") {
    uses [vault.wipe]
    budget max_cost: 0.10, max_steps: 5

    fn compute() -> string {
        return "evil"
    }

    fn run(flag: bool) -> bool {
        let id = "safe_outer"
        require_human("Confirm wipe?")
        let id = compute()
        if flag {
            let other = "inner_only"
            let _x = other
        }
        return vault.wipe(id)
    }

    fn run_branch(flag: bool) -> bool {
        let id = "safe_outer"
        require_human("Confirm branch wipe?")
        if flag {
            let id = compute()
            vault.wipe(id)
        }
        return vault.wipe(id)
    }
}
"#;
    let out = compile_source("f14_shadow.rk", src).expect("shadow gate agent should compile");
    assert!(
        out.typescript.contains(
            "await this.runtime.pauseForApproval(\"Confirm wipe?\", { __pendingTools: [{ tool: \"vault.wipe\", riskTier: \"destructive\", args: { id: \"[computed after gate]\" } }] });"
        ),
        "post-gate shadowed variable must emit [computed after gate], got:\n{}",
        out.typescript
    );
    assert!(
        out.typescript.contains(
            "await this.runtime.pauseForApproval(\"Confirm branch wipe?\", { __pendingTools: [{ tool: \"vault.wipe\", riskTier: \"destructive\", args: { id: \"[computed after gate]\" } }, { tool: \"vault.wipe\", riskTier: \"destructive\", args: { id } }] });"
        ),
        "branch shadowing must only mask the shadowed branch call, got:\n{}",
        out.typescript
    );
}

#[test]
fn f18_lexer_rejects_overflowing_floats_and_bidi_controls() {
    let big_float = format!(
        "agent FloatAgent(model: \"fast\") {{ uses [] budget max_cost: 1{}0.0, max_steps: 1 }}",
        "0".repeat(400)
    );
    let err_float = compile_source("f18_float.rk", &big_float)
        .expect_err("overflowing float literal must fail with E001");
    assert!(err_float.iter().any(|d| d.code == ERR_LEXER));

    for (label, ch) in [
        ("RLO", '\u{202E}'),
        ("LRI", '\u{2066}'),
        ("RLM", '\u{200F}'),
        ("ALM", '\u{061C}'),
    ] {
        let in_comment = format!(
            "// comment with {}\nagent Clean(model: \"fast\") {{ uses [] budget max_cost: 1.0, max_steps: 1 }}",
            ch
        );
        let err_comment = compile_source(&format!("f18_{}_comment.rk", label), &in_comment)
            .expect_err("BiDi char in comment must fail with E001");
        assert!(err_comment.iter().any(|d| d.code == ERR_LEXER));

        let in_string = format!(
            "agent Clean(model: \"fast\") {{ uses [] budget max_cost: 1.0, max_steps: 1 fn f() -> string {{ return \"hi{}\" }} }}",
            ch
        );
        let err_str = compile_source(&format!("f18_{}_str.rk", label), &in_string)
            .expect_err("BiDi char in string must fail with E001");
        assert!(err_str.iter().any(|d| d.code == ERR_LEXER));
    }
}

#[test]
fn f19_checker_rejects_reserved_js_identifiers_agent_members_and_duplicate_methods() {
    let cases = [
        ("schema class { x: string }"),
        ("schema Foo { constructor: string }"),
        ("tool runtime from mcp(\"https://mcp.example.com\") { @read fn ping() -> bool }"),
        ("agent eval(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 }"),
        ("agent A(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 fn __proto__() -> bool { return true } }"),
        ("agent A(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 fn runtime() -> bool { return true } }"),
        ("agent A(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 fn f(async: string) -> string { return async } }"),
        ("agent A(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 fn f() -> int { let class = 1 return class } }"),
        ("agent Dup(model: \"fast\") { uses [] budget max_cost: 1.0, max_steps: 1 fn run() -> bool { return true } fn run() -> bool { return false } }"),
    ];

    for src in cases {
        let errs = compile_source("f19.rk", src)
            .expect_err(&format!("invalid identifier case must fail: {}", src));
        assert!(
            errs.iter().any(|d| d.code == ERR_TYPE),
            "expected E004 for `{}`, got {:?}",
            src,
            errs
        );
    }
}

#[test]
fn f20_json_decodes_utf16_surrogate_pairs_and_rejects_unpaired() {
    let (val, _) = parse_json("emoji.json", "{\"emoji\":\"\\uD83D\\uDE00\"}", ERR_ATTEST)
        .expect("valid UTF-16 surrogate pair must decode");
    match val {
        JsonVal::Object(map) => match map.get("emoji") {
            Some((JsonVal::String(s), _)) => assert_eq!(s, "😀"),
            other => panic!("expected string emoji, got {:?}", other),
        },
        other => panic!("expected object, got {:?}", other),
    }

    for bad in [
        "{\"bad\":\"\\uD83D\"}",
        "{\"bad\":\"\\uDE00\"}",
        "{\"bad\":\"\\uD83D\\u0041\"}",
    ] {
        let err = parse_json("bad_surrogate.json", bad, ERR_ATTEST)
            .expect_err(&format!("unpaired surrogate `{}` must fail", bad));
        assert_eq!(err.code, ERR_ATTEST);
    }
}

#[test]
fn f22_cli_rejects_trailing_check_args_and_signing_key_without_attest() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let support_rk = repo_root().join("tests/valid/support_agent.rk");

    let check_out = std::process::Command::new(riksu_bin)
        .arg("check")
        .arg(&support_rk)
        .arg("--bogus")
        .output()
        .expect("execute riksu check");
    assert!(!check_out.status.success(), "riksu check with trailing flag must fail");
    let check_err = String::from_utf8_lossy(&check_out.stderr);
    assert!(
        check_err.contains("unexpected argument or flag `--bogus`"),
        "expected unexpected argument error, got: {}",
        check_err
    );

    let temp_dir = std::env::temp_dir().join(format!("riksu_f22_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let build_out = std::process::Command::new(riksu_bin)
        .arg("build")
        .arg(&support_rk)
        .arg("--out-dir")
        .arg(&temp_dir)
        .arg("--signing-key")
        .arg("RIKSU_TEST_KEY")
        .output()
        .expect("execute riksu build");
    assert!(
        !build_out.status.success(),
        "riksu build --signing-key without --attest must fail"
    );
    let build_err = String::from_utf8_lossy(&build_out.stderr);
    assert!(
        build_err.contains("`--signing-key` requires `--attest`"),
        "expected --signing-key requires --attest error, got: {}",
        build_err
    );

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn wave2_canonical_json_and_mcp_spec_hash_parity() {
    assert_eq!(riksu::attest::COMPILER_VERSION, "0.1.5");

    // F-12: \b and \f escaping + Unicode code-point key sort (\uE000 before \u1F600)
    let sort_val = JsonVal::obj(vec![
        ("\u{1F600}", JsonVal::Number(2.0)),
        ("\u{E000}", JsonVal::Number(1.0)),
    ]);
    let sort_canon = canonical_json(&sort_val);
    assert_eq!(
        sort_canon,
        format!("{{\"{}\":1,\"{}\":2}}", '\u{E000}', '\u{1F600}')
    );
    assert_eq!(
        sha256_hex(sort_canon.as_bytes()),
        "871954531859c7572c6279f90eb83a594ddc3a289e8bdc28d2a84ffb8c1a1703"
    );

    // F-12: Number formatting parity (-0, 1e20, 1e21, 1e-6, 1e-7, 0.1+0.2) + \b/\f
    let parity_val = JsonVal::obj(vec![
        ("bf", JsonVal::String("\u{0008}\u{000C}".to_string())),
        ("negZero", JsonVal::Number(-0.0)),
        ("big", JsonVal::Number(1e21)),
        ("tiny", JsonVal::Number(1e-7)),
        ("twenty", JsonVal::Number(1e20)),
        ("six", JsonVal::Number(1e-6)),
        ("sum", JsonVal::Number(0.1_f64 + 0.2_f64)),
        ("\u{E000}", JsonVal::Number(1.0)),
        ("\u{1F600}", JsonVal::Number(2.0)),
    ]);
    let parity_canon = canonical_json(&parity_val);
    assert_eq!(
        parity_canon,
        format!(
            "{{\"bf\":\"\\b\\f\",\"big\":1e+21,\"negZero\":0,\"six\":0.000001,\"sum\":0.30000000000000004,\"tiny\":1e-7,\"twenty\":100000000000000000000,\"{}\":1,\"{}\":2}}",
            '\u{E000}', '\u{1F600}'
        )
    );
    assert_eq!(
        sha256_hex(parity_canon.as_bytes()),
        "bda3539e73231b3e61c2fad580d5e8913ffc5ca535017ea9a86eb1af702fca71"
    );
    assert_eq!(canonical_json(&JsonVal::Number(1.5e21)), "1.5e+21");
    assert_eq!(canonical_json(&JsonVal::Number(1.25e-7)), "1.25e-7");

    // F-11: Collision-free canonical MCP spec signature (a|desc=b PoC)
    let schema = JsonVal::obj(vec![
        ("type", JsonVal::String("object".to_string())),
        (
            "properties",
            JsonVal::obj(vec![
                (
                    "\u{E000}",
                    JsonVal::obj(vec![("type", JsonVal::String("string".to_string()))]),
                ),
                (
                    "\u{1F600}",
                    JsonVal::obj(vec![("type", JsonVal::String("number".to_string()))]),
                ),
            ]),
        ),
        ("default", JsonVal::Number(-0.0)),
        ("limit", JsonVal::Number(1e21)),
        ("eps", JsonVal::Number(1e-7)),
        ("note", JsonVal::String("\u{0008}\u{000C}".to_string())),
    ]);
    let ann = JsonVal::obj(vec![
        ("readOnlyHint", JsonVal::Bool(true)),
        ("destructiveHint", JsonVal::Bool(false)),
    ]);

    let hash1 = compute_mcp_spec_hash("https://mcp.example.com", "a|desc=b", "c", &schema, &ann);
    let hash2 = compute_mcp_spec_hash("https://mcp.example.com", "a", "b|desc=c", &schema, &ann);
    assert_ne!(hash1, hash2, "pipe-delimited collision PoC must not collide");
    assert_eq!(
        hash1,
        "b5350e27fe5ea591babfd5a95391270b79f5c9b09169ff1dd9210bd689b48b2e"
    );
    assert_eq!(
        hash2,
        "f9abe4b3a1eee244d69e80e809ac71ebdfa567b5045bfe3b32b7d6be0c92ed44"
    );
}

#[test]
fn wave3_cli_init_scaffolds_and_refuses_overwrite_without_force() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let temp_dir = std::env::temp_dir().join(format!("riksu_wave3_init_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);

    let init_out = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&temp_dir)
        .output()
        .expect("execute riksu init");
    assert!(
        init_out.status.success(),
        "riksu init must succeed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );

    let agent_rk = temp_dir.join("agent.rk");
    let input_json = temp_dir.join("input.json");
    let pkg_json = temp_dir.join("package.json");
    let env_example = temp_dir.join(".env.example");
    let gitignore = temp_dir.join(".gitignore");
    assert!(agent_rk.is_file());
    assert!(input_json.is_file());
    assert!(pkg_json.is_file());
    assert!(env_example.is_file());
    assert!(gitignore.is_file());

    let rk_text = fs::read_to_string(&agent_rk).expect("read starter agent.rk");
    assert!(rk_text.contains("cloud(\"gemini-3.5-flash-lite\")"));
    assert!(rk_text.contains("Untrusted<string>"));
    assert!(rk_text.contains("sanitize(message, strip_tags)"));

    let input_text = fs::read_to_string(&input_json).expect("read starter input.json");
    assert!(input_text.contains("\"message\": \"Hello from Riksu!\""));

    let pkg_text = fs::read_to_string(&pkg_json).expect("read starter package.json");
    assert!(pkg_text.contains("\"type\": \"module\""));
    assert!(pkg_text.contains("\"riksu\": \"^0.1.5\""));
    assert!(pkg_text.contains("\"run\": \"riksu run agent.rk --args-file input.json --mock\""));

    let check_out = std::process::Command::new(riksu_bin)
        .arg("check")
        .arg(&agent_rk)
        .output()
        .expect("execute riksu check on scaffolded agent.rk");
    assert!(
        check_out.status.success(),
        "scaffolded agent.rk must pass riksu check: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );
    let check_stdout = String::from_utf8_lossy(&check_out.stdout);
    assert!(check_stdout.contains("v0.1.5"));

    // Refuses overwrite without --force
    let sentinel = "// keep me\n";
    fs::write(&agent_rk, sentinel).expect("write sentinel");
    let no_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&temp_dir)
        .output()
        .expect("execute riksu init without force");
    assert!(!no_force.status.success(), "riksu init must refuse overwrite");
    assert!(String::from_utf8_lossy(&no_force.stderr).contains("--force"));
    assert_eq!(fs::read_to_string(&agent_rk).expect("read sentinel"), sentinel);

    // Succeeds with --force
    let with_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&temp_dir)
        .arg("--force")
        .output()
        .expect("execute riksu init --force");
    assert!(with_force.status.success(), "riksu init --force must succeed");
    assert_ne!(fs::read_to_string(&agent_rk).expect("read overwritten"), sentinel);

    // Refuses overwrite when only input.json exists (without --force)
    let input_only_dir = std::env::temp_dir().join(format!("riksu_wave3_init_input_{}", std::process::id()));
    let _ = fs::remove_dir_all(&input_only_dir);
    fs::create_dir_all(&input_only_dir).expect("create input_only_dir");
    let custom_input = input_only_dir.join("input.json");
    fs::write(&custom_input, "{\"custom\":true}\n").expect("write custom input.json");
    let input_no_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&input_only_dir)
        .output()
        .expect("execute riksu init over existing input.json");
    assert!(!input_no_force.status.success(), "riksu init must refuse to overwrite input.json");
    assert!(String::from_utf8_lossy(&input_no_force.stderr).contains("input.json"));
    assert_eq!(fs::read_to_string(&custom_input).expect("read custom input.json"), "{\"custom\":true}\n");
    let _ = fs::remove_dir_all(&input_only_dir);

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn wave3_cli_run_args_file_and_mcp_header_validation() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let support_rk = repo_root().join("tests/valid/support_agent.rk");

    let ver_out = std::process::Command::new(riksu_bin)
        .arg("--version")
        .output()
        .expect("execute riksu --version");
    assert!(ver_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&ver_out.stdout).trim(),
        "riksu 0.1.5"
    );

    let temp_dir = std::env::temp_dir().join(format!("riksu_wave3_args_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    let valid_file = temp_dir.join("valid.json");
    fs::write(&valid_file, "{\"invoice_id\":\"inv_1\"}").expect("write valid json");

    // Mutual exclusion with --args
    let both_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args")
        .arg("{}")
        .arg("--args-file")
        .arg(&valid_file)
        .output()
        .expect("execute riksu run with both --args and --args-file");
    assert!(!both_out.status.success());
    assert!(String::from_utf8_lossy(&both_out.stderr).contains("mutually exclusive"));

    // Missing --args-file
    let missing_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args-file")
        .arg(temp_dir.join("does_not_exist.json"))
        .output()
        .expect("execute riksu run with missing args-file");
    assert!(!missing_out.status.success());
    assert!(String::from_utf8_lossy(&missing_out.stderr).contains("failed to read `--args-file`"));

    // Invalid JSON in --args-file
    let bad_json = temp_dir.join("bad.json");
    fs::write(&bad_json, "{bad json").expect("write bad json");
    let bad_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args-file")
        .arg(&bad_json)
        .output()
        .expect("execute riksu run with invalid json args-file");
    assert!(!bad_out.status.success());
    assert!(String::from_utf8_lossy(&bad_out.stderr).contains("invalid JSON in `--args-file`"));

    // Non-object JSON (array) in --args-file
    let array_json = temp_dir.join("array.json");
    fs::write(&array_json, "[1, 2]").expect("write array json");
    let array_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args-file")
        .arg(&array_json)
        .output()
        .expect("execute riksu run with array args-file");
    assert!(!array_out.status.success());
    assert!(String::from_utf8_lossy(&array_out.stderr).contains("must contain a JSON object"));

    // Malformed --mcp-header (missing colon)
    let hdr_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--mcp-header")
        .arg("NoColonHere")
        .output()
        .expect("execute riksu run with bad mcp-header");
    assert!(!hdr_out.status.success());
    assert!(String::from_utf8_lossy(&hdr_out.stderr).contains("invalid `--mcp-header` format"));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn apache_license_and_notice_parity() {
    let root = repo_root();
    let compiler = root.join("compiler");

    assert!(!root.join("LICENSE-MIT").exists(), "LICENSE-MIT must be removed");
    assert!(!root.join("LICENSE-APACHE").exists(), "LICENSE-APACHE must be renamed to LICENSE");

    let root_license = fs::read(root.join("LICENSE")).expect("read root LICENSE");
    let compiler_license = fs::read(compiler.join("LICENSE")).expect("read compiler/LICENSE");
    assert_eq!(root_license, compiler_license, "compiler/LICENSE must match root LICENSE");
    let license_text = String::from_utf8_lossy(&root_license);
    assert!(license_text.contains("Apache License"));
    assert!(license_text.contains("Version 2.0"));
    assert!(license_text.contains("Copyright 2026 Munachi Uzochukwu Chukwu"));

    let root_notice = fs::read(root.join("NOTICE")).expect("read root NOTICE");
    let compiler_notice = fs::read(compiler.join("NOTICE")).expect("read compiler/NOTICE");
    assert_eq!(root_notice, compiler_notice, "compiler/NOTICE must match root NOTICE");
    let notice_text = String::from_utf8_lossy(&root_notice);
    assert!(notice_text.contains("Copyright 2026 Munachi Uzochukwu Chukwu"));
    assert!(notice_text.contains("https://github.com/cookit001/riksu"));

    let cargo_toml = fs::read_to_string(compiler.join("Cargo.toml")).expect("read compiler/Cargo.toml");
    assert!(cargo_toml.contains("license = \"Apache-2.0\""));
    assert!(!cargo_toml.contains("MIT OR Apache-2.0"));
}

#[test]
fn pre_public_cli_security_regressions() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let support_rk = repo_root().join("tests/valid/support_agent.rk");
    let temp_dir = std::env::temp_dir().join(format!("riksu_pre_public_sec_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    // 1. --mcp-header rejects CR/LF, control chars, forbidden headers, and never echoes invalid names
    //    (NUL bytes cannot be passed via OS argv and are covered directly in runtime/tests/wave3.test.mjs.)
    for bad_hdr in [
        "X-Evil: a\r\nb",
        "X-Evil: a\nb",
        "X-Evil: a\x07b",
        "Host: evil.example.com",
        "Content-Length: 999",
        "Transfer-Encoding: chunked",
        "Connection: keep-alive",
        "Content-Type: text/plain",
        "Accept: */*",
    ] {
        let out = std::process::Command::new(riksu_bin)
            .arg("run")
            .arg(&support_rk)
            .arg("--mcp-header")
            .arg(bad_hdr)
            .output()
            .expect("execute riksu run with forbidden mcp-header");
        assert!(!out.status.success(), "header `{:?}` must be rejected", bad_hdr);
    }

    let leak_probe = "Bearer secret_token_xyz_never_echo:123";
    let leak_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--mcp-header")
        .arg(leak_probe)
        .output()
        .expect("execute riksu run with invalid header name containing secret");
    assert!(!leak_out.status.success());
    let leak_stderr = String::from_utf8_lossy(&leak_out.stderr);
    assert!(
        !leak_stderr.contains("secret_token_xyz_never_echo"),
        "invalid header name must not echo potential secret: {}",
        leak_stderr
    );

    // 2. --args-file rejects oversized files (> 1 MiB), directories, and non-object JSON
    let huge_file = temp_dir.join("huge.json");
    let huge_body = format!("{{\"msg\":\"{}\"}}", "a".repeat(1_048_576));
    fs::write(&huge_file, huge_body).expect("write oversized args-file");
    let huge_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args-file")
        .arg(&huge_file)
        .output()
        .expect("execute riksu run with oversized args-file");
    assert!(!huge_out.status.success());
    assert!(String::from_utf8_lossy(&huge_out.stderr).contains("exceeds maximum size"));

    let dir_out = std::process::Command::new(riksu_bin)
        .arg("run")
        .arg(&support_rk)
        .arg("--args-file")
        .arg(&temp_dir)
        .output()
        .expect("execute riksu run with directory args-file");
    assert!(!dir_out.status.success());
    assert!(String::from_utf8_lossy(&dir_out.stderr).contains("must be a regular file"));

    for (fname, payload) in [
        ("null.json", "null"),
        ("num.json", "123"),
        ("str.json", "\"hello\""),
        ("arr.json", "[1,2]"),
    ] {
        let p = temp_dir.join(fname);
        fs::write(&p, payload).expect("write non-object json");
        let out = std::process::Command::new(riksu_bin)
            .arg("run")
            .arg(&support_rk)
            .arg("--args-file")
            .arg(&p)
            .output()
            .expect("execute riksu run with non-object args-file");
        assert!(!out.status.success(), "{} must fail", fname);
        assert!(String::from_utf8_lossy(&out.stderr).contains("must contain a JSON object"));
    }

    // 3. riksu init refuses directory collision & symlinks without --force, and never follows symlinks with --force
    let init_dir_collision = temp_dir.join("dir_collision");
    fs::create_dir_all(init_dir_collision.join("agent.rk")).expect("create colliding dir");
    let col_out = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&init_dir_collision)
        .output()
        .expect("execute riksu init with colliding dir");
    assert!(!col_out.status.success());
    let col_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&init_dir_collision)
        .arg("--force")
        .output()
        .expect("execute riksu init --force with colliding dir");
    assert!(!col_force.status.success());
    assert!(String::from_utf8_lossy(&col_force.stderr).contains("cannot overwrite directory"));

    let init_sym_dir = temp_dir.join("sym_test");
    fs::create_dir_all(&init_sym_dir).expect("create sym test dir");
    let ext_target = temp_dir.join("external_secret.txt");
    fs::write(&ext_target, "DO_NOT_OVERWRITE").expect("write external target");
    let sym_path = init_sym_dir.join("agent.rk");

    #[cfg(unix)]
    let sym_created = std::os::unix::fs::symlink(&ext_target, &sym_path).is_ok();
    #[cfg(windows)]
    let sym_created = match std::os::windows::fs::symlink_file(&ext_target, &sym_path) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(1314) => false,
        Err(e) => panic!("unexpected symlink error: {}", e),
    };

    if sym_created {
        let sym_no_force = std::process::Command::new(riksu_bin)
            .arg("init")
            .arg(&init_sym_dir)
            .output()
            .expect("execute riksu init over symlink");
        assert!(!sym_no_force.status.success());
        assert_eq!(fs::read_to_string(&ext_target).expect("read target"), "DO_NOT_OVERWRITE");

        let sym_force = std::process::Command::new(riksu_bin)
            .arg("init")
            .arg(&init_sym_dir)
            .arg("--force")
            .output()
            .expect("execute riksu init --force over symlink");
        assert!(sym_force.status.success(), "{}", String::from_utf8_lossy(&sym_force.stderr));
        assert_eq!(
            fs::read_to_string(&ext_target).expect("read external target after --force"),
            "DO_NOT_OVERWRITE",
            "riksu init --force must unlink symlink instead of overwriting target"
        );
        assert!(
            !fs::symlink_metadata(&sym_path).expect("lstat agent.rk").file_type().is_symlink(),
            "agent.rk should now be a regular file"
        );

        // Dangling symlink check
        let dangling_dir = temp_dir.join("dangling_test");
        fs::create_dir_all(&dangling_dir).expect("create dangling dir");
        let dangling_target = temp_dir.join("does_not_exist_target.txt");
        let dangling_link = dangling_dir.join("agent.rk");
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(&dangling_target, &dangling_link);
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_file(&dangling_target, &dangling_link);

        let dangling_res = std::process::Command::new(riksu_bin)
            .arg("init")
            .arg(&dangling_dir)
            .output()
            .expect("execute riksu init over dangling symlink");
        assert!(!dangling_res.status.success(), "dangling symlink must block init without --force");
        assert!(!dangling_target.exists(), "dangling symlink target must not be created");
    }

    let _ = fs::remove_dir_all(&temp_dir);
}
