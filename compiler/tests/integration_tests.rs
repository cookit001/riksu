use std::fs;
use std::path::{Path, PathBuf};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::json::{canonical_json, canonical_mcp_spec_signature, compute_mcp_spec_hash, JsonVal};
use riksu::replay::parse_and_validate_trace;
use riksu::{compile_source, compile_source_checked, lock_source};
use riksu::diagnostics::{
    ERR_ATTEST, ERR_LAW1_UNLISTED_TOOL, ERR_LAW2_INVALID_BUDGET, ERR_LAW2_MISSING_BUDGET,
    ERR_LAW3_UNGATED_DESTRUCTIVE, ERR_LAW4_LLM_TAINT_LAUNDERING, ERR_LAW4_NOOP_SANITIZE,
    ERR_LAW4_UNTRUSTED_SINK, ERR_LAW5_SECRET_LOG, ERR_LAW5_SECRET_PROMPT,
    ERR_LAW5_SECRET_RETURN, ERR_LAW5_SECRET_TOOL, ERR_ROUTE,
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

    // Required @riksu/runtime imports (value + type-only for verbatimModuleSyntax)
    assert!(out.typescript.contains(
        "import { BudgetGuard, RiksuRuntime, wrapUntrusted, sanitize, z } from \"@riksu/runtime\";"
    ));
    assert!(out.typescript.contains(
        "import type { McpClient, Untrusted } from \"@riksu/runtime\";"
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
        .contains("import { strip_tags } from \"@riksu/runtime\";"));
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
        for (idx, line) in content.lines().enumerate() {
            assert!(
                !line.contains(".unwrap("),
                "forbidden `.unwrap(` found in {}:{}: {}",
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
        .starts_with("// Generated by riksu v0.1 - ejectable TypeScript\n"));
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
        .contains("import { providers } from \"@riksu/runtime\";"));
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
        .contains("import { non_negative_int, strip_tags } from \"@riksu/runtime\";"));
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
        .contains("import { sanitizeAsync, strip_tags } from \"@riksu/runtime\";"));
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
