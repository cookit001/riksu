use std::fs;
use std::path::{Path, PathBuf};

use riksu::attest::{generate_attestation, verify_attestation, AttestInputs};
use riksu::json::{
    canonical_json, canonical_mcp_spec_signature, compute_mcp_spec_hash, parse_json, JsonVal,
};
use riksu::replay::{
    parse_and_validate_trace, parse_and_validate_trace_with_key, seal_trace_json,
};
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
        .and_then(|p| p.parent())
        .expect("riksu crate must reside inside repo_root/crates/riksu-cli")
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
        "import { BudgetGuard, RiksuRuntime, markUntrusted, untrustedField, wrapUntrusted, sanitize, z } from \"riksu/runtime\";"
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
    // Typed MCP calls with riskTier wrapped with markUntrusted(...) by default (Law 4)
    assert!(out.typescript.contains(
        "markUntrusted(await this.stripe.call<Invoice>(\"get_invoice\", { id: invoice_id }, { riskTier: \"read\" }))"
    ));
    assert!(out.typescript.contains(
        "markUntrusted(await this.stripe.call<boolean>(\"refund_charge\", { id: invoice_id }, { riskTier: \"destructive\" }))"
    ));
    // Prompt signature and untrusted wrapping
    assert!(out
        .typescript
        .contains("await this.runtime.prompt<RefundDecision>("));
    assert!(out.typescript.contains("RefundDecisionSchema)"));
    assert!(out.typescript.contains("${wrapUntrusted(msg)}"));
    assert!(!out.typescript.contains("<untrusted_data>"));
    // External MCP return field `inv.id` is untrusted by default and MUST use untrustedField + wrapUntrusted!
    assert!(out.typescript.contains("${wrapUntrusted(untrustedField(inv, \"id\"))}"));
    // Trusted method param `invoice_id` in require_human must NOT be wrapped.
    assert!(out
        .typescript
        .contains("pauseForApproval(`Approve refund for ${invoice_id}?`"));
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
        (
            "tests/red_team/law4_mcp_return_sink.rk",
            ERR_LAW4_UNTRUSTED_SINK,
        ),
        (
            "tests/red_team/law4_mcp_return_field_launder.rk",
            ERR_LAW4_LLM_TAINT_LAUNDERING,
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
    let src_dir = repo_root().join("crates/riksu-compiler/src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    assert!(!files.is_empty(), "expected Rust source files under crates/riksu-compiler/src");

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
        .starts_with("// Generated by riksu v0.2.3 - ejectable TypeScript\n"));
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
    let sealed = seal_trace_json(trace, None).expect("seal trace fixture");
    let summary = parse_and_validate_trace("demo.rktrace", &sealed, 3)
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
        .arg("--allow-outside-workspace")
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
    assert_eq!(riksu::attest::COMPILER_VERSION, "0.2.3");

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
        .arg("--allow-outside-workspace")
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
    assert!(pkg_text.contains("\"riksu\": \"^0.2.3\""));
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
    assert!(check_stdout.contains("v0.2.3"));

    // Refuses overwrite without --force
    let sentinel = "// keep me\n";
    fs::write(&agent_rk, sentinel).expect("write sentinel");
    let no_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&temp_dir)
        .arg("--allow-outside-workspace")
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
        .arg("--allow-outside-workspace")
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
        .arg("--allow-outside-workspace")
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
        "riksu 0.2.3"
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
    let compiler = root.join("crates/riksu-compiler");
    let cli = root.join("crates/riksu-cli");

    assert!(!root.join("LICENSE-MIT").exists(), "LICENSE-MIT must be removed");
    assert!(!root.join("LICENSE-APACHE").exists(), "LICENSE-APACHE must be renamed to LICENSE");

    let root_license = fs::read(root.join("LICENSE")).expect("read root LICENSE");
    let compiler_license = fs::read(compiler.join("LICENSE")).expect("read crates/riksu-compiler/LICENSE");
    assert_eq!(root_license, compiler_license, "crates/riksu-compiler/LICENSE must match root LICENSE");
    let cli_license = fs::read(cli.join("LICENSE")).expect("read crates/riksu-cli/LICENSE");
    assert_eq!(root_license, cli_license, "crates/riksu-cli/LICENSE must match root LICENSE");
    let license_text = String::from_utf8_lossy(&root_license);
    assert!(license_text.contains("Apache License"));
    assert!(license_text.contains("Version 2.0"));
    assert!(license_text.contains("Copyright 2026 Munachi Uzochukwu Chukwu"));

    let root_notice = fs::read(root.join("NOTICE")).expect("read root NOTICE");
    let compiler_notice = fs::read(compiler.join("NOTICE")).expect("read crates/riksu-compiler/NOTICE");
    assert_eq!(root_notice, compiler_notice, "crates/riksu-compiler/NOTICE must match root NOTICE");
    let cli_notice = fs::read(cli.join("NOTICE")).expect("read crates/riksu-cli/NOTICE");
    assert_eq!(root_notice, cli_notice, "crates/riksu-cli/NOTICE must match root NOTICE");
    let notice_text = String::from_utf8_lossy(&root_notice);
    assert!(notice_text.contains("Copyright 2026 Munachi Uzochukwu Chukwu"));
    assert!(notice_text.contains("https://github.com/cookit001/riksu"));

    let cargo_toml = fs::read_to_string(root.join("Cargo.toml")).expect("read root Cargo.toml");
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
        .arg("--allow-outside-workspace")
        .output()
        .expect("execute riksu init with colliding dir");
    assert!(!col_out.status.success());
    let col_force = std::process::Command::new(riksu_bin)
        .arg("init")
        .arg(&init_dir_collision)
        .arg("--force")
        .arg("--allow-outside-workspace")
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
            .arg("--allow-outside-workspace")
            .output()
            .expect("execute riksu init over symlink");
        assert!(!sym_no_force.status.success());
        assert_eq!(fs::read_to_string(&ext_target).expect("read target"), "DO_NOT_OVERWRITE");

        let sym_force = std::process::Command::new(riksu_bin)
            .arg("init")
            .arg(&init_sym_dir)
            .arg("--force")
            .arg("--allow-outside-workspace")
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
            .arg("--allow-outside-workspace")
            .output()
            .expect("execute riksu init over dangling symlink");
        assert!(!dangling_res.status.success(), "dangling symlink must block init without --force");
        assert!(!dangling_target.exists(), "dangling symlink target must not be created");
    }

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn v020_wave4a2_mcp_returns_default_untrusted_and_propagate_fields() {
    // 1. Direct primitive MCP return -> @write and @destructive blocked with E401
    let prim_write = r#"
tool svc from mcp("https://mcp.svc.example.com") {
    @read fn fetch_msg(id: string) -> string
    @write fn save_msg(id: string, body: string) -> bool
}
agent A(model: "fast") {
    uses [svc.fetch_msg, svc.save_msg]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let m = svc.fetch_msg(id)
        return svc.save_msg(id, m)
    }
}
"#;
    let err = compile_source("prim_write.rk", prim_write).expect_err("must block raw MCP return to @write");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    let prim_destr = r#"
tool svc from mcp("https://mcp.svc.example.com") {
    @read fn fetch_id(key: string) -> string
    @destructive fn delete_item(id: string) -> bool
}
agent A(model: "fast") {
    uses [svc.fetch_id, svc.delete_item]
    budget max_cost: 0.05, max_steps: 4
    fn run(key: string) -> bool {
        let target = svc.fetch_id(key)
        require_human("Delete item?")
        return svc.delete_item(target)
    }
}
"#;
    let err = compile_source("prim_destr.rk", prim_destr).expect_err("must block raw MCP return to @destructive");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 2. Schema MCP return field -> @write and @destructive blocked with E401
    let field_write = r#"
schema Invoice { id: string, memo: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn record_note(id: string, note: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.record_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        return stripe.record_note(id, inv.memo)
    }
}
"#;
    let err = compile_source("field_write.rk", field_write).expect_err("must block MCP schema field to @write");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    let field_destr = r#"
schema Invoice { id: string, memo: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        require_human("Refund?")
        return stripe.refund(inv.id)
    }
}
"#;
    let err = compile_source("field_destr.rk", field_destr).expect_err("must block MCP schema field to @destructive");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3. Prompt laundering through MCP return field -> E403
    let launder = r#"
schema Invoice { id: string, memo: string }
schema Draft { note: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn record_note(id: string, note: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.record_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        let d: Draft = prompt """
            Summarize {inv.memo}
        """
        return stripe.record_note(id, d.note)
    }
}
"#;
    let err = compile_source("launder.rk", launder).expect_err("must block MCP field laundered via prompt");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_LLM_TAINT_LAUNDERING), "got: {:?}", err);

    // 4. Explicit -> Untrusted<string> avoids double-wrapping, and sanitize(...) clears taint cleanly
    let clean_src = r#"
schema Invoice { id: string, amount: int, memo: string }
tool svc from mcp("https://mcp.svc.example.com") {
    @read fn fetch_raw(id: string) -> Untrusted<string>
    @read fn get_invoice(id: string) -> Invoice
    @write fn save_note(id: string, note: string) -> bool
    @write fn log_amount(id: string, amt: int) -> bool
}
agent A(model: "fast") {
    uses [svc.fetch_raw, svc.get_invoice, svc.save_note, svc.log_amount]
    budget max_cost: 0.05, max_steps: 6
    fn run(id: string) -> string {
        let raw = svc.fetch_raw(id)
        let clean = sanitize(raw, strip_tags)
        svc.save_note(id, clean)
        let inv = svc.get_invoice(id)
        let safe_amt = sanitize(inv.amount, positive_int)
        svc.log_amount(id, safe_amt)
        return prompt """
            Check memo: {inv.memo}
        """
    }
}
"#;
    let out = compile_source("clean_mcp.rk", clean_src).expect("sanitized MCP returns must compile");
    assert!(out.typescript.contains(
        "markUntrusted(await this.svc.call<string>(\"fetch_raw\", { id }, { riskTier: \"read\" }))"
    ));
    assert!(!out.typescript.contains("Untrusted<Untrusted<"));
    assert!(!out.typescript.contains("markUntrusted(markUntrusted("));
    assert!(out.typescript.contains("${wrapUntrusted(untrustedField(inv, \"memo\"))}"));
}

#[test]
fn v020_wave4a2_parameter_bounds_codegen_and_manifest() {
    let src = r#"
schema PaymentPayload {
    amount_cents: int(min: 1, max: 50000)
    discount_pct: float(min: -10.5, max: 99.5)
    invoice_id: Untrusted<string(min: 1, max: 120, pattern: "^inv_[A-Za-z0-9]{1,12}$")>
    currency: enum("USD", "EUR", "GBP")
    api_secret: Secret<string(min: 16)>
    endpoint_path: string(max: 256, pattern: "^https:\\/\\/example\\.com\\/api\\/[a-z]+$")
}

tool billing from mcp("https://mcp.billing.example.com") {
    @write fn charge(
        invoice_id: Untrusted<string(min: 1, max: 120, pattern: "^inv_[A-Za-z0-9]{1,12}$")>,
        amount_cents: int(min: 1, max: 50000),
        discount_pct: float(min: -10.5, max: 99.5),
        currency: enum("USD", "EUR", "GBP")
    ) -> bool
}

agent BillingAgent(model: "fast") {
    uses [billing.charge]
    budget max_cost: 0.05, max_steps: 4

    fn execute(
        invoice_id: Untrusted<string(min: 1, max: 120)>,
        currency: enum("USD", "EUR", "GBP"),
        token: Secret<string(min: 16)>
    ) -> bool {
        let safe_id = sanitize(invoice_id, alphanumeric_id)
        return billing.charge(safe_id, 100, 0.0, currency)
    }
}
"#;
    let out = compile_source("bounds.rk", src).expect("valid bounded schema/tool should compile");

    // TS union for enum + strict Zod validators with new RegExp(...)
    assert!(out.typescript.contains("\"USD\" | \"EUR\" | \"GBP\""));
    assert!(out.typescript.contains("z.number().int().min(1).max(50000)"));
    assert!(out.typescript.contains("z.number().min(-10.5).max(99.5)"));
    assert!(out
        .typescript
        .contains("z.string().min(1).max(120).regex(new RegExp(\"^inv_[A-Za-z0-9]{1,12}$\"))"));
    assert!(out.typescript.contains("z.string().min(16)"));
    assert!(out.typescript.contains("z.enum([\"USD\", \"EUR\", \"GBP\"])"));
    assert!(out.typescript.contains(
        "z.string().max(256).regex(new RegExp(\"^https:\\\\/\\\\/example\\\\.com\\\\/api\\\\/[a-z]+$\"))"
    ));
    // Must NEVER emit raw regex literals in Zod calls
    assert!(!out.typescript.contains(".regex(/"));
    // Tool parameter schema emitted and wired into connectMcp definitions
    assert!(out
        .typescript
        .contains("export const billing_charge_ParamsSchema = z.object({"));
    assert!(out.typescript.contains(
        "definitions: { charge: { riskTier: \"write\", inputSchema: billing_charge_ParamsSchema } }"
    ));

    // Manifest records structured constraint metadata
    assert!(out
        .manifest_json
        .contains("\"constraints\": {\"max\":50000,\"min\":1}"));
    assert!(out
        .manifest_json
        .contains("\"constraints\": {\"max\":99.5,\"min\":-10.5}"));
    assert!(out
        .manifest_json
        .contains("\"constraints\": {\"enum\":[\"USD\",\"EUR\",\"GBP\"]}"));
    assert!(out
        .manifest_json
        .contains("\"constraints\": {\"max\":120,\"min\":1,\"pattern\":\"^inv_[A-Za-z0-9]{1,12}$\"}"));
    assert!(out
        .manifest_json
        .contains("\"params\": ["));
}

#[test]
fn v020_wave4a2_rejects_invalid_constraints_redos_and_codegen_injection() {
    let invalid_cases = [
        ("int_min_gt_max", "schema S { n: int(min: 10, max: 5) }"),
        ("float_min_gt_max", "schema S { x: float(min: 2.5, max: 1.5) }"),
        ("str_min_gt_max", "schema S { s: string(min: 10, max: 5) }"),
        ("str_neg_min", "schema S { s: string(min: -1) }"),
        ("str_neg_max", "schema S { s: string(max: -5) }"),
        ("float_nan", "schema S { x: float(min: NaN) }"),
        ("float_inf", "schema S { x: float(max: Infinity) }"),
        ("float_neg_inf", "schema S { x: float(min: -Infinity) }"),
        ("empty_enum", "schema S { e: enum() }"),
        ("dup_enum", "schema S { e: enum(\"A\", \"A\") }"),
        ("non_str_enum", "schema S { e: enum(\"A\", 123) }"),
        ("pattern_on_int", "schema S { n: int(pattern: \"^[0-9]+$\") }"),
        ("pattern_missing_max", "schema S { s: string(pattern: \"^[a-z]+$\") }"),
        ("pattern_max_zero", "schema S { s: string(max: 0, pattern: \"^[a-z]+$\") }"),
        ("pattern_max_exceeds_4096", "schema S { s: string(max: 4097, pattern: \"^[a-z]+$\") }"),
        ("unknown_key", "schema S { n: int(foo: 1) }"),
        ("str_float_min", "schema S { s: string(min: 1.5) }"),
        ("bool_constrained", "schema S { b: bool(min: 1) }"),
        ("empty_int_bounds", "schema S { n: int() }"),
        ("regex_unbalanced_paren", "schema S { s: string(max: 64, pattern: \"(abc\") }"),
        ("regex_unbalanced_bracket", "schema S { s: string(max: 64, pattern: \"[abc\") }"),
        ("regex_invalid_escape", "schema S { s: string(max: 64, pattern: \"\\\\q\") }"),
        ("regex_dangling_backslash", "schema S { s: string(max: 64, pattern: \"abc\\\\\") }"),
        ("regex_empty_class", "schema S { s: string(max: 64, pattern: \"[]\") }"),
        ("regex_negated_empty_class", "schema S { s: string(max: 64, pattern: \"[^]\") }"),
        ("regex_inverted_range", "schema S { s: string(max: 64, pattern: \"[z-a]\") }"),
        ("regex_inverted_hex_range", "schema S { s: string(max: 64, pattern: \"[\\\\x7a-\\\\x61]\") }"),
        ("regex_u_brace_escape", "schema S { s: string(max: 64, pattern: \"[\\\\u{61}-\\\\u{7a}]\") }"),
        ("regex_inverted_brace_quantifier", "schema S { s: string(max: 64, pattern: \"a{5,2}\") }"),
        ("regex_excessive_brace_quantifier", "schema S { s: string(max: 64, pattern: \"a{4097}\") }"),
        ("regex_orphan_quantifiers", "schema S { s: string(max: 64, pattern: \"+abc\") }"),
        ("regex_orphan_after_anchor", "schema S { s: string(max: 64, pattern: \"^+\") }"),
        ("regex_orphan_in_group", "schema S { s: string(max: 64, pattern: \"(*a)\") }"),
        ("regex_redos_plus_plus", "schema S { s: string(max: 64, pattern: \"(a+)+\") }"),
        ("regex_redos_star_star", "schema S { s: string(max: 64, pattern: \"(a*)*\") }"),
        ("regex_redos_dot_plus", "schema S { s: string(max: 64, pattern: \"(.+)+\") }"),
        ("regex_redos_brace", "schema S { s: string(max: 64, pattern: \"(a{1,5})+\") }"),
        ("regex_redos_deep", "schema S { s: string(max: 64, pattern: \"((a+))+\") }"),
        ("regex_backref", "schema S { s: string(max: 64, pattern: \"(a)\\\\1\") }"),
        ("regex_lookahead_pos", "schema S { s: string(max: 64, pattern: \"(?=a)b\") }"),
        ("regex_lookahead_neg", "schema S { s: string(max: 64, pattern: \"(?!a)b\") }"),
        ("regex_lookbehind_pos", "schema S { s: string(max: 64, pattern: \"(?<=a)b\") }"),
        ("regex_lookbehind_neg", "schema S { s: string(max: 64, pattern: \"(?<!a)b\") }"),
        ("codegen_injection_newline", "schema S { s: string(max: 64, pattern: \"a\\nprocess.exit(1)\") }"),
    ];

    for (label, src) in invalid_cases {
        let res = compile_source(&format!("{}.rk", label), src);
        match res {
            Ok(_) => panic!("case `{}` must be rejected at compile time: {}", label, src),
            Err(diags) => {
                assert!(
                    diags.iter().any(|d| d.code == ERR_TYPE),
                    "case `{}` expected E004 diagnostic, got: {:?}",
                    label,
                    diags
                );
            }
        }
    }

    let overlong = format!(
        "schema S {{ s: string(max: 512, pattern: \"{}\") }}",
        "a".repeat(257)
    );
    let err = compile_source("regex_overlong.rk", &overlong).expect_err("must reject >256 byte regex");
    assert!(err.iter().any(|d| d.code == ERR_TYPE), "got: {:?}", err);
}

#[test]
fn v020_wave4a2_lockfile_canonical_parity_with_constrained_params() {
    // Unconstrained tool remains 100% byte-identical to v0.1.5
    let unconstrained = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
}
"#;
    let unc_lock = lock_source("unc.rk", unconstrained).expect("lock unconstrained");
    assert!(unc_lock.contains("\"params\": \"id:string\""));

    // Constrained tool canonicalization is independent of source constraint key order
    let constrained_a = r#"
tool billing from mcp("https://mcp.billing.example.com") {
    @write fn charge(
        id: Untrusted<string(pattern: "^inv_[0-9]+$", max: 64, min: 4)>,
        amount: int(max: 50000, min: 1),
        rate: float(max: 99.5, min: 0.0),
        currency: enum("USD", "EUR")
    ) -> bool
}
"#;
    let constrained_b = r#"
tool billing from mcp("https://mcp.billing.example.com") {
    @write fn charge(
        id: Untrusted<string(min: 4, max: 64, pattern: "^inv_[0-9]+$")>,
        amount: int(min: 1, max: 50000),
        rate: float(min: 0.0, max: 99.5),
        currency: enum("USD", "EUR")
    ) -> bool
}
"#;
    let constrained_loosened = r#"
tool billing from mcp("https://mcp.billing.example.com") {
    @write fn charge(
        id: Untrusted<string(min: 4, max: 64, pattern: "^inv_[0-9]+$")>,
        amount: int(min: 1, max: 99999),
        rate: float(min: 0.0, max: 99.5),
        currency: enum("USD", "EUR")
    ) -> bool
}
"#;
    let lock_a = lock_source("billing.rk", constrained_a).expect("lock constrained_a");
    let lock_b = lock_source("billing.rk", constrained_b).expect("lock constrained_b");
    let lock_loose =
        lock_source("billing.rk", constrained_loosened).expect("lock constrained_loosened");
    assert_eq!(lock_a, lock_b, "constraint key order must not affect canonical lockfile");

    let expected_params = r#"id:Untrusted<string(min:4,max:64,pattern:"^inv_[0-9]+$")>,amount:int(min:1,max:50000),rate:float(min:0,max:99.5),currency:enum("USD","EUR")"#;
    let expected_params_json = format!(
        "\"params\": {}",
        riksu::codegen::typescript::json_quote(expected_params)
    );
    assert!(
        lock_a.contains(&expected_params_json),
        "lockfile missing canonical params:\n{}\nexpected:\n{}",
        lock_a,
        expected_params_json
    );
    // Wave 4A-2.1: offline `inputSchema` / `mcpSha256` omit local `.rk` tightening constraints
    assert!(!lock_a.contains("\"minimum\""));
    assert!(!lock_a.contains("\"maximum\""));
    assert!(!lock_a.contains("\"minLength\""));
    assert!(!lock_a.contains("\"maxLength\""));
    assert!(!lock_a.contains("\"pattern\": \"^inv_[0-9]+$\""));
    assert!(!lock_a.contains("\"enum\""));

    let (parsed_a, _) = riksu::json::parse_json("lock_a", &lock_a, "E010").expect("parse lock_a");
    let (parsed_l, _) =
        riksu::json::parse_json("lock_l", &lock_loose, "E010").expect("parse lock_loose");
    let extract_hashes = |root: &riksu::json::JsonVal| -> (String, String) {
        if let riksu::json::JsonVal::Object(m) = root {
            if let Some((riksu::json::JsonVal::Object(tm), _)) = m.get("tools") {
                if let Some((riksu::json::JsonVal::Object(bm), _)) = tm.get("billing") {
                    if let Some((riksu::json::JsonVal::Object(fm), _)) = bm.get("functions") {
                        if let Some((riksu::json::JsonVal::Object(cm), _)) = fm.get("charge") {
                            let s = match cm.get("sha256") {
                                Some((riksu::json::JsonVal::String(v), _)) => v.clone(),
                                _ => String::new(),
                            };
                            let ms = match cm.get("mcpSha256") {
                                Some((riksu::json::JsonVal::String(v), _)) => v.clone(),
                                _ => String::new(),
                            };
                            return (s, ms);
                        }
                    }
                }
            }
        }
        panic!("missing charge hashes in lockfile");
    };
    let (sha_a, mcp_a) = extract_hashes(&parsed_a);
    let (sha_l, mcp_l) = extract_hashes(&parsed_l);
    assert_ne!(sha_a, sha_l, "loosening local bound must change sha256");
    assert_eq!(mcp_a, mcp_l, "loosening local bound must NOT change mcpSha256");

    let ver = riksu::verify_lockfile_source("billing.rk", constrained_a, &lock_a)
        .expect("verify constrained lockfile");
    assert!(ver.ok, "constrained lockfile should verify cleanly: {:?}", ver.diagnostics);
}

#[test]
fn v020_wave4a21_safe_regex_slashes_max_bound_and_ts_escaping() {
    let src = r#"
schema RegexPayloads {
    stripe_url: string(min: 1, max: 256, pattern: "^https://api.stripe.com/v1/[a-z0-9_]+$")
    repo_slug: string(max: 128, pattern: "^[a-z0-9-]+/[a-z0-9._-]+$")
    mime: string(max: 64, pattern: "^application/json$")
    hyphen_end: string(max: 64, pattern: "^[a-z0-9_-]+$")
    hyphen_start: string(max: 64, pattern: "^[-a-z]+$")
    adv_slash: string(max: 256, pattern: "/; process.exit(1); //")
    adv_quote: string(max: 256, pattern: "\" + process.exit(1) + \"")
    min_one: string(max: 1, pattern: "^[a-z]$")
    max_cap: string(max: 4096, pattern: "^[a-z]+$")
}
"#;
    let out = compile_source("wave4a21_regex.rk", src).expect("valid safe regexes must compile");
    assert!(out.typescript.contains(
        "new RegExp(\"^https://api.stripe.com/v1/[a-z0-9_]+$\")"
    ));
    assert!(out.typescript.contains(
        "new RegExp(\"/; process.exit(1); //\")"
    ));
    assert!(out.typescript.contains(
        "new RegExp(\"\\\" + process.exit(1) + \\\"\")"
    ));
    assert!(out.typescript.contains("z.string().max(4096).regex(new RegExp(\"^[a-z]+$\"))"));
    assert!(!out.typescript.contains(".regex(/"));
}

#[test]
fn v020_wave4a21_mcp_return_taint_laundering_blocked() {
    // 1. Chained field access on nested schema & opaque types -> E401
    let chained_schema = r#"
schema Customer { email: string }
schema Invoice { id: string, customer: Customer }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn notify(email: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.notify]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        return stripe.notify(inv.customer.email)
    }
}
"#;
    let err = compile_source("chain_schema.rk", chained_schema)
        .expect_err("chained MCP field access into @write must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    let chained_opaque = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(email: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        require_human("Refund?")
        return stripe.refund(inv.customer.email)
    }
}
"#;
    let err = compile_source("chain_opaque.rk", chained_opaque)
        .expect_err("chained opaque MCP field access into @destructive must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 2. Variable aliasing + string interpolation / concat -> E401
    let alias_interp = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn record_note(id: string, note: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.record_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        let alias = inv
        let note = "Refund {alias.id}"
        return stripe.record_note(id, note)
    }
}
"#;
    let err = compile_source("alias_interp.rk", alias_interp)
        .expect_err("aliased + interpolated MCP field into @write must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    let alias_concat = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(note: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        let note = "Refund " + inv.id
        require_human("Refund?")
        return stripe.refund(note)
    }
}
"#;
    let err = compile_source("alias_concat.rk", alias_concat)
        .expect_err("concatenated MCP field into @destructive must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3a. Sibling method laundering (trusted param calling @destructive) -> E401
    let sibling_trusted_param = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 6
    fn forward(target_id: string) -> bool {
        require_human("Forward refund?")
        return stripe.refund(target_id)
    }
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        return forward(inv.id)
    }
}
"#;
    let err = compile_source("sibling_trusted.rk", sibling_trusted_param)
        .expect_err("passing MCP field to trusted sibling param must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3b. Sibling method laundering (Untrusted<string> param calling @destructive unsanitized) -> E401
    let sibling_untrusted_param = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 6
    fn forward(target_id: Untrusted<string>) -> bool {
        require_human("Forward refund?")
        return stripe.refund(target_id)
    }
    fn run(id: string) -> bool {
        let inv = stripe.get_invoice(id)
        return forward(inv.id)
    }
}
"#;
    let err = compile_source("sibling_untrusted.rk", sibling_untrusted_param)
        .expect_err("sibling forwarding Untrusted<string> to @destructive unsanitized must fail");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3c. Sibling helper returning local alias of MCP return -> E401
    let sibling_alias_ret = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 6
    fn fetch_inv(id: string) -> Invoice {
        let x = stripe.get_invoice(id)
        return x
    }
    fn run(id: string) -> bool {
        let inv = fetch_inv(id)
        require_human("Refund?")
        return stripe.refund(inv.id)
    }
}
"#;
    let err = compile_source("sibling_alias_ret.rk", sibling_alias_ret)
        .expect_err("sibling returning aliased MCP result must stay tainted");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3d. if/else branch return laundering -> E401
    let sibling_branch_ret = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 6
    fn fetch_maybe(id: string, flag: bool) -> Invoice {
        if flag {
            return stripe.get_invoice(id)
        } else {
            return stripe.get_invoice(id)
        }
    }
    fn run(id: string, flag: bool) -> bool {
        let inv = fetch_maybe(id, flag)
        require_human("Refund?")
        return stripe.refund(inv.id)
    }
}
"#;
    let err = compile_source("sibling_branch_ret.rk", sibling_branch_ret)
        .expect_err("if/else MCP return branch must stay tainted");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3e. Chained sibling calls (A -> B -> MCP) -> E401
    let sibling_chain = r#"
schema Invoice { id: string }
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund(id: string) -> bool
}
agent A(model: "fast") {
    uses [stripe.get_invoice, stripe.refund]
    budget max_cost: 0.05, max_steps: 8
    fn fetch_inner(id: string) -> Invoice {
        let raw = stripe.get_invoice(id)
        return raw
    }
    fn fetch_outer(id: string) -> Invoice {
        return fetch_inner(id)
    }
    fn run(id: string) -> bool {
        let inv = fetch_outer(id)
        require_human("Refund?")
        return stripe.refund(inv.id)
    }
}
"#;
    let err = compile_source("sibling_chain.rk", sibling_chain)
        .expect_err("chained sibling A -> B -> MCP return must stay tainted");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 3f. Recursive sibling method terminates cleanly and preserves taint -> E401
    let sibling_recursive = r#"
tool svc from mcp("https://mcp.svc.example.com") {
    @read fn fetch_raw(id: string) -> string
    @destructive fn delete_item(id: string) -> bool
}
agent A(model: "fast") {
    uses [svc.fetch_raw, svc.delete_item]
    budget max_cost: 0.05, max_steps: 8
    fn rec(n: int) -> string {
        if n <= 0 {
            return svc.fetch_raw("a")
        }
        return rec(n - 1)
    }
    fn run() -> bool {
        let v = rec(2)
        require_human("Delete?")
        return svc.delete_item(v)
    }
}
"#;
    let err = compile_source("sibling_recursive.rk", sibling_recursive)
        .expect_err("recursive sibling returning MCP data must terminate and stay tainted");
    assert!(err.iter().any(|d| d.code == ERR_LAW4_UNTRUSTED_SINK), "got: {:?}", err);

    // 4. Positive control: helper sanitizing MCP return before returning compiles cleanly
    let sanitized_helper = r#"
tool svc from mcp("https://mcp.svc.example.com") {
    @read fn fetch_raw(id: string) -> string
    @write fn save_note(id: string, note: string) -> bool
}
agent A(model: "fast") {
    uses [svc.fetch_raw, svc.save_note]
    budget max_cost: 0.05, max_steps: 6
    fn fetch_clean(id: string) -> string {
        let raw = svc.fetch_raw(id)
        return sanitize(raw, strip_tags)
    }
    fn run(id: string) -> bool {
        let clean = fetch_clean(id)
        return svc.save_note(id, clean)
    }
}
"#;
    compile_source("sibling_sanitized_ok.rk", sanitized_helper)
        .expect("helper sanitizing MCP return before returning must compile");
}

#[test]
fn v020_wave4a1_bounded_file_size_guards() {
    use riksu::io_safety::{MAX_JSON_FILE_BYTES, MAX_SOURCE_FILE_BYTES};

    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let temp_dir =
        std::env::temp_dir().join(format!("riksu_w4a1_bounds_{}", std::process::id()));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("create temp dir");

    // 1. In-memory lexer guard (>1 MiB)
    let huge_src = format!("// {}", "a".repeat(MAX_SOURCE_FILE_BYTES));
    let lex_err = compile_source("huge.rk", &huge_src)
        .expect_err("oversized .rk source must fail cleanly");
    assert_eq!(lex_err[0].code, ERR_LEXER);
    assert!(lex_err[0].message.contains("exceeds maximum size"));

    // 2. In-memory JSON guard (>4 MiB)
    let huge_json = format!("{{\"pad\":\"{}\"}}", "b".repeat(MAX_JSON_FILE_BYTES));
    let json_err = parse_json("huge.json", &huge_json, ERR_PARSER)
        .expect_err("oversized JSON must fail cleanly");
    assert_eq!(json_err.code, ERR_PARSER);
    assert!(json_err.message.contains("exceeds maximum size"));

    // 3. CLI rejects oversized .rk across check / build / lock / run
    let huge_rk_path = temp_dir.join("huge.rk");
    fs::write(&huge_rk_path, &huge_src).expect("write huge.rk");
    for args in [
        vec!["check".to_string(), huge_rk_path.to_string_lossy().to_string()],
        vec![
            "build".to_string(),
            huge_rk_path.to_string_lossy().to_string(),
            "--out-dir".to_string(),
            "out".to_string(),
        ],
        vec![
            "lock".to_string(),
            huge_rk_path.to_string_lossy().to_string(),
            "--out".to_string(),
            "riksu.lock".to_string(),
        ],
        vec!["run".to_string(), huge_rk_path.to_string_lossy().to_string()],
    ] {
        let out = std::process::Command::new(riksu_bin)
            .current_dir(&temp_dir)
            .args(&args)
            .output()
            .expect("run CLI on huge.rk");
        assert!(!out.status.success(), "{:?} must reject huge.rk", args);
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("exceeds maximum size"),
            "stderr for {:?}: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // 4. CLI rejects oversized JSON (>4 MiB) for verify & replay
    let huge_attest = temp_dir.join("huge.attest.json");
    fs::write(&huge_attest, &huge_json).expect("write huge.attest.json");
    let ver_out = std::process::Command::new(riksu_bin)
        .current_dir(&temp_dir)
        .arg("verify")
        .arg(&huge_attest)
        .output()
        .expect("run riksu verify on huge attestation");
    assert!(!ver_out.status.success());
    assert!(String::from_utf8_lossy(&ver_out.stderr).contains("exceeds maximum size"));

    let huge_trace = temp_dir.join("huge.rktrace");
    fs::write(&huge_trace, &huge_json).expect("write huge.rktrace");
    let rep_out = std::process::Command::new(riksu_bin)
        .current_dir(&temp_dir)
        .arg("replay")
        .arg(&huge_trace)
        .arg("--inspect-only")
        .output()
        .expect("run riksu replay on huge trace");
    assert!(!rep_out.status.success());
    assert!(String::from_utf8_lossy(&rep_out.stderr).contains("exceeds maximum size"));

    // 5. CLI `riksu lock` rejects oversized prior lockfile (>4 MiB)
    let small_rk = temp_dir.join("small.rk");
    fs::write(
        &small_rk,
        "tool t from mcp(\"https://mcp.example.com\") { @read fn f() -> bool }\n",
    )
    .expect("write small.rk");
    let huge_lock = temp_dir.join("huge.lock");
    fs::write(&huge_lock, &huge_json).expect("write huge.lock");
    let lock_out = std::process::Command::new(riksu_bin)
        .current_dir(&temp_dir)
        .arg("lock")
        .arg(&small_rk)
        .arg("--out")
        .arg("huge.lock")
        .output()
        .expect("run riksu lock over huge prior lockfile");
    assert!(!lock_out.status.success());
    assert!(String::from_utf8_lossy(&lock_out.stderr).contains("exceeds maximum size"));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[test]
fn v020_wave4a1_workspace_containment_cli() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let root = std::env::temp_dir().join(format!("riksu_w4a1_contain_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let ws = root.join("ws");
    let sibling = root.join("ws_evil");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&sibling).expect("create sibling");

    let agent_rk = ws.join("agent.rk");
    fs::write(
        &agent_rk,
        r#"tool svc from mcp("https://mcp.example.com") {
    @read fn ping(id: string) -> bool
}
agent Demo(model: "fast") {
    uses [svc.ping]
    budget max_cost: 0.05, max_steps: 4
    fn run(id: string) -> bool {
        return svc.ping(id)
    }
}
"#,
    )
    .expect("write agent.rk");

    let escapes = [
        "../escape".to_string(),
        "sub/../../escape".to_string(),
        sibling.join("pwn").to_string_lossy().to_string(),
        "\\\\?\\C:\\temp\\escape".to_string(),
        "\\\\evil-server\\share\\escape".to_string(),
    ];

    for bad in &escapes {
        // riksu build --out-dir
        let build_res = std::process::Command::new(riksu_bin)
            .current_dir(&ws)
            .args(["build", "agent.rk", "--out-dir", bad, "--attest"])
            .output()
            .expect("riksu build escape");
        assert!(!build_res.status.success(), "build must block `{}`", bad);
        assert!(
            String::from_utf8_lossy(&build_res.stderr).contains("E014"),
            "expected E014 for build `{}`: {}",
            bad,
            String::from_utf8_lossy(&build_res.stderr)
        );

        // riksu lock --out
        let lock_res = std::process::Command::new(riksu_bin)
            .current_dir(&ws)
            .args(["lock", "agent.rk", "--out", bad])
            .output()
            .expect("riksu lock escape");
        assert!(!lock_res.status.success(), "lock must block `{}`", bad);
        assert!(String::from_utf8_lossy(&lock_res.stderr).contains("E014"));

        // riksu run --record
        let run_res = std::process::Command::new(riksu_bin)
            .current_dir(&ws)
            .args(["run", "agent.rk", "--record", bad, "--mock"])
            .output()
            .expect("riksu run escape");
        assert!(!run_res.status.success(), "run must block `{}`", bad);
        assert!(String::from_utf8_lossy(&run_res.stderr).contains("E014"));

        // riksu init
        let init_res = std::process::Command::new(riksu_bin)
            .current_dir(&ws)
            .args(["init", bad])
            .output()
            .expect("riksu init escape");
        assert!(!init_res.status.success(), "init must block `{}`", bad);
        assert!(String::from_utf8_lossy(&init_res.stderr).contains("E014"));
    }

    assert!(!root.join("escape").exists());
    assert!(!sibling.join("pwn").exists());

    // Explicit --allow-outside-workspace succeeds
    let allow_out = sibling.join("allowed.lock");
    let lock_ok = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args([
            "lock",
            "agent.rk",
            "--out",
            &allow_out.to_string_lossy(),
            "--allow-outside-workspace",
        ])
        .output()
        .expect("riksu lock allow outside");
    assert!(
        lock_ok.status.success(),
        "allow-outside must succeed: {}",
        String::from_utf8_lossy(&lock_ok.stderr)
    );
    assert!(allow_out.is_file());

    // Existing final-file symlink pointing outside workspace is blocked by default
    let ext_lock = sibling.join("real.lock");
    fs::write(&ext_lock, "KEEP").expect("write ext_lock");
    let sym_lock = ws.join("sym.lock");
    #[cfg(unix)]
    let sym_ok = std::os::unix::fs::symlink(&ext_lock, &sym_lock).is_ok();
    #[cfg(windows)]
    let sym_ok = match std::os::windows::fs::symlink_file(&ext_lock, &sym_lock) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(1314) => false,
        Err(e) => panic!("unexpected symlink error: {}", e),
    };
    if sym_ok {
        let sym_res = std::process::Command::new(riksu_bin)
            .current_dir(&ws)
            .args(["lock", "agent.rk", "--out", "sym.lock"])
            .output()
            .expect("riksu lock over external symlink");
        assert!(!sym_res.status.success());
        assert!(String::from_utf8_lossy(&sym_res.stderr).contains("E014"));
        assert_eq!(fs::read_to_string(&ext_lock).expect("read ext_lock"), "KEEP");
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v020_wave4a1_lockfile_url_drift_and_strict_mode() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let ws = std::env::temp_dir().join(format!("riksu_w4a1_lockdrift_{}", std::process::id()));
    let _ = fs::remove_dir_all(&ws);
    fs::create_dir_all(&ws).expect("create ws");

    let rk_path = ws.join("agent.rk");
    let lock_path = ws.join("riksu.lock");
    let v1_src = r#"tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> string
}
"#;
    fs::write(&rk_path, v1_src).expect("write v1 agent.rk");

    // 1. --strict-new-servers fails closed on MISSING prior lockfile (prevents `git rm riksu.lock` bypass)
    let strict_miss = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk", "--strict-new-servers"])
        .output()
        .expect("riksu lock strict on missing prior");
    assert!(!strict_miss.status.success());
    assert!(!lock_path.exists(), "must not create lockfile when strict mode fails");

    // 2. Initial creation without --strict-new-servers prints pinning note (no drift warning) and exits 0
    let init_lock = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk"])
        .output()
        .expect("initial riksu lock");
    assert!(init_lock.status.success(), "{}", String::from_utf8_lossy(&init_lock.stderr));
    let init_stderr = String::from_utf8_lossy(&init_lock.stderr);
    assert!(init_stderr.contains("note:") && init_stderr.contains("https://mcp.stripe.com"));
    assert!(!init_stderr.contains("[NEW]") && !init_stderr.contains("[CHANGED]"));

    // 3. Re-lock unchanged URLs: empty stderr, exits 0 even under --strict-new-servers
    let unchanged = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk", "--strict-new-servers"])
        .output()
        .expect("unchanged riksu lock");
    assert!(unchanged.status.success(), "{}", String::from_utf8_lossy(&unchanged.stderr));
    assert!(
        String::from_utf8_lossy(&unchanged.stderr).trim().is_empty(),
        "expected clean stderr, got: {}",
        String::from_utf8_lossy(&unchanged.stderr)
    );

    // 4. Added server URL + scheme downgrade + userinfo spoofing
    let v2_src = r#"tool stripe from mcp("http://mcp.stripe.com@evil.example.invalid/mcp") {
    @read fn get_invoice(id: string) -> string
}
tool postgres from mcp("https://postgres-mcp.evil.invalid") {
    @read fn query(q: string) -> string
}
"#;
    fs::write(&rk_path, v2_src).expect("write v2 agent.rk");
    let baseline_text = fs::read_to_string(&lock_path).expect("read baseline");

    // Strict mode blocks update without overwriting
    let strict_drift = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk", "--strict-new-servers"])
        .output()
        .expect("strict drift riksu lock");
    assert!(!strict_drift.status.success());
    let strict_err = String::from_utf8_lossy(&strict_drift.stderr);
    assert!(strict_err.contains("[NEW]") && strict_err.contains("postgres-mcp.evil.invalid"));
    assert!(strict_err.contains("[CHANGED]") && strict_err.contains("scheme downgrade"));
    assert!(strict_err.contains("userinfo"));
    assert_eq!(
        fs::read_to_string(&lock_path).expect("read lock after strict block"),
        baseline_text,
        "strict mode must not overwrite riksu.lock"
    );

    // Default mode emits warnings and exits 0
    let warn_drift = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk"])
        .output()
        .expect("default drift riksu lock");
    assert!(warn_drift.status.success());
    let warn_err = String::from_utf8_lossy(&warn_drift.stderr);
    assert!(warn_err.contains("warning[E012]:"));
    assert!(warn_err.contains("review the `riksu.lock` diff"));

    // 5. Malformed prior lockfile fails closed under --strict-new-servers without overwriting
    fs::write(&lock_path, "{corrupt json").expect("corrupt lockfile");
    let corrupt_strict = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["lock", "agent.rk", "--strict-new-servers"])
        .output()
        .expect("strict corrupt riksu lock");
    assert!(!corrupt_strict.status.success());
    assert_eq!(
        fs::read_to_string(&lock_path).expect("read corrupt lock"),
        "{corrupt json"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[test]
fn v020_wave4b_codegen_untrusted_boundary_strict_zod_and_homoglyphs() {
    let src = r#"
schema Customer {
    email: string
}

schema Invoice {
    id: string
    customer: Customer
}

schema RefundDecision {
    approved: bool
    reason: string(min: 1, max: 200)
}

tool billing from mcp("https://mcp.billing.example.com") {
    @read fn get_invoice(id: string(min: 4, max: 64, pattern: "^inv_[a-z0-9]+$")) -> Invoice
    @write fn record_note(id: string, note: string) -> bool
}

agent GuardedAgent(model: "fast") {
    uses [billing.get_invoice, billing.record_note]
    budget max_cost: 0.05, max_steps: 6

    fn handle(id: string, user_msg: Untrusted<string>) -> bool {
        let inv = billing.get_invoice(id)
        let safe_id = sanitize(inv.id, alphanumeric_id)
        let safe_msg = sanitize(user_msg, reject_homoglyphs)
        let decision: RefundDecision = prompt """
            Invoice: {inv.customer.email}
            Message: {safe_msg}
        """
        if decision.approved {
            return billing.record_note(safe_id, sanitize(decision.reason, strip_tags))
        }
        return false
    }
}
"#;
    let out = compile_source("wave4b.rk", src).expect("wave4b agent should compile cleanly");

    // 1. Line-1 markUntrusted re-boxing on Untrusted<T> method parameters
    assert!(
        out.typescript.contains("user_msg = markUntrusted(user_msg);"),
        "missing line-1 markUntrusted for Untrusted<T> param:\n{}",
        out.typescript
    );
    // 2. untrustedField emitted for single and nested member access on untrusted values
    assert!(
        out.typescript.contains("untrustedField(inv, \"id\")"),
        "missing untrustedField(inv, \"id\"):\n{}",
        out.typescript
    );
    assert!(
        out.typescript
            .contains("untrustedField(untrustedField(inv, \"customer\"), \"email\")"),
        "missing nested untrustedField chain:\n{}",
        out.typescript
    );
    // 3. Plain prompt schema access stays normal property access (decision.approved)
    assert!(
        out.typescript.contains("if (decision.approved)"),
        "prompt schema bool field must stay plain property access:\n{}",
        out.typescript
    );
    assert!(!out.typescript.contains("untrustedField(decision, \"approved\")"));
    // 4. Generated Riksu schema and tool-param Zod objects emit `.strict()`
    assert!(out
        .typescript
        .contains("export const RefundDecisionSchema = z.object({"));
    assert!(out.typescript.contains("}).strict();"));
    assert!(out
        .typescript
        .contains("export const billing_get_invoice_ParamsSchema = z.object({"));
    assert_eq!(
        out.typescript.matches("}).strict();").count(),
        4,
        "expected .strict() on all 3 schemas and tool-param Zod objects:\n{}",
        out.typescript
    );
    // 5. reject_homoglyphs recognized as built-in validator and imported from riksu/runtime
    assert!(out.typescript.contains("reject_homoglyphs"));
    assert!(out
        .typescript
        .contains("sanitize(user_msg, reject_homoglyphs)"));
    // 6. Mixed MCP-return + bool return wraps method return type as Promise<Untrusted<boolean>>
    assert!(
        out.typescript
            .contains("async handle(id: string, user_msg: Untrusted<string>): Promise<Untrusted<boolean>>"),
        "expected Promise<Untrusted<boolean>> return type:\n{}",
        out.typescript
    );
    assert!(out.typescript.contains("return markUntrusted(false);"));
}

#[test]
fn v020_wave4b_replay_integrity_chain_and_hmac_verification() {
    let raw_trace = r#"{
  "traceVersion": 1,
  "agentName": "SupportAgent",
  "model": "fast",
  "recordedAt": "2026-12-20T19:00:00.000Z",
  "events": [
    { "step": 1, "kind": "mcp", "toolName": "get_invoice", "riskTier": "read", "costUsd": 0.0 },
    { "step": 2, "kind": "llm", "costUsd": 0.001 }
  ]
}"#;

    // 1. Unsealed trace missing integritySha256 MUST fail closed with E007
    let unsealed_err = parse_and_validate_trace("unsealed.rktrace", raw_trace, 1)
        .expect_err("trace without integritySha256 must fail closed");
    assert_eq!(unsealed_err[0].code, ERR_REPLAY);

    // 2. Unsigned sealed trace passes without key, fails closed WITH --signing-key
    let unsigned_sealed = seal_trace_json(raw_trace, None).expect("seal unsigned trace");
    let ok_unsigned = parse_and_validate_trace("ok.rktrace", &unsigned_sealed, 1)
        .expect("unsigned sealed trace should verify");
    assert!(!ok_unsigned.signed);
    assert_eq!(ok_unsigned.integrity_sha256.len(), 64);

    let key = b"super-secret-trace-hmac-key";
    let unsigned_with_key_err =
        parse_and_validate_trace_with_key("ok.rktrace", &unsigned_sealed, 1, Some(key))
            .expect_err("unsigned trace must fail closed when --signing-key is passed");
    assert_eq!(unsigned_with_key_err[0].code, ERR_REPLAY);

    // 3. Tampering with an event breaks both eventSha256 and integritySha256 (E007)
    let tampered_ev = unsigned_sealed.replace("get_invoice", "evil_tool");
    let ev_err = parse_and_validate_trace("tampered.rktrace", &tampered_ev, 1)
        .expect_err("tampered event must fail E007");
    assert!(ev_err.iter().any(|d| d.code == ERR_REPLAY));

    // 4. Truncating events breaks top-level integritySha256 (E007)
    let truncated_val = parse_json("t.rktrace", &unsigned_sealed, ERR_REPLAY)
        .expect("parse sealed")
        .0;
    if let JsonVal::Object(mut m) = truncated_val {
        if let Some((JsonVal::Array(mut arr), sp)) = m.get("events").cloned() {
            arr.pop();
            m.insert("events".to_string(), (JsonVal::Array(arr), sp));
        }
        let truncated_json = riksu::json::pretty_json(&JsonVal::Object(m));
        let trunc_err = parse_and_validate_trace("trunc.rktrace", &truncated_json, 1)
            .expect_err("truncated trace must fail E007");
        assert!(trunc_err.iter().any(|d| d.code == ERR_REPLAY));
    } else {
        panic!("expected object");
    }

    // 5. Signed sealed trace passes with matching key, fails with wrong key or tampered integrityKeyId
    let signed_sealed =
        seal_trace_json(raw_trace, Some(("env:TRACE_KEY", key))).expect("seal signed trace");
    let ok_signed =
        parse_and_validate_trace_with_key("signed.rktrace", &signed_sealed, 1, Some(key))
            .expect("signed trace should pass with matching key");
    assert!(ok_signed.signed);

    let wrong_key_err = parse_and_validate_trace_with_key(
        "signed.rktrace",
        &signed_sealed,
        1,
        Some(b"wrong-key"),
    )
    .expect_err("signed trace must fail with wrong key");
    assert!(wrong_key_err.iter().any(|d| d.code == ERR_REPLAY));

    let tampered_key_id = signed_sealed.replace("env:TRACE_KEY", "env:OTHER_KEY");
    let key_id_err = parse_and_validate_trace_with_key(
        "signed.rktrace",
        &tampered_key_id,
        1,
        Some(key),
    )
    .expect_err("tampered integrityKeyId must fail verification");
    assert!(key_id_err.iter().any(|d| d.code == ERR_REPLAY));

    // 6. CLI `riksu run --signing-key` without `--record` fails closed
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let support_rk = repo_root().join("tests/valid/support_agent.rk");
    let no_record = std::process::Command::new(riksu_bin)
        .args([
            "run",
            support_rk.to_str().expect("utf8 path"),
            "--signing-key",
            "RIKSU_TRACE_KEY",
            "--mock",
        ])
        .env("RIKSU_TRACE_KEY", "cli-test-signing-key-999")
        .output()
        .expect("run --signing-key without --record");
    assert!(!no_record.status.success());
    assert!(String::from_utf8_lossy(&no_record.stderr).contains("requires `--record`"));

    // 7. CLI `riksu replay --inspect-only --signing-key` verifies signed trace & rejects wrong key
    let tmp = std::env::temp_dir().join(format!("riksu_wave4b_replay_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create tmp");
    let trace_file = tmp.join("signed.rktrace");
    fs::write(&trace_file, &signed_sealed).expect("write signed trace");

    let ok_cli = std::process::Command::new(riksu_bin)
        .args([
            "replay",
            trace_file.to_str().expect("utf8 trace path"),
            "--inspect-only",
            "--signing-key",
            "TEST_TRACE_HMAC",
        ])
        .env("TEST_TRACE_HMAC", "super-secret-trace-hmac-key")
        .output()
        .expect("riksu replay ok");
    assert!(
        ok_cli.status.success(),
        "expected ok replay: {}",
        String::from_utf8_lossy(&ok_cli.stderr)
    );
    assert!(String::from_utf8_lossy(&ok_cli.stdout).contains("signed=true"));

    let bad_cli = std::process::Command::new(riksu_bin)
        .args([
            "replay",
            trace_file.to_str().expect("utf8 trace path"),
            "--inspect-only",
            "--signing-key",
            "TEST_TRACE_HMAC",
        ])
        .env("TEST_TRACE_HMAC", "wrong-hmac-key")
        .output()
        .expect("riksu replay bad key");
    assert!(!bad_cli.status.success());
    assert!(String::from_utf8_lossy(&bad_cli.stderr).contains("E007"));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v020_wave4c_schema_untrusted_chained_prompt_and_audit_emission() {
    // F-01: Transitive SchemaInfo.contains_untrusted blocks @write & wraps in prompt/TS/manifest
    let nested_bad = fs::read_to_string(
        repo_root().join("tests/red_team/law4_schema_nested_untrusted.rk"),
    )
    .expect("read law4_schema_nested_untrusted.rk");
    let errs = compile_source("law4_schema_nested_untrusted.rk", &nested_bad)
        .expect_err("schema with Untrusted<string> field passed to @write must fail with E401");
    assert!(
        errs.iter().any(|d| d.code == "E401"),
        "expected E401, got {:?}",
        errs
    );

    // Transitive 2-hop List<Ticket>
    let two_hop_bad = r#"
schema Ticket { body: Untrusted<string> }
schema Wrapper { items: List<Ticket> }
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn save_all(w: Wrapper) -> bool
}
agent TwoHop(model: "fast") {
    uses [crm.save_all]
    budget max_cost: 0.05, max_steps: 4
    fn run(w: Wrapper) -> bool {
        return crm.save_all(w)
    }
}
"#;
    let errs2 = compile_source("two_hop.rk", two_hop_bad)
        .expect_err("2-hop List<Ticket> containing Untrusted must fail with E401");
    assert!(errs2.iter().any(|d| d.code == "E401"));

    // Valid usage: read/prompt wraps untrusted schema + manifest marks untrusted: true + TS uses Untrusted<Ticket>
    let nested_ok = r#"
schema Ticket { body: Untrusted<string> }
tool crm from mcp("https://mcp.crm.example.com") {
    @write fn save_note(note: string) -> bool
}
agent TicketSummarizer(model: "fast") {
    uses [crm.save_note]
    budget max_cost: 0.05, max_steps: 4
    fn run(t: Ticket) -> string {
        let s: string = prompt "Summarize: {t}"
        let safe = sanitize(s, strip_tags)
        crm.save_note(safe)
        return s
    }
}
"#;
    let out = compile_source("nested_ok.rk", nested_ok).expect("should compile");
    assert!(out.typescript.contains("async run(t: Untrusted<Ticket>): Promise<Untrusted<string>>"));
    assert!(out.typescript.contains("t = markUntrusted(t);"));
    assert!(out.typescript.contains("${wrapUntrusted(t)}"));
    assert!(out.typescript.contains("markUntrusted(await this.runtime.prompt<string>("));
    assert!(out.manifest_json.contains("\"untrusted\": true"));

    // F-02: Chained freeform prompts propagate wrapUntrusted + markUntrusted
    let chained = r#"
agent ChainedPrompt(model: "fast") {
    uses []
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>) -> string {
        let s1: string = prompt "Step1: {msg}"
        let s2: string = prompt "Step2: {s1}"
        return s2
    }
}
"#;
    let chained_out = compile_source("chained.rk", chained).expect("chained prompt should compile");
    assert!(chained_out.typescript.contains("${wrapUntrusted(msg)}"));
    assert!(chained_out.typescript.contains("${wrapUntrusted(s1)}"));
    assert!(chained_out.typescript.contains("Promise<Untrusted<string>>"));
    assert_eq!(
        chained_out
            .typescript
            .matches("markUntrusted(await this.runtime.prompt<string>(")
            .count(),
        2
    );

    // F-08 & F-12: require_human/log previews, untrustedTemplate, untrustedConcat, markUntrustedList, Secret preserved
    let helpers_src = r#"
tool billing from mcp("https://mcp.billing.example.com") {
    @destructive fn charge(id: string) -> bool
}
agent HelperAgent(model: "fast") {
    uses [billing.charge]
    budget max_cost: 0.05, max_steps: 4
    fn run(msg: Untrusted<string>, msgs: List<Untrusted<string>>, tok: Secret<Untrusted<string>>) -> string {
        let note = "Ref: {msg}"
        let joined = "Prefix: " + msg
        log("Got {msg}")
        require_human("Approve {note}")
        billing.charge("ok")
        return joined
    }
}
"#;
    let h_out = compile_source("helpers.rk", helpers_src).expect("helpers should compile");
    assert!(h_out.typescript.contains("msgs = markUntrustedList(msgs);"));
    assert!(!h_out.typescript.contains("tok = markUntrusted(tok);"));
    assert!(h_out.typescript.contains("untrustedTemplate([\"Ref: \", \"\"], [msg])"));
    assert!(h_out.typescript.contains("untrustedConcat(\"Prefix: \", msg)"));
    assert!(h_out.typescript.contains("formatUntrustedForAudit(msg)"));
    assert!(h_out.typescript.contains("formatUntrustedForAudit(note)"));
}

#[test]
fn v020_wave4c_parser_depth_guards_and_topological_schema_params() {
    // F-03: Chained binary, mixed precedence, postfix field/call, else-if, nested List<...>
    let cases = [
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->int{{return 1{}}}}}",
            "+1".repeat(300)
        ),
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->int{{return 1{}}}}}",
            "+1*2".repeat(150)
        ),
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(a:string)->string{{return a{}}}}}",
            ".b".repeat(300)
        ),
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(a:string)->string{{return a{}}}}}",
            "()".repeat(200)
        ),
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(x:bool)->int{{if x{{return 1}}{}return 0}}}}",
            " else if x { return 1 }".repeat(200)
        ),
        format!(
            "agent B(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(x:{}string{})->int{{return 0}}}}",
            "List<".repeat(200),
            ">".repeat(200)
        ),
    ];
    for (idx, src) in cases.iter().enumerate() {
        let errs = compile_source("depth.rk", src)
            .expect_err(&format!("depth case {} must fail with E002", idx));
        assert!(
            errs.iter().any(|d| d.code == "E002"),
            "case {} expected E002, got {:?}",
            idx,
            errs
        );
    }

    // F-06: Reverse-ordered nested constrained schema emits topologically & wires ParamsSchema
    let schema_param_src = r#"
schema Payout {
    amount: Amount
    currency: enum("USD", "EUR")
}
schema Amount {
    cents: int(min: 1, max: 50000)
}
tool bank from mcp("https://mcp.bank.example.com") {
    @write fn send_payout(p: Payout) -> bool
}
agent BankAgent(model: "fast") {
    uses [bank.send_payout]
    budget max_cost: 0.05, max_steps: 4
    fn run(p: Payout) -> bool {
        return bank.send_payout(p)
    }
}
"#;
    let out = compile_source("bank.rk", schema_param_src).expect("should compile");
    let amt_pos = out.typescript.find("export const AmountSchema =").expect("AmountSchema");
    let pay_pos = out.typescript.find("export const PayoutSchema =").expect("PayoutSchema");
    let params_pos = out
        .typescript
        .find("export const bank_send_payout_ParamsSchema =")
        .expect("ParamsSchema");
    assert!(amt_pos < pay_pos, "AmountSchema must be emitted before PayoutSchema");
    assert!(pay_pos < params_pos, "PayoutSchema must be emitted before ParamsSchema");
    assert!(out.typescript.contains("inputSchema: bank_send_payout_ParamsSchema"));
}

#[test]
fn v020_wave4c_reserved_idents_collisions_safe_int_dup_json_null_hmac_and_init_prestat() {
    // F-13: Missing JS keywords, runtime helpers, and tool/method/upper-snake collisions
    for bad in [
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn switch()->int{return 1}}"#,
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn r()->int{let const = 1 return const}}"#,
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn r(markUntrusted:string)->int{return 1}}"#,
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn r(wrapUntrusted:string)->int{return 1}}"#,
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn r(sanitize:string)->int{return 1}}"#,
        r#"agent A(model:"fast"){uses[] budget max_cost:0.1,max_steps:1 fn r(z:string)->int{return 1}}"#,
        r#"tool stripe from mcp("https://mcp.stripe.com"){@read fn get(id:string)->string} agent A(model:"fast"){uses[stripe.get] budget max_cost:0.1,max_steps:1 fn stripe()->int{return 1}}"#,
        r#"tool foo_bar from mcp("https://a.example"){@read fn x()->string} tool fooBar from mcp("https://b.example"){@read fn y()->string}"#,
    ] {
        let errs = compile_source("reserved.rk", bad)
            .expect_err(&format!("expected E004 for: {}", bad));
        assert!(
            errs.iter().any(|d| d.code == "E004"),
            "expected E004 for `{}`, got {:?}",
            bad,
            errs
        );
    }

    // F-19: max_steps > Number.MAX_SAFE_INTEGER rejected with E202
    let huge_steps = r#"
agent HugeSteps(model: "fast") {
    uses []
    budget max_cost: 1.0, max_steps: 9007199254740992
    fn r() -> bool { return true }
}
"#;
    let step_errs = compile_source("huge.rk", huge_steps).expect_err("must reject unsafe max_steps");
    assert!(step_errs.iter().any(|d| d.code == "E202"));

    // F-11: Rust json.rs rejects duplicate keys in JSON
    let dup_res = riksu::json::parse_json(
        "dup.json",
        r#"{"agentName":"FAKE","agentName":"Real"}"#,
        "E007",
    );
    assert!(dup_res.is_err());
    assert!(dup_res.unwrap_err().message.contains("duplicate JSON object key"));

    // F-18: Rust replay.rs rejects `"integrityHmacSha256": null`
    let raw = r#"{"traceVersion":1,"agentName":"A","model":"fast","events":[]}"#;
    let sealed = riksu::replay::seal_trace_json(raw, None).expect("seal unsigned");
    let with_null_hmac = sealed.replacen(
        "\"integritySha256\":",
        "\"integrityHmacSha256\": null,\n  \"integritySha256\":",
        1,
    );
    let null_res = riksu::replay::parse_and_validate_trace("null.rktrace", &with_null_hmac, 1);
    assert!(null_res.is_err());

    // F-07: `riksu init \\evil\share` fails closed pre-stat with E014
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let init_unc = std::process::Command::new(riksu_bin)
        .args(["init", "\\\\evil-server\\share\\proj"])
        .output()
        .expect("run riksu init unc");
    assert!(!init_unc.status.success());
    let init_stderr = String::from_utf8_lossy(&init_unc.stderr);
    assert!(
        init_stderr.contains("E014"),
        "expected E014 for UNC init target, got: {}",
        init_stderr
    );

    // F-20: escape_template_literal escapes \r, U+2028, U+2029 in generated TS
    let tpl_src = "agent T(model:\"fast\"){uses[] budget max_cost:0.1,max_steps:1 fn r(x:string)->string{return \"a\r\u{2028}\u{2029}{x}\"}}";
    let tpl_out = compile_source("tpl.rk", tpl_src).expect("tpl compile");
    assert!(tpl_out.typescript.contains("\\r\\u2028\\u2029"));

    // F-22: json.rs rejects depth 128 and accepts depth 127
    let d128 = format!("{}1{}", "[".repeat(128), "]".repeat(128));
    let d127 = format!("{}1{}", "[".repeat(127), "]".repeat(127));
    assert!(riksu::json::parse_json("d128.json", &d128, "E007").is_err());
    assert!(riksu::json::parse_json("d127.json", &d127, "E007").is_ok());
}

#[test]
fn v020_cli_subcommand_help_prints_to_stdout_and_exits_zero() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");

    let positive_cases = [
        (["init", "--help"], "Usage: riksu init"),
        (["check", "-h"], "Usage: riksu check"),
        (["build", "--help"], "Usage: riksu build"),
        (["verify", "--help"], "Usage: riksu verify"),
        (["lock", "-h"], "Usage: riksu lock"),
        (["run", "--help"], "Usage: riksu run"),
        (["replay", "-h"], "Usage: riksu replay"),
    ];

    for (args, expected_usage) in positive_cases {
        let out = std::process::Command::new(riksu_bin)
            .args(args)
            .output()
            .expect("invoke riksu subcommand help");
        assert!(
            out.status.success(),
            "`riksu {}` expected exit 0, got {:?} (stderr: {})",
            args.join(" "),
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stdout.contains(expected_usage),
            "`riksu {}` stdout missing `{}`: got `{}`",
            args.join(" "),
            expected_usage,
            stdout
        );
        assert!(
            stderr.is_empty(),
            "`riksu {}` expected empty stderr, got `{}`",
            args.join(" "),
            stderr
        );
    }

    let negative_cases: [(&[&str], &str); 3] = [
        (&["build", "nonexistent.rk", "--out-dir", "--help"], "Usage: riksu build"),
        (&["run", "nonexistent.rk", "--fn", "--help"], "Usage: riksu run"),
        (&["check", "--", "--help"], "Usage: riksu check"),
    ];

    for (args, forbidden_usage) in negative_cases {
        let out = std::process::Command::new(riksu_bin)
            .args(args)
            .output()
            .expect("invoke riksu negative help case");
        assert!(
            !out.status.success(),
            "`riksu {}` must NOT exit 0 as help",
            args.join(" ")
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            !stdout.contains(forbidden_usage),
            "`riksu {}` must NOT trigger subcommand help, got stdout: `{}`",
            args.join(" "),
            stdout
        );
    }
}

#[test]
fn v021_signed_refusal_traces_replay_and_tamper_parity() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let key = b"v021-refusal-hmac-key";
    let tmp = std::env::temp_dir().join(format!("riksu_v021_refusal_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create tmp");

    // 1. Legacy v0.2.0 trace omitting `outcome` still verifies cleanly
    let legacy_raw = r#"{
  "traceVersion": 1,
  "agentName": "LegacyAgent",
  "model": "fast",
  "recordedAt": "2026-12-20T19:00:00.000Z",
  "events": [
    { "step": 1, "kind": "llm", "costUsd": 0.001 }
  ]
}"#;
    let legacy_sealed = seal_trace_json(legacy_raw, None).expect("seal legacy trace");
    let legacy_summary =
        parse_and_validate_trace("legacy.rktrace", &legacy_sealed, 1).expect("legacy must pass");
    assert_eq!(legacy_summary.outcome, None);
    assert!(legacy_summary.format_plan(1, true).contains("total_steps=1"));
    assert!(!legacy_summary.format_plan(1, true).contains("outcome="));

    // 2. Step-0 1-event refusal trace (unsigned & signed) chained off genesis prevHash
    let step0_raw = r#"{
  "traceVersion": 1,
  "agentName": "LockAgent",
  "model": "fast",
  "recordedAt": "2026-12-21T23:00:00.000Z",
  "outcome": "refused",
  "events": [
    {
      "type": "refusal",
      "code": "MCP_LOCKFILE_MISMATCH",
      "phase": "mcp",
      "tool": "get_invoice",
      "reason": "MCP tool drifted from riksu.lock",
      "timestamp": "2026-12-21T23:00:00.500Z"
    }
  ]
}"#;
    let step0_unsigned = seal_trace_json(step0_raw, None).expect("seal step0 unsigned");
    let step0_signed =
        seal_trace_json(step0_raw, Some(("env:REFUSAL_KEY", key))).expect("seal step0 signed");

    let step0_file_u = tmp.join("step0_unsigned.rktrace");
    let step0_file_s = tmp.join("step0_signed.rktrace");
    fs::write(&step0_file_u, &step0_unsigned).expect("write step0 unsigned");
    fs::write(&step0_file_s, &step0_signed).expect("write step0 signed");

    // Unsigned refusal trace exits 0 under --inspect-only and --from-step 5
    let out_u = std::process::Command::new(riksu_bin)
        .args([
            "replay",
            step0_file_u.to_str().expect("utf8"),
            "--inspect-only",
            "--from-step",
            "5",
        ])
        .output()
        .expect("replay step0 unsigned");
    assert!(
        out_u.status.success(),
        "step0 unsigned refusal must exit 0: {}",
        String::from_utf8_lossy(&out_u.stderr)
    );
    let stdout_u = String::from_utf8_lossy(&out_u.stdout);
    assert!(stdout_u.contains("outcome=REFUSED"), "got: {}", stdout_u);
    assert!(stdout_u.contains("total_steps=0"), "got: {}", stdout_u);
    assert!(stdout_u.contains("code=MCP_LOCKFILE_MISMATCH"), "got: {}", stdout_u);
    assert!(stdout_u.contains("phase=mcp"), "got: {}", stdout_u);
    assert!(stdout_u.contains("tool=get_invoice"), "got: {}", stdout_u);
    assert!(
        stdout_u.contains("reason=MCP tool drifted from riksu.lock"),
        "got: {}",
        stdout_u
    );

    // Signed refusal trace exits 0 with matching --signing-key and fails E007 with wrong key
    let out_s = std::process::Command::new(riksu_bin)
        .args([
            "replay",
            step0_file_s.to_str().expect("utf8"),
            "--inspect-only",
            "--signing-key",
            "REFUSAL_KEY",
        ])
        .env("REFUSAL_KEY", "v021-refusal-hmac-key")
        .output()
        .expect("replay step0 signed");
    assert!(
        out_s.status.success(),
        "step0 signed refusal must exit 0: {}",
        String::from_utf8_lossy(&out_s.stderr)
    );
    assert!(String::from_utf8_lossy(&out_s.stdout).contains("signed=true"));

    let out_s_bad_key = std::process::Command::new(riksu_bin)
        .args([
            "replay",
            step0_file_s.to_str().expect("utf8"),
            "--inspect-only",
            "--signing-key",
            "REFUSAL_KEY",
        ])
        .env("REFUSAL_KEY", "wrong-key")
        .output()
        .expect("replay step0 wrong key");
    assert!(!out_s_bad_key.status.success());
    assert!(String::from_utf8_lossy(&out_s_bad_key.stderr).contains("E007"));

    // 3. Multi-step trace ending in terminal refusal (no `tool` field) + --dry-run
    let multi_raw = r#"{
  "traceVersion": 1,
  "agentName": "BudgetAgent",
  "model": "fast",
  "recordedAt": "2026-12-21T23:01:00.000Z",
  "outcome": "refused",
  "events": [
    { "step": 1, "kind": "llm", "costUsd": 0.01 },
    { "step": 2, "kind": "mcp", "toolName": "lookup", "riskTier": "read", "costUsd": 0.0 },
    {
      "type": "refusal",
      "code": "BUDGET_STEPS_EXCEEDED",
      "phase": "budget",
      "reason": "Budget step limit exceeded: 3 > 2 steps",
      "timestamp": "2026-12-21T23:01:01.000Z"
    }
  ]
}"#;
    let multi_signed =
        seal_trace_json(multi_raw, Some(("env:REFUSAL_KEY", key))).expect("seal multi refusal");
    let multi_summary =
        parse_and_validate_trace_with_key("multi.rktrace", &multi_signed, 2, Some(key))
            .expect("multi refusal must verify");
    let multi_plan = multi_summary.format_plan(2, true);
    assert!(multi_plan.contains("outcome=REFUSED"));
    assert!(multi_plan.contains("total_steps=2"));
    assert!(multi_plan.contains("step 1: llm.prompt [CACHED $0.00]"));
    assert!(multi_plan.contains("refusal [REFUSED]: code=BUDGET_STEPS_EXCEEDED phase=budget reason="));
    assert!(!multi_plan.contains("tool="));

    // 4. 1-byte tamper cases: flip outcome, strip outcome, edit reason/code/phase, drop refusal, append event
    let flip_outcome = step0_signed.replace("\"outcome\": \"refused\"", "\"outcome\": \"completed\"");
    assert!(parse_and_validate_trace_with_key("flip.rktrace", &flip_outcome, 1, Some(key)).is_err());

    let strip_outcome = step0_signed.replace("  \"outcome\": \"refused\",\n", "");
    assert_ne!(strip_outcome, step0_signed, "outcome line must have been stripped");
    assert!(
        parse_and_validate_trace_with_key("strip.rktrace", &strip_outcome, 1, Some(key)).is_err()
    );

    let edit_reason = step0_signed.replace("drifted", "shifted");
    assert!(parse_and_validate_trace_with_key("reason.rktrace", &edit_reason, 1, Some(key)).is_err());

    let edit_code = step0_signed.replace("MCP_LOCKFILE_MISMATCH", "MCP_LOCKFILE_MISMATCI");
    assert!(parse_and_validate_trace_with_key("code.rktrace", &edit_code, 1, Some(key)).is_err());

    let edit_phase = step0_signed.replace("\"phase\": \"mcp\"", "\"phase\": \"taint\"");
    assert!(parse_and_validate_trace_with_key("phase.rktrace", &edit_phase, 1, Some(key)).is_err());

    let mut dropped_val = parse_json("drop.rktrace", &multi_signed, ERR_REPLAY)
        .expect("parse multi")
        .0;
    if let JsonVal::Object(ref mut m) = dropped_val {
        if let Some((JsonVal::Array(mut arr), sp)) = m.get("events").cloned() {
            arr.pop();
            m.insert("events".to_string(), (JsonVal::Array(arr), sp));
        }
    }
    let dropped_json = riksu::json::pretty_json(&dropped_val);
    let drop_errs =
        parse_and_validate_trace_with_key("drop.rktrace", &dropped_json, 1, Some(key))
            .expect_err("dropping refusal event must fail E007");
    assert!(drop_errs.iter().any(|d| d.code == ERR_REPLAY));

    // 5. Re-sealed structural invariant violations MUST fail closed with E007
    // 5a. Extra unknown key on refusal event
    let extra_key_raw = step0_raw.replace(
        "\"phase\": \"mcp\",",
        "\"phase\": \"mcp\",\n      \"extra\": \"nope\",",
    );
    let extra_key_sealed = seal_trace_json(&extra_key_raw, None).expect("seal extra key");
    let extra_err = parse_and_validate_trace("extra.rktrace", &extra_key_sealed, 1)
        .expect_err("unknown refusal key must fail E007");
    assert!(extra_err.iter().any(|d| d.code == ERR_REPLAY));

    // 5b. outcome: "completed" with refusal event
    let completed_with_refusal =
        seal_trace_json(&step0_raw.replace("\"refused\"", "\"completed\""), None)
            .expect("seal completed with refusal");
    assert!(parse_and_validate_trace("comp_ref.rktrace", &completed_with_refusal, 1).is_err());

    // 5c. outcome: "refused" with empty events
    let refused_empty = seal_trace_json(
        r#"{"traceVersion":1,"agentName":"A","model":"fast","outcome":"refused","events":[]}"#,
        None,
    )
    .expect("seal refused empty");
    assert!(parse_and_validate_trace("ref_empty.rktrace", &refused_empty, 1).is_err());

    // 5d. Event after refusal
    let after_refusal_raw = r#"{
  "traceVersion": 1,
  "agentName": "A",
  "model": "fast",
  "outcome": "refused",
  "events": [
    {
      "type": "refusal",
      "code": "BUDGET_COST_EXCEEDED",
      "phase": "budget",
      "reason": "over budget",
      "timestamp": "2026-12-21T23:02:00.000Z"
    },
    { "step": 1, "kind": "llm", "costUsd": 0.0 }
  ]
}"#;
    let after_refusal_sealed = seal_trace_json(after_refusal_raw, None).expect("seal after refusal");
    assert!(parse_and_validate_trace("after.rktrace", &after_refusal_sealed, 1).is_err());

    // 5e. Duplicate refusal events
    let dup_refusal_raw = r#"{
  "traceVersion": 1,
  "agentName": "A",
  "model": "fast",
  "outcome": "refused",
  "events": [
    {
      "type": "refusal",
      "code": "BUDGET_COST_EXCEEDED",
      "phase": "budget",
      "reason": "first",
      "timestamp": "2026-12-21T23:02:00.000Z"
    },
    {
      "type": "refusal",
      "code": "BUDGET_STEPS_EXCEEDED",
      "phase": "budget",
      "reason": "second",
      "timestamp": "2026-12-21T23:02:01.000Z"
    }
  ]
}"#;
    let dup_refusal_sealed = seal_trace_json(dup_refusal_raw, None).expect("seal dup refusal");
    assert!(parse_and_validate_trace("dup_ref.rktrace", &dup_refusal_sealed, 1).is_err());

    // 5f. Invalid phase enum
    let bad_phase_raw = step0_raw.replace("\"phase\": \"mcp\"", "\"phase\": \"bogus\"");
    let bad_phase_sealed = seal_trace_json(&bad_phase_raw, None).expect("seal bad phase");
    assert!(parse_and_validate_trace("bad_phase.rktrace", &bad_phase_sealed, 1).is_err());

    // 5g. UTF-16 length parity: 257 emoji chars = 257 scalar chars BUT 514 UTF-16 units (> 512) -> rejected!
    let emoji_514 = "😀".repeat(257);
    let emoji_512 = "😀".repeat(256);
    assert_eq!(emoji_514.encode_utf16().count(), 514);
    assert_eq!(emoji_512.encode_utf16().count(), 512);
    let emoji_over_sealed = seal_trace_json(
        &step0_raw.replace("MCP tool drifted from riksu.lock", &emoji_514),
        None,
    )
    .expect("seal emoji 514");
    assert!(
        parse_and_validate_trace("emoji_over.rktrace", &emoji_over_sealed, 1).is_err(),
        "514 UTF-16 units (257 emoji) must fail closed"
    );
    let emoji_ok_sealed = seal_trace_json(
        &step0_raw.replace("MCP tool drifted from riksu.lock", &emoji_512),
        None,
    )
    .expect("seal emoji 512");
    assert!(
        parse_and_validate_trace("emoji_ok.rktrace", &emoji_ok_sealed, 1).is_ok(),
        "512 UTF-16 units (256 emoji) must pass"
    );

    // 5h. code > 128 UTF-16 units and tool > 256 UTF-16 units rejected
    let code_over_sealed = seal_trace_json(
        &step0_raw.replace("MCP_LOCKFILE_MISMATCH", &"C".repeat(129)),
        None,
    )
    .expect("seal code over");
    assert!(parse_and_validate_trace("code_over.rktrace", &code_over_sealed, 1).is_err());

    let tool_over_sealed = seal_trace_json(
        &step0_raw.replace("get_invoice", &"t".repeat(257)),
        None,
    )
    .expect("seal tool over");
    assert!(parse_and_validate_trace("tool_over.rktrace", &tool_over_sealed, 1).is_err());

    // 5i. Omitted outcome with refusal event rejected
    let omitted_outcome_raw = step0_raw.replace("  \"outcome\": \"refused\",\n", "");
    let omitted_outcome_sealed =
        seal_trace_json(&omitted_outcome_raw, None).expect("seal omitted outcome");
    assert!(parse_and_validate_trace("omit_out.rktrace", &omitted_outcome_sealed, 1).is_err());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn v021_redteam_hardening_regressions() {
    // High #4: MAX_RECURSION_DEPTH lowered to 64 so deeply nested lists, interpolations,
    // and parens return clean E002 well before Windows debug 1 MiB stack limit.
    let deep_cases = [
        format!(
            "agent D(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(x:{}string{})->int{{return 0}}}}",
            "List<".repeat(70),
            ">".repeat(70)
        ),
        format!(
            "agent D(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(x:{}string{})->int{{return 0}}}}",
            "List<".repeat(200),
            ">".repeat(200)
        ),
        format!(
            "agent D(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->string{{return {}x{}}}}}",
            "\"{".repeat(70).replace('x', ""),
            "}\"".repeat(70)
        ),
        format!(
            "agent D(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->int{{return {}1{}}}}}",
            "(".repeat(70),
            ")".repeat(70)
        ),
    ];
    for (idx, src) in deep_cases.iter().enumerate() {
        let errs = compile_source("deep_v021.rk", src)
            .expect_err(&format!("v021 depth case {} must fail cleanly with E002", idx));
        assert!(
            errs.iter().any(|d| d.code == "E002"),
            "v021 depth case {} expected E002, got {:?}",
            idx,
            errs
        );
    }

    // Properly nested 70-level string interpolation (separate check to ensure valid syntax inside braces)
    let mut interp_src = String::from("\"a\"");
    for _ in 0..70 {
        interp_src = format!("\"x{{{}}}\"", interp_src);
    }
    let deep_interp_prog = format!(
        "agent DI(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->string{{return {}}}}}",
        interp_src
    );
    let interp_errs =
        compile_source("deep_interp_v021.rk", &deep_interp_prog).expect_err("deep interp must fail");
    assert!(
        interp_errs.iter().any(|d| d.code == "E002"),
        "deep interp expected E002, got {:?}",
        interp_errs
    );

    // Moderate nesting (10 levels) still compiles cleanly.
    let moderate_list = format!(
        "agent M(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r(x:{}string{})->int{{return 0}}}}",
        "List<".repeat(10),
        ">".repeat(10)
    );
    assert!(compile_source("mod_list.rk", &moderate_list).is_ok());

    let moderate_parens = format!(
        "agent MP(model:\"fast\"){{uses[] budget max_cost:0.1,max_steps:1 fn r()->int{{return {}1{}}}}}",
        "(".repeat(10),
        ")".repeat(10)
    );
    assert!(compile_source("mod_parens.rk", &moderate_parens).is_ok());

    // Medium #5: Embedded U+0000 NUL bytes in single-quoted and triple-quoted strings rejected with E001.
    let single_nul = "agent N(model:\"fast\"){uses[] budget max_cost:0.1,max_steps:1 fn r()->string{return \"a\0b\"}}";
    let triple_nul = "agent N(model:\"fast\"){uses[] budget max_cost:0.1,max_steps:1 fn r()->string{return \"\"\"a\0b\"\"\"}}";
    for (label, src) in [("single", single_nul), ("triple", triple_nul)] {
        let errs = compile_source("nul.rk", src)
            .expect_err(&format!("{} string with NUL must fail with E001", label));
        assert!(
            errs.iter().any(|d| d.code == "E001"),
            "{} string with NUL expected E001, got {:?}",
            label,
            errs
        );
    }

    // Medium #1: Rust json.rs & replay.rs reject __proto__, constructor, prototype (incl. Unicode-escaped).
    for (label, payload) in [
        ("proto", r#"{"__proto__":{"polluted":true}}"#),
        ("constructor", r#"{"constructor":{"prototype":{"x":1}}}"#),
        ("prototype", r#"{"nested":{"prototype":{}}}"#),
        ("escaped_proto", r#"{"\u005f\u005fproto__":{"polluted":true}}"#),
    ] {
        let err = riksu::json::parse_json("proto.json", payload, "E007")
            .expect_err(&format!("json.rs must reject {} key", label));
        assert_eq!(err.code, "E007", "case {} expected E007", label);
        assert!(
            err.message.contains("forbidden prototype-pollution key"),
            "case {} unexpected message: {}",
            label,
            err.message
        );
    }

    let proto_trace = r#"{"traceVersion":1,"agentName":"A","model":"fast","__proto__":{"x":1},"events":[]}"#;
    let trace_err = riksu::replay::parse_and_validate_trace("proto.rktrace", proto_trace, 1)
        .expect_err("replay.rs must reject __proto__ key in .rktrace");
    assert!(
        trace_err.iter().any(|d| d.code == "E007"),
        "expected E007 for __proto__ in .rktrace, got {:?}",
        trace_err
    );
}

#[test]
fn f1_law5_blocks_secret_oracle_implicit_flow_and_propagates_secret_flag() {
    let cases = [
        (
            "eq_direct",
            r#"
agent OracleEq(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(tok: Secret<string>) -> string {
        if tok == "admin" {
            return "yes"
        }
        return "no"
    }
}
"#,
        ),
        (
            "unary_not_bool",
            r#"
agent OracleNot(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(flag: Secret<bool>) -> string {
        if !flag {
            return "no"
        }
        return "yes"
    }
}
"#,
        ),
        (
            "and_via_let",
            r#"
agent OracleAnd(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(a: Secret<bool>, b: bool) -> string {
        let cond = a && b
        if cond {
            return "yes"
        }
        return "no"
    }
}
"#,
        ),
        (
            "or_direct",
            r#"
agent OracleOr(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(a: bool, b: Secret<bool>) -> string {
        if a || b {
            return "yes"
        }
        return "no"
    }
}
"#,
        ),
        (
            "neq_direct",
            r#"
agent OracleNeq(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(tok: Secret<string>) -> string {
        if tok != "x" {
            return "diff"
        }
        return "same"
    }
}
"#,
        ),
        (
            "lt_direct",
            r#"
agent OracleLt(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(n: Secret<int>) -> string {
        if n < 5 {
            return "low"
        }
        return "high"
    }
}
"#,
        ),
        (
            "lte_direct",
            r#"
agent OracleLte(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(n: Secret<int>) -> string {
        if n <= 5 {
            return "low"
        }
        return "high"
    }
}
"#,
        ),
        (
            "gt_direct",
            r#"
agent OracleGt(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(n: Secret<int>) -> string {
        if n > 5 {
            return "high"
        }
        return "low"
    }
}
"#,
        ),
        (
            "gte_direct",
            r#"
agent OracleGte(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(n: Secret<int>) -> string {
        if n >= 5 {
            return "high"
        }
        return "low"
    }
}
"#,
        ),
        (
            "schema_secret_field",
            r#"
schema Creds {
    api_key: Secret<string>
}
agent OracleSchema(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(creds: Creds) -> string {
        if creds.api_key == "x" {
            return "hit"
        }
        return "miss"
    }
}
"#,
        ),
    ];

    for (label, src) in cases {
        let errs = compile_source(&format!("f1_{}.rk", label), src)
            .expect_err(&format!("case {} must fail Law 5 implicit-flow check", label));
        assert!(
            errs.iter().any(|d| d.code == ERR_LAW5_SECRET_LOG),
            "case {} expected {} (E502), got {:?}",
            label,
            ERR_LAW5_SECRET_LOG,
            errs
        );
    }

    // Taint-graph inspection records a blocked_edge for secret if conditions.
    let inspect_src = r#"
agent OracleGraph(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(tok: Secret<string>) -> string {
        if tok == "admin" {
            return "yes"
        }
        return "no"
    }
}
"#;
    let tokens = riksu::lexer::lex("f1_graph.rk", inspect_src).expect("lex failed");
    let program = riksu::parser::parse("f1_graph.rk", tokens).expect("parse failed");
    let report = riksu::checker::inspect_taint_graph("f1_graph.rk", program);
    assert!(!report.ok);
    assert!(
        report
            .edges
            .iter()
            .any(|e| e.kind == "blocked_edge" && e.diagnostic_code.as_deref() == Some(ERR_LAW5_SECRET_LOG)),
        "expected blocked_edge with {} in taint graph, got {:?}",
        ERR_LAW5_SECRET_LOG,
        report.edges
    );

    // Negative control: branching on a non-secret condition in a method that also holds a Secret<string> param succeeds.
    let ok_src = r#"
agent OracleOk(model: "fast") {
    uses []
    budget max_cost: 0.5, max_steps: 2
    fn check(tok: Secret<string>, public_flag: bool) -> string {
        if public_flag {
            return "on"
        }
        return "off"
    }
}
"#;
    compile_source("f1_ok.rk", ok_src)
        .expect("non-secret if condition alongside unused Secret parameter must compile cleanly");
}

#[test]
fn f5_f6_json_parser_enforces_strict_rfc8259_numbers_and_whitespace() {
    // F5: Reject non-RFC-8259 numbers
    for bad in [
        "01", "-01", "00", "1.", "1.e5", "1e", "1e+", "1e-", "+1", ".5", "1.2.3", "1e999",
    ] {
        let err = riksu::json::parse_json("f5.json", bad, "E007")
            .expect_err(&format!("parse_json must reject non-RFC-8259 number `{}`", bad));
        assert_eq!(err.code, "E007", "bad number `{}` expected E007", bad);
    }

    // F5: Accept valid RFC 8259 numbers
    for good in ["0", "-0", "0.5", "-0.5", "0e0", "42", "-12.34e+5", "1E-10"] {
        riksu::json::parse_json("f5.json", good, "E007")
            .unwrap_or_else(|e| panic!("parse_json must accept valid RFC 8259 number `{}`: {}", good, e));
    }

    // F6: Reject non-RFC-8259 whitespace (leading, internal, trailing)
    for (name, ws) in [
        ("NBSP", "\u{00A0}"),
        ("LS", "\u{2028}"),
        ("PS", "\u{2029}"),
        ("VT", "\u{000B}"),
        ("FF", "\u{000C}"),
    ] {
        for (pos, sample) in [
            ("leading", format!("{}1", ws)),
            ("internal", format!("{{\"a\":{}1}}", ws)),
            ("trailing", format!("1{}", ws)),
        ] {
            let err = riksu::json::parse_json("f6.json", &sample, "E007").expect_err(&format!(
                "parse_json must reject {} {} whitespace",
                pos, name
            ));
            assert_eq!(err.code, "E007", "{} {} expected E007", pos, name);
        }
    }

    // F6: Accept valid RFC 8259 whitespace (' ', '\t', '\n', '\r')
    riksu::json::parse_json("f6.json", " \t\n\r{\r\n\t\"a\" : 1\t}\n\r ", "E007")
        .expect("parse_json must accept RFC 8259 whitespace");
}

#[test]
fn v022_stress_return_type_mismatch_rejected() {
    let invalid_cases = [
        (
            "string_for_int",
            r#"agent A(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run() -> int { return "not-an-int" } }"#,
        ),
        (
            "int_for_bool",
            r#"agent A(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run() -> bool { return 42 } }"#,
        ),
        (
            "wrong_schema",
            r#"schema A { x: int } schema B { y: string } agent Ag(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run(b: B) -> A { return b } }"#,
        ),
        (
            "void_return_for_int",
            r#"agent A(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run() -> int { return } }"#,
        ),
    ];

    for (label, src) in invalid_cases {
        let errs = compile_source(&format!("ret_{}.rk", label), src)
            .expect_err(&format!("case {} must fail return type check with E004", label));
        assert!(
            errs.iter().any(|d| d.code == "E004"),
            "case {} expected E004, got {:?}",
            label,
            errs
        );
    }

    let valid_cases = [
        (
            "untrusted_string_return",
            r#"agent A(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run(u: Untrusted<string>) -> string { return u } }"#,
        ),
        (
            "int_widened_to_float",
            r#"agent A(model: "fast") { uses [] budget max_cost: 0.2, max_steps: 2 fn run() -> float { return 1 } }"#,
        ),
    ];

    for (label, src) in valid_cases {
        compile_source(&format!("ret_ok_{}.rk", label), src)
            .unwrap_or_else(|e| panic!("valid case {} unexpectedly failed: {:?}", label, e));
    }
}

#[cfg(windows)]
fn create_dir_junction(link_path: &Path, target_path: &Path) -> bool {
    let status = std::process::Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            &link_path.to_string_lossy(),
            &target_path.to_string_lossy(),
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    matches!(status, Ok(st) if st.success())
}

#[test]
fn v022_init_ts_security_guardrails() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let root = std::env::temp_dir().join(format!("riksu_v022_init_ts_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let ws = root.join("ws");
    let ext = root.join("external");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&ext).expect("create external");

    // 1. Fresh `riksu init --ts` writes 2 clean, erasable, LF-only files with zero hardcoded secrets
    let target = ws.join("app");
    let ok_out = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["init", "--ts", "--dir", "app"])
        .output()
        .expect("run riksu init --ts");
    assert!(
        ok_out.status.success(),
        "init --ts must succeed: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let policy_path = target.join("riksu.policy.ts");
    let verify_path = target.join("riksu.verify.ts");
    assert!(policy_path.is_file());
    assert!(verify_path.is_file());
    let entries: Vec<String> = fs::read_dir(&target)
        .expect("read target dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(entries.len(), 2, "must scaffold exactly 2 files, got {:?}", entries);

    let policy_src = fs::read_to_string(&policy_path).expect("read policy");
    let verify_src = fs::read_to_string(&verify_path).expect("read verify");
    assert!(!policy_src.contains('\r'), "policy must use LF line endings");
    assert!(!verify_src.contains('\r'), "verify must use LF line endings");
    assert!(policy_src.contains("maxCost: 0.05, maxSteps: 5"));
    assert!(policy_src.contains("r.untrusted("));
    assert!(policy_src.contains("r.secret("));
    assert!(!policy_src.contains("enum "), "must use strictly erasable TS syntax");
    assert!(!verify_src.contains("enum "), "must use strictly erasable TS syntax");
    assert!(verify_src.contains("process.env.RIKSU_TRACE_KEY"));
    assert!(verify_src.contains("randomBytes(32)"));
    assert!(!verify_src.to_ascii_lowercase().contains("dev-secret"));
    assert!(!verify_src.contains("sk-"));
    assert!(verify_src.contains("buildProgram("));
    assert!(verify_src.contains("--require-policy-pin"));
    let stdout_txt = String::from_utf8_lossy(&ok_out.stdout);
    assert!(stdout_txt.contains("riksu.policy.ts"));
    assert!(stdout_txt.contains("riksu.verify.ts"));
    assert!(stdout_txt.contains("npx tsx riksu.verify.ts"));

    // 2. Atomic pre-flight conflict refusal: if only verify file exists, policy file MUST NOT be written
    let conflict_dir = ws.join("conflict");
    fs::create_dir_all(&conflict_dir).expect("create conflict dir");
    let sentinel = "// preserve existing verify\n";
    fs::write(conflict_dir.join("riksu.verify.ts"), sentinel).expect("write sentinel");
    let conflict_out = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["init", "--ts", "--dir", "conflict"])
        .output()
        .expect("run init --ts conflict");
    assert!(!conflict_out.status.success(), "must refuse overwrite without --force");
    let conflict_err = String::from_utf8_lossy(&conflict_out.stderr);
    assert!(conflict_err.contains("riksu.verify.ts"), "must list conflict: {}", conflict_err);
    assert!(
        !conflict_dir.join("riksu.policy.ts").exists(),
        "pre-flight failure must write nothing"
    );
    assert_eq!(
        fs::read_to_string(conflict_dir.join("riksu.verify.ts")).expect("read sentinel"),
        sentinel
    );

    // --force succeeds strictly on regular files inside confined dir
    let force_out = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["init", "--ts", "--dir", "conflict", "--force"])
        .output()
        .expect("run init --ts --force conflict");
    assert!(
        force_out.status.success(),
        "init --ts --force must overwrite regular file: {}",
        String::from_utf8_lossy(&force_out.stderr)
    );
    assert!(conflict_dir.join("riksu.policy.ts").is_file());
    assert_ne!(
        fs::read_to_string(conflict_dir.join("riksu.verify.ts")).expect("read overwritten"),
        sentinel
    );

    // 3. Path traversal, reserved Windows device names, ADS, and UNC rejected BOTH with and without --force
    for bad in [
        "../escape",
        "sub/../../escape",
        "CON",
        "sub/nul",
        "COM1",
        "LPT9",
        "sub/aux.dir",
        "dir:stream",
        "\\\\evil-server\\share\\proj",
    ] {
        for with_force in [false, true] {
            let mut cmd = std::process::Command::new(riksu_bin);
            cmd.current_dir(&ws).args(["init", "--ts", "--dir", bad]);
            if with_force {
                cmd.arg("--force");
            }
            let res = cmd.output().expect("run bad init --ts");
            assert!(
                !res.status.success(),
                "init --ts --dir `{}` (force={}) must fail closed",
                bad,
                with_force
            );
            let err_txt = String::from_utf8_lossy(&res.stderr);
            assert!(
                err_txt.contains("E014"),
                "expected E014 for `{}` (force={}), got: {}",
                bad,
                with_force,
                err_txt
            );
        }
    }
    assert!(!root.join("escape").exists());

    // 4. Directory junction (Windows) or directory symlink (Unix/Windows) target & intermediate dir
    // MUST be refused BOTH without AND WITH --force!
    let dir_link = ws.join("dir_link");
    #[cfg(windows)]
    let dir_link_ok = create_dir_junction(&dir_link, &ext);
    #[cfg(unix)]
    let dir_link_ok = std::os::unix::fs::symlink(&ext, &dir_link).is_ok();

    assert!(dir_link_ok, "expected OS junction/dir-symlink creation to succeed for test");

    for rel_target in ["dir_link", "dir_link/nested"] {
        for with_force in [false, true] {
            let mut cmd = std::process::Command::new(riksu_bin);
            cmd.current_dir(&ws).args(["init", "--ts", "--dir", rel_target]);
            if with_force {
                cmd.arg("--force");
            }
            let res = cmd.output().expect("run init --ts on junction/symlink");
            assert!(
                !res.status.success(),
                "init --ts --dir `{}` (force={}) MUST refuse junction/symlink",
                rel_target,
                with_force
            );
            let err_txt = String::from_utf8_lossy(&res.stderr);
            assert!(
                err_txt.contains("E014"),
                "expected E014 for junction/symlink `{}` (force={}), got: {}",
                rel_target,
                with_force,
                err_txt
            );
        }
    }
    assert!(
        fs::read_dir(&ext).expect("read ext dir").next().is_none(),
        "external target directory must remain completely empty"
    );

    // 5. Leaf file symlink refusal BOTH without AND WITH --force (when OS permits file symlinks)
    let leaf_dir = ws.join("leaf_sym");
    fs::create_dir_all(&leaf_dir).expect("create leaf_dir");
    let ext_secret = ext.join("victim.ts");
    fs::write(&ext_secret, "KEEP_INTACT").expect("write victim");
    let leaf_link = leaf_dir.join("riksu.policy.ts");
    #[cfg(unix)]
    let leaf_sym_ok = std::os::unix::fs::symlink(&ext_secret, &leaf_link).is_ok();
    #[cfg(windows)]
    let leaf_sym_ok = match std::os::windows::fs::symlink_file(&ext_secret, &leaf_link) {
        Ok(()) => true,
        Err(e) if e.raw_os_error() == Some(1314) => false,
        Err(e) => panic!("unexpected leaf symlink error: {}", e),
    };
    if leaf_sym_ok {
        for with_force in [false, true] {
            let mut cmd = std::process::Command::new(riksu_bin);
            cmd.current_dir(&ws).args(["init", "--ts", "--dir", "leaf_sym"]);
            if with_force {
                cmd.arg("--force");
            }
            let res = cmd.output().expect("run init --ts on leaf symlink");
            assert!(
                !res.status.success(),
                "init --ts MUST refuse leaf symlink (force={})",
                with_force
            );
            assert_eq!(
                fs::read_to_string(&ext_secret).expect("read victim"),
                "KEEP_INTACT"
            );
            assert!(
                fs::symlink_metadata(&leaf_link)
                    .expect("lstat leaf")
                    .file_type()
                    .is_symlink(),
                "leaf symlink must not be replaced even with --force"
            );
        }
    }

    // 6. Positional [dir] + --dir rejected
    let both_dirs = std::process::Command::new(riksu_bin)
        .current_dir(&ws)
        .args(["init", "--ts", "a", "--dir", "b"])
        .output()
        .expect("run init --ts both dirs");
    assert!(!both_dirs.status.success());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn v022_trace_source_sha256_pinning_and_verify_flags() {
    let riksu_bin = env!("CARGO_BIN_EXE_riksu");
    let root = std::env::temp_dir().join(format!("riksu_v022_pin_{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("create root");

    let policy_a = root.join("policy_a.rk");
    let policy_b = root.join("policy_b.rk");
    let src_a = "agent Alpha(model: \"fast\") { uses [] budget max_cost: 0.05, max_steps: 4 fn ping() -> string { return \"a\" } }\n";
    let src_b = "agent Beta(model: \"fast\") { uses [] budget max_cost: 5.00, max_steps: 50 fn ping() -> string { return \"b\" } }\n";
    fs::write(&policy_a, src_a).expect("write policy_a");
    fs::write(&policy_b, src_b).expect("write policy_b");

    let sha_a = riksu::sha256::sha256_hex(src_a.as_bytes());
    let sha_b = riksu::sha256::sha256_hex(src_b.as_bytes());
    assert_ne!(sha_a, sha_b);

    // Build both policies with --attest
    let out_a = root.join("out_a");
    let out_b = root.join("out_b");
    for (p, o) in [(&policy_a, &out_a), (&policy_b, &out_b)] {
        let b = std::process::Command::new(riksu_bin)
            .args([
                "build",
                &p.to_string_lossy(),
                "--out-dir",
                &o.to_string_lossy(),
                "--attest",
                "--allow-outside-workspace",
            ])
            .output()
            .expect("build with attest");
        assert!(b.status.success(), "{}", String::from_utf8_lossy(&b.stderr));
    }
    let attest_a = out_a.join("policy_a.attest.json");
    let attest_b = out_b.join("policy_b.attest.json");

    // Seal pinned v0.2.2 trace bound to policy A
    let key = b"pin-test-hmac-key-v022";
    let pinned_raw = format!(
        r#"{{
  "traceVersion": 1,
  "agentName": "Alpha",
  "model": "fast",
  "recordedAt": "2026-12-26T12:00:00.000Z",
  "sourceSha256": "{}",
  "outcome": "completed",
  "events": [
    {{ "step": 1, "kind": "llm", "costUsd": 0.001 }}
  ]
}}"#,
        sha_a
    );
    let pinned_signed = seal_trace_json(&pinned_raw, Some(("env:PIN_KEY", key))).expect("seal pinned");
    let pinned_path = root.join("pinned.rktrace");
    fs::write(&pinned_path, &pinned_signed).expect("write pinned trace");

    // Happy path: `riksu verify` with --attest, --expected-source-sha256, --require-policy-pin, --signing-key
    let ok_ver = std::process::Command::new(riksu_bin)
        .args([
            "verify",
            &pinned_path.to_string_lossy(),
            "--attest",
            &attest_a.to_string_lossy(),
            "--expected-source-sha256",
            &sha_a,
            "--require-policy-pin",
            "--signing-key",
            "PIN_KEY",
        ])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify pinned trace");
    assert!(ok_ver.status.success(), "{}", String::from_utf8_lossy(&ok_ver.stderr));
    let ok_stdout = String::from_utf8_lossy(&ok_ver.stdout);
    assert!(ok_stdout.contains("policyPinned=true"), "got: {}", ok_stdout);
    assert!(ok_stdout.contains(&sha_a), "got: {}", ok_stdout);

    // Mutated sourceSha256 -> E007
    let mutated = pinned_signed.replace(&sha_a, &sha_b);
    let mutated_path = root.join("mutated.rktrace");
    fs::write(&mutated_path, &mutated).expect("write mutated");
    let mut_res = std::process::Command::new(riksu_bin)
        .args(["verify", &mutated_path.to_string_lossy(), "--signing-key", "PIN_KEY"])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify mutated");
    assert!(!mut_res.status.success());
    assert!(String::from_utf8_lossy(&mut_res.stderr).contains("E007"));

    // Stripped sourceSha256 from v0.2.2 trace -> E007 (domain separation breaks both eventSha256 & root)
    let stripped = pinned_signed.replace(&format!("  \"sourceSha256\": \"{}\",\n", sha_a), "");
    assert!(!stripped.contains("sourceSha256"));
    let stripped_path = root.join("stripped.rktrace");
    fs::write(&stripped_path, &stripped).expect("write stripped");
    let strip_res = std::process::Command::new(riksu_bin)
        .args(["verify", &stripped_path.to_string_lossy()])
        .output()
        .expect("verify stripped");
    assert!(!strip_res.status.success());
    assert!(String::from_utf8_lossy(&strip_res.stderr).contains("E007"));

    // Malformed sourceSha256 values -> E007
    let upper_hex = sha_a.to_ascii_uppercase();
    let short_hex = &sha_a[..63];
    for (idx, bad_val) in [
        "\"\"".to_string(),
        format!("\"{}\"", upper_hex),
        format!("\"{}\"", short_hex),
        format!("\"{}\"", "g".repeat(64)),
        "null".to_string(),
    ]
    .iter()
    .enumerate()
    {
        let bad_json = pinned_raw.replace(&format!("\"{}\"", sha_a), bad_val);
        let bad_path = root.join(format!("bad_{}.rktrace", idx));
        fs::write(&bad_path, &bad_json).expect("write bad trace");
        let res = std::process::Command::new(riksu_bin)
            .args(["verify", &bad_path.to_string_lossy()])
            .output()
            .expect("verify malformed sourceSha256");
        assert!(!res.status.success(), "malformed case {} must fail", idx);
        assert!(String::from_utf8_lossy(&res.stderr).contains("E007"));
    }

    // Policy-swap: wrong --expected-source-sha256 -> E007
    let wrong_exp = std::process::Command::new(riksu_bin)
        .args([
            "verify",
            &pinned_path.to_string_lossy(),
            "--expected-source-sha256",
            &sha_b,
            "--signing-key",
            "PIN_KEY",
        ])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify wrong expected");
    assert!(!wrong_exp.status.success());
    assert!(String::from_utf8_lossy(&wrong_exp.stderr).contains("E007"));

    // Policy-swap: wrong --attest -> E007
    let wrong_att = std::process::Command::new(riksu_bin)
        .args([
            "verify",
            &pinned_path.to_string_lossy(),
            "--attest",
            &attest_b.to_string_lossy(),
            "--signing-key",
            "PIN_KEY",
        ])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify wrong attest");
    assert!(!wrong_att.status.success());
    assert!(String::from_utf8_lossy(&wrong_att.stderr).contains("E007"));

    // Legacy v0.2.1 unpinned trace: passes in default mode with policyPinned=false, fails under --require-policy-pin
    let legacy_raw = r#"{
  "traceVersion": 1,
  "agentName": "Legacy",
  "model": "fast",
  "recordedAt": "2026-12-22T12:00:00.000Z",
  "outcome": "completed",
  "events": [
    { "step": 1, "kind": "llm", "costUsd": 0.001 }
  ]
}"#;
    let legacy_signed = seal_trace_json(legacy_raw, Some(("env:PIN_KEY", key))).expect("seal legacy");
    let legacy_path = root.join("legacy.rktrace");
    fs::write(&legacy_path, &legacy_signed).expect("write legacy");

    let leg_ok = std::process::Command::new(riksu_bin)
        .args(["verify", &legacy_path.to_string_lossy(), "--signing-key", "PIN_KEY"])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify legacy default");
    assert!(leg_ok.status.success(), "{}", String::from_utf8_lossy(&leg_ok.stderr));
    let leg_stdout = String::from_utf8_lossy(&leg_ok.stdout);
    assert!(leg_stdout.contains("policyPinned=false"), "got: {}", leg_stdout);
    assert!(leg_stdout.contains("legacy-unpinned"), "got: {}", leg_stdout);

    let leg_req = std::process::Command::new(riksu_bin)
        .args([
            "verify",
            &legacy_path.to_string_lossy(),
            "--require-policy-pin",
            "--signing-key",
            "PIN_KEY",
        ])
        .env("PIN_KEY", std::str::from_utf8(key).expect("utf8"))
        .output()
        .expect("verify legacy require pin");
    assert!(!leg_req.status.success(), "legacy unpinned trace must fail under --require-policy-pin");
    assert!(String::from_utf8_lossy(&leg_req.stderr).contains("E007"));

    // Generated TS & manifest emit sourceSha256
    let compiled_a = compile_source("policy_a.rk", src_a).expect("compile policy_a");
    assert!(compiled_a.typescript.contains(&format!("RIKSU_SOURCE_SHA256 = \"{}\"", sha_a)));
    assert!(compiled_a.typescript.contains(&format!("this.runtime.bindPolicySourceSha256(\"{}\")", sha_a)));
    assert!(compiled_a.manifest_json.contains(&format!("\"sourceSha256\": \"{}\"", sha_a)));

    let _ = fs::remove_dir_all(&root);
}
