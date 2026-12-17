use std::fs;
use std::path::{Path, PathBuf};

use riksu::replay::parse_and_validate_trace;
use riksu::{compile_source, lock_source};
use riksu::diagnostics::{
    ERR_LAW1_UNLISTED_TOOL, ERR_LAW2_INVALID_BUDGET, ERR_LAW2_MISSING_BUDGET,
    ERR_LAW3_UNGATED_DESTRUCTIVE, ERR_LAW4_UNTRUSTED_SINK, ERR_LAW5_SECRET_LOG,
    ERR_LAW5_SECRET_PROMPT, ERR_LAW5_SECRET_RETURN, ERR_LAW5_SECRET_TOOL,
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
    assert!(out.typescript.contains("sanitize(raw_comment)"));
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
