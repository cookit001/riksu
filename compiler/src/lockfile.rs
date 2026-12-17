use std::collections::{BTreeMap, BTreeSet};

use crate::checker::CheckedProgram;
use crate::json::{compute_mcp_spec_hash, pretty_json, JsonVal};
use crate::parser::ast::{Item, RiskTier, TypeExpr};
use crate::sha256::sha256_hex;

pub fn canonical_function_signature(
    server_url: &str,
    fn_name: &str,
    risk_tier: &str,
    params: &str,
    return_type: &str,
    description: &str,
) -> String {
    format!(
        "v1|url={}|fn={}|tier={}|params={}|ret={}|desc={}",
        server_url, fn_name, risk_tier, params, return_type, description
    )
}

fn format_type_expr(ty: &TypeExpr) -> String {
    match ty {
        TypeExpr::Named(name, _) => name.clone(),
        TypeExpr::Untrusted(inner, _) => format!("Untrusted<{}>", format_type_expr(inner)),
        TypeExpr::Secret(inner, _) => format!("Secret<{}>", format_type_expr(inner)),
        TypeExpr::List(inner, _) => format!("List<{}>", format_type_expr(inner)),
    }
}

fn type_expr_to_json_schema(
    ty: &TypeExpr,
    checked: &CheckedProgram,
    visited: &mut BTreeSet<String>,
) -> JsonVal {
    match ty {
        TypeExpr::Untrusted(inner, _) | TypeExpr::Secret(inner, _) => {
            type_expr_to_json_schema(inner, checked, visited)
        }
        TypeExpr::List(inner, _) => JsonVal::obj(vec![
            ("type", JsonVal::String("array".to_string())),
            ("items", type_expr_to_json_schema(inner, checked, visited)),
        ]),
        TypeExpr::Named(name, _) => match name.as_str() {
            "string" => JsonVal::obj(vec![("type", JsonVal::String("string".to_string()))]),
            "bool" => JsonVal::obj(vec![("type", JsonVal::String("boolean".to_string()))]),
            "int" => JsonVal::obj(vec![("type", JsonVal::String("integer".to_string()))]),
            "float" => JsonVal::obj(vec![("type", JsonVal::String("number".to_string()))]),
            other => {
                if !visited.contains(other) {
                    for item in &checked.program.items {
                        if let Item::Schema(schema) = item {
                            if schema.name == other {
                                visited.insert(other.to_string());
                                let mut prop_entries: Vec<(String, JsonVal)> = Vec::new();
                                let mut req_entries: Vec<JsonVal> = Vec::new();
                                for field in &schema.fields {
                                    prop_entries.push((
                                        field.name.clone(),
                                        type_expr_to_json_schema(&field.ty, checked, visited),
                                    ));
                                    req_entries.push(JsonVal::String(field.name.clone()));
                                }
                                visited.remove(other);
                                return JsonVal::obj(vec![
                                    ("type", JsonVal::String("object".to_string())),
                                    ("properties", JsonVal::obj(prop_entries)),
                                    ("required", JsonVal::arr(req_entries)),
                                ]);
                            }
                        }
                    }
                }
                JsonVal::obj(vec![("type", JsonVal::String("object".to_string()))])
            }
        },
    }
}

fn synthesize_input_schema(params: &[crate::parser::ast::Param], checked: &CheckedProgram) -> JsonVal {
    let mut prop_entries: Vec<(String, JsonVal)> = Vec::with_capacity(params.len());
    let mut req_entries: Vec<JsonVal> = Vec::with_capacity(params.len());
    let mut visited = BTreeSet::new();

    for p in params {
        prop_entries.push((
            p.name.clone(),
            type_expr_to_json_schema(&p.ty, checked, &mut visited),
        ));
        req_entries.push(JsonVal::String(p.name.clone()));
    }

    JsonVal::obj(vec![
        ("type", JsonVal::String("object".to_string())),
        ("properties", JsonVal::obj(prop_entries)),
        ("required", JsonVal::arr(req_entries)),
    ])
}

fn synthesize_annotations(tier: RiskTier) -> JsonVal {
    let (destructive_hint, read_only_hint) = match tier {
        RiskTier::Read => (false, true),
        RiskTier::Write => (false, false),
        RiskTier::Destructive => (true, false),
    };
    JsonVal::obj(vec![
        ("destructiveHint", JsonVal::Bool(destructive_hint)),
        ("readOnlyHint", JsonVal::Bool(read_only_hint)),
    ])
}

pub fn generate_lockfile(checked: &CheckedProgram) -> String {
    let mut tool_entries: Vec<(String, JsonVal)> = Vec::new();

    for item in &checked.program.items {
        if let Item::Tool(tool) = item {
            let mut fn_entries: Vec<(String, JsonVal)> = Vec::new();
            let mut canonical_list: BTreeMap<String, String> = BTreeMap::new();

            for f in &tool.functions {
                let params_str = f
                    .params
                    .iter()
                    .map(|p| format!("{}:{}", p.name, format_type_expr(&p.ty)))
                    .collect::<Vec<String>>()
                    .join(",");
                let ret_str = f
                    .return_type
                    .as_ref()
                    .map(format_type_expr)
                    .unwrap_or_else(|| "void".to_string());
                let tier_str = f.tier.as_str().to_string();
                let desc = String::new();
                let canonical = canonical_function_signature(
                    &tool.mcp_url,
                    &f.name,
                    &tier_str,
                    &params_str,
                    &ret_str,
                    &desc,
                );
                let fn_hash = sha256_hex(canonical.as_bytes());
                let input_schema = synthesize_input_schema(&f.params, checked);
                let annotations = synthesize_annotations(f.tier);
                let mcp_sha256 = compute_mcp_spec_hash(
                    &tool.mcp_url,
                    &f.name,
                    &desc,
                    &input_schema,
                    &annotations,
                );

                canonical_list.insert(f.name.clone(), canonical);
                fn_entries.push((
                    f.name.clone(),
                    JsonVal::obj(vec![
                        ("riskTier", JsonVal::String(tier_str)),
                        ("params", JsonVal::String(params_str)),
                        ("returnType", JsonVal::String(ret_str)),
                        ("description", JsonVal::String(desc)),
                        ("inputSchema", input_schema),
                        ("annotations", annotations),
                        ("sha256", JsonVal::String(fn_hash)),
                        ("mcpSha256", JsonVal::String(mcp_sha256)),
                    ]),
                ));
            }

            let mut tool_canonical = format!("v1|url={}|tool={}", tool.mcp_url, tool.name);
            for canonical in canonical_list.values() {
                tool_canonical.push('\n');
                tool_canonical.push_str(canonical);
            }
            let tool_hash = sha256_hex(tool_canonical.as_bytes());

            tool_entries.push((
                tool.name.clone(),
                JsonVal::obj(vec![
                    ("serverUrl", JsonVal::String(tool.mcp_url.clone())),
                    ("sha256", JsonVal::String(tool_hash)),
                    ("functions", JsonVal::obj(fn_entries)),
                ]),
            ));
        }
    }

    let root = JsonVal::obj(vec![
        ("lockfileVersion", JsonVal::Number(1.0)),
        ("source", JsonVal::String(checked.file.clone())),
        ("tools", JsonVal::obj(tool_entries)),
    ]);

    pretty_json(&root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_source;

    #[test]
    fn generates_deterministic_lockfile_and_detects_drift() {
        let src_a = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @destructive fn refund_charge(id: string) -> bool
    @read fn get_invoice(id: string) -> Invoice
}
"#;
        let src_b = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @destructive fn refund_charge(id: string) -> bool
}
"#;
        let src_drifted = r#"
tool stripe from mcp("https://mcp.stripe.com") {
    @read fn get_invoice(id: string) -> Invoice
    @write fn refund_charge(id: string) -> bool
}
"#;

        let checked_a = check_source("a.rk", src_a).expect("src_a should check");
        let checked_b = check_source("a.rk", src_b).expect("src_b should check");
        let checked_drift = check_source("a.rk", src_drifted).expect("src_drifted should check");

        let lock_a = generate_lockfile(&checked_a);
        let lock_b = generate_lockfile(&checked_b);
        let lock_drift = generate_lockfile(&checked_drift);

        assert_eq!(lock_a, lock_b);
        assert_ne!(lock_a, lock_drift);
        assert!(lock_a.contains("\"lockfileVersion\": 1"));
        assert!(lock_a.contains("\"riskTier\": \"destructive\""));
    }
}
