use std::collections::BTreeMap;

use crate::checker::CheckedProgram;
use crate::codegen::typescript::json_quote;
use crate::parser::ast::{Item, TypeExpr};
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

struct LockedFnEntry {
    risk_tier: String,
    params: String,
    return_type: String,
    description: String,
    sha256: String,
    canonical: String,
}

struct LockedToolEntry {
    server_url: String,
    sha256: String,
    functions: BTreeMap<String, LockedFnEntry>,
}

pub fn generate_lockfile(checked: &CheckedProgram) -> String {
    let mut tools: BTreeMap<String, LockedToolEntry> = BTreeMap::new();

    for item in &checked.program.items {
        if let Item::Tool(tool) = item {
            let mut functions = BTreeMap::new();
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
                functions.insert(
                    f.name.clone(),
                    LockedFnEntry {
                        risk_tier: tier_str,
                        params: params_str,
                        return_type: ret_str,
                        description: desc,
                        sha256: fn_hash,
                        canonical,
                    },
                );
            }

            let mut tool_canonical = format!("v1|url={}|tool={}", tool.mcp_url, tool.name);
            for entry in functions.values() {
                tool_canonical.push('\n');
                tool_canonical.push_str(&entry.canonical);
            }
            let tool_hash = sha256_hex(tool_canonical.as_bytes());

            tools.insert(
                tool.name.clone(),
                LockedToolEntry {
                    server_url: tool.mcp_url.clone(),
                    sha256: tool_hash,
                    functions,
                },
            );
        }
    }

    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"lockfileVersion\": 1,\n");
    out.push_str(&format!("  \"source\": {},\n", json_quote(&checked.file)));
    out.push_str("  \"tools\": {\n");

    let tool_count = tools.len();
    for (t_idx, (tool_name, tool_entry)) in tools.iter().enumerate() {
        out.push_str(&format!("    {}: {{\n", json_quote(tool_name)));
        out.push_str(&format!(
            "      \"serverUrl\": {},\n",
            json_quote(&tool_entry.server_url)
        ));
        out.push_str(&format!(
            "      \"sha256\": {},\n",
            json_quote(&tool_entry.sha256)
        ));
        out.push_str("      \"functions\": {\n");

        let fn_count = tool_entry.functions.len();
        for (f_idx, (fn_name, fn_entry)) in tool_entry.functions.iter().enumerate() {
            out.push_str(&format!("        {}: {{\n", json_quote(fn_name)));
            out.push_str(&format!(
                "          \"riskTier\": {},\n",
                json_quote(&fn_entry.risk_tier)
            ));
            out.push_str(&format!(
                "          \"params\": {},\n",
                json_quote(&fn_entry.params)
            ));
            out.push_str(&format!(
                "          \"returnType\": {},\n",
                json_quote(&fn_entry.return_type)
            ));
            out.push_str(&format!(
                "          \"description\": {},\n",
                json_quote(&fn_entry.description)
            ));
            out.push_str(&format!(
                "          \"sha256\": {}\n",
                json_quote(&fn_entry.sha256)
            ));
            out.push_str("        }");
            if f_idx + 1 < fn_count {
                out.push(',');
            }
            out.push('\n');
        }

        out.push_str("      }\n");
        out.push_str("    }");
        if t_idx + 1 < tool_count {
            out.push(',');
        }
        out.push('\n');
    }

    out.push_str("  }\n");
    out.push_str("}\n");
    out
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
