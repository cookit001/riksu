use crate::checker::CheckedProgram;
use crate::codegen::typescript::json_quote;
use crate::parser::ast::{AgentDecl, Expr, Item, TemplatePart, TypeExpr};

pub fn emit_manifest(checked: &CheckedProgram) -> String {
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str("  \"schemaVersion\": \"0.1\",\n");
    out.push_str(&format!(
        "  \"source\": {},\n",
        json_quote(&checked.file)
    ));

    // Agents
    let agents: Vec<&AgentDecl> = checked
        .program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Agent(a) => Some(a),
            _ => None,
        })
        .collect();

    out.push_str("  \"agents\": [\n");
    for (a_idx, agent) in agents.iter().enumerate() {
        let model = extract_model(agent);
        let (max_cost, max_steps) = match &agent.budget {
            Some(b) => (b.max_cost.unwrap_or(0.0), b.max_steps.unwrap_or(0)),
            None => (0.0, 0),
        };

        out.push_str("    {\n");
        out.push_str(&format!("      \"name\": {},\n", json_quote(&agent.name)));
        out.push_str(&format!("      \"model\": {},\n", json_quote(&model)));
        out.push_str("      \"modelRoute\": [");
        if let Some(route) = &agent.route {
            if !route.tiers.is_empty() {
                out.push('\n');
                for (r_idx, tier) in route.tiers.iter().enumerate() {
                    out.push_str(&format!(
                        "        {{ \"tier\": {}, \"model\": {} }}",
                        json_quote(&tier.tier),
                        json_quote(&tier.model)
                    ));
                    if r_idx + 1 < route.tiers.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                out.push_str("      ");
            }
        }
        out.push_str("],\n");
        out.push_str("      \"budget\": {\n");
        out.push_str(&format!("        \"max_cost\": {},\n", format_float(max_cost)));
        out.push_str(&format!("        \"max_steps\": {}\n", max_steps));
        out.push_str("      },\n");

        // Uses
        out.push_str("      \"uses\": [\n");
        if let Some(uses) = &agent.uses {
            for (u_idx, tool_ref) in uses.iter().enumerate() {
                let (mcp_url, risk_tier) = checked
                    .tools
                    .get(&tool_ref.tool)
                    .map(|info| {
                        let tier = info
                            .functions
                            .get(&tool_ref.function)
                            .map(|f| f.tier.as_str())
                            .unwrap_or("unknown");
                        (info.decl.mcp_url.as_str(), tier)
                    })
                    .unwrap_or(("", "unknown"));

                out.push_str("        {\n");
                out.push_str(&format!(
                    "          \"tool\": {},\n",
                    json_quote(&tool_ref.tool)
                ));
                out.push_str(&format!(
                    "          \"function\": {},\n",
                    json_quote(&tool_ref.function)
                ));
                out.push_str(&format!(
                    "          \"mcp_url\": {},\n",
                    json_quote(mcp_url)
                ));
                out.push_str(&format!(
                    "          \"risk_tier\": {}\n",
                    json_quote(risk_tier)
                ));
                out.push_str("        }");
                if u_idx + 1 < uses.len() {
                    out.push(',');
                }
                out.push('\n');
            }
        }
        out.push_str("      ],\n");

        // Methods
        out.push_str("      \"methods\": [\n");
        for (m_idx, method) in agent.methods.iter().enumerate() {
            out.push_str("        {\n");
            out.push_str(&format!(
                "          \"name\": {},\n",
                json_quote(&method.name)
            ));
            out.push_str("          \"params\": [\n");
            for (p_idx, p) in method.params.iter().enumerate() {
                out.push_str(&format!(
                    "            {{ \"name\": {}, \"type\": {}, \"untrusted\": {}, \"secret\": {} }}",
                    json_quote(&p.name),
                    json_quote(&format_type(&p.ty)),
                    has_untrusted(&p.ty),
                    has_secret(&p.ty, checked)
                ));
                if p_idx + 1 < method.params.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str("          ],\n");
            let ret_str = method
                .return_type
                .as_ref()
                .map(format_type)
                .unwrap_or_else(|| "void".to_string());
            out.push_str(&format!(
                "          \"return_type\": {}\n",
                json_quote(&ret_str)
            ));
            out.push_str("        }");
            if m_idx + 1 < agent.methods.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ]\n");

        out.push_str("    }");
        if a_idx + 1 < agents.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ],\n");

    // Schemas
    let schemas: Vec<_> = checked
        .program
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Schema(s) => Some(s),
            _ => None,
        })
        .collect();
    out.push_str("  \"schemas\": [\n");
    for (s_idx, schema) in schemas.iter().enumerate() {
        out.push_str("    {\n");
        out.push_str(&format!(
            "      \"name\": {},\n",
            json_quote(&schema.name)
        ));
        out.push_str("      \"fields\": [\n");
        for (f_idx, field) in schema.fields.iter().enumerate() {
            out.push_str(&format!(
                "        {{ \"name\": {}, \"type\": {} }}",
                json_quote(&field.name),
                json_quote(&format_type(&field.ty))
            ));
            if f_idx + 1 < schema.fields.len() {
                out.push(',');
            }
            out.push('\n');
        }
        out.push_str("      ]\n");
        out.push_str("    }");
        if s_idx + 1 < schemas.len() {
            out.push(',');
        }
        out.push('\n');
    }
    out.push_str("  ]\n");
    out.push_str("}\n");
    out
}

fn extract_model(agent: &AgentDecl) -> String {
    for arg in &agent.config {
        if arg.name == "model" {
            if let Expr::StringTemplate { parts, .. } = &arg.value {
                let mut s = String::new();
                for p in parts {
                    if let TemplatePart::Literal(t, _) = p {
                        s.push_str(t);
                    }
                }
                if !s.is_empty() {
                    return s;
                }
            }
        }
    }
    if let Some(route) = &agent.route {
        if let Some(first) = route.tiers.first() {
            if !first.model.is_empty() {
                return first.model.clone();
            }
        }
    }
    "default".to_string()
}

fn format_float(v: f64) -> String {
    if v.fract() == 0.0 {
        format!("{:.1}", v)
    } else {
        format!("{}", v)
    }
}

fn format_type(ty: &TypeExpr) -> String {
    match ty {
        TypeExpr::Named(n, _) => n.clone(),
        TypeExpr::Untrusted(inner, _) => format!("Untrusted<{}>", format_type(inner)),
        TypeExpr::Secret(inner, _) => format!("Secret<{}>", format_type(inner)),
        TypeExpr::List(inner, _) => format!("List<{}>", format_type(inner)),
    }
}

fn has_untrusted(ty: &TypeExpr) -> bool {
    match ty {
        TypeExpr::Untrusted(_, _) => true,
        TypeExpr::Secret(inner, _) | TypeExpr::List(inner, _) => has_untrusted(inner),
        TypeExpr::Named(_, _) => false,
    }
}

fn has_secret(ty: &TypeExpr, checked: &CheckedProgram) -> bool {
    match ty {
        TypeExpr::Secret(_, _) => true,
        TypeExpr::Untrusted(inner, _) | TypeExpr::List(inner, _) => has_secret(inner, checked),
        TypeExpr::Named(name, _) => checked
            .schemas
            .get(name)
            .map(|s| s.contains_secret)
            .unwrap_or(false),
    }
}
