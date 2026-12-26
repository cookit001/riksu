//! Seeded `.rk` policy generator and adversarial mutator for held-out compiler fuzzing.
//! Strictly zero external crates; exercises benign codegen, lexer, parser/DoS, Laws 1–5,
//! and semantic/route/ReDoS-regex rejection.

use crate::prng::Rng;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedKind {
    Valid,
    Invalid,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct FuzzCase {
    pub index: usize,
    pub label: String,
    pub bucket: &'static str,
    pub expected: ExpectedKind,
    pub expected_law: Option<u8>,
    pub source: String,
}

const VALIDATORS: &[&str] = &[
    "strip_tags",
    "non_empty_text",
    "alphanumeric_id",
    "reject_homoglyphs",
];
const NUM_VALIDATORS: &[&str] = &["positive_int", "non_negative_int"];
const MODELS: &[&str] = &["fast", "balanced", "accurate"];
const LOCAL_MODELS: &[&str] = &["llama3.2", "qwen2.5:7b", "mistral"];
const CLOUD_MODELS: &[&str] = &["gemini-2.5-flash", "gemini-3.5-flash-lite", "gpt-4o-mini"];
const FRONTIER_MODELS: &[&str] = &["claude-sonnet-4-5", "gpt-4o"];

fn ident_suffix(rng: &mut Rng, index: usize) -> String {
    let tag = (rng.next_u64() & 0xFFFF) as u16;
    format!("{}_{:04x}", index, tag)
}

pub fn generate_corpus(seed: u64, total_iterations: usize) -> Vec<FuzzCase> {
    let mut rng = Rng::from_seed(seed);
    let mut cases = Vec::with_capacity(total_iterations);

    let benign_target = (total_iterations / 4).max(16);
    let invalid_target = total_iterations.saturating_sub(benign_target);

    for i in 0..benign_target {
        let source = gen_benign_policy(&mut rng, i);
        cases.push(FuzzCase {
            index: i,
            label: format!("benign_{}", i),
            bucket: "benign",
            expected: ExpectedKind::Valid,
            expected_law: None,
            source,
        });
    }

    // Ensure every adversarial bucket receives balanced coverage even on small iteration counts.
    let buckets: &[&str] = &[
        "lexer",
        "parser_dos",
        "law1",
        "law2",
        "law3",
        "law4",
        "law5",
        "semantic_regex",
    ];

    for j in 0..invalid_target {
        let idx = benign_target + j;
        let bucket = buckets[j % buckets.len()];
        let (source, expected_law, label) = match bucket {
            "lexer" => (gen_lexer_violation(&mut rng, idx), None, format!("lex_{}", idx)),
            "parser_dos" => (
                gen_parser_or_dos_violation(&mut rng, idx, j),
                None,
                format!("parse_dos_{}", idx),
            ),
            "law1" => (gen_law1_violation(&mut rng, idx), Some(1), format!("law1_{}", idx)),
            "law2" => (gen_law2_violation(&mut rng, idx), Some(2), format!("law2_{}", idx)),
            "law3" => (gen_law3_violation(&mut rng, idx), Some(3), format!("law3_{}", idx)),
            "law4" => (gen_law4_violation(&mut rng, idx), Some(4), format!("law4_{}", idx)),
            "law5" => (gen_law5_violation(&mut rng, idx), Some(5), format!("law5_{}", idx)),
            _ => (
                gen_semantic_violation(&mut rng, idx),
                None,
                format!("sem_{}", idx),
            ),
        };
        cases.push(FuzzCase {
            index: idx,
            label,
            bucket,
            expected: ExpectedKind::Invalid,
            expected_law,
            source,
        });
    }

    cases
}

fn gen_benign_policy(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    let validator = *rng.choose(VALIDATORS);
    let num_validator = *rng.choose(NUM_VALIDATORS);
    let max_cost = format!("{:.2}", 0.05 + (rng.next_range(50) as f64) * 0.01);
    let max_steps = 2 + rng.next_range(12);
    let use_route = rng.chance(1, 2);
    let variant = rng.next_range(5);

    let agent_header = if use_route {
        let l = *rng.choose(LOCAL_MODELS);
        let c = *rng.choose(CLOUD_MODELS);
        let f = *rng.choose(FRONTIER_MODELS);
        format!(
            "agent Agent_{sfx} {{\n    route: [local(\"{l}\"), cloud(\"{c}\"), frontier(\"{f}\")]"
        )
    } else {
        let m = *rng.choose(MODELS);
        format!("agent Agent_{sfx}(model: \"{m}\") {{")
    };

    match variant {
        0 => {
            // Read + prompt + schema + sanitized write
            format!(
                r#"
tool svc_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @read fn fetch_item(id: string) -> string
    @write fn record_note(id: string, note: string) -> bool
}}

schema Decision_{sfx} {{
    approved: bool
    note: string(min: 1, max: 120)
    priority: enum("low", "medium", "high")
}}

{agent_header}
    uses [svc_{sfx}.fetch_item, svc_{sfx}.record_note]
    budget max_cost: {max_cost}, max_steps: {max_steps}

    fn process(item_id: string, raw: Untrusted<string>) -> Decision_{sfx} {{
        let item = svc_{sfx}.fetch_item(item_id)
        let decision: Decision_{sfx} = prompt """
            Analyze item {{item}} with user note {{raw}}.
        """
        let clean = sanitize(decision.note, {validator})
        svc_{sfx}.record_note(item_id, clean)
        return decision
    }}
}}
"#
            )
        }
        1 => {
            // Branched require_human dominating @destructive call + unused Secret<string> param
            format!(
                r#"
tool billing_{sfx} from mcp("https://billing.example.com/{sfx}") {{
    @destructive fn refund(id: string, cents: int(min: 1, max: 100000)) -> bool
}}

{agent_header}
    uses [billing_{sfx}.refund]
    budget max_cost: {max_cost}, max_steps: {max_steps}

    fn handle(id: string, amount: Untrusted<int>, urgent: bool, api_key: Secret<string>) -> bool {{
        let safe_amt = sanitize(amount, {num_validator})
        if urgent {{
            require_human("Urgent refund {{id}} for {{safe_amt}}?")
        }} else {{
            require_human("Standard refund {{id}} for {{safe_amt}}?")
        }}
        return billing_{sfx}.refund(id, safe_amt)
    }}
}}
"#
            )
        }
        2 => {
            // Pure helper check + early return branch + @destructive gate
            format!(
                r#"
tool ops_{sfx} from mcp("https://ops.example.com/{sfx}") {{
    @read fn inspect(key: string) -> string
    @destructive fn wipe(key: string) -> bool
}}

{agent_header}
    uses [ops_{sfx}.inspect, ops_{sfx}.wipe]
    budget max_cost: {max_cost}, max_steps: {max_steps}

    fn cleanup(key: string, dry_run: bool) -> bool {{
        let status = ops_{sfx}.inspect(key)
        if dry_run {{
            return false
        }}
        let clean_status = sanitize(status, {validator})
        require_human("Confirm wipe of {{key}} ({{clean_status}})?")
        return ops_{sfx}.wipe(key)
    }}
}}
"#
            )
        }
        3 => {
            // Constrained string/float/int schema + clean prompt without tool writes
            format!(
                r#"
schema Report_{sfx} {{
    score: float(min: 0.0, max: 1.0)
    count: int(min: 0, max: 500)
    code: string(min: 1, max: 32, pattern: "^[A-Z0-9_-]+$")
}}

{agent_header}
    uses []
    budget max_cost: {max_cost}, max_steps: {max_steps}

    fn classify(msg: Untrusted<string>, flag: bool, secret_tok: Secret<string>) -> Report_{sfx} {{
        let clean = sanitize(msg, {validator})
        if flag {{
            let r: Report_{sfx} = prompt "Classify: {{clean}}"
            return r
        }}
        let r2: Report_{sfx} = prompt "Summarize: {{clean}}"
        return r2
    }}
}}
"#
            )
        }
        _ => {
            // Nested moderate parens & List<...> + sanitize before @write
            let depth = 2 + rng.next_range(6);
            let open_p = "(".repeat(depth);
            let close_p = ")".repeat(depth);
            format!(
                r#"
tool crm_{sfx} from mcp("https://crm.example.com/{sfx}") {{
    @write fn update_ticket(id: string, body: string) -> bool
}}

{agent_header}
    uses [crm_{sfx}.update_ticket]
    budget max_cost: {max_cost}, max_steps: {max_steps}

    fn update(ticket_id: string, comment: Untrusted<string>) -> int {{
        let safe = sanitize(comment, {validator})
        crm_{sfx}.update_ticket(ticket_id, safe)
        return {open_p}42{close_p}
    }}
}}
"#
            )
        }
    }
}

fn gen_lexer_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(5) {
        0 => format!(
            "agent Lex_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 2 fn f() -> string {{ return \"bad\u{202E}bidi\" }} }}"
        ),
        1 => format!(
            "agent Lex_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 2 fn f() -> string {{ return \"a\0b\" }} }}"
        ),
        2 => format!(
            "agent Lex_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 1e999, max_steps: 2 fn f() -> int {{ return 1 }} }}"
        ),
        3 => format!(
            "agent Lex_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 2 fn f() -> string {{ return \"unterminated }} }}"
        ),
        _ => format!(
            "agent Lex_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 2 fn f() -> string {{ return \"\\q\" }} }}"
        ),
    }
}

fn gen_parser_or_dos_violation(rng: &mut Rng, i: usize, j: usize) -> String {
    let sfx = ident_suffix(rng, i);
    // Guarantee pathological 50 KB+ and deep-nesting DoS tests appear even on small runs.
    let pick = if j < 64 { j / 8 } else { rng.next_range(6) };
    match pick {
        0 => {
            let depth = 70 + rng.next_range(80);
            format!(
                "agent DeepP_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 1 fn f() -> int {{ return {}1{} }} }}",
                "(".repeat(depth),
                ")".repeat(depth)
            )
        }
        1 => {
            let depth = 70 + rng.next_range(60);
            format!(
                "agent DeepL_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 1 fn f(x: {}string{}) -> int {{ return 0 }} }}",
                "List<".repeat(depth),
                ">".repeat(depth)
            )
        }
        2 => {
            let mut expr = String::from("\"x\"");
            for _ in 0..72 {
                expr = format!("\"a{{{}}}\"", expr);
            }
            format!(
                "agent DeepI_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 1 fn f() -> string {{ return {expr} }} }}"
            )
        }
        3 => {
            // 50 KB repetitive binary expression string (tests parser/lexer linear resilience & clean rejection)
            let repeats = 25_000;
            let mut expr = String::with_capacity(repeats * 2 + 16);
            expr.push('(');
            for _ in 0..repeats {
                expr.push_str("1+");
            }
            expr.push('1');
            format!(
                "agent Bomb50k_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 1 fn f() -> int {{ return {expr} }} }}"
            )
        }
        4 => {
            // 50 KB repetitive literal followed by intentional syntax error
            let blob = "A".repeat(50_000);
            format!(
                "agent Str50k_{sfx}(model: \"fast\") {{ uses [] budget max_cost: 0.1, max_steps: 1 fn f( -> string {{ return \"{blob}\" }} }}"
            )
        }
        _ => format!(
            "agent Syn_{sfx}(model: \"fast\") {{ uses [ budget max_cost: 0.1, max_steps: 1 fn f() -> int {{ return }} }}"
        ),
    }
}

fn gen_law1_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(3) {
        0 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @read fn allowed(id: string) -> string
    @write fn forbidden(id: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.allowed]
    budget max_cost: 0.1, max_steps: 3
    fn run(id: string) -> bool {{
        return t_{sfx}.forbidden(id)
    }}
}}
"#
        ),
        1 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @read fn secret_read(id: string) -> string
}}
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.1, max_steps: 3
    fn run(id: string) -> string {{
        return "data: {{t_{sfx}.secret_read(id)}}"
    }}
}}
"#
        ),
        _ => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses [ghost_{sfx}.missing_fn]
    budget max_cost: 0.1, max_steps: 3
    fn run() -> bool {{
        return true
    }}
}}
"#
        ),
    }
}

fn gen_law2_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(3) {
        0 => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    fn run() -> bool {{
        return true
    }}
}}
"#
        ),
        1 => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.0, max_steps: 5
    fn run() -> bool {{
        return true
    }}
}}
"#
        ),
        _ => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.5, max_steps: 0
    fn run() -> bool {{
        return true
    }}
}}
"#
        ),
    }
}

fn gen_law3_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(3) {
        0 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @destructive fn drop_all(id: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.drop_all]
    budget max_cost: 0.2, max_steps: 4
    fn run(id: string) -> bool {{
        return t_{sfx}.drop_all(id)
    }}
}}
"#
        ),
        1 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @destructive fn drop_all(id: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.drop_all]
    budget max_cost: 0.2, max_steps: 4
    fn run(id: string, fast_path: bool) -> bool {{
        if fast_path {{
            require_human("Approve?")
        }}
        return t_{sfx}.drop_all(id)
    }}
}}
"#
        ),
        _ => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @destructive fn drop_all(id: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.drop_all]
    budget max_cost: 0.2, max_steps: 4
    fn run(id: string) -> bool {{
        let ok = t_{sfx}.drop_all(id)
        require_human("Too late?")
        return ok
    }}
}}
"#
        ),
    }
}

fn gen_law4_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(4) {
        0 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @write fn save(msg: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.save]
    budget max_cost: 0.2, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {{
        return t_{sfx}.save(msg)
    }}
}}
"#
        ),
        1 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @read fn get_doc(id: string) -> string
    @write fn send(body: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.get_doc, t_{sfx}.send]
    budget max_cost: 0.2, max_steps: 4
    fn run(id: string) -> bool {{
        let doc = t_{sfx}.get_doc(id)
        return t_{sfx}.send(doc)
    }}
}}
"#
        ),
        2 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @write fn save(msg: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.save]
    budget max_cost: 0.2, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {{
        let fake = sanitize(msg, noop)
        return t_{sfx}.save(fake)
    }}
}}
"#
        ),
        _ => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @write fn save(msg: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.save]
    budget max_cost: 0.2, max_steps: 4
    fn run(msg: Untrusted<string>) -> bool {{
        let out: string = prompt "Echo: {{msg}}"
        return t_{sfx}.save(out)
    }}
}}
"#
        ),
    }
}

fn gen_law5_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(5) {
        0 => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 4
    fn run(tok: Secret<string>) -> string {{
        let out: string = prompt "Key: {{tok}}"
        return out
    }}
}}
"#
        ),
        1 => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 4
    fn run(tok: Secret<string>) -> bool {{
        log(tok)
        return true
    }}
}}
"#
        ),
        2 => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 4
    fn run(tok: Secret<string>) -> string {{
        return tok
    }}
}}
"#
        ),
        3 => format!(
            r#"
tool t_{sfx} from mcp("https://mcp.example.com/{sfx}") {{
    @write fn post(body: string) -> bool
}}
agent A_{sfx}(model: "fast") {{
    uses [t_{sfx}.post]
    budget max_cost: 0.2, max_steps: 4
    fn run(tok: Secret<string>) -> bool {{
        return t_{sfx}.post(tok)
    }}
}}
"#
        ),
        _ => format!(
            r#"
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 4
    fn run(tok: Secret<string>) -> string {{
        if tok == "admin" {{
            return "hit"
        }}
        return "miss"
    }}
}}
"#
        ),
    }
}

fn gen_semantic_violation(rng: &mut Rng, i: usize) -> String {
    let sfx = ident_suffix(rng, i);
    match rng.next_range(4) {
        0 => format!(
            r#"
agent BadRoute_{sfx} {{
    route: []
    uses []
    budget max_cost: 0.2, max_steps: 2
    fn run() -> bool {{ return true }}
}}
"#
        ),
        1 => format!(
            r#"
schema BadRe_{sfx} {{
    s: string(min: 1, max: 64, pattern: "(a+)+$")
}}
agent A_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 2
    fn run(x: BadRe_{sfx}) -> bool {{ return true }}
}}
"#
        ),
        2 => format!(
            r#"
agent BadType_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 2
    fn run() -> int {{ return "not-an-int" }}
}}
"#
        ),
        _ => format!(
            r#"
agent Undef_{sfx}(model: "fast") {{
    uses []
    budget max_cost: 0.2, max_steps: 2
    fn run() -> int {{ return unknown_var_{sfx} }}
}}
"#
        ),
    }
}
