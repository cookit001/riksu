use crate::diagnostics::{Diagnostic, Span, ERR_REPLAY};
use crate::json::{canonical_json, parse_json, pretty_json, JsonVal};
use crate::sha256::{constant_time_eq_bytes, hmac_sha256_hex, sha256_hex};

pub const TRACE_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub const MAX_REFUSAL_CODE_UTF16: usize = 128;
pub const MAX_REFUSAL_TOOL_UTF16: usize = 256;
pub const MAX_REFUSAL_REASON_UTF16: usize = 512;

const REFUSAL_PHASES: &[&str] = &[
    "mcp",
    "budget",
    "taint",
    "secret",
    "approval",
    "network",
    "validation",
    "runtime",
];

const REFUSAL_ALLOWED_KEYS: &[&str] = &[
    "type",
    "code",
    "phase",
    "reason",
    "timestamp",
    "prevHash",
    "eventSha256",
    "tool",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceOutcome {
    Completed,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusalEventSummary {
    pub code: String,
    pub phase: String,
    pub reason: String,
    pub timestamp: String,
    pub tool: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEventKind {
    Llm,
    Mcp {
        tool_name: String,
        risk_tier: String,
    },
    Refusal(RefusalEventSummary),
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceEventSummary {
    pub step: usize,
    pub kind: TraceEventKind,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, Default)]
pub struct TraceVerifyOptions<'a> {
    pub signing_key: Option<&'a [u8]>,
    pub expected_source_sha256: Option<&'a str>,
    pub attest_source_sha256: Option<&'a str>,
    pub require_policy_pin: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceSummary {
    pub trace_version: u64,
    pub agent_name: String,
    pub model: String,
    pub source_sha256: Option<String>,
    pub policy_pinned: bool,
    pub outcome: Option<TraceOutcome>,
    pub refusal: Option<RefusalEventSummary>,
    pub events: Vec<TraceEventSummary>,
    pub integrity_sha256: String,
    pub signed: bool,
}

impl TraceSummary {
    pub fn format_plan(&self, from_step: usize, dry_run: bool) -> String {
        let total_steps = self
            .events
            .iter()
            .filter(|e| !matches!(e.kind, TraceEventKind::Refusal(_)))
            .count();
        let outcome_part = match self.outcome {
            Some(TraceOutcome::Completed) => " outcome=COMPLETED",
            Some(TraceOutcome::Refused) => " outcome=REFUSED",
            None => "",
        };
        let policy_part = match &self.source_sha256 {
            Some(h) if self.policy_pinned => {
                format!(" policyPinned=true sourceSha256={}", h)
            }
            _ => " policyPinned=false".to_string(),
        };
        let mut out = String::new();
        out.push_str(&format!(
            "Riksu Replay Plan: agent={} model={}{} total_steps={} from_step={} dry_run={} signed={}{}\n",
            self.agent_name,
            self.model,
            outcome_part,
            total_steps,
            from_step,
            dry_run,
            self.signed,
            policy_part
        ));
        for ev in &self.events {
            if let TraceEventKind::Refusal(r) = &ev.kind {
                let tool_part = match &r.tool {
                    Some(t) => format!(" tool={}", t),
                    None => String::new(),
                };
                out.push_str(&format!(
                    "  refusal [REFUSED]: code={} phase={}{} reason={}\n",
                    r.code, r.phase, tool_part, r.reason
                ));
                continue;
            }
            let mode = if ev.step < from_step {
                "[CACHED $0.00]".to_string()
            } else if dry_run {
                match &ev.kind {
                    TraceEventKind::Mcp { risk_tier, .. } if risk_tier == "destructive" => {
                        "[DRY-RUN MOCKED @destructive]".to_string()
                    }
                    TraceEventKind::Mcp { risk_tier, .. } if risk_tier == "write" => {
                        "[DRY-RUN MOCKED @write]".to_string()
                    }
                    _ => "[DRY-RUN LIVE]".to_string(),
                }
            } else {
                "[LIVE]".to_string()
            };

            let desc = match &ev.kind {
                TraceEventKind::Llm => "llm.prompt".to_string(),
                TraceEventKind::Mcp {
                    tool_name,
                    risk_tier,
                } => format!("mcp.{} (@{})", tool_name, risk_tier),
                TraceEventKind::Refusal(_) => unreachable!(),
            };
            out.push_str(&format!("  step {}: {} {}\n", ev.step, desc, mode));
        }
        out
    }
}

fn parse_ascii_digits(bytes: &[u8], start: usize, len: usize) -> Option<u32> {
    let slice = bytes.get(start..start + len)?;
    let mut val: u32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (b - b'0') as u32;
    }
    Some(val)
}

fn is_valid_iso8601_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    if b.get(4) != Some(&b'-')
        || b.get(7) != Some(&b'-')
        || b.get(10) != Some(&b'T')
        || b.get(13) != Some(&b':')
        || b.get(16) != Some(&b':')
    {
        return false;
    }
    if parse_ascii_digits(b, 0, 4).is_none() {
        return false;
    }
    let Some(month) = parse_ascii_digits(b, 5, 2) else {
        return false;
    };
    let Some(day) = parse_ascii_digits(b, 8, 2) else {
        return false;
    };
    let Some(hour) = parse_ascii_digits(b, 11, 2) else {
        return false;
    };
    let Some(minute) = parse_ascii_digits(b, 14, 2) else {
        return false;
    };
    let Some(second) = parse_ascii_digits(b, 17, 2) else {
        return false;
    };
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return false;
    }

    let mut pos = 19usize;
    if b.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        while let Some(&ch) = b.get(pos) {
            if ch.is_ascii_digit() {
                pos += 1;
            } else {
                break;
            }
        }
        let frac_len = pos - frac_start;
        if frac_len == 0 || frac_len > 9 {
            return false;
        }
    }

    match b.get(pos) {
        Some(b'Z') => pos + 1 == b.len(),
        Some(b'+') | Some(b'-') => {
            if pos + 6 != b.len() || b.get(pos + 3) != Some(&b':') {
                return false;
            }
            let Some(off_hour) = parse_ascii_digits(b, pos + 1, 2) else {
                return false;
            };
            let Some(off_min) = parse_ascii_digits(b, pos + 4, 2) else {
                return false;
            };
            off_hour <= 23 && off_min <= 59
        }
        _ => false,
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_lower_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn event_integrity_preimage(canonical: &str, source_sha256: Option<&str>) -> String {
    match source_sha256 {
        Some(h) => format!("riksu.trace.event.v2|sourceSha256={}|{}", h, canonical),
        None => canonical.to_string(),
    }
}

fn root_integrity_preimage(canonical: &str, source_sha256: Option<&str>) -> String {
    match source_sha256 {
        Some(h) => format!("riksu.trace.root.v2|sourceSha256={}|{}", h, canonical),
        None => canonical.to_string(),
    }
}

/// Computes and attaches the per-event SHA-256 hash chain, optional domain-separated
/// `sourceSha256` policy pin, top-level `integritySha256`, and optional
/// `integrityKeyId` + `integrityHmacSha256` to a `.rktrace` JSON document.
/// Matches `runtime/src/trace.ts` byte-for-byte.
pub fn seal_trace_json(
    raw_json: &str,
    signing_key: Option<(&str, &[u8])>,
) -> Result<String, Diagnostic> {
    let (root, root_span) = parse_json("trace.rktrace", raw_json, ERR_REPLAY)?;
    let mut obj = match root {
        JsonVal::Object(m) => m,
        _ => {
            return Err(Diagnostic::error(
                ERR_REPLAY,
                "`.rktrace` root must be a JSON object",
                "trace.rktrace",
                root_span,
            ));
        }
    };

    let source_sha256: Option<String> = match obj.get("sourceSha256") {
        Some((JsonVal::String(s), sp)) => {
            if !is_lower_hex64(s) {
                return Err(Diagnostic::error(
                    ERR_REPLAY,
                    "`sourceSha256` must be a 64-character lowercase hex string",
                    "trace.rktrace",
                    *sp,
                ));
            }
            Some(s.clone())
        }
        Some((_, sp)) => {
            return Err(Diagnostic::error(
                ERR_REPLAY,
                "`sourceSha256` must be a 64-character lowercase hex string",
                "trace.rktrace",
                *sp,
            ));
        }
        None => None,
    };

    let events_entry = obj.get("events").cloned().ok_or_else(|| {
        Diagnostic::error(
            ERR_REPLAY,
            "missing required `events` array in `.rktrace`",
            "trace.rktrace",
            root_span,
        )
    })?;
    let raw_events = match events_entry.0 {
        JsonVal::Array(arr) => arr,
        _ => {
            return Err(Diagnostic::error(
                ERR_REPLAY,
                "`events` must be an array",
                "trace.rktrace",
                events_entry.1,
            ));
        }
    };

    let mut prev_hash = TRACE_GENESIS_HASH.to_string();
    let mut chained_events = Vec::with_capacity(raw_events.len());
    for (ev_val, ev_span) in raw_events {
        let mut ev_map = match ev_val {
            JsonVal::Object(m) => m,
            _ => {
                return Err(Diagnostic::error(
                    ERR_REPLAY,
                    "each `.rktrace` event must be a JSON object",
                    "trace.rktrace",
                    ev_span,
                ));
            }
        };
        ev_map.remove("prevHash");
        ev_map.remove("eventSha256");
        ev_map.insert("prevHash".to_string(), (JsonVal::String(prev_hash), ev_span));
        let ev_canonical = canonical_json(&JsonVal::Object(ev_map.clone()));
        let ev_preimage = event_integrity_preimage(&ev_canonical, source_sha256.as_deref());
        let ev_hash = sha256_hex(ev_preimage.as_bytes());
        ev_map.insert(
            "eventSha256".to_string(),
            (JsonVal::String(ev_hash.clone()), ev_span),
        );
        prev_hash = ev_hash;
        chained_events.push((JsonVal::Object(ev_map), ev_span));
    }

    obj.insert(
        "events".to_string(),
        (JsonVal::Array(chained_events), events_entry.1),
    );
    obj.remove("integritySha256");
    obj.remove("integrityHmacSha256");
    obj.remove("integrityKeyId");
    if let Some((key_id, _)) = signing_key {
        obj.insert(
            "integrityKeyId".to_string(),
            (JsonVal::String(key_id.to_string()), root_span),
        );
    }

    // `sourceSha256` and `integrityKeyId` (when present) stay inside `canonical_root`.
    let canonical_root = canonical_json(&JsonVal::Object(obj.clone()));
    let root_preimage = root_integrity_preimage(&canonical_root, source_sha256.as_deref());
    let root_sha = sha256_hex(root_preimage.as_bytes());
    obj.insert(
        "integritySha256".to_string(),
        (JsonVal::String(root_sha), root_span),
    );
    if let Some((_, key_bytes)) = signing_key {
        let sig = hmac_sha256_hex(key_bytes, root_preimage.as_bytes());
        obj.insert(
            "integrityHmacSha256".to_string(),
            (JsonVal::String(sig), root_span),
        );
    }

    Ok(pretty_json(&JsonVal::Object(obj)))
}

pub fn parse_and_validate_trace(
    file: &str,
    content: &str,
    from_step: usize,
) -> Result<TraceSummary, Vec<Diagnostic>> {
    parse_and_validate_trace_with_options(file, content, from_step, &TraceVerifyOptions::default())
}

pub fn parse_and_validate_trace_with_key(
    file: &str,
    content: &str,
    from_step: usize,
    signing_key: Option<&[u8]>,
) -> Result<TraceSummary, Vec<Diagnostic>> {
    parse_and_validate_trace_with_options(
        file,
        content,
        from_step,
        &TraceVerifyOptions {
            signing_key,
            expected_source_sha256: None,
            attest_source_sha256: None,
            require_policy_pin: false,
        },
    )
}

pub fn parse_and_validate_trace_with_options(
    file: &str,
    content: &str,
    from_step: usize,
    options: &TraceVerifyOptions<'_>,
) -> Result<TraceSummary, Vec<Diagnostic>> {
    if from_step == 0 {
        return Err(vec![Diagnostic::error(
            ERR_REPLAY,
            "`--from-step` must be >= 1",
            file,
            Span::point(1, 1),
        )]);
    }

    let (root, root_span) = parse_json(file, content, ERR_REPLAY).map_err(|d| vec![d])?;

    let obj = match root {
        JsonVal::Object(m) => m,
        _ => {
            return Err(vec![Diagnostic::error(
                ERR_REPLAY,
                "`.rktrace` root must be a JSON object",
                file,
                root_span,
            )]);
        }
    };

    let mut errors = Vec::new();
    let signing_key = options.signing_key;

    let source_sha256: Option<String> = match obj.get("sourceSha256") {
        Some((JsonVal::String(s), span)) => {
            if is_lower_hex64(s) {
                Some(s.clone())
            } else {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "`sourceSha256` must be a 64-character lowercase hex string",
                    file,
                    *span,
                ));
                None
            }
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`sourceSha256` must be a 64-character lowercase hex string",
                file,
                *span,
            ));
            None
        }
        None => None,
    };

    if let Some(exp) = options.expected_source_sha256 {
        if !is_lower_hex64(exp) {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`--expected-source-sha256` must be a 64-character lowercase hex string",
                file,
                root_span,
            ));
        }
    }
    if let Some(att) = options.attest_source_sha256 {
        if !is_lower_hex64(att) {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "attestation `sourceSha256` must be a 64-character lowercase hex string",
                file,
                root_span,
            ));
        }
    }

    let trace_version = match obj.get("traceVersion") {
        Some((JsonVal::Number(n), span)) => {
            if *n == 1.0 {
                1
            } else {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    format!("unsupported `traceVersion`: {}; expected 1", n),
                    file,
                    *span,
                ));
                0
            }
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`traceVersion` must be a number",
                file,
                *span,
            ));
            0
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `traceVersion` field in `.rktrace`",
                file,
                root_span,
            ));
            0
        }
    };

    let agent_name = match obj.get("agentName") {
        Some((JsonVal::String(s), span)) => {
            if s.trim().is_empty() {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "`agentName` cannot be empty",
                    file,
                    *span,
                ));
            }
            s.clone()
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`agentName` must be a string",
                file,
                *span,
            ));
            String::new()
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `agentName` field in `.rktrace`",
                file,
                root_span,
            ));
            String::new()
        }
    };

    let model = match obj.get("model") {
        Some((JsonVal::String(s), _)) => s.clone(),
        _ => "default".to_string(),
    };

    let outcome: Option<TraceOutcome> = match obj.get("outcome") {
        Some((JsonVal::String(s), _)) if s == "completed" => Some(TraceOutcome::Completed),
        Some((JsonVal::String(s), _)) if s == "refused" => Some(TraceOutcome::Refused),
        Some((JsonVal::String(other), sp)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                format!("invalid `outcome` `{}`; expected `completed` or `refused`", other),
                file,
                *sp,
            ));
            None
        }
        Some((_, sp)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`outcome` must be a string (`completed` or `refused`)",
                file,
                *sp,
            ));
            None
        }
        None => None,
    };

    let mut events = Vec::new();
    let mut refusal_count: usize = 0;
    let mut refusal_summary: Option<RefusalEventSummary> = None;
    let mut events_total_len: usize = 0;
    let mut expected_prev = TRACE_GENESIS_HASH.to_string();
    match obj.get("events") {
        Some((JsonVal::Array(arr), _)) => {
            events_total_len = arr.len();
            let mut prev_step = 0usize;
            for (idx, (ev_val, ev_span)) in arr.iter().enumerate() {
                let ev_obj = match ev_val {
                    JsonVal::Object(m) => m,
                    _ => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "each `.rktrace` event must be a JSON object",
                            file,
                            *ev_span,
                        ));
                        continue;
                    }
                };

                // Verify per-event SHA-256 hash chain (prevHash + eventSha256).
                match ev_obj.get("prevHash") {
                    Some((JsonVal::String(prev), sp)) => {
                        if !is_hex64(prev)
                            || !constant_time_eq_bytes(
                                prev.to_ascii_lowercase().as_bytes(),
                                expected_prev.to_ascii_lowercase().as_bytes(),
                            )
                        {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                format!("event hash chain broken at index {} (`prevHash` mismatch)", idx),
                                file,
                                *sp,
                            ));
                        }
                    }
                    Some((_, sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("event at index {} `prevHash` must be a 64-hex string", idx),
                            file,
                            *sp,
                        ));
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("event at index {} is missing required `prevHash`", idx),
                            file,
                            *ev_span,
                        ));
                    }
                }

                let mut ev_without_hash = ev_obj.clone();
                ev_without_hash.remove("eventSha256");
                let ev_canonical = canonical_json(&JsonVal::Object(ev_without_hash));
                let ev_preimage = event_integrity_preimage(&ev_canonical, source_sha256.as_deref());
                let computed_ev_hash = sha256_hex(ev_preimage.as_bytes());
                match ev_obj.get("eventSha256") {
                    Some((JsonVal::String(ev_hash), sp)) => {
                        if !is_hex64(ev_hash)
                            || !constant_time_eq_bytes(
                                ev_hash.to_ascii_lowercase().as_bytes(),
                                computed_ev_hash.as_bytes(),
                            )
                        {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                format!(
                                    "event at index {} failed `eventSha256` integrity verification",
                                    idx
                                ),
                                file,
                                *sp,
                            ));
                        }
                    }
                    Some((_, sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("event at index {} `eventSha256` must be a 64-hex string", idx),
                            file,
                            *sp,
                        ));
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("event at index {} is missing required `eventSha256`", idx),
                            file,
                            *ev_span,
                        ));
                    }
                }
                expected_prev = computed_ev_hash;

                if ev_obj.contains_key("type") {
                    match ev_obj.get("type") {
                        Some((JsonVal::String(ev_type), _)) if ev_type == "refusal" => {}
                        Some((JsonVal::String(other), sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                format!(
                                    "unknown event type `{}` at index {}; expected `refusal`",
                                    other, idx
                                ),
                                file,
                                *sp,
                            ));
                            continue;
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                format!("event `type` at index {} must be string `refusal`", idx),
                                file,
                                *sp,
                            ));
                            continue;
                        }
                        None => continue,
                    }

                    for (key, (_, ksp)) in ev_obj.iter() {
                        if !REFUSAL_ALLOWED_KEYS.contains(&key.as_str()) {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                format!(
                                    "unknown key `{}` in refusal event at index {}",
                                    key, idx
                                ),
                                file,
                                *ksp,
                            ));
                        }
                    }

                    if refusal_count > 0 || idx + 1 != arr.len() {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!(
                                "refusal event at index {} must be unique and strictly the final event",
                                idx
                            ),
                            file,
                            *ev_span,
                        ));
                    }

                    let code = match ev_obj.get("code") {
                        Some((JsonVal::String(s), sp)) => {
                            if s.trim().is_empty()
                                || s.encode_utf16().count() > MAX_REFUSAL_CODE_UTF16
                            {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    format!(
                                        "refusal event `code` must be non-empty and <= {} UTF-16 code units",
                                        MAX_REFUSAL_CODE_UTF16
                                    ),
                                    file,
                                    *sp,
                                ));
                            }
                            s.clone()
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event `code` must be a string",
                                file,
                                *sp,
                            ));
                            String::new()
                        }
                        None => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event is missing required `code` field",
                                file,
                                *ev_span,
                            ));
                            String::new()
                        }
                    };

                    let phase = match ev_obj.get("phase") {
                        Some((JsonVal::String(s), sp)) => {
                            if !REFUSAL_PHASES.contains(&s.as_str()) {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    format!("invalid refusal event `phase` `{}`", s),
                                    file,
                                    *sp,
                                ));
                            }
                            s.clone()
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event `phase` must be a string",
                                file,
                                *sp,
                            ));
                            String::new()
                        }
                        None => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event is missing required `phase` field",
                                file,
                                *ev_span,
                            ));
                            String::new()
                        }
                    };

                    let reason = match ev_obj.get("reason") {
                        Some((JsonVal::String(s), sp)) => {
                            if s.encode_utf16().count() > MAX_REFUSAL_REASON_UTF16 {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    format!(
                                        "refusal event `reason` exceeds {} UTF-16 code units",
                                        MAX_REFUSAL_REASON_UTF16
                                    ),
                                    file,
                                    *sp,
                                ));
                            }
                            s.clone()
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event `reason` must be a string",
                                file,
                                *sp,
                            ));
                            String::new()
                        }
                        None => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event is missing required `reason` field",
                                file,
                                *ev_span,
                            ));
                            String::new()
                        }
                    };

                    let timestamp = match ev_obj.get("timestamp") {
                        Some((JsonVal::String(s), sp)) => {
                            if !is_valid_iso8601_timestamp(s) {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    format!(
                                        "refusal event `timestamp` `{}` is not a valid ISO-8601 string",
                                        s
                                    ),
                                    file,
                                    *sp,
                                ));
                            }
                            s.clone()
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event `timestamp` must be an ISO-8601 string",
                                file,
                                *sp,
                            ));
                            String::new()
                        }
                        None => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event is missing required `timestamp` field",
                                file,
                                *ev_span,
                            ));
                            String::new()
                        }
                    };

                    let tool = match ev_obj.get("tool") {
                        Some((JsonVal::String(s), sp)) => {
                            if s.trim().is_empty()
                                || s.encode_utf16().count() > MAX_REFUSAL_TOOL_UTF16
                            {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    format!(
                                        "refusal event `tool` must be non-empty and <= {} UTF-16 code units",
                                        MAX_REFUSAL_TOOL_UTF16
                                    ),
                                    file,
                                    *sp,
                                ));
                            }
                            Some(s.clone())
                        }
                        Some((_, sp)) => {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "refusal event `tool` must be a non-empty string when present",
                                file,
                                *sp,
                            ));
                            None
                        }
                        None => None,
                    };

                    refusal_count += 1;
                    let summary = RefusalEventSummary {
                        code,
                        phase,
                        reason,
                        timestamp,
                        tool,
                    };
                    refusal_summary = Some(summary.clone());
                    events.push(TraceEventSummary {
                        step: 0,
                        kind: TraceEventKind::Refusal(summary),
                        cost_usd: 0.0,
                    });
                    continue;
                }

                if refusal_count > 0 {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        format!(
                            "event at index {} cannot follow a terminal refusal event",
                            idx
                        ),
                        file,
                        *ev_span,
                    ));
                }

                let step = match ev_obj.get("step") {
                    Some((JsonVal::Number(n), _sp))
                        if *n >= 1.0
                            && *n <= 9_007_199_254_740_991.0
                            && n.fract() == 0.0
                            && (*n as usize) > prev_step =>
                    {
                        let s = *n as usize;
                        prev_step = s;
                        s
                    }
                    Some((_, sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event `step` must be a strictly ascending positive integer",
                            file,
                            *sp,
                        ));
                        continue;
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event is missing required `step` field",
                            file,
                            *ev_span,
                        ));
                        continue;
                    }
                };

                let cost_usd = match ev_obj.get("costUsd") {
                    Some((JsonVal::Number(c), _)) => *c,
                    _ => 0.0,
                };

                match ev_obj.get("kind") {
                    Some((JsonVal::String(kind), _sp)) if kind == "llm" => {
                        events.push(TraceEventSummary {
                            step,
                            kind: TraceEventKind::Llm,
                            cost_usd,
                        });
                    }
                    Some((JsonVal::String(kind), sp)) if kind == "mcp" => {
                        let tool_name = match ev_obj.get("toolName") {
                            Some((JsonVal::String(t), _)) if !t.is_empty() => t.clone(),
                            _ => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`mcp` event must include non-empty `toolName`",
                                    file,
                                    *ev_span,
                                ));
                                continue;
                            }
                        };
                        let risk_tier = match ev_obj.get("riskTier") {
                            Some((JsonVal::String(tier), _tsp))
                                if matches!(tier.as_str(), "read" | "write" | "destructive") =>
                            {
                                tier.clone()
                            }
                            Some((_, tsp)) => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`riskTier` must be `read`, `write`, or `destructive`",
                                    file,
                                    *tsp,
                                ));
                                continue;
                            }
                            None => {
                                errors.push(Diagnostic::error(
                                    ERR_REPLAY,
                                    "`mcp` event is missing `riskTier`",
                                    file,
                                    *sp,
                                ));
                                continue;
                            }
                        };
                        events.push(TraceEventSummary {
                            step,
                            kind: TraceEventKind::Mcp {
                                tool_name,
                                risk_tier,
                            },
                            cost_usd,
                        });
                    }
                    Some((JsonVal::String(other), sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            format!("unknown event kind `{}`; expected `llm` or `mcp`", other),
                            file,
                            *sp,
                        ));
                    }
                    _ => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "event is missing string `kind` (`llm` or `mcp`)",
                            file,
                            *ev_span,
                        ));
                    }
                }
            }
        }
        Some((_, span)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`events` must be an array",
                file,
                *span,
            ));
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `events` array in `.rktrace`",
                file,
                root_span,
            ));
        }
    }

    match outcome {
        Some(TraceOutcome::Refused) => {
            if events_total_len == 0 || refusal_count != 1 {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "trace with `outcome: \"refused\"` must be non-empty and end with exactly one `refusal` event",
                    file,
                    root_span,
                ));
            }
        }
        Some(TraceOutcome::Completed) | None => {
            if refusal_count != 0 {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "trace with `outcome: \"completed\"` or omitted `outcome` must contain zero `refusal` events",
                    file,
                    root_span,
                ));
            }
        }
    }

    // Verify top-level `integritySha256` (excluding ONLY `integritySha256` and
    // `integrityHmacSha256` so `sourceSha256` and `integrityKeyId` are cryptographically bound).
    let mut root_for_hash = obj.clone();
    root_for_hash.remove("integritySha256");
    root_for_hash.remove("integrityHmacSha256");
    let canonical_root = canonical_json(&JsonVal::Object(root_for_hash));
    let root_preimage = root_integrity_preimage(&canonical_root, source_sha256.as_deref());
    let expected_root_sha = sha256_hex(root_preimage.as_bytes());

    let integrity_sha256 = match obj.get("integritySha256") {
        Some((JsonVal::String(sha), sp)) => {
            if !is_hex64(sha)
                || !constant_time_eq_bytes(
                    sha.to_ascii_lowercase().as_bytes(),
                    expected_root_sha.as_bytes(),
                )
            {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "`.rktrace` failed top-level `integritySha256` verification (file may be tampered or truncated)",
                    file,
                    *sp,
                ));
            }
            sha.clone()
        }
        Some((_, sp)) => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "`integritySha256` must be a 64-character hex string",
                file,
                *sp,
            ));
            String::new()
        }
        None => {
            errors.push(Diagnostic::error(
                ERR_REPLAY,
                "missing required `integritySha256` integrity field in `.rktrace`",
                file,
                root_span,
            ));
            String::new()
        }
    };

    let mut signed = false;
    match signing_key {
        Some(key_bytes) => {
            if key_bytes.is_empty() {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "signing key must not be empty",
                    file,
                    root_span,
                ));
            } else {
                match obj.get("integrityHmacSha256") {
                    Some((JsonVal::String(provided_hmac), sp)) => {
                        let expected_hmac = hmac_sha256_hex(key_bytes, root_preimage.as_bytes());
                        if !is_hex64(provided_hmac)
                            || !constant_time_eq_bytes(
                                provided_hmac.to_ascii_lowercase().as_bytes(),
                                expected_hmac.as_bytes(),
                            )
                        {
                            errors.push(Diagnostic::error(
                                ERR_REPLAY,
                                "`.rktrace` failed `integrityHmacSha256` signature verification",
                                file,
                                *sp,
                            ));
                        } else {
                            signed = true;
                        }
                    }
                    Some((_, sp)) => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "unsigned trace rejected: `--signing-key` requires a valid `integrityHmacSha256` string",
                            file,
                            *sp,
                        ));
                    }
                    None => {
                        errors.push(Diagnostic::error(
                            ERR_REPLAY,
                            "unsigned trace rejected: `--signing-key` requires `integrityHmacSha256`",
                            file,
                            root_span,
                        ));
                    }
                }
            }
        }
        None => match obj.get("integrityHmacSha256") {
            Some((JsonVal::String(sig), sp)) => {
                if !is_hex64(sig) {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        "`integrityHmacSha256` must be a 64-character hex string",
                        file,
                        *sp,
                    ));
                } else {
                    signed = true;
                }
            }
            None => {}
            Some((_, sp)) => {
                errors.push(Diagnostic::error(
                    ERR_REPLAY,
                    "`integrityHmacSha256` must be a 64-character hex string",
                    file,
                    *sp,
                ));
            }
        },
    }

    match &source_sha256 {
        None => {
            if !obj.contains_key("sourceSha256") {
                if options.require_policy_pin {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        "unpinned legacy `.rktrace` rejected: `--require-policy-pin` requires a valid `sourceSha256` header",
                        file,
                        root_span,
                    ));
                } else if options.expected_source_sha256.is_some()
                    || options.attest_source_sha256.is_some()
                {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        "unpinned `.rktrace` is missing `sourceSha256` required for policy verification",
                        file,
                        root_span,
                    ));
                }
            }
        }
        Some(actual) => {
            if let Some(exp) = options.expected_source_sha256 {
                if is_lower_hex64(exp)
                    && !constant_time_eq_bytes(actual.as_bytes(), exp.as_bytes())
                {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        format!(
                            "trace policy `sourceSha256` mismatch (expected {}, got {})",
                            exp, actual
                        ),
                        file,
                        root_span,
                    ));
                }
            }
            if let Some(att) = options.attest_source_sha256 {
                if is_lower_hex64(att)
                    && !constant_time_eq_bytes(actual.as_bytes(), att.as_bytes())
                {
                    errors.push(Diagnostic::error(
                        ERR_REPLAY,
                        format!(
                            "trace attestation `sourceSha256` mismatch (expected {}, got {})",
                            att, actual
                        ),
                        file,
                        root_span,
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        let policy_pinned = source_sha256.is_some();
        Ok(TraceSummary {
            trace_version,
            agent_name,
            model,
            source_sha256,
            policy_pinned,
            outcome,
            refusal: refusal_summary,
            events,
            integrity_sha256,
            signed,
        })
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_trace_and_formats_dry_run_plan() {
        let raw_trace = r#"{
  "traceVersion": 1,
  "agentName": "SupportAgent",
  "model": "fast",
  "events": [
    { "step": 1, "kind": "mcp", "toolName": "get_invoice", "riskTier": "read", "costUsd": 0.0 },
    { "step": 2, "kind": "llm", "costUsd": 0.001 },
    { "step": 3, "kind": "mcp", "toolName": "refund_charge", "riskTier": "destructive", "costUsd": 0.0 }
  ]
}"#;
        let sealed = match seal_trace_json(raw_trace, None) {
            Ok(s) => s,
            Err(d) => panic!("expected trace sealing to succeed: {}", d.message),
        };
        let summary = parse_and_validate_trace("demo.rktrace", &sealed, 3);
        assert!(summary.is_ok());
        if let Ok(s) = summary {
            let plan = s.format_plan(3, true);
            assert!(plan.contains("step 1: mcp.get_invoice (@read) [CACHED $0.00]"));
            assert!(plan.contains("step 2: llm.prompt [CACHED $0.00]"));
            assert!(plan.contains(
                "step 3: mcp.refund_charge (@destructive) [DRY-RUN MOCKED @destructive]"
            ));
        }
    }

    #[test]
    fn rejects_invalid_trace_with_line_and_col() {
        let bad_trace =
            "{\n  \"traceVersion\": 99,\n  \"agentName\": \"SupportAgent\",\n  \"events\": []\n}";
        let res = parse_and_validate_trace("bad.rktrace", bad_trace, 1);
        assert!(res.is_err());
        if let Err(errs) = res {
            if let Some(first) = errs.first() {
                assert_eq!(first.code, ERR_REPLAY);
                assert_eq!(first.span.start_line, 2);
                assert!(first.span.start_col >= 1);
            } else {
                panic!("expected diagnostic");
            }
        }
    }
}
