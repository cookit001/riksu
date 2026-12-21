use crate::diagnostics::{Diagnostic, Span, ERR_REPLAY};
use crate::json::{canonical_json, parse_json, pretty_json, JsonVal};
use crate::sha256::{constant_time_eq_bytes, hmac_sha256_hex, sha256_hex};

pub const TRACE_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceEventKind {
    Llm,
    Mcp {
        tool_name: String,
        risk_tier: String,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceEventSummary {
    pub step: usize,
    pub kind: TraceEventKind,
    pub cost_usd: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TraceSummary {
    pub trace_version: u64,
    pub agent_name: String,
    pub model: String,
    pub events: Vec<TraceEventSummary>,
    pub integrity_sha256: String,
    pub signed: bool,
}

impl TraceSummary {
    pub fn format_plan(&self, from_step: usize, dry_run: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Riksu Replay Plan: agent={} model={} total_steps={} from_step={} dry_run={} signed={}\n",
            self.agent_name,
            self.model,
            self.events.len(),
            from_step,
            dry_run,
            self.signed
        ));
        for ev in &self.events {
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
            };
            out.push_str(&format!("  step {}: {} {}\n", ev.step, desc, mode));
        }
        out
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Computes and attaches the per-event SHA-256 hash chain, top-level `integritySha256`,
/// and optional `integrityKeyId` + `integrityHmacSha256` to a `.rktrace` JSON document.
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
        let ev_hash = sha256_hex(ev_canonical.as_bytes());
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

    // `integrityKeyId` (when present) stays inside `canonical_root`.
    let canonical_root = canonical_json(&JsonVal::Object(obj.clone()));
    let root_sha = sha256_hex(canonical_root.as_bytes());
    obj.insert(
        "integritySha256".to_string(),
        (JsonVal::String(root_sha), root_span),
    );
    if let Some((_, key_bytes)) = signing_key {
        let sig = hmac_sha256_hex(key_bytes, canonical_root.as_bytes());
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
    parse_and_validate_trace_with_key(file, content, from_step, None)
}

pub fn parse_and_validate_trace_with_key(
    file: &str,
    content: &str,
    from_step: usize,
    signing_key: Option<&[u8]>,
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

    let mut events = Vec::new();
    let mut expected_prev = TRACE_GENESIS_HASH.to_string();
    match obj.get("events") {
        Some((JsonVal::Array(arr), _)) => {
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
                let computed_ev_hash =
                    sha256_hex(canonical_json(&JsonVal::Object(ev_without_hash)).as_bytes());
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

                let step = match ev_obj.get("step") {
                    Some((JsonVal::Number(n), _sp))
                        if *n >= 1.0 && n.fract() == 0.0 && (*n as usize) > prev_step =>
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

    // Verify top-level `integritySha256` (excluding ONLY `integritySha256` and
    // `integrityHmacSha256` so `integrityKeyId` is cryptographically bound).
    let mut root_for_hash = obj.clone();
    root_for_hash.remove("integritySha256");
    root_for_hash.remove("integrityHmacSha256");
    let canonical_root = canonical_json(&JsonVal::Object(root_for_hash));
    let expected_root_sha = sha256_hex(canonical_root.as_bytes());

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
                        let expected_hmac = hmac_sha256_hex(key_bytes, canonical_root.as_bytes());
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

    if errors.is_empty() {
        Ok(TraceSummary {
            trace_version,
            agent_name,
            model,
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
