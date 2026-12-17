use crate::diagnostics::{Diagnostic, Span, ERR_REPLAY};
use crate::json::{parse_json, JsonVal};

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
}

impl TraceSummary {
    pub fn format_plan(&self, from_step: usize, dry_run: bool) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Riksu Replay Plan: agent={} model={} total_steps={} from_step={} dry_run={}\n",
            self.agent_name,
            self.model,
            self.events.len(),
            from_step,
            dry_run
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

pub fn parse_and_validate_trace(
    file: &str,
    content: &str,
    from_step: usize,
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
    match obj.get("events") {
        Some((JsonVal::Array(arr), _)) => {
            let mut prev_step = 0usize;
            for (ev_val, ev_span) in arr {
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

                let step = match ev_obj.get("step") {
                    Some((JsonVal::Number(n), sp))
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
                    Some((JsonVal::String(kind), sp)) if kind == "llm" => {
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
                            Some((JsonVal::String(tier), tsp))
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

    if errors.is_empty() {
        Ok(TraceSummary {
            trace_version,
            agent_name,
            model,
            events,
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
        let summary = parse_and_validate_trace("demo.rktrace", trace, 3);
        assert!(summary.is_ok());
        if let Ok(s) = summary {
            let plan = s.format_plan(3, true);
            assert!(plan.contains("step 1: mcp.get_invoice (@read) [CACHED $0.00]"));
            assert!(plan.contains("step 2: llm.prompt [CACHED $0.00]"));
            assert!(plan.contains("step 3: mcp.refund_charge (@destructive) [DRY-RUN MOCKED @destructive]"));
        }
    }

    #[test]
    fn rejects_invalid_trace_with_line_and_col() {
        let bad_trace = "{\n  \"traceVersion\": 99,\n  \"agentName\": \"SupportAgent\",\n  \"events\": []\n}";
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
